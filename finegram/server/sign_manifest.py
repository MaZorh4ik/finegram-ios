"""Sign a public route manifest using an offline Ed25519 key and OpenSSL 3."""
import argparse
import base64
import datetime
import json
import re
import subprocess
import tempfile
from pathlib import Path


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--key", type=Path, required=True)
parser.add_argument("--routes", type=Path, required=True, help="JSON array with host, port and secret")
parser.add_argument("--revision", type=int, required=True)
parser.add_argument("--days", type=int, default=90)
parser.add_argument("--output", type=Path, default=Path("routes.json"))
args = parser.parse_args()
if not 1 <= args.days <= 180 or not 1 <= args.revision <= 2**63 - 1:
    parser.error("Use a positive Int64 revision and an expiry between one and 180 days.")

host_label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
hostname = re.compile(rf"{host_label}(?:\.{host_label})+")


def valid_host(host):
    return isinstance(host, str) and len(host) <= 253 and hostname.fullmatch(host) is not None


def valid_secret(secret):
    if not isinstance(secret, str) or not re.fullmatch(r"(?:[a-f0-9]{2}){16,271}", secret):
        return False
    if len(secret) == 32 or (len(secret) == 34 and secret.startswith("dd")):
        return True
    if len(secret) > 34 and secret.startswith("ee"):
        try:
            return valid_host(bytes.fromhex(secret[34:]).decode("ascii"))
        except UnicodeDecodeError:
            return False
    return False


routes = json.loads(args.routes.read_text(encoding="utf-8"))
if not isinstance(routes, list) or len(routes) > 16:
    parser.error("Provide a JSON list of up to 16 routes. An empty list revokes all routes.")
seen = set()
for route in routes:
    if (not isinstance(route, dict) or set(route) != {"host", "port", "secret"}
            or not valid_host(route["host"]) or not valid_secret(route["secret"])
            or type(route["port"]) is not int or not 1 <= route["port"] <= 65535):
        parser.error("Each route must have a valid MTProxy host, numeric port and lowercase hex secret.")
    identity = (route["host"], route["port"], route["secret"])
    if identity in seen:
        parser.error("Duplicate route.")
    seen.add(identity)

now = datetime.datetime.now(datetime.timezone.utc)
payload = json.dumps({
    "schema": 1,
    "revision": args.revision,
    "issuedAt": int(now.timestamp()),
    "expiresAt": int((now + datetime.timedelta(days=args.days)).timestamp()),
    "routes": routes,
}, separators=(",", ":"), sort_keys=True).encode("utf-8")
with tempfile.TemporaryDirectory() as work:
    path = Path(work) / "manifest"
    path.write_bytes(payload)
    signature = subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(args.key), "-in", str(path)],
        check=True, stdout=subprocess.PIPE,
    ).stdout
if len(signature) != 64:
    parser.error("Expected an Ed25519 signature.")
envelope = {"payload": base64.b64encode(payload).decode("ascii"),
            "signature": base64.b64encode(signature).decode("ascii")}
with args.output.open("x", encoding="utf-8") as file:
    json.dump(envelope, file, separators=(",", ":"))
    file.write("\n")
