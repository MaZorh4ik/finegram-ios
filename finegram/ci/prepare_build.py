"""Generate the private build configuration and public IPA metadata from Actions settings."""
import base64
import json
import os
import plistlib
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def decode(value, error):
    try:
        return base64.b64decode(value, validate=True)
    except ValueError:
        raise SystemExit(error) from None


api_id = os.environ.get("TELEGRAM_API_ID", "")
api_hash = os.environ.get("TELEGRAM_API_HASH", "")
require(bool(re.fullmatch(r"[1-9][0-9]{0,9}", api_id)) and int(api_id) <= 2**31 - 1,
        "Set TELEGRAM_API_ID in Actions secrets using your Telegram API application.")
require(bool(re.fullmatch(r"[0-9a-f]{32}", api_hash)),
        "Set TELEGRAM_API_HASH in Actions secrets using your Telegram API application.")
bundle_id = os.environ.get("FINEGRAM_BUNDLE_ID") or "org.finegram.ios"
require(bool(re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+){2,}", bundle_id)),
        "FINEGRAM_BUNDLE_ID must be a reverse-DNS bundle identifier.")
require(bundle_id.lower() != "ph.telegra.telegraph", "Use a separate bundle identifier.")

config = {
    "bundle_id": bundle_id,
    "api_id": api_id,
    "api_hash": api_hash,
    "team_id": "0000000000",
    "app_center_id": "",
    "is_internal_build": "false",
    "is_appstore_build": "false",
    "appstore_id": "0",
    "app_specific_url_scheme": "finegram",
    "premium_iap_product_id": "",
    "enable_siri": False,
    "enable_icloud": False,
}
metadata = {"FinegramSideload": True}
if os.environ.get("FINEGRAM_DIRECT_ONLY") != "true":
    public_key = os.environ.get("FINEGRAM_ROUTING_PUBLIC_KEY", "")
    require(len(decode(public_key, "Invalid base64 routing public key.")) == 32,
            "Set FINEGRAM_ROUTING_PUBLIC_KEY to the 32-byte Ed25519 public key (base64).")
    try:
        mirrors = json.loads(os.environ.get("FINEGRAM_ROUTING_MIRRORS", "[]"))
        urls = [urlsplit(item) for item in mirrors]
    except (ValueError, TypeError, AttributeError):
        raise SystemExit("FINEGRAM_ROUTING_MIRRORS must be a JSON array of HTTPS URLs.") from None
    require(isinstance(mirrors, list) and 2 <= len(urls) <= 4 and len(set(mirrors)) == len(mirrors),
            "Set two to four distinct HTTPS mirrors in FINEGRAM_ROUTING_MIRRORS.")
    require(all(url.scheme == "https" and url.hostname and "." in url.hostname and
                "@" not in url.netloc and not url.query and not url.fragment and url.path
                for url in urls) and len({url.hostname for url in urls}) >= 2,
            "Use HTTPS manifests on at least two hostnames, with no URL credentials or query.")
    metadata["FinegramRoutingPublicKey"] = public_key
    metadata["FinegramRoutingMirrors"] = mirrors
    bootstrap = os.environ.get("FINEGRAM_ROUTING_BOOTSTRAP", "")
    if bootstrap:
        blob = decode(bootstrap, "Invalid base64 bootstrap manifest.")
        require(0 < len(blob) <= 32768, "Bootstrap manifest must be at most 32 KiB.")
        metadata["FinegramRoutingBootstrap"] = bootstrap

with Path(sys.argv[1]).open("x", encoding="utf-8") as file:
    json.dump(config, file)
with Path("Telegram/Telegram-iOS/FinegramInfo.plist").open("wb") as file:
    plistlib.dump(metadata, file)
