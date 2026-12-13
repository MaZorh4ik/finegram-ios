"""Check the layout and minimum OS of an IPA before uploading it."""
import plistlib
import re
import sys
from zipfile import ZipFile


with ZipFile(sys.argv[1]) as ipa:
    files = set(ipa.namelist())
    plists = [name for name in files if re.fullmatch(r"Payload/[^/]+\.app/Info.plist", name)]
    if len(plists) != 1:
        raise SystemExit("Expected one main app in Payload.")
    name = plists[0]
    root = name.removesuffix("/Info.plist")
    info = plistlib.loads(ipa.read(name))
    version = tuple(map(int, info["MinimumOSVersion"].split(".")))
    if (version + (0, 0, 0))[:3] > (18, 5, 0):
        raise SystemExit("The IPA requires a newer iOS version than 18.5.")
    if not info.get("FinegramSideload") or info.get("CFBundleDisplayName") != "Finegram":
        raise SystemExit("Finegram app metadata is missing.")
    if f'{root}/{info["CFBundleExecutable"]}' not in files:
        raise SystemExit("The main executable is missing.")
    if any(n.startswith((root + "/PlugIns/", root + "/Watch/")) or
           n.endswith("/embedded.mobileprovision") for n in files):
        raise SystemExit("The sideload build includes an extension or provisioning profile.")
    print(f'{info["CFBundleIdentifier"]} {info["CFBundleShortVersionString"]}, minimum iOS {info["MinimumOSVersion"]}')
