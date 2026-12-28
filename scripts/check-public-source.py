"""Check local documentation links and the public source inventory offline."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
errors = []


def check_links(path):
    text = path.read_text(encoding="utf-8-sig")
    for match in re.finditer(r"\]\(([^)\s]+)\)", text):
        link = urlsplit(match[1])
        if link.scheme or link.netloc or not link.path:
            continue
        target = (path.parent / unquote(link.path)).resolve()
        if not target.is_relative_to(ROOT) or not target.exists():
            errors.append(f"{path.name} has an unresolved link to {link.path}")


def check_inventory(path):
    items = json.loads(path.read_text(encoding="utf-8"))["files"]
    if isinstance(items, list):
        items = {row["path"]: row for row in items}
    for name, entry in items.items():
        target = (ROOT / name).resolve()
        if not target.is_relative_to(ROOT) or not target.is_file():
            errors.append(f"Missing inventory entry {name}")
            continue
        data = target.read_bytes()
        if len(data) != entry["bytes"] or sha256(data).hexdigest() != entry["sha256"]:
            errors.append(f"Inventory differs for {name}")


def main():
    for doc in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs/STATUS.md"):
        check_links(ROOT / doc)
    for inventory in ("FILE_MANIFEST.json", "PACKAGE_MANIFEST.json"):
        path = ROOT / inventory
        if path.exists():
            check_inventory(path)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Public documentation links and any recorded file hashes agree.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
