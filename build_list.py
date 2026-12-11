"""Build a domain and IPv4 routing list from a single tachyon-lists revision."""

import hashlib
import ipaddress
import json
import re
import sys
import time
from http.client import HTTPException
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent
REPO = "Dushnilin/tachyon-lists"
OUTPUT = ROOT / "vpn-rf-balanced.txt"
LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", re.I | re.ASCII)


def fetch(url):
    request = Request(url, headers={"User-Agent": "vpn-rf-balanced/1.0"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=30) as response:
                return response.read().decode("utf-8-sig")
        except (OSError, HTTPException) as exc:
            if attempt == 2:
                raise ValueError(f"{url}: {exc}") from exc
            time.sleep(2**attempt)


def entries(text):
    for number, line in enumerate(text.splitlines(), 1):
        value = line.strip()
        if value and not value.startswith("#"):
            yield number, value


def load_source(base, files, kind):
    path = files[kind]
    if kind == "subnets" and path is None:
        return []
    if not isinstance(path, str) or not re.fullmatch(rf"release/{kind}/[\w-]+\.lst", path):
        raise ValueError(f"Invalid {kind} path: {path!r}")
    rows = list(entries(fetch(f"{base}/{path}")))
    if not rows:
        raise ValueError(f"Empty source: {path}")
    return rows


def build():
    categories = [value for _, value in entries((ROOT / "categories.txt").read_text("utf-8-sig"))]
    if len(categories) != 23 or len(set(categories)) != 23:
        raise ValueError("Expected 23 distinct category IDs")
    revision = json.loads(fetch(f"https://api.github.com/repos/{REPO}/commits/main"))["sha"]
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Invalid source revision")
    base = f"https://raw.githubusercontent.com/{REPO}/{revision}"
    catalog = json.loads(fetch(f"{base}/release/catalog.json"))
    sources = {item["id"]: item["files"] for item in catalog["lists"]}
    domains, ipv4 = set(), set()
    skipped = 0
    for category in categories:
        files = sources[category]
        for number, value in load_source(base, files, "domains"):
            if (len(value) > 253 or not all(LABEL.fullmatch(s) for s in value.split("."))
                    or re.fullmatch(r"[0-9.]+", value)):
                raise ValueError(f"{files['domains']}:{number}: invalid domain {value!r}")
            domains.add(value.lower())
        for number, value in load_source(base, files, "subnets"):
            try:
                network = ipaddress.ip_network(value)
            except ValueError as exc:
                raise ValueError(f"{files['subnets']}:{number}: {exc}") from exc
            if network.version == 4:
                ipv4.add(network)
            else:
                skipped += 1

    size = len(domains) + len(ipv4)
    if not domains or not ipv4:
        raise ValueError("Expected both domains and IPv4 rules")
    if OUTPUT.exists():
        previous = len(OUTPUT.read_bytes().splitlines())
        if size < previous * 0.75:
            raise ValueError(f"Rule count dropped from {previous} to {size}; refusing to replace list")

    rules = sorted(domains) + [str(net) for net in sorted(ipv4)]
    data = ("\n".join(rules) + "\n").encode("ascii")
    temp = None
    try:
        with NamedTemporaryFile(dir=OUTPUT.parent, delete=False) as stream:
            temp = Path(stream.name)
            stream.write(data)
        temp.replace(OUTPUT)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    print(f"Source: {revision}; categories: {len(categories)}; domains: {len(domains)}; "
          f"IPv4: {len(ipv4)}; skipped IPv6 entries: {skipped}; rules: {size}; bytes: {len(data)}")
    print(f"SHA-256: {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    try:
        build()
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Build failed: {error}")
