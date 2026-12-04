"""
Build backend/data/tranco_top100k.csv from the pinned Tranco list.

Usage (build step):  python scripts/fetch_tranco.py

backend/reputation.py expects a CSV with a "domain,rank" header.
Tranco serves "rank,domain" with no header, so this script converts it.

The list ID is pinned (ZJ8PG, generated 28 October 2026) so risk scores
stay reproducible between deploys. The raw download is checked against a
known sha256; a mismatch fails the build rather than shipping a different
list. To move to a newer list, change TRANCO_LIST_ID, TRANCO_SHA256 and
LIST_NAME in backend/reputation.py together.

Does nothing if the output file already exists and looks valid.
Exits non-zero on any failure.
"""

import csv
import hashlib
import io
import os
import sys
import urllib.request

TRANCO_LIST_ID = "ZJ8PG"
TOP_N = 100_000
TRANCO_SHA256 = (
    "62056751c8bf08123a7c346346c145ff18cce50f1ce27da8c797929ed3cc2dfe"
)
URL = f"https://tranco-list.eu/download/{TRANCO_LIST_ID}/{TOP_N}"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_PATH = os.path.join(ROOT, "backend", "data", "tranco_top100k.csv")


def existing_is_valid():
    if not os.path.isfile(OUT_PATH):
        return False

    with open(OUT_PATH, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != ["domain", "rank"]:
            return False
        return sum(1 for _ in reader) == TOP_N


def main():
    if existing_is_valid():
        print("Tranco list OK:", OUT_PATH)
        return 0

    print(f"Downloading Tranco list {TRANCO_LIST_ID} (top {TOP_N})...")

    request = urllib.request.Request(
        URL, headers={"User-Agent": "SafeNet-AI-build"}
    )

    with urllib.request.urlopen(request, timeout=120) as response:
        raw = response.read()

    actual = hashlib.sha256(raw).hexdigest()

    if actual != TRANCO_SHA256:
        print(f"ERROR: checksum mismatch (expected {TRANCO_SHA256}, got {actual}).")
        return 1

    rows = []

    for line in csv.reader(io.StringIO(raw.decode("utf-8"))):
        if len(line) != 2:
            continue
        rank, domain = line
        rows.append((domain.strip().lower(), int(rank)))

    if len(rows) != TOP_N:
        print(f"ERROR: expected {TOP_N} rows, got {len(rows)}.")
        return 1

    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    tmp = OUT_PATH + ".tmp"

    with open(tmp, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["domain", "rank"])
        writer.writerows(rows)

    os.replace(tmp, OUT_PATH)
    print(f"Wrote {len(rows)} domains to {OUT_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
