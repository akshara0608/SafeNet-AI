"""
Make sure ml/model/safenet_model_v2.pkl is the real model, not a Git LFS
pointer (GitHub zip downloads and some CI checkouts omit LFS content).

Usage (build step):  python scripts/fetch_model.py
Environment:
    MODEL_URL   direct download URL of safenet_model_v2.pkl
                (e.g. a GitHub release asset). Required only when the
                file in the checkout is a pointer or missing.

The download is verified against the sha256 recorded in the LFS pointer
(or EXPECTED_SHA256 if the pointer is already gone). Exits non-zero on
any failure so a bad build never ships.
"""

import hashlib
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(ROOT, "ml", "model", "safenet_model_v2.pkl")
POINTER_MAGIC = b"version https://git-lfs.github.com/spec/v1"
MIN_REAL_SIZE = 1_000_000


def read_pointer_oid(path):
    with open(path, "rb") as f:
        head = f.read(512)

    if not head.startswith(POINTER_MAGIC):
        return None

    for line in head.decode("utf-8", "replace").splitlines():
        if line.startswith("oid sha256:"):
            return line.split(":", 1)[1].strip()

    return ""


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    expected = os.environ.get("EXPECTED_SHA256", "")
    exists = os.path.isfile(MODEL_PATH)
    pointer_oid = read_pointer_oid(MODEL_PATH) if exists else None

    if exists and pointer_oid is None and os.path.getsize(MODEL_PATH) > MIN_REAL_SIZE:
        print("Model OK:", MODEL_PATH)
        return 0

    expected = pointer_oid or expected
    url = os.environ.get("MODEL_URL", "")

    if not url:
        print("ERROR: model is missing or a Git LFS pointer and MODEL_URL is not set.")
        print("Run `git lfs pull`, or set MODEL_URL to a direct download link.")
        return 1

    if not url.lower().startswith("https://"):
        print("ERROR: MODEL_URL must be https.")
        return 1

    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    tmp = MODEL_PATH + ".download"
    print("Downloading model...")

    with urllib.request.urlopen(url, timeout=120) as response, open(tmp, "wb") as out:
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)

    actual = sha256_of(tmp)

    if expected and actual != expected:
        os.remove(tmp)
        print(f"ERROR: checksum mismatch (expected {expected}, got {actual}).")
        return 1

    if not expected:
        print("WARNING: no checksum available; set EXPECTED_SHA256 to verify.")

    os.replace(tmp, MODEL_PATH)
    print("Model downloaded:", MODEL_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
