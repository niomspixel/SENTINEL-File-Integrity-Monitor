
import hashlib
import json
from pathlib import Path

# Locating project directory
BASE_DIR = Path(__file__).resolve().parent

# Directory we want to protect
PROTECTED_DIR = BASE_DIR / "protected"

# Location of our baseline
BASELINE_FILE = BASE_DIR / "baseline.json"


def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def create_baseline():
    if BASELINE_FILE.exists():
        print("[!] Baseline already exists.")
        print("[!] Refusing to overwrite it.")
        return

    if not PROTECTED_DIR.is_dir():
        print("[!] Protected directory not found.")
        return

    baseline = {}

    for file_path in PROTECTED_DIR.rglob("*"):

        if file_path.is_file() and not file_path.is_symlink():

            relative_path = file_path.relative_to(
                PROTECTED_DIR
            ).as_posix()

            fingerprint = calculate_hash(file_path)

            baseline[relative_path] = fingerprint

            print(f"[+] Scanned: {relative_path}")

    with open(BASELINE_FILE, "x") as file:
        json.dump(baseline, file, indent=4)

    print("\n[+] Baseline created successfully.")
    print(f"[+] Total files recorded: {len(baseline)}")


if __name__ == "__main__":
    create_baseline()
