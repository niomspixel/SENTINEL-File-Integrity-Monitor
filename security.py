
import json
import re
from pathlib import Path, PurePosixPath

BASE_DIR = Path(__file__).resolve().parent
BASELINE_FILE = BASE_DIR / "baseline.json"
PROTECTED_DIR = BASE_DIR / "protected"


class SecurityError(Exception):
    pass


def load_baseline():

    if not PROTECTED_DIR.is_dir():
        raise SecurityError(
            "Protected directory is missing."
        )

    if not BASELINE_FILE.is_file():
        raise SecurityError(
            "Baseline file is missing."
        )

    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as file:
            baseline = json.load(file)

    except (ValueError, OSError) as error:
        raise SecurityError(
            f"Invalid or unreadable baseline: {error}"
        ) from error

    if not isinstance(baseline, dict):
        raise SecurityError(
            "Invalid baseline structure."
        )

    for filename, fingerprint in baseline.items():

        path = PurePosixPath(filename)

        if (
            not filename
            or path.is_absolute()
            or ".." in path.parts
            or "\\" in filename
            or ":" in filename
            or filename != path.as_posix()
            or filename == "."
        ):
            raise SecurityError(
                f"Invalid baseline path: {filename}"
            )

        if not isinstance(fingerprint, str):
            raise SecurityError(
                f"Invalid fingerprint type: {filename}"
            )

        if not re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint):
            raise SecurityError(
                f"Invalid SHA-256 fingerprint: {filename}"
            )

    return {
        filename: fingerprint.lower()
        for filename, fingerprint in baseline.items()
    }


if __name__ == "__main__":

    try:
        baseline = load_baseline()

        print("[SAFE] Baseline validation successful.")
        print(f"[SAFE] Trusted files: {len(baseline)}")

    except SecurityError as error:
        print(f"[ALERT] {error}")
        print("[!] Operation aborted safely.")
        raise SystemExit(1)
