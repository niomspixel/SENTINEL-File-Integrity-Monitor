
import time
import json
import logging
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from baseline import calculate_hash
from verify import verify_integrity

BASE_DIR = Path(__file__).resolve().parent
PROTECTED_DIR = BASE_DIR / "protected"
BASELINE_FILE = BASE_DIR / "baseline.json"
LOG_FILE = BASE_DIR / "security.log"

# Configure security logging
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

# Load the original trusted fingerprints
baseline = {}


def alert(level, message):
    print(f"[{level}] {message}", flush=True)

    if level == "ALERT":
        logging.warning(message)
    else:
        logging.info(message)


class SentinelHandler(FileSystemEventHandler):

    def __init__(self):
        super().__init__()
        self.last_state = {}

    def verify_file(self, file_path):
        path = Path(file_path)

        relative_path = path.relative_to(
            PROTECTED_DIR
        ).as_posix()

        try:
            if not path.exists():
                state = ("DELETED", None)

            elif path.is_symlink() or not path.is_file():
                return

            else:
                current_hash = calculate_hash(path)
                original_hash = baseline.get(relative_path)

                if original_hash is None:
                    state = ("NEW FILE", current_hash)

                elif current_hash != original_hash:
                    state = ("MODIFIED", current_hash)

                else:
                    state = ("VERIFIED", current_hash)

        except OSError as error:
            alert("ALERT", f"Cannot inspect {relative_path}: {error}")
            return

        # Suppress repeated identical notifications
        if self.last_state.get(relative_path) == state:
            return

        self.last_state[relative_path] = state

        status = state[0]

        if status == "MODIFIED":
            alert("ALERT", f"Integrity violation: {relative_path}")

        elif status == "NEW FILE":
            alert("ALERT", f"New file detected: {relative_path}")

        elif status == "DELETED":
            alert("ALERT", f"File deleted: {relative_path}")

        else:
            alert("SAFE", f"Integrity verified: {relative_path}")

    def on_created(self, event):
        if not event.is_directory:
            self.verify_file(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.verify_file(event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.verify_file(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.verify_file(event.src_path)
            self.verify_file(event.dest_path)

from security import load_baseline, SecurityError

if __name__ == "__main__":

    try:
        baseline = load_baseline()

    except SecurityError as error:
        alert("ALERT", str(error))
        print("[!] Monitoring aborted safely.")
        raise SystemExit(1)

    print("\n[+] Performing startup integrity scan...")

    result = verify_integrity()

    if result == -1:
        alert("ALERT", "Startup integrity scan failed.")
        print("[!] Monitoring aborted safely.")
        raise SystemExit(1)

    if result > 0:
        alert(
            "ALERT",
            f"Startup scan detected {result} violation(s)."
        )

    handler = SentinelHandler()
    observer = Observer()
  

    observer.schedule(
        handler,
        str(PROTECTED_DIR),
        recursive=True
    )

    observer.start()

    print("=" * 50)
    print(" SENTINEL - File Integrity Monitor V1.0")
    print("=" * 50)
    print(f"Baseline files: {len(baseline)}")
    print("Status: ACTIVE")
    print("SHA-256 verification: ENABLED")
    print("Security logging: ENABLED")
    print("Press Ctrl+C to stop.")
    print("=" * 50)

    try:
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nSENTINEL stopped.")

    finally:
        observer.stop()
        observer.join()
