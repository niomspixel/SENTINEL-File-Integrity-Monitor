

from pathlib import Path

from baseline import calculate_hash
from security import load_baseline, SecurityError

from rich.console import Console
from rich.table import Table

BASE_DIR = Path(__file__).resolve().parent
PROTECTED_DIR = BASE_DIR / "protected"

console = Console()


def verify_integrity():

    try:
        baseline = load_baseline()

    except SecurityError as error:
        console.print(
            f"SECURITY ALERT: {error}",
            style="bold red",
            markup=False
        )
        console.print(
            "[yellow]Operation aborted safely.[/yellow]"
        )
        return -1

    current_files = {}

    try:
        for path in PROTECTED_DIR.rglob("*"):

            if path.is_file() and not path.is_symlink():

                relative_path = path.relative_to(
                    PROTECTED_DIR
                ).as_posix()

                current_files[relative_path] = (
                    calculate_hash(path)
                )

    except OSError as error:
        console.print(
            f"SECURITY ALERT: File access error: {error}",
            style="bold red",
            markup=False
        )
        console.print(
            "[yellow]Integrity scan incomplete.[/yellow]"
        )
        return -1

    table = Table(title="SENTINEL - Integrity Scan")

    table.add_column("File")
    table.add_column("Status")

    violations = 0

    for filename, original_hash in baseline.items():

        if filename not in current_files:
            table.add_row(filename, "[red]DELETED[/red]")
            violations += 1

        elif current_files[filename] != original_hash:
            table.add_row(filename, "[red]MODIFIED[/red]")
            violations += 1

        else:
            table.add_row(filename, "[green]VERIFIED[/green]")

    for filename in current_files:

        if filename not in baseline:
            table.add_row(filename, "[yellow]NEW FILE[/yellow]")
            violations += 1

    console.print(table)

    if violations == 0:
        console.print(
            "[bold green]SYSTEM INTEGRITY VERIFIED[/bold green]"
        )

    else:
        console.print(
            f"[bold red]SECURITY ALERT: {violations} violation(s)[/bold red]"
        )

    return violations


if __name__ == "__main__":

    result = verify_integrity()

    if result == -1:
        raise SystemExit(1)
