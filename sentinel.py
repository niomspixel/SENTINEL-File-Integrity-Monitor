
import sys
import json
import re
import subprocess
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt
from rich.text import Text

BASE_DIR = Path(__file__).resolve().parent
BASELINE_FILE = BASE_DIR / "baseline.json"
LOG_FILE = BASE_DIR / "security.log"

console = Console()


def display_banner():
    console.clear()

    banner = Text(
        "S E N T I N E L\n",
        style="bold red",
        justify="center"
    )

    banner.append(
        "FILE INTEGRITY & SURVEILLANCE SYSTEM",
        style="white"
    )

    console.print(
        Panel(banner, border_style="red")
    )

    status = Table(show_header=False, expand=True)

    status.add_column("Component", style="cyan")
    status.add_column("Status")

    status.add_row("Version", "1.0.0")
    status.add_row("Algorithm", "[green]SHA-256[/green]")

    baseline_status = (
        "[green]AVAILABLE[/green]"
        if BASELINE_FILE.is_file()
        else "[red]MISSING[/red]"
    )

    status.add_row("Baseline", baseline_status)
    status.add_row("Monitoring", "[yellow]STANDBY[/yellow]")

    console.print(status)


def display_menu():
    console.print("\n[bold red]01[/bold red] Run integrity scan")
    console.print("[bold red]02[/bold red] Start real-time surveillance")
    console.print("[bold red]03[/bold red] View security logs")
    console.print("[bold red]04[/bold red] Exit SENTINEL")


def run_script(filename):
    script = BASE_DIR / filename

    if not BASELINE_FILE.is_file():
        console.print("[red]Error: Baseline is missing.[/red]")
        return

    if not (BASE_DIR / "protected").is_dir():
        console.print("[red]Error: Protected directory is missing.[/red]")
        return

    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as file:
            baseline = json.load(file)

        if not isinstance(baseline, dict):
            raise ValueError("Invalid baseline structure")

        for filename, fingerprint in baseline.items():
            if not isinstance(fingerprint, str):
                raise ValueError("Invalid fingerprint type")

            if not re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint):
                raise ValueError("Invalid SHA-256 fingerprint")

    except (ValueError, OSError) as error:
        console.print(
            "[bold red]SECURITY ALERT: Invalid or unreadable baseline.[/bold red]"
        )
        console.print(f"Reason: {error}", markup=False)
        console.print("[yellow]Operation aborted safely.[/yellow]")
        return

    try:
        result = subprocess.run(
            [sys.executable, str(script)],
            cwd=BASE_DIR
        )

        if result.returncode != 0:
            console.print(
                "[red]Process ended with an error.[/red]"
            )

    except KeyboardInterrupt:
        console.print(
            "\n[yellow]Returning to command centre.[/yellow]"
        )

    except OSError as error:
        console.print(f"Execution error: {error}", markup=False)


def view_logs():
    if not LOG_FILE.exists():
        console.print("[yellow]No security logs found.[/yellow]")
        return

    try:
        with open(LOG_FILE, "r", encoding="utf-8",
                  errors="replace") as file:
            entries = file.readlines()[-20:]

        console.print(
            Panel(
                "RECENT SECURITY EVENTS",
                border_style="cyan"
            )
        )

        for entry in entries:
            if "WARNING" in entry:
                console.print(
                    entry.strip(),
                    style="red",
                    markup=False
                )
            else:
                console.print(
                    entry.strip(),
                    style="green",
                    markup=False
                )

    except OSError as error:
        console.print(f"Log access error: {error}", markup=False)


def main():
    while True:
        display_banner()
        display_menu()

        choice = Prompt.ask(
            "\n[bold cyan]SENTINEL >[/bold cyan]",
            choices=["1", "2", "3", "4"],
            show_choices=False
        )

        if choice == "1":
            run_script("verify.py")

        elif choice == "2":
            run_script("monitor.py")

        elif choice == "3":
            view_logs()

        elif choice == "4":
            console.print(
                "\n[bold red]SENTINEL shutting down.[/bold red]"
            )
            break

        input("\nPress Enter to return to menu...")


if __name__ == "__main__":
    main()
