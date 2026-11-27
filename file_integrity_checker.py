
import hashlib
import json
import time
import os
from pathlib import Path
from datetime import datetime

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn
from rich.prompt import Prompt
from rich.align import Align
from rich import box

console = Console()

BASELINE_FILE = Path("baseline_hashes.json")
CHUNK_SIZE = 65536


# ---------- COLORS & UI ----------

GREEN = "bright_green"
CYAN = "bright_cyan"
RED = "bright_red"
DIM = "grey50"


def clear():
    console.clear()


def banner():
    logo = Text()
    logo.append("  ███████╗██╗██╗     ███████╗\n", style="bold bright_green")
    logo.append("  ██╔════╝██║██║     ██╔════╝\n", style="bold bright_green")
    logo.append("  █████╗  ██║██║     █████╗  \n", style="bold bright_green")
    logo.append("  ██╔══╝  ██║██║     ██╔══╝  \n", style="bold bright_green")
    logo.append("  ██║     ██║███████╗███████╗\n", style="bold bright_green")
    logo.append("  ╚═╝     ╚═╝╚══════╝╚══════╝", style="bold bright_green")

    subtitle = Text(
        "\nF I L E   I N T E G R I T Y   M O N I T O R",
        style="bold bright_cyan"
    )

    console.print(
        Panel(
            Align.center(Text.assemble(logo, subtitle)),
            border_style=GREEN,
            box=box.DOUBLE,
            padding=(1, 2),
            title="[bold green]SECURITY OPERATIONS CENTER[/]",
            subtitle="[dim]SHA-256 • FILE MONITORING • THREAT DETECTION[/]"
        )
    )


def system_status():
    baseline = load_baseline()

    table = Table(
        box=box.SIMPLE,
        show_header=False,
        expand=True,
        padding=(0, 1)
    )

    table.add_column("Property", style=CYAN)
    table.add_column("Value", style=GREEN)

    table.add_row("SYSTEM STATUS", "[bold green]ONLINE[/]")
    table.add_row("HASH ENGINE", "SHA-256")
    table.add_row("REGISTERED FILES", str(len(baseline)))
    table.add_row("BASELINE DATABASE", str(BASELINE_FILE))
    table.add_row("TIMESTAMP", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    console.print(Panel(table, title="[cyan]SYSTEM INFORMATION[/]",
                        border_style=CYAN))


def loading(message):
    with Progress(
        SpinnerColumn(style=GREEN),
        TextColumn("[bold bright_green]{task.description}"),
        BarColumn(complete_style=GREEN, finished_style=CYAN),
        console=console,
        transient=True
    ) as progress:

        task = progress.add_task(message, total=100)

        for _ in range(100):
            time.sleep(0.012)
            progress.advance(task)


# ---------- HASH ENGINE ----------

def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            chunk = file.read(CHUNK_SIZE)

            if not chunk:
                break

            sha256.update(chunk)

    return sha256.hexdigest()


def load_baseline():
    if not BASELINE_FILE.exists():
        return {}

    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as file:
            data = json.load(file)
            return data if isinstance(data, dict) else {}

    except (json.JSONDecodeError, OSError):
        console.print("[bold red]ERROR: Baseline database cannot be read.[/]")
        return {}


def save_baseline(data):
    with open(BASELINE_FILE, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


def get_file():
    console.print(
        Panel(
            "[bright_cyan]Enter the target file path[/]\n"
            "[dim]Example: /home/nithin/FileIntegrityChecker/sample.txt[/]",
            border_style=CYAN
        )
    )

    raw = Prompt.ask("[bold bright_green]TARGET FILE[/]").strip()
    path = Path(raw.strip('"').strip("'")).expanduser()

    if not path.is_file():
        console.print("\n[bold red]✖ TARGET NOT FOUND[/]")
        return None

    return path.resolve()


# ---------- OPERATIONS ----------

def register_file():
    console.print("\n[bold cyan]>>> FILE REGISTRATION PROTOCOL[/]\n")

    path = get_file()

    if path is None:
        return

    try:
        loading("Generating SHA-256 fingerprint...")
        file_hash = calculate_sha256(path)

        baseline = load_baseline()
        baseline[str(path)] = file_hash
        save_baseline(baseline)

        console.print(
            Panel(
                f"[bold bright_green]✔ FILE SUCCESSFULLY REGISTERED[/]\n\n"
                f"[cyan]TARGET:[/] {path}\n\n"
                f"[cyan]SHA-256:[/]\n[bright_green]{file_hash}[/]",
                title="[bold green]REGISTRATION COMPLETE[/]",
                border_style=GREEN
            )
        )

    except (OSError, ValueError) as error:
        console.print(f"[bold red]ERROR: {error}[/]")


def verify_file():
    console.print("\n[bold cyan]>>> INTEGRITY VERIFICATION PROTOCOL[/]\n")

    path = get_file()

    if path is None:
        return

    baseline = load_baseline()
    saved_hash = baseline.get(str(path))

    if not saved_hash:
        console.print(
            Panel(
                "[bold yellow]NO BASELINE FOUND[/]\n"
                "Register this file before verification.",
                border_style="yellow"
            )
        )
        return

    try:
        loading("Scanning target and comparing fingerprints...")

        current_hash = calculate_sha256(path)

        table = Table(
            title="HASH COMPARISON",
            box=box.ROUNDED,
            border_style=CYAN,
            expand=True
        )

        table.add_column("HASH TYPE", style=CYAN)
        table.add_column("SHA-256 VALUE", style="white")

        table.add_row("ORIGINAL", saved_hash)
        table.add_row("CURRENT", current_hash)

        console.print(table)

        if saved_hash == current_hash:
            console.print(
                Panel(
                    Align.center(
                        Text(
                            "✔ FILE INTEGRITY VERIFIED\n"
                            "NO MODIFICATIONS DETECTED",
                            style="bold bright_green"
                        )
                    ),
                    border_style=GREEN,
                    title="[green]SECURITY STATUS: SAFE[/]"
                )
            )

        else:
            console.print(
                Panel(
                    Align.center(
                        Text(
                            "⚠ MODIFICATION DETECTED!\n"
                            "FILE DOES NOT MATCH BASELINE",
                            style="bold bright_red"
                        )
                    ),
                    border_style=RED,
                    title="[bold red]SECURITY ALERT[/]"
                )
            )

    except (OSError, ValueError) as error:
        console.print(f"[bold red]ERROR: {error}[/]")


def show_registered_files():
    baseline = load_baseline()

    table = Table(
        title="REGISTERED FILE DATABASE",
        box=box.ROUNDED,
        border_style=CYAN,
        expand=True
    )

    table.add_column("ID", style=GREEN, justify="center")
    table.add_column("FILE PATH", style="white")
    table.add_column("HASH", style=CYAN)

    for index, (path, file_hash) in enumerate(baseline.items(), 1):
        table.add_row(
            str(index),
            path,
            file_hash[:20] + "..."
        )

    if not baseline:
        console.print("[yellow]No files registered yet.[/]")
    else:
        console.print(table)


# ---------- MAIN INTERFACE ----------

def main():
    while True:
        clear()
        banner()
        system_status()

        menu = Table(
            title="[bold bright_green]COMMAND CENTER[/]",
            box=box.DOUBLE,
            border_style=GREEN,
            expand=True
        )

        menu.add_column("OPTION", style="bright_green", justify="center")
        menu.add_column("OPERATION", style="bright_cyan")
        menu.add_column("DESCRIPTION", style="white")

        menu.add_row("01", "REGISTER FILE", "Create SHA-256 baseline")
        menu.add_row("02", "VERIFY INTEGRITY", "Detect file modifications")
        menu.add_row("03", "FILE DATABASE", "View registered files")
        menu.add_row("04", "EXIT SYSTEM", "Terminate application")

        console.print(menu)

        choice = Prompt.ask(
            "\n[bold bright_green]ROOT@FIM ~ COMMAND[/]",
            choices=["1", "2", "3", "4"],
            show_choices=False
        )

        clear()
        banner()

        if choice == "1":
            register_file()

        elif choice == "2":
            verify_file()

        elif choice == "3":
            show_registered_files()

        elif choice == "4":
            console.print(
                Panel(
                    Align.center(
                        "[bold bright_green]SECURE SESSION TERMINATED[/]\n"
                        "[cyan]Thank you for using FIM Security Monitor.[/]"
                    ),
                    border_style=GREEN
                )
            )
            break

        Prompt.ask("\n[dim]Press ENTER to return to command center[/]",
                   default="")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[bold red]Session interrupted.[/]")
