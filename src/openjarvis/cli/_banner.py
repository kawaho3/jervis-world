"""Jervis World startup banner."""

from __future__ import annotations


def print_banner(quiet: bool = False) -> None:
    """Print the startup banner unless quiet mode is enabled."""
    if quiet:
        return

    from rich.console import Console

    console = Console()
    console.print("Jervis World", style="bold bright_blue")
    console.print("Personal AI, On Personal Devices", style="cyan")
    console.print()
