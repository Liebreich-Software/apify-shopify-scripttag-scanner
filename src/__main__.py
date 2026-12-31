"""Module entrypoint for `python3 -m src`."""

from __future__ import annotations

from .main import cli_entry

if __name__ == "__main__":
    raise SystemExit(cli_entry())
