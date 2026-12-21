"""Module entry point for `python -m passwords_vault_audit`."""

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
