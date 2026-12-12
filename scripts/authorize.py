"""Run once to grant Gmail access and save the local OAuth token."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.gmail_client import get_own_address, get_service  # noqa: E402


if __name__ == "__main__":
    service = get_service()
    print("Gmail authorization complete.")
    print("Authorized account:", get_own_address(service))
