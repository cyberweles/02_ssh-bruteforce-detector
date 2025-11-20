#!/usr/bin/env python3
"""
convert_azure_log.py

Steps:
1) Load raw Azure auth.log output (returned as a single JSON-like line)
2) Remove surrounding quotes if present
3) Replace "\n" with real newlines
4) Save clean version to a new file
"""

import argparse
from pathlib import Path
import sys

# --- [1] BASE PATHS ----------------------------------------------------------

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent

DEFAULT_INPUT = PROJECT_ROOT / "00_logs" / "auth_azure.log"
DEFAULT_OUTPUT = PROJECT_ROOT / "00_logs" / "auth_azure_clean.log"


# --- [2] COMMAND-LINE ARGUMENTS ---------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Convert Azure auth.log output into clean multi-line format"
    )

    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_INPUT,
        help=f"Path to raw Azure log (default: {DEFAULT_INPUT})",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Where to save clean log (default: {DEFAULT_OUTPUT})",
    )

    return parser.parse_args()


# --- [3] READ RAW FILE -------------------------------------------------------

def read_raw_log(path: Path) -> str:
    if not path.exists():
        print(f"[!] Input file not found: {path}", file=sys.stderr)
        return ""

    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        print(f"[!] Could not read file: {e}", file=sys.stderr)
        return ""


# --- [4] CLEANING ------------------------------------------------------------

def clean_azure_log(raw: str) -> str:
    """
    Azure returns the whole auth.log as one long string with escaped \n.
    Example: "line1\nline2\nline3"
    """
    # If wrapped in quotes, remove them
    if raw.startswith('"') and raw.endswith('"'):
        raw = raw[1:-1]

    # Replace literal "\n" with real newline chars
    cleaned = raw.replace("\\n", "\n")

    return cleaned


# --- [5] SAVE ----------------------------------------------------------------

def save_clean_log(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    print(f"[+] Clean log saved to: {path}")


# --- [6] MAIN FLOW -----------------------------------------------------------

def main() -> None:
    args = parse_args()

    raw = read_raw_log(args.input)
    if not raw:
        return

    cleaned = clean_azure_log(raw)
    save_clean_log(args.output, cleaned)


if __name__ == "__main__":
    main()
