#!/usr/bin/env python3
"""
ssh_bruteforce_detector.py

Steps:
1) Load the log file (default: /var/log/auth.log or the one provided via --log-file)
2) Filter suspicious sshd entries (Failed password / Invalid user / etc.)
3) Extract IP addresses and count attempts
4) Print a summary to the console
"""

import argparse
from collections import Counter
from pathlib import Path
import re
import sys

# --- [1] BASE PATHS ----------------------------------------------------------

# Folder where THIS script is located (01_scripts/)
SCRIPT_DIR = Path(__file__).resolve().parent

# Project folder (02_ssh-bruteforce-detector/)
PROJECT_ROOT = SCRIPT_DIR.parent

# Default log file path
DEFAULT_LOG_PATH = Path("/var/log/auth.log")


# --- [2] PATTERNS WE ARE LOOKING FOR ----------------------------------------

SUSPICIOUS_PATTERNS = (
    "Failed password",
    "Invalid user",
    "Disconnected from authenticating user",
)

# IP format example: "from 167.99.222.52"
IP_PATTERN = re.compile(r"from (\d+\.\d+\.\d+\.\d+)")


# --- [3] COMMAND-LINE ARGUMENTS ---------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Simple SSH brute-force detector"
    )

    parser.add_argument(
        "--log-file",
        type=Path,
        default=DEFAULT_LOG_PATH,
        help=f"Path to auth.log (default: {DEFAULT_LOG_PATH})",
    )

    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="How many top IPs to show (default: 10)",
    )

    return parser.parse_args()


# --- [4] READING THE LOG FILE ------------------------------------------------

def read_log_file(log_path: Path) -> list[str]:
    """
    Read the entire log file and return a list of lines.
    Returns an empty list if the file does not exist or cannot be read.
    """
    if not log_path.exists():
        print(f"[!] Log file not found: {log_path}", file=sys.stderr)
        return []

    try:
        with log_path.open("r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError as e:
        print(f"[!] Could not read log file: {e}", file=sys.stderr)
        return []

    return lines


# --- [5] FILTERING SUSPICIOUS sshd LINES -------------------------------------

def find_suspicious_lines(lines: list[str]) -> list[str]:
    """
    Return only the lines that:
    - come from sshd
    - contain one of the SUSPICIOUS_PATTERNS
    """
    suspicious_lines: list[str] = []

    for line in lines:
        if "sshd" not in line:
            continue

        if any(pattern in line for pattern in SUSPICIOUS_PATTERNS):
            suspicious_lines.append(line)

    return suspicious_lines


# --- [6] COUNT IP ADDRESSES --------------------------------------------------

def count_ips(lines: list[str]) -> Counter:
    """
    Extract IP addresses from suspicious lines and count occurrences.
    """
    ip_counter: Counter = Counter()

    for line in lines:
        match = IP_PATTERN.search(line)
        if not match:
            continue

        ip = match.group(1)
        ip_counter[ip] += 1

    return ip_counter


# --- [7] PRINT SUMMARY -------------------------------------------------------

def print_summary(
        log_path: Path,
        suspicious_lines: list[str],
        ip_counter: Counter,
        top_n: int,
) -> None:
    total_failed = len(suspicious_lines)

    print("\n[+] SSH brute-force detector (simple)")
    print(f"[+] Log file: {log_path}")
    print(f"[+] Total suspicious SSH entries: {total_failed}")
    print(f"[+] Unique IPs with failed logins: {len(ip_counter)}")

    if not ip_counter:
        print("\nNo suspicious SSH logins found for the current filters.\n")
        return

    print(f"\nTop {top_n} IPs:")
    for i, (ip, count) in enumerate(ip_counter.most_common(top_n), start=1):
        print(f"{i:2d}. {ip:15s} -> {count} attempts")

    print()  # trailing newline


def save_results_to_txt(output_path: Path, log_path: Path, suspicious_lines: list[str], ip_counter: Counter, top_n: int) -> None:
    """Save results to a simple TXT log file."""
    lines = []
    lines.append("[+] SSH brute-force detector (simple)")
    lines.append(f"[+] Log file: {log_path}")
    lines.append(f"[+] Total suspicious SSH entries: {len(suspicious_lines)}")
    lines.append(f"[+] Unique IPs with failed logins: {len(ip_counter)}")
    lines.append("")

    if not ip_counter:
        lines.append("No suspicious SSH logins found.")
    else:
        lines.append(f"Top {top_n} IPs:")
        for i, (ip, count) in enumerate(ip_counter.most_common(top_n), start=1):
            lines.append(f"{i}. {ip} -> {count} attempts")

    # Ensure newline at the end
    lines.append("")

    # Write to file
    with output_path.open("w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"[+] Results saved to: {output_path}")


# --- [8] MAIN EXECUTION FLOW -------------------------------------------------

def main() -> None:
    # 1) Parse CLI arguments
    args = parse_args()
    log_path = args.log_file
    top_n = args.top

    # 2) Read log file
    lines = read_log_file(log_path)
    if not lines:
        # Error already printed in read_log_file()
        return

    # 3) Filter suspicious sshd entries
    suspicious_lines = find_suspicious_lines(lines)

    # 4) Count IP addresses
    ip_counter = count_ips(suspicious_lines)

    # 5) Print results
    print_summary(log_path, suspicious_lines, ip_counter, top_n)
    # Save results to txt file
    output_file = PROJECT_ROOT / "02_results" / "results.txt"
    save_results_to_txt(output_file, log_path, suspicious_lines, ip_counter, top_n)


if __name__ == "__main__":
    main()
