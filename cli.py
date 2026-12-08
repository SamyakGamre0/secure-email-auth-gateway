"""Command-line utility for analyzing raw email files with SPF, DKIM, and DMARC."""

import argparse
import json
from pathlib import Path
import sys

from src.analyzer import analyze_email


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyze an RFC 5322 email file for SPF, DKIM, and DMARC authentication."
    )
    parser.add_argument(
        "--file",
        "-f",
        required=True,
        type=Path,
        help="Path to the raw .eml file to analyze.",
    )
    parser.add_argument(
        "--dmarc-mode",
        choices=("strict_enforcement", "monitoring"),
        default="strict_enforcement",
        help="DMARC policy mode to simulate from keys/dns_records.json (default: strict_enforcement).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output raw JSON result instead of formatted report.",
    )
    return parser.parse_args()


def print_report(file_path: Path, result: dict) -> None:
    headers = result["headers"]
    spf = result["spf"]
    dkim = result["dkim"]
    dmarc = result["dmarc"]

    divider = "=" * 72
    print(divider)
    print(f"Email Authentication Analysis: {file_path}")
    print(divider)
    print(f"From    : {headers['from']}")
    print(f"To      : {headers['to']}")
    print(f"Subject : {headers['subject']}")
    print(f"Date    : {headers['date']}")
    print("-" * 72)
    print(f"SPF     : {spf['status']} | IP: {spf['ip'] or 'N/A'} | Domain: {spf['domain'] or 'N/A'}")
    print(f"          Reason: {spf['reason']}")
    print(
        f"DKIM    : {dkim['status']} | Selector: {dkim['selector'] or 'N/A'} "
        f"| Domain: {dkim['domain'] or 'N/A'} | Signature Valid: {dkim['signature_valid']}"
    )
    print(
        f"DMARC   : {dmarc['status']} | Policy: p={dmarc['policy_applied']} "
        f"| Align(SPF={dmarc['alignment_spf']}, DKIM={dmarc['alignment_dkim']})"
    )
    print("-" * 72)
    print(f"FINAL VERDICT: {dmarc['final_verdict']}")
    print(divider)


def main() -> int:
    args = parse_args()
    target = args.file
    if not target.exists() or not target.is_file():
        print(f"Error: Email file not found: {target}", file=sys.stderr)
        return 1

    raw_email = target.read_bytes().decode("utf-8", errors="replace")
    result = analyze_email(raw_email, dmarc_mode=args.dmarc_mode)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_report(target, result)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

