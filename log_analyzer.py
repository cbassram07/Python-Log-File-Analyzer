#!/usr/bin/env python3
#Sebastian Ramirez / Feruary 12, 2026
"""
Python Log Analyzer
-------------------
Created an entry-level command-line tool that analyzes authentication logs.

Features:
- Reads CSV log files
- Counts total events and failed logins
- Summarizes failed logins by IP address and username
- Flags suspicious IP addresses based on a configurable threshold
- Optionally exports the report to a JSON file

Expected CSV columns:
timestamp,username,ip,event,status
"""

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


REQUIRED_COLUMNS = {"timestamp", "username", "ip", "event", "status"}


def read_logs(filename):
    """
    Read a CSV log file and return each row as a dictionary.
    """
    path = Path(filename)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {filename}")

    rows = []

    with path.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)

        if reader.fieldnames is None:
            raise ValueError("The CSV file is empty or missing headers.")

        missing_columns = REQUIRED_COLUMNS - set(reader.fieldnames)
        if missing_columns:
            raise ValueError(f"Missing required columns: {', '.join(missing_columns)}")

        for row in reader:
            rows.append(row)

    return rows


def analyze_logs(rows):
    """
    Analyze log rows and return summary statistics.
    """
    total_events = len(rows)

    failed_logins = [
        row for row in rows
        if row["event"].strip().lower() == "login"
        and row["status"].strip().upper() == "FAIL"
    ]

    failed_by_ip = Counter(row["ip"].strip() for row in failed_logins)
    failed_by_user = Counter(row["username"].strip() for row in failed_logins)

    return {
        "total_events": total_events,
        "failed_logins": len(failed_logins),
        "failed_by_ip": dict(failed_by_ip),
        "failed_by_user": dict(failed_by_user),
    }


def find_suspicious_ips(failed_by_ip, threshold):
    """
    Return IP addresses with failed login counts greater than or equal to the threshold.
    """
    suspicious = {
        ip: count
        for ip, count in failed_by_ip.items()
        if count >= threshold
    }

    return suspicious


def print_report(report, threshold):
    """
    Print a readable report to the terminal.
    """
    print("\n=== Python Log Analysis Report ===")
    print(f"Total events: {report['total_events']}")
    print(f"Failed logins: {report['failed_logins']}")

    print("\nTop failing IP addresses:")
    if report["failed_by_ip"]:
        for ip, count in Counter(report["failed_by_ip"]).most_common(5):
            print(f"  {ip}: {count}")
    else:
        print("  None")

    print("\nTop failing usernames:")
    if report["failed_by_user"]:
        for username, count in Counter(report["failed_by_user"]).most_common(5):
            print(f"  {username}: {count}")
    else:
        print("  None")

    print(f"\nSuspicious IPs (threshold >= {threshold} failed logins):")
    if report["suspicious_ips"]:
        for ip, count in Counter(report["suspicious_ips"]).most_common():
            print(f"  {ip}: {count}")
    else:
        print("  None detected")


def export_json(report, output_file):
    """
    Export the report to a JSON file.
    """
    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print(f"\nReport exported to: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze authentication logs and flag suspicious failed login activity."
    )

    parser.add_argument(
        "--file",
        default="auth_log.csv",
        help="Path to the CSV log file. Default: auth_log.csv"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=3,
        help="Number of failed logins required to flag an IP as suspicious. Default: 3"
    )

    parser.add_argument(
        "--output",
        help="Optional JSON output file, example: report.json"
    )

    args = parser.parse_args()

    try:
        rows = read_logs(args.file)
        report = analyze_logs(rows)
        report["suspicious_ips"] = find_suspicious_ips(
            report["failed_by_ip"],
            args.threshold
        )

        print_report(report, args.threshold)

        if args.output:
            export_json(report, args.output)

    except (FileNotFoundError, ValueError) as error:
        print(f"Error: {error}")


if __name__ == "__main__":
    main()
