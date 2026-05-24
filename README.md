# Python Log Analyzer

A command-line Python project that analyzes authentication logs, summarizes failed login activity, and flags suspicious IP addresses based on a configurable threshold.

## Features

- Reads authentication logs from a CSV file
- Counts total events and failed login attempts
- Summarizes failed logins by IP address and username
- Flags suspicious IPs based on repeated failed login attempts
- Supports command-line arguments
- Optionally exports results to JSON

## Expected CSV Format

```csv
timestamp,username,ip,event,status
2026-02-09 09:01:12,seb,192.168.1.10,login,FAIL
```

## How to Run

```bash
python3 log_analyzer.py --file auth_log.csv
```

Run with a custom suspicious activity threshold:

```bash
python3 log_analyzer.py --file auth_log.csv --threshold 4
```

Export the report to JSON:

```bash
python3 log_analyzer.py --file auth_log.csv --threshold 4 --output report.json
```

## Resume Description

Built a Python command-line log analysis tool to parse authentication logs, summarize failed-login activity by IP address and username, and flag suspicious behavior using configurable thresholds.
