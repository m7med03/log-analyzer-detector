# Log Analyzer & Suspicious Activity Detector

A modular Python CLI tool for parsing authentication logs and detecting suspicious login patterns with sliding-window analysis, severity-based alerting, and JSON report export.

## Project Structure

* `parser.py` — Regex-based log ingestion, timestamp normalization, and IP/event validation.
* `detector.py` — Rule-based detection engine (`brute_force`, `username_spraying`, `success_after_failures`) with severity levels (`CRITICAL`, `HIGH`, `MEDIUM`).
* `main.py` — Orchestrator that runs parsing and detection, prints alert summaries, and exports `alerts.json`.
* `sample_auth.log` — Sample authentication log dataset used for validation.

## Detection Rules

* **Brute Force (`brute_force`)**: Flags repeated failed login attempts from a single IP within a configured time window.
* **Username Spraying (`username_spraying`)**: Flags attempts targeting multiple distinct usernames from the same source IP within a window.
* **Success After Failures (`success_after_failures`)**: Flags a successful authentication following prior failed attempts from the same source IP.

## Usage

```bash
python main.py

```

Outputs a console summary of parsed events and triggered alerts, and writes structured results to `alerts.json`.

## Sample Output

```text
Total parsed events: 10
Total alerts: 3

[CRITICAL] (success_after_failures) IP=185.220.101.4 | successful login as 'admin' after 5 failed attempts | 2026-12-08 01:10:02 -> 2026-12-08 01:10:20
[MEDIUM] (brute_force) IP=185.220.101.4 | 5 failed logins within 60s | 2026-12-08 01:10:02 -> 2026-12-08 01:10:15
[MEDIUM] (username_spraying) IP=185.220.101.4 | tried 3 different usernames: admin, root, test | 2026-12-08 01:10:02 -> 2026-12-08 01:10:15

```

## Notes

* Tested with Python 3.12 on `sample_auth.log`.
* Intended for defensive log review, SOC lab practice, and portfolio demonstration.
