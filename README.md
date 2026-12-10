# Python Security Log Analyser
#### Jack Court

A Python-based security log analysis tool that parses authentication logs and detects suspicious login activity.

Built as a cybersecurity portfolio project to develop practical experience with log analysis, security monitoring and Python.

## Features

- Parses authentication log files
- Counts successful and failed logins
- Detects brute-force attacks
- Detects password-spraying attacks
- Detects potential account compromises
- Detects off-hours logins
- Uses sliding time windows for event correlation
- Assigns `MEDIUM`, `HIGH` and `CRITICAL` severity levels
- Handles malformed log entries
- Calculates login failure rates
- Prints reports to the terminal and saves timestamped `.txt` reports
- Supports different input log files

## Detection Methods

### Brute Force

Detects 5 or more failed login attempts from the same IP within 60 seconds.

- 5–9 attempts → `HIGH`
- 10+ attempts → `CRITICAL`

### Password Spraying

Detects 5 or more unique usernames targeted by the same IP within 60 seconds.

- 5–9 accounts → `HIGH`
- 10+ accounts → `CRITICAL`

### Potential Account Compromise

Detects a successful login from an IP that had 5 or more failed login attempts within the previous 5 minutes (300 seconds).

- Triggered → `CRITICAL`

### Off-Hours Login

Detects successful logins occurring between `00:00` and `05:00`.

- Triggered → `MEDIUM`

## Example

Example input:

    2026-09-19 11:02:15 LOGIN_FAILED 192.168.1.200 admin
    2026-09-19 11:02:24 LOGIN_FAILED 192.168.1.200 emily
    2026-09-19 11:02:36 LOGIN_FAILED 192.168.1.200 jack
    2026-09-19 11:02:48 LOGIN_FAILED 192.168.1.200 sarah
    2026-09-19 11:02:59 LOGIN_FAILED 192.168.1.200 tom

This is detected as password spraying because one IP targets five different accounts within 60 seconds.

Example alert:

    [HIGH] PASSWORD SPRAYING DETECTED
    Source IP: 192.168.1.200
    Accounts Targeted: 5
    Accounts: admin, emily, jack, sarah, tom

## How to Run

Set the log file you want to analyse in `analyser.py`:

    logfile_entry = "logs/all_alerts_demo.log"

Run `analyser.py`.

The report will print to the console and a timestamped copy will be saved in the `reports/` directory.

## Project Structure

    python-security-logs-analyser/
    ├── analyser.py
    ├── logs/
    │   ├── auth.log
    │   ├── normal_activity.log
    │   ├── small_brute_force.log
    │   ├── password_spraying.log
    │   ├── large_attack.log
    │   ├── mixed_activity.log
    │   ├── account_compromise.log
    │   └── all_alerts_demo.log
    ├── reports/
    └── README.md

## Technologies

- Python
- Log parsing
- `datetime`
- Dictionaries, lists and sets
- Time-window based detection
- Security monitoring concepts
