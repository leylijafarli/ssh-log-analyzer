# SSH Log Analyzer (LogLens)

LogLens is a Python-based SSH authentication log analyzer that identifies suspicious login activity, detects potential brute-force attacks, and stores parsed authentication events in SQLite. It also supports generating CSV security reports.

## Features

- **Log Parsing:** Extracts failed logins, successful logins, and invalid-user attempts from SSH authentication logs.
- **IPv4 and IPv6 Support:** Recognizes both IPv4 and IPv6 source addresses.
- **Brute-Force Detection:** Identifies repeated login attempts within configurable time windows.
- **Severity Ranking:** Classifies suspicious IP addresses as medium, high, or critical severity.
- **Login Correlation:** Identifies successful logins occurring after failed attempts.
- **SQLite Storage:** Imports authentication events into a relational database.
- **Duplicate Detection:** Uses SHA-256 file fingerprints to prevent importing the same log file more than once.
- **CSV Reporting:** Exports analysis results to `security_report.csv`.

## Project Structure

```text
ssh-log-analyzer/
├── data/
│   └── sample_auth.log
├── database/
│   └── schema.sql
├── src/
│   ├── __init__.py
│   ├── database.py
│   ├── importer.py
│   └── parser.py
├── tests/
├── loglens.py
├── main.py
└── README.md
```

## Requirements

- Python 3.10 or newer
- SQLite3 (included with most Python installations)

Install the testing dependency:

```bash
python -m pip install pytest
```

## Usage

LogLens currently supports two workflows.

### 1. Original CSV-based analyzer

Run the original analyzer by providing an SSH authentication log:

```bash
python loglens.py data/sample_auth.log
```

This workflow analyzes the log, displays a security summary in the terminal, and exports the results to `security_report.csv`.

### 2. SQLite import workflow

Import an SSH authentication log into the SQLite database:

```bash
python main.py import data/sample_auth.log 2026
```

The command accepts:
- `import`: The operation to perform.
- `data/sample_auth.log`: Path to the authentication log.
- `2026`: Year used to interpret timestamps that do not contain a year.

The database is created automatically as `loglens.db` in the current working directory if it does not already exist.

The database schema is loaded from `database/schema.sql`.

**Duplicate imports:** LogLens calculates a SHA-256 fingerprint for each file. If the same file has already been imported, it skips the import to prevent duplicate records.

## Testing

Run the test suite with:

```bash
python -m pytest -v
```

## Technologies

- Python
- Regular Expressions
- SQLite
- SQL
- SHA-256
- Pytest
- CSV

## Project Goals

LogLens was developed to explore authentication log analysis, security event detection, Python application design, and relational database integration.
