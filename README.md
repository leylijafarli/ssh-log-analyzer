# LogLens

**LogLens** is a Python-based SSH authentication log analyzer designed to identify suspicious login activity, detect potential brute-force attacks, and organize authentication events for further analysis.

The project combines log parsing, IP address validation, security analysis, CSV reporting, and SQLite database storage.

## Features

- **SSH log parsing:** Extracts authentication events from Linux SSH authentication logs.
- **IPv4 and IPv6 support:** Validates source IP addresses using Python's `ipaddress` module.
- **Authentication monitoring:** Identifies failed password attempts, successful logins, and invalid usernames.
- **Brute-force detection:** Analyzes repeated failed authentication attempts to identify suspicious activity.
- **Security classification:** Assigns severity levels to suspicious activity.
- **CSV reporting:** Generates structured security reports for further analysis.
- **SQLite storage:** Stores imported authentication events in a relational database.
- **Duplicate import prevention:** Uses SHA-256 file fingerprints to identify previously imported log files.
- **Batch processing:** Inserts events into SQLite in batches of 1,000 to reduce memory consumption when processing large logs.
- **Automated testing:** Includes tests for parsing and application functionality.

## Technologies

- Python
- SQLite
- SQL
- Regular Expressions
- `ipaddress`
- `hashlib`
- `pytest`
- Git

## Project Structure

```text
LogLens/
│
├── data/
│   ├── sample_auth.log
│   └── ipv6_test.log
│
├── database/
│   └── schema.sql
│
├── reports/
│
├── src/
│   ├── __init__.py
│   ├── database.py
│   ├── importer.py
│   └── parser.py
│
├── tests/
│   ├── test_longlens.py
│   └── test_parser.py
│
├── loglens.py
├── main.py
├── .gitignore
└── README.md
```

## Getting Started

### Requirements

- Python 3.10 or later
- SQLite3
- pytest (for running tests)

### Installation

Clone the repository:

```bash
git clone https://github.com/leylijafarli/ssh-log-analyzer.git
cd ssh-log-analyzer
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it:

**macOS / Linux**

```bash
source .venv/bin/activate
```

**Windows**

```bash
.venv\Scripts\activate
```

Install the testing dependency:

```bash
python -m pip install pytest
```

## Usage

LogLens currently supports two workflows.

### 1. Log Analysis and CSV Reporting

Run the original analyzer:

```bash
python loglens.py data/sample_auth.log
```

The analyzer processes the authentication log, identifies suspicious activity, displays a summary, and generates a CSV security report.

### 2. SQLite Import Workflow

Import an authentication log into the SQLite database:

```bash
python main.py import data/sample_auth.log 2026
```

The command accepts:

- A path to the authentication log file.
- The year associated with the log timestamps.

During import, LogLens:

1. Calculates the file's SHA-256 fingerprint.
2. Checks whether the file has already been imported.
3. Reads the log file line by line.
4. Extracts and validates authentication events.
5. Collects valid events in batches of 1,000.
6. Inserts each batch into SQLite using `executemany()`.
7. Commits the import as a single transaction.

If the same file is imported again, LogLens detects the duplicate and skips it.

The SQLite database, `loglens.db`, is created in the current working directory. Its tables are defined in `database/schema.sql`.

## Database Design

The SQLite database currently uses two main tables:

- **log_sources:** Stores information about imported log files, including their filenames, import timestamps, and SHA-256 fingerprints.
- **auth_events:** Stores parsed authentication events associated with their original log source.

Each authentication event includes:

- Timestamp
- Event type
- Username
- Source IP address
- Original log line number
- Source file reference

The relationship between the tables allows authentication events to be traced back to their original log files.

## Testing

Run the automated test suite:

```bash
python -m pytest -v
```

The tests cover log parsing and application functionality.

