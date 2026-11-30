import hashlib
from datetime import datetime, timezone
from pathlib import Path

from src.parser import parse_line


def file_fingerprint(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def import_file(conn, path, year):
    path = Path(path)
    file_hash = file_fingerprint(path)

    existing = conn.execute(
        "SELECT id FROM log_sources WHERE file_hash = ?", (file_hash,)
    ).fetchone()
    if existing:
        return {"status": "duplicate", "imported": 0, "ignored": 0}

    events = []
    ignored = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line_number, line in enumerate(f, start=1):
            event = parse_line(line, line_number, year)
            if event is None:
                ignored += 1
            else:
                events.append(event)

    with conn:
        cursor = conn.execute(
            "INSERT INTO log_sources (filename, imported_at, file_hash) VALUES (?, ?, ?)",
            (path.name, datetime.now(timezone.utc).isoformat(timespec="seconds"), file_hash),
        )
        source_id = cursor.lastrowid

        conn.executemany(
            """INSERT INTO auth_events
               (source_id, timestamp, event_type, username, source_ip, line_number)
               VALUES (?, ?, ?, ?, ?, ?)""",
            [
                (source_id, e["timestamp"], e["event_type"],
                 e["username"], e["source_ip"], e["line_number"])
                for e in events
            ],
        )

    return {"status": "imported", "imported": len(events), "ignored": ignored}