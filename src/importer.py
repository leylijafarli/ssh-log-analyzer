
import hashlib
from datetime import datetime, timezone
from pathlib import Path

from src.parser import parse_line

CHUNK_SIZE = 1024 * 1024
BATCH_SIZE = 1000


def file_fingerprint(path):
    sha256 = hashlib.sha256()

    with Path(path).open("rb") as file:
        while chunk := file.read(CHUNK_SIZE):
            sha256.update(chunk)

    return sha256.hexdigest()


def import_file(conn, path, year):
    path = Path(path)
    file_hash = file_fingerprint(path)

    existing = conn.execute(
        "SELECT id FROM log_sources WHERE file_hash = ?",
        (file_hash,)
    ).fetchone()

    if existing:
        return {
            "status": "duplicate",
            "imported": 0,
            "ignored": 0
        }

    imported = 0
    ignored = 0
    batch = []

    with conn:
        cursor = conn.execute(
            """INSERT INTO log_sources
               (filename, imported_at, file_hash)
               VALUES (?, ?, ?)""",
            (
                path.name,
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
                file_hash
            )
        )

        source_id = cursor.lastrowid

        with path.open(encoding="utf-8", errors="replace") as file:
            for line_number, line in enumerate(file, start=1):
                event = parse_line(line, line_number, year)

                if event is None:
                    ignored += 1
                    continue

                batch.append((
                    source_id,
                    event["timestamp"],
                    event["event_type"],
                    event["username"],
                    event["source_ip"],
                    event["line_number"]
                ))

                if len(batch) >= BATCH_SIZE:
                    conn.executemany(
                        """INSERT INTO auth_events
                           (source_id, timestamp, event_type, username,
                            source_ip, line_number)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        batch
                    )

                    imported += len(batch)
                    batch.clear()

            if batch:
                conn.executemany(
                    """INSERT INTO auth_events
                       (source_id, timestamp, event_type, username,
                        source_ip, line_number)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    batch
                )

                imported += len(batch)

    return {
        "status": "imported",
        "imported": imported,
        "ignored": ignored
    }
