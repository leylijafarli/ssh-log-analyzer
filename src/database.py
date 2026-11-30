import sqlite3
from pathlib import Path

SCHEMA_PATH = Path(__file__).parent.parent / "database" / "schema.sql"


def connect(db_path="loglens.db"):
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def create_tables(conn):
    schema = SCHEMA_PATH.read_text()
    conn.executescript(schema)
    conn.commit()


if __name__ == "__main__":
    conn = connect()
    create_tables(conn)
    print("Tables created.")
    conn.close()