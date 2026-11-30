import sys

from src.database import connect, create_tables
from src.importer import import_file


def main():
    if len(sys.argv) != 4 or sys.argv[1] != "import":
        print("Usage: python main.py import <logfile> <year>")
        return

    conn = connect()
    create_tables(conn)
    result = import_file(conn, sys.argv[2], int(sys.argv[3]))
    conn.close()

    if result["status"] == "duplicate":
        print("This file was already imported. Nothing changed.")
    else:
        print(f"Imported {result['imported']} events ({result['ignored']} lines ignored).")


if __name__ == "__main__":
    main()