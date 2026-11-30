import sys

from src.database import connect, create_tables
from src.importer import import_file


def main():
    if len(sys.argv) != 4 or sys.argv[1] != "import":
        print("Usage: python main.py import <logfile> <year>")
        return 1

    year_text = sys.argv[3]

    try:
        year = int(year_text)
        if not 1 <= year <= 9999:
            raise ValueError
    except ValueError:
        print("Error: year must be a valid year (1–9999).")
        return 1

    conn = None

    try:
        conn = connect()
        create_tables(conn)
        result = import_file(conn, sys.argv[2], year)

    except FileNotFoundError:
        print(f"Error: file not found: {sys.argv[2]}")
        return 1
    except (PermissionError, IsADirectoryError):
        print(f"Error: cannot read file: {sys.argv[2]}")
        return 1
    except OSError as error:
        print(f"Error: could not access file: {error}")
        return 1
    finally:
        if conn is not None:
            conn.close()

    if result["status"] == "duplicate":
        print("This file was already imported. Nothing changed.")
    else:
        print(
            f"Imported {result['imported']} events "
            f"({result['ignored']} lines ignored)."
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
