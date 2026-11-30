
import ipaddress
import re
from datetime import datetime

FAILED = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\S+)"
)
ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from (\S+)"
)
INVALID = re.compile(r"Invalid user (\S+) from (\S+)")

TIME_PATTERN = re.compile(
    r"^(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})"
)

EVENT_PATTERNS = [
    (FAILED, "failed"),
    (ACCEPTED, "accepted"),
    (INVALID, "invalid_user"),
]


def parse_line(line, line_number, year):
    time_match = TIME_PATTERN.match(line)
    if time_match is None:
        return None

    month, day, clock = time_match.groups()

    try:
        moment = datetime.strptime(
            f"{month} {day} {clock} {year}",
            "%b %d %H:%M:%S %Y",
        )
    except ValueError:
        return None

    timestamp = moment.strftime("%Y-%m-%d %H:%M:%S")

    for pattern, event_type in EVENT_PATTERNS:
        match = pattern.search(line)
        if match:
            username, ip = match.groups()

            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError:
                return None

            return {
                "timestamp": timestamp,
                "event_type": event_type,
                "username": username,
                "source_ip": ip,
                "line_number": line_number,
            }

    return None


if __name__ == "__main__":
    print(parse_line(
        "Oct  5 03:00:30 server sshd[1]: "
        "Failed password for root from 192.0.2.99 port 22 ssh2",
        1,
        2026,
    ))
    print(parse_line("some random nonsense", 2, 2026))
