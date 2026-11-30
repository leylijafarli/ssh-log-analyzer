from src.parser import parse_line


def test_failed_login_with_ipv6():
    line = (
        "Oct  5 03:00:30 server sshd[1]: "
        "Failed password for root from 2001:db8::1 port 22 ssh2"
    )

    result = parse_line(line, 1, 2026)

    assert result is not None
    assert result["event_type"] == "failed"
    assert result["username"] == "root"
    assert result["source_ip"] == "2001:db8::1"


def test_accepted_login_with_ipv6():
    line = (
        "Oct  5 03:00:30 server sshd[1]: "
        "Accepted publickey for ley from 2001:db8:85a3::8a2e:370:7334 port 22 ssh2"
    )

    result = parse_line(line, 2, 2026)

    assert result is not None
    assert result["event_type"] == "accepted"
    assert result["username"] == "ley"
    assert result["source_ip"] == "2001:db8:85a3::8a2e:370:7334"


def test_invalid_ip_is_ignored():
    line = (
        "Oct  5 03:00:30 server sshd[1]: "
        "Failed password for root from not-an-ip port 22 ssh2"
    )

    assert parse_line(line, 3, 2026) is None
