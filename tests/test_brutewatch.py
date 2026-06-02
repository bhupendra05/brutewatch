"""Tests for brutewatch detections."""
from brutewatch import detect, parse_lines
from brutewatch.core import Severity


def _line(ts, msg):
    return f"{ts} server sshd[1010]: {msg}"


# brute force: 12 failures from one IP
BRUTE = [_line("Jun  2 08:00:%02d" % i, "Failed password for root from 203.0.113.66 port 5%03d ssh2" % i)
         for i in range(12)]
# spray: one IP, 6 distinct users
SPRAY = [_line("Jun  2 08:10:%02d" % i, f"Failed password for invalid user {u} from 192.0.2.50 port 6000 ssh2")
         for i, u in enumerate(["alice", "bob", "carol", "dave", "eve", "frank"])]
# compromise: 6 fails then a success, same IP
COMPROMISE = [_line("Jun  2 08:20:%02d" % i, "Failed password for admin from 198.51.100.23 port 7000 ssh2")
              for i in range(6)] + [_line("Jun  2 08:20:30", "Accepted password for admin from 198.51.100.23 port 7000 ssh2")]

SAMPLE = "\n".join(BRUTE + SPRAY + COMPROMISE)


def test_parses_events():
    assert len(parse_lines(SAMPLE.splitlines())) == 25


def test_detects_brute_force():
    rep = detect(parse_lines(BRUTE))
    assert any(i.type == "brute_force" and i.entity == "203.0.113.66" for i in rep.incidents)


def test_detects_spray():
    rep = detect(parse_lines(SPRAY))
    assert any(i.type == "user_enumeration" and i.entity == "192.0.2.50" for i in rep.incidents)


def test_detects_compromise_critical():
    rep = detect(parse_lines(COMPROMISE))
    comp = [i for i in rep.incidents if i.type == "credential_compromise"]
    assert comp and comp[0].severity is Severity.CRITICAL
    assert comp[0].entity == "198.51.100.23"


def test_distributed():
    lines = [_line("Jun  2 09:00:0%d" % i, f"Failed password for root from 10.0.0.{i} port 22 ssh2")
             for i in range(6)]
    rep = detect(parse_lines(lines))
    assert any(i.type == "distributed_bruteforce" and i.entity == "root" for i in rep.incidents)


def test_clean_log_no_incidents():
    rep = detect(parse_lines([_line("Jun  2 10:00:00", "Accepted password for deploy from 10.0.0.2 port 22 ssh2")]))
    assert rep.incidents == []
