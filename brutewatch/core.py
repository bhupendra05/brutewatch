"""The detection engine — parse auth.log events and flag attack patterns."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


_RANK = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


@dataclass
class Event:
    raw_ts: str
    kind: str  # "fail" | "invalid" | "accept"
    user: str
    ip: str


@dataclass
class Incident:
    type: str
    severity: Severity
    entity: str
    count: int
    detail: str
    first: str = ""
    last: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class Report:
    incidents: List[Incident] = field(default_factory=list)
    events_parsed: int = 0

    def to_dict(self) -> dict:
        return {"events_parsed": self.events_parsed,
                "incidents": [i.to_dict() for i in self.incidents]}


_TS = r"^(?P<ts>\w{3}\s+\d+\s+\d+:\d+:\d+)"
_IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
_FAIL = re.compile(_TS + r".*Failed password for (?:invalid user )?(?P<user>\S+) from " + _IP)
_INVALID = re.compile(_TS + r".*Invalid user (?P<user>\S+) from " + _IP)
_ACCEPT = re.compile(_TS + r".*Accepted (?:password|publickey) for (?P<user>\S+) from " + _IP)


def parse_lines(lines) -> List[Event]:
    """Extract auth events (failed/invalid/accepted logins) from auth.log lines."""
    events: List[Event] = []
    for line in lines:
        for kind, rx in (("fail", _FAIL), ("invalid", _INVALID), ("accept", _ACCEPT)):
            m = rx.search(line)
            if m:
                events.append(Event(m.group("ts"), kind, m.group("user"), m.group("ip")))
                break
    return events


def detect(events: List[Event], brute: int = 10, spray: int = 5,
           distributed: int = 5, compromise_min_fails: int = 5) -> Report:
    """Run the detections and return a Report."""
    rep = Report(events_parsed=len(events))
    by_ip: Dict[str, List[Event]] = {}
    user_fail_ips: Dict[str, set] = {}

    for e in events:
        by_ip.setdefault(e.ip, []).append(e)
        if e.kind in ("fail", "invalid"):
            user_fail_ips.setdefault(e.user, set()).add(e.ip)

    for ip, evs in by_ip.items():
        fails = [e for e in evs if e.kind in ("fail", "invalid")]
        accepts = [e for e in evs if e.kind == "accept"]
        users = {e.user for e in fails}
        ts = [e.raw_ts for e in evs]

        # credential compromise: success that follows a run of failures
        if accepts and len(fails) >= compromise_min_fails:
            first_accept = min(i for i, e in enumerate(evs) if e.kind == "accept")
            fails_before = sum(1 for e in evs[:first_accept] if e.kind in ("fail", "invalid"))
            if fails_before >= compromise_min_fails:
                user = evs[first_accept].user
                rep.incidents.append(Incident(
                    "credential_compromise", Severity.CRITICAL, ip, len(fails),
                    f"{fails_before} failed attempts then SUCCESSFUL login as '{user}' "
                    f"from {ip} — likely compromised.", ts[0], ts[-1]))

        if len(fails) >= brute:
            sev = Severity.HIGH if accepts else Severity.MEDIUM
            rep.incidents.append(Incident(
                "brute_force", sev, ip, len(fails),
                f"{len(fails)} failed logins from {ip} across {len(users)} user(s).",
                ts[0], ts[-1]))

        if len(users) >= spray:
            rep.incidents.append(Incident(
                "user_enumeration", Severity.HIGH, ip, len(users),
                f"{ip} tried {len(users)} distinct usernames — password spraying / "
                "user enumeration.", ts[0], ts[-1]))

    for user, ips in user_fail_ips.items():
        if len(ips) >= distributed:
            rep.incidents.append(Incident(
                "distributed_bruteforce", Severity.HIGH, user, len(ips),
                f"User '{user}' targeted by {len(ips)} distinct IPs — distributed brute force."))

    rep.incidents.sort(key=lambda i: -_RANK[i.severity])
    return rep


def worst_severity(rep: Report) -> Optional[Severity]:
    if not rep.incidents:
        return None
    return max((i.severity for i in rep.incidents), key=lambda s: _RANK[s])
