import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime

LOG_PATTERN = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<status>FAILED|SUCCESS)\s+LOGIN\s+"
    r"user=(?P<user>\S+)\s+ip=(?P<ip>\S+)\s*$"
)


@dataclass
class LoginEvent:
    timestamp: datetime
    success: bool
    username: str
    ip: str


def parse_line(line: str) -> LoginEvent | None:
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    try:
        ipaddress.ip_address(match["ip"])
    except ValueError:
        return None

    return LoginEvent(
        timestamp=datetime.strptime(match["ts"], "%Y-%m-%d %H:%M:%S"),
        success=match["status"] == "SUCCESS",
        username=match["user"],
        ip=match["ip"],
    )


def parse_file(path: str) -> list[LoginEvent]:
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            event = parse_line(line)
            if event:
                events.append(event)
    return events