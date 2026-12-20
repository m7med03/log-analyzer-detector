from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from parser import LoginEvent


@dataclass
class Alert:
    rule: str
    severity: str
    ip: str
    details: str
    first_seen: datetime
    last_seen: datetime


def _failed_by_ip(events: list[LoginEvent]) -> dict[str, list[LoginEvent]]:
    groups = defaultdict(list)
    for e in events:
        if not e.success:
            groups[e.ip].append(e)
    for fails in groups.values():
        fails.sort(key=lambda e: e.timestamp)
    return groups


def detect_brute_force(
    events: list[LoginEvent],
    max_failures: int = 5,
    window: timedelta = timedelta(seconds=60),
) -> list[Alert]:
    alerts = []
    for ip, fails in _failed_by_ip(events).items():
        start = 0
        best_count, best_start, best_end = 0, 0, 0

        for end in range(len(fails)):
            while fails[end].timestamp - fails[start].timestamp > window:
                start += 1
            count = end - start + 1
            if count > best_count:
                best_count, best_start, best_end = count, start, end

        if best_count >= max_failures:
            severity = "HIGH" if best_count >= max_failures * 2 else "MEDIUM"
            alerts.append(Alert(
                rule="brute_force",
                severity=severity,
                ip=ip,
                details=f"{best_count} failed logins within {int(window.total_seconds())}s",
                first_seen=fails[best_start].timestamp,
                last_seen=fails[best_end].timestamp,
            ))
    return alerts


def detect_username_spraying(
    events: list[LoginEvent], min_users: int = 3
) -> list[Alert]:
    alerts = []
    for ip, fails in _failed_by_ip(events).items():
        users = sorted({e.username for e in fails})
        if len(users) >= min_users:
            alerts.append(Alert(
                rule="username_spraying",
                severity="MEDIUM",
                ip=ip,
                details=f"tried {len(users)} different usernames: {', '.join(users)}",
                first_seen=fails[0].timestamp,
                last_seen=fails[-1].timestamp,
            ))
    return alerts


def detect_success_after_failures(
    events: list[LoginEvent],
    min_failures: int = 3,
    window: timedelta = timedelta(minutes=5),
) -> list[Alert]:
    alerts = []
    fails_by_ip = _failed_by_ip(events)

    for e in events:
        if not e.success:
            continue
        recent = [
            f for f in fails_by_ip.get(e.ip, [])
            if e.timestamp - window <= f.timestamp < e.timestamp
        ]
        if len(recent) >= min_failures:
            alerts.append(Alert(
                rule="success_after_failures",
                severity="CRITICAL",
                ip=e.ip,
                details=(
                    f"successful login as '{e.username}' after "
                    f"{len(recent)} failed attempts"
                ),
                first_seen=min(f.timestamp for f in recent),
                last_seen=e.timestamp,
            ))
    return alerts


def run_all_rules(events: list[LoginEvent]) -> list[Alert]:
    alerts = (
        detect_brute_force(events)
        + detect_username_spraying(events)
        + detect_success_after_failures(events)
    )
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    return sorted(alerts, key=lambda a: order[a.severity])