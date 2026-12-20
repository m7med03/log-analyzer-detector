import json
from dataclasses import asdict
from pathlib import Path

from detector import run_all_rules
from parser import parse_file


def save_alerts(alerts: list, output_path: str = "alerts.json") -> None:
    data = [
        {
            **asdict(a),
            "first_seen": a.first_seen.isoformat(),
            "last_seen": a.last_seen.isoformat(),
        }
        for a in alerts
    ]
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    log_file = "sample auth.log" if Path("sample auth.log").exists() else "sample_auth.log"
    events = parse_file(log_file)
    alerts = run_all_rules(events)
    save_alerts(alerts, "alerts.json")

    print(f"Total parsed events: {len(events)}")
    print(f"Total alerts: {len(alerts)}\n")

    for alert in alerts:
        print(
            f"[{alert.severity}] ({alert.rule}) IP={alert.ip} | "
            f"{alert.details} | {alert.first_seen} -> {alert.last_seen}"
        )