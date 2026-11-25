
import csv
import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "cowrie.json"
REPORT_DIR = BASE_DIR / "reports"

REPORT_DIR.mkdir(parents=True, exist_ok=True)


def parse_time(value):
    """Convert Cowrie's UTC timestamp into a datetime."""
    if not value:
        return None

    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except (ValueError, TypeError):
        return None


def load_events():
    """Read newline-delimited JSON without losing valid events."""
    events = []
    invalid_lines = 0

    with LOG_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            try:
                event = json.loads(line)
                if isinstance(event, dict):
                    events.append(event)
                else:
                    invalid_lines += 1
            except json.JSONDecodeError:
                invalid_lines += 1

    events.sort(
        key=lambda e: e.get("timestamp", "")
    )

    print(f"[+] Loaded {len(events)} events")
    print(f"[+] Invalid lines skipped: {invalid_lines}")

    return events


def classify_command(command):
    """Classify behavior using simple, explainable rules."""
    command = command.strip().lower()

    if not command:
        return "Empty Input"

    first = command.split()[0]

    if first in {"whoami", "id", "uname", "hostname", "ps"}:
        return "System Discovery"

    if first in {"ls", "pwd", "cd", "find", "cat", "dir"}:
        return "Filesystem Exploration"

    if first in {"wget", "curl", "ftp", "tftp"}:
        return "Download or Network Tool"

    if first in {"chmod", "chown", "sudo", "su"}:
        return "Privilege or Permission Activity"

    if first in {"exit", "logout"}:
        return "Session Termination"

    if first in {"sh", "bash", "python", "python3", "perl"}:
        return "Interpreter Execution"

    return "Other Command"


def reconstruct_sessions(events):
    """Group events by Cowrie's unique session identifier."""
    sessions = {}
    commands = []
    username_attempts = []

    event_counts = Counter()
    source_ips = set()
    command_categories = Counter()

    for event in events:
        eventid = event.get("eventid", "unknown")
        session_id = event.get("session")
        src_ip = event.get("src_ip", "")
        timestamp = event.get("timestamp", "")

        event_counts[eventid] += 1

        if src_ip:
            source_ips.add(src_ip)

        if not session_id:
            continue

        if session_id not in sessions:
            sessions[session_id] = {
                "session_id": session_id,
                "src_ip": src_ip,
                "start_time": "",
                "end_time": "",
                "login_attempts": 0,
                "successful_logins": 0,
                "failed_logins": 0,
                "command_count": 0,
                "commands": [],
                "timeline": []
            }

        session = sessions[session_id]

        if not session["src_ip"]:
            session["src_ip"] = src_ip

        session["timeline"].append({
            "timestamp": timestamp,
            "eventid": eventid
        })

        if eventid == "cowrie.session.connect":
            session["start_time"] = timestamp

        elif eventid == "cowrie.session.closed":
            session["end_time"] = timestamp

        elif eventid in {
            "cowrie.login.success",
            "cowrie.login.failed"
        }:
            username = str(event.get("username", ""))
            success = eventid == "cowrie.login.success"

            session["login_attempts"] += 1

            if success:
                session["successful_logins"] += 1
            else:
                session["failed_logins"] += 1

            username_attempts.append({
                "timestamp": timestamp,
                "session_id": session_id,
                "src_ip": src_ip,
                "username": username,
                "outcome": (
                    "SIMULATED_SUCCESS"
                    if success else "FAILED"
                )
            })

        elif eventid == "cowrie.command.input":
            command = str(event.get("input", ""))
            category = classify_command(command)

            # Count only nonempty command inputs.
            if command.strip():
                session["command_count"] += 1
                session["commands"].append(command)
                command_categories[category] += 1

                commands.append({
                    "timestamp": timestamp,
                    "session_id": session_id,
                    "src_ip": src_ip,
                    "command": command,
                    "category": category
                })

    return {
        "sessions": sessions,
        "commands": commands,
        "username_attempts": username_attempts,
        "event_counts": event_counts,
        "source_ips": source_ips,
        "command_categories": command_categories
    }


def session_duration(session):
    """Calculate duration only for sessions with both timestamps."""
    start = parse_time(session["start_time"])
    end = parse_time(session["end_time"])

    if start is None or end is None:
        return None

    seconds = (end - start).total_seconds()
    return round(seconds, 2) if seconds >= 0 else None


def export_csv(filename, fieldnames, rows):
    path = REPORT_DIR / filename

    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file, fieldnames=fieldnames, extrasaction="ignore"
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"[+] Saved: {path}")


def generate_reports(events, analysis):
    sessions = analysis["sessions"]
    commands = analysis["commands"]
    logins = analysis["username_attempts"]
    event_counts = analysis["event_counts"]

    session_rows = []

    for session in sessions.values():
        session_rows.append({
            "session_id": session["session_id"],
            "src_ip": session["src_ip"],
            "start_time": session["start_time"],
            "end_time": session["end_time"],
            "duration_seconds": session_duration(session),
            "login_attempts": session["login_attempts"],
            "successful_logins": session["successful_logins"],
            "failed_logins": session["failed_logins"],
            "command_count": session["command_count"]
        })

    username_counts = Counter(
        login["username"]
        for login in logins
        if login["username"]
    )

    username_rows = [
        {"username": name, "attempts": count}
        for name, count in username_counts.most_common()
    ]

    command_counts = Counter(
        item["command"] for item in commands
    )

    summary = {
        "total_events": len(events),
        "unique_source_ips": len(analysis["source_ips"]),
        "source_ips": sorted(analysis["source_ips"]),
        "total_sessions": event_counts["cowrie.session.connect"],
        "session_ids_observed": len(sessions),
        "closed_sessions": event_counts["cowrie.session.closed"],
        "failed_logins": event_counts["cowrie.login.failed"],
        "simulated_successful_logins":
            event_counts["cowrie.login.success"],
        "commands_recorded": len(commands),
        "top_usernames": username_counts.most_common(10),
        "top_commands": command_counts.most_common(10),
        "event_types": dict(event_counts),
        "command_categories": dict(
            analysis["command_categories"]
        )
    }

    (REPORT_DIR / "ssh_summary.json").write_text(
        json.dumps(summary, indent=4),
        encoding="utf-8"
    )

    export_csv(
        "ssh_sessions.csv",
        [
            "session_id", "src_ip", "start_time", "end_time",
            "duration_seconds", "login_attempts",
            "successful_logins", "failed_logins", "command_count"
        ],
        session_rows
    )

    export_csv(
        "ssh_commands.csv",
        [
            "timestamp", "session_id", "src_ip",
            "command", "category"
        ],
        commands
    )

    export_csv(
        "ssh_usernames.csv",
        ["username", "attempts"],
        username_rows
    )

    print("\n========== SSH HONEYPOT ANALYSIS ==========")
    print(f"Total events: {summary['total_events']}")
    print(f"Unique source IPs: {summary['unique_source_ips']}")
    print(f"SSH connections: {summary['total_sessions']}")
    print(f"Closed sessions: {summary['closed_sessions']}")
    print(f"Failed logins: {summary['failed_logins']}")
    print(
        "Simulated successful logins: "
        f"{summary['simulated_successful_logins']}"
    )
    print(f"Commands recorded: {summary['commands_recorded']}")

    print("\nTop attempted usernames:")
    for name, count in username_counts.most_common(10):
        print(f"  {name}: {count}")

    print("\nCommand behavior categories:")
    for name, count in analysis["command_categories"].most_common():
        print(f"  {name}: {count}")

    print("\n[+] Analysis completed")


def main():
    if not LOG_FILE.exists():
        print(f"[ERROR] Log file not found: {LOG_FILE}")
        return

    events = load_events()
    analysis = reconstruct_sessions(events)
    generate_reports(events, analysis)


if __name__ == "__main__":
    main()

