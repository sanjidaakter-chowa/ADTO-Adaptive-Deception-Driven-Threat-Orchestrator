from flask import Flask, render_template, jsonify
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
import sqlite3
import json
import socket
import time

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "database" / "adto.db"
FIREWALL_FILE = BASE_DIR / "database" / "firewall_status.json"


def get_db():

    conn = sqlite3.connect(
        f"{DB_PATH.as_uri()}?mode=ro",
        uri=True,
        timeout=10
    )

    conn.row_factory = sqlite3.Row

    return conn


def get_firewall_status():

    try:

        data = json.loads(FIREWALL_FILE.read_text())

        timestamp = datetime.fromisoformat(
            data["timestamp"]
        )

        age = (
            datetime.now(timezone.utc) - timestamp
        ).total_seconds()

        if age > 10:

            data["status"] = "STALE"

        return data

    except (OSError, ValueError, KeyError):

        return {"status": "OFFLINE"}


def check_service(port):

    try:

        with socket.create_connection(
            ("192.168.56.1", port),
            timeout=1
        ):
            return "ONLINE"

    except OSError:

        return "OFFLINE"


def classify_event(eventid):

    if "login.failed" in eventid:
        return "Failed Authentication"

    if "login.success" in eventid:
        return "Simulated SSH Login"

    if "command.input" in eventid:
        return "Shell Command"

    if "probe" in eventid:
        return "Endpoint Probing"

    if "connect" in eventid:
        return "Connection Attempt"

    if "page.access" in eventid:
        return "Page Access"

    return "Other Telemetry"


@app.route("/")
def index():

    return render_template("index.html")


@app.route("/api/dashboard")
def dashboard_data():

    conn = get_db()

    try:

        counts = conn.execute("""
            SELECT
                COUNT(*) AS total_events,
                COUNT(DISTINCT src_ip) AS unique_ips,
                COALESCE(SUM(source = 'ssh'), 0) AS ssh_events,
                COALESCE(SUM(source = 'http'), 0) AS http_events
            FROM events
            WHERE src_ip != '192.168.56.1'
        """).fetchone()

        stats = dict(counts)

        stats["total_blocks"] = conn.execute(
            "SELECT COUNT(*) FROM blocks"
        ).fetchone()[0]

        events = conn.execute("""
            SELECT * FROM events
            WHERE src_ip != '192.168.56.1'
            ORDER BY id DESC
            LIMIT 200
        """).fetchall()

        threats = conn.execute("""
            SELECT e.src_ip, e.risk_score,
                   e.threat_level, e.timestamp
            FROM events e
            JOIN (
                SELECT src_ip, MAX(id) AS latest_id
                FROM events
                WHERE src_ip != '192.168.56.1'
                GROUP BY src_ip
            ) latest ON e.id = latest.latest_id
            ORDER BY e.risk_score DESC
        """).fetchall()

        blocks = conn.execute("""
            SELECT * FROM blocks
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

        categories = conn.execute("""
            SELECT eventid, COUNT(*) AS count
            FROM events
            WHERE src_ip != '192.168.56.1'
            GROUP BY eventid
        """).fetchall()

        timeline = conn.execute("""
            SELECT
                substr(timestamp, 1, 16) AS minute,
                COUNT(*) AS count
            FROM events
            WHERE src_ip != '192.168.56.1'
            GROUP BY minute
            ORDER BY minute DESC
            LIMIT 30
        """).fetchall()

    finally:

        conn.close()

    classification = Counter()

    for row in categories:

        classification[
            classify_event(row["eventid"])
        ] += row["count"]

    firewall = get_firewall_status()

    stats["active_blocks"] = (
        firewall.get("active_blocks")
        if firewall.get("status") == "ONLINE"
        else None
    )

    event_list = []

    for row in events:

        event = dict(row)

        event["category"] = classify_event(
            event["eventid"]
        )

        event_list.append(event)

    return jsonify({
        "stats": stats,
        "events": event_list,
        "threats": [dict(row) for row in threats],
        "history": [dict(row) for row in blocks],
        "firewall": firewall,
        "classification": dict(classification),
        "timeline": [
            dict(row) for row in reversed(timeline)
        ]
    })


@app.route("/api/services")
def service_status():

    return jsonify({
        "ssh_honeypot": check_service(2222),
        "http_honeypot": check_service(8080),
        "webserver": check_service(8000)
    })


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
