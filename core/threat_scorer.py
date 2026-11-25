import time
from collections import defaultdict


class ThreatScorer:

    WARNING_THRESHOLD = 30
    HIGH_THRESHOLD = 60
    BLOCK_THRESHOLD = 100

    DECAY_INTERVAL = 60
    DECAY_AMOUNT = 5

    WEIGHTS = {
        "cowrie.session.connect": 5,
        "cowrie.login.failed": 15,
        "cowrie.login.success": 20,
        "cowrie.command.input": 10,
        "http.page.access": 5,
        "http.probe": 10,
        "http.login.failed": 15
    }

    def __init__(self):

        self.threats = defaultdict(
            lambda: {
                "score": 0,
                "last_update": time.monotonic(),
                "events": 0
            }
        )

    def calculate_points(self, event):

        eventid = event.get("eventid", "")
        username = event.get("username", "").lower()
        command = event.get("command", "").strip().lower()

        points = self.WEIGHTS.get(eventid, 0)

        if eventid in {
            "cowrie.login.failed",
            "cowrie.login.success",
            "http.login.failed"
        }:

            if username in {"root", "admin"}:
                points += 25

        if eventid == "cowrie.command.input":

            if command in {"", "exit", "logout"}:
                return 0

            suspicious = [
                "wget ",
                "curl ",
                "/bin/bash",
                "chmod +x",
                "/dev/tcp/"
            ]

            if any(item in command for item in suspicious):
                points = 50

        return points

    def apply_decay(self, ip):

        record = self.threats[ip]

        now = time.monotonic()

        elapsed = now - record["last_update"]

        intervals = int(elapsed // self.DECAY_INTERVAL)

        if intervals > 0:

            record["score"] = max(
                0,
                record["score"] -
                intervals * self.DECAY_AMOUNT
            )

            record["last_update"] += (
                intervals * self.DECAY_INTERVAL
            )

    def get_level(self, score):

        if score >= self.BLOCK_THRESHOLD:
            return "CRITICAL"

        elif score >= self.HIGH_THRESHOLD:
            return "HIGH"

        elif score >= self.WARNING_THRESHOLD:
            return "MEDIUM"

        return "LOW"

    def process_event(self, event):

        ip = event["src_ip"]

        self.apply_decay(ip)

        points = self.calculate_points(event)

        record = self.threats[ip]

        record["score"] += points
        record["events"] += 1

        score = record["score"]

        return {
            **event,
            "points": points,
            "risk_score": score,
            "threat_level": self.get_level(score),
            "total_events": record["events"],
            "block_required": score >= self.BLOCK_THRESHOLD
        }
