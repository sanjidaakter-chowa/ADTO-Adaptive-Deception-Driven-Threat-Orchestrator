from flask import Flask, request, render_template
from datetime import datetime, timezone
from threading import Lock
import json
import os

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16384

LOG_FILE = "/app/logs/http_honeypot.json"

os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

log_lock = Lock()


def log_event(eventid, **details):

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "sensor": "adto-http",
        "eventid": eventid,
        "protocol": "http",
        "src_ip": request.remote_addr,
        "method": request.method,
        "path": request.path[:500],
        "user_agent": request.headers.get("User-Agent", "")[:300],
        **details
    }

    line = json.dumps(event)

    with log_lock:
        with open(LOG_FILE, "a") as file:
            file.write(line + "\n")

    print(line, flush=True)


@app.route("/")
@app.route("/admin")
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "")[:100]

        log_event(
            "http.login.failed",
            username=username
        )

        return render_template(
            "login.html",
            error="Invalid username or password."
        ), 401

    log_event("http.page.access")

    return render_template("login.html", error=None)


@app.route("/<path:page>", methods=["GET", "POST"])
def unknown_page(page):

    log_event("http.probe")

    return "404 Not Found", 404


if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=8080,
        debug=False
    )
