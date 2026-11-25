# ADTO Professional SOC Dashboard — Frontend Upgrade

This upgrade replaces the existing dashboard's HTML/CSS/JavaScript **without changing** `dashboard/app.py`, `core/`, `compose.yaml`, SQLite, the honeypots, or the firewall.

## Requirements

Your existing Flask dashboard must provide:

- `GET /api/dashboard`: `stats` (`total_events`, `unique_ips`, `total_blocks`, `ssh_events`, `http_events`), `firewall` (`status`, `timestamp`, `active_blocks`, `blocked_ips`, `dropped_packets`, `dropped_bytes`, `matched_rules`), `events`, `threats`, `history`, `classification`, and `timeline`.
- `GET /api/services`: `ssh_honeypot`, `http_honeypot`, `webserver`.

These are the endpoints and response fields of the *advanced dashboard backend from Phase 10.2*.

## Install on Kali Linux

Extract `ADTO_Professional_Dashboard.zip` in any convenient directory, then:

```bash
cd ~/CySE/L2-T2/Network_security/ADTO
mkdir -p dashboard/templates dashboard/static
cp dashboard/templates/index.html dashboard/templates/index.html.bak
cp dashboard/static/style.css dashboard/static/style.css.bak
cp dashboard/static/dashboard.js dashboard/static/dashboard.js.bak
```

Copy the three files from the extracted `dashboard/` folder into the corresponding paths of your project. For example, if the archive was extracted into `~/Downloads/ADTO_Professional_Dashboard/`:

```bash
cp ~/Downloads/ADTO_Professional_Dashboard/dashboard/templates/index.html dashboard/templates/index.html
cp ~/Downloads/ADTO_Professional_Dashboard/dashboard/static/style.css dashboard/static/style.css
cp ~/Downloads/ADTO_Professional_Dashboard/dashboard/static/dashboard.js dashboard/static/dashboard.js
```

Stop the dashboard Flask process (`Ctrl+C`) and restart:

```bash
source .venv/bin/activate
python3 dashboard/app.py
```

Visit `http://127.0.0.1:5000` and hard-refresh (`Ctrl+Shift+R`). Keep telemetry and firewall monitor processes running separately.

## Notes

- No CDN charts: the timeline is drawn with Canvas; the sensor donut uses CSS.
- Google Fonts are optional. Without internet, the design falls back to Arial/system fonts.
- Content from honeypots is displayed as text, not interpreted as HTML.
- `Online` service badges indicate TCP reachability only, not application-level health.
- Last recorded threat scores are **not** adjusted live for score decay; the current API doesn't expose that state.
- Kernel status is shown as unavailable if the monitor output is stale or offline.
- The existing Flask dashboard is localhost-only; do not expose its unauthenticated API publicly.

## Restore original design

```bash
cp dashboard/templates/index.html.bak dashboard/templates/index.html
cp dashboard/static/style.css.bak dashboard/static/style.css
cp dashboard/static/dashboard.js.bak dashboard/static/dashboard.js
```

Restart `python3 dashboard/app.py` and hard-refresh.
