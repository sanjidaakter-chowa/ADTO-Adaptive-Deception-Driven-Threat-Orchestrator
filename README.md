# ADTO — Adaptive Deception-Driven Threat Orchestrator

**A reproducible honeypot deployment and attack-analysis laboratory**

Network & Internet Security | Cyber Security Engineering | Level 2, Term 2

Team: Mst. Sanjida Akter Chowa (2304011), Kamrul Hasan Jubayer (2304024), Angkon Mitra (2304037).

## 1. What this project does

ADTO deploys Cowrie (SSH) and a custom Flask HTTP honeypot to collect interaction logs, normalize events, score source IPs, store evidence in SQLite and display results in a local SOC dashboard. A temporary Linux firewall ban is a supporting mitigation mechanism. An independent Nginx web server represents the genuine service.

This guide is self-contained: create every file below and follow the commands in order. The HTTP sensor and scoring logic follow the original project; the database, monitor, firewall and dashboard are compatible reference implementations reconstructed for this guide. The dashboard is a compact equivalent, not a byte-for-byte copy of the original UI. No Git repository is required. The commands are intended for an isolated, authorized lab only. Never expose these decoys or the Flask development servers to the public internet.

## 2. Laboratory requirements and topology

| Machine | Host-only address | Role |
|---|---|---|
| Kali Linux host | 192.168.56.1/24 | Docker, honeypots, database, firewall, dashboard |
| SEED VM (receiver) | 192.168.56.101/24 | Legitimate client |
| SEED VM clone (attacker) | 192.168.56.102/24 | Authorized test traffic |

Recommended: VirtualBox, 8 GB or more total RAM, two SEED Ubuntu guests with 2 GB RAM each, Kali with Docker and Python 3, sufficient disk space for images. The original Kali desktop was the physical VirtualBox host. If Kali itself is a guest, adapt the interface name, IP and firewall rules rather than assigning `.1` twice.

| Service | Address and port | Purpose |
|---|---|---|
| Cowrie | 192.168.56.1:2222 | SSH decoy |
| HTTP honeypot | 192.168.56.1:8080 | Simulated admin portal |
| Nginx | 192.168.56.1:8000 | Genuine web service |
| SOC dashboard | 127.0.0.1:5000 | Local monitoring |

```mermaid
flowchart TD
 A[Attacker VM] --> S[SSH honeypot]
 A --> H[HTTP honeypot]
 R[Receiver VM] --> W[Nginx genuine service]
 S --> T[Telemetry and scoring]
 H --> T
 T --> D[SQLite]
 T --> F[Timed firewall ban]
 F --> M[Kernel monitor]
 D --> U[SOC dashboard]
 M --> U
```

### Configure VirtualBox

1. Open VirtualBox → Tools → Network → Host-only Networks. Create or select a host-only network with IPv4 address `192.168.56.1`, mask `255.255.255.0`.
2. Attach Adapter 1 of both SEED machines to that host-only network. Use a temporary NAT adapter for installing updates if needed; disable it for experiments. Do not use bridged mode for the attack lab.
3. Clone the SEED VM with new MAC addresses. Ensure both guest addresses are distinct. If DHCP is enabled, use reservations or verify the actual assignments; disable DHCP before manually assigning addresses.
4. In each guest, identify the actual host-only interface with `ip -br addr`. The example uses `enp0s3`; substitute the actual name.

Receiver (temporary static assignment; repeat after reboot if necessary):

```bash
sudo ip addr flush dev enp0s3
sudo ip addr add 192.168.56.101/24 dev enp0s3
sudo ip link set enp0s3 up
ip -br addr
ping -c 3 192.168.56.1
```

Attacker:

```bash
sudo ip addr flush dev enp0s3
sudo ip addr add 192.168.56.102/24 dev enp0s3
sudo ip link set enp0s3 up
ip -br addr
ping -c 3 192.168.56.1
```

Only flush the verified host-only interface, not a management or internet interface. On Kali, check `ip -br addr` and confirm `vboxnet0` owns `.1`. If the interface differs, adjust `ADTO_IFACE` in section 7.

## 3. Install tools on Kali

```bash
sudo apt update
sudo apt install -y docker.io docker-compose python3 python3-venv python3-pip iptables ipset sqlite3 curl jq
sudo systemctl enable --now docker
sudo docker version
sudo docker compose version
sudo iptables -L DOCKER-USER -n
```

On distributions where Compose v2 uses a different package name, install the distribution's Compose plugin. Use the Docker iptables backend; this guide expects the `DOCKER-USER` chain. Do not disable Docker's firewall management or flush existing rules.

```bash
mkdir -p ~/CySE/L2-T2/Network_security/ADTO
cd ~/CySE/L2-T2/Network_security/ADTO
mkdir -p honeypots/http/templates core database dashboard/templates dashboard/static webserver logs config scripts
python3 -m venv .venv
source .venv/bin/activate
pip install Flask
```

For every file below, run `nano <path>`, paste the corresponding block, save with Ctrl+O, Enter and exit with Ctrl+X. Run commands from the ADTO root unless specified.

## 4. Docker deployment

Create `compose.yaml`:

```yaml
name: adto
services:
  cowrie:
    image: cowrie/cowrie:3.1.7
    container_name: adto-cowrie
    ports:
      - "192.168.56.1:2222:2222"
    volumes:
      - cowrie_data:/cowrie/cowrie-git/var
    networks: [adto_net]
    restart: unless-stopped
  http-honeypot:
    build: ./honeypots/http
    container_name: adto-http
    ports:
      - "192.168.56.1:8080:8080"
    volumes:
      - http_data:/app/logs
    networks: [adto_net]
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    restart: unless-stopped
  webserver:
    image: nginx:stable-alpine
    container_name: adto-webserver
    ports:
      - "192.168.56.1:8000:80"
    volumes:
      - ./webserver:/usr/share/nginx/html:ro
    networks: [adto_net]
    restart: unless-stopped
networks:
  adto_net:
    driver: bridge
volumes:
  cowrie_data:
  http_data:
```

Create `webserver/index.html`:

```html
<!doctype html><html lang="en"><meta charset="utf-8">
<title>ADTO Genuine Server</title>
<h1>Genuine Web Server</h1><p>Legitimate service is available.</p>
</html>
```

Cowrie emulates an SSH service and shell rather than providing access to the real Kali shell. Its image contains default simulated authentication settings. Inspect the deployed configuration if testing successful simulated authentication; do not assume a particular default password or reuse a real credential.

## 5. Deploy the HTTP honeypot

Create `honeypots/http/requirements.txt`:

```text
Flask>=3.1,<4
```

Create `honeypots/http/Dockerfile`:

```dockerfile
FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY templates/ templates/
RUN useradd --create-home --uid 10001 honey \
    && mkdir -p /app/logs \
    && chown -R honey:honey /app
USER honey
EXPOSE 8080
CMD ["python", "-u", "app.py"]
```

Create `honeypots/http/app.py`:

```python
from flask import Flask, request, render_template
from datetime import datetime, timezone
from threading import Lock
import json
import os

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16384
LOG_FILE = '/app/logs/http_honeypot.json'
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
log_lock = Lock()

def log_event(eventid, **details):
    event = {
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'sensor': 'adto-http', 'eventid': eventid,
        'protocol': 'http', 'src_ip': request.remote_addr,
        'method': request.method, 'path': request.path[:500],
        'user_agent': request.headers.get('User-Agent', '')[:300],
        **details
    }
    line = json.dumps(event)
    with log_lock:
        with open(LOG_FILE, 'a') as file:
            file.write(line + '\n')
    print(line, flush=True)

@app.route('/')
@app.route('/admin')
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        log_event('http.login.failed', username=request.form.get('username', '')[:100])
        return render_template('login.html', error='Invalid username or password.'), 401
    log_event('http.page.access')
    return render_template('login.html', error=None)

@app.route('/<path:page>', methods=['GET', 'POST'])
def unknown_page(page):
    log_event('http.probe')
    return '404 Not Found', 404

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=False)
```

Create `honeypots/http/templates/login.html`:

```html
<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Administration Portal</title><style>
body{background:#eef2f7;font-family:Arial;display:grid;place-items:center;height:95vh}
form{background:white;padding:36px;border-radius:8px;box-shadow:0 2px 12px #aaa;width:300px}
input,button{box-sizing:border-box;width:100%;padding:12px;margin:8px 0}button{background:#1769aa;color:white;border:0}
</style></head><body><form method="post" action="/login">
<h2>Administration Portal</h2>
{% if error %}<p style="color:red">{{ error }}</p>{% endif %}
<label>Username<input name="username" required></label>
<label>Password<input name="password" type="password" required></label>
<button>Sign in</button></form></body></html>
```

Build and start:

```bash
sudo docker compose config
sudo docker compose up -d --build
sudo docker compose ps
sudo docker logs --tail 20 adto-cowrie
sudo docker logs --tail 20 adto-http
curl -I http://192.168.56.1:8000
```

Confirm HTTP log creation and volume locations:

```bash
curl -s http://192.168.56.1:8080/ -o /dev/null
sudo docker volume inspect adto_http_data adto_cowrie_data
sudo docker exec adto-http ls -l /app/logs
sudo docker exec adto-cowrie ls -l /cowrie/cowrie-git/var/log/cowrie
```

Expected log paths on the standard rootful Docker installation:

* `/var/lib/docker/volumes/adto_http_data/_data/http_honeypot.json`
* `/var/lib/docker/volumes/adto_cowrie_data/_data/log/cowrie/cowrie.json`

If Docker uses another data root, replace the paths in telemetry. The log file is JSON Lines (one JSON object per line). The HTTP sensor deliberately does not store submitted passwords.

## 6. Implement SQLite and threat scoring

Create `core/database.py`:

```python
from pathlib import Path
import sqlite3
import time

DB_PATH = Path(__file__).resolve().parents[1] / 'database' / 'adto.db'

class DatabaseManager:
    def __init__(self):
        DB_PATH.parent.mkdir(exist_ok=True)
        with sqlite3.connect(DB_PATH) as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript('''
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, timestamp TEXT, source TEXT,
                src_ip TEXT, eventid TEXT, username TEXT, command TEXT,
                method TEXT, path TEXT, points INTEGER, risk_score INTEGER,
                threat_level TEXT);
            CREATE TABLE IF NOT EXISTS blocks (
                id INTEGER PRIMARY KEY, src_ip TEXT, blocked_at INTEGER,
                expires_at INTEGER, risk_score INTEGER, reason TEXT);
            ''')
        print('[DATABASE] SQLite database initialized')

    def save_event(self, event):
        fields = ('timestamp','source','src_ip','eventid','username','command',
                  'method','path','points','risk_score','threat_level')
        with sqlite3.connect(DB_PATH, timeout=10) as db:
            db.execute('INSERT INTO events (' + ','.join(fields) + ') VALUES (' +
                       ','.join('?' for _ in fields) + ')',
                       tuple(event.get(k, '') for k in fields))

    def save_block(self, ip, score, duration):
        now = int(time.time())
        with sqlite3.connect(DB_PATH, timeout=10) as db:
            db.execute('INSERT INTO blocks (src_ip,blocked_at,expires_at,risk_score,reason) VALUES (?,?,?,?,?)',
                       (ip, now, now+duration, score, 'Critical threat threshold reached'))
        print('[DATABASE] Mitigation recorded:', ip)
```

Create `core/threat_scorer.py`:

```python
import time
from collections import defaultdict

class ThreatScorer:
    WARNING_THRESHOLD = 30
    HIGH_THRESHOLD = 60
    BLOCK_THRESHOLD = 100
    DECAY_INTERVAL = 60
    DECAY_AMOUNT = 5
    WEIGHTS = {
        'cowrie.session.connect': 5, 'cowrie.login.failed': 15,
        'cowrie.login.success': 20, 'cowrie.command.input': 10,
        'http.page.access': 5, 'http.probe': 10, 'http.login.failed': 15
    }
    def __init__(self):
        self.threats = defaultdict(lambda: {'score': 0, 'last_update': time.monotonic(), 'events': 0})

    def calculate_points(self, event):
        eventid = event.get('eventid', '')
        username = event.get('username', '').lower()
        command = event.get('command', '').strip().lower()
        points = self.WEIGHTS.get(eventid, 0)
        if eventid in {'cowrie.login.failed','cowrie.login.success','http.login.failed'}:
            if username in {'root','admin'}:
                points += 25
        if eventid == 'cowrie.command.input':
            if command in {'','exit','logout'}:
                return 0
            if any(s in command for s in ['wget ','curl ','/bin/bash','chmod +x','/dev/tcp/']):
                points = 50
        return points

    def process_event(self, event):
        record = self.threats[event['src_ip']]
        intervals = int((time.monotonic()-record['last_update']) // self.DECAY_INTERVAL)
        record['score'] = max(0, record['score']-intervals*self.DECAY_AMOUNT)
        record['last_update'] += intervals*self.DECAY_INTERVAL
        points = self.calculate_points(event)
        record['score'] += points
        record['events'] += 1
        score = record['score']
        level = 'CRITICAL' if score >= 100 else 'HIGH' if score >= 60 else 'MEDIUM' if score >= 30 else 'LOW'
        return {**event, 'points': points, 'risk_score': score, 'threat_level': level,
                'total_events': record['events'], 'block_required': score >= 100}
```

Scores are per source IP, not per user. Every elapsed 60-second interval subtracts five points upon the next event. A failed `admin` HTTP login scores 15 + 25 = 40; three consecutive attempts within a minute produce 40, 80 and 120. Risk levels: LOW 0–29, MEDIUM 30–59, HIGH 60–99, CRITICAL ≥100. This is a heuristic, not a machine-learning model.

## 7. Add restricted firewall mitigation

Create `core/firewall.py`:

```python
import asyncio
import ipaddress
import os
import subprocess

SET = 'adto_blocklist'
IFACE = os.environ.get('ADTO_IFACE', 'vboxnet0')
NETWORK = ipaddress.ip_network('192.168.56.0/24')
PROTECTED = {'192.168.56.1', '192.168.56.101'}

def run(*args, check=True):
    return subprocess.run(['sudo','-n',*args], check=check, capture_output=True, text=True)

class FirewallManager:
    BAN_DURATION = 600
    def __init__(self):
        run('ipset','create',SET,'hash:ip','family','inet','timeout',str(self.BAN_DURATION),'-exist')
        # Restrict to the isolated host-only subnet/interface.
        self.rule = ['-i', IFACE, '-s', str(NETWORK), '-m','set','--match-set',SET,'src','-j','DROP']
        for chain in ('INPUT','DOCKER-USER'):
            if run('iptables','-w','-C',chain,*self.rule,check=False).returncode:
                run('iptables','-w','-I',chain,'1',*self.rule)

    async def block_ip(self, ip):
        address = ipaddress.ip_address(ip)
        if address not in NETWORK or ip in PROTECTED or address in {NETWORK.network_address, NETWORK.broadcast_address}:
            return False
        if run('ipset','test',SET,ip,check=False).returncode == 0:
            return False
        await asyncio.to_thread(run,'ipset','add',SET,ip,'timeout',str(self.BAN_DURATION),'-exist')
        print(f'[FIREWALL] BLOCKED {ip} for {self.BAN_DURATION} seconds',flush=True)
        return True
```

The firewall works only for the lab subnet on the named adapter. `INPUT` catches host-bound traffic and `DOCKER-USER` catches forwarded Docker traffic. The receiver and Kali are excluded from automated bans. A ban expires after 600 seconds; it may be applied again if new suspicious events trigger the score threshold. Do not use this module on a production host. Stop and inspect if rule creation fails.

## 8. Connect the live telemetry engine

Create `core/telemetry.py`:

```python
import asyncio
import json
import ipaddress
from datetime import datetime, timezone
from threat_scorer import ThreatScorer
from firewall import FirewallManager
from database import DatabaseManager

LOG_SOURCES = {
    'ssh': '/var/lib/docker/volumes/adto_cowrie_data/_data/log/cowrie/cowrie.json',
    'http': '/var/lib/docker/volumes/adto_http_data/_data/http_honeypot.json'
}
LAB_NETWORK = ipaddress.ip_network('192.168.56.0/24')

def normalize_event(raw, source):
    if not isinstance(raw, dict):
        return None
    try:
        address = ipaddress.ip_address(raw.get('src_ip', ''))
    except ValueError:
        return None
    if address not in LAB_NETWORK or str(address) == '192.168.56.1':
        return None
    path = str(raw.get('path') or '')
    if source == 'http' and path in {'/favicon.ico','/robots.txt'}:
        return None
    return dict(timestamp=raw.get('timestamp',datetime.now(timezone.utc).isoformat()),
                source=source,src_ip=str(address),eventid=raw.get('eventid','unknown'),
                username=str(raw.get('username') or '')[:100],
                command=str(raw.get('input') or '')[:500],method=raw.get('method',''),
                path=path[:500],session=raw.get('session',''))

async def monitor_log(source, path, scorer, firewall, database):
    print(f'[+] Monitoring {source}: {path}',flush=True)
    process = await asyncio.create_subprocess_exec('sudo','-n','tail','-n','0','-F',path,
                                                    stdout=asyncio.subprocess.PIPE)
    try:
        async for line in process.stdout:
            try:
                event = normalize_event(json.loads(line),source)
                if event is None:
                    continue
                result = scorer.process_event(event)
                database.save_event(result)
                print(json.dumps(result),flush=True)
                if result['block_required'] and result['points'] > 0:
                    if await firewall.block_ip(result['src_ip']):
                        database.save_block(result['src_ip'],result['risk_score'],firewall.BAN_DURATION)
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
        raise RuntimeError(f'{source} log monitor stopped: {await process.wait()}')
    finally:
        if process.returncode is None:
            process.terminate()
            await process.wait()

async def main():
    scorer, firewall, database = ThreatScorer(), FirewallManager(), DatabaseManager()
    print('ADTO | Threshold 100 | Ban 600 seconds',flush=True)
    await asyncio.gather(*(monitor_log(s,p,scorer,firewall,database) for s,p in LOG_SOURCES.items()))

if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print('ADTO defense engine stopped.')
```

The engine reads only new appended log records (`tail -n 0 -F`); start it before generating test traffic. SQLite persists history, but the in-memory score resets after engine restart. Raw Cowrie logs can contain sensitive simulated credential data; do not publish them indiscriminately.

## 9. Monitor actual kernel state

Create `core/firewall_monitor.py`:

```python
from pathlib import Path
from datetime import datetime, timezone
import json
import time
from firewall import run, SET

OUT = Path(__file__).resolve().parents[1] / 'database' / 'firewall_status.json'

def snapshot():
    members = []
    lines = run('ipset','list',SET).stdout.splitlines()
    in_members = False
    for line in lines:
        if line == 'Members:':
            in_members = True
            continue
        if in_members and line.strip():
            parts = line.split()
            remaining = int(parts[parts.index('timeout')+1]) if 'timeout' in parts else None
            members.append({'src_ip':parts[0],'remaining':remaining})
    packets = dropped_bytes = rules = 0
    for chain in ('INPUT','DOCKER-USER'):
        for line in run('iptables','-w','-L',chain,'-n','-v','-x').stdout.splitlines():
            if f'match-set {SET} src' in line and 'DROP' in line:
                fields = line.split()
                packets += int(fields[0]); dropped_bytes += int(fields[1]); rules += 1
    return dict(status='ONLINE' if rules == 2 else 'ERROR',active_blocks=len(members),
                blocked_ips=members,dropped_packets=packets,dropped_bytes=dropped_bytes,matched_rules=rules)

if __name__ == '__main__':
    OUT.parent.mkdir(exist_ok=True)
    try:
        while True:
            try:
                data = snapshot()
            except Exception as error:
                data = {'status':'ERROR','error':str(error)}
            data['timestamp'] = datetime.now(timezone.utc).isoformat()
            tmp = OUT.with_suffix('.tmp')
            tmp.write_text(json.dumps(data,indent=2))
            tmp.replace(OUT)
            print(json.dumps(data),flush=True)
            time.sleep(2)
    except KeyboardInterrupt:
        pass
```

The monitor refreshes JSON atomically every two seconds. Counters are cumulative since the firewall rules were created. Zero active bans with nonzero historical mitigations is normal after timeout.

## 10. Build the SOC dashboard

Create `dashboard/app.py`:

```python
from flask import Flask, render_template, jsonify
from pathlib import Path
from datetime import datetime, timezone
import sqlite3, json, socket

app = Flask(__name__)
BASE = Path(__file__).resolve().parents[1]
DB = BASE/'database'/'adto.db'

@app.get('/')
def index():
    return render_template('index.html')

@app.get('/api/dashboard')
def api():
    with sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True,timeout=10) as db:
        db.row_factory = sqlite3.Row
        condition = " WHERE src_ip != '192.168.56.1' "
        def rows(sql): return [dict(r) for r in db.execute(sql)]
        events = rows('SELECT * FROM events'+condition+' ORDER BY id DESC LIMIT 200')
        stats = rows('SELECT count(*) total_events,count(distinct src_ip) unique_ips, '
                     "coalesce(sum(source='ssh'),0) ssh_events,coalesce(sum(source='http'),0) http_events FROM events"+condition)[0]
        stats['total_blocks'] = db.execute('SELECT count(*) FROM blocks').fetchone()[0]
        threats = rows('SELECT src_ip,risk_score,threat_level FROM events WHERE id IN '
                       "(SELECT max(id) FROM events WHERE src_ip != '192.168.56.1' GROUP BY src_ip) ORDER BY risk_score DESC")
        history = rows('SELECT * FROM blocks ORDER BY id DESC LIMIT 100')
        timeline = rows('SELECT substr(timestamp,1,16) minute,count(*) count FROM events'+condition+' GROUP BY minute ORDER BY minute DESC LIMIT 60')[::-1]
        classification = rows('SELECT eventid,count(*) count FROM events'+condition+' GROUP BY eventid ORDER BY count DESC')
    try:
        fw = json.loads((BASE/'database'/'firewall_status.json').read_text())
        age = (datetime.now(timezone.utc)-datetime.fromisoformat(fw['timestamp'])).total_seconds()
        if age > 10: fw['status'] = 'STALE'
    except (OSError, ValueError, KeyError):
        fw = {'status':'STALE'}
    return jsonify(stats=stats,events=events,threats=threats,history=history,firewall=fw,
                   timeline=timeline,classification=classification)

@app.get('/api/services')
def services():
    def probe(port):
        try:
            with socket.create_connection(('192.168.56.1',port),timeout=1):
                return 'ONLINE'
        except OSError: return 'OFFLINE'
    return jsonify(ssh_honeypot=probe(2222),http_honeypot=probe(8080),webserver=probe(8000))

if __name__ == '__main__':
    app.run(host='127.0.0.1',port=5000,debug=False)
```

Create `dashboard/templates/index.html`:

```html
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ADTO SOC</title><link rel="stylesheet" href="/static/style.css"></head>
<body><header><h1>ADTO SOC</h1><p>Adaptive Deception-Driven Threat Orchestrator</p><span id="status">Connecting</span></header>
<main><h2>Security Overview</h2><div id="stats" class="grid"></div>
<h2>Kernel Firewall Monitoring</h2><div id="firewall" class="grid"></div>
<section><h2>Service Availability</h2><div id="services"></div></section>
<section><h2>Attack Timeline (UTC)</h2><div id="timeline"></div></section>
<section><h2>Honeypot Event Classification</h2><div id="classification"></div></section>
<section><h2>Active Kernel Blocklist</h2><div id="blocks"></div></section>
<section><h2>Threat Intelligence</h2><div id="threats"></div></section>
<section><h2>Security Events</h2><input id="search" placeholder="Search IP or event">
<select id="protocol"><option value="">All protocols</option><option>ssh</option><option>http</option></select>
<select id="level"><option value="">All levels</option><option>LOW</option><option>MEDIUM</option><option>HIGH</option><option>CRITICAL</option></select>
<div id="events"></div></section><section><h2>Mitigation History</h2><div id="history"></div></section></main>
<script src="/static/dashboard.js"></script></body></html>
```

Create `dashboard/static/style.css`:

```css
*{box-sizing:border-box}body{margin:0;background:#080e19;color:#e2e8f0;font:15px Arial,sans-serif}
header{background:#101b2d;padding:24px 32px;border-bottom:1px solid #334155}h1{color:#38bdf8;margin:0}header p{color:#94a3b8}
main{max-width:1500px;margin:auto;padding:24px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px}
.card,section{background:#111c2d;border:1px solid #26354b;border-radius:10px;padding:20px;margin-bottom:20px}.card strong{display:block;font-size:30px;color:#38bdf8;margin-top:10px}
section{overflow-x:auto}table{width:100%;border-collapse:collapse;margin-top:12px}td,th{padding:10px;border-bottom:1px solid #334155;text-align:left;overflow-wrap:anywhere}th{background:#19263a;color:#94a3b8}
input,select{background:#19263a;color:#e2e8f0;padding:10px;border:1px solid #334155;margin:5px}progress{width:60%;accent-color:#38bdf8}#status{color:#4ade80}
```

Create `dashboard/static/dashboard.js`:

```javascript
const $ = id => document.getElementById(id);
let events = [];
function node(tag, value) { const el=document.createElement(tag); el.textContent=value??''; return el; }
function cards(id, values) {
  $(id).replaceChildren();
  for(const [label,value] of Object.entries(values)) {
    const box=node('div',label);box.className='card';box.append(node('strong',value));$(id).append(box);
  }
}
function table(id, data, columns) {
  const target=$(id);target.replaceChildren();
  if(!data.length){target.append(node('p','No records'));return;}
  const t=node('table','');const head=t.insertRow();
  for(const key of columns)head.append(node('th',key.replaceAll('_',' ')));
  for(const item of data){const row=t.insertRow();for(const key of columns)row.append(node('td',item[key]));}
  target.append(t);
}
function bars(id,data,key){
  $(id).replaceChildren();const max=Math.max(1,...data.map(x=>x.count));
  for(const x of data){const p=node('p',`${x[key]}: ${x.count} `);const bar=node('progress','');bar.max=max;bar.value=x.count;p.append(bar);$(id).append(p);}
}
function filter(){
  const q=$('search').value.toLowerCase(),p=$('protocol').value,l=$('level').value;
  table('events',events.filter(x=>JSON.stringify(x).toLowerCase().includes(q)&&(!p||x.source===p)&&(!l||x.threat_level===l)),
    ['timestamp','src_ip','source','eventid','username','command','path','points','risk_score','threat_level']);
}
async function update(){
  try {
    const r=await fetch('/api/dashboard',{cache:'no-store'});if(!r.ok)throw Error('API error');const d=await r.json();const f=d.firewall,s=d.stats,online=f.status==='ONLINE';
    $('status').textContent='Dashboard connected | '+new Date().toLocaleTimeString();
    cards('stats',{'Security events':s.total_events,'Observed source IPs':s.unique_ips,'Active kernel bans':online?f.active_blocks:'--','Total mitigations':s.total_blocks,'SSH events':s.ssh_events,'HTTP events':s.http_events});
    cards('firewall',{'Monitor':f.status,'Dropped packets':online?f.dropped_packets:'--','Dropped bytes':online?f.dropped_bytes:'--','Matched rules':online?f.matched_rules:'--'});
    if(online)table('blocks',f.blocked_ips,['src_ip','remaining']);else $('blocks').textContent='Firewall monitor unavailable';
    table('threats',d.threats,['src_ip','risk_score','threat_level']);
    table('history',d.history.map(x=>({...x,blocked_at:new Date(x.blocked_at*1000).toLocaleString(),expires_at:new Date(x.expires_at*1000).toLocaleString()})),['src_ip','blocked_at','expires_at','risk_score','reason']);
    bars('timeline',d.timeline,'minute');bars('classification',d.classification,'eventid');events=d.events;filter();
  }catch(e){$('status').textContent='Dashboard connection error';console.error(e);}
  finally{setTimeout(update,2000);}
}
async function services(){try{const r=await fetch('/api/services');if(!r.ok)throw Error();cards('services',await r.json());}catch(e){$('services').textContent='STALE';}finally{setTimeout(services,15000);}}
for(const id of ['search','protocol','level'])$(id).addEventListener('input',filter);
update();services();
```

All logged attacker-controlled values are rendered as text, not injected as HTML. The dashboard is read-only and bound to loopback. Its filters operate on the latest 200 event records; totals use the entire database. Service status tests TCP listening availability, not complete application functionality.

## 11. Start the full system

Check Python files before execution:

```bash
source .venv/bin/activate
python3 -m compileall -q core dashboard honeypots/http
sudo docker compose up -d --build
sudo docker compose ps
```

Keep three separate Kali terminals open. In each, start in the project root and activate the virtual environment. Run the telemetry engine first so it creates the firewall rules and database.

Terminal 1:

```bash
cd ~/CySE/L2-T2/Network_security/ADTO
source .venv/bin/activate
sudo -v
export ADTO_IFACE=vboxnet0
python3 core/telemetry.py
```

Terminal 2:

```bash
cd ~/CySE/L2-T2/Network_security/ADTO
source .venv/bin/activate
sudo -v
python3 core/firewall_monitor.py
```

Terminal 3:

```bash
cd ~/CySE/L2-T2/Network_security/ADTO
source .venv/bin/activate
python3 dashboard/app.py
```

Open `http://127.0.0.1:5000` in the Kali browser. In another terminal:

```bash
curl -s http://127.0.0.1:5000/api/dashboard | jq
sudo ipset list adto_blocklist
sudo iptables -L DOCKER-USER -n -v
```

For a short lab, cached sudo authentication may be sufficient. If it expires, renew with `sudo -v` in the affected terminal and restart the affected process; do not configure unrestricted passwordless sudo. Keep the dashboard unprivileged.

## 12. Controlled honeypot experiments

Use only the two authorized SEED VMs. Capture baseline and after-test snapshots and note the time of every trial. Separate tests to avoid mixing cumulative scores. For repeatable fresh scoring, stop the telemetry process with Ctrl+C, wait for the prior ban to expire, then restart telemetry; retain database records and distinguish trials by timestamp.

### Experiment A — Genuine service baseline

From both SEED machines before mitigation:

```bash
curl -I --max-time 5 http://192.168.56.1:8000
```

Expected: HTTP 200 OK and Nginx response headers. This verifies the service is reachable before testing the decoys.

### Experiment B — HTTP reconnaissance

From attacker VM:

```bash
curl -i --max-time 5 http://192.168.56.1:8080/admin
curl -i --max-time 5 http://192.168.56.1:8080/test-page
```

Expected: 200 for the fake login, 404 for an unknown page; event types `http.page.access` (5 points) and `http.probe` (10 points). Inspect raw log, then compare normalized events in SQLite and dashboard. Reset the in-memory score between experiments if testing the exact 40/80/120 sequence.

### Experiment C — Repeated failed HTTP authentication

From the attacker VM with initial score zero, send three synthetic failed logins within 60 seconds:

```bash
for i in {1..3}; do
  curl --max-time 5 -sS -o /dev/null -w '%{http_code}\n' \
    -d 'username=admin&password=test123' \
    http://192.168.56.1:8080/login
  sleep 1
done
```

Enter only the command, not the `seed@VM` shell prompt. The URL is `:8080/login`, not `:login`. In a one-line loop, place a semicolon before `done`.

| Attempt | Points | Cumulative score | Level |
|---|---:|---:|---|
| 1 | 40 | 40 | MEDIUM |
| 2 | 40 | 80 | HIGH |
| 3 | 40 | 120 | CRITICAL |

The HTTP sensor returns 401 on failed authentication; the third response may time out if mitigation is applied before return traffic completes. `000` printed by curl means no HTTP response was received, not an HTTP status. Review kernel evidence to distinguish firewall blocking from an ordinary connection error.

### Experiment D — SSH honeypot interaction

After the HTTP ban expires, use an SSH client from the attacker guest:

```bash
ssh -p 2222 root@192.168.56.1
```

Supply a synthetic incorrect password at the prompt, then quit after a small number of attempts. Observe `cowrie.session.connect` and `cowrie.login.failed`. For a successful simulated shell session, consult the configured Cowrie user database and use a lab-only test account. If admitted, run harmless inspection commands in the simulated shell:

```text
whoami
pwd
ls
exit
```

Check Cowrie events for the same session ID. A successful honeypot login does not mean the real Kali host was compromised. Do not download or execute malware; the lab tests only benign synthetic behavior.

### Experiment E — Verify mitigation and service availability

Immediately after Experiment C, on Kali:

```bash
sudo ipset test adto_blocklist 192.168.56.102
sudo ipset list adto_blocklist
sudo iptables -L INPUT -n -v -x
sudo iptables -L DOCKER-USER -n -v -x
cat database/firewall_status.json
```

From attacker VM:

```bash
curl -I --max-time 5 http://192.168.56.1:8080
curl -I --max-time 5 http://192.168.56.1:8000
```

From receiver VM:

```bash
curl -I --max-time 5 http://192.168.56.1:8000
```

While the attacker is banned, it should time out on both services in this reference implementation, because the rule blocks the source rather than a single port. The protected receiver should still receive 200. Verify increasing drop counters and capture the active kernel blocklist. When 600 seconds have elapsed, repeat and verify recovery. An expired ban remains in mitigation history but not the live IP set.

## 13. Analyze logs and produce evidence

On Kali:

```bash
sudo docker logs --tail 50 adto-http
sudo tail -n 30 /var/lib/docker/volumes/adto_cowrie_data/_data/log/cowrie/cowrie.json | jq -c .
sudo tail -n 30 /var/lib/docker/volumes/adto_http_data/_data/http_honeypot.json | jq -c .
sqlite3 -header -column database/adto.db 'SELECT id,src_ip,eventid,points,risk_score,threat_level FROM events ORDER BY id;'
sqlite3 -header -column database/adto.db 'SELECT source,eventid,count(*) AS occurrences FROM events GROUP BY source,eventid;'
sqlite3 -header -column database/adto.db 'SELECT src_ip,count(*) AS events,max(risk_score) AS peak_score FROM events GROUP BY src_ip;'
sqlite3 -header -column database/adto.db 'SELECT src_ip,datetime(blocked_at,"unixepoch","localtime") AS started,datetime(expires_at,"unixepoch","localtime") AS expires,risk_score FROM blocks;'
```

Export a sanitized analysis dataset, excluding raw usernames and commands if not needed:

```bash
sqlite3 -header -csv database/adto.db 'SELECT timestamp,source,src_ip,eventid,points,risk_score,threat_level FROM events ORDER BY id;' > logs/events_analysis.csv
sqlite3 database/adto.db '.backup logs/adto_evidence.db'
```

### Original recorded project evidence (not guaranteed to recur)

| Measurement | Observed original value |
|---|---|
| HTTP failed login events | 3 |
| Unique external source IPs | 1 (192.168.56.102) |
| Recorded risk scores | 40, 80, 120 |
| Mitigations | 1 |
| Ban duration | 600 seconds |
| Dropped packets / bytes | 38 / 4,062 |
| Matched ADTO firewall rules | 2 |
| Active bans after expiration | 0 |

These are historical demonstration measurements. Do not report them as results of a new run unless independently observed. The original filtered final screenshot contained three HTTP events and zero SSH events; SSH interaction was demonstrated separately. Packet counters are not counts of unique attacks or blocked passwords.

### Comparative analysis

| Property | Cowrie SSH | Custom HTTP |
|---|---|---|
| Interaction | Connection, authentication, simulated shell | Form submission and path requests |
| Evidence | Session ID, event IDs, commands | IP, request path, method, user-agent, username |
| What can be analyzed | Authentication pattern, command sequence | Failed logins and reconnaissance |
| Main limitation | Emulated shell differs from a genuine server | No genuine account backend; no exploit-specific classification |

Record each trial with start/end time, source, protocol, planned attempts, observed events, score, mitigation status, receiver status and screenshots. Repeat the baseline, SSH and HTTP trials several times. Calculate detection coverage as observed expected events / generated expected events × 100% only if event matching is one-to-one. Record detection and mitigation latency from synchronized timestamps. Do not claim an accuracy rate without ground truth and negative controls.

## 14. Troubleshooting

| Symptom | Diagnosis and fix |
|---|---|
| `Connection refused` to 8080 | Check `sudo docker compose ps`, container logs, and `sudo ss -lntp`; verify bind IP. |
| `curl` gives 000 | Run without `-s` or use `-sS`; check timeout, source ban, IP, and port. |
| Bash displays `>` | Incomplete quote or loop; Ctrl+C, then paste complete command including `; done`. |
| HTTP returns 401 | Expected fake-login rejection, not a service failure. |
| `tail: cannot open` | Verify volume mountpoint and Cowrie JSON path; generate a baseline HTTP request first. |
| HTTP log permission denied | Verify UID 10001 has write access to mounted volume; inspect ownership before changing only that volume. |
| `sudo: a password is required` | Run `sudo -v` again and restart the affected terminal process. |
| `DOCKER-USER` missing | Start Docker first and verify it uses the expected iptables backend. |
| Dashboard says STALE | Restart firewall monitor; inspect JSON timestamp and errors. |
| Active kernel bans = 0 | No currently banned IP or timeout expired; check `ipset list`. |
| Events not increasing | Start telemetry before new test traffic; check host-only source IP, log paths and active ban. |
| SSH event counts inflated | Local service checks may create events; the guide excludes host `.1` at ingestion and in dashboard queries. |
| Different score from 120 | Earlier events or time decay influence score; isolate trial and restart scoring after ban expiry. |

Useful diagnostics on Kali:

```bash
ip -br addr
sudo docker compose ps
sudo docker network inspect adto_adto_net
sudo docker volume inspect adto_http_data adto_cowrie_data
sudo ss -lntp
date -u
curl -s http://127.0.0.1:5000/api/dashboard | jq '.firewall'
```

## 15. Safe shutdown and restart

Stop the three Python processes using Ctrl+C in their own terminals. After collecting evidence, stop containers while preserving volumes:

```bash
sudo docker compose down
```

If the dedicated lab firewall rules are no longer needed, remove only the exact ADTO rules and set. Confirm the interface and rule specification match the ones you installed. Existing unrelated firewall rules must remain intact.

```bash
sudo iptables -w -D INPUT -i vboxnet0 -s 192.168.56.0/24 -m set --match-set adto_blocklist src -j DROP
sudo iptables -w -D DOCKER-USER -i vboxnet0 -s 192.168.56.0/24 -m set --match-set adto_blocklist src -j DROP
sudo ipset destroy adto_blocklist
```

If a chain has already disappeared, inspect the remaining rules instead of flushing the firewall. Do not use `docker compose down -v` unless deliberately discarding saved honeypot evidence. Restart with section 11. Rebuilding the HTTP sensor after edits requires `sudo docker compose up -d --build http-honeypot`.

## 16. Final project structure

```text
ADTO/
├── compose.yaml
├── core/
│   ├── database.py
│   ├── firewall.py
│   ├── firewall_monitor.py
│   ├── telemetry.py
│   └── threat_scorer.py
├── dashboard/
│   ├── app.py
│   ├── static/{style.css,dashboard.js}
│   └── templates/index.html
├── database/                      # generated SQLite and firewall snapshot
├── honeypots/http/
│   ├── app.py
│   ├── Dockerfile
│   ├── requirements.txt
│   └── templates/login.html
├── logs/                          # exported evidence
├── webserver/index.html
└── README.md
```

## 17. Limitations and conclusion

ADTO is a controlled academic system for deploying and comparing two honeypots, not a production IPS. The risk score is heuristic; a shared source address can represent multiple users, and a firewall ban interrupts further collection. Analyze raw honeypot interactions as the primary evidence. The genuine receiver test, score progression, and kernel counters demonstrate the supporting mitigation. Future work includes repeated comparative trials, session-level analysis, richer HTTP event classification and automated measurement of detection latency.

## References

- Cowrie documentation: https://docs.cowrie.org/en/stable/README.html
- Cowrie event output: https://docs.cowrie.org/en/stable/OUTPUT.html
- Docker port publishing: https://docs.docker.com/engine/network/port-publishing/
- Docker packet filtering: https://docs.docker.com/engine/network/packet-filtering-firewalls/
- Netfilter ipset manual: https://ipset.netfilter.org/ipset.man.html
- Original ADTO project proposal, source excerpts, terminal records and dashboard evidence (17–18 November 2026).
