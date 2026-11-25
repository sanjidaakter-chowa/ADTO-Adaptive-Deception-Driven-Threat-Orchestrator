import subprocess
import json
import time
import ipaddress

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent

OUTPUT_FILE = BASE_DIR / "database" / "firewall_status.json"

SET_NAME = "adto_blocklist"

REFRESH_INTERVAL = 2


def run_command(command):

    result = subprocess.run(
        ["sudo", "-n", *command],
        capture_output=True,
        text=True,
        timeout=5,
        check=True
    )

    return result.stdout


def get_blocked_ips():

    output = run_command([
        "ipset", "save", SET_NAME
    ])

    blocked_ips = []

    for line in output.splitlines():

        parts = line.split()

        if len(parts) < 3:
            continue

        if parts[0] != "add" or parts[1] != SET_NAME:
            continue

        try:

            ip = str(ipaddress.ip_address(parts[2]))

            remaining = None

            if "timeout" in parts:

                index = parts.index("timeout")

                remaining = int(parts[index + 1])

            blocked_ips.append({
                "src_ip": ip,
                "remaining": remaining,
                "status": "BLOCKED"
            })

        except (ValueError, IndexError):
            continue

    return blocked_ips


def get_firewall_statistics():

    total_packets = 0
    total_bytes = 0
    matched_rules = 0

    for chain in ["DOCKER-USER", "INPUT"]:

        output = run_command([
            "iptables",
            "-L", chain,
            "-n", "-v", "-x"
        ])

        for line in output.splitlines():

            if (
                "DROP" in line
                and SET_NAME in line
                and "vboxnet0" in line
            ):

                parts = line.split()

                try:

                    total_packets += int(parts[0])
                    total_bytes += int(parts[1])
                    matched_rules += 1

                except (ValueError, IndexError):
                    continue

    return {
        "dropped_packets": total_packets,
        "dropped_bytes": total_bytes,
        "matched_rules": matched_rules
    }


def save_status(data):

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary_file = OUTPUT_FILE.with_suffix(".tmp")

    temporary_file.write_text(
        json.dumps(data, indent=4)
    )

    temporary_file.replace(OUTPUT_FILE)


def main():

    print("=" * 50)
    print("ADTO Live Firewall Monitor")
    print("=" * 50)

    while True:

        timestamp = datetime.now(
            timezone.utc
        ).isoformat()

        try:

            blocked_ips = get_blocked_ips()

            statistics = get_firewall_statistics()

            data = {
                "timestamp": timestamp,
                "status": "ONLINE",
                "active_blocks": len(blocked_ips),
                "blocked_ips": blocked_ips,
                **statistics
            }

            save_status(data)

            print(
                f"[FIREWALL] "
                f"Blocked IPs: {len(blocked_ips)} | "
                f"Dropped packets: "
                f"{statistics['dropped_packets']} | "
                f"Dropped bytes: "
                f"{statistics['dropped_bytes']}",
                flush=True
            )

        except (
            subprocess.SubprocessError,
            OSError
        ) as error:

            save_status({
                "timestamp": timestamp,
                "status": "ERROR",
                "error": str(error)
            })

            print(
                f"[ERROR] {error}",
                flush=True
            )

        time.sleep(REFRESH_INTERVAL)


if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        print("\n[+] Firewall monitor stopped.")
