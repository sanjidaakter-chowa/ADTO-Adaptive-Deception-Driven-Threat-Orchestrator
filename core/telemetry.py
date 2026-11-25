import asyncio
import json
import ipaddress

from datetime import datetime, timezone

from threat_scorer import ThreatScorer
from firewall import FirewallManager
from database import DatabaseManager


scorer = ThreatScorer()
firewall = FirewallManager()
database = DatabaseManager()


LOG_SOURCES = {
    "ssh": (
        "/var/lib/docker/volumes/adto_cowrie_data/"
        "_data/log/cowrie/cowrie.json"
    ),
    "http": (
        "/var/lib/docker/volumes/adto_http_data/"
        "_data/http_honeypot.json"
    )
}


LAB_NETWORK = ipaddress.ip_network("192.168.56.0/24")

IGNORED_PATHS = {
    "/favicon.ico",
    "/robots.txt"
}


def normalize_event(raw_event, source):

    if not isinstance(raw_event, dict):
        return None

    src_ip = raw_event.get("src_ip")

    if not src_ip:
        return None

    try:

        address = ipaddress.ip_address(src_ip)

        if address not in LAB_NETWORK:
            return None

    except ValueError:
        return None

    path = str(raw_event.get("path") or "")

    if source == "http" and path in IGNORED_PATHS:
        return None

    return {
        "timestamp": raw_event.get(
            "timestamp",
            datetime.now(timezone.utc).isoformat()
        ),
        "source": source,
        "src_ip": str(address),
        "eventid": raw_event.get("eventid", "unknown"),
        "username": str(raw_event.get("username") or "")[:100],
        "command": str(raw_event.get("input") or "")[:500],
        "method": raw_event.get("method", ""),
        "path": path[:500],
        "session": raw_event.get("session", "")
    }


async def monitor_log(source, path):

    print(f"[+] Monitoring {source}: {path}")

    process = await asyncio.create_subprocess_exec(
        "sudo", "-n",
        "tail", "-n", "0", "-F", path,
        stdout=asyncio.subprocess.PIPE
    )

    try:

        async for line in process.stdout:

            try:

                raw_event = json.loads(line)

                event = normalize_event(raw_event, source)

                if event is None:
                    continue

                result = scorer.process_event(event)

                database.save_event(result)

                print(json.dumps(result), flush=True)

                if result["points"] > 0:

                    print(
                        f"[THREAT] IP={result['src_ip']} "
                        f"+{result['points']} points | "
                        f"Score={result['risk_score']} | "
                        f"Level={result['threat_level']}",
                        flush=True
                    )

                if (
                    result["block_required"]
                    and result["points"] > 0
                ):

                    blocked = await firewall.block_ip(
                        result["src_ip"]
                    )

                    if blocked:

                        database.save_block(
                            result["src_ip"],
                            result["risk_score"],
                            firewall.BAN_DURATION
                        )

                        print(
                            f"[MITIGATION] Successfully blocked: "
                            f"{result['src_ip']}",
                            flush=True
                        )

            except (json.JSONDecodeError, TypeError, ValueError):
                continue

        await process.wait()

        if process.returncode != 0:
            raise RuntimeError(f"{source} log monitor stopped")

    finally:

        if process.returncode is None:

            process.terminate()
            await process.wait()


async def main():

    print("=" * 60)
    print("ADTO Real-Time Threat Detection and Prevention Engine")
    print("=" * 60)

    print("[+] Automatic firewall mitigation enabled")
    print("[+] SQLite event storage enabled")
    print("[+] Blocking threshold: 100 points")
    print("[+] Ban duration: 600 seconds")

    await asyncio.gather(
        *[
            monitor_log(source, path)
            for source, path in LOG_SOURCES.items()
        ]
    )


if __name__ == "__main__":

    try:

        asyncio.run(main())

    except KeyboardInterrupt:

        print("\n[+] ADTO defense engine stopped.")
