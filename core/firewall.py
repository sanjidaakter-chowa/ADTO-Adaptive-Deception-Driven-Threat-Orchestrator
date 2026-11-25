import asyncio
import ipaddress


class FirewallManager:

    SET_NAME = "adto_blocklist"
    BAN_DURATION = 600

    LAB_NETWORK = ipaddress.ip_network(
        "192.168.56.0/24"
    )

    PROTECTED_IPS = {
        "192.168.56.1",
        "192.168.56.101",
        "127.0.0.1"
    }

    async def block_ip(self, ip):

        try:

            address = ipaddress.ip_address(ip)

            if address not in self.LAB_NETWORK:
                return False

            if str(address) in self.PROTECTED_IPS:

                print(
                    f"[FIREWALL] Protected IP: {ip}"
                )

                return False

            process = await asyncio.create_subprocess_exec(
                "sudo", "-n",
                "ipset", "add",
                self.SET_NAME,
                str(address),
                "timeout",
                str(self.BAN_DURATION),
                "-exist",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            _, stderr = await process.communicate()

            if process.returncode == 0:

                print(
                    f"[FIREWALL] BLOCKED {ip} "
                    f"for {self.BAN_DURATION} seconds",
                    flush=True
                )

                return True

            print(
                f"[FIREWALL ERROR] "
                f"{stderr.decode(errors='replace')}"
            )

            return False

        except (ValueError, OSError) as error:

            print(f"[FIREWALL ERROR] {error}")

            return False
