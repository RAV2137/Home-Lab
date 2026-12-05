import os
import time

from dotenv import load_dotenv
from prometheus_client import start_http_server, Gauge
from scapy.all import ARP, Ether, srp

load_dotenv()


# Configuration
NETWORK = os.getenv("NETWORK", "192.168.101.0/24")
INTERFACE = os.getenv("INTERFACE", "enp2s0")
SCAN_INTERVAL = int(os.getenv("SCAN_INTERVAL", "10"))
NETWORK_SCANNER_PORT = int(os.getenv("NETWORK_SCANNER_PORT", "8000"))


devices_online = Gauge(
    "network_devices_online",
    "Number of devices currently detected on the network"
)

device_status = Gauge(
    "network_device_status",
    "Device status: 1 = online, 0 = offline",
    ["ip", "mac"]
)


# All devices ever detected
known_devices = {}


def scan_network():
    print(f"Scanning {NETWORK} using {INTERFACE}...")

    arp_request = ARP(pdst=NETWORK)

    ethernet_frame = Ether(
        dst="ff:ff:ff:ff:ff:ff"
    )

    packet = ethernet_frame / arp_request

    answered, _ = srp(
        packet,
        timeout=2,
        iface=INTERFACE,
        verbose=False
    )

    devices = []

    for _, received in answered:
        ip = received.psrc
        mac = received.hwsrc

        devices.append({
            "ip": ip,
            "mac": mac
        })

    return devices


def update_metrics(devices):
    current_devices = set()

    for device in devices:
        ip = device["ip"]
        mac = device["mac"]

        current_devices.add((ip, mac))

        known_devices[(ip, mac)] = device

        device_status.labels(
            ip=ip,
            mac=mac
        ).set(1)

    for ip, mac in known_devices:
        if (ip, mac) not in current_devices:
            device_status.labels(
                ip=ip,
                mac=mac
            ).set(0)

    devices_online.set(len(devices))


def main():
    start_http_server(NETWORK_SCANNER_PORT)

    print("Network monitor started")
    print(f"Network: {NETWORK}")
    print(f"Interface: {INTERFACE}")
    print(f"Scan interval: {SCAN_INTERVAL}s")
    print(f"Metrics: http://localhost:{NETWORK_SCANNER_PORT}/metrics")

    while True:
        try:
            devices = scan_network()

            print(f"Found {len(devices)} devices:")

            for device in devices:
                print(f"  {device['ip']} {device['mac']}")

            update_metrics(devices)

        except Exception as e:
            print(f"Scan error: {e}")

        time.sleep(SCAN_INTERVAL)


if __name__ == "__main__":
    main()
