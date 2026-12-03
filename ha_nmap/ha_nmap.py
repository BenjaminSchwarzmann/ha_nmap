#!/usr/bin/env python3
"""Nmap scanner app for Home Assistant."""
import ipaddress
import json
import logging
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from urllib.parse import quote
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

LOG = logging.getLogger("ha_nmap")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
OPTIONS_PATH = Path("/data/options.json")


def options():
    try:
        return json.loads(OPTIONS_PATH.read_text())
    except Exception as exc:
        raise RuntimeError(f"Cannot read app options at {OPTIONS_PATH}: {exc}") from exc


def private_network(value):
    net = ipaddress.ip_network(value, strict=False)
    if net.version != 4 or not net.network_address.is_private or not net.broadcast_address.is_private:
        raise ValueError(f"Only private IPv4 CIDRs are allowed: {value}")
    if net.prefixlen < 16:
        raise ValueError(f"Network too broad (minimum /16): {value}")
    return net


def autodetected_networks():
    found = set()
    try:
        result = subprocess.run(
            ["ip", "-o", "-4", "addr", "show", "scope", "global"],
            capture_output=True, text=True, check=True, timeout=10,
        )
        for line in result.stdout.splitlines():
            match = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+/\d+)", line)
            if not match:
                continue
            try:
                net = ipaddress.ip_interface(match.group(1)).network
                if net.prefixlen >= 16 and net.network_address.is_private and net.broadcast_address.is_private:
                    found.add(str(net))
            except ValueError:
                continue
    except Exception as exc:
        LOG.warning("Could not auto-detect local networks: %s", exc)
    return found


def targets_from_config(cfg):
    targets = set()
    if cfg.get("auto_detect", True):
        targets.update(autodetected_networks())
    for item in cfg.get("manual_targets", []):
        try:
            targets.add(str(private_network(item)))
        except ValueError as exc:
            LOG.warning("Ignoring target %r: %s", item, exc)
    if not targets:
        raise RuntimeError("No valid private IPv4 targets. Configure manual_targets or enable auto_detect.")
    return sorted(targets, key=lambda x: (int(ipaddress.ip_network(x).network_address), ipaddress.ip_network(x).prefixlen))


def ha_request(cfg, entity_id, state, attributes):
    base = cfg["home_assistant_url"].rstrip("/")
    token = cfg.get("long_lived_token", "")
    if not token:
        raise RuntimeError("Set long_lived_token in the app configuration.")
    body = json.dumps({"state": str(state), "attributes": attributes}).encode()
    req = urllib.request.Request(
        base + "/api/states/" + entity_id,
        data=body,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            response.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")
        raise RuntimeError(f"Home Assistant API returned HTTP {exc.code}: {detail}") from exc


def delete_managed_sensors(cfg):
    """Delete only the state entities created by this app."""
    base = cfg["home_assistant_url"].rstrip("/")
    token = cfg.get("long_lived_token", "")
    if not token:
        raise RuntimeError("Set long_lived_token in the app configuration.")

    headers = {"Authorization": "Bearer " + token}
    request = urllib.request.Request(base + "/api/states", headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            states = json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")
        raise RuntimeError(f"Home Assistant API returned HTTP {exc.code}: {detail}") from exc

    aggregate = cfg.get("aggregate_entity", "sensor.netzwerk_ports")
    prefix = cfg.get("host_entity_prefix", "sensor.nmap").strip(".")
    managed = sorted(
        item["entity_id"]
        for item in states
        if item.get("entity_id") == aggregate
        or item.get("entity_id", "").startswith(prefix + "_")
    )

    deleted = 0
    for entity_id in managed:
        url = base + "/api/states/" + quote(entity_id, safe="")
        request = urllib.request.Request(url, headers=headers, method="DELETE")
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                response.read()
            deleted += 1
            LOG.info("Deleted sensor state %s", entity_id)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                LOG.info("Sensor state already absent: %s", entity_id)
                continue
            detail = exc.read().decode(errors="replace")
            raise RuntimeError(
                f"Could not delete {entity_id}: HTTP {exc.code}: {detail}"
            ) from exc

    LOG.info("Cleanup finished: deleted %d of %d managed sensor states.", deleted, len(managed))


def scan(cfg, targets):
    ports = str(cfg.get("ports", "")).strip()
    if ports:
        if not re.fullmatch(r"[0-9,\-]+", ports):
            raise ValueError("ports must contain only comma-separated TCP port numbers/ranges.")
        port_args = ["-p", ports]
    else:
        top = int(cfg.get("top_ports", 100))
        if not 1 <= top <= 1000:
            raise ValueError("top_ports must be between 1 and 1000.")
        port_args = ["--top-ports", str(top)]
    timing = int(cfg.get("timing", 3))
    if not 0 <= timing <= 5:
        raise ValueError("timing must be between 0 and 5.")

    all_hosts = {}
    for target in targets:
        LOG.info("Scanning %s", target)
        command = [
            "nmap", "-n", "-Pn", "-sT", "-T" + str(timing),
            "--open", "--reason", "--max-retries", "1", "--host-timeout", "45s",
            "-oX", "-", *port_args, target,
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=3600)
        if result.returncode not in (0, 1):
            LOG.error("Nmap failed for %s: %s", target, result.stderr.strip())
            continue
        try:
            root = ET.fromstring(result.stdout)
        except ET.ParseError as exc:
            LOG.error("Could not parse Nmap XML for %s: %s", target, exc)
            continue
        for host in root.findall("host"):
            status = host.find("status")
            if status is not None and status.get("state") != "up":
                continue
            address = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4"), None)
            if not address:
                continue
            try:
                ip = ipaddress.ip_address(address)
                if ip.version != 4 or not ip.is_private:
                    continue
            except ValueError:
                continue
            open_ports = []
            for port in host.findall("./ports/port"):
                state = port.find("state")
                if state is not None and state.get("state") == "open":
                    service = port.find("service")
                    open_ports.append({
                        "port": int(port.get("portid")),
                        "protocol": port.get("protocol", "tcp"),
                        "service": service.get("name", "unknown") if service is not None else "unknown",
                    })
            if open_ports:
                all_hosts[address] = sorted(open_ports, key=lambda p: p["port"])
    return all_hosts


def publish(cfg, targets, hosts):
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    total_ports = sum(len(ports) for ports in hosts.values())
    host_data = {
        ip: {"open_ports": ports, "open_port_count": len(ports)}
        for ip, ports in sorted(hosts.items(), key=lambda pair: int(ipaddress.ip_address(pair[0])))
    }
    aggregate = cfg.get("aggregate_entity", "sensor.netzwerk_ports")
    ha_request(cfg, aggregate, len(hosts), {
        "friendly_name": "Netzwerk offene Ports",
        "icon": "mdi:lan",
        "hosts": host_data,
        "scanned_at": now,
        "scanned_networks": targets,
        "total_hosts": len(hosts),
        "total_open_ports": total_ports,
        "scan_method": "Nmap TCP connect (-sT)",
    })
    if cfg.get("create_host_sensors", True):
        prefix = cfg.get("host_entity_prefix", "sensor.nmap").strip(".")
        for ip, ports in host_data.items():
            safe_ip = ip.replace(".", "_")
            ha_request(cfg, f"{prefix}_{safe_ip}", len(ports["open_ports"]), {
                "friendly_name": f"Nmap {ip}",
                "icon": "mdi:lan-connect",
                "ip_address": ip,
                "open_ports": ports["open_ports"],
                "scanned_at": now,
            })
    LOG.info("Published %d hosts and %d open ports to Home Assistant", len(hosts), total_ports)


def next_scan_seconds(scan_time):
    match = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)", str(scan_time))
    if not match:
        raise ValueError("scan_time must be HH:MM (24-hour clock).")
    now = datetime.now().astimezone()
    candidate = now.replace(hour=int(match.group(1)), minute=int(match.group(2)), second=0, microsecond=0)
    if candidate <= now:
        from datetime import timedelta
        candidate += timedelta(days=1)
    return max(1, (candidate - now).total_seconds())


def run_scan(cfg):
    targets = targets_from_config(cfg)
    LOG.info("Targets: %s", ", ".join(targets))
    hosts = scan(cfg, targets)
    publish(cfg, targets, hosts)


def main():
    cfg = options()
    if cfg.get("delete_sensors", False):
        LOG.warning("Sensor cleanup mode enabled; scanning is skipped.")
        delete_managed_sensors(cfg)
        LOG.info("Cleanup complete. Disable delete_sensors in the app configuration and start HomeRadar again.")
        return

    if cfg.get("scan_on_start", True):
        try:
            run_scan(cfg)
        except Exception:
            LOG.exception("Startup scan failed")
    while True:
        delay = next_scan_seconds(cfg.get("scan_time", "03:15"))
        LOG.info("Next scan in %.0f seconds", delay)
        time.sleep(delay)
        try:
            run_scan(cfg)
        except Exception:
            LOG.exception("Scheduled scan failed")


if __name__ == "__main__":
    main()
