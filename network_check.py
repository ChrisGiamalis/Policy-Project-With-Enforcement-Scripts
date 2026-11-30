"""
Network access check.

Decides whether a device may connect, based on the network requirements in the
accompanying cybersecurity policy: approved IP range, approved DNS resolver,
company VPN running, host firewall on, an EDR agent running, and a recent PASS
from compliance_check.py. Appends a JSON result (PASS/FAIL) to a log.

Missing or unreadable data counts as a failure (fail closed).

Usage:
    python network_check.py
    python network_check.py --log-dir ./logs --max-compliance-age-hours 24
"""

import argparse
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
from datetime import datetime, timedelta, timezone

SYSTEM = platform.system()
DEFAULT_LOG_DIR = (
    r"C:\ProgramData\DeviceCompliance" if SYSTEM == "Windows" else "/var/log/device_compliance"
)

# ---- Policy configuration: adjust to the organization's environment ----
APPROVED_NETWORKS = ["10.0.0.0/8", "192.168.1.0/24"]
APPROVED_DNS = ["8.8.8.8", "1.1.1.1"]
REQUIRED_VPN_PROCESSES = ["company_vpn"]  # process name(s) of the corporate VPN client
EDR_PROCESSES = [  # process names of approved EDR agents
    "msmpeng.exe", "mssense.exe",            # Microsoft Defender / Defender for Endpoint
    "csfalconservice.exe", "falcon-sensor",  # CrowdStrike Falcon
    "sentinelagent.exe", "sentinelagent",    # SentinelOne
]


def run(cmd, timeout=30):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc)


def running_processes():
    if SYSTEM == "Windows":
        code, out = run(["tasklist", "/fo", "csv", "/nh"])
    else:
        code, out = run(["ps", "-eo", "comm"])
    return None if code is None else out.lower()


def get_ip():
    """IP of the interface used for outbound traffic. UDP connect sends no packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 53))
            return s.getsockname()[0]
    except OSError:
        return None


def check_ip_range(ip):
    if not ip:
        return None
    addr = ipaddress.ip_address(ip)
    return any(addr in ipaddress.ip_network(net) for net in APPROVED_NETWORKS)


def check_dns():
    code, out = run(["nslookup", "example.com"])
    if code is None:
        return None
    # The first "Server"/"Address" block in nslookup output is the resolver in use.
    match = re.search(r"Address:\s*([0-9a-fA-F.:]+)", out)
    return bool(match) and match.group(1).split("#")[0] in APPROVED_DNS


def check_processes(names):
    procs = running_processes()
    if procs is None:
        return None
    return any(name.lower() in procs for name in names)


def check_firewall():
    if SYSTEM == "Windows":
        code, out = run(["netsh", "advfirewall", "show", "allprofiles", "state"])
        if code is None:
            return None
        states = re.findall(r"State\s+(ON|OFF)", out, re.IGNORECASE)
        return len(states) >= 3 and all(s.upper() == "ON" for s in states)
    if SYSTEM == "Darwin":
        code, out = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        return None if code is None else ("enabled" in out.lower() or "state = 1" in out.lower())
    code, out = run(["ufw", "status"])
    if code is None:
        return None
    return re.search(r"^Status:\s+active\b", out, re.MULTILINE) is not None


def load_device_compliance(log_dir, max_age_hours):
    """Latest compliance_check.py result, and whether it is a fresh PASS."""
    path = os.path.join(log_dir, "compliance_log.json")
    try:
        with open(path) as f:
            last = json.loads(f.readlines()[-1])
        age = datetime.now(timezone.utc) - datetime.fromisoformat(last["timestamp"])
    except (OSError, ValueError, IndexError, KeyError):
        return "MISSING", False
    if age > timedelta(hours=max_age_hours):
        return "STALE", False
    return last.get("status", "FAIL"), last.get("status") == "PASS"


def run_network_checks(log_dir, max_age_hours):
    ip = get_ip()
    compliance_status, compliance_ok = load_device_compliance(log_dir, max_age_hours)
    checks = {
        "ip_range_valid": check_ip_range(ip),
        "dns_valid": check_dns(),
        "vpn_connected": check_processes(REQUIRED_VPN_PROCESSES),
        "firewall_enabled": check_firewall(),
        "edr_running": check_processes(EDR_PROCESSES),
        "device_compliant": compliance_ok,
    }
    failed = [name for name, value in checks.items() if value is not True]
    result = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_name": platform.node(),
        "ip_address": ip,
        "device_compliance_status": compliance_status,
        "checks": checks,
        "failed_checks": failed,
        "status": "PASS" if not failed else "FAIL",
    }
    with open(os.path.join(log_dir, "network_log.json"), "a") as f:
        f.write(json.dumps(result) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description="Network access check")
    parser.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    parser.add_argument("--max-compliance-age-hours", type=float, default=24,
                        help="a compliance result older than this counts as a failure")
    args = parser.parse_args()
    os.makedirs(args.log_dir, exist_ok=True)
    result = run_network_checks(args.log_dir, args.max_compliance_age_hours)
    print(json.dumps(result, indent=4))
    raise SystemExit(0 if result["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
