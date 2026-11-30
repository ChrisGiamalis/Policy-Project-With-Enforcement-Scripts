"""
Device compliance check.

Technical enforcement for the device security requirements in the accompanying
cybersecurity policy. Checks disk encryption, host firewall, pending OS updates,
Secure Boot, prohibited software, and the integrity of critical system files,
then appends a JSON result (PASS/FAIL) to a log that network_check.py reads.

Each check returns one of:
    True            requirement met
    False           requirement not met
    None            could not be determined (treated as a failure: fail closed)
    "not_applicable" check does not apply to this OS (excluded from the verdict)

Usage (run as Administrator / root):
    python compliance_check.py --init-baseline   # record trusted file hashes once
    python compliance_check.py                   # run all checks
    python compliance_check.py --log-dir ./logs  # write logs somewhere else
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
from datetime import datetime, timezone

SYSTEM = platform.system()  # "Windows", "Darwin" (macOS), or "Linux"
NA = "not_applicable"

DEFAULT_LOG_DIR = (
    r"C:\ProgramData\DeviceCompliance" if SYSTEM == "Windows" else "/var/log/device_compliance"
)

# Software the policy prohibits. Matched case-insensitively against installed program names.
PROHIBITED_SOFTWARE = [
    "utorrent",
    "bittorrent",
    "tor browser",
    "torbrowser",
]

# Files whose unexpected modification indicates tampering.
CRITICAL_FILES = {
    "Windows": [r"C:\Windows\System32\drivers\etc\hosts"],
    "Darwin": ["/etc/hosts", "/etc/sudoers"],
    "Linux": ["/etc/hosts", "/etc/passwd", "/etc/sudoers"],
}.get(SYSTEM, [])


def run(cmd, timeout=60):
    """Run a command and return (returncode, combined output). Never raises."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc)


def powershell(command):
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command])


def sha256_file(path):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


# ---------------------------------------------------------------- checks

def check_disk_encryption():
    if SYSTEM == "Windows":
        code, out = run(["manage-bde", "-status", os.environ.get("SystemDrive", "C:")])
        if code is None:
            return None
        return bool(re.search(r"Protection Status:\s+Protection On", out))
    if SYSTEM == "Darwin":
        code, out = run(["fdesetup", "status"])
        return None if code is None else "FileVault is On" in out
    if SYSTEM == "Linux":
        # Any LUKS/dm-crypt device present. A stricter policy could require the root mount specifically.
        code, out = run(["lsblk", "-rno", "TYPE"])
        return None if code is None else "crypt" in out.split()
    return None


def check_firewall():
    if SYSTEM == "Windows":
        code, out = run(["netsh", "advfirewall", "show", "allprofiles", "state"])
        if code is None:
            return None
        states = re.findall(r"State\s+(ON|OFF)", out, re.IGNORECASE)
        # Domain, Private and Public profiles must all be on.
        return len(states) >= 3 and all(s.upper() == "ON" for s in states)
    if SYSTEM == "Darwin":
        code, out = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        if code is None:
            return None
        return "enabled" in out.lower() or "state = 1" in out.lower()
    if SYSTEM == "Linux":
        if shutil.which("ufw"):
            code, out = run(["ufw", "status"])
            if code is not None:
                return re.search(r"^Status:\s+active\b", out, re.MULTILINE) is not None
        if shutil.which("firewall-cmd"):
            code, out = run(["firewall-cmd", "--state"])
            if code is not None:
                return out.strip() == "running"
        return None
    return None


def check_updates():
    """True when no OS updates are pending."""
    if SYSTEM == "Windows":
        code, out = powershell(
            "(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()"
            ".Search('IsInstalled=0 and IsHidden=0 and Type=''Software''').Updates.Count"
        )
        if code != 0 or not out.strip().isdigit():
            return None
        return int(out.strip()) == 0
    if SYSTEM == "Darwin":
        code, out = run(["softwareupdate", "-l"], timeout=300)
        return None if code is None else "No new software available" in out
    if SYSTEM == "Linux":
        if shutil.which("apt-get"):
            # Simulated upgrade: lists what would be installed without changing anything.
            code, out = run(["apt-get", "-s", "upgrade"], timeout=300)
            if code is None:
                return None
            return not any(line.startswith("Inst ") for line in out.splitlines())
        if shutil.which("dnf"):
            code, _ = run(["dnf", "-q", "check-update"], timeout=300)
            # dnf: 0 = up to date, 100 = updates available, other = error
            return {0: True, 100: False}.get(code)
        return None
    return None


def check_secure_boot():
    if SYSTEM == "Windows":
        code, out = powershell("Confirm-SecureBootUEFI")
        if code is None or ("True" not in out and "False" not in out):
            return None
        return "True" in out
    if SYSTEM == "Linux":
        if not shutil.which("mokutil"):
            return None
        code, out = run(["mokutil", "--sb-state"])
        return None if code is None else "SecureBoot enabled" in out
    # macOS Secure Boot is managed by Apple firmware and not reliably queryable from userland.
    return NA


def installed_programs():
    if SYSTEM == "Windows":
        code, out = powershell(
            "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
            "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
            "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue"
            " | Select-Object -ExpandProperty DisplayName"
        )
        return None if code is None else out.lower()
    if SYSTEM == "Darwin":
        try:
            return "\n".join(os.listdir("/Applications")).lower()
        except OSError:
            return None
    if SYSTEM == "Linux":
        names = []
        if shutil.which("dpkg-query"):
            _, out = run(["dpkg-query", "-W", "-f=${Package}\n"])
            names.append(out)
        elif shutil.which("rpm"):
            _, out = run(["rpm", "-qa", "--qf", "%{NAME}\n"])
            names.append(out)
        for d in ("/usr/bin", "/opt"):
            try:
                names.append("\n".join(os.listdir(d)))
            except OSError:
                pass
        return "\n".join(names).lower() if names else None
    return None


def check_no_prohibited_software():
    """True when none of PROHIBITED_SOFTWARE is installed. Returns (result, matches)."""
    installed = installed_programs()
    if installed is None:
        return None, []
    found = [app for app in PROHIBITED_SOFTWARE if app.lower() in installed]
    return not found, found


def check_file_integrity(baseline_path):
    """True when every critical file matches its recorded baseline hash. Returns (result, changed)."""
    try:
        with open(baseline_path) as f:
            baseline = json.load(f)
    except (OSError, ValueError):
        return None, ["baseline missing: run with --init-baseline"]
    changed = []
    for path in CRITICAL_FILES:
        current = sha256_file(path)
        if current is None or current != baseline.get(path):
            changed.append(path)
    return not changed, changed


def init_baseline(baseline_path):
    baseline = {p: sha256_file(p) for p in CRITICAL_FILES}
    missing = [p for p, h in baseline.items() if h is None]
    with open(baseline_path, "w") as f:
        json.dump(baseline, f, indent=2)
    print(f"Baseline written to {baseline_path} for {len(baseline)} file(s).")
    if missing:
        print("Could not read (check permissions):", ", ".join(missing))


# ---------------------------------------------------------------- main

def run_checks(log_dir):
    baseline_path = os.path.join(log_dir, "file_baseline.json")
    no_prohibited, prohibited_found = check_no_prohibited_software()
    integrity_ok, integrity_changed = check_file_integrity(baseline_path)

    checks = {
        "disk_encryption": check_disk_encryption(),
        "firewall_enabled": check_firewall(),
        "updates_current": check_updates(),
        "secure_boot": check_secure_boot(),
        "no_prohibited_software": no_prohibited,
        "critical_file_integrity": integrity_ok,
    }
    failed = [name for name, value in checks.items() if value is not True and value != NA]

    result = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_name": platform.node(),
        "os": platform.platform(),
        "checks": checks,
        "details": {
            "prohibited_software_found": prohibited_found,
            "integrity_changed_or_unreadable": integrity_changed,
        },
        "failed_checks": failed,
        "status": "PASS" if not failed else "FAIL",
    }

    with open(os.path.join(log_dir, "compliance_log.json"), "a") as f:
        f.write(json.dumps(result) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description="Device compliance check")
    parser.add_argument("--log-dir", default=DEFAULT_LOG_DIR, help="where logs and the baseline are stored")
    parser.add_argument("--init-baseline", action="store_true", help="record trusted hashes of critical files")
    args = parser.parse_args()
    os.makedirs(args.log_dir, exist_ok=True)

    if args.init_baseline:
        init_baseline(os.path.join(args.log_dir, "file_baseline.json"))
        return
    result = run_checks(args.log_dir)
    print(json.dumps(result, indent=4))
    raise SystemExit(0 if result["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
