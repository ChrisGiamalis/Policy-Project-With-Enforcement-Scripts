# Cybersecurity Policy + Enforcement Scripts

A written cybersecurity policy paired with Python scripts that enforce its technical controls on endpoints. The policy sets the rules. The scripts check whether a device actually follows them and decide whether it should be allowed on the network.

**Policy document:** [Cybersecurity Policy (Google Doc)](https://docs.google.com/document/d/1FRNbr2mAqNvO7STh5hFUIkFxMC8FdGUcxyIhqF2Mu7s/view)

## How it works

```
compliance_check.py  ──►  compliance_log.json  ──►  network_check.py  ──►  PASS / FAIL for network access
   (device posture)          (latest result)          (network + posture gate)
```

1. **`compliance_check.py`** checks the device's security posture and appends a JSON result to `compliance_log.json`.
2. **`network_check.py`** checks network conditions and reads the latest compliance result. A device only passes if every network check passes **and** it has a compliance PASS from the last 24 hours.

Both scripts **fail closed**: if a check can't be run or its result can't be read, it counts as a failure, not a pass.

## What gets checked

### Device compliance (`compliance_check.py`)

| Check | Windows | macOS | Linux | Reference control |
|---|---|---|---|---|
| Disk encryption | BitLocker protection on (`manage-bde`) | FileVault on (`fdesetup`) | LUKS/dm-crypt volume present (`lsblk`) | CIS v8 3.6 |
| Host firewall | All three profiles on (`netsh`) | Application firewall enabled | `ufw` active or `firewalld` running | CIS v8 4.5 |
| OS updates | No pending updates (Windows Update API) | `softwareupdate -l` | `apt-get -s upgrade` / `dnf check-update` | CIS v8 7.3 |
| Secure Boot | `Confirm-SecureBootUEFI` | Not applicable | `mokutil --sb-state` | NIST 800-53 SI-7 |
| Prohibited software | Registry uninstall keys | `/Applications` | Package list, `/usr/bin`, `/opt` | CIS v8 2.3 |
| Critical file integrity | SHA-256 vs. recorded baseline (`hosts`, plus `passwd`/`sudoers` on Unix) | | | NIST 800-53 SI-7 |

### Network access (`network_check.py`)

| Check | How |
|---|---|
| Approved IP range | Outbound interface IP inside `APPROVED_NETWORKS` (CIDR) |
| Approved DNS resolver | Resolver reported by `nslookup` is in `APPROVED_DNS` |
| VPN connected | Corporate VPN client process running (CIS v8 12.7) |
| Host firewall | Same logic as the compliance check |
| EDR running | Defender, CrowdStrike Falcon, or SentinelOne agent process running (CIS v8 10.1) |
| Device compliant | Latest compliance result is PASS and less than 24 hours old |

Control references are CIS Controls v8 and NIST SP 800-53 safeguards, included for orientation. The policy document defines the actual requirements.

## Usage

Run from an elevated prompt (Administrator on Windows, `sudo` on macOS/Linux). Python 3.8+, standard library only.

```bash
# 1. One time, on a known-good device: record trusted hashes of critical files
python compliance_check.py --init-baseline

# 2. Device posture check
python compliance_check.py

# 3. Network access decision
python network_check.py
```

Options:

- `--log-dir PATH` stores logs and the baseline somewhere other than the default (`C:\ProgramData\DeviceCompliance` or `/var/log/device_compliance`). Use the same value for both scripts.
- `--max-compliance-age-hours N` (network check) changes how recent the compliance PASS must be. Default 24.

Both scripts exit with code `0` on PASS and `1` on FAIL, so they can be wired into a scheduler, login script, or NAC workflow.

### Example output

```json
{
    "timestamp": "2026-11-30T19:31:54+00:00",
    "device_name": "LAPTOP-042",
    "checks": {
        "disk_encryption": true,
        "firewall_enabled": true,
        "updates_current": false,
        "secure_boot": true,
        "no_prohibited_software": true,
        "critical_file_integrity": true
    },
    "failed_checks": ["updates_current"],
    "status": "FAIL"
}
```

## Configuration

Organization-specific values are constants at the top of each script:

- `compliance_check.py`: `PROHIBITED_SOFTWARE`, `CRITICAL_FILES`
- `network_check.py`: `APPROVED_NETWORKS`, `APPROVED_DNS`, `REQUIRED_VPN_PROCESSES`, `EDR_PROCESSES`

## Tests

```bash
python -m unittest discover tests
```

The tests mock command output, so they run on any OS. They cover firewall, update, DNS, and file-integrity parsing, plus the fail-closed and stale-result behavior.

## Limitations

- Process-name checks (VPN, EDR) confirm an agent is running, not that it is healthy or connected to its console. Production NAC would query the EDR/VPN platform's API.
- The disk encryption check on Linux confirms an encrypted volume exists, not that it holds the root filesystem.
- The file-integrity baseline is stored locally. In production it should be signed or kept off-device so an attacker can't rewrite it.
- This is a portfolio project that demonstrates policy-to-control mapping. It is not a replacement for MDM, EDR, or a commercial NAC product.
