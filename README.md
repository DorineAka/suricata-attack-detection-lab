# Network Attack Detection Lab with Suricata IDS

A home lab that tests how well **Suricata**, a free, open-source intrusion detection system (IDS), detects common network attacks, and what it takes to close the gaps. Built as my End of Semester Project for a security course at Minnesota State University, Mankato (Fall 2026).

## Goal

Can free tools catch common attacks? I ran three types of attacks against a vulnerable machine, recorded which ones Suricata detected and which it missed, and then wrote my own rule to catch an attack the default rules missed.

## Lab Setup

| Machine | IP address | Role |
|---|---|---|
| Kali Linux | 192.168.56.101 | Attacker **and** IDS sensor (runs Suricata) |
| Metasploitable 2 | 192.168.56.102 | Target, an intentionally vulnerable Linux VM |

- **Hypervisor:** Oracle VirtualBox
- **Network:** host-only network (192.168.56.0/24), isolated from the internet and my home network
- **IDS:** Suricata 8.0.8 with the Emerging Threats (ET) Open ruleset, about 53,600 active rules

```
 +--------------------+      isolated host-only network      +--------------------+
 |    Kali Linux      | -----------------------------------> |  Metasploitable 2  |
 |  192.168.56.101    |                                      |  192.168.56.102    |
 | attacker + Suricata|                                      |      (target)      |
 +--------------------+                                      +--------------------+
```

Suricata runs on Kali itself. Because every attack leaves from Kali, Suricata sees all the attack traffic on Kali's own network interface, so a separate sensor VM isn't needed. This also kept the lab light enough for a laptop.

## Setup Steps

1. Installed Suricata on Kali and downloaded the ET Open rules with `sudo suricata-update`.
2. Moved both VMs onto a VirtualBox host-only network and confirmed they could reach each other (`ping`, 0% packet loss).
3. Started Suricata on the lab interface:
   ```bash
   sudo suricata -i eth0 -D
   ```
4. Ran each attack from Kali, then checked the alert log:
   ```bash
   sudo tail -n 30 /var/log/suricata/fast.log
   ```

## Attacks Tested

| # | Attack | Tool | Default ET rules | With my custom rule |
|---|---|---|---|---|
| 1 | Port and service scan | Nmap (`-sS -sV`) | ✅ Detected | — |
| 2 | FTP password brute-force | Hydra | ❌ **Missed** | ✅ Detected |
| 3 | Web vulnerability scan | Nikto | ✅ Detected (heavily) | — |

**Default rules detected 2 of 3 attacks. With one custom rule, all 3 were detected.**

### 1. Port scan (Nmap): detected

Suricata flagged the scan with `ET SCAN Possible Nmap User-Agent Observed` (Priority 1) when Nmap probed the web servers on ports 80 and 8180. It also raised a lower-priority protocol anomaly alert on the PostgreSQL port (5432).

### 2. FTP brute-force (Hydra): missed

Hydra guessed the FTP password (`msfadmin`) from a short password list. **The attack succeeded, and Suricata raised no alerts.** Each login attempt looks like a normal FTP login on its own, so no default signature matched.

*Side note:* an SSH brute-force attempt failed before any password was tried, because Metasploitable's 2007-era OpenSSH only supports encryption that modern Kali tools refuse to use. That attack failed because of a compatibility problem, not because anything defended against it.

### 3. Web vulnerability scan (Nikto): detected, with false positives

Nikto triggered many Priority 1 alerts (HTTP anomalies, admin page access, `ET EXPLOIT` signatures). Some alerts were for **D-Link, Cisco, F5 and Citrix exploits, even though none of those devices exist in the lab.** These are false positives: signatures match the request pattern, not whether the target is actually vulnerable.

## Closing the Gap: Custom Detection Rule

To catch the missed FTP brute-force, I wrote a rule that alerts when one source sends 5 or more FTP password attempts within 60 seconds (see [`rules/local.rules`](rules/local.rules)):

```
alert tcp any any -> 192.168.56.102 21 (msg:"LOCAL FTP Brute Force Attempt"; flow:to_server,established; content:"PASS"; detection_filter:track by_src, count 5, seconds 60; sid:1000001; rev:1;)
```

I loaded it alongside the ET ruleset:

```bash
sudo suricata -i eth0 -s /etc/suricata/rules/local.rules --pidfile /tmp/suri.pid -D
```

Then I re-ran the same Hydra attack, and the rule fired:

```
[**] [1:1000001:1] LOCAL FTP Brute Force Attempt [**] ... 192.168.56.101 -> 192.168.56.102:21
```

**The attack the default rules missed was now detected.**

## Screenshots

| | |
|---|---|
| Nmap scan detected | ![Nmap alerts](screenshots/nmap-alert.png) |
| FTP brute-force missed (no new alerts) | ![FTP missed](screenshots/ftp-missed.png) |
| Nikto scan detected | ![Nikto alerts](screenshots/nikto-alerts.png) |
| Custom rule catching the brute-force | ![Custom rule alert](screenshots/custom-rule-alert.png) |

## Key Findings

1. **Noisy attacks are easy to catch.** The port scan and web scan set off dozens of signatures.
2. **Quiet attacks slip through.** The brute-force looked like normal logins, so the default rules missed it.
3. **False positives are real.** Alerts for devices that aren't on the network show that analysts must read alerts, not just count them.
4. **Tuning closes the gap.** One custom rule turned a miss into a detection. Detection is never "install and done."

## Troubleshooting Notes

- **Kali couldn't install packages:** `/etc/apt/sources.list` only pointed to the install disc. Fixed by adding `deb http://kali.download/kali kali-rolling main contrib non-free non-free-firmware`.
- **Suricata wouldn't restart ("pidfile exists"):** a stale lock file was left behind. Fixed by starting Suricata with a new pidfile location (`--pidfile /tmp/suri.pid`).

## Skills Shown

IDS deployment and configuration · Signature-based detection · Writing custom Suricata rules · Log analysis (`fast.log`) · False-positive analysis · Attack simulation (Nmap, Hydra, Nikto) · VirtualBox network isolation · Linux troubleshooting

## Disclaimer

All testing was done in an isolated lab on virtual machines I own and control. Never run these tools against systems you don't have permission to test.
