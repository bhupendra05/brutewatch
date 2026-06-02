# brutewatch 🛡️🔍

**Point it at an `auth.log` — get back a list of attacks.** Offline SSH log triage for SOC analysts and incident responders: detects brute-force, password spraying, and the one that matters most — **a successful login *after* a flood of failures** (a likely compromise).

[![Python](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

```text
$ brutewatch /var/log/auth.log

brutewatch — parsed 1,284 auth events
Found 3 incident(s):

  🚨 [CRITICAL] credential_compromise  (198.51.100.23, x6)
        6 failed attempts then SUCCESSFUL login as 'admin' from 198.51.100.23 — likely compromised.
  🔴 [HIGH] user_enumeration  (192.0.2.50, x6)
        192.0.2.50 tried 6 distinct usernames — password spraying / user enumeration.
  🟠 [MEDIUM] brute_force  (203.0.113.66, x12)
        12 failed logins from 203.0.113.66 across 1 user(s).
```

## What it detects

| Pattern | Meaning |
|---------|---------|
| 🚨 **credential_compromise** | Many failures → then a **success** from the same IP (a likely breach) |
| 🔴 **user_enumeration / spray** | One IP trying many usernames |
| 🔴 **distributed_bruteforce** | One user hammered from many IPs |
| 🟠 **brute_force** | An IP exceeding the failed-login threshold |

## Why

`fail2ban`/CrowdSec *block* attacks in real time. After an incident, you still need to *triage the log* — what got hit, from where, and did anyone get in? `brutewatch` answers that in one command, **100% offline** (logs never leave the box).

## Usage

```bash
brutewatch /var/log/auth.log            # human report
brutewatch auth.log --json              # for SIEM ingestion
cat auth.log | brutewatch -             # stdin
brutewatch auth.log --brute 20 --spray 8
```

Exit code: `0` clean · `1` low/medium · `2` high/critical — gate a pipeline on it.

## Install
```bash
pip install brutewatch
```

## License
MIT
