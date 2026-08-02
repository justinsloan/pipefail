# Pipefail

A lightweight network and device monitor built with **bash** and a **Tcl/Tk** GUI. Track hosts by ICMP ping, check printers over SNMP, and watch any custom SNMP OID — including live interface throughput. All from a single self-contained script.

---

## Features

- **Multi-host monitoring** with a live, persistent GUI table
- **Per-host check intervals** — hammer critical links every second, poll quiet devices every few minutes
- **Parallel probing** — a slow or dead host never blocks the others
- **Three host types:**
  - `ping` — ICMP up/down with latency
  - `printer` — SNMP printer status, console message, alerts (jam / paper / toner), and toner level
  - `snmp-oid` — monitor any custom OID (switches, UPSes, servers)
- **Value conversion for custom OIDs:**
  - Raw value
  - Bytes → megabits (cumulative)
  - **Rate mode** — live throughput in Mbps from sampled counter deltas
- **State-change notifications** — desktop alerts on UP↔DOWN transitions via `notify-send`
- **Event log** — timestamped history of every status change, viewable in-app
- **Persistent config** — host list survives restarts

---

## Requirements

| Dependency | Purpose | Install (Debian/Ubuntu) |
|---|---|---|
| `tk` (`wish`) | GUI | `sudo apt install tk` |
| `iputils-ping` | ICMP checks | usually preinstalled |
| `snmp` | SNMP checks | `sudo apt install snmp` |
| `libnotify-bin` | Desktop notifications | `sudo apt install libnotify-bin` |

Fedora/RHEL: `sudo dnf install tk net-snmp-utils libnotify`

> `ping` is required; `snmp` and `libnotify-bin` are optional (those features degrade gracefully if missing).

---

## Usage

```bash
chmod +x pipefail.sh
./pipefail.sh
