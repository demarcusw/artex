---
name: nmap-scan
description: Use this skill when running any Nmap scan — host discovery, port scanning, service/OS detection, NSE scripts, or firewall/IDS evasion — against in-scope targets.
---

# Nmap Scanning

Run every Nmap scan through this skill. It covers scan-type selection, host discovery, port specification, service/OS detection, NSE scripts, timing and evasion, and output handling. Invoke it before running **any** `nmap` command.

## Golden rules

- Raw-packet scans (`-sS`, `-sF`, `-sN`, `-sX`, `-sA`, `-sW`, `-sM`, `-sI`) require root/Administrator. Without privileges Nmap silently falls back to `-sT` (full connect), which completes the TCP handshake and is noisy.
- **Never blind-run `nmap -A` on a subnet.** Enable only the detection you need (`-sV`, `-sC`, `-O`).
- Always write output to the intent working directory with `-oA <name>` (normal + XML + grepable in one pass) and ingest/parse the files instead of dumping raw stdout into context.
- Record discoveries with the ARTEX asset tools (`list_assets` / `record_fact`); never report an Nmap result as a confirmed vulnerability without manual verification.
- Respect task constraints: rate limits, timing windows, excluded hosts (`--exclude`).

## User-Agent policy (mandatory)

Any optional User-Agent value passed to an Nmap script or scan option **must be a standard browser User-Agent**, for example:

```
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36
```

```bash
nmap --script http-title --script-args http.useragent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36" -p 80,443 target
```

Never leave HTTP-touching NSE scripts on the default `Nmap Scripting Engine` User-Agent, and never invent a custom ARTEX-branded agent. (Repo-wide policy: see `HTTP_USER_AGENT.md`.)

## Workflow

1. **Host discovery first** on subnets:
   ```bash
   nmap -sn 10.0.0.0/24 -oA discovery          # ARP/ping sweep, no port scan
   nmap -PS22,80,443 -sn 10.0.0.0/24           # TCP SYN discovery when ping is filtered
   ```
   Use `-Pn` to skip discovery and port-scan directly when hosts are known-alive or ICMP is blocked. Use `-PR` on the local LAN. Use `-n` to skip DNS resolution.

2. **Port scan** with the right technique for the goal:
   | Scan | Flag | Use when |
   |---|---|---|
   | SYN (half-open) | `-sS` | Default fast scan with root; app logs never see it |
   | Connect | `-sT` | No root available |
   | UDP | `-sU` | Always scope it: `--top-ports 50` or explicit ports (`U:53,67,69,123,137,161,500,1900,5353`); full UDP sweeps take hours |
   | ACK | `-sA` | Map firewall rules (filtered vs unfiltered), **not** port discovery |
   | FIN / NULL / Xmas | `-sF` / `-sN` / `-sX` | Evade stateless SYN-only filters; useless against Windows/Cisco (they RST regardless → everything looks closed) |
   | Idle/zombie | `-sI` | Hide attribution or exploit trust; needs an idle host with incremental IP ID (verify with `--script ipidseq` or `-O`) |

   ```bash
   nmap -sS -p 1-65535 --min-rate 1000 -T4 -oA syn_full 10.0.0.5
   nmap -sU --top-ports 50 --max-retries 1 -T4 -oA udp_quick 10.0.0.5
   ```

   Port spec: `-p 22,80,443`, `-p-` (all 65535), `-F` (top 100), `--top-ports 2000`, `-p U:53,T:21-25,80`, or service names (`-p http,https`).

3. **Service/version and OS detection** on the open ports found:
   ```bash
   nmap -sV -sC -p 22,80,443 -oA services 10.0.0.5
   nmap -O --osscan-limit -oA osdetect 10.0.0.5
   ```
   - `-sV --version-intensity 0-9` (`--version-light` fast, `--version-all` thorough).
   - `-sC` runs the safe default NSE set. `-A` combines `-O -sV -sC --traceroute` — use it only when you want all four.

4. **NSE scripts** for targeted enumeration:
   ```bash
   nmap -sV --script "http-* and not intrusive" -p 80,443 -oA http_enum target
   nmap --script smb-enum-shares,smb-os-discovery -p 445 target
   nmap --script dns-brute domain.com
   ```
   - Wildcards (`--script "http-*"`), categories (`default`, `vuln`, `safe`, `intrusive`), and negation (`"not intrusive"`) are supported.
   - Pass arguments with `--script-args` (e.g. `http.useragent=...` per the User-Agent policy above).
   - Treat `vuln`/`intrusive` scripts as exploitation-adjacent: verify hits manually before `report_finding`.

5. **Timing and evasion** matched to the engagement's detection risk:
   | Template | Behavior | Use |
   |---|---|---|
   | `-T0` Paranoid | serial, 5 min between probes | Defeat threshold-based IDS; days for a /24 |
   | `-T1` Sneaky | serial, 15 s delay | Realistic stealth default |
   | `-T2` Polite | serial, 400 ms delay | Fragile networks |
   | `-T3` | parallel, dynamic | Default |
   | `-T4`/`-T5` | aggressive/insane | Speed, not stealth; fast reliable networks only |

   Evasion modifiers (stack with any scan type):
   - `-f` / `-ff` / `--mtu <n>`: fragment packets (beats legacy stateless ACLs; modern stateful firewalls reassemble).
   - `-D decoy1,ME,decoy2,RND:5`: decoys; useless with `-sT`/`-sV`/most NSE (needs full handshakes).
   - `-g 53` / `--source-port 53`: bypass "allow from port 53/80/443" ACLs.
   - `-S <ip> -e <iface> -Pn`: spoof source IP (you get no replies; noise/false-flag only).
   - `--spoof-mac 0|Apple|<prefix>`: L2 only, LAN engagements.
   - `--data-length <n>`: pad probes to defeat small-packet signatures.
   - `--badsum`: any reply reveals a middlebox (firewall/IDS) that answers before checksum validation; zero replies on a clean network is expected.
   - `--randomize-hosts`: shuffle target order on /24+ scans.
   - Explicit `--scan-delay`, `--max-parallelism`, `--min-rate`/`--max-rate`, `--max-retries`, `--host-timeout` override template defaults.

6. **Output and follow-up**:
   ```bash
   nmap -sS -oA scan1 10.0.0.5                 # all three formats
   nmap -sV -oN scan1.nmap --append-output ... # append on re-scan
   nmap --resume scan1.gnmap                   # resume interrupted scan
   ```
   - Parse the XML/grepable files for follow-up targeting (e.g. feed web ports to `api-recon`, banner hits to `nuclei-scan`).
   - `-open` shows only open ports; `--reason` explains each port state; `-v`/`-d` increase verbosity.

## Response interpretation quick reference

| Scan | Open | Closed | Filtered |
|---|---|---|---|
| `-sS` | SYN/ACK | RST/ACK | no response / ICMP unreachable |
| `-sF`/`-sN`/`-sX` | no response (`open\|filtered`) | RST | ICMP unreachable |
| `-sA` | `unfiltered` (RST) | `unfiltered` (RST) | no response / ICMP |
| `-sI` | zombie IP ID +2 | zombie IP ID +1 | zombie IP ID +1 |
| `-sU` | UDP reply (rare) | ICMP type 3 code 3 | ICMP type 3 codes 1/2/9/10/13; no response = `open\|filtered` |

## Escalation ladder

Default to this order and stop when the intent is satisfied:

1. `-sn` discovery → live hosts.
2. `-sS -F` or `--top-ports` on live hosts.
3. `-sS -p-` on interesting hosts.
4. `-sV -sC` on discovered open ports.
5. Targeted NSE categories (`http-*`, `smb-*`, `dns-*`, `vuln` only when tasked).
6. Stealth modifiers (`-T1`, decoys, source-port, fragmentation) only when detection risk or filtering actually demands them — pick techniques that match the threat model, not the most exotic flag available.
