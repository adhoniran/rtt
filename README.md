# RTT

**RTT** is a cross-platform, asynchronous multi-host **ICMPv4 / ICMPv6, TCP, and UDP** network monitor written in **Rust + Tokio**, featuring a native GPU-accelerated desktop UI built with **eframe / egui** (no Electron or WebView) for **Linux, Windows, and macOS**.

Inspired by classic multi-host ping workflows and compatible with `PingInfoView`-style INI configuration keys, translation templates (`rtt_lng.ini`), and headless CLI export switches, RTT is an independent clean-room implementation licensed under **`GPL-3.0-only`**.

---

## Key Features

### Multi-Protocol Asynchronous Probing
- **ICMPv4 & ICMPv6:** Raw/unprivileged asynchronous datagram/socket probes on Linux/macOS (with `LC_ALL=C ping` fallback when OS permissions disallow raw/unprivileged ICMP sockets) and reused native Win32 `IcmpCreateFile` / `Icmp6CreateFile` handles on Windows.
- **TCP Reachability (`SYN -> SYN-ACK`):** Asynchronous non-blocking connect latency measurement with optional post-connect UTF-8 payload transmission (`tcp_payload` / `/TcpPayload`).
- **UDP Reachability & 3-Layer Payload Catalog:** Connected async UDP probes paired with a 5-layer payload precedence engine:
  1. Per-target inline override (`#hex:...`, `#text:...`, or `@profile_name`).
  2. Port-bound custom profile in `[UdpPayloads]`.
  3. Built-in **Layer A** presets (including dynamic per-probe generators with fresh TxIDs/nonces/padding for QUIC GREASE 1200B on UDP `443`/`853`, DNS `53`, SNMPv3 Discovery `161`, STUN `3478`, SIP `5060`, mDNS `5353`, CoAP `5683`, plus static RFC presets for Echo `7`, Daytime `13`, Time `37`, TFTP `69`, SunRPC `111`, NTPv3 `123`, NetBIOS-NS `137`, CLDAP `389`, SLPv2 `427`, IPMI `623`, MS-SQL Browser `1434`, SSDP `1900`, IAX2 `4569`, and NAT-PMP `5351`).
  4. Global fallback payload (`UdpCustomPayload` / `/UdpPayload`).
  5. Generic fill matching `BufferSize`.
  - Includes **Layer B** on-demand protocol templates (VPN/Auth, Admin/Storage/Legacy, OT/Industrial/Telecom/Games) and **Layer C** advisories for known silent/unidirectional UDP ports inside the **Manage UDP Payloads** window.

### Dual-Stack, Interface Binding & Path MTU
- **IP Family Filtering:** `Auto`, `IPv4 Only` (`-4` / `--ipv4` / `/ipv4`), or `IPv6 Only` (`-6` / `--ipv6` / `/ipv6`) for both literal IPs and DNS lookups.
- **Source & Interface Control:** OS network interface enumeration and binding (`SourceInterface` / `-i` / `--interface`), IPv4 and IPv6 source address binding, and IPv6 link-local `%zone` resolution (`fe80::1%eth0`).
- **Don't Fragment / PMTUD:** Configurable across ICMP, TCP, and UDP sockets (`IP_MTU_DISCOVER` / `IP_DONTFRAGMENT` / `IPV6_DONTFRAG`).

### On-Demand Diagnostics (Host Context Menu)
- **Trace Route (`Trace Route...`):** Dedicated non-blocking Traceroute window supporting configurable max hops (`1..=64`), per-hop timeouts, reverse DNS toggle, live 3-probe columns, clipboard copy, and native multi-OS backends (Linux `MSG_ERRQUEUE` / UDP+ICMP, macOS/BSD fallback, Windows `IcmpSendEcho` / `Icmp6SendEcho2`).
- **Local Neighbor Probe (`Probe Neighbor (ARP / NDP)...`):** On-demand Layer-2 reachability check and MAC inspection via Linux Netlink `RTM_GETNEIGH`, Windows `SendARP` / `ResolveIpNetEntry2`, and macOS `arp` / `ndp` (triggered by an unprivileged `UDP:9` stimulus).
- **Passive Local MAC Resolution:** Periodic batch MAC lookup with a TTL-bounded in-memory cache (`45s` hits / `15s` misses).

### Native Desktop Interface
- **Themes & Typography:** **Modern Dark**, **Modern Light**, and **Black Background (High Contrast)** themes with adjustable font size (`10..=22` pt) and optional monospace mode.
- **24 Configurable Upper-Table Columns:** Order, Host Name, IP Address, Reply IP Address, MAC Address, Succeed/Failed/Total counts, Consecutive/Max Consecutive Failures & Time, `% Failed`, Last Status/Time/TTL, Average/Min/Max RTT, incremental **Jitter**, **Welford StdDev**, Last Succeed/Failed timestamps, Description, and Disabled flag.
- **Table UX:** Collapsible `Group:` headers, sortable columns, search filter (host, IP, MAC, description), display filters (*All*, *Succeeded*, *Failed*), zebra striping, status pills, persisted column widths, and conditional horizontal scrollbars.
- **Fixed-Height Lower Inspection Pane:**
  - *Ping History* tab displaying newest entries on top (*All Pings*, *Status Changes Only*, *Failed Only*, or *Disabled* to save RAM) with hover RTT tooltips and conditional horizontal scrolling.
  - *Latency Chart* tab (`egui_plot`) plotting sample RTTs, failed samples, horizontal reference lines for **Mean (`Avg`)** and **`Mean ± StdDev`**, and per-point hover tooltips showing timestamp and response time.
- **Session Persistence (`[Session]`):** Saves window size/position/maximized state, lower-pane height, table sort state, collapsed groups, resized column widths, and Traceroute preferences.

### Security, Sound Alerts, Logging & Localization
- **Shell-Free Command Execution:** External alert commands (`exec_on_fail` / `exec_on_success_after_fail`) and `[CustomMenu]` actions tokenize arguments *before* `%Variable%` expansion and execute via direct OS `Command` (`argv`), blocking `%Var%` inside executables (`tokens[0]`) and shell/script interpreters (`sh`, `bash`, `powershell`, `cmd.exe`, `.bat`/`.cmd`).
- **Untrusted `/cfg` Safeguard:** Launching with `/cfg <file>` automatically disarms `exec_on_fail` and `exec_on_success_after_fail` until the user reviews and approves them in a modal confirmation prompt.
- **In-Memory Audio Alerts (Zero Temp Files):** Synthesizes alert tones (`SystemDefault`, `ShortAlert`, `DoubleBeep`, `RecoveryChime`) in memory—streaming RIFF/WAV over anonymous `stdin` pipes on Linux (`pw-play`, `paplay`, `aplay` with BEL fallback), native `AudioToolbox` `AudioQueue` on macOS, and Win32 `Beep` on Windows—coalesced against overlapping burst collisions.
- **Exports & Continuous Logging:** 8 export formats (Plain Text, Tab, CSV, Tabular, HTML Horizontal, HTML Vertical, XML, JSON), continuous CSV/Tab logging, periodic auto-export, and full runtime localization via `rtt_lng.ini` (`/savelangfile`).

---

## Target Input Syntax

Hosts can be entered in **Ping Options (`F4`)**, loaded via `/loadfile <file>`, or dropped onto the application window.

```text
# Comments start with '#'
Group: Edge & DNS
1.1.1.1                        Cloudflare DNS (default: ICMP)
icmp://8.8.8.8                 Explicit ICMPv4
8.8.8.8/icmp                   Suffix ICMPv4
1.1.1.1:443                    Explicit TCP port (default for host:port)
tcp://github.com:443           Explicit TCP URI
[2606:4700:4700::1111]:443     IPv6 TCP endpoint
[fe80::1%eth0]:443             IPv6 link-local endpoint with scope zone

Group: UDP Services
udp://1.1.1.1:53               UDP using built-in DNS root query preset
udp://1.1.1.1:443              UDP using built-in QUIC 1200B GREASE preset
127.0.0.1:5000/udp             Suffix UDP syntax
udp://127.0.0.1:9000@myprof    UDP bound to custom profile in [UdpPayloads]
udp://127.0.0.1:9001#hex:0102  UDP with inline hex payload
udp://127.0.0.1:9002#text:HI\n UDP with inline escaped text payload

Group: Subnets
192.168.1.0/29                 CIDR expansion (optional skip first/last)
192.168.1.10-192.168.1.15      IPv4 range expansion
```

---

## Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `F4` | Open **Ping Options** |
| `F5` | Toggle **Start / Stop** sweeps |
| `F8` | **Reset** host counters and history |
| `F9` | Open **Advanced Options** |
| `Space` | Enable / disable selected hosts |
| `Ctrl+C` / `Cmd+C` | Copy selected rows (TSV) to clipboard |
| `Ctrl+S` / `Cmd+S` | Export selected (or all) rows |
| `Ctrl+O` / `Cmd+O` | Load target list from file |

---

## CLI Reference

```bash
rtt [options]
```

### Headless Export & Timed Runs

| Flag | Description |
| :--- | :--- |
| `/stext <file>` | Save results to plain text file and exit |
| `/stab <file>` | Save results to tab-delimited file and exit |
| `/scomma <file>` | Save results to comma-delimited CSV file and exit |
| `/stabular <file>` | Save results to aligned tabular text file and exit |
| `/shtml <file>` | Save results to horizontal HTML report and exit |
| `/sverhtml <file>` | Save results to vertical HTML report and exit |
| `/sxml <file>` | Save results to XML file and exit |
| `/sjson <file>` | Save results to JSON file and exit |
| `--stop-after <N\|Ns>` | Stop after `N` sweeps or `N` seconds (e.g. `3`, `30s`, `2m`) |

### Configuration, Network & Utility Flags

| Flag | Description |
| :--- | :--- |
| `/loadfile <file>` | Load hostnames, IPs, endpoints, CIDR blocks, or groups from `<file>` |
| `/cfg <file>` | Load/save an alternate `rtt.cfg` configuration file |
| `/savelangfile [file]` | Generate an `rtt_lng.ini` translation template and exit |
| `/PingTimeout <ms>` | Ping timeout in milliseconds |
| `/PingEvery <0\|1>` | Enable (`1`) or disable (`0`) periodic sweeps |
| `/PingEverySeconds <sec>` | Sweep interval in seconds |
| `/IPHostDescFormat <0\|1>` | Enable (`1`) or disable (`0`) `IP-Host Description` and `Group:` parsing |
| `-4`, `--ipv4`, `/ipv4` | Restrict name resolution and probes to IPv4 |
| `-6`, `--ipv6`, `/ipv6` | Restrict name resolution and probes to IPv6 |
| `-i`, `--interface <name>` | Bind outgoing probes to a specific OS network interface |
| `/UdpPayload <data>` | Override global fallback UDP payload (`hex:...` or escaped text) |
| `/TcpPayload <data>` | Optional UTF-8 payload written after TCP connect completes |
| `/<CfgKey> <value>` | Override any `rtt.cfg` key (e.g. `/BlackBackground 1`) |
| `-v`, `--version` | Show version, platform target, and `GPL-3.0-only` license summary |
| `-h`, `--help`, `/?` | Print CLI help |

### Examples

```bash
rtt --version
rtt /loadfile hosts.txt /IPHostDescFormat 1 /shtml status.html
rtt /loadfile hosts.txt --stop-after 3 /scomma report.csv
rtt -4 -i eth0 /loadfile hosts.txt /sjson snapshot.json
rtt /savelangfile rtt_lng.ini
```

---

## Configuration, Variables & Telemetry

- **Configuration Path Resolution (`rtt.cfg`):**
  1. Adjacent `rtt.cfg` next to the executable if present (portable mode).
  2. Otherwise the OS config directory (`~/.config/rtt/rtt.cfg` on Linux, platform equivalent on Windows/macOS).
  - INI sections: `[General]`, `[Advanced]`, `[View]`, `[Session]`, `[CustomMenu]`, `[UdpPayloads]`, and `[Overrides]`.
- **Placeholders & `RTT_*` Environment Variables:**
  - External commands and `[CustomMenu]` entries accept `%HostName%`, `%IPAddress%`, `%ReplyIPAddress%`, `%MACAddress%`, `%Description%`, `%ConsecutiveFailedCount%`, `%LastPingStatus%`, `%LastPingTime%`, `%LastFailedOn%`, and any column variable name.
  - Child processes automatically receive sanitized `RTT_*` environment variables (e.g. `RTT_HOSTNAME`, `RTT_IP_ADDRESS`, `RTT_JITTER`, `RTT_STDDEV_PING_TIME`). Inside explicit shell commands (`sh -c`, `cmd.exe`, `.bat`/`.cmd`), use `$RTT_*` or `%RTT_*%`/`!RTT_*!` instead of `%Var%`.
  - Example direct command without shell: `notify-send "Ping failed" "%HostName% (%IPAddress%)"`
  - Example shell command using `RTT_*`: `sh -c 'logger -t rtt "$RTT_HOSTNAME $RTT_LAST_PING_STATUS"'`
- **Structured Logging (`RTT_LOG` / `RUST_LOG`):** Defaults to `warn` for `rtt` and `error` for third-party crates; supports levels `off`, `error`, `warn`, `info`, `debug`, `trace` (e.g. `RTT_LOG=debug ./rtt`).

---

## Project Architecture (`src/`)

- `src/app/` — CLI parser (`cli`), INI persistence (`config/`), report exporters (`export/`), localization (`i18n`), and `tracing` telemetry (`telemetry`).
- `src/model/` — Target & protocol definitions (`target`), configuration models (`options`), 24 column definitions (`columns`), host state & Welford statistics (`host_state`), UDP codec (`udp_payload`), variable substitution (`command_vars`), and URI/CIDR parsers (`parser/`).
- `src/engine/` — Tokio sweep loop & headless runners (`orchestrator`), shared socket options (`socket_opts`), ICMPv4/v6 (`icmp/`), TCP (`tcp`), UDP probes & catalog (`udp/`), DNS & OS interface discovery (`network/`), Traceroute (`route/`), L2 neighbor cache & probes (`neighbor/`), in-memory alert audio (`audio/`), and shell-free command execution (`external_exec`).
- `src/ui/` — Main `eframe::App` shell (`mod.rs`), palettes & typography (`theme`), native `rfd` async file jobs (`file_jobs`), menu/toolbar/KPIs/shortcuts (`chrome/`), upper & lower tables + latency chart (`table/`), and modal dialogs (`dialogs/`).

---

## Building, Running & Testing

### Linux Build Dependencies (Debian / Ubuntu)

```bash
sudo apt-get update && sudo apt-get install -y --no-install-recommends \
  pkg-config libx11-dev libxcb-render0-dev libxcb-shape0-dev \
  libxcb-xfixes0-dev libxkbcommon-dev libwayland-dev libgl-dev
```

*(Note: Linux builds have **no** compile- or link-time dependency on `libasound2-dev`; audio playback uses optional runtime audio CLI pipes or terminal BEL fallback.)*

### Build, Lint & Test

```bash
cargo fmt --all --check
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --release
```

Run the compiled GUI binary:

```bash
cargo run --locked --release
```

---

## License & Legal Notices

Copyright (C) 2027 Adhoniran Gomes

RTT is licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)**.
See [LICENSE.md](LICENSE.md), [NOTICE.md](NOTICE.md), [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt), and [CHANGELOG.md](CHANGELOG.md) for full license terms, clean-room notices, third-party crate inventories, and release history.
