# Changelog

All notable changes to RTT will be documented in this file.

## [0.8.0] - 2026-12-20

### Added
- Native cross-platform GPU GUI (`eframe`/`egui`) with Modern Dark, Modern Light, and High-Contrast Black themes, plus `[Session]` persistence (window geometry, lower-pane height, sort state, collapsed groups, and resized column widths).
- Asynchronous multi-host probing engine built on Tokio supporting **ICMPv4/v6**, **TCP** (`SYN -> SYN-ACK` with optional post-connect payload), and **UDP** (3-layer built-in preset & template catalog, 5-layer payload precedence, silent-port advisories, and the interactive `Manage UDP Payloads` modal).
- Explicit target URI scheme syntax (`icmp://`, `tcp://`, `udp://`) alongside implicit defaults (`IP/host` -> ICMP, `IP:Port` / `[IPv6]:Port` -> TCP, `@profile` / `#hex:` / `#text:` UDP overrides), CIDR blocks, IP ranges, IPv6 link-local `%zone` parsing, and collapsible `Group:` sections.
- Dual-stack and multi-homed network controls: IP address family preference (`Auto`, `IPv4 Only`, `IPv6 Only`), OS source interface binding (`-i`/`--interface` / GUI selector), IPv4 & IPv6 source address binding, and Path MTU Discovery / Don't Fragment (`IP_MTU_DISCOVER` / `IP_DONTFRAGMENT` / `IPV6_DONTFRAG`).
- Upper monitoring table with 24 configurable columns including incremental **Jitter** and **Welford StdDev**, conditional horizontal scrollbars, status pills, live search/status filters, and `[CustomMenu]` context actions.
- On-demand diagnostic windows launched from the host context menu: cross-platform **Traceroute** (`Trace Route...`) and local-subnet **ARP/NDP Neighbor Probe**.
- Fixed-height newest-first lower inspection pane with grouped status-change view, raw probe history with response-time hover tooltips, and real-time `egui_plot` latency chart with Mean (`Avg`), `Mean ± StdDev` legend lines, and per-sample hover tooltips.
- Local-subnet MAC resolution (`/proc/net/arp` + `ip -6 neigh`, Windows `SendARP`, macOS `arp -a -n`) with TTL-bounded in-memory cache (`45s` hits / `15s` misses).
- Continuous logging (CSV/Tab), periodic auto-export, synthesized PCM sound alerts, direct OS external command execution (`RTT_*` environment variables), and CLI automation switches (`/stext`, `/stab`, `/scomma`, `/stabular`, `/shtml`, `/sverhtml`, `/sxml`, `/sjson`, `/loadfile`, `/cfg`, `/savelangfile`, `--version`, `--stop-after`).
- Modular 4-layer crate architecture (`app`, `model`, `engine`, `ui`) and structured telemetry (`RTT_LOG` / `RUST_LOG`).
- `GPL-3.0-only` licensing (`LICENSE.md`), SPDX file headers, `NOTICE.md`, `THIRD_PARTY_LICENSES.txt`, and GPL legal notices in the About RTT dialog.
- Complete built-in English localization with full `rtt_lng.ini` override coverage across menus, dialogs, group counters, and lower-pane views.

### Security
- Eliminated shell invocation on external alert/menu commands: commands are tokenized before `%Variable%` expansion and rejected if `%Variable%` appears in the executable or shell/batch interpreter arguments.
- Disarmed external `/cfg <file>` automatic command execution alerts (`exec_on_fail`, `exec_on_success_after_fail`) at startup until explicitly approved in a confirmation dialog.
- Validated URLs against control characters before passing to the system browser and escaped all HTML/XML/CSV/INI outputs.
- Eliminated temporary audio files across all platforms: Linux streams in-memory WAV bytes over anonymous pipes (`pw-play`/`paplay`/`aplay`), macOS plays in-memory PCM directly via `AudioToolbox` (`AudioQueue`), and Windows invokes Win32 `Beep`.

### Fixed
- Guarded `strip_group_prefix` against panics on multi-byte UTF-8 lines ending or crossing byte index 6.
- Fixed `parse_macos_arp_line` to require `)` strictly after `(` before slicing IPv4 addresses.
- Surfaced `/loadfile` I/O failures as explicit errors in headless CLI exports and non-fatal status notifications in the GUI.
