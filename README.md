# RTT

**RTT** is a cross-platform command-line network diagnostic for measuring reachability and round-trip time with ICMP, TCP, UDP, ARP, IPv6 Neighbor Discovery (NDP), and traceroute. It reports each probe with its target, resolved address, outcome, and timing, followed by a summary of the run.

> RTT is a diagnostic tool, not a guarantee of application health. A successful network probe does not necessarily mean that a service is functioning correctly, and a timeout does not always mean that the host is offline.

## Contents

- [Highlights](#highlights)
- [Quick start](#quick-start)
- [Probe modes](#probe-modes)
- [Output and measurements](#output-and-measurements)
- [Option compatibility](#option-compatibility)
- [Platform behavior and privileges](#platform-behavior-and-privileges)
- [Build from source](#build-from-source)
- [Testing](#testing)
- [Gitflow and GitHub Actions](#gitflow-and-github-actions)
- [Contributing](#contributing)
- [License](#license)
- [Further documentation](#further-documentation)

## Highlights

- Multiple probe types for host, transport, and local-link diagnostics.
- IPv4 and IPv6 selection, including IPv6 link-local scope handling.
- Configurable probe count, interval, timeout, interface, and payload where supported.
- Per-probe output and summaries with loss, RTT minimum/average/maximum, and population standard deviation; optional sequence-ordered jitter.
- Traceroute with three probes per hop and per-probe responding addresses.
- Structured internal probe events rendered by the CLI, keeping protocol execution separate from console presentation.
- Native test execution on Linux, Windows, and macOS in GitHub Actions.

## Quick start

Download a release archive for your operating system and architecture from the GitHub Releases page, or build from source as described below. Release archives contain the executable and `LICENSE.md`.

```bash
./bin/rtt --help
./bin/rtt example.com
./bin/rtt example.com --tcp --port 443 --count 3
./bin/rtt 192.168.1.1 --arp --interface eth0 --count 3
./bin/rtt 'fe80::1%eth0' --ndp --interface eth0 --count 3
./bin/rtt example.com --route --max-hops 20
```

On Windows, run `bin\rtt.exe` from PowerShell. The target is a positional IP address or hostname. ICMP is the default mode. Use `rtt --help` for the live option list, aliases, defaults, and restrictions; see the [CLI reference](docs/parameters.md) for a maintained guide.

Running with no target prints the version/platform header and usage guidance. `--version` prints version, build, platform, and license details and must be used by itself.

## Probe modes

| Mode | Purpose | Important behavior |
|---|---|---|
| ICMP (`--icmp`, default) | Send Echo probes, similar to the system `ping` utility. | `--ipv4` or `--ipv6` selects the address family. `--size` controls Echo data bytes; output reports the ICMP message size, including its header. |
| TCP (`--tcp`) | Measure TCP connection establishment to a service port. | `--port` is required. A custom `--payload` may be sent after connecting; a successful connection alone does not verify application behavior. |
| UDP (`--udp`) | Send a datagram to a service port and wait for a response. | `--port` is required. UDP has no connection handshake; a service or peer must respond for the probe to be counted as received. |
| ARP (`--arp`) | Resolve an IPv4 neighbor on the local network and report its MAC address. | IPv4 only; cannot discover a host beyond the local link. |
| NDP (`--ndp`) | Resolve an IPv6 neighbor on the local link and report its link-layer address. | IPv6 only; cannot discover a host beyond the local link. IPv6 link-local addresses need a zone or `--interface`. |
| Traceroute (`--route`) | Show intermediate hops between this host and the destination. | Sends three probes per hop; selects a platform-specific backend. It is an operation on its own, not a TCP/UDP/ICMP probe-mode modifier. |

UDP has predefined application payloads for selected service ports, including DNS, NTP, SNMP, SIP, and protocol examples. A custom `--payload` overrides predefined selection where applicable. See [payload behavior](docs/payload.md) for details.

## Output and measurements

Each regular probe line identifies the protocol, target, resolved address when available, sequence number, outcome, and RTT. RTT values are formatted to two decimal places in milliseconds. A typical response and summary look like this (values and address are illustrative):

```text
[ICMP] example.com (203.0.113.10) seq=1 reply time=12.34ms size=64B (ICMP message)

--- example.com ICMP statistics ---
Probes attempted: 5
Probes received: 5
Probe loss: 0.0%
RTT min/avg/max/stddev: 11.90ms/12.30ms/12.80ms/0.31ms
```

The summary counts successful probes and reports RTT statistics for successful responses. If enabled with `--jitter`, jitter is the mean absolute RTT difference between successful probes in sequence order; lost probes and duplicate ICMP replies are excluded.

Probe sizes describe protocol messages or application payloads—not complete IP packets or Ethernet frames:

- ICMP size includes the ICMP header; the default 56-byte Echo data therefore produces a 64-byte ICMP message.
- TCP/UDP size is the number of application payload bytes accepted by the local write operation. It excludes transport and network headers and does not prove delivery. A TCP connection without payload has a known size of `0B`.
- ARP/NDP size is shown only when the backend can determine it. Linux and Windows omit it when the operating system constructs the neighbor-discovery message.
- Traceroute has its own probe format and does not use `--size`.

## Option compatibility

RTT rejects explicitly supplied options that do not apply to the selected operation instead of silently ignoring them. Important rules include:

- `--tcp` and `--udp` require `--port`; `--port` and `--payload` are only for those modes.
- `--size` applies to ICMP or generic UDP. It is rejected for TCP and when a built-in or custom UDP payload takes precedence.
- `--ttl` and `--mtu` apply to ICMP, TCP, and UDP where supported; they do not configure ARP, NDP, or traceroute.
- `--max-hops` is only valid with `--route`. Traceroute rejects probe-mode selectors and regular-probe options such as `--count`, `--delay`, `--size`, `--port`, and `--payload`.
- Traceroute accepts a duration-form `--stop-after` such as `30s`; regular probes accept a response count or a duration. For regular probes, `--count` and response-count `--stop-after` may be combined; whichever limit is reached first stops the run.
- `--ipv4` and `--ipv6` are mutually exclusive. ARP is IPv4-only and NDP is IPv6-only.

For all limits and edge cases, use the [CLI parameter reference](docs/parameters.md) and `rtt --help`.

## Platform behavior and privileges

Platform-specific implementations have different capabilities. RTT reports failures rather than silently falling back when an operation cannot be performed as requested.

| Operation | Linux | macOS | Windows |
|---|---|---|---|
| Traceroute | UDP probes with the kernel IP error queue; unprivileged. | ICMP datagram sockets; unprivileged. | System ICMP API; unprivileged. |
| ARP | Kernel neighbor resolution through UDP and the neighbor table; no raw socket. | Raw layer-2 socket; may require elevated privileges. | Kernel neighbor resolution and IP Helper APIs; no raw socket. |
| NDP | Sends and observes Neighbor Discovery messages through a raw ICMPv6 socket; may require root or `CAP_NET_RAW`. | Sends and observes Neighbor Discovery messages through a raw ICMPv6 socket; may require elevated privileges. | Sends and observes Neighbor Discovery messages through a raw ICMPv6 socket; may require Administrator privileges. |

**NDP reports a valid response observed after its own Neighbor Solicitation, not proof of exclusive causality.** A Neighbor Advertisement has no per-probe identifier, so another process or host activity can produce indistinguishable evidence; the reported RTT measures time until the matching Advertisement is observed. A response must be solicited, name the requested target, and contain a target link-layer address compatible with that interface. Linux and macOS also verify the selected interface and IPv6 hop limit 255 from receive metadata. Windows' Go IPv6 implementation does not expose those receive metadata, so the Windows backend cannot independently verify ingress interface or received hop limit; it still validates the advertisement type, solicited flag, target, source address, and link-layer address. A missing or invalid address is not a successful reply. NDP timeouts are unconfirmed, not proof that a neighbor is offline. Linux and Windows mark `[CACHE]` in blue only when the same MAC address and neighbor state are observed both before and after the probe; a new or changed table entry alone is unconfirmed evidence, without RTT or received count. macOS does not infer cache status. With `--cisco`, a pre-existing cache entry is represented by a blue `C` marker. Color follows terminal/`NO_COLOR` detection. NDP requires raw ICMPv6 socket access, which may require elevated privileges. NDP needs a directly connected IPv6 neighbor and interface; it does not require an IPv6 default route or gateway.

NDP is distinct from ICMPv6 Echo and does not rely on Echo replies, but host firewalls or network policy can still filter Neighbor Discovery traffic.

For IPv6 link-local traceroute targets, include a zone such as `fe80::1%eth0` or supply `--interface`. If both are given, they must identify the same interface. Traceroute applies the requested interface on Linux, macOS, and Windows; an unsupported bind or missing source address is an explicit error.

## Build from source

### Requirements

- Go `1.26.12` or a newer supported, security-patched release; [`go.mod`](go.mod) declares the minimum version used by CI.
- Git for build metadata when building from a checkout. Without available tags or commit metadata, the build script uses `dev` and `unknown` defaults.
- Linux, macOS, or Windows for a native build. The release workflow cross-compiles all three operating systems for `amd64` and `arm64`.

### Build

From the repository root, use the project build script:

```bash
go run scripts/build.go
```

The script writes `bin/rtt` on Linux/macOS or `bin/rtt.exe` on Windows and embeds version/build metadata. To run it:

```bash
./bin/rtt --version
./bin/rtt 127.0.0.1 --count 1
```

PowerShell:

```powershell
.\bin\rtt.exe --version
.\bin\rtt.exe 127.0.0.1 --count 1
```

## Testing

Run the deterministic suite and static checks from the repository root:

```bash
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
go mod verify
go mod tidy -diff
```

The CI workflow also runs `govulncheck` on Linux x64. The standard tests use deterministic helpers and loopback; they do not require external Internet access, a physical neighbor, or elevated privileges. The native GitHub Actions matrix covers Linux x64/ARM64, Windows x64/ARM64, macOS Apple Silicon, and macOS Intel. The race detector, module checks, and vulnerability check run on Linux x64.

### Optional neighbor integration tests

These opt-in tests contact a real IPv4/IPv6 neighbor. The ARP test can run as an ordinary user. NDP opens a raw ICMPv6 socket and may require root/`sudo` on Linux and macOS or an Administrator shell on Windows; use a directly connected IPv6 neighbor and interface (no default route or gateway is needed):

```bash
RTT_ARP_TEST_TARGET=192.168.1.1 RTT_ARP_TEST_INTERFACE=wlan0 \
  go test -count=1 -tags=integration ./internal -run '^TestARPIntegrationToConfiguredNeighbor$' -v

sudo env RTT_NDP_TEST_TARGET='fe80::1%wlan0' RTT_NDP_TEST_INTERFACE=wlan0 \
  RTT_NDP_TEST_EXPECT=response "$(command -v go)" test -count=1 -tags=integration ./internal -run '^TestNDPIntegrationToConfiguredNeighbor$' -v
```

The integration test requires an actual matching Neighbor Advertisement for `RTT_NDP_TEST_EXPECT=response`; a skip or missing neighbor does not count as validation. The response is observable but cannot be proven to have been caused exclusively by this probe.

## Gitflow and GitHub Actions

The project follows Gitflow. `main` holds production-ready code; `develop` integrates the next cycle; `feature/*` branches start from and return to `develop`; `release/*` branches are stabilized from `develop` and merged into `main` and back into `develop`; `hotfix/*` branches start from `main` and are merged into both permanent branches.

| Event | Workflow behavior | Publishes? |
|---|---|---|
| Push to `main`, `develop`, `feature/**`, or `hotfix/**` | `Tests`: native platform matrix. | No |
| Pull request targeting `main` or `develop` | `Tests`: native platform matrix. | No |
| Push or pull request for `release/**` | `Build and Release`: reusable native test matrix only. | No |
| Push of a `v*.*.*` tag | Tests, SemVer validation, confirmation that the tagged commit is already in `main`, six cross-platform archives, then GitHub Release. | Yes, if all required jobs pass |

Development checks and release runs use separate concurrency groups. A new run can replace an older check for the same branch/PR, but development checks do not cancel a release run. All external workflow actions are pinned to commit SHAs; Dependabot checks for action updates weekly.

Create a feature branch and push it to receive CI feedback without publishing:

```bash
git switch develop
git pull --ff-only origin develop
git switch -c feature/my-change
git push -u origin feature/my-change
```

For a release, push `release/<version>` for validation, merge the approved release into `main`, synchronize its fixes back to `develop`, and only then create and push a SemVer tag on the approved `main` commit. A tag must be an ancestor of `main` or the release workflow will fail its validation. Do not tag a feature branch or a release candidate branch to test it.

The workflow does not configure repository branch protection. Set GitHub rulesets separately to require pull requests and the appropriate checks on `main` and `develop`, restrict release-tag creation, and prevent force-pushes to protected branches. See the [Gitflow operations manual](docs/gitflow.md) for diagrams and detailed command sequences.

## Contributing

Contributions are welcome. Use the Gitflow branch appropriate to the change, add or update deterministic tests, keep user-visible application text in English, and update the relevant documentation when behavior changes. Before opening a pull request, run the tests and static checks listed above and describe the behavior, verification, and any remaining platform limitations.

## License

RTT is licensed under the GNU General Public License, version 3 only (`GPL-3.0-only`). See [`LICENSE.md`](LICENSE.md) for the license text.

## Further documentation

- [Complete application and architecture guide](docs/application-guide.md)
- [CLI parameters and compatibility rules](docs/parameters.md)
- [UDP payload behavior](docs/payload.md)
- [Gitflow branches, CI, and release procedure](docs/gitflow.md)
