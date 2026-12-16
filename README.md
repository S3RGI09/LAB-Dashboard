# LAB Dashboard

[![CI](https://github.com/S3RGI09/LAB-Dashboard/actions/workflows/build.yml/badge.svg)](https://github.com/S3RGI09/LAB-Dashboard/actions/workflows/build.yml)

**A local-network Linux agent inventory, telemetry and diagnostics dashboard.**

LAB Dashboard is an educational systems-monitoring project built with Go, C, SQLite and a Bash launcher. It discovers agents on a trusted IPv4 LAN, maintains a device inventory, stores resource metrics and exposes a browser-based dashboard for predefined diagnostics.

![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white)
![C](https://img.shields.io/badge/C-Agent-00599C?logo=c&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)
![License](https://img.shields.io/badge/license-see%20LICENSE-blue)

## Project scope

The project consists of:

- A Go server and web dashboard.
- A lightweight Linux agent written in C.
- SQLite storage for agent inventory and resource samples.
- UDP broadcast discovery on the local network.
- Shared-secret authentication for agent registration and heartbeat messages.
- Predefined, bounded diagnostic actions.

LAB Dashboard is designed for a controlled lab or trusted local network. It is **not** a general-purpose remote administration system.

## Features

- Automatic IPv4 LAN discovery through UDP broadcast.
- Persistent agent identity and SQLite-backed inventory.
- Online/offline agent status and device filtering.
- Live CPU, memory, filesystem and aggregate network-throughput telemetry.
- Historical resource samples stored in SQLite.
- Structured diagnostics for uptime, memory, disk, processes, listening ports, services, network interfaces, DNS configuration and LAN neighbour cache.
- Bounded ping and traceroute checks.
- Interactive terminal launcher for building, starting, stopping and updating the project.

The agent does not provide arbitrary shell execution, remote command execution, file transfer, stealth functionality or propagation.

## Requirements

The current Linux build requires:

- Go 1.23 or later.
- GCC.
- OpenSSL development headers/libraries.
- Git.
- `iputils-ping`.
- `traceroute`.
- A Linux host and a trusted IPv4 LAN/broadcast domain.

Install the relevant packages using your distribution's package manager. Package names may vary.

## Quick start

```bash
git clone https://github.com/S3RGI09/LAB-Dashboard.git
cd LAB-Dashboard
chmod +x lab.sh
./lab.sh
```

Use the interactive launcher to build and start the server and local agent. Choose **Start both**, then open:

```text
http://127.0.0.1:8080
```

The launcher creates a local random shared secret in `.lab-secret` and starts the services. Use the launcher to stop them when finished.

## Connecting another Linux agent

The server and agents must be able to communicate on the same trusted IPv4 LAN/broadcast domain.

1. Copy the contents of the server's `.lab-secret` securely to the agent host.
2. Keep the secret private and do not commit it to source control.
3. Start the agent with the same secret:

```bash
export LAB_SHARED_TOKEN='your-shared-secret'
./lab-agent
```

The documented network ports are:

| Port | Protocol | Purpose |
| --- | --- | --- |
| `39001` | UDP | LAN discovery |
| `9000` | TCP | Agent/server communication |
| `8080` | TCP | Local web dashboard |

Firewalls, VLANs, Wi-Fi client isolation and virtual-machine NAT can prevent broadcast discovery or agent communication.

## Manual build

Build the Go server:

```bash
go mod download
go build -o lab-server ./server
```

Build the C agent:

```bash
gcc -Wall -Wextra -O2 -o lab-agent agent/agent.c
```

Configure the same strong random shared secret for the server and every agent. Generate it once and distribute it securely; do not generate a different value on each host.

## Dashboard and diagnostics

The dashboard refreshes device and resource information periodically. Agents report CPU load, memory usage, root filesystem capacity and cumulative network byte counters. The server stores metric samples in SQLite; throughput is calculated from successive counters.

Available predefined checks include:

- System status and uptime.
- Memory and disk usage.
- Process count.
- Listening TCP ports and bound UDP ports.
- Recognised service processes.
- Network interfaces and DNS resolver configuration.
- Entries in the Linux neighbour cache.
- Ping (limited to four packets).
- Traceroute (limited to twelve hops).

The neighbour-cache view is not a full subnet scan. Network throughput is aggregate RX/TX byte rate, not packet capture or per-flow analysis.

## API overview

The current server exposes these routes:

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Server health |
| `GET` | `/api/agents` | Agent inventory |
| `GET` | `/api/metrics?agent_id={id}&limit=300` | Resource samples |
| `POST` | `/api/agents/{id}/diagnostics` | Request an allowed diagnostic |
| `GET` | `/api/diagnostics/{request_id}` | Retrieve diagnostic result |

The diagnostics endpoint accepts predefined action names such as `status`, `uptime`, `memory`, `disk`, `processes`, `ports`, `services`, `network`, `neighbors`, `ping` and `traceroute`. Network tests are bounded; they are not arbitrary shell commands.

## Security model and limitations

<blockquote>
**Important:** this is an educational lab prototype, not a production remote-management platform. Do not expose it to the public Internet.
</blockquote>

Known limitations of the current implementation:

- Agent TCP traffic is not encrypted.
- A shared secret is used across agents; per-agent credentials and individual revocation are not implemented.
- UDP discovery is unauthenticated and does not prove server identity.
- The dashboard API does not currently provide user authentication.
- Keep the dashboard bound to localhost and run the system only on a trusted, isolated network.
- Do not reuse the shared secret for other services.

Treat all telemetry and diagnostic output as information from machines inside your lab network. Review the source code and network exposure before deploying it.

## Project status

LAB Dashboard is an evolving prototype. Interfaces, diagnostics and deployment details may change between releases.

## Contributing

Issues and pull requests are welcome. Include your Linux distribution, Go version, build output and relevant logs when reporting a problem. Never include shared secrets or other credentials.

## License

This repository currently has no explicit license file. Until a license is added, do not assume that the code may be reused, modified or redistributed. Choose and add a license before inviting external contributions.


## Project resources

- [Changelog](CHANGELOG.md)
- [Contributing guidelines](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
