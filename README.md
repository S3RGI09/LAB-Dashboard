# LAB Control Center v0.6.0

A lightweight LAN agent inventory and diagnostics lab written in Go and C. Designed to be simple to build, run, and understand.

## Features

- Automatic IPv4 LAN discovery through UDP broadcast.
- Persistent agent identity and SQLite-backed device inventory.
- Shared-secret authentication for agent registration and heartbeat messages.
- Live web dashboard with online/offline status and device selection.
- Fleet-health donut chart and a live online-device activity trend.
- Device search/filter and recent diagnostic history for the current browser session.
- Live per-agent CPU, RAM, disk-capacity, and network-throughput telemetry, stored in SQLite.\n- Resource trend charts and persistent metric history.\n- Structured diagnostics for system status, uptime, memory, disk, processes, listening ports, service processes, network interfaces, DNS configuration, and LAN neighbor cache.
- Targeted connectivity checks with bounded `ping` and `traceroute` runs.
- Live CPU, memory, disk, and aggregate network throughput charts.
- Bash launcher for building, starting, stopping, and updating the project.
- No arbitrary shell, remote command execution, file transfer, stealth, or propagation.

## Quick start (Linux)

Requirements: Go 1.23+, GCC, OpenSSL, Git, `iputils-ping`, `traceroute`, and access to the project network.

```bash
chmod +x lab.sh
./lab.sh
```

Choose **4) Start both**. The launcher builds the server and agent, creates a local random secret in `.lab-secret`, and starts both services. Open **http://127.0.0.1:8080**.

Choose **8) Update from GitHub and rebuild** to run `git pull --ff-only origin main`, download Go dependencies, rebuild the binaries, and restart whichever services were already running. The update uses fast-forward-only pulls, so it will stop rather than overwrite local Git changes.

Choose **7) Stop server and agent** when finished.

The secret, runtime logs, PID files, and build output are excluded from Git.

## Add another Linux machine

The server and agent must share a trusted IPv4 LAN/broadcast domain. Copy the contents of `.lab-secret` securely to the other machine and start the agent there with the same secret:

```bash
export LAB_SHARED_TOKEN='your-shared-secret'
./lab-agent
```

Allow UDP port **39001** for discovery and TCP port **9000** between the machines. VM NAT, Wi-Fi client isolation, VLANs, or firewalls can prevent broadcast discovery.

## Manual build

```bash
go mod download
go build -o lab-server ./server
gcc -Wall -Wextra -O2 -o lab-agent agent/agent.c
```

Set the same random secret (at least 24 characters) in the server and every agent. Generate it once and securely share that same value; do not generate a different value on each machine.

## Dashboard and diagnostics

The dashboard refreshes device inventory and resource telemetry every four seconds. Each agent samples CPU load, memory usage, root filesystem capacity, and cumulative network bytes on its heartbeat. The server stores samples in SQLite; network throughput is calculated from successive counters. Select an online device and choose one of the predefined checks:

- **System status** — basic agent/system status.
- **Uptime** — time since boot.
- **Memory** — memory usage.
- **Disk** — filesystem usage.
- **Processes** — process count.\n- **Listening ports** — TCP listeners and bound UDP ports from the Linux proc filesystem.\n- **Service processes** — a small allowlist of recognised daemon processes currently running.
- **Network interfaces** — IPv4 addresses and DNS resolver configuration on the agent.
- **LAN neighbors** — entries currently present in the Linux ARP neighbor cache; this is not a full subnet sweep.
- **Ping** — four ICMP echo requests to a hostname or IPv4 address.
- **Traceroute** — a bounded route trace (up to 12 hops) to a hostname or IPv4 address.

The fleet-health chart shows the current online/offline split. Resource samples are retained in SQLite and can be queried after a dashboard reload. The online-device activity trend and diagnostic history are browser-session data.

## API

- `GET /api/health`\n- `GET /api/metrics?agent_id={id}&limit=300`
- `GET /api/agents`
- `POST /api/agents/{id}/diagnostics` with JSON body `{"action":"status"}` (allowed actions: `status`, `uptime`, `memory`, `disk`, `processes`, `ports`, `services`, `network`, `neighbors`, `ping`, `traceroute`)
- `GET /api/diagnostics/{request_id}`

Network tests accept only hostnames and IPv4-style names made of letters, digits, dots, and hyphens; they do not accept shell commands or arbitrary arguments. Ping is limited to four packets and traceroute to twelve hops. Network throughput is the aggregate RX/TX byte rate reported by each agent, not a packet capture or per-flow analyzer.

## Security notes

This is an educational lab prototype, not a production remote-management platform.

- Agent TCP traffic is not encrypted. Use only on a trusted, isolated network.
- The shared secret is common to all agents; per-agent credentials and revocation are not implemented yet.
- UDP discovery is unauthenticated and is not proof of server identity.
- Keep the dashboard on localhost. Do not expose the dashboard, agent listener, or discovery service to the public Internet.
- The dashboard API does not currently have user authentication; localhost binding is an important security boundary.
