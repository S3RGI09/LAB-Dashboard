# LAB Control Center v0.4.0

A small LAN-only agent inventory lab written in Go and C. All project-facing text, logs, comments, and documentation are in English.

## Features

- Automatic IPv4 LAN discovery through UDP broadcast.
- Persistent agent UUID generated on first run and stored in `~/.config/lab-control-center/agent-id`.
- Shared-secret authentication for registration and heartbeat messages.
- Go TCP server with concurrent client handling and SQLite persistence.
- Bounded newline-delimited JSON messages and connection deadlines.
- Live dashboard with inventory, online/offline status, API state, and last refresh time.\n- Restricted diagnostics API for status, uptime, memory, disk, and process count. The dashboard controls for these actions are still being built.\n- Allowlisted diagnostics: status, uptime, memory, disk, and process count. No arbitrary shell or command execution.\n- Local Bash launcher with a menu to build, start the Go server, start the C agent, start both, open the dashboard, inspect status, and stop services.
- No infection, exploitation, propagation, stealth, arbitrary command execution, remote shell, or file transfer.

## Requirements

- Linux for the C agent (POSIX sockets; `MSG_NOSIGNAL` is used on Linux).
- Go 1.23 or newer.
- GCC.
- Firewall access between the lab machines for UDP 39001 and TCP 9000.
- Internet access once to download the Go SQLite dependency.

## Quick start (Linux)\n\nThe easiest way to run the project on one Linux PC is with the included menu launcher:\n\n```bash\nchmod +x lab.sh\n./lab.sh\n```\n\nChoose **4) Start both**. The launcher builds the Go server and C agent when needed, generates a local random secret in `.lab-secret`, and starts both processes. The secret and runtime logs/PID files are kept locally and are excluded from Git. Open `http://127.0.0.1:8080` to use the dashboard. Choose **7) Stop server and agent** to stop them.\n\nTo test another VM, copy the same secret value securely to that VM and run the agent there; both machines must share the same LAN/broadcast domain.\n\n## 1. Configure a shared secret

Generate a random secret of at least 24 characters:

```bash
openssl rand -hex 32
```

Set the same value in the server and each agent environment. Do not commit it to Git or put it in source files.

```bash
export LAB_SHARED_TOKEN='paste-your-generated-secret-here'
```

The server and agent both refuse to start if the variable is missing or too short.

## 2. Build

From the project root:

```bash
go mod tidy
go build -o lab-server ./server
gcc -Wall -Wextra -O2 -o lab-agent agent/agent.c
```

## 3. Run the server

In the terminal where `LAB_SHARED_TOKEN` is set:

```bash
./lab-server
```

Defaults:

- TCP agent listener: `0.0.0.0:9000`
- UDP discovery broadcast: `255.255.255.255:39001`
- Dashboard: `http://127.0.0.1:8080`
- Database: `lab-control-center.db`

Optional configuration:

```bash
LAB_TCP_PORT=9000 LAB_HTTP_ADDR=127.0.0.1:8080 LAB_DB_PATH=lab-control-center.db ./lab-server
```

## 4. Run agents

On each VM, export the same secret and run:

```bash
export LAB_SHARED_TOKEN='the-same-generated-secret'
./lab-agent
```

The first run creates a persistent agent ID. The agent discovers the server, registers, and sends a heartbeat every ten seconds. Stop it with `Ctrl+C`.

## Network notes

Discovery is limited to one IPv4 broadcast domain. It may not cross VLANs or routed networks, and may be blocked by Wi-Fi client isolation or VM NAT/host-only networking. Put the host and VMs on the same bridged or host-only network and permit UDP 39001 and TCP 9000 between them.

## Security limitations

This is an educational lab prototype, not a production remote-management system.

- The shared secret authenticates messages, but the TCP connection is **not encrypted**. Use only on an isolated, trusted lab network.
- UDP discovery is unauthenticated. It advertises a server address; it does not prove server identity.
- The dashboard binds to localhost by default. If you expose it on the LAN, restrict access with a firewall.
- Do not expose the dashboard, TCP listener, or discovery service to the public Internet.
- The shared secret is common to all agents; this version does not provide per-agent credentials or revocation.

## API

- `GET /api/health`
- `GET /api/agents`

The agent protocol supports only `REGISTER` and `HEARTBEAT`. There are no remote command, shell, upload, download, or execution endpoints.
