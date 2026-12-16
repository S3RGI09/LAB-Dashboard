# LAB Control Center v0.3.0

A small LAN-only agent inventory lab written in Go and C. All project-facing text, logs, comments, and documentation are in English.

## Features

- Automatic IPv4 LAN discovery through UDP broadcast.
- Persistent agent UUID generated on first run and stored in `~/.config/lab-control-center/agent-id`.
- Shared-secret authentication for registration and heartbeat messages.
- Go TCP server with concurrent client handling and SQLite persistence.
- Bounded newline-delimited JSON messages and connection deadlines.
- Read-only dashboard with live inventory and online/offline status.
- No infection, exploitation, propagation, stealth, arbitrary command execution, remote shell, or file transfer.

## Requirements

- Linux for the C agent (POSIX sockets; `MSG_NOSIGNAL` is used on Linux).
- Go 1.23 or newer.
- GCC.
- Firewall access between the lab machines for UDP 39001 and TCP 9000.
- Internet access once to download the Go SQLite dependency.

## 1. Configure a shared secret

Generate a random secret of at least 24 characters. For example:

```bash
openssl rand -hex 32
```

Set the same value in the server and each agent environment. Do not commit it to Git or put it in source files.

```bash
export LAB_SHARED_TOKEN='paste-your-generated-secret-here'
```

The server refuses to start without this variable. The agent refuses to start if it is missing or too short.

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

To view the dashboard from another LAN device, bind it to the server's LAN address (and restrict access with your firewall):

```bash
LAB_HTTP_ADDR=192.168.1.10:8080 ./lab-server
```

## 4. Run agents

On each VM, export the same shared secret and run:

```bash
export LAB_SHARED_TOKEN='the-same-generated-secret'
./lab-agent
```

The first run creates a UUID in `~/.config/lab-control-center/agent-id`. Later runs reuse it. To deliberately register a VM as a new agent, remove that file while the agent is stopped; a new identity will be generated on the next run.

The agent discovers the server, connects, registers, and sends a heartbeat every ten seconds. Stop it with `Ctrl+C`.

## Network notes

Discovery is limited to one IPv4 broadcast domain. It may not cross VLANs or routed networks, and may be blocked by Wi-Fi client isolation or VM NAT/host-only networking. Put the host and VMs on the same bridged or host-only network and permit UDP 39001 and TCP 9000 between them.

## Security limitations

This is an educational lab prototype, not a production remote-management system.

- The shared secret authenticates messages, but the TCP connection is **not encrypted**. Anyone able to capture traffic on the LAN may be able to observe the secret. Use only on an isolated, trusted lab network.
- UDP discovery is unauthenticated. It only advertises a server address; it is not proof of server identity.
- The dashboard is read-only and binds to localhost by default. If you expose it on the LAN, restrict access with a firewall.
- Do not expose the dashboard, TCP listener, or discovery service to the public Internet.
- The shared secret is common to all agents; this version does not provide per-agent credentials or revocation.

For a stronger next iteration, use TLS with certificate verification and unique per-agent credentials. Do not treat the shared token or discovery broadcast as a substitute for transport encryption.

## API

- `GET /api/health`
- `GET /api/agents`

The agent protocol intentionally supports only `REGISTER` and `HEARTBEAT`. There are no remote command, shell, upload, download, or execution endpoints.
