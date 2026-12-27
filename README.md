# LAB Control Center

[![CI](https://github.com/S3RGI09/LAB-Dashboard/actions/workflows/build.yml/badge.svg)](https://github.com/S3RGI09/LAB-Dashboard/actions/workflows/build.yml)
![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white)
![C](https://img.shields.io/badge/C-Agent-00599C?logo=c&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)

Know what is happening on your home or lab network, and get told when something breaks.

A single Go server collects telemetry from a small C agent on each Linux machine, checks devices that cannot run an agent (router, printer, NAS, websites), and sends alerts to your phone. It has no cloud account and no runtime dependencies, and everything stays in one SQLite file.

## What it does

- **Devices:** CPU, memory, every disk, network, temperature and uptime, with 30 days of history.
- **Service checks:** HTTP(S), TCP port and ping, with latency, uptime percentage and TLS certificate expiry.
- **Alerts:** device offline or rebooted, full disk, sustained high CPU, memory or temperature, failed service check, expiring certificate. Delivered to ntfy, Discord, Slack or any JSON webhook, and again when resolved.
- **Diagnostics on demand:** top processes, failed and running systemd services, which ports are reachable from the network, disks, interfaces, LAN neighbors, ping and traceroute from that machine.

Agents only run this fixed, read-only list of checks. There is no remote shell, arbitrary command, file transfer or self-propagation.

## Quick start

You need Linux, Go 1.23+, GCC and OpenSSL. `ping` and `traceroute` are optional.

```bash
./lab.sh start      # builds, creates a secret, starts the server and a local agent
./lab.sh open       # http://127.0.0.1:8080
```

Then open **Alert settings** to add a notification URL, and **Add check** to watch your router.

To keep it running permanently:

```bash
./lab.sh install          # systemd user services, restarted if they fail
loginctl enable-linger    # also start at boot, before anyone logs in
```

`./lab.sh` on its own opens a menu. `./lab.sh help` lists every command.

## Add another machine

The other machine needs only GCC, not Go.

1. Copy this repository there, and copy `.lab-secret` from the server over a secure channel such as `scp`.
2. Run `./lab.sh install agent`.

The agent finds the server by itself on the same network. Across VLANs, VPNs or Wi-Fi with client isolation, set the address in `lab.env` first:

```bash
echo 'LAB_SERVER=192.168.1.10:9000' > lab.env
```

The server's firewall must allow TCP 9000. For automatic discovery, agents need UDP 39001 open.

## Settings

Put these in `lab.env`, one `NAME=value` per line, then run `./lab.sh restart`.

| Name | Default | Purpose |
|---|---|---|
| `LAB_HTTP_ADDR` | `127.0.0.1:8080` | Dashboard address |
| `LAB_DASHBOARD_PASSWORD` | none | Dashboard password; any user name works. Required unless the address is loopback |
| `LAB_ALLOWED_HOSTS` | none | Extra host names for the dashboard, comma-separated. IP addresses and `localhost` always work |
| `LAB_TCP_PORT` | `9000` | Port for agents |
| `LAB_LISTEN_ADDR` | `0.0.0.0:<port>` | Full listen address for agents |
| `LAB_DISCOVERY` | `1` | `0` stops the server announcing itself |
| `LAB_DB_PATH` | `lab-control-center.db` | Database file |
| `LAB_RETENTION_DAYS` | `30` | How long history is kept |
| `LAB_SERVER` | discovery | Agent: server as `host` or `host:port` |
| `LAB_STATE_DIR` | `~/.config/lab-control-center` | Agent: where its identity is stored |

If you clone a virtual machine, delete `agent-id` from that folder on the copy. Otherwise both machines share an identity.

## Security

- The secret is never sent. Server and agent prove to each other that they know it (HMAC-SHA256), and every message is signed and numbered, so it cannot be forged, altered or replayed.
- **Agent traffic is not encrypted.** Someone on the same network can read the telemetry. Use a VPN such as WireGuard across untrusted networks.
- All agents share one secret. To revoke a machine, replace `.lab-secret` everywhere.
- The dashboard password travels over plain HTTP. For remote access, use a VPN, an SSH tunnel or an HTTPS reverse proxy.
- The database can contain your webhook URL. It is readable only by your user and is ignored by Git.

## Upgrading from v0.6

- **Update every agent.** The protocol changed, and older agents cannot connect.
- The database is converted on first start, with a copy saved as `lab-control-center.db.v0-backup`.
- v0.6 tracked the database in Git by mistake. In other clones, the update deletes that file or refuses to run, so back it up first:

  ```bash
  ./lab.sh    # choose "Stop server and agent"
  cp lab-control-center.db ~/lab-backup.db
  git checkout -- lab-control-center.db && git pull --ff-only
  cp ~/lab-backup.db lab-control-center.db
  ```

## API

JSON over HTTP. Writes need `Content-Type: application/json`. Times are Unix milliseconds and sizes are MiB.

| Request | Purpose |
|---|---|
| `GET /api/health` | Server status |
| `GET /api/agents` | Devices with their latest telemetry |
| `PATCH`, `DELETE /api/agents/{id}` | Change `alias`, `notes`, `alerts`; remove an offline device |
| `GET /api/agents/{id}/history?range=24h` | `1h`, `6h`, `24h`, `7d` or `30d` |
| `GET`, `POST /api/agents/{id}/diagnostics` | Recent checks; run one: `{"action":"ping","target":"1.1.1.1"}` |
| `GET /api/diagnostics/{id}` | One result |
| `GET`, `POST /api/monitors`; `PUT`, `DELETE /api/monitors/{id}` | Service checks |
| `GET /api/alerts` | Open and recent alerts |
| `GET`, `PUT /api/settings`; `POST /api/settings/test` | Alert settings |

## Development

```bash
go test -race ./...   # includes the real C agent built with sanitizers
```

`server/protocol.go` documents the wire protocol. The dashboard in `server/web` is plain HTML, CSS and JavaScript embedded in the server binary, with no build step.

## Project resources

- [Changelog](CHANGELOG.md)
- [Contributing guidelines](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## License

This repository currently has no explicit license file. Until a license is added, do not assume that the code may be reused, modified or redistributed.
