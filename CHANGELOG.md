# Changelog

Notable changes will be documented here. A complete, verified release history is not yet available, so earlier changes have not been reconstructed.

Future entries follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and should be linked to tagged releases.

## [Unreleased]

- No unreleased changes recorded yet.

## 1.0.0 - 2026-12-28

### Added

- Alerts with ntfy, Discord, Slack and JSON webhook delivery.
- HTTP, TCP and ping checks for devices without an agent.
- History charts up to 30 days, device names and notes, stored diagnostics.
- Optional dashboard password, systemd installation and launcher subcommands.
- Automated tests, including the real C agent.

### Changed

- **Breaking:** new agent protocol. Every v0.6 agent must be updated.
- **Breaking:** `/api/metrics` is replaced by `/api/agents/{id}/history`, and timestamps are Unix milliseconds.
- The v0.6 database is converted on first start, after a backup.

### Fixed

- The agent no longer sends the shared token over the network.
- The agent no longer uses a full CPU core when the discovery port is taken.
- Network throughput no longer misreads interface names.
- The launcher reports failed builds and never stops an unrelated process.
- Stored data no longer grows without limit.
