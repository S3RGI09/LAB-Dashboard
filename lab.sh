#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

RUNTIME="$ROOT/.lab-runtime"
SECRET_FILE="$ROOT/.lab-secret"
BIN_DIR="$ROOT/bin"
SERVER_BIN="$BIN_DIR/lab-server"
AGENT_BIN="$BIN_DIR/lab-agent"
SERVER_PID="$RUNTIME/server.pid"
AGENT_PID="$RUNTIME/agent.pid"
SERVER_LOG="$RUNTIME/server.log"
AGENT_LOG="$RUNTIME/agent.log"

mkdir -p "$RUNTIME" "$BIN_DIR"
chmod 700 "$RUNTIME"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing dependency: $1"
    return 1
  }
}

load_secret() {
  need openssl
  if [[ ! -s "$SECRET_FILE" ]]; then
    (umask 077; openssl rand -hex 32 > "$SECRET_FILE")
    chmod 600 "$SECRET_FILE"
    echo "Generated a local LAB secret in .lab-secret"
  fi
  LAB_SHARED_TOKEN="$(<"$SECRET_FILE")"
  if [[ "${#LAB_SHARED_TOKEN}" -lt 24 ]]; then
    echo "The secret in .lab-secret is invalid. Delete it and run this script again."
    return 1
  fi
  export LAB_SHARED_TOKEN
}

is_running() {
  local pidfile="$1"
  [[ -s "$pidfile" ]] || return 1
  local pid
  pid="$(<"$pidfile")"
  kill -0 "$pid" 2>/dev/null
}

build_project() {
  echo
  echo "Building LAB Control Center..."
  need go
  need gcc
  go build -o "$SERVER_BIN" ./server
  gcc -Wall -Wextra -O2 -o "$AGENT_BIN" agent/agent.c
  echo "Build completed."
}

ensure_built() {
  local rebuild=0
  [[ ! -x "$SERVER_BIN" || ! -x "$AGENT_BIN" ]] && rebuild=1
  if (( ! rebuild )); then
    [[ server/main.go -nt "$SERVER_BIN" || server/go.mod -nt "$SERVER_BIN" || server/go.sum -nt "$SERVER_BIN" ]] && rebuild=1
    [[ agent/agent.c -nt "$AGENT_BIN" ]] && rebuild=1
  fi
  if (( rebuild )); then
    echo "Source files are newer than the local binaries. Rebuilding..."
    build_project
  fi
}

stop_process() {
  local label="$1" pidfile="$2"
  if is_running "$pidfile"; then
    local pid
    pid="$(<"$pidfile")"
    kill "$pid" 2>/dev/null || true
    for _ in {1..10}; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.3
    done
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
    echo "$label stopped."
  else
    echo "$label is not running."
  fi
  rm -f "$pidfile"
}

start_server() {
  load_secret
  ensure_built
  if is_running "$SERVER_PID"; then
    echo "Server is already running (PID $(<"$SERVER_PID"))."
    return
  fi
  rm -f "$SERVER_PID"
  echo "Starting Go server..."
  nohup env LAB_SHARED_TOKEN="$LAB_SHARED_TOKEN" \
    LAB_HTTP_ADDR="${LAB_HTTP_ADDR:-127.0.0.1:8080}" \
    LAB_TCP_PORT="${LAB_TCP_PORT:-9000}" \
    "$SERVER_BIN" >"$SERVER_LOG" 2>&1 &
  echo "$!" > "$SERVER_PID"
  sleep 1
  if is_running "$SERVER_PID"; then
    echo "Server started. Dashboard: http://127.0.0.1:8080"
    echo "Log: .lab-runtime/server.log"
  else
    echo "Server failed to start. Check .lab-runtime/server.log"
    rm -f "$SERVER_PID"
    return 1
  fi
}

start_agent() {
  load_secret
  ensure_built
  if is_running "$AGENT_PID"; then
    echo "C agent is already running (PID $(<"$AGENT_PID"))."
    return
  fi
  rm -f "$AGENT_PID"
  echo "Starting local C agent..."
  nohup env LAB_SHARED_TOKEN="$LAB_SHARED_TOKEN" \
    "$AGENT_BIN" >"$AGENT_LOG" 2>&1 &
  echo "$!" > "$AGENT_PID"
  sleep 1
  if is_running "$AGENT_PID"; then
    echo "C agent started. It is discovering the server on the LAN."
    echo "Log: .lab-runtime/agent.log"
  else
    echo "Agent failed to start. Check .lab-runtime/agent.log"
    rm -f "$AGENT_PID"
    return 1
  fi
}

update_project() {
  need git
  if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "This folder is not a Git repository. Clone LAB-Dashboard from GitHub first."
    return 1
  fi

  local restart_server=0 restart_agent=0
  is_running "$SERVER_PID" && restart_server=1
  is_running "$AGENT_PID" && restart_agent=1

  echo
  echo "Checking GitHub for updates..."
  if ! git pull --ff-only origin main; then
    echo "Update stopped. Resolve local changes or branch differences, then try again."
    return 1
  fi

  echo
  echo "Updating dependencies and rebuilding..."
  need go
  if ! go mod download; then
    echo "Could not download Go dependencies. Check your internet connection."
    return 1
  fi
  if ! build_project; then
    echo "Build failed. Existing running processes have been left untouched."
    return 1
  fi

  if (( restart_server || restart_agent )); then
    echo
    echo "Restarting previously running services..."
    (( restart_agent )) && stop_process "C agent" "$AGENT_PID"
    (( restart_server )) && stop_process "Go server" "$SERVER_PID"
    (( restart_server )) && start_server
    (( restart_agent )) && start_agent
  fi

  echo
  echo "LAB is up to date."
}

show_status() {
  echo
  is_running "$SERVER_PID" && echo "Go server: RUNNING (PID $(<"$SERVER_PID"))" || echo "Go server: stopped"
  is_running "$AGENT_PID" && echo "C agent:   RUNNING (PID $(<"$AGENT_PID"))" || echo "C agent:   stopped"
  echo "Dashboard: http://127.0.0.1:8080"
}

open_dashboard() {
  if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "http://127.0.0.1:8080" >/dev/null 2>&1 &
  else
    echo "Open this address in your browser: http://127.0.0.1:8080"
  fi
}

while true; do
  echo
  echo "======================================"
  echo "       LAB CONTROL CENTER"
  echo "======================================"
  echo "  1) Build project"
  echo "  2) Start Go server"
  echo "  3) Start C agent"
  echo "  4) Start both"
  echo "  5) Open dashboard"
  echo "  6) Show status"
  echo "  7) Stop server and agent"
  echo "  8) Update from GitHub and rebuild"
  echo "  0) Exit"
  echo
  read -r -p "Select an option: " choice
  case "$choice" in
    1) build_project ;;
    2) start_server ;;
    3) start_agent ;;
    4) start_server && start_agent ;;
    5) open_dashboard ;;
    6) show_status ;;
    7) stop_process "Go server" "$SERVER_PID"; stop_process "C agent" "$AGENT_PID" ;;
    8) update_project ;;
    0) echo "Bye."; exit 0 ;;
    *) echo "Invalid option." ;;
  esac
done
