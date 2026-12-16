#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "$0")" && pwd)"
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
OUTPUT_FILE="$RUNTIME/last-output.log"
mkdir -p "$RUNTIME" "$BIN_DIR"
chmod 700 "$RUNTIME"

if [[ -t 1 && "${TERM:-dumb}" != "dumb" ]]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
  C_CYAN=$'\033[36m'; C_BLUE=$'\033[34m'; C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'; C_RED=$'\033[31m'; C_WHITE=$'\033[97m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_CYAN=""; C_BLUE=""
  C_GREEN=""; C_YELLOW=""; C_RED=""; C_WHITE=""
fi

MENU_ITEMS=("Build project" "Start Go server" "Start C agent" "Start both services" "Open dashboard" "Show service status" "Stop server and agent" "Update from GitHub" "Exit")
SELECTED=0
LAST_ACTION="Ready"
LAST_STATUS="Use the arrow keys to navigate, then press Enter."

need() {
  command -v "$1" >/dev/null 2>&1 || { echo "Missing dependency: $1"; return 1; }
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
  echo "Building LAB Control Center..."
  need go; need gcc
  go build -o "$SERVER_BIN" ./server
  gcc -Wall -Wextra -O2 -o "$AGENT_BIN" agent/agent.c
  echo; echo "Build completed successfully."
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
    for _ in {1..10}; do kill -0 "$pid" 2>/dev/null || break; sleep 0.3; done
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
    echo "$label stopped."
  else
    echo "$label is not running."
  fi
  rm -f "$pidfile"
}
start_server() {
  load_secret; ensure_built
  if is_running "$SERVER_PID"; then echo "Server is already running (PID $(<"$SERVER_PID"))."; return; fi
  rm -f "$SERVER_PID"
  echo "Starting Go server..."
  nohup env LAB_SHARED_TOKEN="$LAB_SHARED_TOKEN" LAB_HTTP_ADDR="${LAB_HTTP_ADDR:-127.0.0.1:8080}" LAB_TCP_PORT="${LAB_TCP_PORT:-9000}" "$SERVER_BIN" >"$SERVER_LOG" 2>&1 &
  echo "$!" > "$SERVER_PID"; sleep 1
  if is_running "$SERVER_PID"; then
    echo "Server started. Dashboard: http://127.0.0.1:8080"
    echo "Log: .lab-runtime/server.log"
  else
    echo "Server failed to start. Check .lab-runtime/server.log"
    rm -f "$SERVER_PID"; return 1
  fi
}
start_agent() {
  load_secret; ensure_built
  if is_running "$AGENT_PID"; then echo "C agent is already running (PID $(<"$AGENT_PID"))."; return; fi
  rm -f "$AGENT_PID"
  echo "Starting local C agent..."
  nohup env LAB_SHARED_TOKEN="$LAB_SHARED_TOKEN" "$AGENT_BIN" >"$AGENT_LOG" 2>&1 &
  echo "$!" > "$AGENT_PID"; sleep 1
  if is_running "$AGENT_PID"; then
    echo "C agent started. It is discovering the server on the LAN."
    echo "Log: .lab-runtime/agent.log"
  else
    echo "Agent failed to start. Check .lab-runtime/agent.log"
    rm -f "$AGENT_PID"; return 1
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
  echo "Checking GitHub for updates..."
  if ! git pull --ff-only origin main; then
    echo "Update stopped. Resolve local changes or branch differences, then try again."
    return 1
  fi
  echo; echo "Updating dependencies and rebuilding..."
  need go
  if ! go mod download; then echo "Could not download Go dependencies. Check your internet connection."; return 1; fi
  if ! build_project; then echo "Build failed. Existing running processes have been left untouched."; return 1; fi
  if (( restart_server || restart_agent )); then
    echo; echo "Restarting previously running services..."
    (( restart_agent )) && stop_process "C agent" "$AGENT_PID"
    (( restart_server )) && stop_process "Go server" "$SERVER_PID"
    (( restart_server )) && start_server
    (( restart_agent )) && start_agent
  fi
  echo; echo "LAB is up to date."
}
show_status() {
  echo "SERVICE STATUS"; echo "--------------"
  is_running "$SERVER_PID" && echo "Go server   RUNNING  PID $(<"$SERVER_PID")" || echo "Go server   STOPPED"
  is_running "$AGENT_PID" && echo "C agent     RUNNING  PID $(<"$AGENT_PID")" || echo "C agent     STOPPED"
  echo; echo "Dashboard   http://127.0.0.1:8080"
  echo "Server log  .lab-runtime/server.log"
  echo "Agent log   .lab-runtime/agent.log"
}
open_dashboard() {
  if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "http://127.0.0.1:8080" >/dev/null 2>&1 &
    echo "Opening http://127.0.0.1:8080 in your browser..."
  else echo "Open this address in your browser: http://127.0.0.1:8080"; fi
}

draw_screen() {
  printf '\033[2J\033[H'
  printf '%s' "$C_CYAN"
  cat <<'BANNER'
  ╭────────────────────────────────────────────────────────────────╮
  │                                                                │
  │   ██╗      █████╗ ██████╗     L A B   C O N T R O L            │
  │   ██║     ██╔══██╗██╔══██╗    SYSTEM OPERATIONS                │
  │   ██║     ███████║██████╔╝                                    │
  │   ██║     ██╔══██║██╔══██╗    LOCAL NETWORK MANAGEMENT         │
  │   ███████╗██║  ██║██████╔╝                                    │
  │   ╚══════╝╚═╝  ╚═╝╚═════╝                                     │
  │                                                                │
  ╰────────────────────────────────────────────────────────────────╯
BANNER
  printf '%s' "$C_RESET"
  printf '  %s↑ / ↓%s navigate     %sENTER%s run     %s0 / Q%s exit\n' "$C_CYAN" "$C_RESET" "$C_CYAN" "$C_RESET" "$C_CYAN" "$C_RESET"
  printf '  ────────────────────────────────────────────────────────────────\n'
  local i
  for i in "${!MENU_ITEMS[@]}"; do
    if (( i == SELECTED )); then
      printf '  %s❯ %s%-27s%s' "$C_CYAN" "$C_BOLD" "${MENU_ITEMS[$i]}" "$C_RESET"
      case "$i" in
        0) printf ' %sBUILD%s' "$C_DIM" "$C_RESET" ;;
        1) printf ' %sSERVER%s' "$C_DIM" "$C_RESET" ;;
        2) printf ' %sAGENT%s' "$C_DIM" "$C_RESET" ;;
        3) printf ' %sSERVER + AGENT%s' "$C_DIM" "$C_RESET" ;;
        4) printf ' %sWEB UI%s' "$C_DIM" "$C_RESET" ;;
        5) printf ' %sHEALTH%s' "$C_DIM" "$C_RESET" ;;
        6) printf ' %sSHUTDOWN%s' "$C_DIM" "$C_RESET" ;;
        7) printf ' %sGIT + BUILD%s' "$C_DIM" "$C_RESET" ;;
        8) printf ' %sQUIT%s' "$C_DIM" "$C_RESET" ;;
      esac
      printf '\n'
    else printf '    %s\n' "${MENU_ITEMS[$i]}"; fi
  done
  printf '  ────────────────────────────────────────────────────────────────\n'
  printf '  %sOUTPUT%s  ·  %s\n' "$C_BOLD" "$C_RESET" "$LAST_ACTION"
  printf '  ────────────────────────────────────────────────────────────────\n'
  if [[ -s "$OUTPUT_FILE" ]]; then cat "$OUTPUT_FILE"; else printf '  %s%s%s\n' "$C_DIM" "$LAST_STATUS" "$C_RESET"; fi
  printf '\n  %s↑ ↓ navigate  ·  Enter run  ·  0 exit%s\n' "$C_DIM" "$C_RESET"
}
run_selected() {
  local choice="$1" rc=0
  LAST_ACTION="${MENU_ITEMS[$choice]}"
  LAST_STATUS="Running..."
  : > "$OUTPUT_FILE"
  draw_screen
  case "$choice" in
    0) build_project >"$OUTPUT_FILE" 2>&1 || rc=$? ;;
    1) start_server >"$OUTPUT_FILE" 2>&1 || rc=$? ;;
    2) start_agent >"$OUTPUT_FILE" 2>&1 || rc=$? ;;
    3)
      start_server >"$OUTPUT_FILE" 2>&1 || rc=$?
      if (( rc == 0 )); then start_agent >>"$OUTPUT_FILE" 2>&1 || rc=$?; fi
      ;;
    4) open_dashboard >"$OUTPUT_FILE" 2>&1 || rc=$? ;;
    5) show_status >"$OUTPUT_FILE" 2>&1 || rc=$? ;;
    6)
      stop_process "Go server" "$SERVER_PID" >"$OUTPUT_FILE" 2>&1 || rc=$?
      stop_process "C agent" "$AGENT_PID" >>"$OUTPUT_FILE" 2>&1 || rc=$?
      ;;
    7) update_project >"$OUTPUT_FILE" 2>&1 || rc=$? ;;
    8) return 2 ;;
  esac
  if (( rc == 0 )); then LAST_STATUS="Completed successfully."; else LAST_STATUS="Finished with errors (exit code $rc)."; fi
  draw_screen
  return 0
}
read_menu_key() {
  local key rest
  IFS= read -rsn1 key || return 1
  if [[ "$key" == $'\033' ]]; then
    IFS= read -rsn2 -t 0.1 rest || true
    case "$rest" in '[A') REPLY="UP" ;; '[B') REPLY="DOWN" ;; *) REPLY="OTHER" ;; esac
  elif [[ "$key" == "" ]]; then REPLY="ENTER"
  elif [[ "$key" == "0" || "$key" == "q" || "$key" == "Q" ]]; then REPLY="EXIT"
  else REPLY="$key"; fi
}
restore_terminal() {
  if [[ -n "${ORIGINAL_STTY:-}" ]]; then stty "$ORIGINAL_STTY" 2>/dev/null || true; fi
  printf '%s' "$C_RESET"
  tput cnorm 2>/dev/null || true
}
main() {
  if [[ ! -t 0 || ! -t 1 ]]; then
    echo "LAB CONTROL CENTER"
    echo "1 Build | 2 Server | 3 Agent | 4 Both | 5 Dashboard | 6 Status | 7 Stop | 8 Update | 0 Exit"
    read -r -p "Select an option: " choice
    case "$choice" in
      1) build_project ;; 2) start_server ;; 3) start_agent ;;
      4) start_server && start_agent ;; 5) open_dashboard ;;
      6) show_status ;; 7) stop_process "Go server" "$SERVER_PID"; stop_process "C agent" "$AGENT_PID" ;;
      8) update_project ;; 0) exit 0 ;; *) echo "Invalid option."; return 1 ;;
    esac
    return
  fi
  ORIGINAL_STTY="$(stty -g)"
  trap restore_terminal EXIT INT TERM
  stty -echo -icanon time 0 min 1
  tput civis 2>/dev/null || true
  draw_screen
  while true; do
    read_menu_key || continue
    case "$REPLY" in
      UP) if (( SELECTED > 0 )); then SELECTED=$((SELECTED - 1)); fi ;;
      DOWN) if (( SELECTED < ${#MENU_ITEMS[@]}-1 )); then SELECTED=$((SELECTED + 1)); fi ;;
      ENTER)
        run_selected "$SELECTED" || {
          result=$?
          if (( result == 2 )); then printf '\033[2J\033[H'; echo "LAB Control Center closed."; exit 0; fi
        }
        ;;
      EXIT) printf '\033[2J\033[H'; echo "LAB Control Center closed."; exit 0 ;;
      [1-8]) SELECTED=$((REPLY-1)); run_selected "$SELECTED" || true ;;
    esac
    draw_screen
  done
}
main "$@"
