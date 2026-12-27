#!/usr/bin/env bash
# LAB Control Center launcher. Run without arguments for the menu, or see: ./lab.sh help
# Functions report failure with explicit "|| return", because "set -e" is
# ignored inside any command whose status is being tested.
set -uo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || exit 1
cd "$ROOT" || exit 1
RUNTIME="$ROOT/.lab-runtime"
SECRET_FILE="$ROOT/.lab-secret"
ENV_FILE="$ROOT/lab.env"
BIN_DIR="$ROOT/bin"
OUTPUT_FILE="$RUNTIME/last-output.log"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$RUNTIME" "$BIN_DIR" && chmod 700 "$RUNTIME" || exit 1

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE" || { echo "lab.env has an error."; exit 1; }
  set +a
fi
TCP_PORT="${LAB_TCP_PORT:-9000}"
HTTP_ADDR="${LAB_HTTP_ADDR:-127.0.0.1:8080}"
DASHBOARD="http://${HTTP_ADDR/#0.0.0.0:/127.0.0.1:}"

if [[ -t 1 && "${TERM:-dumb}" != "dumb" ]]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'; C_CYAN=$'\033[36m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_CYAN=""
fi

MENU_ITEMS=("Build project" "Start Go server" "Start C agent" "Start both services" "Open dashboard" "Show service status" "Stop server and agent" "Update from GitHub" "Start automatically at login" "Exit")
MENU_TAGS=("BUILD" "SERVER" "AGENT" "SERVER + AGENT" "WEB UI" "HEALTH" "SHUTDOWN" "GIT + BUILD" "SYSTEMD" "QUIT")
SELECTED=0
LAST_ACTION="Ready"
LAST_STATUS="Use the arrow keys to navigate, then press Enter."

need() { command -v "$1" >/dev/null 2>&1 || { echo "Missing dependency: $1"; return 1; }; }
label() { if [[ "$1" == server ]]; then echo "Go server"; else echo "C agent"; fi; }

ensure_secret() {
  if [[ ! -s "$SECRET_FILE" ]]; then
    need openssl || return 1
    (umask 077; openssl rand -hex 32 > "$SECRET_FILE") || return 1
    echo "Generated a new secret in .lab-secret"
  fi
  chmod 600 "$SECRET_FILE"
  local secret; secret="$(<"$SECRET_FILE")"
  if (( ${#secret} < 24 )); then
    echo "The secret in .lab-secret is too short. Delete the file and run this again."; return 1
  fi
}

# ---- build ----

# Builds under a temporary name first, so a failed build keeps the old binary.
build() {
  local tmp="$BIN_DIR/.lab-$1.new"
  echo "Building the $(label "$1")..."
  if [[ "$1" == server ]]; then
    need go && go build -trimpath -o "$tmp" ./server
  else
    need gcc && gcc -std=gnu11 -Wall -Wextra -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -o "$tmp" agent/agent.c
  fi || { echo "BUILD FAILED: $(label "$1")"; return 1; }
  mv -f "$tmp" "$BIN_DIR/lab-$1"
}
ensure_built() {
  local bin="$BIN_DIR/lab-$1" sources=(server go.mod go.sum)
  [[ "$1" == agent ]] && sources=(agent)
  [[ -x "$bin" && -z "$(find "${sources[@]}" -type f -newer "$bin" -print -quit)" ]] || build "$1"
}
build_all() { build server && build agent && echo && echo "Build completed successfully."; }

# ---- services: systemd when installed, otherwise a PID file ----

managed() { [[ -e "$UNIT_DIR/lab-$1.service" ]]; }
pid_of() {
  local pid exe
  if managed "$1"; then
    pid="$(systemctl --user show -p MainPID --value "lab-$1" 2>/dev/null)"
    [[ -n "$pid" && "$pid" != 0 ]] && echo "$pid"
    return
  fi
  [[ -s "$RUNTIME/$1.pid" ]] || return 1
  pid="$(<"$RUNTIME/$1.pid")"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  # PIDs are reused after a reboot: make sure this one is really ours.
  exe="$(readlink "/proc/$pid/exe" 2>/dev/null)" || return 1
  [[ "${exe% (deleted)}" == "$BIN_DIR/lab-$1" ]] && echo "$pid"
}
is_running() { [[ -n "$(pid_of "$1")" ]]; }

start() {
  local name; name="$(label "$1")"
  ensure_secret && ensure_built "$1" || return 1
  if is_running "$1"; then echo "$name is already running (PID $(pid_of "$1"))."; return 0; fi
  if managed "$1"; then
    systemctl --user restart "lab-$1" || return 1
  else
    local vars=("LAB_TOKEN_FILE=$SECRET_FILE")
    # An agent next to its server does not need LAN discovery.
    if [[ "$1" == agent && -z "${LAB_SERVER:-}" ]] && is_running server; then vars+=("LAB_SERVER=127.0.0.1:$TCP_PORT"); fi
    nohup env "${vars[@]}" "$BIN_DIR/lab-$1" >"$RUNTIME/$1.log" 2>&1 </dev/null &
    echo "$!" > "$RUNTIME/$1.pid"
  fi
  sleep 1
  if ! is_running "$1"; then echo "$name failed to start:"; logs "$1" 5; return 1; fi
  echo "$name started (PID $(pid_of "$1"))."
  if [[ "$1" == server ]]; then echo "Dashboard: $DASHBOARD"; fi
}
stop() {
  local pid name; name="$(label "$1")"
  pid="$(pid_of "$1")"
  if [[ -z "$pid" ]]; then echo "$name is not running."; return 0; fi
  if managed "$1"; then
    systemctl --user stop "lab-$1" || return 1
  else
    kill "$pid" 2>/dev/null
    for _ in {1..40}; do is_running "$1" || break; sleep 0.25; done
    if is_running "$1"; then kill -9 "$pid" 2>/dev/null; fi
    : > "$RUNTIME/$1.pid"
  fi
  echo "$name stopped."
}
each() { # each <function> <server|agent|both>
  case "$2" in
    server|agent) "$1" "$2" ;;
    both) "$1" server && "$1" agent ;;
    *) echo "Expected server, agent or both, not: $2"; return 1 ;;
  esac
}
restart() { stop "$1" && start "$1"; }
logs() {
  if managed "$1"; then journalctl --user -u "lab-$1" -n "${2:-40}" --no-pager
  elif [[ -f "$RUNTIME/$1.log" ]]; then tail -n "${2:-40}" "$RUNTIME/$1.log"
  else echo "No $1 log yet."; fi
}
show_status() {
  local s how
  for s in server agent; do
    how="manual"; managed "$s" && how="systemd"
    if is_running "$s"; then printf '%-10s RUNNING  PID %s (%s)\n' "$(label "$s")" "$(pid_of "$s")" "$how"
    else printf '%-10s STOPPED  (%s)\n' "$(label "$s")" "$how"; fi
  done
  echo; echo "Dashboard  $DASHBOARD"; echo "Logs       ./lab.sh logs server | agent"
}
open_dashboard() {
  if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$DASHBOARD" >/dev/null 2>&1 &
    echo "Opening $DASHBOARD in your browser..."
  else echo "Open this address in your browser: $DASHBOARD"; fi
}

# ---- systemd user services ----

unit_file() { # unit_file <server|agent> <what is being installed>
  local root="${ROOT//%/%%}" extra=""
  if [[ "$1" == agent && "$2" == both ]]; then extra="Environment=LAB_SERVER=127.0.0.1:$TCP_PORT"; fi
  if [[ "$1" == agent && -n "${LAB_SERVER:-}" ]]; then extra="Environment=\"LAB_SERVER=$LAB_SERVER\""; fi
  cat <<UNIT
[Unit]
Description=LAB Control Center $1
StartLimitIntervalSec=0

[Service]
WorkingDirectory=$root
Environment="LAB_TOKEN_FILE=$root/.lab-secret"
$extra
EnvironmentFile=-$root/lab.env
ExecStart="$root/bin/lab-$1"
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
UNIT
}
# The unit lives in .lab-runtime and systemd only links to it, so
# "systemctl disable" is enough to undo the installation.
install_unit() {
  stop "$1" || return 1
  unit_file "$1" "$2" > "$RUNTIME/lab-$1.service" || return 1
  systemctl --user enable "$RUNTIME/lab-$1.service" && systemctl --user daemon-reload && start "$1"
}
install_services() {
  local which="$1" s list=(server agent)
  case "$which" in both) ;; server|agent) list=("$which") ;; *) echo "Expected server, agent or both."; return 1 ;; esac
  need systemctl || return 1
  if ! systemctl --user show-environment >/dev/null 2>&1; then echo "The systemd user session is not available."; return 1; fi
  ensure_secret || return 1
  for s in "${list[@]}"; do ensure_built "$s" || return 1; done
  for s in "${list[@]}"; do install_unit "$s" "$which" || return 1; done
  echo; echo "Services now start at login and restart if they fail."
  if [[ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" != yes ]]; then
    echo "To start them at boot, without logging in, run: loginctl enable-linger"
  fi
}
uninstall_services() {
  local s
  for s in agent server; do
    managed "$s" || continue
    systemctl --user disable --now "lab-$s" || return 1
    echo "Removed the lab-$s service."
  done
  systemctl --user daemon-reload
  echo "Your data and secret were kept."
}

update_project() {
  need git || return 1
  git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "This folder is not a Git repository."; return 1; }
  local s running=()
  for s in server agent; do if is_running "$s"; then running+=("$s"); fi; done
  echo "Checking GitHub for updates..."
  git pull --ff-only origin main || { echo "Update stopped. Resolve the problem above and try again."; return 1; }
  if command -v go >/dev/null 2>&1; then build server || { echo "Running services were left untouched."; return 1; }; fi
  build agent || { echo "Running services were left untouched."; return 1; }
  # A fresh process, so the updated copy of this script does the restarts.
  for s in ${running[@]+"${running[@]}"}; do bash "$ROOT/lab.sh" restart "$s" || return 1; done
  echo; echo "LAB is up to date."
}

usage() {
  cat <<'HELP'
Usage: ./lab.sh [command] [server|agent|both]

  start | stop | restart   control services (default: both)
  status                   show what is running
  logs server|agent        show recent log lines
  build                    compile the server and the agent
  install | uninstall      start automatically with systemd (user services)
  open                     open the dashboard
  update                   pull from GitHub, rebuild and restart

Without a command, an interactive menu opens.
Settings go in lab.env; see README.md.
HELP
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
      printf ' %s%s%s' "$C_DIM" "${MENU_TAGS[$i]}" "$C_RESET"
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
  local rc=0
  (( $1 == 9 )) && leave
  LAST_ACTION="${MENU_ITEMS[$1]}"
  LAST_STATUS="Running..."
  : > "$OUTPUT_FILE"
  draw_screen
  case "$1" in
    0) build_all ;;
    1) start server ;;
    2) start agent ;;
    3) each start both ;;
    4) open_dashboard ;;
    5) show_status ;;
    6) stop agent; stop server ;;
    7) update_project ;;
    8) install_services both ;;
  esac >"$OUTPUT_FILE" 2>&1 || rc=$?
  if (( rc == 0 )); then LAST_STATUS="Completed successfully."; else LAST_STATUS="Finished with errors (exit code $rc)."; LAST_ACTION+=" (failed)"; fi
}
read_menu_key() {
  local key rest=""
  IFS= read -rsn1 key || return 1
  case "$key" in
    $'\033')
      IFS= read -rsn2 -t 0.1 rest || true
      case "$rest" in '[A'|OA) REPLY="UP" ;; '[B'|OB) REPLY="DOWN" ;; *) REPLY="OTHER" ;; esac ;;
    "") REPLY="ENTER" ;;
    0|q|Q) REPLY="EXIT" ;;
    *) REPLY="$key" ;;
  esac
}
restore_terminal() {
  stty "$ORIGINAL_STTY" 2>/dev/null
  printf '%s' "$C_RESET"
  tput cnorm 2>/dev/null
}
leave() { printf '\033[2J\033[HLAB Control Center closed.\n'; exit 0; }
menu() {
  ORIGINAL_STTY="$(stty -g)"
  trap restore_terminal EXIT
  trap 'exit 130' INT TERM HUP
  stty -echo -icanon time 0 min 1
  tput civis 2>/dev/null
  : > "$OUTPUT_FILE"
  while true; do
    draw_screen
    read_menu_key || exit 0 # the terminal was closed
    case "$REPLY" in
      UP) if (( SELECTED > 0 )); then SELECTED=$((SELECTED - 1)); fi ;;
      DOWN) if (( SELECTED < ${#MENU_ITEMS[@]} - 1 )); then SELECTED=$((SELECTED + 1)); fi ;;
      ENTER) run_selected "$SELECTED" ;;
      EXIT) leave ;;
      [1-9]) SELECTED=$((REPLY - 1)); run_selected "$SELECTED" ;;
    esac
  done
}

main() {
  local what="${2:-both}"
  case "${1:-menu}" in
    menu) if [[ -t 0 && -t 1 ]]; then menu; else usage; fi ;;
    start|restart) each "$1" "$what" ;;
    stop) if [[ "$what" == both ]]; then stop agent; stop server; else each stop "$what"; fi ;;
    status) show_status ;;
    logs) case "$what" in server|agent) logs "$what" "${3:-40}" ;; *) echo "Use: ./lab.sh logs server|agent"; return 1 ;; esac ;;
    build) if [[ "$what" == both ]]; then build_all; else each build "$what"; fi ;;
    install) install_services "$what" ;;
    uninstall) uninstall_services ;;
    open) open_dashboard ;;
    update) update_project ;;
    help|-h|--help) usage ;;
    *) echo "Unknown command: $1"; usage; return 1 ;;
  esac
}
main "$@"
exit
