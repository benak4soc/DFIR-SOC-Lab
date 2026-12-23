#!/usr/bin/env bash
# Installs the DFIR SOC lab with Docker. Needs bash, git, openssl and Docker with Compose 2.24.4+.
# Linux, macOS, or Windows inside WSL2. Safe to run again.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
P="$ROOT/platforms"
export LAB_ROOT="$ROOT"
WAZUH_VERSION=4.14.10
# 0.0.0.0 once './install.sh agents' has opened the agent ports.
LAB_AGENT_BIND="$(sed -n 's/^LAB_AGENT_BIND=//p' "$ROOT/.env" 2>/dev/null | head -1)" || true
export LAB_AGENT_BIND="${LAB_AGENT_BIND:-127.0.0.1}"

usage() {
  cat <<'U'
Usage: ./install.sh <command>
  core            Wazuh and the playbook (about 6 GB of RAM for Docker)
  full            core plus Shuffle, DFIR-IRIS and MISP (about 16 GB)
  shuffle <url>   connect Wazuh to your Shuffle webhook URL
  agents          let other computers connect to Wazuh, and print the Windows agent commands
  agents off      accept agents from this computer only
  agents list     list the connected agents
  send            send the lab stories to Wazuh and list the alerts
  creds           print addresses and logins
  status          show the containers
  stop            stop everything and keep the data (start again with core or full)
U
}

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
hex() { openssl rand -hex "$1"; }

# set_kv FILE KEY VALUE: replace KEY=... (also when commented out), or append it.
set_kv() {
  local tmp; tmp="$(mktemp)"
  awk -v k="$2" -v v="$3" '
    $0 ~ "^#?" k "=" { if (!done) print k "=" v; done = 1; next } { print }
    END { if (!done) print k "=" v }' "$1" > "$tmp"
  cat "$tmp" > "$1"; rm -f "$tmp"
}
get_kv() { sed -n "s/^$2=//p" "$1" | head -1; }

playbook() { docker compose --project-directory "$ROOT" -f "$ROOT/compose.yaml" -f "$ROOT/deploy/playbook.yml" "$@"; }
wazuh()    { (cd "$P/wazuh-docker/single-node" && docker compose -f docker-compose.yml -f "$ROOT/deploy/wazuh.yml" "$@"); }
shuffle()  { (cd "$P/Shuffle" && docker compose -f docker-compose.yml -f "$ROOT/deploy/shuffle.yml" "$@"); }
iris()     { (cd "$P/iris-web" && docker compose -f docker-compose.yml -f "$ROOT/deploy/iris.yml" "$@"); }
misp()     { (cd "$P/misp-docker" && docker compose -f docker-compose.yml -f "$ROOT/deploy/misp.yml" "$@"); }

# 'docker restart' leaves a stale PID file that can stop Wazuh's API, and with it the manager.
# A new container avoids that; all Wazuh data is in volumes.
recreate_manager() { wazuh up -d --no-deps --force-recreate wazuh.manager; }

fetch() { # fetch DIR URL [TAG]
  [ -d "$P/$1/.git" ] && return
  say "Downloading $1"
  git -c advice.detachedHead=false clone -q --depth 1 ${3:+-b "$3"} "$2" "$P/$1"
}

preflight() { # preflight MIN_GB
  local c v gb maps
  for c in docker git openssl awk; do command -v "$c" >/dev/null || die "$c is not installed."; done
  docker info >/dev/null 2>&1 || die "Docker is not running, or your user may not use it."
  v="$(docker compose version --short 2>/dev/null | sed 's/^v//')" || true
  [ -n "$v" ] || die "Docker Compose v2 is not installed."
  [ "$(printf '%s\n2.24.4\n' "$v" | sort -V | head -1)" = "2.24.4" ] || die "Docker Compose $v is too old; 2.24.4 or newer is needed."
  gb=$(( $(docker info --format '{{.MemTotal}}') / 1000000000 ))
  [ "$gb" -ge "$1" ] || die "Docker has ${gb} GB of RAM; this needs about $1 GB. On Docker Desktop raise it in Settings > Resources (or .wslconfig), or use './install.sh core'."
  maps="$(docker run --rm python:3.12-slim cat /proc/sys/vm/max_map_count)"
  [ "$maps" -ge 262144 ] || die "vm.max_map_count is $maps; Wazuh needs 262144. Run this, then try again:
  sudo sysctl -w vm.max_map_count=262144
To keep it after a reboot:
  echo vm.max_map_count=262144 | sudo tee /etc/sysctl.d/99-dfir-lab.conf"
}

# Checked through Docker because the certificate folder may be readable by root only.
has_certs() {
  mkdir -p "$1/config/wazuh_indexer_ssl_certs"
  docker run --rm -v "$1/config/wazuh_indexer_ssl_certs:/c:ro" python:3.12-slim test -f /c/root-ca.pem
}

install_core() {
  mkdir -p "$P"
  docker network inspect dfir-lab >/dev/null 2>&1 || docker network create dfir-lab >/dev/null

  if [ ! -f "$ROOT/.env" ]; then
    cp "$ROOT/.env.example" "$ROOT/.env"; chmod 600 "$ROOT/.env"
    set_kv "$ROOT/.env" LAB_TOKEN "$(hex 16)"
  fi

  fetch wazuh-docker https://github.com/wazuh/wazuh-docker.git "v$WAZUH_VERSION"
  local w="$P/wazuh-docker/single-node"
  local conf="$w/config/wazuh_cluster/wazuh_manager.conf"
  if ! has_certs "$w"; then
    say "Creating the Wazuh certificates"
    (cd "$w" && docker compose -f generate-indexer-certs.yml run --rm generator) || true
    has_certs "$w" || die "Wazuh's certificate tool failed. It needs access to packages.wazuh.com."
  fi
  if ! grep -q dfir-lab.log "$conf"; then
    cat >> "$conf" <<'X'

<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/dfir-lab.log</location>
  </localfile>
</ossec_config>
X
  fi
  say "Starting Wazuh and the playbook"
  wazuh up -d
  recreate_manager
  playbook up -d --force-recreate   # reloads the code after an update
}

install_platforms() {
  fetch Shuffle https://github.com/Shuffle/Shuffle
  fetch iris-web https://github.com/dfir-iris/iris-web.git v2.4.29
  fetch misp-docker https://github.com/MISP/misp-docker.git
  local e

  mkdir -p "$P/Shuffle/shuffle-database" "$P/Shuffle/shuffle-files"
  set_kv "$P/Shuffle/.env" DB_LOCATION "$P/Shuffle/shuffle-database"
  docker run --rm -v "$P/Shuffle/shuffle-database:/d" python:3.12-slim chown 1000:1000 /d

  e="$P/iris-web/.env"
  if [ ! -f "$e" ]; then
    cp "$P/iris-web/.env.model" "$e"; chmod 600 "$e"
    set_kv "$e" POSTGRES_PASSWORD "$(hex 16)"
    set_kv "$e" POSTGRES_ADMIN_PASSWORD "$(hex 16)"
    set_kv "$e" IRIS_SECRET_KEY "$(hex 32)"
    set_kv "$e" IRIS_SECURITY_PASSWORD_SALT "$(hex 16)"
    set_kv "$e" IRIS_ADM_PASSWORD "Lab-$(hex 10)"
    set_kv "$e" IRIS_ADM_API_KEY "$(hex 32)"
    set_kv "$e" INTERFACE_HTTPS_PORT 8443
  fi

  e="$P/misp-docker/.env"
  if [ ! -f "$e" ]; then
    cp "$P/misp-docker/template.env" "$e"; chmod 600 "$e"
    set_kv "$e" BASE_URL http://localhost:8081
    set_kv "$e" ADMIN_KEY "$(hex 20)"
    set_kv "$e" ADMIN_PASSWORD "Lab-$(hex 10)"
  fi

  e="$ROOT/.env"
  set_kv "$e" IRIS_URL https://iris:8443
  set_kv "$e" IRIS_API_KEY "$(get_kv "$P/iris-web/.env" IRIS_ADM_API_KEY)"
  set_kv "$e" MISP_URL http://misp:8080
  set_kv "$e" MISP_API_KEY "$(get_kv "$P/misp-docker/.env" ADMIN_KEY)"
  set_kv "$e" LAB_TLS_INSECURE 1

  say "Starting Shuffle";   shuffle up -d
  say "Starting DFIR-IRIS"; iris up -d
  say "Starting MISP (the first start takes several minutes)"
  misp up -d || say "MISP is still starting; continuing"
  playbook up -d
  say "Adding the EICAR event to MISP"
  playbook exec -T playbook python lab/seed_misp.py 15 \
    || say "MISP was not ready. Run './install.sh full' again later to add the event."
}

connect_shuffle() {
  local hook conf tmp
  hook="$(printf '%s' "${1:-}" | grep -oE 'webhook_[A-Za-z0-9-]+' | head -1)" || true
  [ -n "$hook" ] || die "Give the webhook URL from the Shuffle trigger; it contains 'webhook_...'."
  conf="$P/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf"
  [ -f "$conf" ] || die "Install the lab first."
  tmp="$(mktemp)"
  # Drop an earlier lab integration, then add the current one.
  awk '/<!-- dfir-lab shuffle -->/{skip=1} !skip{print} /<!-- \/dfir-lab shuffle -->/{skip=0}' "$conf" > "$tmp"
  { echo '<!-- dfir-lab shuffle -->'
    sed "s/webhook_REPLACE_ME/$hook/" "$ROOT/wazuh/integration/shuffle.xml"
    echo '<!-- /dfir-lab shuffle -->'; } >> "$tmp"
  cat "$tmp" > "$conf"; rm -f "$tmp"
  recreate_manager
  say "Wazuh now sends the lab alerts to Shuffle"
}

agents() {
  local conf pass
  conf="$P/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf"
  [ -f "$conf" ] && [ -f "$ROOT/.env" ] || die "Run './install.sh core' first."
  case "${1:-on}" in
    list) wazuh exec -T wazuh.manager /var/ossec/bin/agent_control -l; return ;;
    off)  set_kv "$ROOT/.env" LAB_AGENT_BIND 127.0.0.1; export LAB_AGENT_BIND=127.0.0.1
          recreate_manager; say "Only this computer can reach the agent ports now"; return ;;
    on)   ;;
    *)    die "Use 'agents', 'agents off' or 'agents list'." ;;
  esac
  pass="$(get_kv "$ROOT/.env" LAB_AGENT_PASSWORD)"
  if [ -z "$pass" ]; then pass="$(hex 16)"; set_kv "$ROOT/.env" LAB_AGENT_PASSWORD "$pass"; fi
  sed 's#<use_password>no</use_password>#<use_password>yes</use_password>#' "$conf" > "$conf.tmp"
  cat "$conf.tmp" > "$conf"; rm -f "$conf.tmp"
  grep -q '<use_password>yes</use_password>' "$conf" || die "Could not turn on the enrollment password; the ports stay closed."
  set_kv "$ROOT/.env" LAB_AGENT_BIND 0.0.0.0; export LAB_AGENT_BIND=0.0.0.0
  recreate_manager
  # Written before the ports are useful: without the right password an agent cannot enroll.
  printf '%s\n' "$pass" | wazuh exec -T wazuh.manager sh -c \
    'umask 027; cat > /var/ossec/etc/authd.pass; chown root:wazuh /var/ossec/etc/authd.pass; chmod 640 /var/ossec/etc/authd.pass'
  recreate_manager
  cat <<X

Agents can now connect on TCP ports 1514 and 1515. The dashboard and all other ports stay local.

On the computer to monitor, in PowerShell as Administrator. Replace LAPTOP_IP with this
computer's address as seen from there:

  \$laptop = "LAPTOP_IP"
  Test-NetConnection \$laptop -Port 1515
  Test-NetConnection \$laptop -Port 1514

Go on only if both say TcpTestSucceeded : True.

  Invoke-WebRequest https://packages.wazuh.com/4.x/windows/wazuh-agent-$WAZUH_VERSION-1.msi -OutFile \$env:TEMP\\wazuh-agent.msi
  Start-Process msiexec.exe -Wait -ArgumentList "/i \$env:TEMP\\wazuh-agent.msi /q WAZUH_MANAGER=\$laptop WAZUH_REGISTRATION_PASSWORD=$pass"
  Start-Service WazuhSvc

Then check here with: ./install.sh agents list
X
}

send_lab() {
  local before i st
  say "Waiting for Wazuh"
  for i in $(seq 60); do
    # The status command exits non-zero when optional daemons are off, so read its text instead.
    st="$(wazuh exec -T wazuh.manager /var/ossec/bin/wazuh-control status 2>/dev/null)" || true
    case "$st" in *"logcollector is running"*) break ;; esac
    [ "$i" -lt 60 ] || die "The Wazuh manager is not ready."
    sleep 3
  done
  sleep 5
  before="$(wazuh exec -T wazuh.manager sh -c 'wc -l < /var/ossec/logs/alerts/alerts.json')"
  say "Sending the stories (about a minute)"
  # Wazuh reads the file in batches and works in parallel, so a login that must come after
  # earlier lines waits for those lines to be processed first.
  playbook exec -T playbook python lab/demo.py | sed -n 's/^  \(Nov .*\)/\1/p' \
    | while IFS= read -r line; do
        case "$line" in *"result=success"*) sleep 4 ;; esac
        printf '%s\n' "$line"
      done \
    | wazuh exec -T wazuh.manager sh -c 'cat >> /var/ossec/logs/dfir-lab.log'
  sleep 10
  say "Lab alerts (number of times, rule)"
  wazuh exec -T wazuh.manager sh -c "tail -n +$((before + 1)) /var/ossec/logs/alerts/alerts.json" \
    | grep -oE '"description":"[^"]*","id":"100(101|202|301|401|501|601|701|801)"' | sort | uniq -c \
    || die "No lab alerts were raised."
}

creds() {
  echo
  echo "Wazuh      https://localhost        admin / SecretPassword  (Wazuh's public default)"
  echo "Playbook   http://localhost:8088/health"
  echo "           X-Lab-Token: $(get_kv "$ROOT/.env" LAB_TOKEN)"
  if [ -f "$P/iris-web/.env" ]; then
    echo "Shuffle    http://localhost:3001    create the admin account on the first visit"
    echo "DFIR-IRIS  https://localhost:8443   administrator / $(get_kv "$P/iris-web/.env" IRIS_ADM_PASSWORD)"
    echo "MISP       http://localhost:8081    admin@admin.test / $(get_kv "$P/misp-docker/.env" ADMIN_PASSWORD)"
  fi
  if [ "$LAB_AGENT_BIND" = 127.0.0.1 ]; then echo "Every port listens on this computer only."
  else echo "Ports 1514 and 1515 accept agents from the network. All other ports are local."; fi
}

each() { # run a compose command for every installed platform
  playbook "$@"
  [ ! -d "$P/wazuh-docker" ] || wazuh "$@"
  [ ! -f "$P/iris-web/.env" ] || { shuffle "$@"; iris "$@"; misp "$@"; }
}

case "${1:-}" in
  core)    preflight 6;  install_core; creds ;;
  full)    preflight 15; install_core; install_platforms; creds ;;
  shuffle) connect_shuffle "${2:-}" ;;
  agents)  agents "${2:-on}" ;;
  send)    send_lab ;;
  creds)   creds ;;
  status)  each ps ;;
  stop)    each down ;;
  *)       usage; [ -z "${1:-}" ] || exit 1 ;;
esac
