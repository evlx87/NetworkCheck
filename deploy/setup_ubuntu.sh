#!/usr/bin/env bash
#
# NetworkCheck — развёртывание сервера на Ubuntu Server (22.04 / 24.04).
#
# Запуск из корня репозитория (или каталога deploy/) с правами root:
#
#   sudo ./deploy/setup_ubuntu.sh 192.168.12.0/24
#   sudo ./deploy/setup_ubuntu.sh 192.168.12.0 24            # адрес сети и префикс
#   sudo ./deploy/setup_ubuntu.sh 192.168.12.0 255.255.255.0 # адрес сети и маска
#   sudo ./deploy/setup_ubuntu.sh --keep-network              # сеть из существующего конфига
#
# Опции:
#   --port N          порт дашборда/API (по умолчанию 8080)
#   --host ADDR       адрес интерфейса (по умолчанию 0.0.0.0 — принимать
#                     агентов из сети; 127.0.0.1 — только локально)
#   --interval N      период фонового сетевого скана, секунд (по умолчанию 600)
#   --no-auto-scan    не запускать фоновый сетевой скан вместе с сервером
#   --no-dashboard    не разворачивать веб-дашборд: только API (страница «/»
#                     отвечает 404, работают /api/*)
#   --force           перезаписать существующий /etc/ncheck/config.toml
#   --keep-network    не требовать аргумент сети: взять scan.subnet из
#                     существующего /etc/ncheck/config.toml (удобно для
#                     повторных запусков/обновлений)
#   -h, --help        эта справка
#
# Что делает скрипт:
#   1. Устанавливает системные зависимости (python3, venv, pip, nmap,
#      iproute2, rsync); на Ubuntu 22.04 при отсутствии Python >= 3.11
#      доустанавливает Python 3.12 из PPA deadsnakes.
#   2. Копирует проект в /opt/ncheck и создаёт виртуальное окружение.
#   3. Устанавливает пакет с extras [server] (WSGI-сервер waitress).
#   4. Создаёт системного пользователя ncheck и каталоги /etc/ncheck,
#      /var/lib/ncheck (БД), /var/log/ncheck.
#   5. Генерирует /etc/ncheck/config.toml с указанной сетью.
#   6. Устанавливает systemd-сервис ncheck-server (CAP_NET_RAW для ARP-скана)
#      и запускает его; первый скан стартует немедленно.
#
# Повторный запуск обновляет код и перезапускает сервис; конфигурация
# сохраняется, если не указан --force.

set -euo pipefail

readonly INSTALL_DIR=/opt/ncheck
readonly CONFIG_DIR=/etc/ncheck
readonly DATA_DIR=/var/lib/ncheck
readonly LOG_DIR=/var/log/ncheck
readonly SERVICE_USER=ncheck
readonly SERVICE_NAME=ncheck-server
readonly CONFIG_FILE="${CONFIG_DIR}/config.toml"
readonly UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

PORT=8080
HOST=0.0.0.0
INTERVAL=600
AUTO_SCAN=true
NO_DASHBOARD=false
FORCE=false
KEEP_NETWORK=false
NETWORK=""
MASK=""

log()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'USAGE'
Использование: sudo ./deploy/setup_ubuntu.sh <адрес-сети> [маска] [опции]
              sudo ./deploy/setup_ubuntu.sh --keep-network [опции]

Примеры:
  sudo ./deploy/setup_ubuntu.sh 192.168.12.0/24
  sudo ./deploy/setup_ubuntu.sh 192.168.12.0 24
  sudo ./deploy/setup_ubuntu.sh 192.168.12.0 255.255.255.0
  sudo ./deploy/setup_ubuntu.sh --keep-network   # обновить, сохранив текущую сеть

Опции:
  --port N          порт дашборда/API (по умолчанию 8080)
  --host ADDR       адрес интерфейса (по умолчанию 0.0.0.0; 127.0.0.1 — только локально)
  --interval N      период фонового сетевого скана, секунд (по умолчанию 600)
  --no-auto-scan    не запускать фоновый сетевой скан вместе с сервером
  --no-dashboard    не разворачивать веб-дашборд: только API (страница «/»
                    отвечает 404, работают /api/*)
  --force           перезаписать существующий /etc/ncheck/config.toml
  --keep-network    аргумент сети не требуется: взять scan.subnet из
                    существующего /etc/ncheck/config.toml
  -h, --help        эта справка

Скрипт устанавливает зависимости, копирует проект в /opt/ncheck, создаёт
пользователя ncheck, конфигурацию /etc/ncheck/config.toml и systemd-сервис
ncheck-server с указанной сетью. Повторный запуск обновляет код и
перезапускает сервис; конфигурация сохраняется (кроме --force).
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --port)       PORT="${2:?--port требует значение}"; shift 2 ;;
        --host)       HOST="${2:?--host требует значение}"; shift 2 ;;
        --interval)   INTERVAL="${2:?--interval требует значение}"; shift 2 ;;
        --no-auto-scan) AUTO_SCAN=false; shift ;;
        --no-dashboard) NO_DASHBOARD=true; shift ;;
        --force)      FORCE=true; shift ;;
        --keep-network) KEEP_NETWORK=true; shift ;;
        -h|--help)    usage; exit 0 ;;
        --*)          die "Неизвестная опция: $1 (см. --help)" ;;
        *)
            if [ -z "$NETWORK" ]; then
                NETWORK="$1"
            elif [ -z "$MASK" ]; then
                MASK="$1"
            else
                die "Лишний аргумент: $1 (ожидается адрес сети и маска)"
            fi
            shift
            ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "Запустите скрипт с правами root: sudo $0 $NETWORK $MASK"
if [ "$KEEP_NETWORK" = true ] && { [ -n "$NETWORK" ] || [ -n "$MASK" ]; }; then
    die "--keep-network не сочетается с аргументом сети (уберите адрес/маску или опцию)"
fi
if [ "$KEEP_NETWORK" != true ] && [ -z "$NETWORK" ]; then
    usage
    die "Не задана сеть. Пример: sudo $0 192.168.12.0/24 (или --keep-network для текущей сети)"
fi

[[ "$PORT"     =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] \
    || die "--port должен быть целым числом 1..65535, получено: $PORT"
[[ "$INTERVAL" =~ ^[0-9]+$ ]] && [ "$INTERVAL" -ge 10 ] \
    || die "--interval должен быть целым числом >= 10, получено: $INTERVAL"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${NCHECK_PROJECT_DIR:-$(dirname "$SCRIPT_DIR")}"
[ -f "$PROJECT_ROOT/pyproject.toml" ] && [ -d "$PROJECT_ROOT/ncheck" ] \
    || die "Не найден исходный код проекта в $PROJECT_ROOT (запустите из репозитория)"

export DEBIAN_FRONTEND=noninteractive

log "Установка системных зависимостей..."
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    python3 python3-venv python3-pip nmap iproute2 rsync ca-certificates

# NetworkCheck требует Python >= 3.11 (Ubuntu 22.04 приносит 3.10).
PYTHON_BIN=python3
if ! "$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
    warn "Python $("$PYTHON_BIN" -V 2>&1 | awk '{print $2}') < 3.11 — ставлю Python 3.12 из PPA deadsnakes..."
    apt-get install -y -qq --no-install-recommends software-properties-common
    add-apt-repository -y ppa:deadsnakes/ppa >/dev/null
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends python3.12 python3.12-venv
    PYTHON_BIN=python3.12
fi

if [ "$KEEP_NETWORK" = true ]; then
    [ -f "$CONFIG_FILE" ] || die "--keep-network: конфигурация $CONFIG_FILE не найдена — укажите сеть аргументом"
    log "Чтение сети из $CONFIG_FILE..."
    SUBNET="$(python3 - "$CONFIG_FILE" <<'PY'
import ipaddress
import re
import sys

try:
    text = open(sys.argv[1], encoding="utf-8").read()
except OSError as exc:
    sys.stderr.write(f"Не удалось прочитать конфиг: {exc}\n")
    sys.exit(2)
match = re.search(r'^\s*subnet\s*=\s*"([^"]+)"', text, re.M)
if not match:
    sys.stderr.write("В конфигурации не найден параметр subnet (секция [scan])\n")
    sys.exit(2)
try:
    net = ipaddress.ip_network(match.group(1), strict=False)
except ValueError as exc:
    sys.stderr.write(f"Некорректный subnet: {exc}\n")
    sys.exit(2)
print(net.with_prefixlen)
PY
)" || die "--keep-network: не удалось прочитать scan.subnet из $CONFIG_FILE"
    log "Сеть взята из конфигурации: $SUBNET"
else
    log "Проверка сети/маски: $NETWORK ${MASK}"
    SUBNET="$(python3 - "$NETWORK" ${MASK:+"$MASK"} <<'PY'
import ipaddress
import sys

net_arg = sys.argv[1]
mask_arg = sys.argv[2] if len(sys.argv) > 2 else ""
try:
    if mask_arg:
        net = ipaddress.ip_network(f"{net_arg}/{mask_arg}", strict=False)
    else:
        net = ipaddress.ip_network(net_arg, strict=False)
except ValueError as exc:
    sys.stderr.write(f"Некорректные адрес сети или маска: {exc}\n")
    sys.exit(2)
print(net.with_prefixlen)
PY
)" || die "Не удалось разобрать сеть. Примеры: 192.168.12.0/24, 192.168.12.0 24, 192.168.12.0 255.255.255.0"
    if [ "$SUBNET" != "$NETWORK" ]; then
        warn "Сеть нормализована: $NETWORK -> $SUBNET"
    fi
fi

log "Создание пользователя и каталогов..."
id -u "$SERVICE_USER" >/dev/null 2>&1 \
    || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR"
chown "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" "$LOG_DIR"

log "Копирование проекта в $INSTALL_DIR..."
mkdir -p "$INSTALL_DIR"
rsync -a --delete \
    --exclude '.git/' --exclude '.venv/' --exclude '__pycache__/' \
    --exclude '*.pyc' --exclude '.ruff_cache/' --exclude '.idea/' \
    --exclude '.pytest_cache/' --exclude 'config.toml' \
    --exclude '*.db' --exclude '*.db-wal' --exclude '*.db-shm' \
    --exclude 'logs/' --exclude 'reports/' --exclude 'data/' \
    --exclude 'ncheck.egg-info/' --exclude '*.log' \
    "$PROJECT_ROOT/" "$INSTALL_DIR/"
chown -R root:root "$INSTALL_DIR"

log "Виртуальное окружение и установка пакета (это может занять несколько минут)..."
"$PYTHON_BIN" -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade pip wheel
"$INSTALL_DIR/.venv/bin/pip" install --quiet "$INSTALL_DIR"'[server]'

if [ -f "$CONFIG_FILE" ] && [ "$FORCE" != true ]; then
    warn "$CONFIG_FILE уже существует — оставляю без изменений (перезапись: --force)."
else
    if [ "$NO_DASHBOARD" = true ]; then DASHBOARD_TOML=false; else DASHBOARD_TOML=true; fi
    log "Генерация $CONFIG_FILE (сеть: $SUBNET)..."
    cat > "$CONFIG_FILE" <<EOF
# Конфигурация NetworkCheck — создана deploy/setup_ubuntu.sh
# После правок выполните: sudo systemctl restart ${SERVICE_NAME}

[scan]
subnet = "${SUBNET}"

[storage]
database = "${DATA_DIR}/ncheck.db"
logs_dir = "${LOG_DIR}"

[server]
host = "${HOST}"
port = ${PORT}
auto_scan = ${AUTO_SCAN}
scan_interval_seconds = ${INTERVAL}
dashboard_enabled = ${DASHBOARD_TOML}
EOF
    chmod 644 "$CONFIG_FILE"
fi

# Приватность по умолчанию: сервер отказывается стартовать на не-loopback
# адресе без --allow-remote. Скрипт разворачивает сетевой сервер (по
# умолчанию HOST=0.0.0.0 — приём агентов из сети), поэтому для внешнего
# адреса передаём --allow-remote; для 127.0.0.1/localhost флаг не нужен.
case "$HOST" in
    127.0.0.1|localhost|::1) SERVE_REMOTE_FLAG="" ;;
    *) SERVE_REMOTE_FLAG="--allow-remote" ;;
esac
# --no-dashboard дублируем флагом: действует даже при уже существующем
# config.toml (он перезаписывается только с --force).
SERVE_FLAGS="$SERVE_REMOTE_FLAG"
if [ "$NO_DASHBOARD" = true ]; then
    SERVE_FLAGS="${SERVE_FLAGS:+${SERVE_FLAGS} }--no-dashboard"
fi

log "Установка systemd-сервиса ${SERVICE_NAME}..."
cat > "$UNIT_FILE" <<EOF
[Unit]
Description=NetworkCheck — сервер инвентаризации локальной сети
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${DATA_DIR}
Environment=NCHECK_CONFIG=${CONFIG_FILE}
ExecStart=${INSTALL_DIR}/.venv/bin/ncheck-server serve ${SERVE_FLAGS}
Restart=on-failure
RestartSec=5
# Raw-сокеты нужны для ARP-сканирования и nmap -sS
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${LOG_DIR}
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$UNIT_FILE"

systemctl daemon-reload
systemctl enable --quiet "$SERVICE_NAME"
systemctl restart "$SERVICE_NAME"

sleep 3
if systemctl is-active --quiet "$SERVICE_NAME"; then
    SERVICE_STATE="active (running)"
else
    SERVICE_STATE="НЕ запущен — смотрите: journalctl -u ${SERVICE_NAME} -n 50"
fi

SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -n "$SERVER_IP" ] || SERVER_IP="<IP-адрес-сервера>"

if [ "$NO_DASHBOARD" = true ]; then
    ENDPOINT_LINE="  API (без дашборда):   http://${SERVER_IP}:${PORT}/api/health"
else
    ENDPOINT_LINE="  Дашборд и API:       http://${SERVER_IP}:${PORT}/"
fi
echo
log "Развёртывание завершено. Сеть: ${SUBNET}"
cat <<EOF

${ENDPOINT_LINE}
  Статус сервиса:  ${SERVICE_STATE}
  Логи:            journalctl -u ${SERVICE_NAME} -f
  Конфигурация:    ${CONFIG_FILE}
  База данных:     ${DATA_DIR}/ncheck.db

  Первый сетевой скан стартует сразу после запуска (может занять
  несколько минут); затем — каждые ${INTERVAL} с.

  Регистрация агентов (заявка -> одобрение):
    На целевой машине:
      ncheck-agent enroll --server-url http://${SERVER_IP}:${PORT} --wait
    Здесь (одобрить заявку):
      sudo NCHECK_CONFIG=${CONFIG_FILE} ${INSTALL_DIR}/.venv/bin/ncheck-server agent pending
      sudo NCHECK_CONFIG=${CONFIG_FILE} ${INSTALL_DIR}/.venv/bin/ncheck-server agent approve <request_id>
    После одобрения агент сам получит токен при опросе; запускать
    ncheck-agent run отдельно больше не нужно.

EOF
