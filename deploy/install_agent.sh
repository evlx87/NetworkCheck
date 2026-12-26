#!/usr/bin/env bash
# Скрипт установки агента NetworkCheck (этап 4.5).
#
# Создаёт изолированное venv, ставит агент (extras [agent]) и, если передан
# токен регистрации, регистрирует агент на сервере.
#
# Использование:
#   ./deploy/install_agent.sh [--server-url URL] [--token TOKEN] [--prefix DIR]
#
# Параметры:
#   --server-url  URL сервера (нужен для регистрации вместе с --token)
#   --token       токен регистрации (или переменная NCHECK_ENROLL_TOKEN)
#   --prefix      каталог установки (по умолчанию ~/.local/share/ncheck-agent)
set -euo pipefail

PREFIX="${HOME}/.local/share/ncheck-agent"
SERVER_URL=""
TOKEN="${NCHECK_ENROLL_TOKEN:-}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --server-url) SERVER_URL="$2"; shift 2 ;;
        --token) TOKEN="$2"; shift 2 ;;
        --prefix) PREFIX="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,13p' "$0"
            exit 0
            ;;
        *)
            echo "Неизвестная опция: $1" >&2
            exit 2
            ;;
    esac
done

command -v python3 >/dev/null 2>&1 || {
    echo "[!] python3 не найден: установите python3 + venv" >&2
    exit 1
}

mkdir -p "$PREFIX"
python3 -m venv "$PREFIX/.venv"
"$PREFIX/.venv/bin/pip" install --quiet --upgrade pip
"$PREFIX/.venv/bin/pip" install --quiet "$REPO_ROOT[agent]"

AGENT_BIN="$PREFIX/.venv/bin/ncheck-agent"
echo "[+] Агент установлен: $AGENT_BIN"

if [[ -n "$TOKEN" && -n "$SERVER_URL" ]]; then
    "$AGENT_BIN" enroll --server-url "$SERVER_URL" --token "$TOKEN" --force
    echo "[+] Агент зарегистрирован. Периодическая отправка:"
    echo "    $AGENT_BIN run --interval 300"
else
    echo "[i] Регистрация не выполнена: передайте --server-url и --token"
    echo "    (или NCHECK_ENROLL_TOKEN), например:"
    echo "    $AGENT_BIN enroll --server-url http://<IP>:8080 --token <ТОКЕН>"
fi

echo "[i] Пример systemd-юнита агента:"
cat <<UNIT
[Unit]
Description=NetworkCheck agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$AGENT_BIN run --interval 300
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT