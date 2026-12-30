# NetworkCheck — центральный сервер (этап 4.5).
#
# Сборка:  docker build -t ncheck-server .
# Запуск:  docker compose up -d   (см. docker-compose.yml)
#
# Активный ARP-скан из контейнера требует NET_RAW и host-сети Linux
# (в compose раскомментируйте network_mode: host); без этого работают
# дашборд, API агентов и пассивное обнаружение.
FROM python:3.12-slim

WORKDIR /opt/ncheck

# Метаданные пакета и код: слой кэшируется отдельно от кода.
COPY pyproject.toml README.md requirements.txt LICENSE ./
COPY ncheck ./ncheck

RUN pip install --no-cache-dir ".[server]"

# База — в томе /data; сервер слушает все интерфейсы (дашборд и API
# отдаются через проброшенный порт). NC_ALLOW_REMOTE=1 — осознанное
# разрешение внешнего bind: приватный режим ncheck/server/cli.py иначе
# не позволит serve стартовать на 0.0.0.0.
ENV NCHECK_DB=/data/ncheck.db \
    NCHECK_SERVER_HOST=0.0.0.0 \
    NCHECK_SERVER_PORT=8080 \
    NC_ALLOW_REMOTE=1

VOLUME ["/data"]
EXPOSE 8080

# Инициализация/миграции схемы при старте, затем сервер.
CMD ["sh", "-c", "ncheck-server init-db && exec ncheck-server serve"]