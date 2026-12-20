"""Фасад над настройками: имена совместимы с прежними константами.

Значения читаются лениво, при первом обращении к имени, поэтому импорт
этого модуля не читает файл конфигурации и не импортирует openpyxl.
"""

from ncheck import settings

# --- Статусы: коды в БД, русские подписи только на уровне представления ---
# Коды (используются в БД и API):
STATUS_OCCUPIED = "occupied"
STATUS_CONFLICT = "conflict"
STATUS_OFFLINE  = "offline"
STATUS_FREE     = "free"

# Русские подписи для отображения (только в UI/отчётах, не в БД):
STATUS_RU = {
    STATUS_OCCUPIED: "занят",
    STATUS_CONFLICT: "конфликт",
    STATUS_OFFLINE:  "не в сети",
    STATUS_FREE:     "свободен",
} 

# --- Имя константы -> путь в конфигурации ---
_SETTING_PATHS = {
    "DEFAULT_SUBNET":              "scan.subnet",
    "DEFAULT_PASSIVE_TIMEOUT":     "scan.passive_timeout",
    "DEFAULT_PORT_RANGE":          "scan.ports",
    "DEFAULT_NMAP_ARGS":           "scan.nmap_args",
    "DEFAULT_INSPECT_PORTS":       "scan.inspect_ports",
    "DEFAULT_ENRICH_MODE":         "scan.enrich_mode",

    "HISTORY_FILE":                "storage.history_file",
    "KNOWN_DEVICES_FILE":          "storage.known_devices_file",
    "LOGS_DIR":                    "storage.logs_dir",
    "DB_FILE":                     "storage.database",

    "DEFAULT_REPORT":              "reports.default_excel",

    "CHUNK_SIZE":                  "limits.chunk_size",
    "CHUNK_TIMEOUT":               "limits.chunk_timeout",
    "HOSTNAME_TIMEOUT":            "limits.hostname_timeout",
    "NETBIOS_MAX_WORKERS":         "limits.netbios_max_workers",

    "KNOWN_RETENTION_DAYS":        "retention.known_retention_days",

    "SERVER_HOST":                 "server.host",
    "SERVER_PORT":                 "server.port",
    "SERVER_SCAN_INTERVAL":        "server.scan_interval_seconds",
    "SERVER_AGENT_STALE_AFTER":    "server.agent_stale_after_seconds",
    "SERVER_AUTO_SCAN":            "server.auto_scan",
    "SERVER_REPORT_HISTORY_LIMIT": "server.report_history_limit",
}

# --- Стили Excel живут в ncheck.excel_styles (лениво, ради совместимости) ---
_EXCEL_STYLE_NAMES = frozenset({
    "FILL_FREE", "FILL_OCCUPIED", "FILL_CONFLICT", "FILL_OFFLINE",
    "FILL_HEADER", "FILL_CHANGE", "BORDER", "CENTER", "LEFT",
})


def __getattr__(name):
    """Разрешает прежние имена констант лениво, при обращении."""
    path = _SETTING_PATHS.get(name)
    if path is not None:
        return settings.get(path)

    if name in _EXCEL_STYLE_NAMES:
        from ncheck import excel_styles

        return getattr(excel_styles, name)

    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | set(_SETTING_PATHS) | set(_EXCEL_STYLE_NAMES))