"""Все константы и настройки в одном месте."""

from openpyxl.styles import PatternFill, Alignment, Border, Side

from ncheck.settings import get_config

_cfg = get_config()

# --- Подсеть и файлы ---
DEFAULT_SUBNET       = _cfg["scan"]["subnet"]
HISTORY_FILE         = _cfg["storage"]["history_file"]
KNOWN_DEVICES_FILE   = _cfg["storage"]["known_devices_file"]
DEFAULT_REPORT       = _cfg["reports"]["default_excel"]
LOGS_DIR             = _cfg["storage"]["logs_dir"]
DB_FILE              = _cfg["storage"]["database"]

# --- Таймауты и лимиты ---
CHUNK_SIZE           = _cfg["limits"]["chunk_size"]
CHUNK_TIMEOUT        = _cfg["limits"]["chunk_timeout"]
HOSTNAME_TIMEOUT     = _cfg["limits"]["hostname_timeout"]
KNOWN_RETENTION_DAYS = _cfg["retention"]["known_retention_days"]
NETBIOS_MAX_WORKERS  = _cfg["limits"]["netbios_max_workers"]

DEFAULT_PASSIVE_TIMEOUT = _cfg["scan"]["passive_timeout"]
DEFAULT_PORT_RANGE      = _cfg["scan"]["ports"]
DEFAULT_NMAP_ARGS       = _cfg["scan"]["nmap_args"]
DEFAULT_INSPECT_PORTS   = _cfg["scan"]["inspect_ports"]
DEFAULT_ENRICH_MODE     = _cfg["scan"]["enrich_mode"]

# --- Центральный сервер ---
SERVER_HOST                   = _cfg["server"]["host"]
SERVER_PORT                   = _cfg["server"]["port"]
SERVER_SCAN_INTERVAL          = _cfg["server"]["scan_interval_seconds"]
SERVER_AGENT_STALE_AFTER      = _cfg["server"]["agent_stale_after_seconds"]
SERVER_AUTO_SCAN              = _cfg["server"]["auto_scan"]
SERVER_REPORT_HISTORY_LIMIT   = _cfg["server"]["report_history_limit"]

# --- Статусы ---
STATUS_OCCUPIED = "занят"
STATUS_CONFLICT = "конфликт"
STATUS_OFFLINE  = "не в сети"
STATUS_FREE     = "свободен"

# --- Стили Excel ---
FILL_FREE     = PatternFill("solid", fgColor="C6EFCE")
FILL_OCCUPIED = PatternFill("solid", fgColor="FFFFFF")
FILL_CONFLICT = PatternFill("solid", fgColor="FFC7CE")
FILL_OFFLINE  = PatternFill("solid", fgColor="FFE699")
FILL_HEADER   = PatternFill("solid", fgColor="D9E1F2")
FILL_CHANGE   = PatternFill("solid", fgColor="FFEB9C")

_THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=_THIN, right=_THIN, top=_THIN, bottom=_THIN)
CENTER = Alignment(horizontal="center", vertical="center")
LEFT   = Alignment(horizontal="left",   vertical="center")