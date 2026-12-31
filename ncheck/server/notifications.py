#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Доставка уведомлений о сетевых событиях (этап 3.3, риск R24).

Читает таблицу ``events`` (IP_CONFLICT, DEVICE_NEW, DEVICE_OFFLINE,
DEVICE_ONLINE, SUBNET_BUSY, CERT_EXPIRING, API_KEY_EXPIRING) и
рассылает новые события по настроенным
каналам:

• webhook — POST JSON на URL из ``notifications.webhook_url``;
• e-mail — SMTP (``notifications.smtp_*``);
• Telegram — Bot API (``notifications.telegram_*``).

Дедупликация двухуровневая:
1. События пишутся в ``events`` с окном дедупликации (``db.record_event``) —
   повторяющееся состояние не плодит записей.
2. Доставка логируется в ``notification_log`` (UNIQUE(event_id, channel)):
   одно событие не доставляется в один канал дважды. Ошибки доставки не
   логируются — при следующем запуске событие повторяется по тем каналам,
   где доставки ещё не было (частичный сбой ретраится, R27).

Модуль никогда не бросает исключений наружу: ошибки каналов логируются.
"""

import json
import logging
import smtplib
import urllib.parse
import urllib.request
from email.message import EmailMessage
from urllib.parse import urlparse

from ncheck import db, metrics, settings
from ncheck.timeutil import now_iso


logger = logging.getLogger(__name__)

# Типы событий, о которых уведомляем по умолчанию.
DEFAULT_EVENT_TYPES = ("IP_CONFLICT", "DEVICE_NEW", "DEVICE_OFFLINE",
                       "SUBNET_BUSY", "CERT_EXPIRING",
                       "SSH_KEY_CHANGED", "API_KEY_EXPIRING")

EVENT_TITLES = {
    "IP_CONFLICT": "Конфликт IP-адреса",
    "DEVICE_NEW": "Новое устройство в сети",
    "DEVICE_OFFLINE": "Устройство ушло из сети",
    "DEVICE_ONLINE": "Устройство вернулось в сети",
    "SUBNET_BUSY": "Подсеть заполнена",
    "CERT_EXPIRING": "Истекает TLS-сертификат",
    "SSH_KEY_CHANGED": "Сменился SSH host-key устройства",
    "API_KEY_EXPIRING": "Истекает API-ключ",
}

TELEGRAM_API = "https://api.telegram.org"


def get_settings():
    """Читает секцию [notifications] с приведением типов.

    Возвращает словарь с ключами: enabled, dedup_window_hours,
    event_types, webhook_url, webhook_timeout, smtp_host, smtp_port,
    smtp_user, smtp_password, smtp_from, smtp_to, smtp_to_list,
    smtp_starttls, smtp_ssl, telegram_bot_token, telegram_chat_id.
    """
    raw = settings.get("notifications") or {}

    def as_str(key):
        return str(raw.get(key) or "").strip()

    smtp_to = as_str("smtp_to")
    return {
        "enabled": bool(raw.get("enabled", True)),
        "dedup_window_hours": float(raw.get("dedup_window_hours", 24) or 0),
        "event_types": set(raw.get("events") or DEFAULT_EVENT_TYPES),
        "webhook_url": as_str("webhook_url"),
        "webhook_timeout": float(raw.get("webhook_timeout_seconds", 10) or 10),
        "smtp_host": as_str("smtp_host"),
        "smtp_port": int(raw.get("smtp_port", 587) or 587),
        "smtp_user": as_str("smtp_user"),
        "smtp_password": str(raw.get("smtp_password") or ""),
        "smtp_from": as_str("smtp_from"),
        "smtp_to": smtp_to,
        "smtp_to_list": [x.strip() for x in smtp_to.split(",") if x.strip()],
        "smtp_starttls": bool(raw.get("smtp_starttls", True)),
        "smtp_ssl": bool(raw.get("smtp_ssl", False)),
        "telegram_bot_token": as_str("telegram_bot_token"),
        "telegram_chat_id": as_str("telegram_chat_id"),
    }


def validate_config(cfg=None):
    """Валидирует секцию [notifications]. Возвращает список ошибок.

    Пустой список — конфигурация непротиворечива: каждый канал либо
    настроен полностью, либо не используется. ``cfg`` — «сырой» словарь
    настроек (как в config.toml); по умолчанию читается текущая
    конфигурация.
    """
    raw = cfg if cfg is not None else (settings.get("notifications") or {})

    def as_str(key):
        return str(raw.get(key) or "").strip()

    errors = []

    webhook = as_str("webhook_url")
    if webhook:
        parsed = urlparse(webhook)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            errors.append(
                "notifications.webhook_url: ожидается http(s)-URL, "
                f"получено: {webhook[:80]!r}"
            )
    try:
        if float(raw.get("webhook_timeout_seconds", 10)) <= 0:
            raise ValueError
    except (TypeError, ValueError):
        errors.append(
            "notifications.webhook_timeout_seconds: положительное число"
        )
    try:
        if float(raw.get("dedup_window_hours", 24)) < 0:
            raise ValueError
    except (TypeError, ValueError):
        errors.append(
            "notifications.dedup_window_hours: неотрицательное число"
        )

    smtp_host = as_str("smtp_host")
    smtp_from = as_str("smtp_from")
    smtp_to = as_str("smtp_to")
    if smtp_host or smtp_from or smtp_to:
        if not smtp_host:
            errors.append(
                "notifications.smtp_host: обязателен при настроенной почте"
            )
        if not smtp_from:
            errors.append(
                "notifications.smtp_from: обязателен при настроенной почте"
            )
        if not smtp_to:
            errors.append(
                "notifications.smtp_to: обязателен при настроенной почте"
            )

    # Порт проверяется независимо: некорректен даже без остальных полей.
    if "smtp_port" in raw and raw["smtp_port"] is not None:
        port = raw["smtp_port"]
        if (isinstance(port, bool) or not isinstance(port, int)
                or not 1 <= port <= 65535):
            errors.append("notifications.smtp_port: целое число 1–65535")

    telegram_token = as_str("telegram_bot_token")
    telegram_chat = as_str("telegram_chat_id")
    if bool(telegram_token) != bool(telegram_chat):
        errors.append(
            "notifications.telegram_bot_token и telegram_chat_id "
            "задаются только вместе"
        )
    return errors


def build_message(event):
    """Событие из таблицы events -> (тема, текст) для каналов."""
    event_type = event.get("event_type") or "?"
    title = EVENT_TITLES.get(event_type, f"Событие {event_type}")
    lines = [
        f"[NetworkCheck] {title}",
        f"Время: {event.get('created_at') or '—'}",
    ]
    details = event.get("details") or ""
    if event_type == "API_KEY_EXPIRING":
        # Пункт 4.4: в ip-поле события служебный идентификатор ключа
        # («api-key:<id>») — наружу отдаём только метку и срок, сырого
        # токена в событии нет.
        key_info = _api_key_event_details(details)
        key_name = str(key_info.get("label") or "").strip() or (
            f"ключ #{key_info.get('key_id', '—')}"
        )
        lines.append(f"Ключ: {key_name}")
        if key_info.get("role"):
            lines.append(f"Роль: {key_info['role']}")
        lines.append(f"Действует до: {key_info.get('expires_at') or '—'}")
        days_left = key_info.get("days_left")
        lines.append(
            f"Осталось дней: {days_left if days_left is not None else '—'}"
        )
        return title, "\n".join(line for line in lines if line)
    if event_type == "SUBNET_BUSY":
        # В ip-поле события — CIDR подсети; детали — проценты.
        lines.append(f"Подсеть: {event.get('ip') or '—'}")
        lines.append(_subnet_busy_details_text(details))
        return title, "\n".join(line for line in lines if line)
    lines.append(f"IP: {event.get('ip') or '—'}")
    host = event.get("friendly_name") or event.get("hostname") or ""
    if host:
        lines.append(f"Устройство: {host}")
    if details:
        lines.append(f"Детали: {details}")
    return title, "\n".join(lines)


def _api_key_event_details(details):
    """Детали API_KEY_EXPIRING (JSON) в словарь; фолбэк — пустой словарь."""
    try:
        parsed = json.loads(details) if details else {}
    except (TypeError, ValueError):
        parsed = {}
    return parsed if isinstance(parsed, dict) else {}


def _subnet_busy_details_text(details):
    """Детали SUBNET_BUSY в человекочитаемый текст; фолбэк — сырьё."""
    try:
        parsed = json.loads(details) if details else {}
    except (TypeError, ValueError):
        parsed = {}
    if isinstance(parsed, dict) and parsed:
        return (
            f"Занято {parsed.get('busy_pct', '—')}%"
            f" (порог {parsed.get('threshold_pct', '—')}%):"
            f" свободно {parsed.get('free', '—')} из"
            f" {parsed.get('total', '—')} адресов"
        )
    return f"Детали: {details}" if details else ""


def send_webhook(url, payload, timeout=10.0):
    """POST JSON на webhook. Бросает исключение при неуспехе."""
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if not 200 <= response.status < 300:
            raise RuntimeError(f"webhook вернул HTTP {response.status}")


def send_email(cfg, subject, body):
    """Отправка письма через SMTP. Бросает исключение при ошибке."""
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = cfg["smtp_from"]
    message["To"] = ", ".join(cfg["smtp_to_list"])
    message.set_content(body)
    if cfg["smtp_ssl"]:
        server = smtplib.SMTP_SSL(
            cfg["smtp_host"], cfg["smtp_port"], timeout=30
        )
    else:
        server = smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=30)
    try:
        if cfg["smtp_starttls"] and not cfg["smtp_ssl"]:
            server.starttls()
        if cfg["smtp_user"]:
            server.login(cfg["smtp_user"], cfg["smtp_password"])
        server.send_message(message)
    finally:
        try:
            server.quit()
        except Exception:
            logger.debug("SMTP: ошибка при закрытии соединения "
                         "(несущественно)")


def send_telegram(cfg, text):
    """Отправка сообщения через Telegram Bot API."""
    url = f"{TELEGRAM_API}/bot{cfg['telegram_bot_token']}/sendMessage"
    data = urllib.parse.urlencode({
        "chat_id": cfg["telegram_chat_id"],
        "text": text,
    }).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="POST")
    with urllib.request.urlopen(request, timeout=15) as response:
        body = json.loads(response.read().decode("utf-8"))
    if not body.get("ok"):
        raise RuntimeError(
            f"Telegram API: {body.get('description', 'неизвестная ошибка')}"
        )


def iter_channels(cfg):
    """Список настроенных каналов: [(имя, send(event, subject, text))].

    Канал считается настроенным, если заданы все его обязательные поля;
    неполная конфигурация игнорируется (её ловит ``validate_config``).
    """
    channels = []
    if cfg["webhook_url"]:
        def send(event, subject, text):
            send_webhook(
                cfg["webhook_url"],
                {"source": "networkcheck", "subject": subject,
                 "text": text, "event": event},
                timeout=cfg["webhook_timeout"],
            )
        channels.append(("webhook", send))
    if cfg["smtp_host"] and cfg["smtp_from"] and cfg["smtp_to_list"]:
        def send(event, subject, text):
            send_email(cfg, subject, text)
        channels.append(("email", send))
    if cfg["telegram_bot_token"] and cfg["telegram_chat_id"]:
        def send(event, subject, text):
            send_telegram(cfg, text)
        channels.append(("telegram", send))
    return channels


def fetch_unnotified_events(conn, channels, limit=200):
    """События, по которым есть настроенный канал без записи о доставке.

    Событие считается обслуженным, когда в ``notification_log`` есть
    запись по каждому каналу из ``channels``. При частичном сбое (один
    канал доставил, другой упал) событие возвращается для повтора.
    Пустой список каналов означает, что настраивать нечего: событий
    не выбирается.
    """
    channels = [str(channel) for channel in channels]
    if not channels:
        return []
    placeholders = ", ".join("?" for _ in channels)
    rows = conn.execute(
        f"""
        SELECT e.id, e.created_at, e.event_type, e.device_id, e.ip,
               e.details, d.hostname, d.friendly_name
        FROM events e
        LEFT JOIN devices d ON d.id = e.device_id
        WHERE (
            SELECT COUNT(DISTINCT l.channel)
            FROM notification_log l
            WHERE l.event_id = e.id AND l.channel IN ({placeholders})
        ) < ?
        ORDER BY e.id
        LIMIT ?
        """,
        (*channels, len(channels), int(limit)),
    ).fetchall()
    return [dict(row) for row in rows]


def notify_pending_events(db_path=None, cfg=None, limit=200):
    """Доставляет новые события и пишет доставку в notification_log.

    Дедупликация: одно событие доставляется в один канал не чаще одного
    раза (UNIQUE(event_id, channel)); каналы, по которым событие уже
    доставлено, пропускаются — при частичном сбое повторяются только
    неудавшиеся (R27). События типов, не попавших в ``cfg["event_types"]``,
    пропускаются. Исключения не бросаются: ошибки каналов логируются.
    Возвращает статистику {"events", "delivered", "failed"}.
    """
    settings_dict = cfg if cfg is not None else get_settings()
    stats = {"events": 0, "delivered": 0, "failed": 0}
    if not settings_dict["enabled"]:
        return stats

    conn = db.get_connection(db_path)
    try:
        channels = [name for name, _ in iter_channels(settings_dict)]
        events = fetch_unnotified_events(conn, channels, limit=limit)
        if events:
            logger.info(
                "Уведомления: к доставке %s событий, каналов: %s",
                len(events), ", ".join(channels) or "—",
            )
        for event in events:
            if event["event_type"] not in settings_dict["event_types"]:
                continue
            stats["events"] += 1
            subject, text = build_message(event)
            delivered_channels = {
                row["channel"]
                for row in conn.execute(
                    "SELECT channel FROM notification_log WHERE event_id = ?",
                    (event["id"],),
                )
            }
            if delivered_channels:
                logger.warning(
                    "Повторная доставка события %s (%s): ранее успели "
                    "каналы %s — ретрай оставшихся (R27)",
                    event["id"], event["event_type"],
                    ", ".join(sorted(delivered_channels)),
                )
            for channel, sender in iter_channels(settings_dict):
                if channel in delivered_channels:
                    continue
                logger.debug(
                    "Доставка события %s (%s) через канал %s",
                    event["id"], event["event_type"], channel,
                )
                try:
                    sender(event, subject, text)
                except Exception as exc:
                    stats["failed"] += 1
                    metrics.NOTIFICATION_DELIVERIES.inc(
                        channel=channel, status="error")
                    logger.warning(
                        "Не удалось доставить событие %s (%s) через %s: %s",
                        event["id"], event["event_type"], channel, exc,
                    )
                    continue
                conn.execute(
                    """
                    INSERT INTO notification_log (event_id, channel, sent_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(event_id, channel) DO NOTHING
                    """,
                    (event["id"], channel, now_iso()),
                )
                stats["delivered"] += 1
                metrics.NOTIFICATION_DELIVERIES.inc(
                    channel=channel, status="success")
                logger.info(
                    "Уведомление доставлено: событие %s (%s) -> %s",
                    event["id"], event["event_type"], channel,
                )
        conn.commit()
    finally:
        conn.close()
    if stats["failed"]:
        logger.error(
            "Итог доставки уведомлений: событий %s, доставлено %s, "
            "неудачных доставок %s (повтор на следующем цикле)",
            stats["events"], stats["delivered"], stats["failed"],
        )
    return stats
