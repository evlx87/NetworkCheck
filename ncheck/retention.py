#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ретенция и месячные агрегаты (направление 3, п. 3.4).

БД не должна расти бесконечно на многолетних инсталляциях: тяжёлые
строки ``scan_devices.raw_json`` накапливаются с каждым сканом. Модуль
решает две задачи:

* **роллап** — идемпотентный пересчёт/добор месячных агрегатов
  (таблица ``monthly_stats``): число сканов, доля устройств «в сети»
  (online%), число замеченных устройств и событий по месяцам;
* **сжатие** — удаление старых строк ``scan_devices`` по политике
  ``retention.scan_devices_keep_months``. Перед удалением агрегаты за
  удаляемые периоды гарантированно пересчитаны и сохранены, поэтому
  исторические тренды остаются корректными и после сжатия.

Политика по умолчанию консервативна: ``retention.enabled = false`` и
``scan_devices_keep_months = 0`` — ничего не удаляется, пока явнее не
включено (секция ``[retention]`` в конфиге). Ручной запуск — CLI
``ncheck db retention``; периодическая задача сервера —
``RetentionScheduler`` (``ncheck/server/scheduler.py``) под арендой
``db-retention``; чтение агрегатов — API ``GET /api/monthly-stats``.

Месяц агрегируется по «дню в метке» (UTC): все новые метки проекта
пишутся в UTC (``timeutil``), а старые приводятся командой
``ncheck db fix-time``; записи с явным ненулевым смещением на границе
месяца могут относиться к соседнему месяцу до выполнения fix-time.
Строки с неразобранной/пустой меткой времени в роллапе пропускаются,
а при сжатии консервативно не удаляются.
"""

import calendar
import logging
import re

from ncheck import db, settings
from ncheck.timeutil import iso_utc, parse_time, utc_now


logger = logging.getLogger(__name__)

# Ключ месяца: «YYYY-MM» (UTC). Строки с такой меткой сравниваются
# лексикографически — этого достаточно для границ месяцев.
MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")

# Размер пачки удаления: длинные списки id не тянем в один IN.
_DELETE_BATCH = 500

# Колонки месячного агрегата в порядке выдачи (CLI/API/дашборд).
MONTHLY_STATS_COLUMNS = (
    "month",
    "scans_total",
    "observations_total",
    "observations_online",
    "online_pct",
    "devices_seen",
    "events_total",
    "computed_at",
)

# Колонки месячного агрегата занятости подсетей (пункт 1.1) в порядке
# выдачи (API/отчёты/дашборд).
SUBNET_TREND_COLUMNS = (
    "month",
    "subnet",
    "scans_total",
    "observations_total",
    "observations_online",
    "busy_pct",
    "computed_at",
)


def ensure_table(conn):
    """Создаёт ``monthly_stats``, если её ещё нет (старая база без миграции).

    Основная миграция — клиентская v8 (``db.MIGRATIONS``); защита нужна
    базам, создённым до обновления программы, и вызовам в обход
    ``init_db``.
    """
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS monthly_stats (
            month TEXT PRIMARY KEY,
            scans_total INTEGER NOT NULL DEFAULT 0,
            observations_total INTEGER NOT NULL DEFAULT 0,
            observations_online INTEGER NOT NULL DEFAULT 0,
            online_pct REAL,
            devices_seen INTEGER NOT NULL DEFAULT 0,
            events_total INTEGER NOT NULL DEFAULT 0,
            computed_at TEXT NOT NULL
        )
        """
    )


def config_values():
    """Политика ретенции из конфигурации (секция ``[retention]``).

    Некорректные значения заменяются консервативными (сжатие выключено)
    с предупреждением в лог: ошибка конфигурации не должна удалять
    данные.
    """
    enabled = bool(settings.get("retention.enabled"))

    rollup = bool(settings.get("retention.rollup"))

    try:
        keep_months = int(settings.get("retention.scan_devices_keep_months") or 0)
    except (TypeError, ValueError):
        logger.warning(
            "retention.scan_devices_keep_months имеет некорректное значение %r"
            " — сжатие отключено",
            settings.get("retention.scan_devices_keep_months"),
        )
        keep_months = 0
    if keep_months < 0:
        logger.warning(
            "retention.scan_devices_keep_months=%d < 0 — сжатие отключено",
            keep_months,
        )
        keep_months = 0

    try:
        interval_hours = float(settings.get("retention.interval_hours") or 24)
    except (TypeError, ValueError):
        logger.warning(
            "retention.interval_hours имеет некорректное значение %r"
            " — используется 24 ч",
            settings.get("retention.interval_hours"),
        )
        interval_hours = 24.0

    return {
        "enabled": enabled,
        "rollup": rollup,
        "scan_devices_keep_months": keep_months,
        "interval_hours": interval_hours,
    }


def _minus_months(now_dt, months):
    """Момент ``now_dt`` минус ``months`` календарных месяцев (UTC).

    День обрезается до последнего дня целевого месяца (31.03 − 1 мес =
    28/29.02). Используется для границы сжатия.
    """
    months = int(months)
    year = now_dt.year
    month = now_dt.month - months
    while month <= 0:
        month += 12
        year -= 1
    day = min(now_dt.day, calendar.monthrange(year, month)[1])
    return now_dt.replace(year=year, month=month, day=day)


def cutoff_month(now=None, keep_months=0):
    """Первый месяц, который НЕ подлежит сжатию при ``keep_months``.

    Строки сканов, начатые раньше этого месяца, удаляются; месяц
    отсечения считается от ``now`` (UTC).
    """
    now_dt = parse_time(now) if now is not None else utc_now()
    return _minus_months(now_dt, keep_months).strftime("%Y-%m")


def _month_bounds(month):
    """Границы месяца для сравнения ISO-строк: [start, end).

    Строки вида ``2026-05-15T10:00:00+00:00`` лексикографически
    попадают в диапазон ``["2026-05-01", "2026-06-01")`` — границы
    намеренно без суффикса времени, чтобы охватывать и «naive»-метки.
    """
    year, mon = int(month[:4]), int(month[5:7])
    if mon == 12:
        next_month = f"{year + 1}-01"
    else:
        next_month = f"{year}-{mon + 1:02d}"
    return f"{month}-01", f"{next_month}-01"


def _data_months(conn):
    """Отсортированные месяцы («YYYY-MM»), присутствующие в истории
    сканов и событий.

    Источники: ``scan_runs.started_at`` и ``events.created_at``.
    Нечитаемые метки пропускаются.
    """
    months = set()
    for table, column in (("scan_runs", "started_at"), ("events", "created_at")):
        try:
            rows = conn.execute(
                f"SELECT DISTINCT substr(COALESCE({column}, ''), 1, 7) AS m"
                f" FROM {table}"
            ).fetchall()
        except Exception:
            # Таблицы может не быть в совсем старой базе — роллап
            # не должен из-за этого падать.
            logger.debug("Таблица %s недоступна для месяцев роллапа", table,
                         exc_info=True)
            continue
        for row in rows:
            month = (row["m"] or "").strip()
            if MONTH_RE.match(month):
                months.add(month)
    return sorted(months)


def _compute_month(conn, month):
    """Агрегаты одного месяца по истории сканов и событий.

    online% — доля наблюдений «в сети» (статусы occupied/conflict) среди
    всех строк ``scan_devices`` сканов месяца; ``devices_seen`` — число
    различных устройств, участвовавших в сканах месяца.
    """
    start, end = _month_bounds(month)
    placeholders = ",".join("?" for _ in db.ONLINE_STATUSES)

    scans_total = conn.execute(
        "SELECT COUNT(*) FROM scan_runs"
        " WHERE started_at >= ? AND started_at < ?",
        (start, end),
    ).fetchone()[0]

    obs = conn.execute(
        f"""
        SELECT COUNT(*) AS total,
               SUM(CASE WHEN sd.status IN ({placeholders})
                        THEN 1 ELSE 0 END) AS online,
               COUNT(DISTINCT sd.device_id) AS devices
        FROM scan_devices sd
        JOIN scan_runs sr ON sr.id = sd.run_id
        WHERE sr.started_at >= ? AND sr.started_at < ?
        """,
        (*db.ONLINE_STATUSES, start, end),
    ).fetchone()

    events_total = conn.execute(
        "SELECT COUNT(*) FROM events"
        " WHERE created_at >= ? AND created_at < ?",
        (start, end),
    ).fetchone()[0]

    total = int(obs["total"] or 0)
    online = int(obs["online"] or 0)
    return {
        "month": month,
        "scans_total": int(scans_total or 0),
        "observations_total": total,
        "observations_online": online,
        "online_pct": (round(100.0 * online / total, 1) if total else None),
        "devices_seen": int(obs["devices"] or 0),
        "events_total": int(events_total or 0),
    }


def _upsert_month(conn, row, computed_at):
    """Идемпотентная запись агрегата месяца (пересчёт перезаписывает)."""
    conn.execute(
        """
        INSERT INTO monthly_stats (
            month, scans_total, observations_total, observations_online,
            online_pct, devices_seen, events_total, computed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(month) DO UPDATE SET
            scans_total = excluded.scans_total,
            observations_total = excluded.observations_total,
            observations_online = excluded.observations_online,
            online_pct = excluded.online_pct,
            devices_seen = excluded.devices_seen,
            events_total = excluded.events_total,
            computed_at = excluded.computed_at
        """,
        (
            row["month"],
            row["scans_total"],
            row["observations_total"],
            row["observations_online"],
            row["online_pct"],
            row["devices_seen"],
            row["events_total"],
            computed_at,
        ),
    )


def rollup_monthly(conn, now=None, from_month=None, to_month=None):
    """Пересчитывает/добавляет месячные агрегаты (идемпотентно).

    ``from_month``/``to_month`` («YYYY-MM») ограничивают диапазон
    пересчёта; без границ пересчитываются все месяцы, присутствующие в
    данных (полный бэкфилл). Повторный запуск с теми же данными даёт
    те же строки. Возвращает сводку ``{months, from, to}``.
    """
    ensure_table(conn)
    if from_month is not None and not MONTH_RE.match(str(from_month)):
        raise ValueError(f"from_month должен быть в формате YYYY-MM: {from_month!r}")
    if to_month is not None and not MONTH_RE.match(str(to_month)):
        raise ValueError(f"to_month должен быть в формате YYYY-MM: {to_month!r}")

    months = [
        month for month in _data_months(conn)
        if (from_month is None or month >= from_month)
        and (to_month is None or month <= to_month)
    ]
    computed_at = iso_utc(parse_time(now) if now is not None else utc_now())
    for month in months:
        _upsert_month(conn, _compute_month(conn, month), computed_at)
    conn.commit()

    # Месячная занятость подсетей (пункт 1.1): считаем из тех же сырых
    # строк до усреднения — агрегат переживает сжатие scan_devices.
    conn.execute(db.SUBNET_TREND_SCHEMA)
    for month in months:
        _upsert_subnet_month(
            conn, month, _compute_subnet_month(conn, month), computed_at
        )
    conn.commit()

    logger.info(
        "Роллап monthly_stats: пересчитано месяцев %d%s",
        len(months),
        f" (с {months[0]} по {months[-1]})" if months else "",
    )
    return {
        "months": len(months),
        "from": months[0] if months else None,
        "to": months[-1] if months else None,
    }


def list_monthly_stats(conn, limit=None, offset=0, from_month=None,
                       to_month=None):
    """Месячные агрегаты (новые прежде) с пагинацией и фильтром месяцев.

    Возвращает ``(items, total)``; ``total`` — число месяцев под
    фильтром. При отсутствии таблицы (база без миграции v8) возвращает
    пустой контракт — эндпоинт/CLI не должны падать на старой базе.
    """
    if from_month is not None and not MONTH_RE.match(str(from_month)):
        raise ValueError(f"from_month должен быть в формате YYYY-MM: {from_month!r}")
    if to_month is not None and not MONTH_RE.match(str(to_month)):
        raise ValueError(f"to_month должен быть в формате YYYY-MM: {to_month!r}")

    where = []
    params = []
    if from_month is not None:
        where.append("month >= ?")
        params.append(str(from_month))
    if to_month is not None:
        where.append("month <= ?")
        params.append(str(to_month))
    clause = f" WHERE {' AND '.join(where)}" if where else ""

    try:
        total = conn.execute(
            f"SELECT COUNT(*) FROM monthly_stats{clause}", params
        ).fetchone()[0]
        query = (
            "SELECT " + ", ".join(MONTHLY_STATS_COLUMNS)
            + f" FROM monthly_stats{clause}"
            " ORDER BY month DESC"
        )
        if limit is not None:
            query += " LIMIT ? OFFSET ?"
            params = [*params, int(limit), int(offset)]
        rows = conn.execute(query, params).fetchall()
    except Exception:
        logger.debug("Таблица monthly_stats недоступна", exc_info=True)
        return [], 0

    return [dict(row) for row in rows], int(total)


def ensure_subnet_trend_table(conn):
    """Гарантирует таблицу subnet_monthly_stats (идемпотентно)."""
    conn.execute(db.SUBNET_TREND_SCHEMA)


def _compute_subnet_month(conn, month):
    """Агрегат занятости подсетей за месяц: сканы, наблюдения, busy%.

    busy_pct — доля онлайн-наблюдений (статусы из db.ONLINE_STATUSES) от
    всех обнаруженных устройств подсети за месяц; None, если наблюдений
    не было. Строки сортируются по подсети.
    """
    start, end = _month_bounds(month)
    placeholders = ",".join("?" for _ in db.ONLINE_STATUSES)
    rows = conn.execute(
        f"""
        SELECT sr.subnet AS subnet,
               COUNT(DISTINCT sr.id) AS scans_total,
               COUNT(sd.id) AS observations_total,
               SUM(CASE WHEN sd.status IN ({placeholders}) THEN 1 ELSE 0 END)
                   AS observations_online
        FROM scan_runs sr
        LEFT JOIN scan_devices sd ON sd.run_id = sr.id
        WHERE sr.started_at >= ? AND sr.started_at < ?
        GROUP BY sr.subnet
        """,
        (*db.ONLINE_STATUSES, start, end),
    ).fetchall()
    result = []
    for row in rows:
        total = int(row["observations_total"] or 0)
        online = int(row["observations_online"] or 0)
        result.append({
            "month": month,
            "subnet": str(row["subnet"] or ""),
            "scans_total": int(row["scans_total"] or 0),
            "observations_total": total,
            "observations_online": online,
            "busy_pct": (round(100.0 * online / total, 1) if total else None),
        })
    result.sort(key=lambda item: item["subnet"])
    return result


def _upsert_subnet_month(conn, month, rows, computed_at):
    """Полная перезапись строк месяца (идемпотентный пересчёт)."""
    conn.execute(
        "DELETE FROM subnet_monthly_stats WHERE month = ?", (month,)
    )
    for row in rows:
        conn.execute(
            """
            INSERT INTO subnet_monthly_stats (
                month, subnet, scans_total, observations_total,
                observations_online, busy_pct, computed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (month, row["subnet"], row["scans_total"],
             row["observations_total"], row["observations_online"],
             row["busy_pct"], computed_at),
        )


def list_subnet_trend(conn, months=None, subnet=None, from_month=None,
                      to_month=None):
    """Тренд занятости подсетей по месяцам (пункт 1.1), старые прежде.

    ``months`` — окно последних N месяцев; ``subnet`` — точный фильтр
    подсети; ``from_month``/``to_month`` — «YYYY-MM». Пустой список, если
    таблицы нет (база без миграции v10) или под фильтр ничего не попало.
    """
    if from_month is not None and not MONTH_RE.match(str(from_month)):
        raise ValueError(f"from_month должен быть в формате YYYY-MM: {from_month!r}")
    if to_month is not None and not MONTH_RE.match(str(to_month)):
        raise ValueError(f"to_month должен быть в формате YYYY-MM: {to_month!r}")
    if months is not None:
        try:
            months = int(months)
        except (TypeError, ValueError):
            raise ValueError(f"months должен быть целым числом > 0: {months!r}") from None
        if months <= 0:
            raise ValueError(f"months должен быть целым числом > 0: {months!r}")

    where = []
    params = []
    if months is not None:
        try:
            recent = conn.execute(
                "SELECT DISTINCT month FROM subnet_monthly_stats"
                " ORDER BY month DESC LIMIT ?",
                (months,),
            ).fetchall()
        except Exception:
            logger.debug(
                "Таблица subnet_monthly_stats недоступна", exc_info=True
            )
            return []
        window = sorted(str(row["month"]) for row in recent)
        if not window:
            return []
        where.append("month IN (" + ",".join("?" for _ in window) + ")")
        params.extend(window)
    if from_month is not None:
        where.append("month >= ?")
        params.append(str(from_month))
    if to_month is not None:
        where.append("month <= ?")
        params.append(str(to_month))
    if subnet:
        where.append("subnet = ?")
        params.append(str(subnet))
    clause = f" WHERE {' AND '.join(where)}" if where else ""

    try:
        rows = conn.execute(
            "SELECT " + ", ".join(SUBNET_TREND_COLUMNS)
            + f" FROM subnet_monthly_stats{clause}"
            " ORDER BY month ASC, subnet ASC",
            params,
        ).fetchall()
    except Exception:
        logger.debug(
            "Таблица subnet_monthly_stats недоступна", exc_info=True
        )
        return []
    return [dict(row) for row in rows]


def _last_computed_month(conn):
    """Последний (самый свежий) уже посчитанный месяц или None."""
    try:
        row = conn.execute(
            "SELECT MAX(month) AS m FROM monthly_stats"
        ).fetchone()
    except Exception:
        logger.debug("Таблица monthly_stats недоступна", exc_info=True)
        return None
    return row["m"] if row and row["m"] else None


def purge_old_scan_devices(conn, keep_months, now=None, dry_run=False):
    """Удаляет старые строки ``scan_devices`` (сжатие, п. 3.4).

    Удаляются строки сканов, начатых раньше месяца отсечения
    (``now − keep_months`` месяцев). Строки ``scan_runs`` сохраняются:
    лента сканов и её счётчики (online_count и т.п.) нужны дашборду и
    дёшевы по размеру; тяжёлые ``scan_devices.raw_json`` — нет.
    Метки сканов, не читающиеся как «YYYY-MM-…», консервативно не
    удаляются. При ``dry_run`` ничего не удаляется — только подсчёт.

    Возвращает сводку ``{deleted, runs, cutoff_month, dry_run}``.
    """
    if keep_months is None or int(keep_months) <= 0:
        return {
            "deleted": 0,
            "runs": 0,
            "cutoff_month": None,
            "dry_run": bool(dry_run),
        }

    cutoff = cutoff_month(now=now, keep_months=keep_months)
    rows = conn.execute(
        "SELECT id, substr(COALESCE(started_at, ''), 1, 7) AS month"
        " FROM scan_runs ORDER BY id"
    ).fetchall()
    old_ids = [
        row["id"] for row in rows
        if MONTH_RE.match((row["month"] or "").strip())
        and row["month"] < cutoff
    ]
    if not old_ids:
        logger.info(
            "Сжатие scan_devices: строк старше %s нет (хранить %d мес.)",
            cutoff, int(keep_months),
        )
        return {"deleted": 0, "runs": 0, "cutoff_month": cutoff,
                "dry_run": bool(dry_run)}

    deleted = 0
    for batch_start in range(0, len(old_ids), _DELETE_BATCH):
        batch = old_ids[batch_start:batch_start + _DELETE_BATCH]
        placeholders = ",".join("?" for _ in batch)
        if dry_run:
            count = conn.execute(
                f"SELECT COUNT(*) FROM scan_devices WHERE run_id IN ({placeholders})",
                batch,
            ).fetchone()[0]
            deleted += int(count or 0)
            continue
        cursor = conn.execute(
            f"DELETE FROM scan_devices WHERE run_id IN ({placeholders})", batch
        )
        deleted += cursor.rowcount
    if not dry_run:
        conn.commit()

    logger.info(
        "Сжатие scan_devices: %s (старых сканов: %d, граница %s, "
        "хранение %d мес.)",
        (f"просмотр (dry-run), строк будет удалено: {deleted}" if dry_run
         else f"удалено строк: {deleted}"),
        len(old_ids), cutoff, int(keep_months),
    )
    return {
        "deleted": deleted,
        "runs": len(old_ids),
        "cutoff_month": cutoff,
        "dry_run": bool(dry_run),
    }


def apply_retention(db_path=None, conn=None, now=None, dry_run=False,
                    keep_months=None, rollup=None, enabled=None):
    """Политика ретенции целиком: роллап + сжатие (п. 3.4).

    Порядок гарантирован: агрегаты за удаляемые периоды пересчитываются
    и сохраняются **до** удаления строк ``scan_devices``, поэтому
    исторические тренды остаются корректными и после сжатия.

    Параметры перекрывают конфигурацию (None — брать из ``[retention]``):
    ``keep_months`` — срок хранения строк scan_devices в месяцах
    (0 — не удалять), ``rollup`` — считать ли агрегаты, ``enabled`` —
    общий выключатель периодической задачи. При ``enabled = false`` без
    явных переопределений функция ничего не делает (консервативный
    дефолт). ``dry_run`` — только отчёт, без записи в БД.

    Возвращает сводку-словарь (см. тесты и CLI ``ncheck db retention``).
    """
    cfg = config_values()
    use_enabled = cfg["enabled"] if enabled is None else bool(enabled)
    use_rollup = cfg["rollup"] if rollup is None else bool(rollup)
    use_keep = cfg["scan_devices_keep_months"] if keep_months is None \
        else int(keep_months)
    if use_keep < 0:
        use_keep = 0

    summary = {
        "enabled": use_enabled,
        "rollup": use_rollup,
        "keep_months": use_keep,
        "dry_run": bool(dry_run),
        "skipped": None,
        "rollup_months": 0,
        "deleted": 0,
        "runs": 0,
        "cutoff_month": None,
    }

    if not use_enabled and keep_months is None and rollup is None:
        summary["skipped"] = "retention.enabled = false — ретенция выключена"
        logger.info(
            "Ретенция выключена (retention.enabled = false): роллап и "
            "сжатие пропущены; ручной запуск — ncheck db retention"
        )
        return summary

    own_conn = conn is None
    if own_conn:
        conn = db.get_connection(db_path)

    try:
        ensure_table(conn)

        if dry_run:
            # Отчёт без записи: сколько месяцев будет пересчитано и
            # сколько строк сжато при текущей политике.
            purge = purge_old_scan_devices(
                conn, use_keep, now=now, dry_run=True)
            if use_rollup:
                last_month = _last_computed_month(conn)
                months = _data_months(conn)
                summary["rollup_months"] = len(
                    months if last_month is None
                    else [m for m in months if m >= last_month]
                )
            summary["deleted"] = purge["deleted"]
            summary["runs"] = purge["runs"]
            summary["cutoff_month"] = purge["cutoff_month"]
            return summary

        purge_months = []
        if use_keep > 0:
            cutoff = cutoff_month(now=now, keep_months=use_keep)
            purge_months = [
                m for m in _data_months(conn) if m < cutoff
            ]
            summary["cutoff_month"] = cutoff

        # 1. Агрегаты за удаляемые периоды — обязательно до удаления
        #    (даже при выключенном rollup: иначе история потеряется).
        last_month = _last_computed_month(conn)
        need_purge_rollup = bool(purge_months) and (
            not use_rollup or purge_months[0] < (last_month or "9999-99")
        )
        if need_purge_rollup:
            result = rollup_monthly(
                conn, now=now,
                from_month=purge_months[0], to_month=purge_months[-1],
            )
            summary["rollup_months"] += result["months"]

        # 2. Плановый роллап: добор месяцев с последнего посчитанного
        #    (первый запуск — полный бэкфилл всей истории).
        if use_rollup:
            result = rollup_monthly(
                conn, now=now,
                from_month=None if last_month is None else last_month,
            )
            summary["rollup_months"] += result["months"]

        # 3. Сжатие старых строк scan_devices.
        if use_keep > 0:
            purge = purge_old_scan_devices(
                conn, use_keep, now=now, dry_run=False)
            summary["deleted"] = purge["deleted"]
            summary["runs"] = purge["runs"]
            summary["cutoff_month"] = purge["cutoff_month"]

        logger.info(
            "Ретенция выполнена: rollup=%s (месяцев: %d), сжатие "
            "scan_devices: хран %d мес., удалено строк %d",
            "вкл" if use_rollup else "выкл", summary["rollup_months"],
            use_keep, summary["deleted"],
        )
        return summary
    finally:
        if own_conn:
            conn.close()
