'use strict';
// Единый источник UI (этап 3.2): этот же файл используется живым сервером
// (данные подтягиваются из /api/*) и статическим снимком из reports.py
// (данные встроены в window.NCHECK_EMBEDDED).
const EMBEDDED = window.NCHECK_EMBEDDED || null;
const STATIC_MODE = Boolean(EMBEDDED);
const PAGE_SIZES = [25, 50, 100, 250];
// Порог «проблемных» устройств (направление 2, п. 2.2): доступность
// ниже этого процента за окно 30 дней — кандидат на проверку.
const AVAILABILITY_PROBLEM_PCT = 90;

// --- Интернационализация (пункт 5.6 плана развития) --------------------------
// Лёгкий i18n без внешних фреймворков: словари UI (ru/en), переключатель в
// шапке (id=lang-btn), выбор хранится в localStorage (ncheck_lang), язык по
// умолчанию — ru (как и раньше). Контракт API не меняется: сервер отдаёт
// коды статусов и типов событий, слой подписей живёт только в дашборде.
// Русские подписи статусов устройств соответствуют ncheck/config.py STATUS_RU
// (сверка — tests/test_dashboard_i18n.py). Сообщения сервера/отчётов
// (Excel/PDF, ошибки API) остаются на русском — см. docs/development.md.
// Формат словаря — валидный JSON (двойные кавычки): тест извлекает его из
// артефакта между маркерами I18N-DICTIONARY-BEGIN/END и проверяет полноту.
// I18N-DICTIONARY-BEGIN
const I18N = {
  "ru": {
    "page.title": "NetworkCheck — центр мониторинга",
    "header.subtitle": "Центр мониторинга сети и инвентаризации компьютеров",
    "footer.suffix": " · локальный центр мониторинга",
    "common.refresh": "Обновить",
    "common.close": "Закрыть",
    "common.details": "Детали",
    "common.no_data": "нет данных",
    "common.unknown": "Неизвестно",
    "common.yes": "Да",
    "common.no_or_unknown": "Нет / не определено",
    "common.empty_data": "Нет данных.",
    "device.status": "Статус",
    "freeips.no_blocks": "Свободных блоков нет",
    "uptime.day": "д",
    "uptime.hour": "ч",
    "uptime.minute": "м",
    "uptime.second": "с",
    "lang.title": "Переключить язык интерфейса",
    "lang.switch_to_en": "Переключить интерфейс на английский",
    "lang.switch_to_ru": "Переключить интерфейс на русский",
    "status.loading": "Загрузка…",
    "status.refreshing": "Обновление…",
    "status.updated": "Обновлено {time}",
    "status.no_api": "Нет связи с API",
    "status.error_prefix": "Ошибка обновления: ",
    "auth.login": "Войти",
    "auth.login_title": "Войти по API-ключу: сервер создаст сессию (ключ в браузере не хранится)",
    "auth.logout": "Выйти",
    "auth.logout_title": "Завершить серверную сессию",
    "auth.api_key_placeholder": "API-ключ",
    "auth.api_key_aria": "API-ключ сервера",
    "auth.api_key_title": "API-ключ, выпущенный командой ncheck-server key create",
    "auth.session_title": "Активная серверная сессия (httpOnly-cookie, TTL продлевается по активности)",
    "auth.signed_in": "Вы вошли:",
    "auth.login_hint": ". Войдите по API-ключу — сервер создаст сессию.",
    "auth.login_failed_prefix": "Вход не выполнен: ",
    "refresh.aria": "Интервал автообновления",
    "refresh.title": "Интервал автообновления дашборда",
    "refresh.opt_off": "Автообновление: выкл",
    "refresh.opt_15s": "Каждые 15 секунд",
    "refresh.opt_30s": "Каждые 30 секунд",
    "refresh.opt_60s": "Каждые 60 секунд",
    "refresh.opt_5m": "Каждые 5 минут",
    "refresh.footer_off": "Автообновление выключено",
    "refresh.footer_minutes": "Автообновление каждые {count} мин",
    "refresh.footer_seconds": "Автообновление каждые {count} секунд",
    "refresh.footer_static": "Статический снимок · автообновление отключено",
    "theme.title": "Переключить светлую/тёмную тему",
    "theme.to_light": "Светлая тема",
    "theme.to_dark": "Тёмная тема",
    "theme.hint_dark": "Сейчас тёмная тема — нажмите, чтобы переключить",
    "theme.hint_light": "Сейчас светлая тема — нажмите, чтобы переключить",
    "kpi.group": "Сводка",
    "kpi.devices": "Устройств в базе",
    "kpi.online": "В сети сейчас",
    "kpi.online_sub": "по последнему скану и агентам",
    "kpi.agents": "Агенты",
    "kpi.conflicts": "Конфликты IP",
    "kpi.conflicts_sub": "несколько MAC на один адрес",
    "kpi.last_scan": "Последнее сканирование",
    "kpi.health": "Здоровье сервера",
    "tabs.aria": "Разделы",
    "tab.devices": "Активы",
    "tab.scans": "История сканов",
    "tab.events": "События / алерты",
    "tab.agents": "Агенты",
    "tab.notifications": "Уведомления",
    "tab.reports": "Отчёты",
    "tab.freeips": "Свободные IP",
    "tab.enrichment": "Обогащение",
    "tab.stats": "Аналитика",
    "tab.audit": "Аудит",
    "panel.devices.title": "Активы",
    "panel.devices.desc": "Общая база из ARP/nmap-сканов сервера и отчётов агентов. Фильтры и поиск выполняются на сервере.",
    "devices.search_placeholder": "Поиск: IP, имя, MAC, производитель, ОС…",
    "devices.search_aria": "Поиск по устройствам",
    "devices.status_aria": "Фильтр по статусу",
    "devices.status_all": "Все статусы",
    "devices.status_occupied": "Занят",
    "devices.status_conflict": "Конфликт",
    "devices.status_offline": "Не в сети",
    "devices.sort_aria": "Сортировка",
    "devices.sort_default": "По умолчанию",
    "devices.sort_ip_asc": "IP ↑",
    "devices.sort_ip_desc": "IP ↓",
    "devices.sort_hostname_asc": "Имя хоста ↑",
    "devices.sort_manufacturer_asc": "Производитель ↑",
    "devices.sort_last_seen_desc": "Последний раз ↓",
    "devices.sort_availability_asc": "Доступность ↑",
    "devices.sort_availability_desc": "Доступность ↓",
    "devices.group_aria": "Группировка",
    "devices.group_none": "Без группировки",
    "devices.group_status": "По статусу",
    "devices.group_subnet": "По подсети",
    "devices.group_manufacturer": "По производителю",
    "devices.group_os": "По ОС",
    "devices.problem": "Проблемные",
    "devices.problem_active": "Проблемные ✓",
    "devices.problem_title": "Показать устройства с доступностью ниже 90% за 30 дней",
    "devices.problem_static_title": "Метрика доступности недоступна в статическом снимке",
    "devices.with_ports": "С портами",
    "devices.with_ports_active": "С портами ✓",
    "devices.with_ports_title": "Показать только устройства с открытыми портами",
    "devices.export_aria": "Экспорт активов",
    "devices.export_csv": "Выгрузить активы с текущими фильтрами (CSV)",
    "devices.export_xlsx": "Выгрузить активы с текущими фильтрами (XLSX)",
    "devices.export_json": "Выгрузить активы с текущими фильтрами (JSON)",
    "devices.empty": "В базе пока нет устройств. Запустите сетевое сканирование или зарегистрируйте агента.",
    "devices.nothing_found": "Ничего не найдено по запросу",
    "devices.asset_empty": "Не заполнен",
    "devices.open_hint": "Открыть карточку устройства",
    "devices.availability_title.one": "Онлайн в {n} скане за 30 дней",
    "devices.availability_title.few": "Онлайн в {n} сканах за 30 дней",
    "devices.availability_title.many": "Онлайн в {n} сканах за 30 дней",
    "th.ip": "IP-адрес",
    "th.status": "Статус",
    "th.name": "Имя",
    "th.type": "Тип",
    "th.vendor_model": "Производитель / модель",
    "th.os": "ОС",
    "th.ports": "Порты",
    "th.mac": "MAC",
    "th.last_seen": "Последний раз",
    "th.availability": "Доступность",
    "th.asset": "Актив",
    "th.time": "Время",
    "th.subnet": "Подсеть",
    "th.mode": "Режим",
    "th.total_hosts": "Всего адресов",
    "th.online": "Онлайн",
    "th.offline": "Не в сети",
    "th.conflicts": "Конфликты",
    "th.duration": "Длительность",
    "th.device": "Устройство",
    "th.details": "Детали",
    "th.state": "Состояние",
    "th.computer": "Компьютер",
    "th.domain": "Домен",
    "th.network": "Сеть",
    "th.cpu_ram": "CPU / RAM",
    "th.last_report": "Последний отчёт",
    "th.channel": "Канал",
    "th.delivered": "Доставлено",
    "th.last_sent": "Последняя доставка",
    "th.total": "Всего",
    "th.occupied": "Занято",
    "th.suspect": "Подозрительных",
    "th.reserved": "Зарезервировано",
    "th.free": "Свободно",
    "th.busy": "Занятость",
    "th.last_scan": "Последний скан",
    "th.start": "Начало",
    "th.end": "Конец",
    "th.count": "Адресов",
    "th.actor": "Актор",
    "th.action": "Действие",
    "th.filled": "Заполнено",
    "th.gaps": "Пробелы",
    "overview.devices_sub": "В сети: {online} · не в сети: {offline}",
    "overview.agents_sub": "Онлайн: {online} · нет связи: {offline} · ожидают: {pending}",
    "overview.no_scans": "Ещё не было",
    "overview.last_scan_sub": "Всего запусков: {total} · онлайн: {online}",
    "overview.last_scan_hint": "Запустите скан или включите auto_scan",
    "health.stats": "Сканов: {scans} (ошибок {errors}) · уведомлений: {notes} (ошибок {note_errors})",
    "health.devices": " · устройств: {count}",
    "pager.range": "{from}–{to} из {total}",
    "pager.empty": "нет записей",
    "pager.prev": "← Назад",
    "pager.next": "Вперёд →",
    "pager.per_page": "Записей на страницу",
    "panel.scans.title": "История сканов",
    "panel.scans.desc": "Запуски фонового сканера сервера: охват подсети, найденные хосты и конфликты.",
    "scans.compare_aria": "Сравнение сканов",
    "scans.compare_a_aria": "Старший скан (A)",
    "scans.compare_b_aria": "Младший скан (B)",
    "scans.compare_btn": "Сравнить",
    "scans.compare_btn_title": "Показать изменения между выбранными сканами",
    "scans.compare_export_aria": "Экспорт сравнения",
    "scans.compare_export_csv": "Сравнение сканов: плоская таблица всех изменений (CSV)",
    "scans.compare_export_xlsx": "Сравнение сканов: сводка и листы групп изменений (XLSX)",
    "scans.compare_export_json": "Сравнение сканов: полная структура в JSON",
    "scans.empty": "Сетевые сканирования ещё не выполнялись.",
    "scans.need_both": "Сравнение: выберите оба скана.",
    "scans.need_diff": "Сравнение: выберите разные сканы (A и B).",
    "scans.export_need_diff": "Экспорт сравнения: выберите два разных скана (A и B).",
    "scans.export_prefix": "Экспорт сравнения: ",
    "scans.failed_prefix": "Не удалось сравнить сканы: ",
    "scans.summary": "Скан A #{id_a} ({time_a}, {subnet_a})  →  Скан B #{id_b} ({time_b}, {subnet_b})",
    "scans.added": "Новые в скане B",
    "scans.removed": "Исчезли в скане B",
    "scans.changed": "Изменились",
    "scans.no_changes": "Нет изменений.",
    "scans.col_changes": "Изменения",
    "field.ip": "IP",
    "field.hostname": "Имя хоста",
    "field.friendly_name": "Понятное имя",
    "field.macs": "MAC-адреса",
    "field.ports": "Порты",
    "field.status": "Статус",
    "field.os": "ОС",
    "field.manufacturer": "Производитель",
    "field.model": "Модель",
    "field.device_type": "Тип устройства",
    "panel.events.title": "События / алерты",
    "panel.events.desc": "Конфликты IP, новые устройства, уход в offline и истечение TLS-сертификатов из таблицы events. По этим событиям отправляются уведомления (настройки — [notifications] в config.toml).",
    "events.type_aria": "Фильтр по типу события",
    "events.type_all": "Все типы",
    "events.state_aria": "Фильтр по состоянию",
    "events.state_all": "Все состояния",
    "events.state_open": "Открытые",
    "events.state_ack": "Принятые",
    "events.state_resolved": "Восстановленные",
    "events.export_aria": "Экспорт событий",
    "events.export_csv": "Выгрузить события с текущим фильтром (CSV)",
    "events.export_xlsx": "Выгрузить события с текущим фильтром (XLSX)",
    "events.export_json": "Выгрузить события с текущим фильтром (JSON)",
    "events.empty": "Событий пока нет. Конфликты IP и новые устройства появятся здесь после сканирования.",
    "events.nothing_found_type": "Ничего не найдено по выбранному типу.",
    "events.device_ref": "устройство #{id}",
    "events.ack": "Принять",
    "events.resolve": "Восстановить",
    "events.reopen": "Открыть снова",
    "event_type.IP_CONFLICT": "Конфликт IP",
    "event_type.DEVICE_NEW": "Новое устройство",
    "event_type.DEVICE_OFFLINE": "Ушло из сети",
    "event_type.DEVICE_ONLINE": "Вернулось в сеть",
    "event_type.CERT_EXPIRING": "Истекает сертификат",
    "event_type.API_KEY_EXPIRING": "Истекает API-ключ",
    "event_type.CHANGE": "Изменение",
    "tab.changes": "Хроника изменений",
    "panel.changes.title": "Хроника изменений",
    "panel.changes.desc": "Единая хронология изменений инвентаря: новые и исчезнувшие устройства, смена статусов и uplink-привязок, полевые изменения (IP, имя, MAC) и регистрации агентов.",
    "changes.type_aria": "Фильтр по типу изменения",
    "changes.type_all": "Все типы",
    "changes.device_placeholder": "Устройство: id или IP",
    "changes.device_aria": "Фильтр по устройству (id или IP)",
    "changes.from_label": "с",
    "changes.to_label": "по",
    "changes.from_aria": "Начало периода",
    "changes.to_aria": "Конец периода",
    "changes.empty": "Изменений пока нет. Хроника заполняется после сканирования и регистрации агентов.",
    "changes.nothing_found": "Ничего не найдено по выбранным фильтрам.",
    "changes.field_format": "{field}: {old} → {new}",
    "changes.th.what": "Что изменилось",
    "event_type.UPLINK_CHANGED": "Смена uplink-привязки",
    "event_type.FIELD_CHANGE": "Изменение поля",
    "event_type.AGENT_REGISTERED": "Регистрация агента",
    "event_state.open": "Открыто",
    "event_state.ack": "Принято",
    "event_state.resolved": "Восстановлено",
    "panel.agents.title": "Агенты",
    "panel.agents.desc": "Инвентарь, присланный Linux/Windows-агентами. Отображается последний полученный отчёт; статус «онлайн» зависит от давности связи.",
    "agents.search_placeholder": "Поиск: имя, домен, ОС, IP, MAC…",
    "agents.search_aria": "Поиск по агентам",
    "agents.status_aria": "Фильтр по статусу агента",
    "agents.status_all": "Все статусы",
    "agents.status_online": "Онлайн",
    "agents.status_offline": "Нет связи",
    "agents.status_pending": "Ожидают отчёт",
    "agents.empty": "Агенты ещё не регистрировались. Запустите ncheck-agent enroll на компьютере, затем одобрите заявку: ncheck-server agent pending / approve.",
    "agents.no_name": "Без имени",
    "agents.domain_member": "Домен",
    "agents.workgroup": "Рабочая группа / DNS-суффикс",
    "agents.cores": "{count} лог. ядер · ",
    "agents.ram_prefix": "ОЗУ ",
    "agents.collected_prefix": "Собрано: ",
    "agents.no_reports": "Отчётов ещё нет",
    "agent.dialog_title": "Компьютер",
    "agent.disks_title": "Диски",
    "agent.interfaces_title": "Сетевые интерфейсы",
    "agent.status": "Статус",
    "agent.domain": "Домен",
    "agent.domain_member": "Участник домена",
    "agent.os": "ОС",
    "agent.kernel_arch": "Ядро / архитектура",
    "agent.vendor_model": "Производитель / модель",
    "agent.cores": "Логических ядер",
    "agent.ram": "ОЗУ",
    "agent.last_report": "Последний отчёт серверу",
    "agent.collected": "Собрано агентом",
    "agent.version": "Версия агента",
    "agent.last_ip": "Последний IP",
    "agent.no_disks": "Нет данных о дисках",
    "agent.disk_free": "свободно {size}",
    "agent.disk_of": "из",
    "agent.no_interfaces": "Нет данных о сетевых интерфейсах",
    "agent.interface": "Интерфейс",
    "agent.no_mac": "без MAC",
    "agent.primary_ip": "Основной IP",
    "panel.notifications.title": "Уведомления о событиях",
    "panel.notifications.desc_a": "Каналы доставки событий (webhook, e-mail, Telegram) настраиваются в секции ",
    "panel.notifications.desc_b": " файла config.toml. Здесь — состояние каналов, статистика доставки и проверка связного сообщения. Секреты не отображаются.",
    "notifications.configured": "Настроен",
    "notifications.not_configured": "Не настроен",
    "notifications.admin_only": "Управление уведомлениями доступно API-ключу с ролью operator.",
    "notifications.load_failed": "Не удалось загрузить состояние уведомлений: ",
    "notifications.state_on": "Уведомления: включены",
    "notifications.state_off": "Уведомления: выключены",
    "notifications.dedup": "дедупликация: {hours} ч",
    "notifications.types_prefix": "типы: ",
    "notifications.pending": "ожидают доставки: {count}",
    "notifications.test": "Проверить",
    "notifications.sending": "Отправка…",
    "notifications.delivered": "Доставлено ✓",
    "notifications.test_failed": "Тест канала {channel}: ",
    "panel.reports.title": "Формирование отчётов",
    "panel.reports.desc": "Отчёты по сканированиям и выгрузки текущей базы. Файлы формируются сервером и скачиваются через браузер; каждая генерация пишется в журнал аудита.",
    "reports.scan_report": "Отчёт по сканированию",
    "reports.scan_label": "Скан:",
    "reports.scan_aria": "Скан для отчёта",
    "reports.formats_aria": "Форматы отчёта по скану",
    "reports.html_title": "Статический HTML-дашборд по скану — открывается в браузере",
    "reports.xlsx_title": "Excel: сводка, устройства, сравнение с предыдущим сканом, статистика",
    "reports.json_title": "JSON: сводка, устройства, изменения",
    "reports.pdf_title": "PDF: сводка, сравнение с предыдущим сканом и таблица устройств — для печати",
    "reports.hint": "HTML повторяет живой дашборд (данные встроены в файл, работает офлайн). XLSX/JSON/PDF включают сравнение с предыдущим сканом, если он есть; PDF — компактный документ для печати.",
    "reports.current_base": "Текущая база",
    "reports.assets_aria": "Выгрузка активов",
    "reports.assets_csv": "Активы CSV",
    "reports.assets_xlsx": "Активы XLSX",
    "reports.assets_json": "Активы JSON",
    "reports.events_aria": "Выгрузка событий",
    "reports.events_csv": "События CSV",
    "reports.events_xlsx": "События XLSX",
    "reports.events_json": "События JSON",
    "reports.hint_exports": "Выгрузки используют те же эндпоинты /api/export/*, что и кнопки на вкладках «Активы» и «События», — с учётом их текущих фильтров.",
    "reports.pick_scan": "Отчёт: выберите скан в списке.",
    "reports.error_prefix": "Ошибка: ",
    "reports.prefix": "Отчёт: ",
    "panel.freeips.title": "Свободные IP-адреса",
    "panel.freeips.desc": "Занятость подсетей: последний скан, реестр устройств и reserved-диапазоны из конфигурации. «Свободно» — кандидат на назначение, а не гарантия: адрес может быть статикой без скана.",
    "freeips.export_aria": "Выгрузка отчёта о свободных IP",
    "freeips.csv_title": "Сводка занятости по подсетям (CSV)",
    "freeips.xlsx_title": "Сводка, свободные блоки и подозрительные адреса (XLSX)",
    "freeips.json_title": "Полная структура отчёта (JSON)",
    "freeips.generated": "Отчёт сформирован: {time}",
    "freeips.no_subnets": "Подсети не заданы: заполните scan.subnets в конфигурации сервера.",
    "freeips.no_scans": "Сканов не было",
    "freeips.blocks_title": "Свободные блоки",
    "freeips.blocks_truncated": "Показаны первые {count} блоков — полная выгрузка в CSV/XLSX.",
    "freeips.suspects_title": "Подозрительные адреса",
    "freeips.suspects_desc": "В реестре устройств, но не подтверждены последним сканом: возможна статическая настройка или выключенное устройство.",
    "freeips.no_suspects": "Подозрительных адресов нет",
    "freeips.suspects_truncated": "Показаны первые {count} адресов — полная выгрузка в CSV/XLSX.",
    "panel.enrichment.title": "Обогащение карточек устройств",
    "panel.enrichment.desc": "Индикатор полноты: сколько из 12 полей карточки заполнено и чем — сканером, агентом или вручную. Честный отчёт «пробелы обогащения»: что дал сканер, а что нужно дополнить.",
    "enrichment.summary": "Устройств: {devices} · Средняя полнота: {filled} из {total} полей",
    "report.unavailable": "Отчёт недоступен",
    "panel.stats.title": "Аналитика",
    "panel.stats.desc": "Динамика сканирований, распределение активов и активность событий. Данные обновляются вместе с дашбордом.",
    "chart.timeline": "Динамика сканов",
    "chart.subnet_trend": "Занятость подсетей по месяцам",
    "chart.by_status": "Активы по статусу",
    "chart.by_os": "Активы по ОС",
    "chart.by_vendor": "Производители",
    "chart.by_type": "Типы устройств",
    "chart.events_daily": "События по дням",
    "chart.events_type": "События по типам",
    "chart.agents_os": "Агенты по ОС",
    "chart.online": "Онлайн",
    "chart.offline": "Не в сети",
    "chart.conflicts": "Конфликты",
    "chart.no_data": "Недостаточно данных",
    "panel.audit.title": "Журнал аудита",
    "panel.audit.desc": "Действия с API: выгрузки, смена состояний событий, отказы доступа. Требует API-ключ с ролью admin.",
    "audit.admin_only": "Журнал аудита доступен API-ключу с ролью admin.",
    "audit.load_failed": "Не удалось загрузить журнал аудита: ",
    "audit.empty": "Журнал аудита пуст.",
    "export.prefix": "Экспорт: ",
    "device.dialog_title": "Устройство",
    "device.ports_title": "Открытые порты",
    "device.changes_title": "Изменения с прошлого скана",
    "device.change_log_title": "Журнал изменений полей",
    "device.availability_title_h": "Доступность за 30 дней",
    "device.history_title": "История сканов",
    "device.events_title": "События устройства",
    "device.name": "Имя",
    "device.hostname": "Имя хоста",
    "device.type": "Тип",
    "device.confidence": "Достоверность",
    "device.first_seen": "Первый раз",
    "device.last_seen": "Последний раз",
    "device.inventory_number": "Инвентарный номер",
    "device.location": "Расположение",
    "device.responsible": "Ответственный",
    "device.building": "Здание",
    "device.rack": "Стойка",
    "device.room": "Кабинет",
    "device.uplink_title": "Привязка к коммутатору",
    "device.uplink.empty": "Привязка к порту коммутатора не найдена. Опрос выполняется командой ncheck topology poll или автоматически после скана сервера (topology.enabled = true).",
    "device.uplink.switch": "Коммутатор",
    "device.uplink.port": "Порт",
    "device.uplink.bound": "Привязано",
    "device.uplink.updated": "Обновлено",
    "device.completeness": "Заполнено карточки",
    "device.gaps_prefix": " · пробелы: ",
    "device.load_failed": "Не удалось загрузить: ",
    "device.static_note": "История, изменения, метрика доступности и события доступны в живом режиме дашборда (API сервера).",
    "device.no_ports": "Открытых портов не найдено. Порты собирает скан с --enable-ports или server.auto_scan_ports = true.",
    "device.ports_history": "История портов по сканам:",
    "device.no_availability": "Сканов сервера за окно {days} дней ещё не было — метрика доступности недоступна.",
    "device.availability_online": "Онлайн {pct}%",
    "device.availability_summary": "{online} из {total} сканов · последний раз в сети: {last}",
    "device.availability_truncated": "На полосе показаны последние {count} сканов окна; проценты считаются по всем сканам.",
    "device.never_scanned": "Устройство ещё не попадало в сканы сервера (данные только от агентов).",
    "device.single_scan": "Первое появление в сканах — сравнивать пока не с чем.",
    "device.no_changes": "Изменений с прошлого скана нет.",
    "device.no_change_log": "Зафиксированных изменений полей нет: журнал накапливается после каждого скана сервера.",
    "device.change_log_truncated": "Показаны последние {shown} из {total}. Полная история: GET /api/device-changes?device_id={id}.",
    "device.no_history": "Сканов сервера с этим устройством ещё не было.",
    "device.no_events": "Событий по устройству нет.",
    "device.no_ip": "Без IP",
    "static.note": "Статический снимок дашборда: сформирован из того же шаблона, что и живой интерфейс. Данные встроены в файл, API не опрашивается.",
    "static.snapshot": "Снимок",
    "static.snapshot_time": "Статический снимок · {time}",
    "static.no_freeips": "Статический снимок не содержит отчёта о свободных IP — выполните ncheck free-ips или откройте живой дашборд.",
    "static.no_enrichment": "Отчёт о обогащении доступен в живом режиме дашборда (API сервера).",
    "unit.second": "с",
    "unit.minute": "мин",
    "unit.hour": "ч",
    "unit.byte": "Б",
    "unit.kilobyte": "КБ",
    "unit.megabyte": "МБ",
    "unit.gigabyte": "ГБ",
    "unit.terabyte": "ТБ",
    "unit.petabyte": "ПБ",
    "apikey.expiring.one": "{n} ключ истекает в ближайшие {days} дней. Перевыпустите ключ: ncheck-server key create.",
    "apikey.expiring.few": "{n} ключа истекают в ближайшие {days} дней. Перевыпустите ключи: ncheck-server key create.",
    "apikey.expiring.many": "{n} ключей истекают в ближайшие {days} дней. Перевыпустите ключи: ncheck-server key create.",
    "status.device.occupied": "Занят",
    "status.device.conflict": "Конфликт",
    "status.device.offline": "Не в сети",
    "status.device.free": "Свободен",
    "status.agent.online": "Онлайн",
    "status.agent.offline": "Нет связи",
    "status.agent.pending": "Ожидает отчёт"
  },
  "en": {
    "page.title": "NetworkCheck — monitoring center",
    "header.subtitle": "Network and computer inventory monitoring center",
    "footer.suffix": " · local monitoring center",
    "common.refresh": "Refresh",
    "common.close": "Close",
    "common.details": "Details",
    "common.no_data": "no data",
    "common.unknown": "Unknown",
    "common.yes": "Yes",
    "common.no_or_unknown": "No / unknown",
    "common.empty_data": "No data.",
    "device.status": "Status",
    "freeips.no_blocks": "No free blocks",
    "uptime.day": "d",
    "uptime.hour": "h",
    "uptime.minute": "m",
    "uptime.second": "s",
    "lang.title": "Switch interface language",
    "lang.switch_to_en": "Switch interface to English",
    "lang.switch_to_ru": "Переключить интерфейс на русский",
    "status.loading": "Loading…",
    "status.refreshing": "Refreshing…",
    "status.updated": "Updated {time}",
    "status.no_api": "No connection to the API",
    "status.error_prefix": "Update error: ",
    "auth.login": "Sign in",
    "auth.login_title": "Sign in with an API key: the server creates a session (the key is not stored in the browser)",
    "auth.logout": "Sign out",
    "auth.logout_title": "End the server session",
    "auth.api_key_placeholder": "API key",
    "auth.api_key_aria": "Server API key",
    "auth.api_key_title": "API key issued by the ncheck-server key create command",
    "auth.session_title": "Active server session (httpOnly cookie, TTL extended on activity)",
    "auth.signed_in": "Signed in as:",
    "auth.login_hint": ". Sign in with an API key — the server will create a session.",
    "auth.login_failed_prefix": "Sign-in failed: ",
    "refresh.aria": "Auto-refresh interval",
    "refresh.title": "Dashboard auto-refresh interval",
    "refresh.opt_off": "Auto-refresh: off",
    "refresh.opt_15s": "Every 15 seconds",
    "refresh.opt_30s": "Every 30 seconds",
    "refresh.opt_60s": "Every 60 seconds",
    "refresh.opt_5m": "Every 5 minutes",
    "refresh.footer_off": "Auto-refresh is off",
    "refresh.footer_minutes": "Auto-refresh every {count} min",
    "refresh.footer_seconds": "Auto-refresh every {count} seconds",
    "refresh.footer_static": "Static snapshot · auto-refresh disabled",
    "theme.title": "Toggle light/dark theme",
    "theme.to_light": "Light theme",
    "theme.to_dark": "Dark theme",
    "theme.hint_dark": "Currently dark theme — click to toggle",
    "theme.hint_light": "Currently light theme — click to toggle",
    "kpi.group": "Summary",
    "kpi.devices": "Devices in the database",
    "kpi.online": "Online now",
    "kpi.online_sub": "by the latest scan and agents",
    "kpi.agents": "Agents",
    "kpi.conflicts": "IP conflicts",
    "kpi.conflicts_sub": "multiple MACs for one address",
    "kpi.last_scan": "Last scan",
    "kpi.health": "Server health",
    "tabs.aria": "Sections",
    "tab.devices": "Assets",
    "tab.scans": "Scan history",
    "tab.events": "Events / alerts",
    "tab.agents": "Agents",
    "tab.notifications": "Notifications",
    "tab.reports": "Reports",
    "tab.freeips": "Free IPs",
    "tab.enrichment": "Enrichment",
    "tab.stats": "Analytics",
    "tab.audit": "Audit",
    "panel.devices.title": "Assets",
    "panel.devices.desc": "Shared database from server ARP/nmap scans and agent reports. Filtering and search run on the server.",
    "devices.search_placeholder": "Search: IP, name, MAC, manufacturer, OS…",
    "devices.search_aria": "Search devices",
    "devices.status_aria": "Status filter",
    "devices.status_all": "All statuses",
    "devices.status_occupied": "Occupied",
    "devices.status_conflict": "Conflict",
    "devices.status_offline": "Offline",
    "devices.sort_aria": "Sorting",
    "devices.sort_default": "Default",
    "devices.sort_ip_asc": "IP ↑",
    "devices.sort_ip_desc": "IP ↓",
    "devices.sort_hostname_asc": "Hostname ↑",
    "devices.sort_manufacturer_asc": "Manufacturer ↑",
    "devices.sort_last_seen_desc": "Last seen ↓",
    "devices.sort_availability_asc": "Availability ↑",
    "devices.sort_availability_desc": "Availability ↓",
    "devices.group_aria": "Grouping",
    "devices.group_none": "No grouping",
    "devices.group_status": "By status",
    "devices.group_subnet": "By subnet",
    "devices.group_manufacturer": "By manufacturer",
    "devices.group_os": "By OS",
    "devices.problem": "Problem",
    "devices.problem_active": "Problem ✓",
    "devices.problem_title": "Show devices with availability below 90% over 30 days",
    "devices.problem_static_title": "Availability metric is unavailable in a static snapshot",
    "devices.with_ports": "With ports",
    "devices.with_ports_active": "With ports ✓",
    "devices.with_ports_title": "Show only devices with open ports",
    "devices.export_aria": "Export assets",
    "devices.export_csv": "Export devices with current filters (CSV)",
    "devices.export_xlsx": "Export devices with current filters (XLSX)",
    "devices.export_json": "Export devices with current filters (JSON)",
    "devices.empty": "No devices in the database yet. Run a network scan or register an agent.",
    "devices.nothing_found": "Nothing found for the query",
    "devices.asset_empty": "Not filled",
    "devices.open_hint": "Open device card",
    "devices.availability_title.one": "Online in {n} scan over 30 days",
    "devices.availability_title.other": "Online in {n} scans over 30 days",
    "th.ip": "IP address",
    "th.status": "Status",
    "th.name": "Name",
    "th.type": "Type",
    "th.vendor_model": "Manufacturer / model",
    "th.os": "OS",
    "th.ports": "Ports",
    "th.mac": "MAC",
    "th.last_seen": "Last seen",
    "th.availability": "Availability",
    "th.asset": "Asset",
    "th.time": "Time",
    "th.subnet": "Subnet",
    "th.mode": "Mode",
    "th.total_hosts": "Total addresses",
    "th.online": "Online",
    "th.offline": "Offline",
    "th.conflicts": "Conflicts",
    "th.duration": "Duration",
    "th.device": "Device",
    "th.details": "Details",
    "th.state": "State",
    "th.computer": "Computer",
    "th.domain": "Domain",
    "th.network": "Network",
    "th.cpu_ram": "CPU / RAM",
    "th.last_report": "Last report",
    "th.channel": "Channel",
    "th.delivered": "Delivered",
    "th.last_sent": "Last delivery",
    "th.total": "Total",
    "th.occupied": "Occupied",
    "th.suspect": "Suspect",
    "th.reserved": "Reserved",
    "th.free": "Free",
    "th.busy": "Usage",
    "th.last_scan": "Last scan",
    "th.start": "Start",
    "th.end": "End",
    "th.count": "Addresses",
    "th.actor": "Actor",
    "th.action": "Action",
    "th.filled": "Filled",
    "th.gaps": "Gaps",
    "overview.devices_sub": "Online: {online} · offline: {offline}",
    "overview.agents_sub": "Online: {online} · no contact: {offline} · pending: {pending}",
    "overview.no_scans": "None yet",
    "overview.last_scan_sub": "Total runs: {total} · online: {online}",
    "overview.last_scan_hint": "Run a scan or enable auto_scan",
    "health.stats": "Scans: {scans} ({errors} errors) · notifications: {notes} ({note_errors} errors)",
    "health.devices": " · devices: {count}",
    "pager.range": "{from}–{to} of {total}",
    "pager.empty": "no records",
    "pager.prev": "← Back",
    "pager.next": "Next →",
    "pager.per_page": "Records per page",
    "panel.scans.title": "Scan history",
    "panel.scans.desc": "Background scanner runs: subnet coverage, hosts found and conflicts.",
    "scans.compare_aria": "Compare scans",
    "scans.compare_a_aria": "Older scan (A)",
    "scans.compare_b_aria": "Newer scan (B)",
    "scans.compare_btn": "Compare",
    "scans.compare_btn_title": "Show changes between the selected scans",
    "scans.compare_export_aria": "Compare export",
    "scans.compare_export_csv": "Scan comparison: flat table of all changes (CSV)",
    "scans.compare_export_xlsx": "Scan comparison: summary and change-group sheets (XLSX)",
    "scans.compare_export_json": "Scan comparison: full structure in JSON",
    "scans.empty": "No network scans have run yet.",
    "scans.need_both": "Compare: select both scans.",
    "scans.need_diff": "Compare: select different scans (A and B).",
    "scans.export_need_diff": "Compare export: select two different scans (A and B).",
    "scans.export_prefix": "Compare export: ",
    "scans.failed_prefix": "Could not compare scans: ",
    "scans.summary": "Scan A #{id_a} ({time_a}, {subnet_a})  →  Scan B #{id_b} ({time_b}, {subnet_b})",
    "scans.added": "New in scan B",
    "scans.removed": "Gone from scan B",
    "scans.changed": "Changed",
    "scans.no_changes": "No changes.",
    "scans.col_changes": "Changes",
    "field.ip": "IP",
    "field.hostname": "Hostname",
    "field.friendly_name": "Friendly name",
    "field.macs": "MAC addresses",
    "field.ports": "Ports",
    "field.status": "Status",
    "field.os": "OS",
    "field.manufacturer": "Manufacturer",
    "field.model": "Model",
    "field.device_type": "Device type",
    "panel.events.title": "Events / alerts",
    "panel.events.desc": "IP conflicts, new devices, going offline and expiring TLS certificates from the events table. Notifications are sent for these events (configured in the [notifications] section of config.toml).",
    "events.type_aria": "Event type filter",
    "events.type_all": "All types",
    "events.state_aria": "State filter",
    "events.state_all": "All states",
    "events.state_open": "Open",
    "events.state_ack": "Acked",
    "events.state_resolved": "Resolved",
    "events.export_aria": "Export events",
    "events.export_csv": "Export events with the current filter (CSV)",
    "events.export_xlsx": "Export events with the current filter (XLSX)",
    "events.export_json": "Export events with the current filter (JSON)",
    "events.empty": "No events yet. IP conflicts and new devices will appear here after scanning.",
    "events.nothing_found_type": "Nothing found for the selected type.",
    "events.device_ref": "device #{id}",
    "events.ack": "Acknowledge",
    "events.resolve": "Resolve",
    "events.reopen": "Reopen",
    "event_type.IP_CONFLICT": "IP conflict",
    "event_type.DEVICE_NEW": "New device",
    "event_type.DEVICE_OFFLINE": "Went offline",
    "event_type.DEVICE_ONLINE": "Came back online",
    "event_type.CERT_EXPIRING": "Certificate expiring",
    "event_type.API_KEY_EXPIRING": "API key expiring",
    "event_type.CHANGE": "Change",
    "tab.changes": "Change timeline",
    "panel.changes.title": "Change timeline",
    "panel.changes.desc": "Unified inventory change chronology: new and gone devices, status and uplink changes, field changes (IP, name, MAC) and agent registrations.",
    "changes.type_aria": "Change type filter",
    "changes.type_all": "All types",
    "changes.device_placeholder": "Device: id or IP",
    "changes.device_aria": "Device filter (id or IP)",
    "changes.from_label": "from",
    "changes.to_label": "to",
    "changes.from_aria": "Period start",
    "changes.to_aria": "Period end",
    "changes.empty": "No changes yet. The timeline fills after scanning and agent registrations.",
    "changes.nothing_found": "Nothing found for the selected filters.",
    "changes.field_format": "{field}: {old} → {new}",
    "changes.th.what": "What changed",
    "event_type.UPLINK_CHANGED": "Uplink changed",
    "event_type.FIELD_CHANGE": "Field change",
    "event_type.AGENT_REGISTERED": "Agent registered",
    "event_state.open": "Open",
    "event_state.ack": "Acknowledged",
    "event_state.resolved": "Resolved",
    "panel.agents.title": "Agents",
    "panel.agents.desc": "Inventory sent by Linux/Windows agents. The latest received report is shown; the “online” status depends on the last contact age.",
    "agents.search_placeholder": "Search: name, domain, OS, IP, MAC…",
    "agents.search_aria": "Search agents",
    "agents.status_aria": "Agent status filter",
    "agents.status_all": "All statuses",
    "agents.status_online": "Online",
    "agents.status_offline": "No contact",
    "agents.status_pending": "Awaiting report",
    "agents.empty": "No agents have registered yet. Run ncheck-agent enroll on a computer, then approve the request: ncheck-server agent pending / approve.",
    "agents.no_name": "Unnamed",
    "agents.domain_member": "Domain",
    "agents.workgroup": "Workgroup / DNS suffix",
    "agents.cores": "{count} logical cores · ",
    "agents.ram_prefix": "RAM ",
    "agents.collected_prefix": "Collected: ",
    "agents.no_reports": "No reports yet",
    "agent.dialog_title": "Computer",
    "agent.disks_title": "Disks",
    "agent.interfaces_title": "Network interfaces",
    "agent.status": "Status",
    "agent.domain": "Domain",
    "agent.domain_member": "Domain member",
    "agent.os": "OS",
    "agent.kernel_arch": "Kernel / architecture",
    "agent.vendor_model": "Manufacturer / model",
    "agent.cores": "Logical cores",
    "agent.ram": "RAM",
    "agent.last_report": "Last report to server",
    "agent.collected": "Collected by agent",
    "agent.version": "Agent version",
    "agent.last_ip": "Last IP",
    "agent.no_disks": "No disk data",
    "agent.disk_free": "{size} free",
    "agent.disk_of": "of",
    "agent.no_interfaces": "No network interface data",
    "agent.interface": "Interface",
    "agent.no_mac": "no MAC",
    "agent.primary_ip": "Primary IP",
    "panel.notifications.title": "Event notifications",
    "panel.notifications.desc_a": "Event delivery channels (webhook, e-mail, Telegram) are configured in the ",
    "panel.notifications.desc_b": " section of config.toml. Here you can see channel state, delivery statistics and a test message. Secrets are not shown.",
    "notifications.configured": "Configured",
    "notifications.not_configured": "Not configured",
    "notifications.admin_only": "Notification management requires an API key with the operator role.",
    "notifications.load_failed": "Could not load notification state: ",
    "notifications.state_on": "Notifications: enabled",
    "notifications.state_off": "Notifications: disabled",
    "notifications.dedup": "deduplication: {hours} h",
    "notifications.types_prefix": "types: ",
    "notifications.pending": "pending delivery: {count}",
    "notifications.test": "Test",
    "notifications.sending": "Sending…",
    "notifications.delivered": "Delivered ✓",
    "notifications.test_failed": "Channel test {channel}: ",
    "panel.reports.title": "Report generation",
    "panel.reports.desc": "Scan reports and current-database exports. Files are generated by the server and downloaded via the browser; every generation is written to the audit log.",
    "reports.scan_report": "Scan report",
    "reports.scan_label": "Scan:",
    "reports.scan_aria": "Scan for the report",
    "reports.formats_aria": "Scan report formats",
    "reports.html_title": "Static HTML dashboard for the scan — opens in the browser",
    "reports.xlsx_title": "Excel: summary, devices, comparison with the previous scan, statistics",
    "reports.json_title": "JSON: summary, devices, changes",
    "reports.pdf_title": "PDF: summary, comparison with the previous scan and device table — for printing",
    "reports.hint": "HTML mirrors the live dashboard (data is embedded in the file, works offline). XLSX/JSON/PDF include comparison with the previous scan when available; PDF is a compact print-friendly document.",
    "reports.current_base": "Current database",
    "reports.assets_aria": "Assets export",
    "reports.assets_csv": "Assets CSV",
    "reports.assets_xlsx": "Assets XLSX",
    "reports.assets_json": "Assets JSON",
    "reports.events_aria": "Events export",
    "reports.events_csv": "Events CSV",
    "reports.events_xlsx": "Events XLSX",
    "reports.events_json": "Events JSON",
    "reports.hint_exports": "Exports use the same /api/export/* endpoints as the buttons on the “Assets” and “Events” tabs, respecting their current filters.",
    "reports.pick_scan": "Report: select a scan in the list.",
    "reports.error_prefix": "Error: ",
    "reports.prefix": "Report: ",
    "panel.freeips.title": "Free IP addresses",
    "panel.freeips.desc": "Subnet occupancy: latest scan, device registry and reserved ranges from the configuration. “Free” is a candidate for assignment, not a guarantee: an address may be a static without a scan.",
    "freeips.export_aria": "Free IP report export",
    "freeips.csv_title": "Subnet occupancy summary (CSV)",
    "freeips.xlsx_title": "Summary, free blocks and suspect addresses (XLSX)",
    "freeips.json_title": "Full report structure (JSON)",
    "freeips.generated": "Report generated: {time}",
    "freeips.no_subnets": "No subnets configured: set scan.subnets in the server configuration.",
    "freeips.no_scans": "No scans",
    "freeips.blocks_title": "Free blocks",
    "freeips.blocks_truncated": "Showing the first {count} blocks — full export in CSV/XLSX.",
    "freeips.suspects_title": "Suspect addresses",
    "freeips.suspects_desc": "In the device registry but not confirmed by the latest scan: may be a static configuration or a powered-off device.",
    "freeips.no_suspects": "No suspect addresses",
    "freeips.suspects_truncated": "Showing the first {count} addresses — full export in CSV/XLSX.",
    "panel.enrichment.title": "Device card enrichment",
    "panel.enrichment.desc": "Completeness indicator: how many of the 12 card fields are filled and by what — scanner, agent or manual. An honest “enrichment gaps” report: what the scanner provided and what needs adding.",
    "enrichment.summary": "Devices: {devices} · Average completeness: {filled} of {total} fields",
    "report.unavailable": "Report unavailable",
    "panel.stats.title": "Analytics",
    "panel.stats.desc": "Scan trends, asset distribution and event activity. Data refreshes with the dashboard.",
    "chart.timeline": "Scan trends",
    "chart.subnet_trend": "Subnet occupancy by month",
    "chart.by_status": "Assets by status",
    "chart.by_os": "Assets by OS",
    "chart.by_vendor": "Vendors",
    "chart.by_type": "Device types",
    "chart.events_daily": "Events by day",
    "chart.events_type": "Events by type",
    "chart.agents_os": "Agents by OS",
    "chart.online": "Online",
    "chart.offline": "Offline",
    "chart.conflicts": "Conflicts",
    "chart.no_data": "Not enough data",
    "panel.audit.title": "Audit log",
    "panel.audit.desc": "API actions: exports, event state changes, access denials. Requires an API key with the admin role.",
    "audit.admin_only": "The audit log requires an API key with the admin role.",
    "audit.load_failed": "Could not load the audit log: ",
    "audit.empty": "The audit log is empty.",
    "export.prefix": "Export: ",
    "device.dialog_title": "Device",
    "device.ports_title": "Open ports",
    "device.changes_title": "Changes since the previous scan",
    "device.change_log_title": "Field change log",
    "device.availability_title_h": "Availability over 30 days",
    "device.history_title": "Scan history",
    "device.events_title": "Device events",
    "device.name": "Name",
    "device.hostname": "Hostname",
    "device.type": "Type",
    "device.confidence": "Confidence",
    "device.first_seen": "First seen",
    "device.last_seen": "Last seen",
    "device.inventory_number": "Inventory number",
    "device.location": "Location",
    "device.responsible": "Responsible person",
    "device.building": "Building",
    "device.rack": "Rack",
    "device.room": "Room",
    "device.uplink_title": "Switch port binding",
    "device.uplink.empty": "No switch port binding found. Polling runs via ncheck topology poll or automatically after a server scan (topology.enabled = true).",
    "device.uplink.switch": "Switch",
    "device.uplink.port": "Port",
    "device.uplink.bound": "Bound",
    "device.uplink.updated": "Updated",
    "device.completeness": "Card completeness",
    "device.gaps_prefix": " · gaps: ",
    "device.load_failed": "Could not load: ",
    "device.static_note": "History, changes, availability metric and events are available in the live dashboard mode (server API).",
    "device.no_ports": "No open ports found. Ports are collected by a scan with --enable-ports or server.auto_scan_ports = true.",
    "device.ports_history": "Port history by scans:",
    "device.no_availability": "No server scans in the {days}-day window yet — availability metric unavailable.",
    "device.availability_online": "Online {pct}%",
    "device.availability_summary": "{online} of {total} scans · last online: {last}",
    "device.availability_truncated": "The strip shows the latest {count} window scans; percentages are computed over all scans.",
    "device.never_scanned": "The device has not appeared in server scans yet (agent-only data).",
    "device.single_scan": "First appearance in scans — nothing to compare yet.",
    "device.no_changes": "No changes since the previous scan.",
    "device.no_change_log": "No recorded field changes: the log accumulates after each server scan.",
    "device.change_log_truncated": "Showing the latest {shown} of {total}. Full history: GET /api/device-changes?device_id={id}.",
    "device.no_history": "No server scans with this device yet.",
    "device.no_events": "No device events.",
    "device.no_ip": "No IP",
    "static.note": "Static dashboard snapshot: generated from the same template as the live interface. Data is embedded in the file; the API is not queried.",
    "static.snapshot": "Snapshot",
    "static.snapshot_time": "Static snapshot · {time}",
    "static.no_freeips": "The static snapshot does not contain a free-IP report — run ncheck free-ips or open the live dashboard.",
    "static.no_enrichment": "The enrichment report is available in the live dashboard mode (server API).",
    "unit.second": "s",
    "unit.minute": "min",
    "unit.hour": "h",
    "unit.byte": "B",
    "unit.kilobyte": "KB",
    "unit.megabyte": "MB",
    "unit.gigabyte": "GB",
    "unit.terabyte": "TB",
    "unit.petabyte": "PB",
    "apikey.expiring.one": "{n} API key expires within {days} days. Reissue the key: ncheck-server key create.",
    "apikey.expiring.other": "{n} API keys expire within {days} days. Reissue the keys: ncheck-server key create.",
    "status.device.occupied": "Occupied",
    "status.device.conflict": "Conflict",
    "status.device.offline": "Offline",
    "status.device.free": "Free",
    "status.agent.online": "Online",
    "status.agent.offline": "No contact",
    "status.agent.pending": "Awaiting report"
  }
};
// I18N-DICTIONARY-END

const LANGUAGES = ['ru', 'en'];
const LANG_STORAGE = 'ncheck_lang';
const DEFAULT_LANG = 'ru';
const LOCALES = { ru: 'ru-RU', en: 'en-US' };
let currentLang = DEFAULT_LANG;

function uiLocale() { return LOCALES[currentLang] || LOCALES[DEFAULT_LANG]; }

// Подстановка плейсхолдеров {имя}: t('key', {name: value}).
function t(key, params) {
  const dict = I18N[currentLang] || I18N[DEFAULT_LANG];
  let text = dict[key];
  if (text === undefined) text = I18N[DEFAULT_LANG][key];
  if (text === undefined) return key;
  if (params) {
    Object.keys(params).forEach((name) => {
      text = text.split('{' + name + '}').join(String(params[name]));
    });
  }
  return text;
}

// Формы множественного числа: ru — one/few/many, en — one/other.
function pluralForm(count) {
  if (currentLang === 'ru') {
    const mod10 = count % 10;
    const mod100 = count % 100;
    if (mod10 === 1 && mod100 !== 11) return 'one';
    if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return 'few';
    return 'many';
  }
  return count === 1 ? 'one' : 'other';
}

function tPlural(key, count, params) {
  const merged = Object.assign({ n: count }, params || {});
  return t(key + '.' + pluralForm(count), merged);
}

function getStoredLang() {
  try {
    const value = localStorage.getItem(LANG_STORAGE);
    if (LANGUAGES.indexOf(value) !== -1) return value;
  } catch (_) {}
  return DEFAULT_LANG;
}

// Статические подписи HTML: data-i18n (текст), data-i18n-title (подсказка),
// data-i18n-placeholder (placeholder), data-i18n-aria (aria-label).
const I18N_ATTRS = [
  ['data-i18n', 'textContent'],
  ['data-i18n-title', 'title'],
  ['data-i18n-placeholder', 'placeholder'],
  ['data-i18n-aria', 'aria-label'],
];

function applyStaticTranslations() {
  I18N_ATTRS.forEach((pair) => {
    document.querySelectorAll('[' + pair[0] + ']').forEach((node) => {
      node[pair[1]] = t(node.getAttribute(pair[0]));
    });
  });
}

function applyLangButton() {
  const btn = $('lang-btn');
  if (!btn) return;
  const target = currentLang === 'ru' ? 'en' : 'ru';
  btn.textContent = target.toUpperCase();
  const key = target === 'en' ? 'lang.switch_to_en' : 'lang.switch_to_ru';
  btn.title = t(key);
  btn.setAttribute('aria-label', t(key));
}

// Переприменение языка без перезагрузки: статические подписи, кнопка языка,
// тема, интервал автообновления, статический режим и перерисовка виджетов
// (loadAll перечитывает данные и в статическом снимке).
function applyLanguageChrome() {
  document.documentElement.setAttribute('lang', currentLang);
  document.title = t('page.title');
  applyStaticTranslations();
  applyLangButton();
  applyTheme(document.documentElement.getAttribute('data-theme') || systemTheme());
  if (STATIC_MODE) initStaticMode();
  scheduleRefresh();
}

function toggleLanguage() {
  currentLang = currentLang === 'ru' ? 'en' : 'ru';
  try { localStorage.setItem(LANG_STORAGE, currentLang); } catch (_) {}
  applyLanguageChrome();
  loadAll(false);
}

const state = {
  tab: 'devices',
  busy: false,
  devices: { items: [], total: 0, limit: 100, offset: 0, q: '', status: '', sort: '', group: '', problem: false, hasPorts: false },
  scans: { items: [], total: 0, limit: 20, offset: 0 },
  events: { items: [], total: 0, limit: 50, offset: 0, type: '', state: '' },
  changes: { items: [], total: 0, limit: 50, offset: 0, type: '', device: '', from: '', to: '' },
  agents: { items: [], total: 0, limit: 100, offset: 0, status: '' },
  stats: null,
  subnetTrend: null,
  audit: { items: [], total: 0, limit: 50, offset: 0, error: '' },
  compare: { result: null, error: '' },
  notifications: { data: null, error: '' },
  freeips: { data: null, error: '' },
  enrichment: { data: null, error: '' },
  reports: { scans: [], error: '' },
};

const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
function td(child, className) {
  const cell = el('td', className || '');
  if (typeof child === 'string' || typeof child === 'number') cell.textContent = String(child);
  else if (child) cell.appendChild(child);
  return cell;
}
function lines(primary, secondary, mono) {
  const wrap = document.createDocumentFragment();
  wrap.appendChild(el('div', 'strong' + (mono ? ' mono' : ''), primary || '—'));
  if (secondary) wrap.appendChild(el('div', 'small', secondary));
  return wrap;
}
function formatNumber(value) { return Number(value || 0).toLocaleString(uiLocale()); }
function formatBytes(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return '—';
  const units = [t('unit.byte'), t('unit.kilobyte'), t('unit.megabyte'),
                 t('unit.gigabyte'), t('unit.terabyte'), t('unit.petabyte')];
  let size = n, idx = 0;
  while (size >= 1024 && idx < units.length - 1) { size /= 1024; idx++; }
  return size.toFixed(idx >= 3 ? 1 : 0) + ' ' + units[idx];
}
function formatTime(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString(uiLocale(), { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
function formatDuration(seconds) {
  const n = Number(seconds);
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 60) return n.toFixed(1) + ' ' + t('unit.second');
  const mins = Math.floor(n / 60), sec = Math.round(n % 60);
  if (mins < 60) return mins + ' ' + t('unit.minute') + ' ' + sec + ' ' + t('unit.second');
  return Math.floor(mins / 60) + ' ' + t('unit.hour') + ' ' + (mins % 60) + ' ' + t('unit.minute');
}
// Слой подписей статусов (пункт 5.6): коды — контракт БД/API, подписи —
// из словаря по текущему языку. Домены: устройства (коды STATUS_RU) и
// агенты (online/offline/pending). Старые русские метки в данных
// нормализуются в коды (легаси-снимки до миграции v2).
const LEGACY_STATUS_RU = {
  'занят': 'occupied', 'конфликт': 'conflict',
  'не в сети': 'offline', 'свободен': 'free',
};
const DEVICE_STATUS_INFO = {
  occupied: { key: 'status.device.occupied', kind: 'ok' },
  conflict: { key: 'status.device.conflict', kind: 'danger' },
  offline: { key: 'status.device.offline', kind: 'warn' },
  free: { key: 'status.device.free', kind: 'muted' },
};
const AGENT_STATUS_INFO = {
  online: { key: 'status.agent.online', kind: 'ok' },
  offline: { key: 'status.agent.offline', kind: 'danger' },
  pending: { key: 'status.agent.pending', kind: 'warn' },
};
function statusInfo(status, domain) {
  const code = LEGACY_STATUS_RU[status] || String(status || '');
  const table = domain === 'agent' ? AGENT_STATUS_INFO : DEVICE_STATUS_INFO;
  const info = table[code];
  if (info) return { text: t(info.key), kind: info.kind };
  return { text: code || t('common.unknown'), kind: 'muted' };
}
// Ячейка доступности в списке активов (п. 2.2): % сканов «в сети»
// за окно; без сканов в окне — «—» (честно: данных нет).
function availabilityCell(device) {
  const pct = device.availability_pct;
  if (pct == null) return el('div', 'small', '—');
  const kind = pct >= 90 ? 'ok' : pct >= 70 ? 'warn' : 'danger';
  const node = el('span', 'badge ' + kind, pct.toFixed(1) + '%');
  node.title = tPlural('devices.availability_title', Number(device.availability_scans || 0));
  return node;
}
// Ячейка открытых портов в списке активов (ступень 1): до трёх бейджей
// «порт · сервис», остальные — счётчиком; полный список в подсказке.
function portsCell(device) {
  const ports = device.open_ports || [];
  if (!ports.length) return el('div', 'small', '—');
  const wrap = el('div', 'ports-cell');
  wrap.title = ports
    .map((p) => p.port + (p.service ? ' (' + p.service + ')' : ''))
    .join(', ');
  ports.slice(0, 3).forEach((p) => {
    wrap.appendChild(el('span', 'badge info',
      p.port + (p.service ? ' · ' + p.service : '')));
  });
  if (ports.length > 3) {
    wrap.appendChild(el('span', 'small', '+' + (ports.length - 3)));
  }
  return wrap;
}
function badge(status, domain) {
  const info = statusInfo(status, domain);
  return el('span', 'badge ' + info.kind, info.text);
}
const EVENT_TYPE_KINDS = {
  IP_CONFLICT: 'danger',
  DEVICE_NEW: 'info',
  DEVICE_OFFLINE: 'warn',
  DEVICE_ONLINE: 'ok',
  CERT_EXPIRING: 'warn',
  API_KEY_EXPIRING: 'warn',
  CHANGE: 'muted',
  UPLINK_CHANGED: 'warn',
  FIELD_CHANGE: 'info',
  AGENT_REGISTERED: 'ok',
};
function eventTypeText(type) {
  return EVENT_TYPE_KINDS[type] ? t('event_type.' + type) : (type || '—');
}
function eventBadge(type) {
  const kind = EVENT_TYPE_KINDS[type] || 'muted';
  return el('span', 'badge ' + kind, eventTypeText(type));
}
const EVENT_STATE_KINDS = { open: 'warn', ack: 'info', resolved: 'ok' };
function eventStateBadge(state) {
  const code = EVENT_STATE_KINDS[state] ? state : 'open';
  return el('span', 'badge ' + EVENT_STATE_KINDS[code], t('event_state.' + code));
}
function showError(message) {
  const banner = $('error-banner');
  banner.textContent = t('status.error_prefix') + message;
  banner.classList.remove('hidden');
  $('status-dot').classList.add('error');
  $('updated-at').textContent = t('status.no_api');
}
function hideError() {
  $('error-banner').classList.add('hidden');
  $('status-dot').classList.remove('error');
}
// --- Аутентификация: серверная сессия (пункт 4.8) ---------------------------
// Вход по API-ключу (POST /api/login): сервер проверяет ключ RBAC и
// создаёт серверную сессию; браузеру отдаётся только httpOnly-cookie
// ncheck_session (TTL с продлением по активности). API-ключ в браузере
// НЕ хранится: localStorage для ключа больше не используется. Все
// запросы дашборда идут с cookie-сессией. Обратная совместимость:
// сервер по-прежнему принимает заголовок Authorization: Bearer <ключ>
// (API-клиенты/скрипты); UI-путь дашборда — только сессия, fallback
// заголовочного ключа выключен. В статическом снимке API не
// опрашивается, поэтому сессия не нужна.
const FALLBACK_API_KEY = '';
let sessionInfo = null;

function authHeaders() {
  const headers = {};
  if (FALLBACK_API_KEY) headers['Authorization'] = 'Bearer ' + FALLBACK_API_KEY;
  return headers;
}
async function getJSON(url) {
  const headers = Object.assign({ 'Accept': 'application/json' }, authHeaders());
  const response = await fetch(url, { cache: 'no-store', headers });
  if (!response.ok) {
    let detail = 'HTTP ' + response.status;
    try { const data = await response.json(); detail = data.error || detail; } catch (_) {}
    if (response.status === 401 && !STATIC_MODE) {
      showLoginForm();
      detail += t('auth.login_hint');
    }
    throw new Error(detail);
  }
  return response.json();
}
async function postJSON(url, body) {
  const headers = Object.assign(
    { 'Accept': 'application/json', 'Content-Type': 'application/json' },
    authHeaders(),
  );
  const response = await fetch(url, {
    method: 'POST', cache: 'no-store', headers, body: JSON.stringify(body || {}),
  });
  if (!response.ok) {
    let detail = 'HTTP ' + response.status;
    try { const data = await response.json(); detail = data.error || detail; } catch (_) {}
    throw new Error(detail);
  }
  return response.json();
}
// --- Состояние сессии: форма входа / индикатор «вошли как» -------------------
function showLoginForm() {
  sessionInfo = null;
  const controls = $('login-controls');
  if (controls) controls.classList.remove('hidden');
  const info = $('session-info');
  if (info) info.classList.add('hidden');
  const logout = $('logout-btn');
  if (logout) logout.classList.add('hidden');
}
function showSession(info) {
  sessionInfo = info || {};
  const controls = $('login-controls');
  if (controls) controls.classList.add('hidden');
  const actor = $('session-actor');
  if (actor) actor.textContent = sessionInfo.label || sessionInfo.role || '—';
  const box = $('session-info');
  if (box) box.classList.remove('hidden');
  const logout = $('logout-btn');
  if (logout) logout.classList.remove('hidden');
}
function hideAuthControls() {
  ['login-controls', 'session-info', 'logout-btn'].forEach((id) => {
    const node = $(id);
    if (node) node.classList.add('hidden');
  });
}
async function checkSession() {
  if (STATIC_MODE) return null;
  try {
    const data = await getJSON('/api/session');
    if (data.auth_required === false) {
      // Открытый режим (server.auth_required = false): вход не нужен.
      hideAuthControls();
      return data;
    }
    if (data.authenticated) showSession(data);
    else showLoginForm();
    return data;
  } catch (_) {
    showLoginForm();
    return null;
  }
}
async function submitLogin() {
  const input = $('login-key-input');
  if (!input) return;
  const key = String(input.value || '').trim();
  if (!key) { input.focus(); return; }
  const button = $('login-btn');
  if (button) button.disabled = true;
  try {
    const data = await postJSON('/api/login', { api_key: key });
    input.value = '';
    showSession(data);
    hideError();
    await loadAll(false);
  } catch (error) {
    const banner = $('error-banner');
    banner.textContent = t('auth.login_failed_prefix') + (error.message || String(error));
    banner.classList.remove('hidden');
  } finally {
    if (button) button.disabled = false;
  }
}
async function submitLogout() {
  try { await postJSON('/api/logout', {}); } catch (_) {}
  showLoginForm();
  hideError();
}
// --- Пагинация -------------------------------------------------------------
function renderPager(containerId, tabKey) {
  const page = state[tabKey];
  const container = $(containerId);
  clear(container);
  if (STATIC_MODE) return;
  const from = page.total === 0 ? 0 : page.offset + 1;
  const to = Math.min(page.offset + page.limit, page.total);
  const info = el('span', '', page.total
    ? t('pager.range', { from: formatNumber(from), to: formatNumber(to), total: formatNumber(page.total) })
    : t('pager.empty'));
  const prev = el('button', 'btn', t('pager.prev'));
  prev.type = 'button';
  prev.disabled = page.offset <= 0;
  prev.addEventListener('click', () => { page.offset = Math.max(0, page.offset - page.limit); loadTab(tabKey); });
  const next = el('button', 'btn', t('pager.next'));
  next.type = 'button';
  next.disabled = page.offset + page.limit >= page.total;
  next.addEventListener('click', () => { page.offset += page.limit; loadTab(tabKey); });
  const size = el('select', 'select');
  size.setAttribute('aria-label', t('pager.per_page'));
  PAGE_SIZES.forEach((value) => {
    const option = el('option', '', value);
    option.value = String(value);
    if (value === page.limit) option.selected = true;
    size.appendChild(option);
  });
  size.addEventListener('change', () => {
    page.limit = Number(size.value) || page.limit;
    page.offset = 0;
    loadTab(tabKey);
  });
  container.appendChild(prev);
  container.appendChild(info);
  container.appendChild(next);
  container.appendChild(size);
}

// --- Загрузка данных -------------------------------------------------------
function embeddedDevicesPage() {
  const page = state.devices;
  const all = (EMBEDDED && EMBEDDED.devices && EMBEDDED.devices.items) || [];
  let rows = all.slice();
  if (page.status) rows = rows.filter((d) => d.status === page.status);
  if (page.problem) rows = rows.filter((d) => d.availability_pct != null && d.availability_pct < AVAILABILITY_PROBLEM_PCT);
  if (page.q) {
    const q = page.q.toLowerCase();
    rows = rows.filter((d) => [d.ip, d.mac, d.hostname, d.friendly_name, d.manufacturer, d.device_type, d.model, d.os, d.inventory_number, d.location, d.responsible_person].filter(Boolean).join(' ').toLowerCase().includes(q));
  }
  if (page.sort) {
    const descending = page.sort.startsWith('-');
    const field = descending ? page.sort.slice(1) : page.sort;
    rows.sort((a, b) => String(a[field] || '').localeCompare(String(b[field] || ''), uiLocale()) * (descending ? -1 : 1));
  }
  return { items: rows, total: rows.length };
}

async function loadTab(tabKey) {
  if (tabKey === 'devices') {
    if (STATIC_MODE) {
      const page = embeddedDevicesPage();
      state.devices.items = page.items;
      state.devices.total = page.total;
    } else {
      const params = new URLSearchParams();
      params.set('limit', String(state.devices.limit));
      params.set('offset', String(state.devices.offset));
      if (state.devices.q) params.set('q', state.devices.q);
      if (state.devices.status) params.set('status', state.devices.status);
      if (state.devices.sort) params.set('sort', state.devices.sort);
      if (state.devices.problem) params.set('availability_below', String(AVAILABILITY_PROBLEM_PCT));
      if (state.devices.hasPorts) params.set('has_ports', '1');
      const data = await getJSON('/api/devices?' + params.toString());
      state.devices.items = data.items || [];
      state.devices.total = data.total || 0;
    }
    renderDevices();
    return;
  }
  if (tabKey === 'scans') {
    const source = STATIC_MODE ? (EMBEDDED.scans || {}) : await getJSON('/api/scans?limit=' + state.scans.limit + '&offset=' + state.scans.offset);
    state.scans.items = source.items || [];
    state.scans.total = source.total || (source.items || []).length;
    renderScans();
    return;
  }
  if (tabKey === 'events') {
    if (STATIC_MODE) {
      const source = EMBEDDED.events || {};
      let rows = (source.items || []).slice();
      if (state.events.type) rows = rows.filter((e) => e.event_type === state.events.type);
      if (state.events.state) rows = rows.filter((e) => (e.ack_state || 'open') === state.events.state);
      state.events.items = rows;
      state.events.total = rows.length;
    } else {
      const params = new URLSearchParams();
      params.set('limit', String(state.events.limit));
      params.set('offset', String(state.events.offset));
      if (state.events.type) params.set('event_type', state.events.type);
      if (state.events.state) params.set('state', state.events.state);
      const data = await getJSON('/api/events?' + params.toString());
      state.events.items = data.items || [];
      state.events.total = data.total || 0;
    }
    renderEvents();
    return;
  }
  if (tabKey === 'changes') {
    if (STATIC_MODE) {
      // Хроника изменений — представление живого сервера; в статическом
      // снимке вкладка пустая (по образцу вкладки «Аудит»).
      state.changes.items = [];
      state.changes.total = 0;
    } else {
      const params = new URLSearchParams();
      params.set('limit', String(state.changes.limit));
      params.set('offset', String(state.changes.offset));
      if (state.changes.type) params.set('event_type', state.changes.type);
      if (state.changes.device) params.set('device', state.changes.device);
      if (state.changes.from) params.set('from', state.changes.from);
      if (state.changes.to) params.set('to', state.changes.to);
      const data = await getJSON('/api/changes?' + params.toString());
      state.changes.items = data.items || [];
      state.changes.total = data.total || 0;
    }
    renderChanges();
    return;
  }
  if (tabKey === 'stats') {
    state.stats = STATIC_MODE ? (EMBEDDED.stats || null) : await getJSON('/api/stats');
    state.subnetTrend = null;
    if (!STATIC_MODE) {
      try {
        state.subnetTrend = await getJSON('/api/subnet-trend?months=12');
      } catch (_) {
        /* Тренд подсетей не обязателен для вкладки «Аналитика». */
      }
    }
    renderStats(state.stats || {});
    return;
  }
  if (tabKey === 'agents') {
    if (STATIC_MODE) {
      let rows = ((EMBEDDED.agents || {}).items || []).slice();
      if (state.agents.status) rows = rows.filter((a) => a.status === state.agents.status);
      state.agents.items = rows;
      state.agents.total = rows.length;
    } else {
      const params = new URLSearchParams();
      params.set('limit', String(state.agents.limit));
      params.set('offset', String(state.agents.offset));
      if (state.agents.status) params.set('status', state.agents.status);
      const data = await getJSON('/api/agents?' + params.toString());
      state.agents.items = data.items || [];
      state.agents.total = data.total || 0;
    }
    renderAgents();
    return;
  }
  if (tabKey === 'notifications') {
    if (STATIC_MODE) {
      state.notifications.data = null;
      state.notifications.error = '';
    } else {
      try {
        state.notifications.data = await getJSON('/api/notifications');
        state.notifications.error = '';
      } catch (error) {
        state.notifications.data = null;
        state.notifications.error = error.message || String(error);
      }
    }
    renderNotifications();
    return;
  }
  if (tabKey === 'reports') {
    if (STATIC_MODE) {
      state.reports.scans = [];
      state.reports.error = '';
    } else {
      try {
        const data = await getJSON('/api/scans?limit=50');
        state.reports.scans = data.items || [];
        state.reports.error = '';
      } catch (error) {
        state.reports.scans = [];
        state.reports.error = error.message || String(error);
      }
    }
    renderReports();
    return;
  }
  if (tabKey === 'freeips') {
    if (STATIC_MODE) {
      state.freeips.data = null;
      state.freeips.error = t('static.no_freeips');
    } else {
      try {
        state.freeips.data = await getJSON('/api/free-ips');
        state.freeips.error = '';
      } catch (error) {
        state.freeips.data = null;
        state.freeips.error = error.message || String(error);
      }
    }
    renderFreeIps();
    return;
  }
  if (tabKey === 'enrichment') {
    if (STATIC_MODE) {
      state.enrichment.data = null;
      state.enrichment.error = t('static.no_enrichment');
    } else {
      try {
        state.enrichment.data = await getJSON('/api/enrichment-gaps');
        state.enrichment.error = '';
      } catch (error) {
        state.enrichment.data = null;
        state.enrichment.error = error.message || String(error);
      }
    }
    renderEnrichment();
    return;
  }
  if (tabKey === 'audit') {
    if (STATIC_MODE) {
      state.audit.items = [];
      state.audit.total = 0;
      state.audit.error = '';
    } else {
      const params = new URLSearchParams();
      params.set('limit', String(state.audit.limit));
      params.set('offset', String(state.audit.offset));
      try {
        const data = await getJSON('/api/audit?' + params.toString());
        state.audit.items = data.items || [];
        state.audit.total = data.total || 0;
        state.audit.error = '';
      } catch (error) {
        state.audit.items = [];
        state.audit.total = 0;
        state.audit.error = error.message || String(error);
      }
    }
    renderAudit();
  }
}

async function loadOverview() {
  if (STATIC_MODE) {
    if (EMBEDDED.overview) renderOverview(EMBEDDED.overview);
    if (EMBEDDED.version) $('app-version').textContent = 'v' + EMBEDDED.version;
    renderHealthStats(null);
    return;
  }
  renderOverview(await getJSON('/api/overview'));
}

async function loadAll(silent) {
  if (state.busy) return;
  state.busy = true;
  $('refresh-btn').disabled = true;
  if (!silent) $('updated-at').textContent = t('status.refreshing');
  try {
    if (STATIC_MODE) {
      await loadOverview();
      for (const tabKey of ['devices', 'scans', 'events', 'agents', 'freeips', 'enrichment']) await loadTab(tabKey);
      updateTabCounts();
      hideError();
      $('updated-at').textContent = t('static.snapshot_time', { time: formatTime((EMBEDDED || {}).time) });
      return;
    }
    const [overview, health] = await Promise.all([getJSON('/api/overview'), getJSON('/api/health')]);
    renderOverview(overview);
    $('app-version').textContent = health.version ? 'v' + health.version : '';
    try {
      renderHealthStats(await getJSON('/api/health-stats'));
    } catch (statsError) {
      // Виджет опционален: старый сервер без /api/health-stats не должен
      // ронять обновление дашборда.
      renderHealthStats(null);
    }
    await loadTab(state.tab);
    updateTabCounts();
    hideError();
    $('updated-at').textContent = t('status.updated', { time: new Date().toLocaleTimeString(uiLocale()) });
  } catch (error) {
    showError(error.message || String(error));
  } finally {
    state.busy = false;
    $('refresh-btn').disabled = false;
  }
}

function updateTabCounts() {
  $('tab-count-devices').textContent = '(' + formatNumber(state.devices.total) + ')';
  $('tab-count-scans').textContent = '(' + formatNumber(state.scans.total) + ')';
  $('tab-count-events').textContent = '(' + formatNumber(state.events.total) + ')';
  $('tab-count-agents').textContent = '(' + formatNumber(state.agents.total) + ')';
}

// --- Рендер вкладок --------------------------------------------------------
function renderApiKeysBanner(overview) {
  const banner = $('api-keys-banner');
  if (!banner) return;
  const apiKeys = overview.api_keys || {};
  const count = Number(apiKeys.expiring_soon) || 0;
  if (count > 0) {
    const warnDays = Number(apiKeys.warn_days) || 7;
    banner.textContent = tPlural('apikey.expiring', count, { days: warnDays });
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }
}

function formatUptime(seconds) {
  const total = Math.max(0, Math.floor(Number(seconds) || 0));
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (days) return days + ' ' + t('uptime.day') + ' ' + hours + ' ' + t('uptime.hour');
  if (hours) return hours + ' ' + t('uptime.hour') + ' ' + minutes + ' ' + t('uptime.minute');
  if (minutes) return minutes + ' ' + t('uptime.minute') + ' ' + secs + ' ' + t('uptime.second');
  return secs + ' ' + t('uptime.second');
}

// Виджет «Здоровье сервера» (пункт 3.2): аптайм процесса, число сканов и
// доставок уведомлений из /api/health-stats (метрики Prometheus, публичный
// /metrics — для скрейпинга; дашборду удобнее JSON). Статический снимок
// и старый сервер метрик не имеют — виджет показывает «нет данных».
function renderHealthStats(stats) {
  const value = $('kpi-health');
  const sub = $('kpi-health-sub');
  if (!value || !sub) return;
  if (!stats) {
    value.textContent = '—';
    sub.textContent = t('common.no_data');
    return;
  }
  value.textContent = formatUptime(stats.uptime_seconds);
  const scans = stats.scans || {};
  const notes = stats.notifications || {};
  sub.textContent =
    t('health.stats', {
      scans: formatNumber(scans.total || 0),
      errors: formatNumber(scans.error || 0),
      notes: formatNumber(notes.total || 0),
      note_errors: formatNumber(notes.error || 0),
    }) +
    (stats.devices_total == null
      ? ''
      : t('health.devices', { count: formatNumber(stats.devices_total) }));
}

function renderOverview(overview) {
  $('kpi-devices').textContent = formatNumber(overview.devices.total);
  $('kpi-devices-sub').textContent = t('overview.devices_sub', {
    online: formatNumber(overview.devices.online),
    offline: formatNumber(overview.devices.offline),
  });
  $('kpi-online').textContent = formatNumber(overview.devices.online);
  $('kpi-agents').textContent = formatNumber(overview.agents.online) + ' / ' + formatNumber(overview.agents.total);
  $('kpi-agents-sub').textContent = t('overview.agents_sub', {
    online: formatNumber(overview.agents.online),
    offline: formatNumber(overview.agents.offline),
    pending: formatNumber(overview.agents.pending),
  });
  $('kpi-conflicts').textContent = formatNumber(overview.devices.conflict);
  const last = overview.scans.last;
  $('kpi-last-scan').textContent = last ? formatTime(last.finished_at || last.started_at) : t('overview.no_scans');
  $('kpi-last-scan-sub').textContent = last
    ? t('overview.last_scan_sub', { total: formatNumber(overview.scans.total), online: formatNumber(last.online_count) })
    : t('overview.last_scan_hint');
  renderApiKeysBanner(overview);
}

function renderDevices() {
  const body = $('devices-body');
  clear(body);
  $('devices-count').textContent = formatNumber(state.devices.total);
  renderPager('devices-pager', 'devices');
  const rows = state.devices.items;
  if (!rows.length) {
    const tr = el('tr'); const cell = td(state.devices.total ? t('devices.nothing_found') : t('devices.empty'), 'empty'); cell.colSpan = 12; tr.appendChild(cell); body.appendChild(tr); return;
  }
  let lastGroup = null;
  rows.forEach((device) => {
    if (state.devices.group) {
      const group = deviceGroupLabel(device, state.devices.group);
      if (group !== lastGroup) {
        lastGroup = group;
        const groupRow = el('tr', 'group-row');
        const groupCell = td(group, '');
        groupCell.colSpan = 12;
        groupRow.appendChild(groupCell);
        body.appendChild(groupRow);
      }
    }
    const tr = el('tr', 'row-clickable');
    tr.title = t('devices.open_hint');
    tr.addEventListener('click', () => openDeviceDialog(device));
    tr.appendChild(td(el('div', 'strong mono', device.ip || '—')));
    tr.appendChild(td(badge(device.status, 'device')));
    tr.appendChild(td(lines(device.friendly_name || device.hostname || '—', device.hostname && device.friendly_name ? device.hostname : '', false)));
    tr.appendChild(td(el('div', '', device.device_type || '—')));
    const vendor = device.manufacturer || '—';
    tr.appendChild(td(lines(vendor, device.model || '', false)));
    tr.appendChild(td(el('div', '', device.os || '—')));
    tr.appendChild(td(portsCell(device)));
    tr.appendChild(td(el('div', 'mono', device.mac || '—')));
    tr.appendChild(td(el('div', '', formatTime(device.last_seen))));
    tr.appendChild(td(availabilityCell(device)));
    const assetBits = [device.inventory_number, device.building, device.rack, device.location, device.responsible_person].filter(Boolean);
    tr.appendChild(td(el('div', assetBits.length ? '' : 'small', assetBits.length ? assetBits.join(' · ') : t('devices.asset_empty'))));
    const actionCell = el('td');
    const detailsButton = el('button', 'btn btn-link', t('common.details'));
    detailsButton.type = 'button';
    detailsButton.addEventListener('click', (event) => {
      event.stopPropagation();
      openDeviceDialog(device);
    });
    actionCell.appendChild(detailsButton);
    tr.appendChild(actionCell);
    body.appendChild(tr);
  });
}

function renderScans() {
  const body = $('scans-body');
  clear(body);
  $('scans-count').textContent = formatNumber(state.scans.total);
  renderPager('scans-pager', 'scans');
  if (!state.scans.items.length) {
    const tr = el('tr'); const cell = td(t('scans.empty'), 'empty'); cell.colSpan = 8; tr.appendChild(cell); body.appendChild(tr); return;
  }
  state.scans.items.forEach((scan) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', '', formatTime(scan.finished_at || scan.started_at))));
    tr.appendChild(td(el('div', 'mono', scan.subnet || '—')));
    tr.appendChild(td(el('div', '', scan.mode || '—')));
    tr.appendChild(td(el('div', '', formatNumber(scan.total_hosts))));
    tr.appendChild(td(el('div', '', formatNumber(scan.online_count))));
    tr.appendChild(td(el('div', '', formatNumber(scan.offline_count))));
    const conflicts = el('span', 'badge ' + (scan.conflict_count ? 'danger' : 'muted'), formatNumber(scan.conflict_count));
    tr.appendChild(td(conflicts));
    tr.appendChild(td(el('div', '', formatDuration(scan.duration_sec))));
    body.appendChild(tr);
  });
  populateCompareSelects();
}

// --- Свободные IP (направление 1 плана развития) -------------------------------
const FREEIPS_MAX_ROWS = 200;

// Пробелы обогащения (пункт 2.7): заполненность полей карточки по
// сети и устройства с наименьшей полнотой.
function renderEnrichment() {
  const note = $('enrichment-note');
  const fieldsBox = $('enrichment-fields');
  const worstBody = $('enrichment-worst-body');
  clear(fieldsBox);
  clear(worstBody);
  const data = state.enrichment.data;
  if (state.enrichment.error || !data) {
    note.textContent = state.enrichment.error || t('report.unavailable');
    note.classList.remove('hidden');
    $('enrichment-summary').textContent = '';
    return;
  }
  note.classList.add('hidden');
  const total = (data.fields || [])[0] ? data.fields[0].total : 12;
  $('enrichment-summary').textContent = t('enrichment.summary', {
    devices: data.devices_total, filled: data.avg_filled, total: total,
  });
  (data.fields || []).forEach((field) => {
    const row = el('div', 'enrichment-row');
    row.appendChild(el('span', 'enrichment-label',
      field.label + ' (' + field.source_label + ')'));
    const bar = el('div', 'enrichment-bar');
    const cls = field.pct >= 75 ? 'hi' : (field.pct >= 40 ? 'mid' : 'lo');
    const fill = el('div', 'enrichment-fill ' + cls);
    fill.style.width = field.pct + '%';
    bar.appendChild(fill);
    row.appendChild(bar);
    row.appendChild(el('span', 'small',
      field.filled + '/' + field.total + ' (' + field.pct + '%)'));
    fieldsBox.appendChild(row);
  });
  const worst = data.worst || [];
  if (!worst.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.className = 'empty';
    td.colSpan = 4;
    td.textContent = '—';
    tr.appendChild(td);
    worstBody.appendChild(tr);
    return;
  }
  worst.forEach((item) => {
    const tr = document.createElement('tr');
    const name = item.friendly_name || item.hostname || '—';
    [name, item.ip || '—', item.filled + ' / ' + total,
      (item.missing_labels || []).join(', ') || '—'].forEach((text) => {
      const td = document.createElement('td');
      td.textContent = text;
      tr.appendChild(td);
    });
    worstBody.appendChild(tr);
  });
}

function freeipsEmptyRow(body, colSpan, message) {
  clear(body);
  const tr = el('tr');
  const cell = td(message, 'empty');
  cell.colSpan = colSpan;
  tr.appendChild(cell);
  body.appendChild(tr);
}

function renderFreeIps() {
  const note = $('freeips-note');
  clear(note);
  note.classList.add('hidden');
  clear($('freeips-generated'));
  const summaryBody = $('freeips-body');
  const blocksBody = $('freeips-blocks-body');
  const suspectsBody = $('freeips-suspects-body');

  const data = state.freeips.data;
  if (!data) {
    note.textContent = state.freeips.error || t('report.unavailable');
    note.classList.remove('hidden');
    freeipsEmptyRow(summaryBody, 8, '—');
    freeipsEmptyRow(blocksBody, 4, '—');
    freeipsEmptyRow(suspectsBody, 3, '—');
    return;
  }
  $('freeips-generated').textContent = t('freeips.generated', { time: formatTime(data.generated_at) });
  const subnets = data.subnets || [];
  if (!subnets.length) {
    freeipsEmptyRow(summaryBody, 8, t('freeips.no_subnets'));
    freeipsEmptyRow(blocksBody, 4, '—');
    freeipsEmptyRow(suspectsBody, 3, '—');
    return;
  }

  subnets.forEach((sub) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', 'strong mono', sub.subnet || '—')));
    if (sub.status !== 'ok') {
      // IPv6 и прочие неподдерживаемые случаи — честно показываем причину.
      for (let i = 0; i < 5; i++) tr.appendChild(td('—'));
      tr.appendChild(td(el('span', 'badge warn', t('common.no_data'))));
      tr.appendChild(td(el('div', 'small', sub.note || '—')));
      summaryBody.appendChild(tr);
      return;
    }
    tr.appendChild(td(formatNumber(sub.total)));
    tr.appendChild(td(formatNumber(sub.occupied)));
    tr.appendChild(td(el('span', 'badge ' + (sub.suspect ? 'warn' : 'muted'), formatNumber(sub.suspect))));
    tr.appendChild(td(formatNumber(sub.reserved)));
    tr.appendChild(td(el('span', 'badge ' + (sub.free ? 'ok' : 'muted'), formatNumber(sub.free))));
    const busyWrap = el('div', 'busy-bar');
    const pct = Number(sub.busy_pct);
    const bar = el('div', 'bar' + (Number.isFinite(pct) && pct >= 85 ? ' bar-high' : ''));
    const fill = el('div');
    fill.style.width = (Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : 0) + '%';
    bar.appendChild(fill);
    busyWrap.appendChild(bar);
    busyWrap.appendChild(el('span', 'small', Number.isFinite(pct) ? pct + '%' : '—'));
    tr.appendChild(td(busyWrap));
    const scan = sub.latest_scan;
    tr.appendChild(td(scan
      ? el('div', 'small', '#' + scan.id + ' · ' + formatTime(scan.started_at))
      : el('div', 'small', t('freeips.no_scans'))));
    summaryBody.appendChild(tr);
  });

  let blockRows = 0;
  subnets.forEach((sub) => {
    (sub.free_blocks || []).forEach((block) => {
      if (blockRows >= FREEIPS_MAX_ROWS) return;
      blockRows++;
      const tr = el('tr');
      tr.appendChild(td(el('div', 'mono', sub.subnet || '—')));
      tr.appendChild(td(el('div', 'mono', block.start || '—')));
      tr.appendChild(td(el('div', 'mono', block.end && block.end !== block.start ? block.end : (block.start || '—'))));
      tr.appendChild(td(formatNumber(block.count)));
      blocksBody.appendChild(tr);
    });
  });
  if (!blockRows) freeipsEmptyRow(blocksBody, 4, t('freeips.no_blocks'));
  else if (blockRows >= FREEIPS_MAX_ROWS) {
    const tr = el('tr');
    const cell = td(t('freeips.blocks_truncated', { count: FREEIPS_MAX_ROWS }), 'small');
    cell.colSpan = 4;
    tr.appendChild(cell);
    blocksBody.appendChild(tr);
  }

  let suspectRows = 0;
  subnets.forEach((sub) => {
    (sub.suspect_addresses || []).forEach((item) => {
      if (suspectRows >= FREEIPS_MAX_ROWS) return;
      suspectRows++;
      const tr = el('tr');
      tr.appendChild(td(el('div', 'mono', sub.subnet || '—')));
      tr.appendChild(td(el('div', 'mono', item.ip || '—')));
      tr.appendChild(td(item.device || '—'));
      suspectsBody.appendChild(tr);
    });
  });
  if (!suspectRows) freeipsEmptyRow(suspectsBody, 3, t('freeips.no_suspects'));
  else if (suspectRows >= FREEIPS_MAX_ROWS) {
    const tr = el('tr');
    const cell = td(t('freeips.suspects_truncated', { count: FREEIPS_MAX_ROWS }), 'small');
    cell.colSpan = 3;
    tr.appendChild(cell);
    suspectsBody.appendChild(tr);
  }
}

// --- Сравнение сканов (направление развития дашборда) ------------------------
// Поля сравнения: ключ словаря (подписи — t(), пункт 5.6).
const COMPARE_FIELD_KEYS = {
  status: 'field.status', hostname: 'field.hostname', macs: 'field.macs',
  ports: 'field.ports', manufacturer: 'field.manufacturer', model: 'field.model',
  os: 'field.os', device_type: 'field.device_type',
};

function populateCompareSelects() {
  const selA = $('compare-a');
  const selB = $('compare-b');
  [selA, selB].forEach((sel) => clear(sel));
  state.scans.items.forEach((scan) => {
    const label = '#' + scan.id + ' · '
      + formatTime(scan.finished_at || scan.started_at)
      + (scan.subnet ? ' · ' + scan.subnet : '');
    [selA, selB].forEach((sel) => {
      const option = el('option', '', label);
      option.value = String(scan.id);
      sel.appendChild(option);
    });
  });
  // По умолчанию: B — самый свежий скан страницы, A — предшествующий ему.
  const items = state.scans.items;
  if (items.length >= 2) {
    selB.value = String(items[0].id);
    selA.value = String(items[1].id);
  } else if (items.length === 1) {
    selB.value = String(items[0].id);
  }
}

async function compareScans() {
  const idA = $('compare-a').value;
  const idB = $('compare-b').value;
  if (!idA || !idB) {
    showError(t('scans.need_both'));
    return;
  }
  if (idA === idB) {
    showError(t('scans.need_diff'));
    return;
  }
  try {
    const params = new URLSearchParams();
    params.set('a', idA);
    params.set('b', idB);
    const data = await getJSON('/api/scans/compare?' + params.toString());
    state.compare.result = data;
    state.compare.error = '';
  } catch (error) {
    state.compare.result = null;
    state.compare.error = error.message || String(error);
  }
  renderCompare();
}

function renderCompareList(containerId, title, items, withChanges) {
  const container = $(containerId);
  container.appendChild(el('h3', '', title + ' — ' + items.length));
  if (!items.length) {
    container.appendChild(el('div', 'small', t('scans.no_changes')));
    return;
  }
  const wrap = el('div', 'table-wrap');
  const table = el('table');
  const thead = el('thead');
  const headRow = el('tr');
  [t('field.ip'), t('th.name'), t('th.mac'), t('th.status')]
    .concat(withChanges ? [t('scans.col_changes')] : [])
    .forEach((text) => headRow.appendChild(el('th', '', text)));
  thead.appendChild(headRow);
  table.appendChild(thead);
  const tbody = el('tbody');
  items.forEach((item) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', 'mono', item.ip || '—')));
    tr.appendChild(td(el('div', '', item.hostname || '—')));
    tr.appendChild(td(el('div', 'mono small', (item.macs || []).join(', ') || '—')));
    tr.appendChild(td(badge(item.status, 'device')));
    if (withChanges) {
      const frag = document.createDocumentFragment();
      (item.changes || []).forEach((change) => {
        const name = COMPARE_FIELD_KEYS[change.field]
          ? t(COMPARE_FIELD_KEYS[change.field]) : change.field;
        const isList = change.field === 'macs' || change.field === 'ports';
        const from = isList
          ? (change.from || []).join(', ') || '—'
          : (change.from || '—');
        const to = isList
          ? (change.to || []).join(', ') || '—'
          : (change.to || '—');
        frag.appendChild(el('div', 'small', name + ': ' + from + ' → ' + to));
      });
      tr.appendChild(td(frag));
    }
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  wrap.appendChild(table);
  container.appendChild(wrap);
}

function renderCompare() {
  ['compare-summary', 'compare-added', 'compare-removed', 'compare-changed']
    .forEach((id) => clear($(id)));
  const box = $('compare-box');
  if (state.compare.error) {
    box.classList.remove('hidden');
    $('compare-summary').textContent =
      t('scans.failed_prefix') + state.compare.error;
    return;
  }
  const data = state.compare.result;
  if (!data) {
    box.classList.add('hidden');
    return;
  }
  box.classList.remove('hidden');
  const runA = data.run_a || {};
  const runB = data.run_b || {};
  $('compare-summary').textContent = t('scans.summary', {
    id_a: runA.id,
    time_a: formatTime(runA.finished_at || runA.started_at),
    subnet_a: runA.subnet || '—',
    id_b: runB.id,
    time_b: formatTime(runB.finished_at || runB.started_at),
    subnet_b: runB.subnet || '—',
  });
  renderCompareList('compare-added', t('scans.added'), data.added || [], false);
  renderCompareList('compare-removed', t('scans.removed'), data.removed || [], false);
  renderCompareList('compare-changed', t('scans.changed'), data.changed || [], true);
}

async function exportCompare(format) {
  const idA = $('compare-a').value;
  const idB = $('compare-b').value;
  if (!idA || !idB || idA === idB) {
    showError(t('scans.export_need_diff'));
    return;
  }
  const params = new URLSearchParams();
  params.set('a', idA);
  params.set('b', idB);
  params.set('format', format);
  const headers = Object.assign({ 'Accept': '*/*' }, authHeaders());
  try {
    const response = await fetch('/api/scans/compare/export?' + params.toString(), { cache: 'no-store', headers });
    if (!response.ok) {
      let detail = 'HTTP ' + response.status;
      try { const data = await response.json(); detail = data.error || detail; } catch (_) {}
      throw new Error(detail);
    }
    const blob = await response.blob();
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="?([^";]+)"?/);
    const filename = match ? match[1] : 'compare.' + format;
    triggerDownload(blob, filename);
  } catch (error) {
    showError(t('scans.export_prefix') + (error.message || String(error)));
  }
}

// --- Уведомления о событиях (каналы и тест доставки) --------------------------
function notifBadge(configured) {
  return el('span', 'badge ' + (configured ? 'ok' : 'muted'),
            configured ? t('notifications.configured') : t('notifications.not_configured'));
}

function renderNotifications() {
  const summary = $('notif-summary');
  clear(summary);
  const body = $('notifications-body');
  clear(body);
  if (state.notifications.error) {
    const denied = state.notifications.error.includes('403') || state.notifications.error.includes('Недостаточно прав');
    const message = denied
      ? t('notifications.admin_only')
      : t('notifications.load_failed') + state.notifications.error;
    const tr = el('tr');
    const cell = td(message, 'empty');
    cell.colSpan = 6;
    tr.appendChild(cell);
    body.appendChild(tr);
    return;
  }
  const data = state.notifications.data;
  if (!data) {
    const tr = el('tr');
    const cell = td(t('common.empty_data'), 'empty');
    cell.colSpan = 6;
    tr.appendChild(cell);
    body.appendChild(tr);
    return;
  }
  summary.appendChild(el('span', 'badge ' + (data.enabled ? 'ok' : 'warn'),
                         data.enabled ? t('notifications.state_on') : t('notifications.state_off')));
  const meta = [];
  if (data.dedup_window_hours) meta.push(t('notifications.dedup', { hours: data.dedup_window_hours }));
  if ((data.event_types || []).length) meta.push(t('notifications.types_prefix') + data.event_types.join(', '));
  meta.push(t('notifications.pending', { count: data.pending_events || 0 }));
  summary.appendChild(el('div', '', meta.join(' · ')));
  (data.config_errors || []).forEach((text) => {
    summary.appendChild(el('div', 'small notif-error', '⚠ ' + text));
  });
  (data.channels || []).forEach((channel) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', 'strong', channel.title || channel.name)));
    tr.appendChild(td(notifBadge(channel.configured)));
    tr.appendChild(td(el('div', 'mono small', channel.detail || '—')));
    tr.appendChild(td(el('div', '', formatNumber(channel.delivered || 0))));
    tr.appendChild(td(el('div', '', formatTime(channel.last_sent_at))));
    const actionCell = el('td');
    if (!STATIC_MODE && channel.configured) {
      const button = el('button', 'btn btn-link', t('notifications.test'));
      button.type = 'button';
      button.addEventListener('click', () => testNotificationChannel(channel.name, button));
      actionCell.appendChild(button);
    } else if (!channel.configured && channel.hint) {
      actionCell.appendChild(el('div', 'small', channel.hint));
    }
    tr.appendChild(actionCell);
    body.appendChild(tr);
  });
}

async function testNotificationChannel(channelName, button) {
  button.disabled = true;
  const original = button.textContent;
  button.textContent = t('notifications.sending');
  try {
    await postJSON('/api/notifications/test', { channel: channelName });
    button.textContent = t('notifications.delivered');
  } catch (error) {
    showError(t('notifications.test_failed', { channel: channelName }) + (error.message || String(error)));
    button.textContent = original;
  } finally {
    button.disabled = false;
    if (button.textContent === t('notifications.delivered')) {
      setTimeout(() => { button.textContent = original; }, 2500);
    }
  }
}

// --- Отчёты (генерация файлов на сервере) -------------------------------------
function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = el('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function populateReportScanSelects() {
  const sel = $('report-scan');
  clear(sel);
  state.reports.scans.forEach((scan) => {
    const label = '#' + scan.id + ' · '
      + formatTime(scan.finished_at || scan.started_at)
      + (scan.subnet ? ' · ' + scan.subnet : '');
    const option = el('option', '', label);
    option.value = String(scan.id);
    sel.appendChild(option);
  });
  if (state.reports.scans.length) {
    sel.value = String(state.reports.scans[0].id);
  }
}

function renderReports() {
  const sel = $('report-scan');
  if (state.reports.error) {
    clear(sel);
    sel.appendChild(el('option', '', t('reports.error_prefix') + state.reports.error));
    return;
  }
  populateReportScanSelects();
}

async function downloadReport(format) {
  const scanId = $('report-scan').value;
  if (!scanId) {
    showError(t('reports.pick_scan'));
    return;
  }
  const params = new URLSearchParams();
  params.set('scan_id', scanId);
  params.set('format', format);
  const headers = Object.assign({ 'Accept': '*/*' }, authHeaders());
  try {
    const response = await fetch('/api/reports/download?' + params.toString(), { cache: 'no-store', headers });
    if (!response.ok) {
      let detail = 'HTTP ' + response.status;
      try { const data = await response.json(); detail = data.error || detail; } catch (_) {}
      throw new Error(detail);
    }
    const blob = await response.blob();
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="?([^";]+)"?/);
    const filename = match ? match[1] : 'report.' + format;
    triggerDownload(blob, filename);
  } catch (error) {
    showError(t('reports.prefix') + (error.message || String(error)));
  }
}

function renderEvents() {
  const body = $('events-body');
  clear(body);
  $('events-count').textContent = formatNumber(state.events.total);
  renderPager('events-pager', 'events');
  if (!state.events.items.length) {
    const tr = el('tr'); const cell = td(state.events.total ? t('events.nothing_found_type') : t('events.empty'), 'empty'); cell.colSpan = 7; tr.appendChild(cell); body.appendChild(tr); return;
  }
  state.events.items.forEach((event) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', '', formatTime(event.created_at))));
    tr.appendChild(td(eventBadge(event.event_type)));
    tr.appendChild(td(el('div', 'mono', event.ip || '—')));
    const deviceName = [event.friendly_name, event.hostname].filter(Boolean).join(' · ');
    tr.appendChild(td(el('div', '', deviceName || (event.device_id ? t('events.device_ref', { id: event.device_id }) : '—'))));
    tr.appendChild(td(el('div', 'small', event.details || '—')));
    tr.appendChild(td(eventStateBadge(event.ack_state || 'open')));
    const actionCell = el('td');
    if (!STATIC_MODE) {
      const currentState = event.ack_state || 'open';
      const actions = [];
      if (currentState !== 'ack') actions.push(['ack', t('events.ack')]);
      if (currentState !== 'resolved') actions.push(['resolved', t('events.resolve')]);
      if (currentState !== 'open') actions.push(['open', t('events.reopen')]);
      actions.forEach((pair) => {
        const button = el('button', 'btn btn-link', pair[1]);
        button.type = 'button';
        button.addEventListener('click', () => setEventState(event.id, pair[0]));
        actionCell.appendChild(button);
      });
    }
    tr.appendChild(actionCell);
    body.appendChild(tr);
  });
}

function changesText(item) {
  if (item.kind === 'field_change') {
    return t('changes.field_format', {
      field: item.field || '—',
      old: item.old_value || '—',
      new: item.new_value || '—',
    });
  }
  return item.details || '—';
}

function renderChanges() {
  const body = $('changes-body');
  clear(body);
  $('changes-count').textContent = formatNumber(state.changes.total);
  renderPager('changes-pager', 'changes');
  if (!state.changes.items.length) {
    const tr = el('tr'); const cell = td(state.changes.total ? t('changes.nothing_found') : t('changes.empty'), 'empty'); cell.colSpan = 5; tr.appendChild(cell); body.appendChild(tr); return;
  }
  state.changes.items.forEach((item) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', '', formatTime(item.ts))));
    tr.appendChild(td(eventBadge(item.event_type)));
    tr.appendChild(td(el('div', 'mono', item.ip || '—')));
    const deviceName = [item.friendly_name, item.hostname].filter(Boolean).join(' · ');
    tr.appendChild(td(el('div', '', deviceName || (item.device_id ? t('events.device_ref', { id: item.device_id }) : '—'))));
    tr.appendChild(td(el('div', 'small', changesText(item))));
    body.appendChild(tr);
  });
}

function renderAgents() {
  const query = $('agent-search').value.trim().toLowerCase();
  const body = $('agents-body');
  clear(body);
  $('agents-count').textContent = formatNumber(state.agents.total);
  renderPager('agents-pager', 'agents');
  const rows = state.agents.items.filter((agent) => {
    if (!query) return true;
    const inv = agent.inventory || {};
    const hay = [agent.hostname, agent.agent_id, agent.last_ip, inv.hostname, inv.fqdn, inv.domain, inv.os_name, inv.os_version, inv.manufacturer, inv.model, inv.cpu_model, inv.primary_ip, (inv.macs || []).join(' ')].filter(Boolean).join(' ').toLowerCase();
    return hay.includes(query);
  });
  if (!rows.length) {
    const tr = el('tr'); const cell = td(state.agents.items.length ? t('devices.nothing_found') : t('agents.empty'), 'empty'); cell.colSpan = 8; tr.appendChild(cell); body.appendChild(tr); return;
  }
  rows.forEach((agent) => {
    const inv = agent.inventory || {};
    const tr = el('tr');
    const name = inv.hostname || agent.hostname || t('agents.no_name');
    tr.appendChild(td(lines(name, inv.fqdn && inv.fqdn !== name ? inv.fqdn : agent.agent_id, false)));
    const domain = inv.domain || '—';
    const domainSub = inv.domain ? (inv.part_of_domain ? t('agents.domain_member') : t('agents.workgroup')) : '';
    tr.appendChild(td(lines(domain, domainSub, false)));
    const osName = [inv.os_name, inv.os_version].filter(Boolean).join(' ') || '—';
    tr.appendChild(td(lines(osName, [inv.architecture, inv.kernel].filter(Boolean).join(' · '), false)));
    const ips = inv.primary_ip || agent.last_ip || '—';
    const macs = (inv.macs || []).join(', ') || '—';
    tr.appendChild(td(lines(ips, macs, true)));
    const cpuWrap = el('div', 'truncate', inv.cpu_model || '—');
    if (inv.cpu_model) cpuWrap.title = inv.cpu_model;
    const cpuFrag = document.createDocumentFragment();
    cpuFrag.appendChild(cpuWrap);
    cpuFrag.appendChild(el('div', 'small', (inv.cpu_logical_count ? t('agents.cores', { count: inv.cpu_logical_count }) : '') + t('agents.ram_prefix') + formatBytes(inv.memory_total_bytes)));
    tr.appendChild(td(cpuFrag));
    tr.appendChild(td(lines(formatTime(agent.last_seen), agent.latest_collected_at ? t('agents.collected_prefix') + formatTime(agent.latest_collected_at) : t('agents.no_reports'), false)));
    tr.appendChild(td(badge(agent.status, 'agent')));
    const actionCell = el('td');
    const button = el('button', 'btn btn-link', t('common.details'));
    button.type = 'button';
    button.addEventListener('click', () => openAgent(agent));
    actionCell.appendChild(button);
    tr.appendChild(actionCell);
    body.appendChild(tr);
  });
}

function detail(label, value, mono) {
  const wrapper = el('div', 'detail');
  wrapper.appendChild(el('div', 'detail-label', label));
  wrapper.appendChild(el('div', 'detail-value' + (mono ? ' mono' : ''), value || '—'));
  return wrapper;
}

// --- Журнал аудита (роль admin) ----------------------------------------------
function renderAudit() {
  const body = $('audit-body');
  clear(body);
  renderPager('audit-pager', 'audit');
  if (state.audit.error) {
    const denied = state.audit.error.includes('403') || state.audit.error.includes('Недостаточно прав');
    const message = denied
      ? t('audit.admin_only')
      : t('audit.load_failed') + state.audit.error;
    const tr = el('tr');
    const cell = td(message, 'empty');
    cell.colSpan = 5;
    tr.appendChild(cell);
    body.appendChild(tr);
    return;
  }
  if (!state.audit.items.length) {
    const tr = el('tr');
    const cell = td(t('audit.empty'), 'empty');
    cell.colSpan = 5;
    tr.appendChild(cell);
    body.appendChild(tr);
    return;
  }
  state.audit.items.forEach((entry) => {
    const tr = el('tr');
    tr.appendChild(td(el('div', '', formatTime(entry.created_at))));
    tr.appendChild(td(el('div', '', entry.actor || '—')));
    tr.appendChild(td(el('div', 'mono', entry.action || '—')));
    tr.appendChild(td(el('div', 'small', entry.details || '—')));
    tr.appendChild(td(el('div', 'mono', entry.ip || '—')));
    body.appendChild(tr);
  });
}

// --- Экспорт CSV/JSON/XLSX (этап 3.4: /api/export/*, роль operator) ----------
async function exportData(kind, format) {
  const params = new URLSearchParams();
  params.set('format', format);
  if (kind === 'devices') {
    if (state.devices.q) params.set('q', state.devices.q);
    if (state.devices.status) params.set('status', state.devices.status);
    if (state.devices.sort) params.set('sort', state.devices.sort);
  } else if (kind === 'events') {
    if (state.events.type) params.set('event_type', state.events.type);
  }
  const headers = Object.assign({ 'Accept': '*/*' }, authHeaders());
  try {
    const response = await fetch('/api/export/' + kind + '?' + params.toString(), { cache: 'no-store', headers });
    if (!response.ok) {
      let detail = 'HTTP ' + response.status;
      try { const data = await response.json(); detail = data.error || detail; } catch (_) {}
      throw new Error(detail);
    }
    const blob = await response.blob();
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="?([^";]+)"?/);
    const filename = match ? match[1] : kind + '.' + format;
    triggerDownload(blob, filename);
  } catch (error) {
    showError(t('export.prefix') + (error.message || String(error)));
  }
}

function listRow(label, value, mono) {
  const row = el('div', 'dialog-row');
  row.appendChild(el('span', '', label));
  row.appendChild(el('span', mono ? 'mono' : '', value || '—'));
  return row;
}
function openAgent(agent) {
  const inv = agent.inventory || {};
  $('agent-dialog-title').textContent = inv.hostname || agent.hostname || t('agent.dialog_title');
  $('agent-dialog-id').textContent = agent.agent_id;
  const details = $('agent-details'); clear(details);
  const items = [
    [t('agent.status'), statusInfo(agent.status, 'agent').text],
    ['FQDN', inv.fqdn],
    [t('agent.domain'), inv.domain],
    [t('agent.domain_member'), inv.part_of_domain ? t('common.yes') : t('common.no_or_unknown')],
    [t('agent.os'), [inv.os_name, inv.os_version].filter(Boolean).join(' ')],
    [t('agent.kernel_arch'), [inv.kernel, inv.architecture].filter(Boolean).join(' · ')],
    [t('agent.vendor_model'), [inv.manufacturer, inv.model].filter(Boolean).join(' · ')],
    ['CPU', inv.cpu_model],
    [t('agent.cores'), inv.cpu_logical_count == null ? '' : formatNumber(inv.cpu_logical_count)],
    [t('agent.ram'), formatBytes(inv.memory_total_bytes)],
    ['Uptime', inv.uptime_seconds == null ? '' : formatDuration(inv.uptime_seconds)],
    ['Hardware ID (SHA-256)', inv.hardware_id, true],
    [t('agent.last_report'), formatTime(agent.last_seen)],
    [t('agent.collected'), formatTime(agent.latest_collected_at)],
    [t('agent.version'), agent.agent_version],
    [t('agent.last_ip'), agent.last_ip || inv.primary_ip],
  ];
  items.forEach((item) => details.appendChild(detail(item[0], item[1], item[2])));

  const disks = $('agent-disks'); clear(disks);
  const diskList = Array.isArray(inv.disks) ? inv.disks : [];
  if (!diskList.length) disks.appendChild(el('div', 'small', t('agent.no_disks')));
  diskList.forEach((disk) => {
    const total = Number(disk.total_bytes || 0), used = Number(disk.used_bytes || 0);
    const pct = total > 0 ? Math.min(100, Math.max(0, used * 100 / total)) : 0;
    const row = el('div', 'dialog-row');
    const left = el('span', '', (disk.mountpoint || '—') + ' · ' + formatBytes(used) + ' ' + t('agent.disk_of') + ' ' + formatBytes(total) + ' (' + pct.toFixed(0) + '%)');
    row.appendChild(left); row.appendChild(el('span', '', t('agent.disk_free', { size: formatBytes(disk.free_bytes) })));
    const wrap = el('div'); wrap.style.width = '100%';
    wrap.appendChild(row);
    const bar = el('div', 'bar'); const fill = el('div'); fill.style.width = pct.toFixed(1) + '%'; bar.appendChild(fill); wrap.appendChild(bar);
    disks.appendChild(wrap);
  });

  const ifaces = $('agent-interfaces'); clear(ifaces);
  const ifaceList = Array.isArray(inv.network_interfaces) ? inv.network_interfaces : [];
  if (!ifaceList.length) ifaces.appendChild(el('div', 'small', t('agent.no_interfaces')));
  ifaceList.forEach((iface) => {
    const ips = Array.isArray(iface.ips) ? iface.ips.join(', ') : '';
    ifaces.appendChild(listRow((iface.name || t('agent.interface')) + ' · ' + (iface.mac || t('agent.no_mac')), ips || '—', true));
  });
  if (!Array.isArray(inv.network_interfaces) && inv.primary_ip) {
    ifaces.appendChild(listRow(t('agent.primary_ip'), inv.primary_ip, true));
  }

  const dialog = $('agent-dialog');
  if (typeof dialog.showModal === 'function') dialog.showModal();
  else dialog.setAttribute('open', '');
}

// --- Графики (чистый SVG, без внешних библиотек) ----------------------------
const SVG_NS = 'http://www.w3.org/2000/svg';
// Палитра графиков — CSS-переменные: цвет меняется вместе с темой.
const CHART_COLORS = {
  online: 'var(--chart-online)', offline: 'var(--chart-offline)',
  conflict: 'var(--chart-conflict)', accent: 'var(--chart-accent)',
  info: 'var(--chart-info)',
};
function svgEl(tag, attrs) {
  const node = document.createElementNS(SVG_NS, tag);
  Object.entries(attrs || {}).forEach((pair) => node.setAttribute(pair[0], String(pair[1])));
  return node;
}
function chartEmpty(container, text) {
  clear(container);
  container.appendChild(el('div', 'empty-chart', text || t('chart.no_data')));
}
function renderLineChart(container, timeline) {
  clear(container);
  if (!Array.isArray(timeline) || !timeline.length) { chartEmpty(container); return; }
  const width = 640, height = 190, padL = 34, padR = 10, padT = 12, padB = 26;
  const series = [
    { key: 'online_count', label: t('chart.online'), color: CHART_COLORS.online },
    { key: 'offline_count', label: t('chart.offline'), color: CHART_COLORS.offline },
    { key: 'conflict_count', label: t('chart.conflicts'), color: CHART_COLORS.conflict },
  ];
  let maxValue = 1;
  timeline.forEach((point) => series.forEach((s) => {
    maxValue = Math.max(maxValue, Number(point[s.key] || 0));
  }));
  const plotW = width - padL - padR, plotH = height - padT - padB;
  const xFor = (index) => timeline.length === 1
    ? padL + plotW / 2
    : padL + (plotW * index) / (timeline.length - 1);
  const yFor = (value) => padT + plotH - (plotH * Number(value || 0)) / maxValue;
  const svg = svgEl('svg', { viewBox: '0 0 ' + width + ' ' + height, role: 'img' });
  for (let i = 0; i <= 3; i++) {
    const y = padT + (plotH * i) / 3;
    svg.appendChild(svgEl('line', { x1: padL, y1: y, x2: width - padR, y2: y, style: 'stroke:var(--chart-grid)', 'stroke-width': 1 }));
    const label = svgEl('text', { x: padL - 6, y: y + 4, style: 'fill:var(--chart-label)', 'font-size': 10, 'text-anchor': 'end' });
    label.textContent = String(Math.round(maxValue * (1 - i / 3)));
    svg.appendChild(label);
  }
  series.forEach((s) => {
    const points = timeline.map((point, index) => xFor(index) + ',' + yFor(point[s.key])).join(' ');
    svg.appendChild(svgEl('polyline', { points, style: 'fill:none;stroke:' + s.color, 'stroke-width': 2 }));
    timeline.forEach((point, index) => {
      const dot = svgEl('circle', { cx: xFor(index), cy: yFor(point[s.key]), r: 2.5, style: 'fill:' + s.color });
      const title = svgEl('title');
      title.textContent = s.label + ': ' + (point[s.key] || 0) + ' · ' + formatTime(point.started_at);
      dot.appendChild(title);
      svg.appendChild(dot);
    });
  });
  const first = svgEl('text', { x: padL, y: height - 8, style: 'fill:var(--chart-label)', 'font-size': 10 });
  first.textContent = formatTime(timeline[0].started_at).slice(0, 10);
  svg.appendChild(first);
  const last = svgEl('text', { x: width - padR, y: height - 8, style: 'fill:var(--chart-label)', 'font-size': 10, 'text-anchor': 'end' });
  last.textContent = formatTime(timeline[timeline.length - 1].started_at).slice(0, 10);
  svg.appendChild(last);
  container.appendChild(svg);
}
const SUBNET_CHART_COLORS = [
  CHART_COLORS.accent, CHART_COLORS.info, CHART_COLORS.online,
  CHART_COLORS.offline, CHART_COLORS.conflict, '#a78bfa', '#f472b6',
];
function renderSubnetTrendChart(container, legendEl, data) {
  clear(container);
  if (legendEl) clear(legendEl);
  const items = (data && data.items) || [];
  if (!items.length) { chartEmpty(container); return; }
  const months = Array.from(new Set(items.map((row) => String(row.month || '')))).sort();
  const subnets = Array.from(new Set(items.map((row) => String(row.subnet || '')))).sort();
  if (!months.length || !subnets.length) { chartEmpty(container); return; }
  const lookup = {};
  items.forEach((row) => {
    lookup[String(row.month) + '|' + String(row.subnet)] = row.busy_pct;
  });
  const width = 640, height = 210, padL = 36, padR = 10, padT = 12, padB = 26;
  let maxValue = 1;
  items.forEach((row) => { maxValue = Math.max(maxValue, Number(row.busy_pct || 0)); });
  const plotW = width - padL - padR, plotH = height - padT - padB;
  const xFor = (index) => months.length === 1
    ? padL + plotW / 2
    : padL + (plotW * index) / (months.length - 1);
  const yFor = (value) => padT + plotH - (plotH * Math.min(Number(value || 0), maxValue)) / maxValue;
  const svg = svgEl('svg', { viewBox: '0 0 ' + width + ' ' + height, role: 'img' });
  for (let i = 0; i <= 3; i++) {
    const y = padT + (plotH * i) / 3;
    svg.appendChild(svgEl('line', { x1: padL, y1: y, x2: width - padR, y2: y, style: 'stroke:var(--chart-grid)', 'stroke-width': 1 }));
    const label = svgEl('text', { x: padL - 6, y: y + 4, style: 'fill:var(--chart-label)', 'font-size': 10, 'text-anchor': 'end' });
    label.textContent = Math.round(maxValue * (1 - i / 3)) + '%';
    svg.appendChild(label);
  }
  subnets.forEach((subnet, sIndex) => {
    const color = SUBNET_CHART_COLORS[sIndex % SUBNET_CHART_COLORS.length];
    const points = [];
    months.forEach((month, index) => {
      const value = lookup[month + '|' + subnet];
      if (value == null) return;
      const x = xFor(index), y = yFor(value);
      points.push(x + ',' + y);
      const dot = svgEl('circle', { cx: x, cy: y, r: 2.5, style: 'fill:' + color });
      const title = svgEl('title');
      title.textContent = subnet + ': ' + month + ' — ' + Number(value).toFixed(1) + '%';
      dot.appendChild(title);
      svg.appendChild(dot);
    });
    if (points.length > 1) {
      svg.appendChild(svgEl('polyline', { points: points.join(' '), style: 'fill:none;stroke:' + color, 'stroke-width': 2 }));
    }
    if (legendEl) {
      const item = el('span', 'legend-item');
      const swatch = el('span', 'legend-swatch');
      swatch.style.background = color;
      item.appendChild(swatch);
      item.appendChild(el('span', '', subnet));
      legendEl.appendChild(item);
    }
  });
  const first = svgEl('text', { x: padL, y: height - 8, style: 'fill:var(--chart-label)', 'font-size': 10 });
  first.textContent = months[0];
  svg.appendChild(first);
  const last = svgEl('text', { x: width - padR, y: height - 8, style: 'fill:var(--chart-label)', 'font-size': 10, 'text-anchor': 'end' });
  last.textContent = months[months.length - 1];
  svg.appendChild(last);
  container.appendChild(svg);
}
function renderHBars(container, items, labelKey, countKey) {
  clear(container);
  const rows = (items || []).filter(Boolean);
  if (!rows.length) { chartEmpty(container); return; }
  const max = Math.max.apply(null, rows.map((row) => Number(row[countKey] || 0)).concat([1]));
  rows.forEach((row) => {
    const wrap = el('div', 'hbar-row');
    const label = el('div', 'truncate', row[labelKey] || '—');
    label.title = String(row[labelKey] || '');
    const track = el('div', 'hbar-track');
    const fill = el('div', 'hbar-fill');
    fill.style.width = Math.max(2, (Number(row[countKey] || 0) * 100) / max) + '%';
    track.appendChild(fill);
    wrap.appendChild(label);
    wrap.appendChild(track);
    wrap.appendChild(el('div', 'hbar-count', formatNumber(row[countKey])));
    container.appendChild(wrap);
  });
}
function renderDailyChart(container, daily) {
  clear(container);
  const rows = daily || [];
  if (!rows.length) { chartEmpty(container); return; }
  const width = 640, height = 170, padL = 30, padR = 8, padT = 10, padB = 24;
  const maxValue = Math.max.apply(null, rows.map((row) => Number(row.count || 0)).concat([1]));
  const plotW = width - padL - padR, plotH = height - padT - padB;
  const slot = plotW / rows.length;
  const barW = Math.max(3, Math.min(26, slot * 0.6));
  const svg = svgEl('svg', { viewBox: '0 0 ' + width + ' ' + height, role: 'img' });
  rows.forEach((row, index) => {
    const value = Number(row.count || 0);
    const barH = (plotH * value) / maxValue;
    const x = padL + slot * index + (slot - barW) / 2;
    const rect = svgEl('rect', {
      x, y: padT + plotH - barH, width: barW,
      height: value > 0 ? Math.max(1, barH) : 0, rx: 2, style: 'fill:' + CHART_COLORS.accent,
    });
    const title = svgEl('title');
    title.textContent = row.day + ': ' + value;
    rect.appendChild(title);
    svg.appendChild(rect);
    if (rows.length <= 16 || index % Math.ceil(rows.length / 8) === 0) {
      const label = svgEl('text', { x: padL + slot * index + slot / 2, y: height - 8, style: 'fill:var(--chart-label)', 'font-size': 9, 'text-anchor': 'middle' });
      label.textContent = String(row.day || '').slice(5);
      svg.appendChild(label);
    }
  });
  svg.appendChild(svgEl('line', { x1: padL, y1: padT + plotH, x2: width - padR, y2: padT + plotH, style: 'stroke:var(--chart-grid)', 'stroke-width': 1 }));
  container.appendChild(svg);
}
function renderStats(data) {
  renderLineChart($('chart-timeline'), data.timeline);
  const legend = $('chart-timeline-legend');
  clear(legend);
  [[t('chart.online'), CHART_COLORS.online], [t('chart.offline'), CHART_COLORS.offline], [t('chart.conflicts'), CHART_COLORS.conflict]].forEach((pair) => {
    const item = el('span', 'legend-item');
    const swatch = el('span', 'legend-swatch');
    swatch.style.background = pair[1];
    item.appendChild(swatch);
    item.appendChild(el('span', '', pair[0]));
    legend.appendChild(item);
  });
  const devices = data.devices || {};
  const statusItems = Object.entries(devices.by_status || {}).map((pair) => ({ name: pair[0], count: pair[1] }));
  renderHBars($('chart-status'), statusItems, 'name', 'count');
  renderHBars($('chart-os'), devices.by_os, 'name', 'count');
  renderHBars($('chart-vendor'), devices.by_manufacturer, 'name', 'count');
  renderHBars($('chart-type'), devices.by_type, 'name', 'count');
  const events = data.events || {};
  renderDailyChart($('chart-events-daily'), events.daily);
  renderHBars(
    $('chart-events-type'),
    (events.by_type || []).map((row) => ({
      name: eventTypeText(row.type),
      count: row.count,
    })),
    'name', 'count',
  );
  renderHBars($('chart-agents-os'), (data.agents || {}).by_os, 'name', 'count');
  renderSubnetTrendChart(
    $('chart-subnet-trend'), $('chart-subnet-trend-legend'), state.subnetTrend,
  );
}

// --- Карточка устройства -----------------------------------------------------
function deviceGroupLabel(device, group) {
  if (group === 'status') return statusInfo(device.status, 'device').text;
  if (group === 'subnet') {
    const parts = String(device.ip || '').split('.');
    return parts.length === 4 ? parts.slice(0, 3).join('.') + '.0/24' : t('device.no_ip');
  }
  if (group === 'manufacturer') return device.manufacturer || t('common.unknown');
  if (group === 'os') return device.os || t('common.unknown');
  return '';
}
async function openDeviceDialog(device) {
  $('device-dialog-title').textContent = device.friendly_name || device.hostname || device.ip || t('device.dialog_title');
  $('device-dialog-sub').textContent = [device.ip, device.mac].filter(Boolean).join(' · ');
  const details = $('device-details'); clear(details);
  const items = [
    [t('device.status'), statusInfo(device.status, 'device').text],
    [t('device.name'), device.friendly_name],
    [t('device.hostname'), device.hostname],
    [t('device.type'), device.device_type],
    [t('device.vendor_model'), [device.manufacturer, device.model].filter(Boolean).join(' · ')],
    [t('device.os'), device.os],
    ['MAC', device.mac, true],
    [t('device.confidence'), device.confidence == null ? '' : device.confidence],
    [t('device.first_seen'), formatTime(device.first_seen)],
    [t('device.last_seen'), formatTime(device.last_seen)],
    [t('device.inventory_number'), device.inventory_number],
    [t('device.location'), device.location],
    [t('device.building'), device.building],
    [t('device.rack'), device.rack],
    [t('device.room'), device.room],
    [t('device.responsible'), device.responsible_person],
  ];
  items.forEach((item) => details.appendChild(detail(item[0], item[1], item[2])));

  const portsBox = $('device-ports'); clear(portsBox);
  const uplinkBox = $('device-uplink'); clear(uplinkBox);
  const availabilityBox = $('device-availability'); clear(availabilityBox);
  const changesBox = $('device-changes'); clear(changesBox);
  const changeLogBox = $('device-change-log'); clear(changeLogBox);
  const historyBox = $('device-history'); clear(historyBox);
  const eventsBox = $('device-events'); clear(eventsBox);

  if (STATIC_MODE) {
    const note = t('device.static_note');
    [uplinkBox, portsBox, availabilityBox, changesBox, changeLogBox, historyBox, eventsBox].forEach((box) => box.appendChild(el('div', 'small', note)));
  } else {
    changesBox.appendChild(el('div', 'small', t('status.loading')));
    try {
      const data = await getJSON('/api/devices/' + device.id);
      renderDeviceUplink(uplinkBox, device, data);
      renderDevicePorts(portsBox, device, data);
      renderDeviceAvailability(availabilityBox, data);
      renderDeviceChanges(changesBox, data);
      renderDeviceChangeLog(changeLogBox, data);
      renderDeviceHistory(historyBox, data);
      renderDeviceEvents(eventsBox, data);
      if (data.completeness) {
        const comp = data.completeness;
        details.appendChild(detail(t('device.completeness'),
          comp.filled + ' ' + t('agent.disk_of') + ' ' + comp.total
          + (comp.missing_labels.length
            ? t('device.gaps_prefix') + comp.missing_labels.join(', ')
            : '')));
      }
    } catch (error) {
      changesBox.appendChild(el('div', 'small', t('device.load_failed') + (error.message || error)));
    }
  }
  const dialog = $('device-dialog');
  if (typeof dialog.showModal === 'function') dialog.showModal();
  else dialog.setAttribute('open', '');
}
// Привязка к коммутатору (пункт 5.3): устройство и его порт по данным
// SNMP-опроса FDB-таблицы управляемых коммутаторов (topology poll).
function renderDeviceUplink(box, device, data) {
  clear(box);
  const uplink = (data && data.uplink) || null;
  if (!uplink) {
    box.appendChild(el('div', 'small', t('device.uplink.empty')));
    return;
  }
  const portLabel = [uplink.port_name,
    uplink.if_index == null ? '' : 'ifIndex ' + uplink.if_index]
    .filter(Boolean).join(' · ');
  const rows = [
    [t('device.uplink.switch'), uplink.switch_ip],
    [t('device.uplink.port'), portLabel],
    ['MAC', uplink.mac],
    [t('device.uplink.bound'), formatTime(uplink.first_seen)],
    [t('device.uplink.updated'), formatTime(uplink.last_seen)],
  ];
  rows.forEach((item) => {
    const row = el('div', 'dialog-row');
    row.appendChild(el('span', 'small', item[0]));
    row.appendChild(el('span', 'mono small', item[1] || '—'));
    box.appendChild(row);
  });
}
// Открытые порты в карточке (ступень 1): текущий список портов и история
// по сканам (какие порты были у устройства на каждом скане).
function renderDevicePorts(box, device, data) {
  clear(box);
  const current = device.open_ports || [];
  if (!current.length) {
    box.appendChild(el('div', 'small', t('device.no_ports')));
  } else {
    current.forEach((p) => {
      const row = el('div', 'dialog-row');
      row.appendChild(el('span', 'strong mono', String(p.port)));
      row.appendChild(el('span', 'small', p.service || ''));
      box.appendChild(row);
    });
  }
  const history = (data && data.history) || [];
  const withPorts = history.filter((h) => (h.ports || []).length);
  if (withPorts.length) {
    box.appendChild(el('div', 'small', t('device.ports_history')));
    withPorts.slice(0, 10).forEach((h) => {
      const row = el('div', 'dialog-row');
      row.appendChild(el('span', 'small',
        formatTime(h.started_at || h.finished_at)));
      row.appendChild(el('span', 'mono small',
        (h.ports || []).map((p) => p.port).join(', ')));
      box.appendChild(row);
    });
  }
}
// Метрика доступности в карточке (п. 2.2): сводка + полоса точек
// «один скан — одна точка» (зелёная — устройство в сети, красная — нет).
function renderDeviceAvailability(box, data) {
  clear(box);
  const av = data.availability || {};
  if (!av.scans_total) {
    box.appendChild(el('div', 'small', t('device.no_availability', { days: av.window_days || 30 })));
    return;
  }
  const summary = el('div', 'dialog-row');
  summary.appendChild(el('span', 'strong', t('device.availability_online', { pct: Number(av.online_pct).toFixed(1) })));
  summary.appendChild(el('span', 'small', t('device.availability_summary', {
    online: av.scans_online, total: av.scans_total, last: formatTime(av.last_online),
  })));
  box.appendChild(summary);
  const strip = el('div', 'avail-strip');
  (av.points || []).forEach((point) => {
    const dot = el('span', 'avail-dot ' + (point.online ? 'online' : 'offline'));
    dot.title = formatTime(point.at) + ' · ' + (point.ip || '—') + ' · ' + (point.status || '');
    strip.appendChild(dot);
  });
  box.appendChild(strip);
  if (av.points_truncated) {
    box.appendChild(el('div', 'small', t('device.availability_truncated', { count: (av.points || []).length })));
  }
}
function renderDeviceChanges(box, data) {
  clear(box);
  if (!data.appearances) {
    box.appendChild(el('div', 'small', t('device.never_scanned')));
    return;
  }
  if (data.appearances === 1) {
    box.appendChild(el('div', 'small', t('device.single_scan')));
    return;
  }
  if (!data.changes || !data.changes.length) {
    box.appendChild(el('div', 'small', t('device.no_changes')));
    return;
  }
  data.changes.forEach((change) => {
    box.appendChild(listRow(change.label + ': ', (change.old || '—') + ' → ' + (change.new || '—'), true));
  });
}
const CHANGE_FIELD_KEYS = {
  ip: 'field.ip',
  hostname: 'field.hostname',
  friendly_name: 'field.friendly_name',
  macs: 'field.macs',
  status: 'field.status',
  os: 'field.os',
  ports: 'field.ports',
};
function renderDeviceChangeLog(box, data) {
  clear(box);
  const rows = data.change_log || [];
  if (!rows.length) {
    box.appendChild(el('div', 'small', t('device.no_change_log')));
    return;
  }
  rows.forEach((row) => {
    const wrap = el('div', 'dialog-row');
    wrap.appendChild(el('span', 'small', formatTime(row.changed_at)));
    const label = CHANGE_FIELD_KEYS[row.field] ? t(CHANGE_FIELD_KEYS[row.field]) : row.field;
    const value = label + ': ' + (row.old_value || '—') + ' → ' + (row.new_value || '—');
    wrap.appendChild(el('span', 'mono', value));
    box.appendChild(wrap);
  });
  const total = data.change_total || rows.length;
  if (total > rows.length) {
    box.appendChild(el('div', 'small', t('device.change_log_truncated', {
      shown: rows.length, total: total, id: data.device.id,
    })));
  }
}
function renderDeviceHistory(box, data) {
  clear(box);
  const rows = (data.history || []).slice(0, 20);
  if (!rows.length) {
    box.appendChild(el('div', 'small', t('device.no_history')));
    return;
  }
  rows.forEach((row) => {
    const wrap = el('div', 'dialog-row');
    wrap.appendChild(el('span', '', formatTime(row.started_at || row.finished_at)));
    const right = el('span', 'mono', (row.ip || '—') + ' · ');
      right.appendChild(badge(row.status, 'device'));
    wrap.appendChild(right);
    box.appendChild(wrap);
  });
}
function renderDeviceEvents(box, data) {
  clear(box);
  const rows = data.events || [];
  if (!rows.length) {
    box.appendChild(el('div', 'small', t('device.no_events')));
    return;
  }
  rows.forEach((event) => {
    const wrap = el('div', 'dialog-row');
    const left = el('span', '', '');
    left.appendChild(eventBadge(event.event_type));
    left.appendChild(document.createTextNode(' ' + formatTime(event.created_at)));
    wrap.appendChild(left);
    wrap.appendChild(el('span', 'small', event.details || ''));
    box.appendChild(wrap);
  });
}

// --- Workflow событий (ack/resolve) ------------------------------------------
async function setEventState(eventId, newState) {
  try {
    await postJSON('/api/events/' + eventId + '/state', { state: newState });
    await loadTab('events');
  } catch (error) {
    showError(error.message || String(error));
  }
}

// --- Тема оформления (светлая/тёмная) ----------------------------------------
const THEME_STORAGE = 'ncheck_theme';

function getStoredTheme() {
  try {
    const value = localStorage.getItem(THEME_STORAGE);
    if (value === 'light' || value === 'dark') return value;
  } catch (_) {}
  return null;
}

function systemTheme() {
  try {
    if (window.matchMedia
        && window.matchMedia('(prefers-color-scheme: light)').matches) {
      return 'light';
    }
  } catch (_) {}
  return 'dark';
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  const btn = $('theme-btn');
  if (btn) {
    btn.textContent = theme === 'dark' ? t('theme.to_light') : t('theme.to_dark');
    btn.title = theme === 'dark' ? t('theme.hint_dark') : t('theme.hint_light');
    btn.setAttribute('aria-pressed', theme === 'light' ? 'true' : 'false');
  }
  // Графики перечитывают палитру из CSS-переменных.
  if (state.stats) renderStats(state.stats);
}

function toggleTheme() {
  const next = document.documentElement.getAttribute('data-theme') === 'light'
    ? 'dark' : 'light';
  try { localStorage.setItem(THEME_STORAGE, next); } catch (_) {}
  applyTheme(next);
}

// --- Вкладки и обработчики --------------------------------------------------
function switchTab(tabKey) {
  state.tab = tabKey;
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabKey);
  });
  ['devices', 'scans', 'events', 'changes', 'agents', 'notifications', 'reports', 'freeips', 'enrichment', 'stats', 'audit'].forEach((key) => {
    $('tab-' + key).classList.toggle('hidden', key !== tabKey);
  });
}

let deviceSearchTimer = null;
function onDeviceSearchInput() {
  clearTimeout(deviceSearchTimer);
  deviceSearchTimer = setTimeout(() => {
    state.devices.q = $('device-search').value.trim();
    state.devices.offset = 0;
    loadTab('devices');
  }, 300);
}

let changeDeviceTimer = null;
function onChangeDeviceInput() {
  clearTimeout(changeDeviceTimer);
  changeDeviceTimer = setTimeout(() => {
    state.changes.device = $('change-device').value.trim();
    state.changes.offset = 0;
    loadTab('changes');
  }, 300);
}

function bindControls() {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchTab(btn.dataset.tab);
      loadTab(state.tab);
    });
  });
  $('refresh-btn').addEventListener('click', () => loadAll(false));
  const themeButton = $('theme-btn');
  if (themeButton) themeButton.addEventListener('click', toggleTheme);
  const intervalSelect = $('refresh-interval');
  if (intervalSelect) {
    intervalSelect.value = String(getRefreshInterval());
    intervalSelect.addEventListener('change', () => {
      try {
        localStorage.setItem(REFRESH_STORAGE, intervalSelect.value);
      } catch (_) {}
      scheduleRefresh();
    });
  }
  // Пункт 4.8: форма входа по API-ключу (серверная сессия) и logout.
  const loginButton = $('login-btn');
  if (loginButton) loginButton.addEventListener('click', submitLogin);
  const loginInput = $('login-key-input');
  if (loginInput) {
    loginInput.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') submitLogin();
    });
  }
  const logoutButton = $('logout-btn');
  if (logoutButton) logoutButton.addEventListener('click', submitLogout);
  // Пункт 5.6: переключатель языка интерфейса (ru/en).
  const langButton = $('lang-btn');
  if (langButton) langButton.addEventListener('click', toggleLanguage);
  $('device-search').addEventListener('input', onDeviceSearchInput);
  $('device-status').addEventListener('change', () => {
    state.devices.status = $('device-status').value;
    state.devices.offset = 0;
    loadTab('devices');
  });
  $('device-sort').addEventListener('change', () => {
    state.devices.sort = $('device-sort').value;
    state.devices.offset = 0;
    loadTab('devices');
  });
  $('device-problem-btn').addEventListener('click', () => {
    state.devices.problem = !state.devices.problem;
    const btn = $('device-problem-btn');
    btn.textContent = state.devices.problem ? t('devices.problem_active') : t('devices.problem');
    btn.setAttribute('aria-pressed', state.devices.problem ? 'true' : 'false');
    state.devices.offset = 0;
    loadTab('devices');
  });
  $('device-ports-btn').addEventListener('click', () => {
    state.devices.hasPorts = !state.devices.hasPorts;
    const btn = $('device-ports-btn');
    btn.textContent = state.devices.hasPorts ? t('devices.with_ports_active') : t('devices.with_ports');
    btn.setAttribute('aria-pressed', state.devices.hasPorts ? 'true' : 'false');
    state.devices.offset = 0;
    loadTab('devices');
  });
  $('event-type').addEventListener('change', () => {
    state.events.type = $('event-type').value;
    state.events.offset = 0;
    loadTab('events');
  });
  $('event-state').addEventListener('change', () => {
    state.events.state = $('event-state').value;
    state.events.offset = 0;
    loadTab('events');
  });
  $('change-type').addEventListener('change', () => {
    state.changes.type = $('change-type').value;
    state.changes.offset = 0;
    loadTab('changes');
  });
  $('change-device').addEventListener('input', onChangeDeviceInput);
  $('change-from').addEventListener('change', () => {
    state.changes.from = $('change-from').value;
    state.changes.offset = 0;
    loadTab('changes');
  });
  $('change-to').addEventListener('change', () => {
    state.changes.to = $('change-to').value;
    state.changes.offset = 0;
    loadTab('changes');
  });
  $('device-group').addEventListener('change', () => {
    state.devices.group = $('device-group').value;
    loadTab('devices');
  });
  document.querySelectorAll('[data-export]').forEach((button) => {
    button.addEventListener('click', () => exportData(button.dataset.export, button.dataset.format));
  });
  document.querySelectorAll('[data-report-format]').forEach((button) => {
    button.addEventListener('click', () => downloadReport(button.dataset.reportFormat));
  });
  $('compare-btn').addEventListener('click', compareScans);
  document.querySelectorAll('[data-compare-export]').forEach((button) => {
    button.addEventListener('click', () => exportCompare(button.dataset.compareExport));
  });
  $('device-dialog-close').addEventListener('click', () => $('device-dialog').close());
  $('device-dialog').addEventListener('click', (event) => { if (event.target === $('device-dialog')) $('device-dialog').close(); });
  $('agent-status').addEventListener('change', () => {
    state.agents.status = $('agent-status').value;
    state.agents.offset = 0;
    loadTab('agents');
  });
  $('agent-search').addEventListener('input', renderAgents);
  $('agent-dialog-close').addEventListener('click', () => $('agent-dialog').close());
  $('agent-dialog').addEventListener('click', (event) => { if (event.target === $('agent-dialog')) $('agent-dialog').close(); });
}

// --- Интервал автообновления (направление развития дашборда) ------------------
const REFRESH_STORAGE = 'ncheck_refresh_interval_ms';
const REFRESH_OPTIONS = [0, 15000, 30000, 60000, 300000];
let refreshTimer = null;

function getRefreshInterval() {
  try {
    const raw = localStorage.getItem(REFRESH_STORAGE);
    if (raw !== null) {
      const value = Number(raw);
      if (Number.isFinite(value) && REFRESH_OPTIONS.includes(value)) return value;
    }
  } catch (_) {}
  return 30000;
}

function refreshIntervalLabel(ms) {
  if (!ms) return t('refresh.footer_off');
  if (ms >= 60000 && ms % 60000 === 0) {
    return t('refresh.footer_minutes', { count: ms / 60000 });
  }
  return t('refresh.footer_seconds', { count: Math.round(ms / 1000) });
}

function scheduleRefresh() {
  if (refreshTimer !== null) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
  if (STATIC_MODE) {
    $('footer-mode').textContent = t('refresh.footer_static');
    return;
  }
  const ms = getRefreshInterval();
  if (!ms) {
    $('footer-mode').textContent = refreshIntervalLabel(0);
    return;
  }
  refreshTimer = setInterval(() => loadAll(true), ms);
  $('footer-mode').textContent = refreshIntervalLabel(ms);
}

function initStaticMode() {
  // Пункт 4.8: в снимке нет ни формы входа, ни индикатора сессии.
  hideAuthControls();
  const auditTab = document.querySelector('[data-tab="audit"]');
  if (auditTab) auditTab.classList.add('hidden');
  const notifTab = document.querySelector('[data-tab="notifications"]');
  if (notifTab) notifTab.classList.add('hidden');
  const reportsTab = document.querySelector('[data-tab="reports"]');
  if (reportsTab) reportsTab.classList.add('hidden');
  const intervalSelect = $('refresh-interval');
  if (intervalSelect) intervalSelect.classList.add('hidden');
  document.querySelectorAll('.export-group').forEach((node) => node.classList.add('hidden'));
  const problemBtn = $('device-problem-btn');
  if (problemBtn) {
    problemBtn.disabled = true;
    problemBtn.title = t('devices.problem_static_title');
  }
  const note = $('static-note');
  note.textContent = t('static.note');
  note.classList.remove('hidden');
  $('footer-mode').textContent = t('refresh.footer_static');
  $('updated-at').textContent = t('static.snapshot');
}

bindControls();
// Пункт 5.6: язык из localStorage (по умолчанию ru) применяется до первой
// отрисовки; applyLanguageChrome перерисовывает статические подписи, кнопку
// языка, тему и интервал автообновления.
currentLang = getStoredLang();
applyLanguageChrome();
if (STATIC_MODE) initStaticMode();
applyTheme(getStoredTheme() || systemTheme());
if (STATIC_MODE) {
  loadAll(false);
} else {
  // Пункт 4.8: сначала состояние серверной сессии, затем данные.
  checkSession().then(() => loadAll(false), () => loadAll(false));
}
scheduleRefresh();