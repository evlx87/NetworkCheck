#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты клиент-администратора NetworkCheck (направление 6.4, MVP).

Безголовый контроллер :class:`ncheck.admin_gui.core.AdminController`
покрывается через заглушку ``FakeApi`` (интерфейс ``ApiClient``): без
сети, без БД и без Qt. Дополнительно проверяются: приоритеты разбора
подключения (:func:`resolve_connection`), компиляция GUI-модулей PySide6
(в CI зависимости нет — импорт не выполняется) и вежливый выход из
``main()`` при неустановленном PySide6.
"""

import py_compile
from pathlib import Path
from types import SimpleNamespace

import pytest

from ncheck.admin_gui import ui_qt
from ncheck.admin_gui.core import (ROLES, AdminController,
                                   _format_uptime, overview_cards,
                                   rows_for_table)
from ncheck.apiclient import ApiClientError

GUI_DIR = Path(__file__).resolve().parents[1] / "ncheck" / "admin_gui"
DEPLOY_DIR = (
    Path(__file__).resolve().parents[1] / "deploy" / "windows"
)


class FakeApi:
    """Заглушка ``ApiClient``: записывает вызовы, возвращает заготовки.

    ``errors`` — словарь «имя метода → исключение», которое нужно
    выбросить при вызове (проверка прокидывания ошибок сервера).
    """

    #: как у настоящего ApiClient: контроллер использует его в логах.
    base_url = "http://test-server:8080"

    def __init__(self):
        self.calls = []
        self.errors = {}
        self.responses = {
            "health": {"ok": True, "status": "ok", "version": "2.2.1"},
            "list_enrollments": {"ok": True, "enrollments": [
                {"request_id": "erq_1", "hostname": "host-a"},
            ]},
            "approve_enrollment": {"ok": True, "agent_id": "agt_9",
                                   "request_id": "erq_1",
                                   "hostname": "host-a"},
            "reject_enrollment": {"ok": True, "request_id": "erq_1"},
            "list_agents": {"ok": True, "items": [
                {"agent_id": "agt_9", "hostname": "host-a",
                 "status": "online"},
            ], "total": 1},
            "rotate_agent_token": {"ok": True, "agent_id": "agt_9",
                                   "token": "tok_new"},
            "revoke_agent": {"ok": True, "agent_id": "agt_9"},
            "list_settings": {"ok": True, "scope": "(глобально)",
                              "settings": [{"key": "report_interval_seconds",
                                            "value": "900"}],
                              "effective": {"report_interval_seconds": 900}},
            "set_setting": {"ok": True, "setting": {"key": "k", "value": "v"}},
            "unset_setting": {"ok": True, "key": "k"},
            "list_keys": {"ok": True, "keys": [
                {"id": 3, "role": "viewer", "label": "дашборд"},
            ]},
            "create_key": {"ok": True, "key": "raw_key_value", "role": "admin"},
            "revoke_key": {"ok": True, "key_id": 3},
            # Контракт как у сервера: /api/v1/agent-builds → items.
            "list_builds": {"ok": True, "items": [
                {"id": 7, "version": "2.2.1", "is_target": 1},
            ]},
            "promote_build": {"ok": True, "build_id": 7},
            "delete_build": {"ok": True, "deleted": True},
            "upload_build": {"ok": True, "build": {
                "id": 8, "version": "2.2.2", "sha256": "ab" * 32,
                "size_bytes": 123}},
            "trigger_agent_update": {"ok": True, "agent_id": "agt_9",
                                    "setting": {"key": "force_update",
                                                "value": "true"}},
            "list_events": {"ok": True, "items": [
                {"id": 1, "event_type": "IP_CONFLICT",
                 "ack_state": "open"},
            ], "total": 1},
            "list_scans": {"ok": True, "items": [
                {"id": 4, "started_at": "2026-12-30T09:00:00+00:00",
                 "subnet": "192.168.1.0/24"},
            ], "total": 1},
            "download_report": (b"REPORT", "report-scan-4.json"),
            # План 5.4: сводка дашборда (контракт /api/overview).
            "overview": {
                "time": "2026-12-31T00:00:00+00:00", "version": "2.3.1",
                "devices": {"total": 10, "online": 7, "offline": 2,
                            "conflict": 1},
                "agents": {"total": 3, "online": 2, "offline": 1,
                           "pending": 0},
                "scans": {
                    "total": 42,
                    "last": {"started_at": "2026-12-30T09:00:00+00:00",
                             "subnet": "192.168.1.0/24",
                             "online_count": 7, "total_hosts": 254},
                },
                "api_keys": {"expiring_soon": 1, "warn_days": 14},
            },
            "health_stats": {"uptime_seconds": 90061.0},
        }

    def _record(self, name, *args, **kwargs):
        self.calls.append((name, args, kwargs))
        if name in self.errors:
            raise self.errors[name]
        return self.responses[name]

    # интерфейсные методы ApiClient (только те, что использует контроллер)
    def health(self):
        return self._record("health")

    def list_agents(self, status=None, limit=None, offset=None, **params):
        return self._record("list_agents", status=status)

    def list_builds(self):
        return self._record("list_builds")

    def list_enrollments(self):
        return self._record("list_enrollments")

    def approve_enrollment(self, request_id, label=""):
        return self._record("approve_enrollment", request_id, label=label)

    def reject_enrollment(self, request_id):
        return self._record("reject_enrollment", request_id)

    def rotate_agent_token(self, agent_id):
        return self._record("rotate_agent_token", agent_id)

    def revoke_agent(self, agent_id):
        return self._record("revoke_agent", agent_id)

    def list_settings(self, agent=None):
        return self._record("list_settings", agent=agent)

    def set_setting(self, key, value, agent=None):
        return self._record("set_setting", key, value, agent=agent)

    def unset_setting(self, key, agent=None):
        return self._record("unset_setting", key, agent=agent)

    def list_keys(self):
        return self._record("list_keys")

    def create_key(self, role, label="", ttl_days=None):
        return self._record("create_key", role, label, ttl_days=ttl_days)

    def revoke_key(self, key_id):
        return self._record("revoke_key", key_id)

    def promote_build(self, build_id):
        return self._record("promote_build", build_id)

    def delete_build(self, build_id):
        return self._record("delete_build", build_id)

    def upload_build(self, source_path, version, notes="",
                      promote=False):
        return self._record("upload_build", source_path, version,
                            notes=notes, promote=promote)

    def trigger_agent_update(self, agent_id):
        return self._record("trigger_agent_update", agent_id)

    def list_events(self, event_type=None, state=None, limit=None,
                    offset=None):
        return self._record("list_events", event_type=event_type,
                            state=state, limit=limit, offset=offset)

    def list_scans(self, limit=None, offset=None):
        return self._record("list_scans", limit=limit, offset=offset)

    def download_report(self, scan_id, fmt="xlsx"):
        return self._record("download_report", scan_id, fmt=fmt)

    def overview(self):
        return self._record("overview")

    def health_stats(self):
        return self._record("health_stats")


@pytest.fixture
def ctrl():
    api = FakeApi()
    return AdminController(api), api


# --- подключение ---------------------------------------------------------------

def test_check_connection_returns_health(ctrl):
    controller, api = ctrl
    payload = controller.check_connection()
    assert payload["status"] == "ok"
    assert api.calls[0][0] == "health"


def test_connection_error_propagates(ctrl):
    controller, api = ctrl
    api.errors["health"] = ApiClientError("Сервер недоступен")
    with pytest.raises(ApiClientError):
        controller.check_connection()


# --- заявки на регистрацию ------------------------------------------------------

def test_pending_enrollments_lists_rows(ctrl):
    controller, _ = ctrl
    rows = controller.pending_enrollments()
    assert [row["request_id"] for row in rows] == ["erq_1"]


def test_approve_strips_label_and_passes_id(ctrl):
    controller, api = ctrl
    result = controller.approve_enrollment(" erq_1 ", label="  PC-1  ")
    assert result["agent_id"] == "agt_9"
    _, args, kwargs = api.calls[-1]
    assert args == ("erq_1",)
    assert kwargs["label"] == "PC-1"


def test_approve_rejects_empty_id(ctrl):
    controller, _ = ctrl
    with pytest.raises(ValueError):
        controller.approve_enrollment("   ")


def test_reject_passes_id(ctrl):
    controller, api = ctrl
    controller.reject_enrollment("erq_1")
    assert api.calls[-1][1] == ("erq_1",)


# --- агенты -----------------------------------------------------------------------

def test_agents_reads_items_payload(ctrl):
    controller, api = ctrl
    agents = controller.agents(status="online")
    assert agents[0]["agent_id"] == "agt_9"
    assert api.calls[-1][2]["status"] == "online"


def test_rotate_and_revoke_validate_ids(ctrl):
    controller, api = ctrl
    assert controller.rotate_token(" agt_9 ")["token"] == "tok_new"
    assert controller.revoke_agent("agt_9")["agent_id"] == "agt_9"
    with pytest.raises(ValueError):
        controller.rotate_token("")
    with pytest.raises(ValueError):
        controller.revoke_agent(None)


# --- настройки области --------------------------------------------------------------

def test_settings_scope_global_and_agent(ctrl):
    controller, api = ctrl
    controller.settings()
    assert api.calls[-1][2]["agent"] is None
    controller.settings(agent=" agt_9 ")
    assert api.calls[-1][2]["agent"] == "agt_9"


def test_save_setting_requires_key(ctrl):
    controller, api = ctrl
    controller.save_setting("report_interval_seconds", 300, agent="agt_9")
    _, args, kwargs = api.calls[-1]
    assert args == ("report_interval_seconds", 300)
    assert kwargs["agent"] == "agt_9"
    with pytest.raises(ValueError):
        controller.save_setting(" ", "x")


def test_clear_setting_passes_scope(ctrl):
    controller, api = ctrl
    controller.clear_setting("report_interval_seconds", agent="agt_9")
    _, args, kwargs = api.calls[-1]
    assert args == ("report_interval_seconds",)
    assert kwargs["agent"] == "agt_9"


# --- API-ключи -------------------------------------------------------------------------

def test_issue_key_normalizes_role_and_ttl(ctrl):
    controller, api = ctrl
    result = controller.issue_key(" ADMIN ", label=" ключ ", ttl_days=" 30 ")
    assert result["key"] == "raw_key_value"
    _, args, kwargs = api.calls[-1]
    assert args == ("admin", "ключ")
    assert kwargs["ttl_days"] == 30


def test_issue_key_rejects_unknown_role(ctrl):
    controller, _ = ctrl
    with pytest.raises(ValueError):
        controller.issue_key("superuser")
    assert ROLES == ("admin", "viewer")


def test_issue_key_ttl_none_when_blank(ctrl):
    controller, api = ctrl
    controller.issue_key("viewer", ttl_days="")
    assert api.calls[-1][2]["ttl_days"] is None


def test_revoke_key_requires_positive_int(ctrl):
    controller, api = ctrl
    controller.revoke_key(" 3 ")
    assert api.calls[-1][1] == (3,)
    for bad in ("abc", 0, -5, None):
        with pytest.raises(ValueError):
            controller.revoke_key(bad)


# --- сборки ------------------------------------------------------------------------------

def test_builds_promote_delete(ctrl):
    controller, api = ctrl
    assert controller.builds()[0]["id"] == 7
    controller.promote_build("7")
    assert api.calls[-1][1] == (7,)
    controller.delete_build(7)
    assert api.calls[-1] == ("delete_build", (7,), {})
    with pytest.raises(ValueError):
        controller.promote_build("нет")


# --- фаза 2: триггер, загрузка сборок, отчёты/события/сканы -------------------------

def test_builds_reads_items_payload(ctrl):
    # Контракт сервера: /api/v1/agent-builds возвращает items.
    controller, _ = ctrl
    builds = controller.builds()
    assert builds[0]["id"] == 7
    assert builds[0]["version"] == "2.2.1"


def test_trigger_agent_update_validates(ctrl):
    controller, api = ctrl
    result = controller.trigger_agent_update(" agt_9 ")
    assert result["ok"] is True
    assert api.calls[-1][1] == ("agt_9",)
    with pytest.raises(ValueError):
        controller.trigger_agent_update("")


def test_upload_build_requires_file_and_version(ctrl, tmp_path):
    controller, api = ctrl
    with pytest.raises(ValueError):
        controller.upload_build("", "2.2.2")
    with pytest.raises(ValueError):
        controller.upload_build(str(tmp_path / "missing.zip"), "2.2.2")
    archive = tmp_path / "build.zip"
    archive.write_bytes(b"PK\x03\x04fake")
    with pytest.raises(ValueError):
        controller.upload_build(str(archive), "   ")
    result = controller.upload_build(str(archive), " 2.2.2 ",
                                     notes=" n ", promote=True)
    assert result["build"]["version"] == "2.2.2"
    _, args, kwargs = api.calls[-1]
    assert args == (str(archive), "2.2.2")
    assert kwargs["notes"] == "n"
    assert kwargs["promote"] is True


def test_events_and_scans_lists(ctrl):
    controller, api = ctrl
    events = controller.events(event_type=" IP_CONFLICT ", limit=10)
    assert events[0]["event_type"] == "IP_CONFLICT"
    sent = {k: v for k, v in api.calls[-1][2].items() if v is not None}
    assert sent == {"event_type": "IP_CONFLICT", "limit": 10}
    scans = controller.scans(limit=5)
    assert scans[0]["id"] == 4
    sent = {k: v for k, v in api.calls[-1][2].items() if v is not None}
    assert sent == {"limit": 5}


def test_download_report_validates(ctrl):
    controller, api = ctrl
    with pytest.raises(ValueError):
        controller.download_report("abc")
    with pytest.raises(ValueError):
        controller.download_report(4, fmt="exe")
    data, filename = controller.download_report(4, fmt=" JSON ")
    assert data == b"REPORT"
    assert filename == "report-scan-4.json"
    assert api.calls[-1][2] == {"fmt": "json"}


# --- форматирование для таблиц ------------------------------------------------------------

def test_rows_for_table_dict_payload_and_callables():
    payload = {"items": [
        {"id": 1, "name": None},
    ]}
    headers, rows = rows_for_table(
        payload,
        ["№", "Имя"],
        ["id", ("Имя", lambda row: row["name"] or "—")],
    )
    assert headers == ["№", "Имя"]
    assert rows == [["1", "—"]]


def test_rows_for_table_prefers_known_collections():
    payload = {"enrollments": [{"request_id": "r1"}]}
    _, rows = rows_for_table(payload, ["Заявка"], ["request_id"])
    assert rows == [["r1"]]


def test_rows_for_table_plain_list_and_missing_keys():
    _, rows = rows_for_table([{"a": 1}, {}], ["A"], ["a"])
    assert rows == [["1"], [""]]


# --- оболочка Qt: компиляция и вежливый выход ------------------------------------------

@pytest.mark.parametrize("filename", ["__init__.py", "core.py", "ui_qt.py",
                                      "qt_app.py"])
def test_gui_modules_compile(filename):
    py_compile.compile(str(GUI_DIR / filename), doraise=True)


def test_qt_app_imports_qsettings_from_qtcore():
    # Регрессия релиза 2.3.0: QSettings импортировали из QtWidgets, а в
    # PySide6 он живёт в QtCore — упакованный exe падал на импорте
    # (CI не ставит PySide6, py_compile это не ловит). Проверяем статически.
    import ast

    tree = ast.parse((GUI_DIR / "qt_app.py").read_text(encoding="utf-8"))
    imported = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            if node.module.startswith("PySide6."):
                for alias in node.names:
                    imported[alias.name] = node.module
    assert imported.get("QSettings") == "PySide6.QtCore"
    assert imported.get("QTimer") == "PySide6.QtCore"
    # Ничего из QtCore не должно затесаться в импортах QtWidgets.
    qtcore_only = {"QSettings", "QTimer", "QObject", "QSize", "QPoint"}
    qtwidgets_names = {
        name for name, mod in imported.items() if mod == "PySide6.QtWidgets"
    }
    assert not (qtcore_only & qtwidgets_names)


def test_resolve_connection_priority_and_blanks(monkeypatch):
    monkeypatch.setenv("NCHECK_SERVER_URL", "http://env-host:8080")
    monkeypatch.setenv("NCHECK_ADMIN_KEY", "env_key")
    args = ui_qt.build_parser().parse_args(["--url", " http://arg "])
    url, key = ui_qt.resolve_connection(args)
    assert url == "http://arg"
    assert key == "env_key"

    monkeypatch.delenv("NCHECK_ADMIN_KEY")
    args = ui_qt.build_parser().parse_args([])
    url, key = ui_qt.resolve_connection(args)
    assert url == "http://env-host:8080"
    assert key is None

    args = ui_qt.build_parser().parse_args(["--key", "  "])
    _, key = ui_qt.resolve_connection(args)
    assert key is None


def test_package_import_does_not_require_pyside6():
    # Пакет admin_gui импортируется выше в этом файле: если бы где-то
    # требовался PySide6 на верхнем уровне, тесты уже упали бы на импорте.
    import ncheck.admin_gui as pkg

    assert hasattr(pkg, "AdminController")
    assert SimpleNamespace(url="").url == ""


def test_main_version_exits_zero(capsys):
    with pytest.raises(SystemExit) as excinfo:
        ui_qt.main(["--version"])
    assert excinfo.value.code == 0
    from ncheck import __version__

    assert __version__ in capsys.readouterr().out


@pytest.mark.parametrize(
    "filename",
    ["build_admin_gui.py", "admin_gui_entry.py"],
)
def test_deploy_scripts_compile(filename):
    # Синтаксис скриптов Windows-сборки проверяется в CI (сами exe
    # собираются только в release-workflow на windows-ранере).
    py_compile.compile(str(DEPLOY_DIR / filename), doraise=True)


def test_installer_template_placeholders():
    text = (
        DEPLOY_DIR / "installer" / "networkcheck-admin-gui.iss"
    ).read_text(encoding="utf-8")
    assert "@@VERSION@@" in text
    assert r'#define AdminGuiDir "..\admin-gui-dist\ncheck-admin-gui"' in text


def test_main_without_pyside6_prints_install_hint(capsys, monkeypatch):
    try:
        import PySide6  # noqa: F401
    except ImportError:
        pass
    else:
        pytest.skip("PySide6 установлен в окружении — ветка недоступна")
    monkeypatch.delenv("NCHECK_SERVER_URL", raising=False)
    monkeypatch.delenv("NCHECK_ADMIN_KEY", raising=False)
    code = ui_qt.main([])
    assert code == 2
    assert "PySide6" in capsys.readouterr().err


# --- сводный дашборд «Обзор» (план развития 5.4) ------------------------------

def test_overview_returns_server_payload(ctrl):
    controller, api = ctrl
    payload = controller.overview()
    assert payload["version"] == "2.3.1"
    assert payload["agents"]["total"] == 3
    assert api.calls[0][0] == "overview"


def test_overview_rejects_non_dict_payload(ctrl):
    controller, api = ctrl
    api.responses["overview"] = ["не", "словарь"]
    with pytest.raises(ValueError):
        controller.overview()


def test_health_stats_returns_payload(ctrl):
    controller, api = ctrl
    payload = controller.health_stats()
    assert payload["uptime_seconds"] == 90061.0
    assert api.calls[0][0] == "health_stats"


def test_overview_error_propagates(ctrl):
    controller, api = ctrl
    api.errors["overview"] = ApiClientError("Сервер недоступен")
    with pytest.raises(ApiClientError):
        controller.overview()


def test_overview_cards_full_payload(ctrl):
    controller, _ = ctrl
    cards = overview_cards(controller.overview(),
                           health_stats=controller.health_stats(),
                           builds=controller.builds())
    by_key = {card["key"]: card for card in cards}
    assert len(cards) == 6
    assert by_key["agents"]["value"] == 3
    assert "ожидают регистрации 0" in by_key["agents"]["detail"]
    assert by_key["agents"]["tab"] == "agents"
    assert by_key["devices"]["value"] == 10
    assert by_key["devices"]["tab"] is None
    assert by_key["scans"]["value"] == 42
    assert "192.168.1.0/24" in by_key["scans"]["detail"]
    assert by_key["scans"]["tab"] == "reports"
    assert by_key["keys"]["value"] == 1
    assert "14" in by_key["keys"]["detail"]
    assert by_key["keys"]["tab"] == "keys"
    assert by_key["build"]["value"] == "2.2.1"  # целевая сборка FakeApi
    assert by_key["server"]["value"] == "2.3.1"
    assert "1 дн 1 час" in by_key["server"]["detail"]  # 90061 секунд


def test_overview_cards_empty_payload_tolerated():
    cards = overview_cards({})
    by_key = {card["key"]: card for card in cards}
    assert len(cards) == 6
    assert by_key["agents"]["value"] == "—"
    assert by_key["scans"]["detail"] == "сканов ещё не было"
    assert by_key["keys"]["detail"] == "скоро истекающих нет"
    assert by_key["build"]["value"] == "—"
    assert by_key["build"]["detail"] == "целевая сборка не назначена"
    assert by_key["server"]["detail"] == "аптайм: —"


def test_overview_cards_no_target_build():
    cards = overview_cards({"version": "1.0"},
                           builds=[{"version": "1.0", "is_target": 0}])
    by_key = {card["key"]: card for card in cards}
    assert by_key["build"]["value"] == "—"
    assert by_key["build"]["detail"] == "целевая сборка не назначена"


def test_format_uptime_edge_cases():
    assert _format_uptime(None) == "—"
    assert _format_uptime(0) == "—"
    assert _format_uptime("битое") == "—"
    assert _format_uptime(45) == "45 сек"
    assert _format_uptime(3600) == "1 час"
    assert _format_uptime(90061) == "1 дн 1 час 1 мин"
