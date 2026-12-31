# -*- coding: utf-8 -*-
"""Тесты распределённого сканирования агентами (пункт 5.1 плана).

Контур: назначения сегментов (store.scan_assignments), выдача задач
агенту (GET /api/v1/agents/scan-tasks), приём результатов сканов
(POST /api/v1/agents/scan-results), история/статусы через
GET /api/scan-dispatch и CLI ``ncheck-server scan-dispatch``, а также
сторона агента (ncheck/agent/dispatch.py). Реальные сканы не
запускаются: скан подменяется инъекциями scan_func/get/post.
"""

import json

import pytest
import requests

from ncheck import settings
from ncheck.agent import client as agent_client
from ncheck.agent import dispatch as agent_dispatch
from ncheck.server import cli as server_cli
from ncheck.server import store
from ncheck.server.app import create_app


NOW_ISO = "2026-01-01T00:00:00+00:00"
MIDDLE_ISO = "2026-01-01T00:30:00+00:00"
LATER_ISO = "2026-01-01T02:00:00+00:00"
SUBNET = "10.99.0.0/24"


# ---------- Фейковый HTTP-ответ ----------
class _Resp:
    def __init__(self, status=200, payload=None, bad_json=False, text=""):
        self.status_code = status
        self._payload = payload
        self.text = text
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("ответ не JSON")
        return self._payload


def _state():
    return {
        "server_url": "https://srv.local",
        "agent_id": "AG-1",
        "agent_token": "TOKEN",
    }


@pytest.fixture
def conn(tmp_db_path):
    """Соединение с временной БД (серверная схема создана init)."""
    store.init_server_db(tmp_db_path)
    connection = store.get_server_connection(tmp_db_path)
    yield connection
    connection.close()


def _approved_agent(conn, request_id="rid-dispatch", hostname="pc-scan"):
    """Заявка + одобрение; возвращает (agent_id, токен).

    Токен заявки выдаётся сервером ровно один раз (первый опрос
    состояния), поэтому забираем его здесь же.
    """
    store.create_enroll_request(conn, request_id, hostname=hostname,
                                os_info="Linux")
    store.approve_enroll_request(conn, request_id, actor="test")
    state = store.get_enroll_request(conn, request_id)
    assert state["status"] == "approved"
    return state["agent_id"], state["agent_token"]


def _agent_row(conn, agent_id):
    return conn.execute(
        "SELECT * FROM agents WHERE agent_id = ?", (agent_id,)
    ).fetchone()


def _assignment_payload(assignment_id, **extra):
    payload = {
        "assignment_id": assignment_id,
        "subnet": SUBNET,
        "collected_at": NOW_ISO,
        "ports_scanned": False,
        "devices": [
            {
                "ip": "10.99.0.5",
                "macs": ["aa:bb:cc:dd:ee:ff"],
                "status": "occupied",
                "hostname": "test-host",
                "last_seen": NOW_ISO,
            },
        ],
    }
    payload.update(extra)
    return payload


# ---------- store: назначения ----------
class TestAssignmentsStore:
    def test_migration_v10_creates_table_and_column(self, conn):
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM sqlite_master"
            " WHERE type = 'table' AND name = 'scan_assignments'"
        ).fetchone()
        assert row["n"] == 1
        columns = {
            r["name"]
            for r in conn.execute("PRAGMA table_info(scan_runs)")
        }
        assert "source_agent_id" in columns
        assert store.SERVER_SCHEMA_VERSION >= 10

    def test_assign_and_list(self, conn):
        agent_id, _ = _approved_agent(conn)
        assignment = store.create_scan_assignment(
            conn, " 10.99.0.0/24 ", agent_id, actor="tester",
            note="сегмент за NAT",
        )
        assert assignment["subnet"] == SUBNET
        assert assignment["status"] == "assigned"
        assert assignment["agent_id"] == agent_id
        assert assignment["note"] == "сегмент за NAT"
        items, total = store.list_scan_assignments(conn)
        assert total == 1
        assert items[0]["id"] == assignment["id"]

    def test_bad_cidr_rejected(self, conn):
        agent_id, _ = _approved_agent(conn)
        with pytest.raises(store.DispatchError):
            store.create_scan_assignment(conn, "не-сеть", agent_id)

    def test_unknown_agent(self, conn):
        with pytest.raises(store.DispatchNotFound):
            store.create_scan_assignment(conn, SUBNET, "AG-нет")

    def test_revoked_agent_rejected(self, conn):
        agent_id, _ = _approved_agent(conn, request_id="rid-revoked")
        store.revoke_agent(conn, agent_id)
        with pytest.raises(store.DispatchConflict):
            store.create_scan_assignment(conn, SUBNET, agent_id)

    def test_double_assign_same_subnet_rejected(self, conn):
        first, _ = _approved_agent(conn, request_id="rid-first")
        second, _ = _approved_agent(conn, request_id="rid-second")
        store.create_scan_assignment(conn, SUBNET, first)
        with pytest.raises(store.DispatchConflict):
            store.create_scan_assignment(conn, SUBNET, second)
        # После отзыва сегмент можно назначить другому агенту.
        store.revoke_scan_assignment(conn, 1)
        assignment = store.create_scan_assignment(conn, SUBNET, second)
        assert assignment["agent_id"] == second

    def test_list_filters(self, conn):
        agent_id, _ = _approved_agent(conn)
        store.create_scan_assignment(conn, "10.99.0.0/24", agent_id)
        store.create_scan_assignment(conn, "10.98.0.0/24", agent_id)
        items, total = store.list_scan_assignments(
            conn, subnet="10.98.0.0/24")
        assert total == 1 and items[0]["subnet"] == "10.98.0.0/24"
        items, total = store.list_scan_assignments(conn, status="assigned")
        assert total == 2
        with pytest.raises(ValueError):
            store.list_scan_assignments(conn, status="мусор")

    def test_revoke(self, conn):
        agent_id, _ = _approved_agent(conn)
        store.create_scan_assignment(conn, SUBNET, agent_id)
        revoked = store.revoke_scan_assignment(conn, 1)
        assert revoked["status"] == "revoked"
        assert revoked["completed_at"]
        with pytest.raises(store.DispatchNotFound):
            store.revoke_scan_assignment(conn, 999)
        with pytest.raises(store.DispatchConflict):
            store.revoke_scan_assignment(conn, 1)

    def test_pagination(self, conn):
        agent_id, _ = _approved_agent(conn)
        for i in range(3):
            store.create_scan_assignment(
                conn, f"10.{90 + i}.0.0/24", agent_id)
        items, total = store.list_scan_assignments(conn, limit=2, offset=0)
        assert total == 3 and len(items) == 2
        items, _ = store.list_scan_assignments(conn, limit=2, offset=2)
        assert len(items) == 1


# ---------- store: задачи и результаты сканов ----------
class TestScanTasksStore:
    def test_fetch_claims_and_returns(self, conn):
        agent_id, _ = _approved_agent(conn)
        store.create_scan_assignment(conn, SUBNET, agent_id)
        tasks = store.fetch_scan_tasks(conn, agent_id, now=NOW_ISO)
        assert len(tasks) == 1
        assert tasks[0]["subnet"] == SUBNET
        assert tasks[0]["claimed_at"] == NOW_ISO
        row = conn.execute(
            "SELECT claimed_at FROM scan_assignments WHERE id = 1"
        ).fetchone()
        assert row["claimed_at"] == NOW_ISO

    def test_second_fetch_does_not_return_claimed(self, conn):
        agent_id, _ = _approved_agent(conn)
        store.create_scan_assignment(conn, SUBNET, agent_id)
        store.fetch_scan_tasks(conn, agent_id, now=NOW_ISO)
        tasks = store.fetch_scan_tasks(conn, agent_id, now=MIDDLE_ISO)
        assert tasks == []

    def test_expired_claim_returns_to_queue(self, conn):
        agent_id, _ = _approved_agent(conn)
        store.create_scan_assignment(conn, SUBNET, agent_id)
        store.fetch_scan_tasks(conn, agent_id, now=NOW_ISO)
        # Через 30 минут заявка ещё жива при ttl = 3600 с...
        tasks = store.fetch_scan_tasks(
            conn, agent_id, claim_ttl_seconds=3600, now=MIDDLE_ISO)
        assert tasks == []
        # ...но при малом ttl возвращается в очередь.
        tasks = store.fetch_scan_tasks(
            conn, agent_id, claim_ttl_seconds=60, now=LATER_ISO)
        assert len(tasks) == 1

    def test_fetch_other_agents_tasks_not_returned(self, conn):
        first, _ = _approved_agent(conn, request_id="rid-a")
        second, _ = _approved_agent(conn, request_id="rid-b")
        store.create_scan_assignment(conn, SUBNET, first)
        assert store.fetch_scan_tasks(conn, second) == []
        with pytest.raises(store.DispatchNotFound):
            store.fetch_scan_tasks(conn, "AG-нет")

    def test_record_result_writes_snapshot(self, conn, tmp_db_path):
        agent_id, _ = _approved_agent(conn)
        store.create_scan_assignment(conn, SUBNET, agent_id)
        result = store.record_agent_scan_result(
            conn, _agent_row(conn, agent_id), _assignment_payload(1),
            db_path=tmp_db_path, now=NOW_ISO,
        )
        assert result["accepted"] is True
        assert result["status"] == "completed"
        run = conn.execute(
            "SELECT * FROM scan_runs WHERE id = ?", (result["run_id"],)
        ).fetchone()
        assert run["mode"] == "agent_scan"
        assert run["subnet"] == SUBNET
        assert run["source_agent_id"] == agent_id
        assert run["online_count"] == 1
        dev_count = conn.execute(
            "SELECT COUNT(*) AS n FROM scan_devices WHERE run_id = ?",
            (result["run_id"],),
        ).fetchone()["n"]
        assert dev_count == 1
        device = conn.execute(
            "SELECT * FROM devices WHERE current_ip = '10.99.0.5'"
        ).fetchone()
        assert device is not None
        assignment = store.get_scan_assignment(conn, 1)
        assert assignment["status"] == "completed"
        assert assignment["completed_at"] == NOW_ISO

    def test_duplicate_result_rejected(self, conn, tmp_db_path):
        agent_id, _ = _approved_agent(conn)
        store.create_scan_assignment(conn, SUBNET, agent_id)
        agent_row = _agent_row(conn, agent_id)
        store.record_agent_scan_result(
            conn, agent_row, _assignment_payload(1),
            db_path=tmp_db_path, now=NOW_ISO,
        )
        with pytest.raises(store.DispatchConflict):
            store.record_agent_scan_result(
                conn, agent_row, _assignment_payload(1),
                db_path=tmp_db_path, now=LATER_ISO,
            )

    def test_result_from_another_agent_rejected(self, conn, tmp_db_path):
        first, _ = _approved_agent(conn, request_id="rid-x")
        second, _ = _approved_agent(conn, request_id="rid-y")
        store.create_scan_assignment(conn, SUBNET, first)
        with pytest.raises(store.DispatchConflict):
            store.record_agent_scan_result(
                conn, _agent_row(conn, second), _assignment_payload(1),
                db_path=tmp_db_path,
            )

    def test_result_unknown_assignment(self, conn, tmp_db_path):
        agent_id, _ = _approved_agent(conn)
        with pytest.raises(store.DispatchNotFound):
            store.record_agent_scan_result(
                conn, _agent_row(conn, agent_id), _assignment_payload(999),
                db_path=tmp_db_path,
            )

    def test_result_failed_report(self, conn, tmp_db_path):
        agent_id, _ = _approved_agent(conn)
        store.create_scan_assignment(conn, SUBNET, agent_id)
        result = store.record_agent_scan_result(
            conn, _agent_row(conn, agent_id),
            {"assignment_id": 1, "status": "failed", "error": "нет ARP"},
            db_path=tmp_db_path, now=NOW_ISO,
        )
        assert result["status"] == "failed"
        assignment = store.get_scan_assignment(conn, 1)
        assert assignment["status"] == "failed"
        assert "ARP" in assignment["note"]

    @pytest.mark.parametrize("payload", [
        {"assignment_id": "не-целое"},
        {"assignment_id": 1, "devices": "не-массив"},
        {"assignment_id": 1, "devices": [{"ip": "битый-ip"}]},
        {"assignment_id": 1, "devices": ["не-объект"]},
    ])
    def test_bad_payloads(self, conn, tmp_db_path, payload):
        agent_id, _ = _approved_agent(conn)
        store.create_scan_assignment(conn, SUBNET, agent_id)
        with pytest.raises(store.DispatchError):
            store.record_agent_scan_result(
                conn, _agent_row(conn, agent_id), payload,
                db_path=tmp_db_path)

    def test_subnet_mismatch_rejected(self, conn, tmp_db_path):
        agent_id, _ = _approved_agent(conn)
        store.create_scan_assignment(conn, SUBNET, agent_id)
        with pytest.raises(store.DispatchError):
            store.record_agent_scan_result(
                conn, _agent_row(conn, agent_id),
                _assignment_payload(1, subnet="10.77.0.0/24"),
                db_path=tmp_db_path,
            )

    def test_bad_payload_not_dict(self, conn, tmp_db_path):
        agent_id, _ = _approved_agent(conn)
        with pytest.raises(store.DispatchError):
            store.record_agent_scan_result(
                conn, _agent_row(conn, agent_id), "не-словарь",
                db_path=tmp_db_path)# ---------- API ----------
class TestScanDispatchApi:
    def test_assign_list_revoke_flow(self, api_client, viewer_client,
                                     tmp_db_path):
        connection = store.get_server_connection(tmp_db_path)
        try:
            agent_id, _ = _approved_agent(connection, request_id="rid-api")
        finally:
            connection.close()

        resp = api_client.post("/api/admin/v1/scan-dispatch/assignments",
                               json={"subnet": SUBNET, "agent_id": agent_id,
                                     "note": "тест"})
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["ok"] is True
        assert body["assignment"]["subnet"] == SUBNET

        # Дубль активного сегмента — 409.
        resp = api_client.post("/api/admin/v1/scan-dispatch/assignments",
                               json={"subnet": SUBNET,
                                     "agent_id": agent_id})
        assert resp.status_code == 409

        # Некорректный CIDR — 400; неизвестный агент — 404;
        # пустое тело — 400.
        resp = api_client.post("/api/admin/v1/scan-dispatch/assignments",
                               json={"subnet": "мусор",
                                     "agent_id": agent_id})
        assert resp.status_code == 400
        resp = api_client.post("/api/admin/v1/scan-dispatch/assignments",
                               json={"subnet": SUBNET,
                                     "agent_id": "AG-нет"})
        assert resp.status_code == 404
        resp = api_client.post("/api/admin/v1/scan-dispatch/assignments",
                               json={})
        assert resp.status_code == 400

        # Статусы доступны viewer (контракт {items,total,limit,offset}).
        resp = viewer_client.get("/api/scan-dispatch")
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["enabled"] is False
        assert body["total"] == 1
        assert body["items"][0]["subnet"] == SUBNET
        assert {"limit", "offset"} <= set(body)

        # Фильтр по недопустимому статусу — 400.
        resp = viewer_client.get("/api/scan-dispatch?status=nothing")
        assert resp.status_code == 400

        # Роль viewer не может назначать.
        resp = viewer_client.post(
            "/api/admin/v1/scan-dispatch/assignments",
            json={"subnet": "10.97.0.0/24", "agent_id": agent_id})
        assert resp.status_code == 403

        # Отзыв.
        resp = api_client.post(
            "/api/admin/v1/scan-dispatch/assignments/1/revoke")
        assert resp.status_code == 200
        assert resp.get_json()["assignment"]["status"] == "revoked"
        resp = api_client.post(
            "/api/admin/v1/scan-dispatch/assignments/1/revoke")
        assert resp.status_code == 409
        resp = api_client.post(
            "/api/admin/v1/scan-dispatch/assignments/999/revoke")
        assert resp.status_code == 404

    def test_anonymous_rejected(self, anon_client):
        resp = anon_client.get("/api/scan-dispatch")
        assert resp.status_code == 401
        resp = anon_client.post("/api/admin/v1/scan-dispatch/assignments",
                                json={})
        assert resp.status_code == 401

    def _agent_app(self, tmp_db_path, **kwargs):
        app = create_app(
            db_path=tmp_db_path,
            auth_required=False,
            rate_limit_enabled=False,
            **kwargs,
        )
        app.config.update(TESTING=True)
        return app

    def test_agent_tasks_disabled_by_default(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        connection = store.get_server_connection(tmp_db_path)
        try:
            agent_id, token = _approved_agent(
                connection, request_id="rid-off")
            store.create_scan_assignment(connection, SUBNET, agent_id)
        finally:
            connection.close()
        app = self._agent_app(tmp_db_path)
        client = app.test_client()
        resp = client.get(
            "/api/v1/agents/scan-tasks",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        body = resp.get_json()
        assert body == {"ok": True, "enabled": False, "tasks": []}

    def test_agent_flow_enabled(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        connection = store.get_server_connection(tmp_db_path)
        try:
            agent_id, token = _approved_agent(
                connection, request_id="rid-on")
            store.create_scan_assignment(connection, SUBNET, agent_id)
        finally:
            connection.close()
        app = self._agent_app(
            tmp_db_path, scan_dispatch_enabled=True,
            scan_dispatch_claim_ttl_seconds=3600,
        )
        client = app.test_client()
        headers = {"Authorization": f"Bearer {token}"}

        resp = client.get("/api/v1/agents/scan-tasks", headers=headers)
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["enabled"] is True
        assert len(body["tasks"]) == 1
        assignment_id = body["tasks"][0]["assignment_id"]

        # Повторный опрос не выдаёт уже заявленную задачу.
        resp = client.get("/api/v1/agents/scan-tasks", headers=headers)
        assert resp.get_json()["tasks"] == []

        # Результат скана.
        resp = client.post(
            "/api/v1/agents/scan-results",
            headers=headers,
            json=_assignment_payload(assignment_id),
        )
        assert resp.status_code == 200
        result = resp.get_json()["result"]
        assert result["status"] == "completed"
        assert result["run_id"] >= 1

        # Дубль отчёта — 409 (защита от дублей).
        resp = client.post(
            "/api/v1/agents/scan-results",
            headers=headers,
            json=_assignment_payload(assignment_id),
        )
        assert resp.status_code == 409

        # Некорректное тело/поле — 400; неизвестное назначение — 404;
        # не-JSON — 400.
        resp = client.post(
            "/api/v1/agents/scan-results",
            headers=headers,
            json={"assignment_id": "хлеба-кирхиза"},
        )
        assert resp.status_code == 400
        resp = client.post(
            "/api/v1/agents/scan-results",
            headers=headers,
            json=_assignment_payload(999),
        )
        assert resp.status_code == 404
        resp = client.post(
            "/api/v1/agents/scan-results",
            data="не-JSON", headers=headers,
        )
        assert resp.status_code == 400

        # Скан виден в базе с источник-пометкой.
        conn2 = store.get_server_connection(tmp_db_path)
        try:
            run = conn2.execute(
                "SELECT mode, source_agent_id FROM scan_runs"
                " WHERE id = ?", (result["run_id"],)
            ).fetchone()
        finally:
            conn2.close()
        assert run["mode"] == "agent_scan"
        assert run["source_agent_id"] == agent_id

    def test_agent_endpoints_require_token(self, tmp_db_path):
        app = self._agent_app(tmp_db_path, scan_dispatch_enabled=True)
        client = app.test_client()
        assert client.get("/api/v1/agents/scan-tasks").status_code == 401
        assert client.post("/api/v1/agents/scan-results",
                           json={}).status_code == 401
        resp = client.get(
            "/api/v1/agents/scan-tasks",
            headers={"Authorization": "Bearer нет-такого"},
        )
        assert resp.status_code == 401


# ---------- Сторона агента (ncheck/agent/dispatch.py) ----------
class TestAgentDispatch:
    def test_fetch_scan_tasks_ok(self):
        calls = []

        def get(url, **kwargs):
            calls.append(url)
            return _Resp(200, {"ok": True, "enabled": True,
                               "tasks": [{"assignment_id": 1}]})

        data = agent_dispatch.fetch_scan_tasks(_state(), get=get)
        assert data["tasks"] == [{"assignment_id": 1}]
        assert calls == ["https://srv.local/api/v1/agents/scan-tasks"]

    def test_fetch_scan_tasks_errors(self):
        # 401 — токен отклонён.
        with pytest.raises(agent_client.AgentTokenRejected):
            agent_dispatch.fetch_scan_tasks(
                _state(),
                get=lambda url, **kw: _Resp(401, {"error": "нет"}),
            )

        def boom(url, **kwargs):
            raise requests.RequestException("сеть упала")

        assert agent_dispatch.fetch_scan_tasks(_state(), get=boom) is None
        assert agent_dispatch.fetch_scan_tasks(
            _state(), get=lambda url, **kw: _Resp(500)) is None
        assert agent_dispatch.fetch_scan_tasks(
            _state(),
            get=lambda url, **kw: _Resp(200, bad_json=True),
        ) is None
        assert agent_dispatch.fetch_scan_tasks(
            _state(),
            get=lambda url, **kw: _Resp(200, {"ok": True}),
        ) is None

    def test_send_scan_result_ok_and_errors(self):
        seen = {}

        def post(url, json=None, **kwargs):
            seen["url"] = url
            seen["payload"] = json
            return _Resp(200, {"ok": True, "result": {"run_id": 7}})

        result = agent_dispatch.send_scan_result(
            _state(), {"assignment_id": 1}, post=post)
        assert result["result"]["run_id"] == 7
        assert (seen["url"]
                == "https://srv.local/api/v1/agents/scan-results")

        with pytest.raises(agent_client.AgentTokenRejected):
            agent_dispatch.send_scan_result(
                _state(), {},
                post=lambda url, **kw: _Resp(401, {"error": "токен"}),
            )
        with pytest.raises(agent_client.AgentClientError):
            agent_dispatch.send_scan_result(
                _state(), {}, post=lambda url, **kw: _Resp(400, {}))

        def boom(url, **kwargs):
            raise requests.RequestException("сеть упала")

        with pytest.raises(agent_client.AgentClientError):
            agent_dispatch.send_scan_result(_state(), {}, post=boom)

    def test_send_scan_result_bad_json_treated_ok(self):
        result = agent_dispatch.send_scan_result(
            _state(), {},
            post=lambda url, **kw: _Resp(200, bad_json=True),
        )
        assert result == {"ok": True}

    def test_run_scan_task_builds_payload(self):
        def scan_func(subnet):
            assert subnet == SUBNET
            return {
                "timestamp": NOW_ISO,
                "subnet": subnet,
                "devices": [{"ip": "10.99.0.5"}, "не-объект"],
                "ports_scanned": True,
            }

        seen = {}

        def post(url, json=None, **kwargs):
            seen["payload"] = json
            return _Resp(200, {"ok": True, "result": {"run_id": 1}})

        result = agent_dispatch.run_scan_task(
            _state(), {"assignment_id": 3, "subnet": SUBNET},
            post=post, scan_func=scan_func,
        )
        assert result["ok"] is True
        payload = seen["payload"]
        assert payload["assignment_id"] == 3
        assert payload["subnet"] == SUBNET
        assert payload["collected_at"] == NOW_ISO
        assert payload["ports_scanned"] is True
        assert payload["devices"] == [{"ip": "10.99.0.5"}]

        with pytest.raises(agent_client.AgentClientError):
            agent_dispatch.run_scan_task(
                _state(), {"assignment_id": 3}, scan_func=scan_func)

    def test_run_scan_task_bad_snapshot(self):
        with pytest.raises(agent_client.AgentClientError):
            agent_dispatch.run_scan_task(
                _state(), {"assignment_id": 1, "subnet": SUBNET},
                scan_func=lambda subnet: "не-снимок",
                post=lambda url, **kw: _Resp(200, {}),
            )

    def test_process_scan_dispatch_success(self):
        tasks_resp = _Resp(200, {
            "ok": True, "enabled": True,
            "tasks": [{"assignment_id": 1, "subnet": SUBNET}],
        })

        def get(url, **kwargs):
            return tasks_resp

        def post(url, json=None, **kwargs):
            return _Resp(200, {"ok": True,
                               "result": {"run_id": 5, "devices": 1}})

        summary = agent_dispatch.process_scan_dispatch(
            _state(), get=get, post=post,
            scan_func=lambda subnet: {
                "timestamp": NOW_ISO, "devices": [{"ip": "10.99.0.5"}]},
        )
        assert summary == {"enabled": True, "tasks": 1,
                           "completed": 1, "errors": 0}

    def test_process_scan_dispatch_error_isolated(self):
        tasks_resp = _Resp(200, {
            "ok": True, "enabled": True,
            "tasks": [
                {"assignment_id": 1, "subnet": SUBNET},
                "не-объект",
                {"assignment_id": 2, "subnet": "10.98.0.0/24"},
            ],
        })

        def get(url, **kwargs):
            return tasks_resp

        def bad_scan(subnet):
            if subnet == SUBNET:
                raise RuntimeError("ARP упал")
            return {"timestamp": NOW_ISO, "devices": []}

        summary = agent_dispatch.process_scan_dispatch(
            _state(), get=get, post=lambda url, **kw: _Resp(200, {}),
            scan_func=bad_scan,
        )
        assert summary["tasks"] == 3
        assert summary["completed"] == 1
        assert summary["errors"] == 2

    def test_process_scan_dispatch_token_rejected(self):
        def get(url, **kwargs):
            return _Resp(401, {"error": "токен"})

        with pytest.raises(agent_client.AgentTokenRejected):
            agent_dispatch.process_scan_dispatch(_state(), get=get)

    def test_process_scan_dispatch_disabled(self):
        summary = agent_dispatch.process_scan_dispatch(
            _state(),
            get=lambda url, **kw: _Resp(
                200, {"ok": True, "enabled": False, "tasks": []}),
        )
        assert summary["enabled"] is False
        assert summary["tasks"] == 0

    def test_process_scan_dispatch_unreachable(self):
        def boom(url, **kwargs):
            raise requests.RequestException("сеть упала")

        summary = agent_dispatch.process_scan_dispatch(_state(), get=boom)
        assert summary == {"enabled": False, "tasks": 0,
                           "completed": 0, "errors": 0}


# ---------- Цикл агента с распределённым сканом ----------
class TestRunAgentDispatch:
    def _state_file(self, tmp_path):
        path = tmp_path / "agent.json"
        path.write_text(json.dumps({
            "server_url": "https://srv.local",
            "agent_id": "AG-1",
            "agent_token": "TOKEN",
        }), encoding="utf-8")
        return str(path)

    def test_run_once_processes_dispatch(self, tmp_path, monkeypatch):
        calls = []
        monkeypatch.setattr(
            agent_dispatch, "process_scan_dispatch",
            lambda state, **kw: calls.append(kw) or {
                "enabled": True, "tasks": 0, "completed": 0,
                "errors": 0},
        )

        def post(url, **kwargs):
            assert url.endswith("/report")
            return _Resp(200, {"device_id": 1})

        ok = agent_client.run_agent(
            self._state_file(tmp_path), interval=60, once=True,
            post=post, get=lambda url, **kw: _Resp(200, {"ok": True,
                                                         "config": {}}),
        )
        assert ok is True
        assert len(calls) == 1

    def test_run_once_token_rejected_stops(self, tmp_path, monkeypatch):
        def fail(state, **kw):
            raise agent_client.AgentTokenRejected("токен отозван")

        monkeypatch.setattr(
            agent_dispatch, "process_scan_dispatch", fail)

        ok = agent_client.run_agent(
            self._state_file(tmp_path), interval=60, once=True,
            post=lambda url, **kw: _Resp(200, {"device_id": 1}),
            get=lambda url, **kw: _Resp(200, {}),
        )
        assert ok is False

    def test_run_once_manage_dispatch_false(self, tmp_path, monkeypatch):
        calls = []
        monkeypatch.setattr(
            agent_dispatch, "process_scan_dispatch",
            lambda state, **kw: calls.append(1),
        )
        ok = agent_client.run_agent(
            self._state_file(tmp_path), interval=60, once=True,
            manage_dispatch=False,
            post=lambda url, **kw: _Resp(200, {"device_id": 1}),
            get=lambda url, **kw: _Resp(200, {}),
        )
        assert ok is True
        assert calls == []


# ---------- CLI ----------
def _patch_cli_settings(monkeypatch, tmp_path, **extra):
    """Подменяет settings.get CLI: БД — во временный файл."""
    db = str(tmp_path / "server.db")
    overrides = {"storage.database": db}
    overrides.update(extra)
    real_get = server_cli.settings.get

    def fake_get(dotted, default=None):
        if dotted in overrides:
            return overrides[dotted]
        return real_get(dotted, default)

    monkeypatch.setattr(server_cli.settings, "get", fake_get)
    return db


class TestServerCliDispatch:
    def test_lifecycle(self, monkeypatch, tmp_path, capsys):
        db = _patch_cli_settings(monkeypatch, tmp_path)
        assert server_cli.main(["init-db"]) == 0
        connection = store.get_server_connection(db)
        try:
            agent_id, _ = _approved_agent(connection, request_id="rid-cli-sd")
        finally:
            connection.close()

        assert server_cli.main(["scan-dispatch", "assign", SUBNET,
                                "--agent", agent_id,
                                "--note", "заметка"]) == 0
        assert "Назначение id=1" in capsys.readouterr().out

        # Дубль — ошибка.
        assert server_cli.main(["scan-dispatch", "assign", SUBNET,
                                "--agent", agent_id]) == 1
        assert "уже назначен" in capsys.readouterr().err

        assert server_cli.main(["scan-dispatch", "list"]) == 0
        out = capsys.readouterr().out
        assert SUBNET in out and "assigned" in out

        assert server_cli.main(["scan-dispatch", "list",
                                "--status", "completed"]) == 0
        assert "Назначений нет" in capsys.readouterr().out

        assert server_cli.main(["scan-dispatch", "list",
                                "--status", "мусор"]) == 1

        assert server_cli.main(["scan-dispatch", "revoke", "1"]) == 0
        assert "отозвано" in capsys.readouterr().out
        assert server_cli.main(["scan-dispatch", "revoke", "1"]) == 1
        assert server_cli.main(["scan-dispatch", "assign", SUBNET,
                                "--agent", "AG-нет"]) == 1

    def test_list_with_agent_filter(self, monkeypatch, tmp_path, capsys):
        db = _patch_cli_settings(monkeypatch, tmp_path)
        assert server_cli.main(["init-db"]) == 0
        connection = store.get_server_connection(db)
        try:
            agent_id, _ = _approved_agent(connection, request_id="rid-cli-f")
            store.create_scan_assignment(connection, SUBNET, agent_id)
        finally:
            connection.close()
        assert server_cli.main(["scan-dispatch", "list",
                                "--agent", agent_id]) == 0
        assert SUBNET in capsys.readouterr().out

    def test_list_completed_shows_finished(self, monkeypatch, tmp_path,
                                            capsys):
        db = _patch_cli_settings(monkeypatch, tmp_path)
        assert server_cli.main(["init-db"]) == 0
        connection = store.get_server_connection(db)
        try:
            agent_id, _ = _approved_agent(connection, request_id="rid-cli-c")
            store.create_scan_assignment(connection, SUBNET, agent_id)
            store.record_agent_scan_result(
                connection, _agent_row(connection, agent_id),
                _assignment_payload(1), db_path=db, now=NOW_ISO,
            )
        finally:
            connection.close()
        assert server_cli.main(["scan-dispatch", "list",
                                "--status", "completed"]) == 0
        out = capsys.readouterr().out
        assert "completed" in out and "завершено=" in out


def _agent_state_file(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text(json.dumps({
        "server_url": "https://srv.local",
        "agent_id": "AG-1",
        "agent_token": "TOKEN",
    }), encoding="utf-8")
    return str(path)


class TestAgentCliScan:
    def test_scan_disabled(self, tmp_path, monkeypatch, capsys):
        from ncheck.agent import cli as agent_cli

        monkeypatch.setattr(
            agent_cli, "process_scan_dispatch",
            lambda state, **kw: {"enabled": False, "tasks": 0,
                                 "completed": 0, "errors": 0},
        )
        assert agent_cli.main(
            ["scan", "--state-file", _agent_state_file(tmp_path)]) == 0
        assert "выключено" in capsys.readouterr().out

    def test_scan_success(self, tmp_path, monkeypatch, capsys):
        from ncheck.agent import cli as agent_cli

        monkeypatch.setattr(
            agent_cli, "process_scan_dispatch",
            lambda state, **kw: {"enabled": True, "tasks": 2,
                                 "completed": 2, "errors": 0},
        )
        assert agent_cli.main(
            ["scan", "--state-file", _agent_state_file(tmp_path)]) == 0
        out = capsys.readouterr().out
        assert "Задач: 2" in out and "выполнено: 2" in out

    def test_scan_errors_return_one(self, tmp_path, monkeypatch):
        from ncheck.agent import cli as agent_cli

        monkeypatch.setattr(
            agent_cli, "process_scan_dispatch",
            lambda state, **kw: {"enabled": True, "tasks": 2,
                                 "completed": 1, "errors": 1},
        )
        assert agent_cli.main(
            ["scan", "--state-file", _agent_state_file(tmp_path)]) == 1

    def test_scan_token_rejected(self, tmp_path, monkeypatch):
        from ncheck.agent import cli as agent_cli

        def fail(state, **kw):
            raise agent_client.AgentTokenRejected("токен отозван")

        monkeypatch.setattr(agent_cli, "process_scan_dispatch", fail)
        assert agent_cli.main(
            ["scan", "--state-file", _agent_state_file(tmp_path)]) == 1

    def test_scan_missing_state(self, tmp_path, capsys):
        from ncheck.agent import cli as agent_cli

        assert agent_cli.main(
            ["scan", "--state-file", str(tmp_path / "нет.json")]) == 1
        assert "не найден" in capsys.readouterr().err


# ---------- Конфигурация ----------
class TestScanDispatchConfig:
    def test_defaults(self):
        cfg = settings.DEFAULT_CONFIG["scan_dispatch"]
        assert cfg["enabled"] is False
        assert cfg["claim_ttl_seconds"] == 3600

    def test_env_override(self, monkeypatch):
        monkeypatch.setenv("NCHECK_SCAN_DISPATCH_ENABLED", "true")
        monkeypatch.setenv("NCHECK_SCAN_DISPATCH_CLAIM_TTL", "120")
        cfg = settings.reset_settings()
        try:
            assert cfg["scan_dispatch"]["enabled"] is True
            assert cfg["scan_dispatch"]["claim_ttl_seconds"] == 120
        finally:
            settings.reset_settings()
