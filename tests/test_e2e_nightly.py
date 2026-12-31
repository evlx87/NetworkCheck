#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Юнит-тесты вспомогательной логики ``scripts/e2e_nightly.py`` (п. 3.1).

Сама цепочка (сервер/агент/скан) проверяется ночным workflow и
локальным прогоном скрипта; здесь — дешёвые хелперы: выбор порта,
генерация изолированного конфига, разбор API-ключа, хвосты логов и
ожидание /api/health (на живом и мёртвом порту).
"""

import importlib.util
import json
import socket
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "e2e_nightly.py"


def _load_e2e():
    """Загружает модуль e2e-скрипта по пути (scripts/ — не пакет)."""
    spec = importlib.util.spec_from_file_location("e2e_nightly", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def e2e():
    return _load_e2e()


class _HealthHandler(BaseHTTPRequestHandler):
    """Мини-«сервер»: /api/health → {"ok": true} (как у NetworkCheck)."""

    def do_GET(self):
        body = json.dumps({"ok": True, "status": "ok"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass  # тишина в тестах


def test_pick_free_port_returns_bindable_port(e2e):
    port = e2e.pick_free_port()
    assert isinstance(port, int)
    assert 1024 <= port <= 65535
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", port))  # не бросает «адрес занят»


def test_build_config_text_is_valid_isolated_toml(e2e, tmp_path):
    text = e2e.build_config_text(str(tmp_path), 18080)
    parsed = tomllib.loads(text)
    assert parsed["scan"]["subnet"] == e2e.TEST_SUBNET
    # Разделители в конфиге — «/» (валидно и для Windows-путей);
    # сравниваем через Path, чтобы не зависеть от os.sep.
    assert Path(parsed["storage"]["database"]) == tmp_path / "ncheck.db"
    assert Path(parsed["storage"]["logs_dir"]) == tmp_path / "logs"
    assert parsed["server"]["host"] == "127.0.0.1"
    assert parsed["server"]["port"] == 18080
    assert parsed["server"]["auth_required"] is True
    assert parsed["notifications"]["enabled"] is False


def test_build_config_text_escapes_windows_path(e2e):
    """Windows-путь с обратными слэшами не ломает TOML (CI Windows)."""
    bs = chr(92)
    win = "C:" + bs + "tmp" + bs + "nightly w"
    parsed = tomllib.loads(e2e.build_config_text(win, 18082))
    assert parsed["storage"]["database"] == win + "/ncheck.db"
    assert parsed["storage"]["logs_dir"] == win + "/logs"


def test_write_config_creates_parseable_file(e2e, tmp_path):
    path = e2e.write_config(tmp_path, 18081)
    with open(path, "rb") as fh:
        parsed = tomllib.load(fh)
    assert parsed["server"]["port"] == 18081


def test_parse_api_key_from_cli_output(e2e):
    output = (
        "[+] Выпущен API-ключ:\n"
        "    nck_abc123def456\n"
        "    Роль: admin; метка: nightly-e2e\n"
        "    Действует до: бессрочно\n"
    )
    assert e2e.parse_api_key(output) == "nck_abc123def456"


def test_parse_api_key_missing_marker_raises(e2e):
    with pytest.raises(e2e.E2EError):
        e2e.parse_api_key("[+] Схема БД готова: /tmp/ncheck.db\n")


def test_tail_file_returns_last_lines(e2e, tmp_path):
    path = tmp_path / "x.log"
    path.write_text("a\nb\nc\n", encoding="utf-8")
    assert e2e.tail_file(path, lines=2) == "b\nc"
    assert e2e.tail_file(tmp_path / "missing.log") == ""


def test_wait_for_health_succeeds_on_live_server(e2e):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HealthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        e2e.wait_for_health(f"http://127.0.0.1:{port}", timeout=10,
                            interval=0.1)
    finally:
        server.shutdown()
        server.server_close()


def test_wait_for_health_times_out_on_dead_port(e2e):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        dead_port = probe.getsockname()[1]
    with pytest.raises(e2e.E2EError):
        e2e.wait_for_health(f"http://127.0.0.1:{dead_port}", timeout=1.5,
                            interval=0.2)


def test_wait_for_health_fails_fast_on_dead_process(e2e):
    class _DeadProc:
        returncode = 3

        def poll(self):
            return 3

    with pytest.raises(e2e.E2EError, match="до готовности"):
        e2e.wait_for_health("http://127.0.0.1:1", proc=_DeadProc(),
                            timeout=5, interval=0.1)
