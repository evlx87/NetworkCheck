# -*- coding: utf-8 -*-
"""Тесты направления 2, п. 2.4: SSH host keys как отпечаток устройства.

Покрывают: grab_ssh_host_key на фейковом SSH-сервере (curve25519-sha256
и diffie-hellman-group14-sha256, отпечаток в формате ssh-keygen -lf,
тихий отказ), интеграцию в gather_banners/format_banners_for_excel,
хранилище device_ssh_keys (апсерт, first_seen/last_seen, миграция схемы
до версии 6), событие SSH_KEY_CHANGED в save_snapshot_to_db (смена
отпечатка, повторный скан без события, offline-записи игнорируются),
host keys в карточке устройства (store.device_detail и /api/devices/<id>)
и дефолты уведомлений.
"""

import base64
import hashlib
import json
import os
import socket
import threading

import pytest

from ncheck import db, enrichment, settings
from ncheck.config import STATUS_OFFLINE, STATUS_OCCUPIED
from ncheck.server import notifications, store

MAC_A = "AA:BB:CC:DD:EE:FF"
IP_A = "10.0.0.5"


def _ts():
    from ncheck.timeutil import iso_utc, utc_now
    return iso_utc(utc_now())


def _ssh_str(data):
    return len(data).to_bytes(4, "big") + data


def _expected_fingerprint(k_s_blob):
    digest = hashlib.sha256(k_s_blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _rsa_host_key_blob():
    """Фиктивный ssh-rsa host-key: 2048-битный модуль, e=65537."""
    n_bytes = bytes([0x80]) + os.urandom(255)
    return (_ssh_str(b"ssh-rsa") + _ssh_str(n_bytes)
            + _ssh_str(b"\x01\x00\x01"))


def _ed25519_host_key_blob():
    return _ssh_str(b"ssh-ed25519") + _ssh_str(os.urandom(32))


def _server_kexinit(kex_algorithms):
    """SSH_MSG_KEXINIT сервера с заданным списком kex-алгоритмов."""
    payload = bytes([20]) + os.urandom(16)
    lists = [kex_algorithms,
             "ssh-ed25519,ssh-rsa",
             "aes128-ctr", "aes128-ctr",
             "hmac-sha2-256", "hmac-sha2-256",
             "none", "none", "", ""]
    for text in lists:
        payload += _ssh_str(text.encode("ascii"))
    return payload + bytes([0]) + (0).to_bytes(4, "big")


def _serve(handler):
    """Запускает фейковый SSH-сервер в потоке; возвращает (порт, thread)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def run():
        conn, _ = srv.accept()
        try:
            handler(conn)
        except Exception:
            pass
        finally:
            conn.close()
            srv.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return port, thread


def _read_client_banner(conn):
    buf = b""
    while not buf.endswith(b"\n"):
        byte = conn.recv(1)
        if not byte:
            raise ConnectionError("клиент закрыл соединение")
        buf += byte
    return buf.strip()


def _group14_handler(k_s_blob):
    def handler(conn):
        conn.sendall(b"SSH-2.0-TestSSH_1.0\r\n")
        _read_client_banner(conn)
        payload = enrichment._ssh_read_packet(conn)
        assert payload[0] == 20  # KEXINIT клиента
        conn.sendall(_packet_bytes(
            _server_kexinit("diffie-hellman-group14-sha256")))
        payload = enrichment._ssh_read_packet(conn)
        assert payload[0] == 30  # KEXDH_INIT
        e_bytes, _ = enrichment._ssh_read_string(payload, 1)
        e_value = int.from_bytes(e_bytes, "big")
        y = int.from_bytes(os.urandom(32), "big") | 1
        f_value = pow(enrichment._DH_GROUP14_G, y, enrichment._DH_GROUP14_P)
        _ = pow(e_value, y, enrichment._DH_GROUP14_P)  # общий секрет сервера
        reply = (bytes([31]) + _ssh_str(k_s_blob)
                 + enrichment._ssh_mpint(f_value) + _ssh_str(b"sig"))
        conn.sendall(_packet_bytes(reply))
    return handler


def _curve_handler(k_s_blob):
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat,
    )

    def handler(conn):
        conn.sendall(b"SSH-2.0-TestSSH_1.0\r\n")
        _read_client_banner(conn)
        payload = enrichment._ssh_read_packet(conn)
        assert payload[0] == 20
        conn.sendall(_packet_bytes(_server_kexinit("curve25519-sha256")))
        payload = enrichment._ssh_read_packet(conn)
        assert payload[0] == 30
        q_c, _ = enrichment._ssh_read_string(payload, 1)
        server_private = X25519PrivateKey.generate()
        q_s = server_private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        server_private.exchange(X25519PublicKey.from_public_bytes(q_c))
        reply = (bytes([31]) + _ssh_str(q_s) + _ssh_str(k_s_blob)
                 + _ssh_str(b"sig"))
        conn.sendall(_packet_bytes(reply))
    return handler


def _packet_bytes(payload):
    """Кодирует бинарный пакет SSH (блок 8, padding >= 4)."""
    padding_length = 8 - ((5 + len(payload)) % 8)
    if padding_length < 4:
        padding_length += 8
    padding = bytes((i * 7 + 3) % 251 for i in range(padding_length))
    packet = bytes([padding_length]) + payload + padding
    return len(packet).to_bytes(4, "big") + packet


# ---------- Константы группы 14 ------------------------------------------------
class TestGroup14Constants:
    def test_prime_is_2048_bit_safe_prime(self):
        p = enrichment._DH_GROUP14_P
        assert p.bit_length() == 2048
        assert enrichment._DH_GROUP14_G == 2
        # Safe prime: 2^(q) == 1 mod p, где q = (p-1)/2 — простое.
        q = (p - 1) // 2
        assert pow(enrichment._DH_GROUP14_G, q, p) == 1


# ---------- grab_ssh_host_key на фейковом сервере -------------------------------
class TestGrabSshHostKey:
    def test_curve25519_ed25519_key(self):
        k_s = _ed25519_host_key_blob()
        port, thread = _serve(_curve_handler(k_s))
        info = enrichment.grab_ssh_host_key("127.0.0.1", port, timeout=10)
        thread.join(timeout=10)
        assert info["kex"] == "curve25519-sha256"
        assert info["fingerprint"] == _expected_fingerprint(k_s)
        assert info["key_type"] == "ssh-ed25519"
        assert info["key_bits"] == 256
        assert info["server_banner"] == "SSH-2.0-TestSSH_1.0"

    def test_group14_rsa_key(self):
        k_s = _rsa_host_key_blob()
        port, thread = _serve(_group14_handler(k_s))
        info = enrichment.grab_ssh_host_key("127.0.0.1", port, timeout=15)
        thread.join(timeout=15)
        assert info["kex"] == "diffie-hellman-group14-sha256"
        assert info["fingerprint"] == _expected_fingerprint(k_s)
        assert info["key_type"] == "ssh-rsa"
        assert info["key_bits"] == 2048

    def test_connection_refused_returns_empty(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.close()
        assert enrichment.grab_ssh_host_key("127.0.0.1", port,
                                            timeout=2) == {}

    def test_garbage_banner_returns_empty(self):
        def handler(conn):
            conn.sendall(b"HELLO\r\n")
        port, thread = _serve(handler)
        assert enrichment.grab_ssh_host_key("127.0.0.1", port,
                                            timeout=5) == {}
        thread.join(timeout=5)

    def test_no_common_kex_returns_empty(self):
        def handler(conn):
            conn.sendall(b"SSH-2.0-TestSSH_1.0\r\n")
            _read_client_banner(conn)
            enrichment._ssh_read_packet(conn)
            # Сервер предлагает только неизвестный клиенту алгоритм.
            conn.sendall(_packet_bytes(
                _server_kexinit("anon@nowhere.example")))
        port, thread = _serve(handler)
        assert enrichment.grab_ssh_host_key("127.0.0.1", port,
                                            timeout=5) == {}
        thread.join(timeout=5)


# ---------- gather_banners / format ----------------------------------------------
class TestBannerIntegration:
    def test_gather_banners_records_ssh(self, monkeypatch):
        monkeypatch.setattr(
            enrichment, "grab_http_info",
            lambda ip, port, timeout=2: {})
        monkeypatch.setattr(
            enrichment, "grab_tls_info",
            lambda ip, port, timeout=3: {})
        monkeypatch.setattr(
            enrichment, "grab_banner_simple",
            lambda ip, port, timeout=2: "")
        monkeypatch.setattr(enrichment, "grab_ssdp",
                            lambda ip, timeout=2: {})
        monkeypatch.setattr(enrichment, "ping_ttl",
                            lambda ip, timeout=1.0: None)
        monkeypatch.setattr(
            enrichment, "grab_ssh_host_key",
            lambda ip, port, timeout=3: {
                "fingerprint": "SHA256:abc", "key_type": "ssh-ed25519",
                "key_bits": 256, "server_banner": "SSH-2.0-Test",
                "kex": "curve25519-sha256"})
        banners = enrichment.gather_banners("192.0.2.1", [{"port": 22}])
        assert banners["ssh"][22]["key_type"] == "ssh-ed25519"
        # Порт вне списка SSH — зонд не вызывается.
        banners = enrichment.gather_banners("192.0.2.1", [{"port": 80}])
        assert banners["ssh"] == {}

    def test_format_includes_ssh(self):
        assert enrichment.format_banners_for_excel({})["ssh"] == ""
        banners = {"ssh": {22: {
            "key_type": "ssh-ed25519",
            "fingerprint": "SHA256:" + "A" * 43,
            "server_banner": "SSH-2.0-OpenSSH_9.6"}}}
        out = enrichment.format_banners_for_excel(banners)
        assert out["ssh"].startswith("22: ")
        assert "ssh-ed25519" in out["ssh"]
        assert "SHA256:" in out["ssh"]


# ---------- Хранилище device_ssh_keys ---------------------------------------------
def _ssh_info(fingerprint, key_type="ssh-ed25519"):
    return {
        "fingerprint": fingerprint,
        "key_type": key_type,
        "key_bits": 256,
        "server_banner": "SSH-2.0-TestSSH_1.0",
        "kex": "curve25519-sha256",
    }


def _dev(ip, ssh=None, status=STATUS_OCCUPIED, mac=MAC_A):
    return {
        "ip": ip,
        "macs": [mac],
        "status": status,
        "hostname": "h-" + ip.rsplit(".", 1)[-1],
        "open_ports": [],
        "banners": {"ssh": ssh} if ssh else {},
        "last_seen": _ts(),
    }


def _snapshot(devices, ts=None):
    online = sum(1 for d in devices if d["status"] == STATUS_OCCUPIED)
    return {
        "timestamp": ts or _ts(),
        "subnet": "10.0.0.0/24",
        "devices": devices,
        "total_hosts": len(devices),
        "online_count": online,
        "offline_count": len(devices) - online,
    }


def _events(conn, event_type="SSH_KEY_CHANGED"):
    rows = conn.execute(
        "SELECT id, device_id, ip, details, created_at FROM events"
        " WHERE event_type = ? ORDER BY id",
        (event_type,),
    ).fetchall()
    return [dict(row) for row in rows]


def _device_id(conn, ip):
    row = conn.execute(
        "SELECT id FROM devices WHERE current_ip = ?", (ip,)
    ).fetchone()
    assert row is not None, f"устройство {ip} не найдено в реестре"
    return row["id"]


class TestSshKeysSchema:
    def test_fresh_db_has_ssh_keys_table(self, tmp_db_path):
        applied = db.init_db(tmp_db_path)
        assert applied == list(range(1, db.SCHEMA_VERSION + 1))
        assert db.SCHEMA_VERSION == 10
        conn = db.get_connection(tmp_db_path)
        try:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
                " AND name='device_ssh_keys'").fetchone()
            assert row is not None
            assert any(sql == db.SSH_KEYS_SCHEMA
                       for _, sql in db.MIGRATIONS)
        finally:
            conn.close()


class TestSnapshotSshKeys:
    def test_first_scan_saves_key_without_event(self, tmp_db_path):
        fp = "SHA256:first"
        db.save_snapshot_to_db(
            _snapshot([_dev(IP_A, ssh={22: _ssh_info(fp)})]),
            db_path=tmp_db_path,
        )
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = _device_id(conn, IP_A)
            rows = db.query_device_ssh_keys(conn, device_id=device_id)
            assert len(rows) == 1
            assert rows[0]["port"] == 22
            assert rows[0]["fingerprint"] == fp
            assert rows[0]["key_type"] == "ssh-ed25519"
            assert rows[0]["first_seen"] == rows[0]["last_seen"]
            assert _events(conn) == []
        finally:
            conn.close()

    def test_changed_fingerprint_records_event(self, tmp_db_path):
        db.save_snapshot_to_db(
            _snapshot([_dev(IP_A, ssh={22: _ssh_info("SHA256:old")})]),
            db_path=tmp_db_path,
        )
        db.save_snapshot_to_db(
            _snapshot([_dev(IP_A, ssh={22: _ssh_info("SHA256:new")})]),
            db_path=tmp_db_path,
        )
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = _device_id(conn, IP_A)
            rows = db.query_device_ssh_keys(conn, device_id=device_id)
            assert len(rows) == 1
            assert rows[0]["fingerprint"] == "SHA256:new"
            events = _events(conn)
            assert len(events) == 1
            details = json.loads(events[0]["details"])
            assert details["port"] == 22
            assert details["old_fingerprint"] == "SHA256:old"
            assert details["new_fingerprint"] == "SHA256:new"
            assert details["key_type"] == "ssh-ed25519"
            assert events[0]["ip"] == IP_A
            assert events[0]["device_id"] == device_id
        finally:
            conn.close()

    def test_same_fingerprint_records_no_event(self, tmp_db_path):
        snap = _snapshot([_dev(IP_A, ssh={22: _ssh_info("SHA256:same")})])
        db.save_snapshot_to_db(snap, db_path=tmp_db_path)
        db.save_snapshot_to_db(_snapshot(
            [_dev(IP_A, ssh={22: _ssh_info("SHA256:same")})]),
            db_path=tmp_db_path,
        )
        conn = db.get_connection(tmp_db_path)
        try:
            assert _events(conn) == []
        finally:
            conn.close()

    def test_offline_registry_entry_is_ignored(self, tmp_db_path):
        db.save_snapshot_to_db(
            _snapshot([_dev(IP_A, ssh={22: _ssh_info("SHA256:x")},
                            status=STATUS_OFFLINE)]),
            db_path=tmp_db_path,
        )
        conn = db.get_connection(tmp_db_path)
        try:
            assert _events(conn) == []
            rows = conn.execute(
                "SELECT COUNT(*) AS n FROM device_ssh_keys").fetchone()
            assert rows["n"] == 0
        finally:
            conn.close()

    def test_get_device_ssh_key(self, tmp_db_path):
        db.save_snapshot_to_db(
            _snapshot([_dev(IP_A, ssh={22: _ssh_info("SHA256:prev")})]),
            db_path=tmp_db_path,
        )
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = _device_id(conn, IP_A)
            prev = db.get_device_ssh_key(conn, device_id, 22)
            assert prev is not None
            assert prev["fingerprint"] == "SHA256:prev"
            assert db.get_device_ssh_key(conn, device_id, 2222) is None
        finally:
            conn.close()


# ---------- Карточка устройства и API ---------------------------------------------
@pytest.fixture
def seeded_card(tmp_db_path):
    store.init_server_db(tmp_db_path)
    db.save_snapshot_to_db(
        _snapshot([_dev(IP_A, ssh={22: _ssh_info("SHA256:card")})]),
        db_path=tmp_db_path,
    )
    conn = db.get_connection(tmp_db_path)
    try:
        device_id = _device_id(conn, IP_A)
    finally:
        conn.close()
    return tmp_db_path, device_id


class TestCardAndApi:
    def test_store_card_contains_ssh_keys(self, seeded_card):
        path, device_id = seeded_card
        conn = db.get_connection(path)
        try:
            detail = store.device_detail(conn, device_id)
        finally:
            conn.close()
        assert detail is not None
        keys = detail["ssh_keys"]
        assert len(keys) == 1
        assert keys[0]["fingerprint"] == "SHA256:card"
        assert keys[0]["port"] == 22

    def test_api_card_contains_ssh_keys(self, api_client, seeded_card):
        _path, device_id = seeded_card
        resp = api_client.get(f"/api/devices/{device_id}")
        assert resp.status_code == 200
        keys = resp.get_json()["ssh_keys"]
        assert len(keys) == 1
        assert keys[0]["fingerprint"] == "SHA256:card"

    def test_card_without_ssh_keys_has_empty_list(self, api_client,
                                                  tmp_db_path):
        db.save_snapshot_to_db(_snapshot([_dev(IP_A)]),
                               db_path=tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = _device_id(conn, IP_A)
        finally:
            conn.close()
        resp = api_client.get(f"/api/devices/{device_id}")
        assert resp.status_code == 200
        assert resp.get_json()["ssh_keys"] == []


# ---------- Дефолты уведомлений ----------------------------------------------------
class TestNotificationDefaults:
    def test_ssh_key_changed_is_a_default_notified_type(self):
        assert "SSH_KEY_CHANGED" in notifications.DEFAULT_EVENT_TYPES
        assert notifications.EVENT_TITLES["SSH_KEY_CHANGED"]
        defaults = settings.DEFAULT_CONFIG["notifications"]["events"]
        assert "SSH_KEY_CHANGED" in defaults
