#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mTLS для агентов (направление 4, п. 4.2): серверная сторона.

Покрытие:
- ``build_server_ssl_context`` — выбор ``verify_mode`` по переключателю
  и валидация (``require_client_cert`` без клиентского ЦС);
- реальное TLS-рукопожатие с клиентским сертификатом: сертификаты
  генерирует библиотека ``cryptography`` (закреплена в requirements.txt)
  во временном каталоге — openssl CLI не нужен, тесты кроссплатформенны;
- валидация опций ``serve`` и предупреждение waitress (waitress не
  терминирует TLS — см. docs/deployment.md, «mTLS для агентов»).

Сеть: только локальный слушатель 127.0.0.1 на эфемерном порту.
"""

import copy
import datetime
import ipaddress
import socket
import ssl
import sys
import threading
import time
import types

import pytest

import ncheck.server.cli as cli
from ncheck import settings
from ncheck.server.tls import build_server_ssl_context

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# ---------- генерация сертификатов (cryptography, без openssl CLI) ----------


def _ec_key():
    return ec.generate_private_key(ec.SECP256R1())


def _issue(ca_key, ca_cert, ca_ski, common_name, eku=(), san=False):
    """Листовой сертификат с расширениями по RFC 5280.

    Строгий OpenSSL (ранние версии на CI-раннерах) требует корректной
    цепочки: у ЦС — subjectKeyIdentifier, у листтовых —
    subjectKeyIdentifier + authorityKeyIdentifier (keyid по ЦС).
    """
    key = _ec_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                            common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                       critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                ca_ski),
            critical=False)
    )
    if eku:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(list(eku)), critical=False)
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]),
            critical=False,
        )
    return key, builder.sign(ca_key, hashes.SHA256())


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    """PEM-файлы: клиентский ЦС, серверный и клиентский сертификаты."""
    base = tmp_path_factory.mktemp("mtls-certs")
    ca_key = _ec_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                            "NetworkCheck Test CA")])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None),
                       critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(ca_ski, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    server_key, server_cert = _issue(
        ca_key, ca_cert, ca_ski, "ncheck-server",
        eku=[ExtendedKeyUsageOID.SERVER_AUTH], san=True)
    client_key, client_cert = _issue(
        ca_key, ca_cert, ca_ski, "agent-pc-01",
        eku=[ExtendedKeyUsageOID.CLIENT_AUTH])

    paths = {}
    for name, key, cert in (
            ("ca", ca_key, ca_cert),
            ("server", server_key, server_cert),
            ("client", client_key, client_cert)):
        key_path = base / f"{name}.key"
        cert_path = base / f"{name}.pem"
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        paths[f"{name}_key"] = str(key_path)
        paths[f"{name}_cert"] = str(cert_path)
    return paths


# ---------- build_server_ssl_context: verify_mode и валидация ----------


def test_context_require_without_client_ca_raises(certs):
    with pytest.raises(ValueError, match="клиентский ЦС"):
        build_server_ssl_context(
            certs["server_cert"], certs["server_key"],
            client_ca_file=None, require_client_cert=True,
        )


def test_context_verify_modes(certs):
    strict = build_server_ssl_context(
        certs["server_cert"], certs["server_key"],
        client_ca_file=certs["ca_cert"], require_client_cert=True,
    )
    assert strict.verify_mode == ssl.CERT_REQUIRED

    optional = build_server_ssl_context(
        certs["server_cert"], certs["server_key"],
        client_ca_file=certs["ca_cert"],
    )
    assert optional.verify_mode == ssl.CERT_OPTIONAL

    plain = build_server_ssl_context(
        certs["server_cert"], certs["server_key"],
    )
    assert plain.verify_mode == ssl.CERT_NONE


# ---------- реальное TLS-рукопожатие (mTLS) ----------


def _run_tls_server(server_ctx, result):
    """Мини-сервер: одно соединение, TLS-handshake, эхо-ответ."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(15)
    result["port"] = listener.getsockname()[1]
    conn = None
    tls_conn = None
    try:
        conn, _addr = listener.accept()
        conn.settimeout(15)
        tls_conn = server_ctx.wrap_socket(conn, server_side=True)
        result["received"] = tls_conn.recv(64)
        tls_conn.sendall(b"pong")
        result["handshake"] = True
    except Exception as exc:  # фиксируем исход для проверки тестом
        result["error"] = exc
    finally:
        for sock in (tls_conn, conn, listener):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def _start_tls_server(server_ctx):
    result = {}
    thread = threading.Thread(target=_run_tls_server,
                              args=(server_ctx, result), daemon=True)
    thread.start()
    deadline = time.monotonic() + 5
    while "port" not in result:
        if time.monotonic() > deadline:  # pragma: no cover
            pytest.fail("TLS-сервер-заглушка не поднялся")
        time.sleep(0.01)
    return result, thread


def _connect_client(certs, port, with_client_cert, max_version=None):
    ctx = ssl.create_default_context(cafile=certs["ca_cert"])
    if max_version is not None:
        ctx.maximum_version = max_version
    if with_client_cert:
        ctx.load_cert_chain(certs["client_cert"], certs["client_key"])
    raw = socket.create_connection(("127.0.0.1", port), timeout=15)
    raw.settimeout(15)
    tls = ctx.wrap_socket(raw, server_hostname="localhost")
    try:
        tls.sendall(b"ping")
        return tls.recv(64)
    finally:
        tls.close()


def test_mtls_handshake_accepts_client_with_cert(certs):
    server_ctx = build_server_ssl_context(
        certs["server_cert"], certs["server_key"],
        client_ca_file=certs["ca_cert"], require_client_cert=True,
    )
    result, thread = _start_tls_server(server_ctx)

    reply = _connect_client(certs, result["port"], with_client_cert=True)

    thread.join(timeout=15)
    assert result.get("handshake") is True
    assert result.get("received") == b"ping"
    assert reply == b"pong"


def test_mtls_handshake_rejects_client_without_cert(certs):
    server_ctx = build_server_ssl_context(
        certs["server_cert"], certs["server_key"],
        client_ca_file=certs["ca_cert"], require_client_cert=True,
    )
    # TLS 1.2 на обеих сторонах: сервер проверяет клиентский сертификат
    # до отправки своих Finished и при отказе шлёт фатальный alert —
    # клиентский wrap_socket reliably бросает OSError. При TLS 1.3 клиент
    # может считать рукопожатие завершённым, а alert всплывает только на
    # первом чтении/записи — поведение зависит от таймингов платформы
    # (Windows CI: DID NOT RAISE). Смысл проверки не меняется: сервер с
    # CERT_REQUIRED по-прежнему отклоняет клиента без сертификата.
    server_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    result, thread = _start_tls_server(server_ctx)

    with pytest.raises(OSError):
        _connect_client(certs, result["port"], with_client_cert=False,
                        max_version=ssl.TLSVersion.TLSv1_2)

    thread.join(timeout=15)
    assert result.get("handshake") is not True


def test_mtls_optional_mode_allows_client_without_cert(certs):
    # client_ca задан, require=False → CERT_OPTIONAL: анонимный агент
    # проходит, но предъявленный сертификат проверяется.
    server_ctx = build_server_ssl_context(
        certs["server_cert"], certs["server_key"],
        client_ca_file=certs["ca_cert"],
    )
    result, thread = _start_tls_server(server_ctx)

    reply = _connect_client(certs, result["port"], with_client_cert=False)

    thread.join(timeout=15)
    assert result.get("handshake") is True
    assert reply == b"pong"


# ---------- CLI serve: валидация mTLS-опций ----------


def _patch_serve_settings(monkeypatch, tmp_path, **extra):
    """Подменяет settings.get: БД во временный файл, остальное — дефолты."""
    db = str(tmp_path / "server.db")
    overrides = {
        "storage.database": db,
        "server.host": "127.0.0.1",
        "server.port": 8020,
        "server.agent_stale_after_seconds": 300,
        "server.auto_scan": False,
        "server.scan_interval_seconds": 3600,
        "server.report_history_limit": 50,
    }
    overrides.update(extra)
    real_get = cli.settings.get

    def fake_get(dotted, default=None):
        if dotted in overrides:
            return overrides[dotted]
        return real_get(dotted, default)

    monkeypatch.setattr(cli.settings, "get", fake_get)
    return db


def test_serve_require_client_cert_without_ca_fails(monkeypatch, tmp_path):
    _patch_serve_settings(monkeypatch, tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["serve", "--require-client-cert"])
    assert excinfo.value.code == 2


def test_serve_client_ca_without_cert_fails(monkeypatch, tmp_path, certs):
    _patch_serve_settings(monkeypatch, tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["serve", "--client-ca", certs["ca_cert"]])
    assert excinfo.value.code == 2


def test_serve_config_require_without_cert_fails(monkeypatch, tmp_path,
                                                 certs):
    _patch_serve_settings(
        monkeypatch, tmp_path,
        **{"server.ssl.client_ca_file": certs["ca_cert"],
           "server.ssl.require_client_cert": True},
    )

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["serve"])
    assert excinfo.value.code == 2


class _FakeApp:
    def __init__(self):
        self.run_kwargs = None

    def run(self, **kwargs):
        self.run_kwargs = kwargs
        raise KeyboardInterrupt()


def test_serve_builtin_server_builds_strict_mtls_context(
        monkeypatch, tmp_path, certs, capsys):
    _patch_serve_settings(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "_use_waitress", lambda: False)
    app = _FakeApp()
    monkeypatch.setattr(cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(cli, "NetworkScanScheduler",
                        lambda **kwargs: pytest.fail(
                            "планировщик не должен создаваться"))

    assert cli.main(["serve", "--host", "127.0.0.1", "--port", "9443",
                     "--cert", certs["server_cert"],
                     "--key", certs["server_key"],
                     "--client-ca", certs["ca_cert"],
                     "--require-client-cert"]) == 0

    ctx = app.run_kwargs["ssl_context"]
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    out = capsys.readouterr().out
    assert "mTLS агентов" in out
    assert "обязательны" in out


def test_serve_builtin_server_builds_optional_mtls_context(
        monkeypatch, tmp_path, certs):
    _patch_serve_settings(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "_use_waitress", lambda: False)
    app = _FakeApp()
    monkeypatch.setattr(cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(cli, "NetworkScanScheduler",
                        lambda **kwargs: pytest.fail("не нужен"))

    assert cli.main(["serve", "--host", "127.0.0.1", "--port", "9444",
                     "--cert", certs["server_cert"],
                     "--key", certs["server_key"],
                     "--client-ca", certs["ca_cert"]]) == 0

    ctx = app.run_kwargs["ssl_context"]
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_OPTIONAL


def test_serve_bad_cert_material_fails(monkeypatch, tmp_path):
    _patch_serve_settings(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "_use_waitress", lambda: False)
    monkeypatch.setattr(cli, "create_app", lambda **kwargs: object())
    monkeypatch.setattr(cli, "NetworkScanScheduler",
                        lambda **kwargs: pytest.fail("не нужен"))
    missing = str(tmp_path / "no-such-cert.pem")

    assert cli.main(["serve", "--host", "127.0.0.1", "--port", "9445",
                     "--cert", missing, "--key", missing]) == 2


def test_serve_waitress_warns_that_tls_is_ignored(monkeypatch, tmp_path,
                                                  certs, capsys):
    _patch_serve_settings(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "_use_waitress", lambda: True)
    app = _FakeApp()
    monkeypatch.setattr(cli, "create_app", lambda **kwargs: app)

    served = []

    def fake_wsgi_serve(application, host=None, port=None):
        served.append((application, host, port))

    waitress_mod = types.ModuleType("waitress")
    waitress_mod.serve = fake_wsgi_serve
    monkeypatch.setitem(sys.modules, "waitress", waitress_mod)

    assert cli.main(["serve", "--host", "127.0.0.1", "--port", "9446",
                     "--cert", certs["server_cert"],
                     "--key", certs["server_key"],
                     "--client-ca", certs["ca_cert"]]) == 0

    err = capsys.readouterr().err
    assert "waitress не терминирует TLS" in err
    assert served == [(app, "127.0.0.1", 9446)]


# ---------- окружение: переопределение mTLS-настроек ----------


def test_env_overrides_mtls_settings(monkeypatch):
    monkeypatch.setenv("NCHECK_SERVER_CLIENT_CA", "/etc/ncheck/ca.pem")
    monkeypatch.setenv("NCHECK_SERVER_REQUIRE_CLIENT_CERT", "yes")

    cfg = settings._apply_env(copy.deepcopy(settings.DEFAULT_CONFIG))

    assert cfg["server"]["ssl"]["client_ca_file"] == "/etc/ncheck/ca.pem"
    assert cfg["server"]["ssl"]["require_client_cert"] is True
