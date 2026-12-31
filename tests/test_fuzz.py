#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Фаззинг-тесты парсеров IP/MAC/CIDR и payload'ов агента (пункт 3.5).

Приёмка: «мусор из сети не должен ронять сканер/сервер». Гипотеза
подаёт на вход парсерам произвольные строки/байты и произвольные
JSON-структуры; проверка — инварианты вместо точных ожидаемых
значений:

* парсеры не падают необработанными исключениями (кроме ожидаемых
  доменных ошибок проекта: ValueError / ReportValidationError);
* мусор не принимается за валидный ввод: каждое «успешное» значение
  перепроверяется каноническим парсером (ipaddress, регулярное
  выражение) — валидным считается только то, что действительно
  парсится повторно;
* серверный endpoint /api/v1/agents/report на любой JSON/мусоре
  отвечает 200 или 400, но никогда не 500.

Бюджет фаззинга ограничен (max_examples=200), прогон быстрый.
"""

import copy
import ipaddress
import re

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from ncheck import assets, db
from ncheck import settings as ncheck_settings
from ncheck.agent.collector import _normalize_mac
from ncheck.agent.updater import parse_version
from ncheck.agent_schema import (
    REPORT_SCHEMA_VERSION,
    ReportValidationError,
    _valid_iso,
    validate_report_payload,
)
from ncheck.assets import _IP_RE, _MAC_RE
from ncheck.db import _normalize_macs
from ncheck.freeips import ReservedRanges
from ncheck.server import store
from ncheck.server.app import create_app
from ncheck.server.store import _valid_ipv4
from ncheck.utils import check_subnet_matches

# Общий бюджет фаззинга: мало примеров, без deadline — прогон не затягивается.
FAZZ = dict(max_examples=200, deadline=None)

MAC_CANONICAL_RE = re.compile(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}")

# «Сетевой мусор»: фрагменты, которые реально встречаются в ошибочных
# пакетах/конфигурациях — обрезки, не-шестнадцатеричное, IPv6-в-IPv4 и пр.
_JUNK_TOKENS = [
    "", " ", "\t", "\n", "\x00", "-", ":", "/", ".", "..", "%",
    "0.0.0.0", "255.255.255.255", "256.256.256.256", "1.2.3",
    "::ffff:1.2.3.4", "fe80::1", "10.0.0.0/33", "10.0.0.0/-1",
    "10.0.0.0/abc", "aa:bb:cc:dd:ee:ff", "aa-bb-cc-dd-ee-ff",
    "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:gg", "gg:hh:ii:jj:kk:ll",
    "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "10.0.0.10-10.0.0.20",
    "10.0.0.20-10.0.0.10", "10.0.0.1-::1", "null", "None", "NaN",
    "é", "🖥", "｜/fullwidth｜", "１.２.３.４",
]
JUNK_TEXT = st.builds(
    "".join, st.lists(st.sampled_from(_JUNK_TOKENS), max_size=6)
)
# Строки для парсеров: и случайный текст, и «сетевой мусор», и bytes
# (парсеры должны отрабатывать и не-строковые значения без падения).
PARSER_TEXT = st.one_of(
    st.text(max_size=48), JUNK_TEXT,
    st.binary(max_size=32).map(lambda b: b.decode("utf-8", "replace")),
)
ANY_VALUE = st.one_of(
    PARSER_TEXT, st.none(), st.booleans(),
    st.integers(min_value=-(2 ** 32), max_value=2 ** 32),
    st.binary(max_size=32),
)

# Произвольные JSON-структуры: вложенные списки/словари, unicode, null,
# длинные строки, числа — всё, что может прислать агент или посредник.
JSON_LEAVES = (
    st.none() | st.booleans()
    | st.integers(min_value=-(2 ** 53), max_value=2 ** 53)
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=1200)
)
JSON_VALUES = st.recursive(
    JSON_LEAVES,
    lambda children: (
        st.lists(children, max_size=4)
        | st.dictionaries(st.text(max_size=16), children, max_size=4)
    ),
    max_leaves=12,
)


# ---------------------------------------------------------------------------
# IP: store._valid_ipv4 — канонический IPv4 или пустая строка, без падений.
# ---------------------------------------------------------------------------
@settings(**FAZZ)
@given(ANY_VALUE)
def test_fuzz_valid_ipv4_never_crashes(value):
    result = _valid_ipv4(value)
    assert isinstance(result, str)
    if result:
        # принято — значит канонический IPv4, повторяемо парсится ipaddress
        assert str(ipaddress.IPv4Address(result)) == result


@pytest.mark.parametrize("value,expected", [
    ("0.0.0.0", "0.0.0.0"),
    ("255.255.255.255", "255.255.255.255"),
    ("10.0.0.1", "10.0.0.1"),
    ("  10.0.0.1  ", "10.0.0.1"),
    ("::ffff:1.2.3.4", ""),        # IPv4-mapped — не IPv4 для сканера
    ("10.0.0.1/24", ""),           # CIDR — не адрес
    ("256.1.1.1", ""),
    ("1.2.3.4.5", ""),
    ("", ""),
    (None, ""),
    (12345, ""),
    (b"10.0.0.1", ""),
])
def test_valid_ipv4_boundaries(value, expected):
    assert _valid_ipv4(value) == expected


# ---------------------------------------------------------------------------
# MAC: collector._normalize_mac — канонический MAC или "", мусор не проходит.
# ---------------------------------------------------------------------------
@settings(**FAZZ)
@given(PARSER_TEXT)
def test_fuzz_normalize_mac_rejects_garbage(value):
    mac = _normalize_mac(value)
    assert mac == "" or MAC_CANONICAL_RE.fullmatch(mac)


@settings(**FAZZ)
@given(st.lists(
    st.one_of(PARSER_TEXT, st.none(), st.integers(), st.binary(max_size=8)),
    max_size=6,
))
def test_fuzz_normalize_macs_list_never_crashes(macs):
    result = _normalize_macs(macs)
    assert isinstance(result, list)
    assert all(isinstance(mac, str) for mac in result)
    # порядок сохраняется, дубликаты отсеиваются
    assert len(result) == len(set(result))


@pytest.mark.parametrize("value,expected", [
    ("aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF"),
    ("AA-BB-CC-DD-EE-FF", "AA:BB:CC:DD:EE:FF"),
    (" aa:bb:cc:dd:ee:ff ", "AA:BB:CC:DD:EE:FF"),
    ("00:00:00:00:00:00", "00:00:00:00:00:00"),
    ("ff:ff:ff:ff:ff:ff", "FF:FF:FF:FF:FF:FF"),
    ("aa:bb:cc:dd:ee", ""),          # 5 групп
    ("aa:bb:cc:dd:ee:ff:gg", ""),    # 7 групп
    ("gg:hh:ii:jj:kk:ll", ""),       # не-шестнадцатеричные
    ("aa:bb:cc:dd:ee:ff:00", ""),
    ("", ""),
    (None, ""),
    (12345, ""),
])
def test_normalize_mac_boundaries(value, expected):
    assert _normalize_mac(value) == expected


# ---------------------------------------------------------------------------
# Регулярки assets.py: совпадение означает действительно IPv4-подобную
# структуру из 4 групп по 1–3 цифры / MAC из 6 пар.
# ---------------------------------------------------------------------------
@settings(**FAZZ)
@given(PARSER_TEXT)
def test_fuzz_assets_regexes_never_crash(value):
    mac_match = _MAC_RE.match(value)
    ip_match = _IP_RE.match(value)
    if mac_match is not None:
        assert MAC_CANONICAL_RE.fullmatch(value.upper().replace("-", ":"))
    if ip_match is not None:
        parts = value.split(".")
        assert len(parts) == 4
        assert all(p.isdigit() and 1 <= len(p) <= 3 for p in parts)


# ---------------------------------------------------------------------------
# CIDR: freeips.ReservedRanges.parse — адрес/CIDR/диапазон или ValueError.
# ---------------------------------------------------------------------------
@settings(**FAZZ)
@given(st.lists(PARSER_TEXT, max_size=3))
def test_fuzz_reserved_ranges_parse(specs):
    try:
        ranges = ReservedRanges.parse(specs)
    except ValueError:
        return  # ожидаемая доменная ошибка — мусор отклонён
    for start, end in ranges._ranges:
        # интервалы приведены к целым адресам и упорядочены
        assert isinstance(start, int) and isinstance(end, int)
        assert 0 <= start <= end <= 2 ** 128


@pytest.mark.parametrize("spec", [
    "10.0.0.1",
    "10.0.0.0/28",
    "0.0.0.0/0",
    "255.255.255.255/32",
    "10.0.0.10-10.0.0.20",
    "::1",
    "fe80::/64",
])
def test_reserved_ranges_accepts_valid(spec):
    assert bool(ReservedRanges.parse([spec]))


@pytest.mark.parametrize("spec", [
    "10.0.0.0/33",
    "10.0.0.0/-1",
    "10.0.0.0/abc",
    "10.0.0.20-10.0.0.10",   # начало больше конца
    "10.0.0.1-::1",          # разные семейства
    "bogus",
    "10.0.0.0/24/24",
    "-",
])
def test_reserved_ranges_rejects_invalid(spec):
    with pytest.raises(ValueError):
        ReservedRanges.parse([spec])


# ---------------------------------------------------------------------------
# CIDR: utils.check_subnet_matches — некорректная подсеть не роняет сканер.
# ---------------------------------------------------------------------------
@settings(**FAZZ)
@given(PARSER_TEXT, PARSER_TEXT)
def test_fuzz_check_subnet_matches_never_crashes(subnet, network):
    result = check_subnet_matches(subnet, [{"name": "eth0",
                                            "network": network}])
    assert isinstance(result, list)


def test_check_subnet_matches_boundaries():
    ifaces = [{"name": "eth0", "network": "10.0.0.0"}]
    assert check_subnet_matches("10.0.0.0/24", ifaces) == ifaces
    assert check_subnet_matches("10.0.0.0/32", ifaces) == ifaces
    assert check_subnet_matches("192.168.0.0/24", ifaces) == []
    assert check_subnet_matches("garbage", ifaces) == []
    assert check_subnet_matches("10.0.0.0/33", ifaces) == []
    assert check_subnet_matches("", ifaces) == []


# ---------------------------------------------------------------------------
# CIDR из конфигурации: settings.get_scan_subnets — нормализация или
# ValueError с именем проблемы; канонический CIDR повторяемо парсится.
# ---------------------------------------------------------------------------
@settings(**FAZZ)
@given(st.lists(PARSER_TEXT, max_size=4), st.text(max_size=32))
def test_fuzz_get_scan_subnets(specs, fallback):
    mapping = {"scan.subnets": specs, "scan.subnet": fallback}
    original = ncheck_settings.get

    def fake_get(dotted, default=None):
        return mapping.get(dotted, default)

    ncheck_settings.get = fake_get
    try:
        result = ncheck_settings.get_scan_subnets()
    except ValueError:
        return  # мусор отклонён с внятной ошибкой — штатное поведение
    finally:
        ncheck_settings.get = original
    assert result, "пустой результат при непустом входе невозможен"
    seen = set()
    for subnet in result:
        network = ipaddress.ip_network(subnet, strict=False)
        assert str(network) == subnet, "результат не каноничен"
        assert subnet not in seen
        seen.add(subnet)


# ---------------------------------------------------------------------------
# Версии агента: updater.parse_version — кортеж целых или None.
# ---------------------------------------------------------------------------
@settings(**FAZZ)
@given(ANY_VALUE)
def test_fuzz_parse_version(value):
    result = parse_version(value)
    assert result is None or (
        isinstance(result, tuple)
        and result
        and all(isinstance(part, int) and part >= 0 for part in result)
    )


# ---------------------------------------------------------------------------
# JSON payload'ы агента: validate_report_payload — ReportValidationError
# или неизменённый payload со внятной структурой.
# ---------------------------------------------------------------------------
@settings(**FAZZ)
@given(JSON_VALUES)
def test_fuzz_validate_report_payload_never_crashes(payload):
    try:
        result = validate_report_payload(payload)
    except ReportValidationError:
        return  # ожидаемая доменная ошибка — невалидный отчёт отклонён
    # принятый отчёт — не мусор: объект со схемой, датой и инвентарём
    assert result is payload
    assert isinstance(payload, dict)
    assert payload.get("schema_version") == REPORT_SCHEMA_VERSION
    assert _valid_iso(payload.get("collected_at"))
    assert isinstance(payload.get("inventory"), dict)
    assert isinstance(payload["inventory"].get("hostname"), str)


@settings(**FAZZ)
@given(JSON_VALUES)
def test_fuzz_validation_does_not_mutate_payload(payload):
    snapshot = copy.deepcopy(payload)
    try:
        validate_report_payload(payload)
    except ReportValidationError:
        pass
    assert payload == snapshot


@pytest.mark.parametrize("payload", [
    None, [], "строка", 42, True, {},
    {"schema_version": 2},
    {"schema_version": "1"},
    {"schema_version": True},
    {"schema_version": [1]},
    {"schema_version": 1, "collected_at": "вчера"},
    {"schema_version": 1, "collected_at": "",
     "inventory": {"hostname": "h"}},
    {"schema_version": 1, "collected_at": "2026-01-01T00:00:00Z",
     "inventory": []},
    {"schema_version": 1, "collected_at": "2026-01-01T00:00:00Z",
     "inventory": {"hostname": "h", "primary_ip": "::ffff:1.2.3.4"}},
    {"schema_version": 1, "collected_at": "2026-01-01T00:00:00Z",
     "inventory": {"hostname": "h", "primary_ip": "256.0.0.1"}},
    {"schema_version": 1, "collected_at": "2026-01-01T00:00:00Z",
     "inventory": {"hostname": "h", "macs": "не список"}},
    {"schema_version": 1, "collected_at": "2026-01-01T00:00:00Z",
     "inventory": {"hostname": "h", "macs": [{"вложенный": "объект"}]}},
])
def test_junk_payloads_rejected(payload):
    with pytest.raises(ReportValidationError):
        validate_report_payload(payload)


def test_valid_payload_boundaries_pass():
    """Граничные, но корректные значения приняты."""
    base = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "collected_at": "2026-01-01T00:00:00Z",
        "inventory": {"hostname": "pc", "primary_ip": "0.0.0.0"},
    }
    assert validate_report_payload(copy.deepcopy(base))["inventory"]
    base["inventory"]["primary_ip"] = "255.255.255.255"
    assert validate_report_payload(copy.deepcopy(base))


# ---------------------------------------------------------------------------
# Сервер: /api/v1/agents/report на мусоре — только 200/400, никогда 500.
# ---------------------------------------------------------------------------
@pytest.fixture
def report_endpoint(tmp_db_path):
    """test_client + токен одобренного агента (открытый режим, без лимитов)."""
    store.init_server_db(tmp_db_path)
    conn = store.get_server_connection(tmp_db_path)
    try:
        store.create_enroll_request(conn, "req-fuzz", hostname="fuzz-host")
        store.approve_enroll_request(conn, "req-fuzz")
        token = store.get_enroll_request(conn, "req-fuzz")["agent_token"]
    finally:
        conn.close()
    app = create_app(db_path=tmp_db_path, auth_required=False,
                     rate_limit_enabled=False, history_limit=100)
    app.config.update(TESTING=True)
    return app.test_client(), token


@settings(max_examples=200, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(JSON_VALUES)
def test_fuzz_report_endpoint_never_500s(report_endpoint, payload):
    client, token = report_endpoint
    response = client.post(
        "/api/v1/agents/report", json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    # либо валидный отчёт (200), либо корректная ошибка валидации (400);
    # паника/500 недопустима
    assert response.status_code in (200, 400)
    if response.status_code == 400:
        assert response.get_json()["ok"] is False


@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.binary(max_size=4096))
def test_fuzz_report_raw_body_never_500s(report_endpoint, body):
    """Сырой бинарный мусор вместо JSON — 400, не 500."""
    client, token = report_endpoint
    response = client.post(
        "/api/v1/agents/report", data=body,
        content_type="application/json",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 400
    assert response.get_json()["ok"] is False
# ---------------------------------------------------------------------------
# Регрессии найденных фаззингом багов (п. 3.5): unicode-цифры «²»/«１»
# проходят str.isdigit(), но int() принимает только ASCII-цифры —
# парсеры не должны падать ValueError на таких значениях.
# ---------------------------------------------------------------------------
def test_regression_parse_version_unicode_digits():
    assert parse_version("²") is None
    assert parse_version("１.２") is None
    assert parse_version("2.10.0") == (2, 10, 0)


def test_regression_ip_sort_key_unicode_digits():
    assert store._ip_sort_key("².0.0.1") == (1, "².0.0.1")
    assert store._ip_sort_key("10.0.0.1") == (0, (10, 0, 0, 1), "")


def test_regression_find_device_unicode_digit_id(tmp_path):
    """Поиск устройства по «id» из unicode-цифр — не падение, а None."""
    path = str(tmp_path / "fuzz-assets.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        assert assets.find_device(conn, "²") is None
        assert assets.find_device(conn, "999999") is None
    finally:
        conn.close()
