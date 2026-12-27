#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты классификации устройств (``ncheck/classifier.py``).

Проверяются обе ветки правил (порты и OUI), запреты портов, приоритет
порт-правил над OUI и пустой ввод. Сеть и файлы не участвуют.
"""

from ncheck.classifier import DEVICE_TYPE_RU, DEVICE_TYPE_RULES, classify_device


def _ports(*numbers):
    return [{"port": number} for number in numbers]


def test_port_rules_first_match_wins():
    assert classify_device(_ports(515, 631, 9100)) == ("printer", 0.95)
    assert classify_device(_ports(631, 9100)) == ("printer", 0.90)
    assert classify_device(_ports(515, 9100)) == ("printer", 0.85)
    assert classify_device(_ports(631)) == ("printer", 0.65)
    assert classify_device(_ports(5060)) == ("ip_phone", 0.90)
    assert classify_device(_ports(5061)) == ("ip_phone", 0.90)
    assert classify_device(_ports(53, 88, 389)) == ("domain_controller", 0.98)
    assert classify_device(_ports(139, 445, 5000)) == ("nas", 0.70)
    assert classify_device(_ports(554)) == ("webcam", 0.85)
    assert classify_device(_ports(22)) == ("linux_server", 0.55)
    assert classify_device(_ports(5900)) == ("vnc_device", 0.50)
    # 139 блокирует linux_server (запрет) — срабатывает сетевое правило.
    assert classify_device(_ports(22, 23, 80, 139)) == ("network_device", 0.50)


def test_forbidden_ports_block_rule():
    # 53 запрещён правилам windows_pc — побеждает контроллер домена.
    assert classify_device(_ports(135, 139, 445, 53)) == (
        "domain_controller", 0.75
    )
    # 22+445 не подпадает под linux_server (запрет 445).
    assert classify_device(_ports(22, 445))[0] != "linux_server"


def test_windows_pc_variants():
    assert classify_device(_ports(135, 139, 445)) == ("windows_pc", 0.88)
    assert classify_device(_ports(445, 3389)) == ("windows_pc", 0.82)
    assert classify_device(_ports(135, 445)) == ("windows_pc", 0.75)


def test_non_dict_entries_are_ignored():
    mixed = ["строка", 42, {}, {"service": "http"}, {"port": 631}]

    assert classify_device(mixed) == ("printer", 0.65)


def test_oui_network_device():
    for vendor in ("Zyxel", "Mikrotik", "TP-Link", "Ubiquiti",
                   "Cisco Systems", "Aruba", "Netgear", "D-Link",
                   "RouterBoard"):
        assert classify_device([], vendor) == ("network_device", 0.65)


def test_oui_ip_phones():
    for vendor in ("Yealink", "Polycom", "Grandstream", "Avaya", "Snom"):
        assert classify_device([], vendor) == ("ip_phone", 0.70)


def test_oui_printers():
    for vendor in ("Canon", "Pantum", "Epson", "Brother", "Xerox",
                   "Kyocera", "Sharp", "Ricoh"):
        assert classify_device([], vendor) == ("printer", 0.60)


def test_hp_only_with_printer_ports():
    # HP без портов принтера — не классифицируется.
    assert classify_device([], "HP Inc.") == ("", 0.0)
    # 9100 в одиночку не образует порт-правило -> срабатывает OUI-ветка HP.
    assert classify_device(_ports(9100), "HP Inc.") == ("printer", 0.70)
    assert classify_device(_ports(515), "Hewlett-Packard") == ("printer", 0.70)


def test_port_rules_beat_oui():
    # 631 образует порт-правило printer раньше, чем OUI Yealink.
    assert classify_device(_ports(515, 631), "YEALINK") == ("printer", 0.65)


def test_empty_input():
    assert classify_device([]) == ("", 0.0)
    assert classify_device([], "") == ("", 0.0)
    assert classify_device([], None) == ("", 0.0)
    assert classify_device([], "Apple Inc") == ("", 0.0)


def test_every_rule_type_has_russian_label():
    types_in_rules = {rule[0] for rule in DEVICE_TYPE_RULES}

    assert types_in_rules <= set(DEVICE_TYPE_RU)
