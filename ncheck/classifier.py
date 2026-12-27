#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — классификация устройств.

Определяет тип устройства по набору открытых портов (правила) и,
если порты не дали результата, по производителю (OUI).

Экспортирует:
  • DEVICE_TYPE_RULES — список правил (можно расширять)
  • classify_device(open_ports, manufacturer="") -> (тип, уверенность)
"""

import logging

logger = logging.getLogger(__name__)


# ---------- Правила классификации ----------
# (тип, обязательные порты, запрещённые порты, уверенность)
# Проверяются по порядку; побеждает первое совпадение.
# Типы устройств — коды (используются в БД и API).
# Русские подписи — в отдельном словаре, только для представления.
DEVICE_TYPE_RULES = [
    ("domain_controller", {53, 88, 389},     set(), 0.98),
    ("domain_controller", {53, 135, 445},    set(), 0.75),
    ("printer",           {515, 631, 9100},  set(), 0.95),
    ("printer",           {631, 9100},       set(), 0.90),
    ("printer",           {515, 9100},       set(), 0.85),
    ("printer",           {631},             set(), 0.65),
    ("ip_phone",          {5060},            set(), 0.90),
    ("ip_phone",          {5061},            set(), 0.90),
    ("nas",               {139, 445, 5000},  set(), 0.70),
    ("webcam",            {554},             set(), 0.85),
    ("windows_pc",        {135, 139, 445},   {53},  0.88),
    ("windows_pc",        {445, 3389},       {53},  0.82),
    ("windows_pc",        {135, 445},        {53},  0.75),
    ("linux_server",      {22},              {139, 445}, 0.55),
    ("network_device",    {22, 23, 80},      set(), 0.50),
    ("vnc_device",        {5900},            set(), 0.50),
    ("web_appliance",     {443},             set(), 0.35),
]

# Русские подписи типов устройств (только представление).
DEVICE_TYPE_RU = {
    "domain_controller": "контроллер домена",
    "printer": "принтер",
    "ip_phone": "IP-телефон",
    "nas": "NAS",
    "webcam": "веб-камера",
    "windows_pc": "Windows ПК",
    "linux_server": "Linux-сервер",
    "network_device": "сетевое устройство",
    "vnc_device": "устройство с VNC",
    "web_appliance": "веб-адаптер",
}


def classify_device(open_ports, manufacturer=""):
    """Определяет тип устройства по набору открытых портов и производителю.

    open_ports — список словарей вида [{"port": 80, "service": "http", ...}, ...]
    manufacturer — строка (OUI-производитель), опционально

    Возвращает кортеж (тип_устройства, уверенность):
        ("printer", 0.95) — если сработало правило по портам
        ("ip_phone", 0.70) — если по OUI
        ("", 0.0) — если ничего не подошло

    Если сработало и правило по портам, и правило по OUI — побеждает
    порт-правило (оно точнее).
    """
    valid_ports = [p for p in open_ports
                   if isinstance(p, dict) and "port" in p]
    invalid_count = len(open_ports) - len(valid_ports)
    if invalid_count:
        logger.debug("классификация: пропущено записей без поля port: %d", invalid_count)
    port_set = {p["port"] for p in valid_ports}
    mfr_lower = (manufacturer or "").lower()
    logger.debug("классификация: порты %s, производитель %r",
                 sorted(port_set), manufacturer)

    # 1) Правила по портам (по порядку — первое совпадение)
    if port_set:
        for dtype, required, forbidden, conf in DEVICE_TYPE_RULES:
            if required.issubset(port_set) and not (forbidden & port_set):
                logger.debug(
                    "порт-правило сработало: тип=%s, уверенность=%.2f, "
                    "требовались порты %s",
                    dtype, conf, sorted(required),
                )
                return dtype, conf

    # 2) Правила по OUI (производитель)
    if mfr_lower:
        # Сетевое оборудование
        if any(k in mfr_lower for k in
               ("zyxel", "routerboard", "mikrotik", "tp-link",
                "ubiquiti", "cisco systems", "aruba", "netgear", "d-link")):
            logger.debug("OUI-признак «сетевое оборудование» (%r): network_device, 0.65", mfr_lower)
            return "network_device", 0.65

        # IP-телефоны
        if any(k in mfr_lower for k in
               ("yealink", "polycom", "grandstream", "avaya", "snom")):
            logger.debug("OUI-признак «IP-телефония» (%r): ip_phone, 0.70", mfr_lower)
            return "ip_phone", 0.70

        # Принтеры (без HP — HP делают и ПК)
        if any(k in mfr_lower for k in
               ("canon", "pantum", "epson", "brother", "xerox",
                "kyocera", "sharp", "ricoh")):
            logger.debug("OUI-признак «принтер» (%r): printer, 0.60", mfr_lower)
            return "printer", 0.60

        # HP — только если есть явные порты принтера
        if "hp" in mfr_lower or "hewlett" in mfr_lower:
            if 631 in port_set or 9100 in port_set or 515 in port_set:
                logger.debug("OUI «HP» и принтер-порты: printer, 0.70")
                return "printer", 0.70
            logger.debug("OUI «HP» без портов 631/9100/515 — тип не присваиваю (у HP бывают и ПК)")

    logger.debug("классификация без результата: порты=%s, OUI=%r",
                 sorted(port_set), manufacturer)
    return "", 0.0


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    # --- Порт-правила ---
    assert classify_device([{"port": 515}, {"port": 631}, {"port": 9100}]) \
           == ("printer", 0.95)
    assert classify_device([{"port": 631}, {"port": 9100}]) \
           == ("printer", 0.90)
    assert classify_device([{"port": 631}]) \
           == ("printer", 0.65)
    assert classify_device([{"port": 5060}]) \
           == ("ip_phone", 0.90)
    assert classify_device([{"port": 53}, {"port": 88}, {"port": 389}]) \
           == ("domain_controller", 0.98)
    assert classify_device([{"port": 135}, {"port": 139}, {"port": 445}]) \
           == ("windows_pc", 0.88)
    # windows_pc: запрет на 53
    assert classify_device([{"port": 135}, {"port": 139},
                            {"port": 445}, {"port": 53}]) \
           == ("domain_controller", 0.75)
    # linux_server: 22 без 139/445
    assert classify_device([{"port": 22}]) \
           == ("linux_server", 0.55)
    # linux_server: 22 + 445 не подпадает под linux_server
    assert classify_device([{"port": 22}, {"port": 445}])[0] != "linux_server"
    print("[✓] Порт-правила классификации — OK")

    # --- OUI-правила ---
    assert classify_device([], "Zyxel Communications Corporation") \
           == ("network_device", 0.65)
    assert classify_device([], "YEALINK(XIAMEN)") \
           == ("ip_phone", 0.70)
    assert classify_device([], "CANON INC.") \
           == ("printer", 0.60)
    assert classify_device([], "HP Inc.") \
           == ("", 0.0)  # HP без портов принтера — не классифицируется
    assert classify_device([{"port": 631}], "HP Inc.") \
           == ("printer", 0.65)  # сработало порт-правило раньше OUI
    print("[✓] OUI-правила классификации — OK")

    # --- Приоритет портов над OUI ---
    # Yealink (обычно ip_phone), но с портами принтера — побеждает printer
    assert classify_device([{"port": 515}, {"port": 631}],
                           "YEALINK")[0] == "printer"
    print("[✓] Приоритет порт > OUI — OK")

    # --- Пустой ввод ---
    assert classify_device([]) == ("", 0.0)
    assert classify_device([], "") == ("", 0.0)
    assert classify_device([], None) == ("", 0.0)
    print("[✓] Пустой ввод — OK")

    print("\nВсе проверки classifier.py пройдены.")
