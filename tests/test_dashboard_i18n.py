#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Интернационализация дашборда (направление 5, пункт 5.6 плана развития).

Лёгкий i18n без внешних фреймворков: словари UI (ru/en) живут в
``web-src/dashboard.js`` (и в собранном артефакте
``ncheck/web/dashboard.html``), переключатель языка — в шапке
(``id="lang-btn"``), выбор хранится в localStorage (``ncheck_lang``),
язык по умолчанию — ru.

Контракт:
- API продолжает отдавать коды статусов/типов событий — слой подписей
  живёт только в дашборде, серверные контракты не меняются;
- русские подписи статусов устройств соответствуют
  ``ncheck/config.py STATUS_RU`` (сверка ниже);
- словари полны: каждый ключ ru имеет пару en и наоборот (формы
  множественного числа ``.one/.few/.many`` и ``.one/.other``
  нормализуются к базовому ключу);
- плейсхолдеры ``{имя}`` в строках пары ru/en совпадают.

Сообщения сервера (ошибки API, Excel/PDF-отчёты) осознанно оставлены
на русском — см. docs/development.md («Локализация дашборда»).
"""

import json
import re
from pathlib import Path

from ncheck.config import STATUS_RU

ROOT = Path(__file__).resolve().parent.parent
ARTIFACT = ROOT / "ncheck" / "web" / "dashboard.html"
SOURCES_JS = ROOT / "web-src" / "dashboard.js"
SOURCES_HTML = ROOT / "web-src" / "dashboard.html"

BEGIN_MARKER = "// I18N-DICTIONARY-BEGIN"
END_MARKER = "// I18N-DICTIONARY-END"

PLURAL_SUFFIXES = (".one", ".few", ".many", ".other")
PLACEHOLDER_RE = re.compile(r"\{(\w+)\}")

SOURCES = (SOURCES_JS, ARTIFACT)


def _extract_dictionary(text):
    """Возвращает словарь I18N между маркерами (блок — валидный JSON).

    raw_decode парсит объект до закрывающей скобки: значения содержат
    плейсхолдеры {имя} и знаки препинания, поэтому искать разделитель
    вручную нельзя.
    """
    start = text.index(BEGIN_MARKER) + len(BEGIN_MARKER)
    end = text.index(END_MARKER, start)
    block = text[start:end]
    prefix = "const I18N = "
    assert prefix in block, "в блоке словаря нет объявления const I18N"
    raw = block[block.index(prefix) + len(prefix):]
    dictionary, _ = json.JSONDecoder().raw_decode(raw)
    return dictionary


def _base_keys(mapping):
    """Ключи без суффиксов форм множественного числа."""
    base = set()
    for key in mapping:
        for suffix in PLURAL_SUFFIXES:
            if key.endswith(suffix):
                key = key[: -len(suffix)]
                break
        base.add(key)
    return base


def test_dictionary_present_in_sources_and_artifact():
    """Словарь есть и в частях, и в собранном артефакте."""
    for path in SOURCES:
        text = path.read_text(encoding="utf-8")
        assert BEGIN_MARKER in text, path
        assert END_MARKER in text, path


def test_dictionary_languages_and_completeness():
    """Только ru/en; наборы ключей пар полностью (парность 5.6)."""
    for path in SOURCES:
        dictionary = _extract_dictionary(path.read_text(encoding="utf-8"))
        assert set(dictionary) == {"ru", "en"}, path
        ru_base = _base_keys(dictionary["ru"])
        en_base = _base_keys(dictionary["en"])
        assert ru_base == en_base, (
            f"{path}: расхождение ключей ru/en: "
            f"только в ru={sorted(ru_base - en_base)}, "
            f"только в en={sorted(en_base - ru_base)}"
        )
        for lang in ("ru", "en"):
            for key, value in dictionary[lang].items():
                assert isinstance(value, str) and value.strip(), (lang, key)


def test_dictionary_identical_in_sources_and_artifact():
    """Артефакт несёт тот же словарь, что и web-src (сборка не расходится)."""
    source = _extract_dictionary(SOURCES_JS.read_text(encoding="utf-8"))
    artifact = _extract_dictionary(ARTIFACT.read_text(encoding="utf-8"))
    assert source == artifact


def test_device_status_labels_derive_from_status_ru():
    """Русские подписи статусов устройств — из STATUS_RU (п. 5.6)."""
    dictionary = _extract_dictionary(ARTIFACT.read_text(encoding="utf-8"))
    for code, ru_label in STATUS_RU.items():
        key = f"status.device.{code}"
        assert dictionary["ru"].get(key) == ru_label.capitalize(), key
        assert dictionary["en"].get(key), key
    # Английские подписи — с заглавной буквы (стиль бейджей).
    for key in ("status.device.occupied", "status.device.conflict",
                "status.device.offline", "status.device.free"):
        label = dictionary["en"][key]
        assert label[0].isupper(), key


def test_status_labels_have_badge_domains():
    """Слой статусов знает домены устройств и агентов (код → подпись)."""
    text = ARTIFACT.read_text(encoding="utf-8")
    assert "DEVICE_STATUS_INFO" in text
    assert "AGENT_STATUS_INFO" in text
    assert "LEGACY_STATUS_RU" in text  # легаси-метки нормализуются в коды
    # Бейджи вызываются с доменом: устройства и агенты.
    assert "badge(device.status, 'device')" in text
    assert "badge(agent.status, 'agent')" in text


def test_default_language_ru_and_storage():
    """Язык по умолчанию — ru; выбор хранится в ncheck_lang."""
    for path in SOURCES:
        text = path.read_text(encoding="utf-8")
        assert "const DEFAULT_LANG = 'ru';" in text
        assert "const LANG_STORAGE = 'ncheck_lang';" in text
        assert "const LANGUAGES = ['ru', 'en'];" in text


def test_language_switch_in_header():
    """Переключатель — в шапке; переключение перерисовывает интерфейс."""
    text = ARTIFACT.read_text(encoding="utf-8")
    header = text.split('<div class="top-actions">', 1)[1] \
        .split("</header>", 1)[0]
    assert 'id="lang-btn"' in header
    assert "toggleLanguage" in text
    assert "applyLanguageChrome" in text
    assert "applyStaticTranslations" in text
    # Статические подписи HTML помечены атрибутами словаря.
    assert 'data-i18n="header.subtitle"' in text
    assert 'data-i18n="tab.devices"' in text


def test_static_html_defaults_are_russian():
    """Скелет по-русски: без JS и при ru язык остаётся прежним."""
    text = SOURCES_HTML.read_text(encoding="utf-8")
    assert '<html lang="ru">' in text
    assert "Центр мониторинга сети и инвентаризации компьютеров" in text
    assert "Здоровье сервера" in text


def test_api_filter_contract_unchanged():
    """Фильтры по-прежнему отправляют коды (контракт API не тронут)."""
    text = ARTIFACT.read_text(encoding="utf-8")
    for value in ("occupied", "conflict", "offline"):
        assert f'<option value="{value}"' in text, value
    assert '<option value="IP_CONFLICT"' in text
    assert '<option value="DEVICE_NEW"' in text


def test_placeholder_pairs_match():
    """Плейсхолдеры {имя} в строках ru/en одного ключа совпадают."""
    dictionary = _extract_dictionary(ARTIFACT.read_text(encoding="utf-8"))
    for key, ru_value in dictionary["ru"].items():
        en_value = dictionary["en"].get(key)
        if en_value is None:
            continue  # формы мн. числа без пары проверяются полнотой выше
        ru_placeholders = set(PLACEHOLDER_RE.findall(ru_value))
        en_placeholders = set(PLACEHOLDER_RE.findall(en_value))
        assert ru_placeholders == en_placeholders, key


def test_no_api_key_storage_regression():
    """Соседний контракт (п. 4.8): ключ по-прежнему не в localStorage."""
    for path in SOURCES:
        text = path.read_text(encoding="utf-8")
        assert "ncheck_api_key" not in text, path
        assert "saveApiKey" not in text, path
        assert "getApiKey" not in text, path
