#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R10: единый источник дефолтов конфигурации.

``config.toml.example`` и сниппет README генерируются из
``settings.DEFAULT_CONFIG`` скриптом ``scripts/gen_config_example.py``;
эти тесты гарантируют отсутствие рассинхрона и работают в CI.
"""

import importlib.util
import tomllib
from pathlib import Path

from ncheck import settings

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_PATH = ROOT / "config.toml.example"
README_PATH = ROOT / "README.md"
GENERATOR_PATH = ROOT / "scripts" / "gen_config_example.py"

MARKER_START = "<!-- NETWORKCHECK:CONFIG-SNIPPET:START -->"
MARKER_END = "<!-- NETWORKCHECK:CONFIG-SNIPPET:END -->"


def _load_generator():
    """Загружает модуль генератора по пути (scripts/ — не пакет)."""
    spec = importlib.util.spec_from_file_location(
        "gen_config_example", GENERATOR_PATH
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_example_parses_and_matches_defaults():
    """config.toml.example — валидный TOML и точное совпадение с дефолтами."""
    with open(EXAMPLE_PATH, "rb") as fh:
        parsed = tomllib.load(fh)

    assert parsed == settings.DEFAULT_CONFIG


def test_readme_snippet_matches_defaults():
    """Сниппет README между маркерами — тот же словарь, что и дефолты."""
    text = README_PATH.read_text(encoding="utf-8")
    assert MARKER_START in text
    assert MARKER_END in text

    block = text.split(MARKER_START, 1)[1].split(MARKER_END, 1)[0]
    start = block.index("```toml") + len("```toml")
    end = block.index("```", start)
    parsed = tomllib.loads(block[start:end])

    assert parsed == settings.DEFAULT_CONFIG


def test_files_are_up_to_date_with_generator():
    """Файлы regeneration-совместимы: генератор ничего не изменил бы."""
    gen = _load_generator()

    assert EXAMPLE_PATH.read_text(encoding="utf-8") == gen.render_example()

    readme = README_PATH.read_text(encoding="utf-8")
    begin = readme.index(MARKER_START)
    finish = readme.index(MARKER_END) + len(MARKER_END)
    assert readme[begin:finish] == gen.render_readme_region().removesuffix("\n")


def test_lookup_default_finds_values():
    """_lookup_default достаёт значения из DEFAULT_CONFIG."""
    value, found = settings._lookup_default("limits.arp_workers")
    assert found
    assert value == settings.DEFAULT_CONFIG["limits"]["arp_workers"]

    value, found = settings._lookup_default("limits.nonexistent")
    assert not found
    assert value is None


def test_get_uses_default_config_when_key_missing(monkeypatch):
    """get() при урезанной конфигурации берёт дефолт из DEFAULT_CONFIG (R10)."""
    monkeypatch.setattr(settings, "_CONFIG", {"scan": {"subnet": "10.0.0.0/24"}})

    assert settings.get("limits.chunk_size") == settings.DEFAULT_CONFIG["limits"]["chunk_size"]
    assert settings.get("server.port") == settings.DEFAULT_CONFIG["server"]["port"]
    assert settings.get("totally.unknown.key", "fallback") == "fallback"
