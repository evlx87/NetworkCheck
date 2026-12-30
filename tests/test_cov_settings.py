#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Целевое покрытие ``ncheck/settings.py`` (задача покрытия).

Ветки: fallback tomllib → tomli → None (30–34), маскирование секретов
в ``_masked_summary`` (207–217), ``env_log_level`` (231–249) и
DEBUG-лог «Конфигурация загружена» в ``load_config`` (454). Reload
модуля восстанавливается вручную (``settings.tomllib``), кэш
конфигурации сбрасывается штатно; рабочий config.toml только читается,
запись не выполняется, сеть не используется.
"""

import builtins
import importlib
import logging

import ncheck.settings as settings


class TestTomllibFallback:
    """30–34: ни tomllib, ни tomli не импортируются → tomllib is None."""

    def test_missing_toml_modules_give_none(self, monkeypatch):
        original = settings.tomllib
        real_import = builtins.__import__

        def blocked(name, *args, **kwargs):
            if name in ("tomllib", "tomli"):
                raise ModuleNotFoundError(
                    f"No module named {name!r}", name=name
                )
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", blocked)
        importlib.reload(settings)
        try:
            assert settings.tomllib is None
        finally:
            # Ручное восстановление без повторного reload (по рецепту).
            settings.tomllib = original


class TestMaskedSummary:
    """207–217: секреты по имени ключа → '***', пустое и URL — как есть."""

    def test_masks_secret_keys_recursively(self):
        cfg = {
            "notifications": {
                "telegram_bot_token": "s3cr3t-value",
                "smtp_password": "",
                "webhook_url": "https://example.com/hook?t=token-value",
            },
            "api_key": "plain-secret",
            "limits": {"chunk_size": 64},
        }
        masked = settings._masked_summary(cfg)
        assert masked["notifications"]["telegram_bot_token"] == "***"
        assert masked["notifications"]["smtp_password"] == ""
        assert (
            masked["notifications"]["webhook_url"]
            == "https://example.com/hook?t=token-value"
        )
        assert masked["api_key"] == "***"
        assert masked["limits"]["chunk_size"] == 64

    def test_non_dict_values_pass_through(self):
        assert settings._masked_summary("scalar") == "scalar"
        assert settings._masked_summary(None) is None


class TestEnvLogLevel:
    """231–249: имена уровней, числа, некорректные значения и дефолт."""

    def test_named_levels_are_case_insensitive(self, monkeypatch):
        monkeypatch.setenv("NCHECK_LOG_LEVEL", "debug")
        assert settings.env_log_level() == logging.DEBUG
        monkeypatch.setenv("NCHECK_LOG_LEVEL", "CRITICAL")
        assert settings.env_log_level() == logging.CRITICAL

    def test_numeric_level(self, monkeypatch):
        monkeypatch.setenv("NCHECK_LOG_LEVEL", "10")
        assert settings.env_log_level() == 10

    def test_invalid_value_warns_and_uses_default(
            self, monkeypatch, caplog):
        monkeypatch.setenv("NCHECK_LOG_LEVEL", "abc")
        with caplog.at_level(logging.WARNING, logger="ncheck.settings"):
            result = settings.env_log_level(default=logging.INFO)
        assert result == logging.INFO
        warnings = [
            record.getMessage() for record in caplog.records
            if record.name == "ncheck.settings"
            and record.levelno == logging.WARNING
        ]
        assert any("NCHECK_LOG_LEVEL" in message for message in warnings)

    def test_unset_or_empty_uses_default(self, monkeypatch):
        monkeypatch.delenv("NCHECK_LOG_LEVEL", raising=False)
        assert (
            settings.env_log_level(default=logging.WARNING)
            == logging.WARNING
        )
        monkeypatch.setenv("NCHECK_LOG_LEVEL", "")
        assert (
            settings.env_log_level(default=logging.WARNING)
            == logging.WARNING
        )


class TestLoadConfigDebugLog:
    """454: DEBUG «Конфигурация загружена» с маскированными секретами."""

    def test_debug_message_masks_secrets(
            self, monkeypatch, tmp_path, caplog):
        cfg_file = tmp_path / "isolated.toml"
        cfg_file.write_text(
            '[notifications]\ntelegram_bot_token = "topsecret-token"\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("NCHECK_CONFIG", str(cfg_file))
        with caplog.at_level(logging.DEBUG, logger="ncheck.settings"):
            cfg = settings.load_config(force=True)
        try:
            assert (
                cfg["notifications"]["telegram_bot_token"]
                == "topsecret-token"
            )
            path = settings.config_path()
            assert path is not None and path.endswith("isolated.toml")
            messages = [
                record.getMessage() for record in caplog.records
                if record.name == "ncheck.settings"
                and record.levelno == logging.DEBUG
            ]
            loaded = [
                message for message in messages
                if "Конфигурация загружена" in message
            ]
            assert loaded, "DEBUG-запись о загрузке конфигурации отсутствует"
            assert any("***" in message for message in loaded)
            assert all("topsecret-token" not in m for m in messages)
        finally:
            monkeypatch.delenv("NCHECK_CONFIG", raising=False)
            settings.reset_settings()
