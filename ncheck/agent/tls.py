#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TLS-параметры запросов агента к серверу (проверка ЦС + mTLS, п. 4.2).

Общий модуль для ``client.py`` и ``updater.py``: состояние агента
(``verify``, ``client_cert``/``client_key``) превращается в kwargs
библиотеки ``requests`` (``verify``/``cert``), чтобы ВСЕ запросы агента
к серверу — enroll, конфигурация, отчёты, статус обновлений и
скачивание сборок — использовали одни и те же TLS-настройки.

Пара клиентского сертификата задаётся при регистрации агента
(``ncheck-agent enroll --client-cert/--client-key``) и сохраняется в
файл состояния; сервер при этом сверяет сертификат с клиентским ЦС
(``server.ssl.client_ca_file``).
"""

from pathlib import Path


def normalize_client_cert(client_cert, client_key):
    """Проверяет пару клиентского сертификата/ключа и готовит пути.

    Обе части задаются вместе или обе отсутствуют; файлы должны
    существовать (``~`` раскрывается). Возвращает ``(cert, key)``
    либо ``None``, если пара не задана. Проблемы описаны в
    ``ValueError`` — их печатает CLI как «некорректные параметры».
    """
    if bool(client_cert) != bool(client_key):
        raise ValueError(
            "Клиентский сертификат и ключ задаются вместе: "
            "--client-cert и --client-key"
        )
    if not client_cert:
        return None
    cert_path = Path(client_cert).expanduser()
    key_path = Path(client_key).expanduser()
    for path in (cert_path, key_path):
        if not path.is_file():
            raise ValueError(f"Файл не найден: {path}")
    return str(cert_path), str(key_path)


def tls_request_options(state):
    """TLS-параметры requests (``verify``/``cert``) из состояния агента.

    ``verify`` — проверка сервера: ``True`` (системное хранилище ЦС),
    ``False`` (``--insecure``) или путь к PEM ЦС (``--ca-cert``);
    ``cert`` — пара клиентского сертификата для mTLS
    (``client_cert``/``client_key`` в файле состояния).
    """
    options = {"verify": state.get("verify", True)}
    cert = state.get("client_cert")
    if cert:
        key = state.get("client_key")
        options["cert"] = (str(cert), str(key)) if key else str(cert)
    return options
