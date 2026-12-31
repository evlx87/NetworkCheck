#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TLS-контекст встроенного сервера: серверный сертификат + mTLS (п. 4.2).

Промышленный WSGI-сервер waitress TLS не терминирует (ограничение
самого waitress; см. docs/security.md): TLS завершает либо встроенный
сервер Flask (``ncheck-server serve`` без установленного waitress),
либо reverse proxy перед сервером. Этот модуль собирает
``ssl.SSLContext`` для встроенного сервера, включая опциональную
проверку клиентских сертификатов агентов (mutual TLS).

Выбор ``verify_mode`` (п. 4.2):

- ``require_client_cert=True`` — обязателен ``client_ca_file`` (иначе
  ``ValueError``), ``verify_mode = ssl.CERT_REQUIRED``: строгий mTLS —
  сервер отклоняет рукопожатия агентов без действительного клиентского
  сертификата. Вариант ``CERT_OPTIONAL`` как режим по умолчанию отклонён:
  он позволял бы обходить проверку просто не предъявлять сертификат, и
  смысл «сервер проверяет агента» терялся бы.
- ``client_ca_file`` задан, но ``require_client_cert=False`` —
  ``verify_mode = ssl.CERT_OPTIONAL``: переходный режим — сервер
  проверяет предъявленный сертификат, но не блокирует агентов без него
  (постепенный включение mTLS без простоя отчётов).
- ни ``client_ca_file``, ни ``require_client_cert`` не заданы —
  клиентские сертификаты не запрашиваются (поведение как до п. 4.2).
"""

import ssl


def build_server_ssl_context(cert_file, key_file, client_ca_file=None,
                             require_client_cert=False):
    """Собирает ``ssl.SSLContext`` для встроенного HTTPS-сервера.

    :param cert_file: PEM-сертификат сервера (``serve --cert``).
    :param key_file: приватный ключ сервера (``serve --key``).
    :param client_ca_file: PEM клиентского ЦС для проверки сертификатов
        агентов (``serve --client-ca`` / ``server.ssl.client_ca_file``).
    :param require_client_cert: требует ли сервер клиентский сертификат
        (``serve --require-client-cert`` / ``server.ssl.require_client_cert``).

    Бросает ``ValueError`` при ``require_client_cert=True`` без
    ``client_ca_file``; ошибки загрузки файлов прокидывает как есть
    (``OSError``/``ssl.SSLError``) — CLI переводит их в понятное
    сообщение до старта сервера.
    """
    if require_client_cert and not client_ca_file:
        raise ValueError(
            "require_client_cert требует клиентский ЦС: укажите "
            "--client-ca FILE или server.ssl.client_ca_file"
        )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    if client_ca_file:
        ctx.load_verify_locations(cafile=client_ca_file)
        ctx.verify_mode = (ssl.CERT_REQUIRED if require_client_cert
                           else ssl.CERT_OPTIONAL)
    return ctx
