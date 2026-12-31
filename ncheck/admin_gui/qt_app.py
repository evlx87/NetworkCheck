#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Виджеты PySide6 клиент-администратора NetworkCheck (направление 6.4).

Модуль импортируется только из :func:`ncheck.admin_gui.ui_qt.main` после
проверки доступности PySide6, поэтому верхний импорт Qt здесь допустим.
Покрытие строками не измеряется (см. ``omit`` в pyproject.toml): GUI не
исполняется в CI без дисплея; вся прикладная логика вынесена в
безголовый :mod:`ncheck.admin_gui.core` и покрыта тестами.

Экраны: сводный дашборд «Обзор» (KPI-карточки, план развития 5.4),
заявки на регистрацию (одобрение/отклонение), агенты
(ротация/отзыв токенов, интервал отчётов, push-триггер обновления),
API-ключи (выпуск/отзыв), сборки (загрузка по HTTP, promote/delete),
отчёты (скачивание по сканам), события (журнал с фильтром),
настройки области (глобальные и по агенту).
Одноразовые секреты (токен, сырой API-ключ) показываются ровно один раз
в диалоге и нигде не сохраняются.
"""

import logging
import sys

from PySide6.QtCore import QSettings, QTimer, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ncheck.admin_gui.core import (REPORT_FORMATS, ROLES,
                                   AdminController, overview_cards)
from ncheck.apiclient import ApiClient, ApiClientError

logger = logging.getLogger(__name__)

#: Период автообновления открытой вкладки, мс.
AUTO_REFRESH_MS = 30_000


def _text(value):
    """Безопасное строковое представление значения для ячейки таблицы."""
    if value is None:
        return ""
    return str(value)


class ConnectionDialog(QDialog):
    """Диалог подключения: адрес сервера и API-ключ роли admin."""

    def __init__(self, url="", key=""):
        super().__init__()
        self.setWindowTitle("Подключение к серверу NetworkCheck")
        form = QFormLayout(self)
        self.url_edit = QLineEdit(str(url or ""))
        self.url_edit.setPlaceholderText("http://192.168.1.10:8080")
        self.key_edit = QLineEdit(str(key or ""))
        self.key_edit.setEchoMode(QLineEdit.Password)
        self.key_edit.setPlaceholderText("API-ключ роли admin (можно пусто)")
        form.addRow("Адрес сервера:", self.url_edit)
        form.addRow("API-ключ:", self.key_edit)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        ok_btn = QPushButton()
        cancel_btn = QPushButton(text="Отмена")
        ok_btn.setText("Подключиться")
        ok_btn.clicked.connect(self.accept)
        cancel_btn.clicked.connect(self.reject)
        buttons.addWidget(ok_btn)
        buttons.addWidget(cancel_btn)
        form.addRow(buttons)

    def values(self):
        """Введённые ``(url, key)``; key может быть пустой строкой."""
        return self.url_edit.text().strip(), self.key_edit.text().strip()


class ListTab(QWidget):
    """Универсальная вкладка со списком: таблица + кнопки + обновление."""

    #: Поля строк, отображаемые в таблице (переопределяется наследниками).
    FIELDS = ()

    def __init__(self, controller, title_text):
        super().__init__()
        self.controller = controller
        self.title_text = title_text
        self._items = []
        layout = QVBoxLayout(self)
        self.buttons_row = QHBoxLayout()
        layout.addLayout(self.buttons_row)
        self.table = QTableWidget(0, len(self.FIELDS))
        self.table.setHorizontalHeaderLabels(list(self.FIELDS))
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch
        )
        layout.addWidget(self.table)
        self.refresh_button = QPushButton(text="Обновить")
        self.refresh_button.clicked.connect(self.refresh)
        self.buttons_row.addWidget(self.refresh_button)
        self.buttons_row.addStretch(1)

    def add_button(self, text, slot):
        """Добавить кнопку действия во взросщую панель вкладки."""
        button = QPushButton(text=text)
        button.clicked.connect(slot)
        self.buttons_row.insertWidget(0, button)
        return button

    def fetch(self):
        """Запрос списка у сервера; переопределяется наследниками."""
        raise NotImplementedError

    def refresh(self):
        """Перечитать список и перерисовать таблицу."""
        items = self.fetch() or []
        self._items = list(items)
        self.table.setRowCount(len(self._items))
        for row_index, item in enumerate(self._items):
            for column, field in enumerate(self.FIELDS):
                self.table.setItem(row_index, column, QTableWidgetItem(
                    _text(item.get(field))
                ))
        self.table.resizeColumnsToContents()

    def selected(self):
        """Выбранная строка-словарь или None."""
        row = self.table.currentRow()
        if row < 0 or row >= len(self._items):
            return None
        return self._items[row]


class EnrollmentsTab(ListTab):
    """Заявки на регистрацию агентов: одобрение и отклонение."""

    FIELDS = ("request_id", "hostname", "os_info", "remote_ip", "created_at")

    def fetch(self):
        return self.controller.pending_enrollments()

    def build(self):
        self.add_button("Одобрить…", self.approve_selected)
        self.add_button("Отклонить", self.reject_selected)

    def approve_selected(self):
        item = self.selected()
        if item is None:
            QMessageBox.information(self, "Одобрение", "Выберите заявку.")
            return
        label, ok = QInputDialog.getText(
            self, "Одобрение заявки",
            "Метка агента (необязательно):", text=_text(item.get("hostname")),
        )
        if not ok:
            return
        result = self.controller.approve_enrollment(
            item["request_id"], label=label
        )
        QMessageBox.information(
            self, "Заявка одобрена",
            "Агент создан: {agent_id}\nИмя хоста: {hostname}".format(**result),
        )
        self.refresh()

    def reject_selected(self):
        item = self.selected()
        if item is None:
            QMessageBox.information(self, "Отклонение", "Выберите заявку.")
            return
        answer = QMessageBox.question(
            self, "Отклонение заявки",
            f"Отклонить заявку {item['request_id']} ({item.get('hostname')})?",
        )
        if answer != QMessageBox.Yes:
            return
        self.controller.reject_enrollment(item["request_id"])
        self.refresh()


class AgentsTab(ListTab):
    """Агенты: статусы, ротация и отзыв токенов, интервал отчётов."""

    FIELDS = ("agent_id", "hostname", "status", "agent_version", "last_seen")

    def fetch(self):
        return self.controller.agents()

    def build(self):
        self.add_button("Ротация токена", self.rotate_token)
        self.add_button("Отозвать", self.revoke_selected)
        self.add_button("Интервал отчётов…", self.set_interval)
        self.add_button("Обновить сейчас", self.trigger_update)

    def rotate_token(self):
        item = self.selected()
        if item is None:
            QMessageBox.information(self, "Токен", "Выберите агента.")
            return
        answer = QMessageBox.question(
            self, "Ротация токена",
            f"Токен агента {item['agent_id']} будет заменён. Продолжить?",
        )
        if answer != QMessageBox.Yes:
            return
        result = self.controller.rotate_token(item["agent_id"])
        QMessageBox.information(
            self, "Новый токен (показывается один раз)",
            "Сохраните токен и передайте агенту:\n\n{token}".format(
                token=result.get("token", "")
            ),
        )

    def revoke_selected(self):
        item = self.selected()
        if item is None:
            QMessageBox.information(self, "Отзыв", "Выберите агента.")
            return
        answer = QMessageBox.question(
            self, "Отзыв агента",
            "Отозвать агента {agent_id}? Его токен больше не принимается."
            .format(**item),
        )
        if answer != QMessageBox.Yes:
            return
        self.controller.revoke_agent(item["agent_id"])
        self.refresh()

    def set_interval(self):
        item = self.selected()
        if item is None:
            QMessageBox.information(self, "Интервал", "Выберите агента.")
            return
        seconds, ok = QInputDialog.getInt(
            self, "Интервал отчётов",
            f"Интервал отчётов агента {item['agent_id']}, секунд:",
            value=900, minValue=30, maxValue=86_400,
        )
        if not ok:
            return
        self.controller.save_setting(
            "report_interval_seconds", seconds, agent=item["agent_id"]
        )
        self.refresh()

    def trigger_update(self):
        item = self.selected()
        if item is None:
            QMessageBox.information(self, "Обновление",
                                    "Выберите агента.")
            return
        answer = QMessageBox.question(
            self, "Push-триггер",
            f"Запросить срочное обновление агента {item['agent_id']} "
            "до целевой сборки?\n"
            "Агент подхватит флаг при следующем опросе конфигурации "
            "(минуя сравнение версий и кулдаун).",
        )
        if answer != QMessageBox.Yes:
            return
        self.controller.trigger_agent_update(item["agent_id"])
        QMessageBox.information(
            self, "Триггер выдан",
            "Флаг израсходуется, когда агент отчитается о результате "
            "обновления.",
        )


class KeysTab(ListTab):
    """API-ключи: выпуск (ключ показывается один раз) и отзыв."""

    FIELDS = ("id", "label", "role", "created_at", "expires_at", "revoked_at")

    def fetch(self):
        return self.controller.api_keys()

    def build(self):
        self.add_button("Выпустить…", self.issue_key)
        self.add_button("Отозвать", self.revoke_selected)

    def issue_key(self):
        role, ok = QInputDialog.getItem(
            self, "Роль ключа", "Роль нового API-ключа:", list(ROLES), 0, False
        )
        if not ok:
            return
        label, ok = QInputDialog.getText(
            self, "Метка ключа", "Метка (необязательно):"
        )
        if not ok:
            return
        days, ok = QInputDialog.getInt(
            self, "Срок действия", "Срок действия в днях (0 — бессрочно):",
            value=0, minValue=0, maxValue=3650,
        )
        if not ok:
            return
        result = self.controller.issue_key(
            role, label=label, ttl_days=days or None
        )
        QMessageBox.information(
            self, "API-ключ выпущен (показывается один раз)",
            "Роль: {role}\nКлюч:\n\n{key}".format(
                role=result.get("role", ""), key=result.get("key", "")
            ),
        )
        self.refresh()

    def revoke_selected(self):
        item = self.selected()
        if item is None:
            QMessageBox.information(self, "Отзыв ключа", "Выберите ключ.")
            return
        answer = QMessageBox.question(
            self, "Отзыв API-ключа",
            f"Отозвать ключ №{item['id']} ({item.get('role')})?",
        )
        if answer != QMessageBox.Yes:
            return
        self.controller.revoke_key(item["id"])
        self.refresh()


class BuildsTab(ListTab):
    """Сборки агентов: загрузка по HTTP, назначение целевой, удаление."""

    FIELDS = ("id", "version", "filename", "size_bytes", "is_target")

    def fetch(self):
        return self.controller.builds()

    def build(self):
        self.add_button("Синхронизировать из репозитория…",
                        self.sync_from_repo)
        self.add_button("Загрузить сборку…", self.upload_build)
        self.add_button("Назначить целевой", self.promote_selected)
        self.add_button("Удалить", self.delete_selected)

    def sync_from_repo(self):
        """Синхронизация сборок из GitHub Releases (план v2.4.x, п. 4.5)."""
        answer = QMessageBox.question(
            self, "Синхронизация из репозитория",
            "Скачать сборки агентов из GitHub Releases?\n"
            "Источник — конфиг сервера [agent-updates]. Найденные "
            "версии будут зарегистрированы; целевая сборка не изменится.",
        )
        if answer != QMessageBox.Yes:
            return
        result = self.controller.sync_builds()
        lines = [
            "Найдено: {found}".format(found=result.get("found", "—")),
            "Зарегистрировано: {registered}".format(
                registered=result.get("registered", "—")),
            "Пропущено (уже есть): {skipped}".format(
                skipped=result.get("skipped", "—")),
        ]
        errors = result.get("errors") or []
        if errors:
            lines.append("")
            lines.append("Ошибки:")
            lines.extend(str(err) for err in errors[:10])
        QMessageBox.information(self, "Результат синхронизации",
                                "\n".join(lines))
        self.refresh()

    def upload_build(self):
        path, _filter = QFileDialog.getOpenFileName(
            self, "Выберите сборку агента", "",
            "ZIP-архив (*.zip);Все файлы (*.*)",
        )
        if not path:
            return
        version, ok = QInputDialog.getText(
            self, "Версия сборки", "Версия (например, 2.2.2):"
        )
        if not ok or not version.strip():
            return
        notes, ok = QInputDialog.getText(
            self, "Заметки сборки", "Заметки (необязательно):"
        )
        if not ok:
            return
        answer = QMessageBox.question(
            self, "Загрузка сборки",
            f"Загрузить {path} как версию {version.strip()}?\n"
            "Сразу назначить целевой сборкой?",
        )
        if answer != QMessageBox.Yes:
            return
        result = self.controller.upload_build(
            path, version, notes=notes, promote=True
        )
        build = result.get("build") or {}
        QMessageBox.information(
            self, "Сборка загружена",
            "Версия: {version}\nSHA256: {sha256}\n"
            "Размер: {size} байт".format(
                version=build.get("version", ""),
                sha256=build.get("sha256", ""),
                size=build.get("size_bytes", ""),
            ),
        )
        self.refresh()

    def promote_selected(self):
        item = self.selected()
        if item is None:
            QMessageBox.information(self, "Сборка", "Выберите сборку.")
            return
        answer = QMessageBox.question(
            self, "Целевая сборка",
            f"Сделать сборку №{item['id']} ({item.get('version')}) "
            "целевой для всех агентов?",
        )
        if answer != QMessageBox.Yes:
            return
        self.controller.promote_build(item["id"])
        self.refresh()

    def delete_selected(self):
        item = self.selected()
        if item is None:
            QMessageBox.information(self, "Удаление", "Выберите сборку.")
            return
        answer = QMessageBox.question(
            self, "Удаление сборки",
            f"Удалить сборку №{item['id']} ({item.get('version')})? "
            "Файл архива будет удалён с сервера.",
        )
        if answer != QMessageBox.Yes:
            return
        self.controller.delete_build(item["id"])
        self.refresh()


class ReportsTab(ListTab):
    """История сканов: скачивание отчёта в выбранном формате."""

    FIELDS = ("id", "started_at", "subnet", "mode", "total_hosts",
              "online_count", "offline_count", "conflict_count")

    def fetch(self):
        return self.controller.scans(limit=50)

    def build(self):
        self.add_button("Скачать отчёт…", self.download_selected)

    def download_selected(self):
        item = self.selected()
        if item is None:
            QMessageBox.information(self, "Отчёт",
                                    "Выберите скан.")
            return
        fmt, ok = QInputDialog.getItem(
            self, "Формат отчёта", "Формат:", list(REPORT_FORMATS),
            1, False,
        )
        if not ok:
            return
        data, filename = self.controller.download_report(
            item["id"], fmt=fmt
        )
        target, _filter = QFileDialog.getSaveFileName(
            self, "Сохранить отчёт",
            filename or f"report-scan-{item['id']}",
            "Все файлы (*.*)",
        )
        if not target:
            return
        with open(target, "wb") as fh:
            fh.write(data)
        QMessageBox.information(
            self, "Отчёт сохранён", f"Сохранено в файл:\n{target}"
        )


class EventsTab(ListTab):
    """Журнал событий с фильтром по типу."""

    FIELDS = ("id", "created_at", "event_type", "ip", "hostname",
              "ack_state")

    def __init__(self, controller, title_text):
        super().__init__(controller, title_text)
        self.buttons_row.insertWidget(0, QLabel(
            "Фильтр типа (пусто — все):"))
        self.type_edit = QLineEdit()
        self.type_edit.setPlaceholderText(
            "IP_CONFLICT, DEVICE_NEW, DEVICE_OFFLINE, …")
        self.buttons_row.addWidget(self.type_edit)
        apply_btn = QPushButton(text="Применить")
        apply_btn.clicked.connect(self.refresh)
        self.buttons_row.addWidget(apply_btn)

    def fetch(self):
        return self.controller.events(
            event_type=self.type_edit.text().strip() or None, limit=100
        )


class SettingsTab(QWidget):
    """Настройки области: глобальные или конкретного агента."""

    FIELDS = ("key", "value", "updated_at")

    def __init__(self, controller):
        super().__init__()
        self.controller = controller
        self._items = []
        layout = QVBoxLayout(self)
        scope_row = QHBoxLayout()
        scope_row.addWidget(QLabel("Область (идентификатор агента, "
                                   "пусто — глобально):"))
        self.agent_edit = QLineEdit()
        self.agent_edit.setPlaceholderText("agt_… (пусто = глобальная область)")
        scope_row.addWidget(self.agent_edit)
        apply_btn = QPushButton(text="Применить область")
        apply_btn.clicked.connect(self.refresh)
        scope_row.addWidget(apply_btn)
        layout.addLayout(scope_row)

        self.table = QTableWidget(0, len(self.FIELDS))
        self.table.setHorizontalHeaderLabels(["Ключ", "Значение", "Обновлено"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.table)

        self.effective_label = QLabel("Эффективная конфигурация: —")
        self.effective_label.setWordWrap(True)
        layout.addWidget(self.effective_label)

        buttons = QHBoxLayout()
        set_btn = QPushButton(text="Задать настройку…")
        set_btn.clicked.connect(self.set_setting)
        reset_btn = QPushButton(text="Сбросить выбранную")
        reset_btn.clicked.connect(self.reset_selected)
        refresh_btn = QPushButton(text="Обновить")
        refresh_btn.clicked.connect(self.refresh)
        for button in (set_btn, reset_btn, refresh_btn):
            buttons.addWidget(button)
        buttons.addStretch(1)
        layout.addLayout(buttons)

    def _scope(self):
        return self.agent_edit.text().strip() or None

    def refresh(self):
        payload = self.controller.settings(agent=self._scope())
        self._items = list(payload.get("settings") or [])
        self.table.setRowCount(len(self._items))
        for row_index, item in enumerate(self._items):
            for column, field in enumerate(self.FIELDS):
                self.table.setItem(row_index, column, QTableWidgetItem(
                    _text(item.get(field))
                ))
        effective = payload.get("effective") or {}
        pairs = ", ".join(f"{k}={v}" for k, v in sorted(effective.items()))
        self.effective_label.setText(
            f"Эффективная конфигурация ({payload.get('scope', '')}): "
            f"{pairs or '—'}"
        )

    def selected_key(self):
        row = self.table.currentRow()
        if row < 0 or row >= len(self._items):
            return None
        return self._items[row]

    def set_setting(self):
        key, ok = QInputDialog.getText(self, "Настройка", "Ключ настройки:")
        if not ok or not key.strip():
            return
        value, ok = QInputDialog.getText(
            self, "Настройка", f"Значение для {key.strip()}:"
        )
        if not ok:
            return
        self.controller.save_setting(key.strip(), value, agent=self._scope())
        self.refresh()

    def reset_selected(self):
        item = self.selected_key()
        if item is None:
            QMessageBox.information(
                self, "Сброс", "Выберите настройку в таблице."
            )
            return
        answer = QMessageBox.question(
            self, "Сброс настройки",
            f"Сбросить {item['key']} к значению по умолчанию?",
        )
        if answer != QMessageBox.Yes:
            return
        self.controller.clear_setting(item["key"], agent=self._scope())
        self.refresh()


class _CardButton(QPushButton):
    """Кликабельная карточка сводки: заголовок, значение, детали.

    Кликабельна только карточка с ключом вкладки (``tab``); клик
    вызывает ``on_click(key)`` (план развития 5.4).
    """

    def __init__(self, card, on_click):
        super().__init__()
        self.card_key = card.get("key")
        self.setFocusPolicy(Qt.NoFocus)
        layout = QVBoxLayout(self)
        self.title_label = QLabel(_text(card.get("title")))
        self.value_label = QLabel(_text(card.get("value")))
        self.detail_label = QLabel(_text(card.get("detail")))
        self.title_label.setStyleSheet("font-size: 11px; color: #555;")
        self.value_label.setStyleSheet("font-size: 20px; font-weight: bold;")
        self.detail_label.setStyleSheet("font-size: 11px; color: #555;")
        for label in (self.title_label, self.value_label, self.detail_label):
            label.setWordWrap(True)
            layout.addWidget(label)
        self.setMinimumHeight(96)
        self.setStyleSheet(
            "QPushButton { border: 1px solid #c8c8c8; border-radius: 6px;"
            " background: #fbfbfb; }"
            "QPushButton:hover { border: 1px solid #4a90d9; }"
        )
        if card.get("tab"):
            self.clicked.connect(
                lambda _checked=False: on_click(self.card_key)
            )


class OverviewTab(QWidget):
    """Сводный дашборд: KPI-карточки из /api/overview (план развития 5.4).

    Данные берутся с тех же эндпоинтов, что и веб-дашборд
    (``/api/overview``, ``/api/health-stats``); список сборок даёт
    контроллер для карточки «Целевая сборка». При недоступном API
    карточки показывают ``—`` и сообщение об ошибке — GUI не падает.
    Клик по карточке с ключом вкладки переключает вкладку
    (``set_navigator``).
    """

    title_text = "Обзор"

    def __init__(self, controller, on_navigate=None):
        super().__init__()
        self.controller = controller
        self._on_navigate = on_navigate
        self._card_buttons = {}
        layout = QVBoxLayout(self)
        top_row = QHBoxLayout()
        self.refresh_button = QPushButton(text="Обновить")
        self.refresh_button.clicked.connect(self.refresh)
        top_row.addWidget(self.refresh_button)
        top_row.addStretch(1)
        layout.addLayout(top_row)
        self.error_label = QLabel()
        self.error_label.setWordWrap(True)
        self.error_label.setStyleSheet("color: #b00020;")
        self.error_label.hide()
        layout.addWidget(self.error_label)
        self.grid = QGridLayout()
        self.grid.setSpacing(10)
        layout.addLayout(self.grid)
        layout.addStretch(1)

    def set_navigator(self, callback):
        """Задать callback ``navigate(tab_key)`` (главное окно)."""
        self._on_navigate = callback

    def refresh(self):
        """Перечитать карточки; при ошибке API — ``—`` и сообщение."""
        try:
            overview = self.controller.overview()
        except (ApiClientError, ValueError) as exc:
            logger.warning("Не удалось загрузить сводку: %s", exc)
            self._fill_cards(overview_cards({}))
            self.error_label.setText(f"Ошибка загрузки данных сервера: {exc}")
            self.error_label.show()
            return
        health = None
        try:
            health = self.controller.health_stats()
        except (ApiClientError, ValueError):
            health = None  # вторичный источник не ломает карточки
        builds = None
        try:
            builds = self.controller.builds()
        except (ApiClientError, ValueError):
            builds = None
        self.error_label.hide()
        self._fill_cards(overview_cards(overview, health_stats=health,
                                        builds=builds))

    def _fill_cards(self, cards):
        """Пересобрать сетку карточек (число карточек фиксировано)."""
        for button in self._card_buttons.values():
            self.grid.removeWidget(button)
            button.deleteLater()
        self._card_buttons = {}
        for index, card in enumerate(cards):
            button = _CardButton(card, self._navigate)
            self._card_buttons[card.get("key")] = button
            self.grid.addWidget(button, index // 3, index % 3)

    def _navigate(self, tab_key):
        if tab_key and self._on_navigate is not None:
            self._on_navigate(tab_key)


class MainWindow(QMainWindow):
    """Главное окно: вкладки MVP + статусная строка подключения."""

    def __init__(self, controller, base_url, health=None):
        super().__init__()
        self.controller = controller
        self.base_url = base_url
        self.setWindowTitle("Клиент-администратор NetworkCheck")
        self.resize(980, 620)

        self.tabs = QTabWidget()
        self.overview_tab = OverviewTab(controller)
        self.overview_tab.set_navigator(self._navigate_from_overview)
        self.enrollments_tab = EnrollmentsTab(controller, "Заявки")
        self.agents_tab = AgentsTab(controller, "Агенты")
        self.keys_tab = KeysTab(controller, "API-ключи")
        self.builds_tab = BuildsTab(controller, "Сборки")
        self.reports_tab = ReportsTab(controller, "Отчёты")
        self.events_tab = EventsTab(controller, "События")
        self.settings_tab = SettingsTab(controller)
        for tab in (self.overview_tab, self.enrollments_tab,
                    self.agents_tab, self.keys_tab, self.builds_tab,
                    self.reports_tab, self.events_tab, self.settings_tab):
            build = getattr(tab, "build", None)
            if callable(build):
                build()
            self.tabs.addTab(tab, tab.title_text
                             if hasattr(tab, "title_text") else "Настройки")
        self.setCentralWidget(self.tabs)

        status = QLabel()
        self.statusBar().addWidget(status)
        self._status_label = status
        self._update_status(health)

        self._timer = QTimer(self)
        self._timer.setInterval(AUTO_REFRESH_MS)
        self._timer.timeout.connect(self._refresh_current)
        self._timer.start()
        self.refresh_all()

    def _update_status(self, health):
        if isinstance(health, dict):
            detail = health.get("status") or health.get("version") or "ok"
        else:
            detail = "подключено"
        self._status_label.setText(f"{self.base_url} · сервер: {detail}")

    def _navigate_from_overview(self, tab_key):
        """Переключить вкладку по ключу карточки «Обзора» (план 5.4)."""
        targets = {"agents": self.agents_tab, "reports": self.reports_tab,
                   "keys": self.keys_tab}
        widget = targets.get(str(tab_key or ""))
        if widget is not None:
            self.tabs.setCurrentWidget(widget)

    def _refresh_current(self):
        widget = self.tabs.currentWidget()
        if widget is not None and hasattr(widget, "refresh"):
            try:
                widget.refresh()
            except (ApiClientError, ValueError) as exc:
                self._show_error(exc)

    def refresh_all(self):
        """Перечитать все вкладки; ошибки показываются в статусной строке."""
        for index in range(self.tabs.count()):
            widget = self.tabs.widget(index)
            if widget is not None and hasattr(widget, "refresh"):
                try:
                    widget.refresh()
                except (ApiClientError, ValueError) as exc:
                    self._show_error(exc)

    def _show_error(self, exc):
        logger.warning("Ошибка клиент-администратора: %s", exc)
        self._status_label.setText(f"Ошибка: {exc}")


def run_app(url="", key=None):
    """Создать приложение, подключиться и запустить главный цикл.

    Возвращает код возврата процесса (0 — выход из окна). При недоступном
    сервере предлагает повторить или изменить адрес/ключ; отмена — код 1.
    """
    app = QApplication.instance() or QApplication(sys.argv[:1])
    settings = QSettings("NetworkCheck", "AdminGui")
    if not url:
        url = str(settings.value("url", "") or "")
    if key is None:
        key = str(settings.value("key", "") or "") or None

    while True:
        if not url:
            dialog = ConnectionDialog(
                str(settings.value("url", "") or ""),
                str(settings.value("key", "") or ""),
            )
            if not dialog.exec():
                return 1
            url, key = dialog.values()
            key = key or None
        api = ApiClient(url, api_key=key)
        controller = AdminController(api)
        try:
            health = controller.check_connection()
        except ApiClientError as exc:
            answer = QMessageBox.question(
                None, "Сервер недоступен",
                f"{exc}\n\nДа — повторить подключение;\nНет — изменить "
                "адрес или ключ;\nОтмена — выход.",
                QMessageBox.Yes | QMessageBox.No | QMessageBox.Cancel,
            )
            if answer == QMessageBox.Yes:
                continue
            if answer == QMessageBox.No:
                url, key = "", None
                continue
            return 1
        break

    settings.setValue("url", url)
    settings.setValue("key", key or "")
    window = MainWindow(controller, url, health)
    window.show()
    return int(app.exec())
