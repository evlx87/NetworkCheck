# -*- coding: utf-8 -*-
"""Структура артефактов агента-службы Windows (направление 6.1).

Проверки текстовые/структурные: без PyInstaller и без установки службы —
шаблоны, сборочный скрипт и инсталлятор валидируются на каждом прогоне.
"""
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "deploy" / "windows" / "agent-dist"
BUILD = ROOT / "deploy" / "windows" / "build_agent.py"
ISS = ROOT / "deploy" / "windows" / "installer" / "networkcheck-agent.iss"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_service_xml_structure():
    root = ET.fromstring(_read(DIST / "ncheck-agent-service.xml"))
    assert root.tag == "service"

    def text_of(tag: str) -> str:
        node = root.find(tag)
        assert node is not None, f"в конфиге службы нет <{tag}>"
        return (node.text or "").strip()

    assert text_of("id") == "ncheck-agent"
    assert text_of("name") == "NetworkCheck Agent"
    assert text_of("executable") == "%BASE%\\ncheck-agent.exe"
    assert text_of("workingdirectory") == "%BASE%"
    arguments = text_of("arguments")
    assert arguments.startswith("run ")
    assert "--state-file" in arguments
    # под службой SYSTEM профиль пользователя недоступен: состояние и
    # логи — в ProgramData (направление 6.1)
    assert "C:\\ProgramData\\NetworkCheck\\agent.json" in arguments
    assert text_of("logpath") == "C:\\ProgramData\\NetworkCheck\\logs"
    onfailure = root.find("onfailure")
    assert onfailure is not None
    assert onfailure.get("action") == "restart"


def test_install_service_scripts():
    ps1 = _read(DIST / "install-service.ps1")
    assert "ncheck-agent-service.exe" in ps1
    assert "ncheck-agent-service.xml" in ps1
    # миграция: легаси-задача автозапуска удаляется при установке службы
    assert "Unregister-ScheduledTask" in ps1
    assert '"NetworkCheck agent"' in ps1
    cmd = _read(DIST / "install-service.cmd")
    assert "install-service.ps1" in cmd
    assert "-ExecutionPolicy Bypass" in cmd
    # install-service.cmd сам обеспечивает UAC (перезапуск от администратора)
    assert "RunAs" in cmd


def test_build_agent_fetches_winsw():
    text = _read(BUILD)
    assert 'WINSW_VERSION = "2.12.0"' in text
    assert "WinSW-x64.exe" in text
    assert re.search(r'WINSW_SHA256 = \(\s*"[0-9a-f]{64}"', text)
    assert "def _fetch_winsw(" in text
    assert '"--winsw"' in text
    # контрольная сумма проверяется всегда: и для скачанного, и офлайн-пути
    assert text.count("WINSW_SHA256") >= 2


def test_installer_uses_service_not_task():
    iss = _read(ISS)
    assert "install-service.ps1" in iss
    # запуск задачи автозапуска из [Run] убран
    assert "Start-ScheduledTask -TaskName 'NetworkCheck agent'" not in iss
    # при удалении служба останавливается и удаляется
    assert "ncheck-agent-service.exe" in iss
    # легаси-задача чистится и при удалении (старые установки)
    assert "Unregister-ScheduledTask" in iss


def test_bats_use_programdata_state():
    for name in ("enroll.bat", "run-agent.bat"):
        text = _read(DIST / name)
        assert "--state-file" in text
        assert "%ProgramData%\\NetworkCheck\\agent.json" in text
    # старое состояние из %APPDATA% переносится автоматически
    enroll = _read(DIST / "enroll.bat")
    assert "%APPDATA%\\NetworkCheck\\agent.json" in enroll


def test_readme_documents_service():
    readme = _read(DIST / "README.md")
    assert "install-service.cmd" in readme
    assert "ncheck-agent-service.exe" in readme
    assert "NetworkCheck Agent" in readme
