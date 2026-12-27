#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Сборка автономного агента NetworkCheck для Windows (PyInstaller, onedir).

Результат — портативный каталог ``ncheck-agent/`` (``ncheck-agent.exe`` +
``_internal/`` + скрипты установки + README) и zip-архив
``agent-dist/ncheck-agent-win64-<версия>.zip`` для GitHub Release.
Python на целевой машине не требуется.

Требования к окружению сборки (Windows x64):

    python -m pip install pyinstaller
    python -m pip install --no-deps "<ncheck-wheel>"   # или pip install .
    python -m pip install requests platformdirs ifaddr  # extras [agent]

Запуск из любого каталога (корень репозитория определяется по расположению
скрипта):

    python deploy/windows/build_agent.py [--version X.Y.Z] [--keep]

``--version`` — версия пакета в имени артефакта (по умолчанию берётся из
``ncheck.__version__``). ``--keep`` — оставить распакованный каталог рядом
с архивом (по умолчанию в ``agent-dist/`` остаётся только zip).
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
TEMPLATES = SCRIPT_DIR / "agent-dist"
ENTRY = SCRIPT_DIR / "agent_entry.py"
APP_NAME = "ncheck-agent"
VERSION_PLACEHOLDER = "@@VERSION@@"


def _force_utf8() -> None:
    """Консоль Windows по умолчанию cp1252/cp866 — русские print падают.

    Переводим потоки в UTF-8 с заменяющими символами; в workflow
    дополнительно выставляется PYTHONUTF8=1 (иначе пострадает вывод
    дочерних процессов).
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):  # нет reconfigure — не критично
            pass


def _package_version() -> str:
    sys.path.insert(0, str(REPO_ROOT))
    from ncheck import __version__

    return __version__


def _check_requirements() -> None:
    missing = []
    for module in ("requests", "platformdirs", "ifaddr", "ncheck"):
        try:
            __import__(module)
        except ImportError:
            missing.append(module)
    if missing:
        raise SystemExit(
            "не хватает пакетов: " + ", ".join(missing)
            + ". Установите: pip install pyinstaller requests platformdirs"
            " ifaddr и pip install --no-deps <колесо ncheck>"
        )
    probe = subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--version"],
        capture_output=True, text=True, check=False,
    )
    if probe.returncode != 0:
        raise SystemExit(
            "PyInstaller не установлен или не работает: pip install pyinstaller"
        )
    print(f"PyInstaller {probe.stdout.strip()}")


def _pyinstaller(dist_dir: Path, work_dir: Path) -> Path:
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--name", APP_NAME, "--console",
        "--distpath", str(dist_dir),
        "--workpath", str(work_dir),
        "--specpath", str(work_dir),
        str(ENTRY),
    ]
    print("Сборка:", " ".join(cmd))
    subprocess.run(cmd, check=True)
    return dist_dir / APP_NAME


def _stage(app_dir: Path, stage_root: Path, version: str) -> Path:
    """Каталог PyInstaller + шаблоны установки (с подстановкой версии)."""
    stage = stage_root / APP_NAME
    if stage.exists():
        shutil.rmtree(stage)
    shutil.copytree(app_dir, stage)
    for template in sorted(TEMPLATES.iterdir()):
        text = template.read_text(encoding="utf-8")
        (stage / template.name).write_text(
            text.replace(VERSION_PLACEHOLDER, version), encoding="utf-8"
        )
    return stage


def _zip(stage: Path, zip_path: Path) -> str:
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(stage.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(stage.parent))
    return hashlib.sha256(zip_path.read_bytes()).hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Сборка автономного агента Windows (PyInstaller onedir)"
    )
    parser.add_argument(
        "--version", default=None,
        help="версия в имени артефакта (по умолчанию ncheck.__version__)",
    )
    parser.add_argument(
        "--keep", action="store_true",
        help="оставить распакованный каталог агента (для отладки)",
    )
    args = parser.parse_args(argv)

    _force_utf8()
    version = args.version or _package_version()
    _check_requirements()

    out_dir = REPO_ROOT / "agent-dist"
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir = REPO_ROOT / "build" / "pyinstaller-agent"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True)

    app_dir = _pyinstaller(work_dir / "dist", work_dir / "work")
    stage_root = work_dir / "stage"
    stage_root.mkdir()
    stage = _stage(app_dir, stage_root, version)

    zip_path = out_dir / f"{APP_NAME}-win64-{version}.zip"
    digest = _zip(stage, zip_path)

    exe = stage / f"{APP_NAME}.exe"
    probe = subprocess.run(
        [str(exe), "--version"], capture_output=True, text=True, check=False,
    )
    if probe.returncode != 0 or version not in probe.stdout:
        raise SystemExit(
            f"smoke-тест exe не прошёл: rc={probe.returncode} "
            f"out={probe.stdout!r} err={probe.stderr!r}"
        )

    if not args.keep:
        shutil.rmtree(stage.parent)
    shutil.rmtree(work_dir)
    print(f"[+] Артефакт: {zip_path}")
    print(f"[+] SHA-256:  {digest}")
    print(f"[+] Smoke:    {probe.stdout.strip()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
