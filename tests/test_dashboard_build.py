#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Части ``web-src/`` и собранный дашборд не должны разъезжаться.

``ncheck/web/dashboard.html`` — генерируемый артефакт (единый шаблон для
живого сервера и статических снимков отчётов). Тест запускает сборщик в
режиме ``--check``: если части меняли, а пересборку нет — провал.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = ROOT / "scripts" / "build_dashboard.py"


def test_generated_dashboard_matches_sources():
    proc = subprocess.run(
        [sys.executable, str(BUILD_SCRIPT), "--check"],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, (
        f"build_dashboard --check упал:\n{proc.stdout}\n{proc.stderr}"
    )
    assert "OK" in proc.stdout


def test_builder_rejects_dangerous_content(tmp_path):
    """Маркеры/</script>-ловушки дают внятную ошибку, а не битый артефакт."""
    src = tmp_path / "web-src"
    src.mkdir()
    (src / "dashboard.html").write_text(
        "<style nonce=\"x\">\n/*__DASHBOARD_CSS__*/\n</style>\n"
        "<script nonce=\"x\">\n//__DASHBOARD_JS__\n</script>\n",
        encoding="utf-8",
    )
    (src / "dashboard.css").write_text("a{}", encoding="utf-8")
    (src / "dashboard.js").write_text("</script>alert(1)</script>",
                                      encoding="utf-8")
    script = BUILD_SCRIPT.read_text(encoding="utf-8").replace(
        "ROOT = Path(__file__).resolve().parent.parent",
        f"ROOT = Path({str(tmp_path)!r})",
    )
    check_script = tmp_path / "build.py"
    check_script.write_text(script, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(check_script)],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode != 0
    assert "</script>" in proc.stdout + proc.stderr
