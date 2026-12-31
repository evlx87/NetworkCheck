#!/usr/bin/env bash
# Мутационное тестирование критичных модулей (план развития, п. 5.5).
#
# Конфигурация — [tool.mutmut] в pyproject.toml: source_paths/only_mutate
# (какие файлы мутируем), выбор тестов через pytest-аргументы,
# mutants_dir = mutmut-results/. Полный прогон всех трёх модулей занимает
# часы; для smoke-прогона ограничьте время (TIME_BUDGET) и/или временно
# сузьте only_mutate в pyproject.toml.
#
# Переменные окружения:
#   TIME_BUDGET  — лимит времени прогона в секундах (0 или пусто = без лимита)
#   VENV         — каталог виртуального окружения (по умолчанию .venv рядом
#                  с репозиторием; для git worktree укажите общий .venv)
#   MUTMUT_ARGS  — дополнительные аргументы `mutmut run` (например имена мутантов)
#
# Примеры:
#   scripts/run_mutmut.sh                                  # полный прогон (часы)
#   TIME_BUDGET=900 scripts/run_mutmut.sh                  # smoke-прогон, 15 минут
#   VENV=/path/to/.venv TIME_BUDGET=600 scripts/run_mutmut.sh
#
# Чтение отчёта:
#   .venv/bin/mutmut results               # сводка: убито/выживало/пропущено
#   .venv/bin/mutmut show <id>             # патч мутанта
#   .venv/bin/mutmut tests-for-mutant <id> # тесты, покрывающие мутанта
set -uo pipefail
cd "$(dirname "$0")/.."

VENV="${VENV:-$PWD/.venv}"
PY="$VENV/bin/python"
MUTMUT="$VENV/bin/mutmut"
if [ ! -x "$MUTMUT" ]; then
  if "$PY" -c 'import mutmut' 2>/dev/null; then
    MUTMUT="$PY -m mutmut"
  else
    echo "Ошибка: mutmut не найден в $VENV. Установите: $VENV/bin/pip install mutmut" >&2
    echo "или укажите окружение: VENV=/path/to/.venv scripts/run_mutmut.sh" >&2
    exit 2
  fi
fi

TIME_BUDGET="${TIME_BUDGET:-0}"
MUTMUT_ARGS="${MUTMUT_ARGS:-}"
mkdir -p mutmut-results
LOG="mutmut-results/run-$(date +%Y%m%d-%H%M%S).log"

echo "== mutmut run (лог: $LOG) =="
if [ "$TIME_BUDGET" -gt 0 ]; then
  timeout --foreground "$TIME_BUDGET" $MUTMUT run $MUTMUT_ARGS 2>&1 | tee "$LOG"
else
  $MUTMUT run $MUTMUT_ARGS 2>&1 | tee "$LOG"
fi
rc=${PIPESTATUS[0]}
if [ "$rc" -eq 124 ]; then
  echo "== прогон остановлен по лимиту времени; частичные результаты: mutmut results =="
fi

echo
echo "== Сводка результатов =="
$MUTMUT results || true
echo
echo "Отчёты и кэш: mutmut-results/ (в .gitignore). Полный лог: $LOG"
exit "$rc"