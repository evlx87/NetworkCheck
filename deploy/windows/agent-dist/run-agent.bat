@echo off
chcp 65001 >nul
rem Агент NetworkCheck: периодическая отправка отчёта на сервер (каждые 300 с).
rem Для постоянной работы используйте install-task.cmd (Планировщик задач);
rem этот скрипт удобен для быстрой проверки.
"%~dp0ncheck-agent.exe" run --interval 300
pause