@echo off
chcp 65001 >nul
rem Регистрация агента NetworkCheck в Планировщике задач (автозапуск при
rem включении компьютера). Требуется администратор: запросим UAC сами.
rem Внутри используется -ExecutionPolicy Bypass: на Windows по умолчанию
rem запуск .ps1-скриптов запрещён политикой ("выполнение сценариев
rem отключено") — этот ключ обходит её для одного процесса, политика
rem системы не меняется.
setlocal
net session >nul 2>&1
if %errorlevel% equ 0 goto install
echo Запрашиваю права администратора (подтвердите в окне UAC)...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
goto end
:install
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-task.ps1"
:starttask
powershell -NoProfile -Command "Start-ScheduledTask -TaskName 'NetworkCheck agent'"
:end
pause