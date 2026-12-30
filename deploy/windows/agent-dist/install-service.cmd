@echo off
chcp 65001 >nul
rem Установка агента NetworkCheck службой Windows (WinSW, направление 6.1).
rem Требуется администратор: запросим UAC сами. Внутри используется
rem -ExecutionPolicy Bypass: на Windows по умолчанию запуск .ps1-скриптов
rem запрещён политикой — этот ключ обходит её для одного процесса,
rem политика системы не меняется.
setlocal
net session >nul 2>&1
if %errorlevel% equ 0 goto install
echo Запрашиваю права администратора (подтвердите в окне UAC)...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
goto end
:install
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-service.ps1"
:end
pause
