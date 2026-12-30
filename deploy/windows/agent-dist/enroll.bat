@echo off
chcp 65001 >nul
rem Регистрация агента NetworkCheck на сервере.
rem Агент отправляет заявку, которая одобряется администратором на сервере:
rem   ncheck-server agent pending       — список заявок;
rem   ncheck-server agent approve <id>  — одобрить заявку.
rem Файл состояния общий со службой «NetworkCheck Agent» (направление 6.1):
rem C:\ProgramData\NetworkCheck\agent.json. Старое состояние из
rem %APPDATA%\NetworkCheck переносится автоматически.
setlocal EnableDelayedExpansion
set "STATE_FILE=%ProgramData%\NetworkCheck\agent.json"
if not exist "%STATE_FILE%" (
    if exist "%APPDATA%\NetworkCheck\agent.json" (
        mkdir "%ProgramData%\NetworkCheck" 2>nul
        copy /y "%APPDATA%\NetworkCheck\agent.json" "%STATE_FILE%" >nul
        echo [i] Состояние агента перенесено в %ProgramData%\NetworkCheck.
    )
)
set /p SERVER_IP=IP-адрес сервера (например 192.168.1.10):
set /p SERVER_PORT=Порт сервера (пусто — 8080):
if not defined SERVER_IP (
    echo [!] Не введён IP-адрес сервера — регистрация отменена.
    pause
    exit /b 1
)
if not defined SERVER_PORT set SERVER_PORT=8080
"%~dp0ncheck-agent.exe" enroll --server-url http://!SERVER_IP!:!SERVER_PORT! --state-file "!STATE_FILE!"
echo.
pause
