@echo off
chcp 65001 >nul
rem Агент NetworkCheck: периодическая отправка отчёта на сервер.
rem Интервал задаёт сервер (направление 6.2); файл состояния общий со
rem службой «NetworkCheck Agent» (направление 6.1). Для постоянной работы
rem установите службу: install-service.cmd; это окно — быстрая проверка.
setlocal
set "STATE_FILE=%ProgramData%\NetworkCheck\agent.json"
if not exist "%STATE_FILE%" if exist "%APPDATA%\NetworkCheck\agent.json" set "STATE_FILE=%APPDATA%\NetworkCheck\agent.json"
"%~dp0ncheck-agent.exe" run --state-file "%STATE_FILE%"
pause
