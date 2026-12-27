@echo off
rem Регистрация агента NetworkCheck на сервере.
rem Токен регистрации (enr_...) создаётся на сервере:
rem   sudo NCHECK_CONFIG=/etc/ncheck/config.toml /opt/ncheck/.venv/bin/ncheck-server token create --label "метка"
setlocal
set /p SERVER_URL=URL сервера (например http://192.168.199.167:8080): 
set /p TOKEN=Токен регистрации enr_...: 
set "NCHECK_ENROLL_TOKEN=%TOKEN%"
"%~dp0ncheck-agent.exe" enroll --server-url %SERVER_URL%
echo.
pause