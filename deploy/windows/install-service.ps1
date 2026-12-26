# Установка сервера NetworkCheck службой Windows (этап 4.5).
#
# Требования:
#   - Python 3.11+ в PATH;
#   - WinSW.exe (https://github.com/winsw/winsw/releases, v2.x),
#     положенный рядом с этим скриптом как ncheck-server-service.exe.
#
# Запуск: PowerShell от администратора  ->  .\install-service.ps1
# thereafter: Start-Service ncheck-server / Stop-Service ncheck-server

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$ServiceExe = Join-Path $PSScriptRoot "ncheck-server-service.exe"
$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

if (-not (Test-Path $ServiceExe)) {
    throw "Положите WinSW.exe рядом со скриптом как ncheck-server-service.exe"
}

if (-not (Test-Path $VenvPython)) {
    Write-Host "[+] Создаю venv: $VenvDir"
    python -m venv $VenvDir
}

Write-Host "[+] Устанавливаю пакет (extras [server])..."
& $VenvPython -m pip install --quiet --upgrade pip
& $VenvPython -m pip install --quiet "$RepoRoot[server]"

Write-Host "[+] Устанавливаю службу ncheck-server..."
& $ServiceExe install

Write-Host "[+] Готово. Запуск:  Start-Service ncheck-server"
Write-Host "[i] API-ключ:        .venv\Scripts\ncheck-server.exe key create --role admin"
Write-Host "[i] Дашборд:         http://127.0.0.1:8080/"