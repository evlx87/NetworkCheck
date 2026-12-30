# Агент NetworkCheck как служба Windows (WinSW, направление 6.1).
# Установка: install-service.cmd (сам запросит UAC) или этот скрипт из
# PowerShell с правами администратора:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\install-service.ps1
# Служба «NetworkCheck Agent» (id: ncheck-agent) работает от имени SYSTEM:
# фоновый режим, автозапуск при включении компьютера, перезапуск при сбое.
$ErrorActionPreference = "Stop"

$ServiceExe = Join-Path $PSScriptRoot "ncheck-agent-service.exe"
$ServiceXml = Join-Path $PSScriptRoot "ncheck-agent-service.xml"
$DataDir = Join-Path $env:ProgramData "NetworkCheck"

if (-not (Test-Path $ServiceExe)) {
    throw "Рядом со скриптом нет ncheck-agent-service.exe (WinSW)."
}
if (-not (Test-Path $ServiceXml)) {
    throw "Рядом со скриптом нет ncheck-agent-service.xml."
}

# Каталог данных: файл состояния агента (общий с enroll.bat/run-agent.bat)
# и логи службы.
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $DataDir "logs") | Out-Null

# Миграция: легаси-задача автозапуска в Планировщике удаляется — её место
# занимает служба (установки, сделанные install-task.cmd).
$task = Get-ScheduledTask -TaskName "NetworkCheck agent" -ErrorAction SilentlyContinue
if ($task) {
    Stop-ScheduledTask -TaskName "NetworkCheck agent" -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName "NetworkCheck agent" -Confirm:$false
    Write-Host "[i] Легаси-задача автозапуска 'NetworkCheck agent' удалена."
}

if (Get-Service -Name "ncheck-agent" -ErrorAction SilentlyContinue) {
    Write-Host "[i] Служба 'NetworkCheck Agent' уже установлена — перезапускаю."
    Restart-Service -Name "ncheck-agent" -Force -ErrorAction SilentlyContinue
    if ((Get-Service -Name "ncheck-agent").Status -ne "Running") {
        Start-Service -Name "ncheck-agent"
    }
} else {
    & $ServiceExe install
    & $ServiceExe start
}

Write-Host "[+] Служба 'NetworkCheck Agent' установлена и запущена."
Write-Host "[i] Состояние агента: $DataDir\agent.json; логи: $DataDir\logs"
Write-Host "[i] Остановка: Stop-Service ncheck-agent; запуск: Start-Service ncheck-agent"
Write-Host "[i] Удаление: .\ncheck-agent-service.exe stop; .\ncheck-agent-service.exe uninstall"
