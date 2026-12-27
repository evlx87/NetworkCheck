# Автозапуск агента NetworkCheck через Планировщик задач (от администратора).
# Регистрация при каждом запуске компьютера, от имени SYSTEM, без входа
# пользователя в систему.
$exe = Join-Path $PSScriptRoot "ncheck-agent.exe"
$action = New-ScheduledTaskAction -Execute $exe -Argument "run --interval 300" -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "NetworkCheck agent" -Action $action -Trigger $trigger -Settings $settings -Description "Агент инвентаризации NetworkCheck" -User "SYSTEM" -Force
Write-Host "[+] Задача 'NetworkCheck agent' зарегистрирована (запуск при включении компьютера)."
Write-Host "[+] Проверка: Start-ScheduledTask -TaskName 'NetworkCheck agent'"
Write-Host "[+] Удаление: Unregister-ScheduledTask -TaskName 'NetworkCheck agent'"