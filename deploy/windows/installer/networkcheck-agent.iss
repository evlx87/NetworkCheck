; ============================================================
; NetworkCheck Agent — автономный инсталлятор для Windows
; 10/11 x64 (Inno Setup 6). Шаблон используется скриптом
; deploy/windows/build_agent.py: заполнитель @@VERSION@@ и строка
; #define AgentDir подставляются автоматически при сборке.
;
; Ручная сборка (Windows x64, Inno Setup 6):
;   1) соберите агента:  python deploy/windows/build_agent.py --keep
;      (или возьмите распакованный каталог ncheck-agent\ из zip);
;   2) убедитесь, что AgentDir указывает на собранный каталог;
;   3) скомпилируйте:    ISCC networkcheck-agent.iss
; Результат: ncheck-agent-setup-<версия>.exe
;
; Что делает инсталлятор:
;   • копирует каталог агента в Program Files (нужен UAC);
;   • регистрирует задачу автозапуска при включении компьютера
;     (Планировщик задач, от имени SYSTEM — через install-task.ps1);
;   • сразу запускает агента и открывает enroll.bat для регистрации
;     на сервере (шаг можно снять галочкой на последней странице).
; Тихая установка: setup.exe /SILENT (или /VERYSILENT) — без вопросов;
; регистрацию в этом режиме выполните вручную командой enroll.bat.
; ============================================================

#define MyAppName "NetworkCheck Agent"
#define MyAppVersion "@@VERSION@@"
#define MyAppExeName "ncheck-agent.exe"
#define AgentDir "..\agent-dist\ncheck-agent"

[Setup]
AppId={{B7A9E3D2-5C41-4F8B-9E6A-D2C1F0A7B3E5}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=NetworkCheck
DefaultDirName={autopf}\NetworkCheck Agent
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
OutputDir=.
OutputBaseFilename=ncheck-agent-setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
AllowNoIcons=yes

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#AgentDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Run]
; Автозапуск при включении компьютера через Планировщик задач
; (от имени SYSTEM). Использует встроенный install-task.ps1 —
; тот же сценарий, что и ручной install-task.cmd, но без окна UAC
; (инсталлятор и так запущен с административными правами).
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""& '{app}\install-task.ps1'; Start-ScheduledTask -TaskName 'NetworkCheck agent'"""; \
  WorkingDir: "{app}"; Flags: runhidden waituntilterminated skipifsilent postinstall; \
  StatusMsg: "Регистрация задачи автозапуска..."

; Финальный шаг: интерактивная регистрация на сервере. enroll.bat
; запросит IP-адрес и порт сервера; агент создаёт заявку и ждёт
; одобрения администратором (ncheck-server agent approve), после чего
; сам получает постоянный токен. Если регистрироваться позже —
; снимите галочку на последней странице мастера или запустите
; enroll.bat вручную из каталога установки.
Filename: "{app}\enroll.bat"; Flags: postinstall skipifsilent nowait; \
  Description: "Зарегистрировать агент на сервере NetworkCheck (enroll.bat)"

[Code]
// При удалении убираем задачу автозапуска, чтобы не оставлять её
// в Планировщике задач. Файл состояния агента (%LOCALAPPDATA%\
// NetworkCheck\agent.json) остаётся — повторная установка
// переиспользует регистрацию (или подайте новую заявку через
// enroll.bat --force и одобрите её администратором).
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep <> usUninstall then
    Exit;
  Exec(ExpandConstant('powershell.exe'),
    '-NoProfile -Command "Unregister-ScheduledTask -TaskName ''NetworkCheck agent'' -Confirm:$false -ErrorAction SilentlyContinue"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;