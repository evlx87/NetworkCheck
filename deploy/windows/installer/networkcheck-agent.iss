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
;   • устанавливает агента службой Windows «NetworkCheck Agent»
;     (WinSW, от имени SYSTEM — через install-service.ps1); легаси-задача
;     автозапуска Планировщика удаляется автоматически;
;   • сразу открывает enroll.bat для регистрации на сервере (шаг можно
;     снять галочкой на последней странице).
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
; Служба «NetworkCheck Agent» (WinSW, направление 6.1): установка и запуск
; через install-service.ps1 — без окна UAC (инсталлятор и так запущен с
; административными правами). Легаси-задача автозапуска (старые установки)
; удаляется тем же скриптом.
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\install-service.ps1"""; \
  WorkingDir: "{app}"; Flags: runhidden waituntilterminated skipifsilent postinstall; \
  StatusMsg: "Установка службы NetworkCheck Agent..."

; Финальный шаг: интерактивная регистрация на сервере. enroll.bat
; запросит IP-адрес и порт сервера; агент создаёт заявку и ждёт
; одобрения администратором (ncheck-server agent approve), после чего
; сам получает постоянный токен. Если регистрироваться позже —
; снимите галочку на последней странице мастера или запустите
; enroll.bat вручную из каталога установки.
Filename: "{app}\enroll.bat"; Flags: postinstall skipifsilent nowait; \
  Description: "Зарегистрировать агент на сервере NetworkCheck (enroll.bat)"

[Code]
// При удалении: останавливаем и удаляем службу «NetworkCheck Agent»
// (WinSW), а также легаси-задачу автозапуска в Планировщике (старые
// установки). Файл состояния агента (C:\ProgramData\NetworkCheck\
// agent.json) остаётся — повторная установка переиспользует
// регистрацию (или подайте новую заявку через enroll.bat --force и
// одобрите её администратором).
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep <> usUninstall then
    Exit;
  Exec(ExpandConstant('{app}\ncheck-agent-service.exe'), 'stop',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{app}\ncheck-agent-service.exe'), 'uninstall',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('powershell.exe'),
    '-NoProfile -Command "Unregister-ScheduledTask -TaskName ''NetworkCheck agent'' -Confirm:$false -ErrorAction SilentlyContinue"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;