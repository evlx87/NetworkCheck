; ============================================================
; NetworkCheck Admin — инсталлятор клиент-администратора для Windows
; 10/11 x64 (Inno Setup 6). Шаблон используется скриптом
; deploy/windows/build_admin_gui.py: заполнитель @@VERSION@@ и строка
; #define AdminGuiDir подставляются автоматически при сборке.
;
; Ручная сборка (Windows x64, Inno Setup 6):
;   1) соберите клиент:  python deploy/windows/build_admin_gui.py --keep
;      (или возьмите распакованный каталог ncheck-admin-gui\ из zip);
;   2) убедитесь, что AdminGuiDir указывает на собранный каталог;
;   3) скомпилируйте:    ISCC networkcheck-admin-gui.iss
; Результат: ncheck-admin-gui-setup-<версия>.exe
;
; Что делает инсталлятор:
;   • копирует каталог клиента в Program Files (нужен UAC);
;   • создаёт ярлык в меню Пуск «NetworkCheck Admin»;
;   • сразу запускает клиент-администратор (шаг можно снять галочкой
;     на последней странице мастера).
; Тихая установка: setup.exe /SILENT (или /VERYSILENT) — без вопросов
; и без автозапуска.
; Настройки подключения к серверу клиент хранит сам (QSettings,
; реестр пользователя) и запрашивает их в диалоге при первом запуске.
; ============================================================

#define MyAppName "NetworkCheck Admin"
#define MyAppVersion "@@VERSION@@"
#define MyAppExeName "ncheck-admin-gui.exe"
#define AdminGuiDir "..\admin-gui-dist\ncheck-admin-gui"

[Setup]
AppId={{3F8B2D64-91C7-4E5A-B0D8-6C24A95E7F13}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=NetworkCheck
DefaultDirName={autopf}\NetworkCheck Admin
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
OutputDir=.
OutputBaseFilename=ncheck-admin-gui-setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
AllowNoIcons=yes

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#AdminGuiDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; \
  Flags: unchecked

[Run]
; Финальный шаг: сразу запустить клиент-администратор. При первом
; запуске он запросит URL сервера и API-ключ (запомнит в QSettings).
Filename: "{app}\{#MyAppExeName}"; Flags: postinstall skipifsilent nowait; \
  Description: "Запустить клиент-администратор NetworkCheck"