; Inno Setup 6 installer script for RenoAdblock (Windows x64)
; Build in CI or locally via: iscc /DAppVersion=1.1.0 packaging\windows\renoadblock.iss

#ifndef AppVersion
  #define AppVersion "1.1.0"
#endif

[Setup]
AppId={{7D9E4A22-5F3B-4B94-B1D8-6E3F4A9C10B2}
AppName=RenoAdblock
AppVersion={#AppVersion}
AppVerName=RenoAdblock {#AppVersion}
AppPublisher=RenoAdblock Contributors
AppPublisherURL=https://github.com/LocShadowVN/RenoAdblock
AppSupportURL=https://github.com/LocShadowVN/RenoAdblock/issues
DefaultDirName={autopf}\RenoAdblock
DefaultGroupName=RenoAdblock
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist
OutputBaseFilename=RenoAdblock-{#AppVersion}-Windows-x64-Setup
SetupIconFile=..\..\assets\renoadblock.ico
UninstallDisplayIcon={app}\renoadblock.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
CloseApplications=yes
RestartApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Launch RenoAdblock automatically when Windows starts"; GroupDescription: "Startup:"

[Files]
Source: "..\..\target\release\renoadblock.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\RenoAdblock"; Filename: "{app}\renoadblock.exe"
Name: "{group}\Uninstall RenoAdblock"; Filename: "{uninstallexe}"
Name: "{autodesktop}\RenoAdblock"; Filename: "{app}\renoadblock.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "RenoAdblock"; ValueData: """{app}\renoadblock.exe"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\renoadblock.exe"; Description: "{cm:LaunchProgram,RenoAdblock}"; Flags: nowait postinstall

[UninstallRun]
; Ensure Windows system proxy is restored to disabled on uninstall
Filename: "reg.exe"; Parameters: "add ""HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"" /v ProxyEnable /t REG_DWORD /d 0 /f"; Flags: runhidden
