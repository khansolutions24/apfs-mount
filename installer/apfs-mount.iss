; Setup für apfs-mount. Wird von build.ps1 aufgerufen, das die Werte übergibt:
;   AppVersion, Exe, WinFspMsi, ThirdParty, OutDir

[Setup]
AppId={{6F0B7C52-9E0D-4C0C-8E0B-3B6B1B0A7D11}
AppName=apfs-mount
AppVersion={#AppVersion}
AppVerName=apfs-mount {#AppVersion}
UninstallDisplayName=apfs-mount
UninstallDisplayIcon={app}\apfs-mount.exe
VersionInfoVersion={#AppVersion}
VersionInfoDescription=APFS-Festplatten unter Windows lesen
; Der Dienst läuft mit vollen Rechten und darf deshalb nur aus einem Ordner
; starten, in den normale Benutzer nicht schreiben können.
DefaultDirName={autopf}\apfs-mount
DisableDirPage=yes
UsePreviousAppDir=no
DefaultGroupName=apfs-mount
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0
LicenseFile=..\LICENSE
InfoBeforeFile=hinweise.txt
OutputDir={#OutDir}
OutputBaseFilename=apfs-mount-{#AppVersion}-setup
WizardStyle=modern
SolidCompression=yes

[Languages]
Name: "de"; MessagesFile: "compiler:Languages\German.isl"

[Files]
Source: "{#Exe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ThirdParty}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#WinFspMsi}"; DestDir: "{tmp}"; DestName: "winfsp.msi"; Flags: deleteafterinstall; Check: NeedsWinFsp

[Icons]
Name: "{group}\APFS-Platte entsperren"; Filename: "{app}\apfs-mount.exe"; Parameters: "unlock"
Name: "{group}\APFS-Platten auswerfen"; Filename: "{app}\apfs-mount.exe"; Parameters: "eject"
Name: "{group}\APFS-Platten einbinden"; Filename: "{app}\apfs-mount.exe"; Parameters: "connect"
Name: "{group}\APFS-Status"; Filename: "{app}\apfs-mount.exe"; Parameters: "status"

[UninstallRun]
Filename: "{app}\apfs-mount.exe"; Parameters: "uninstall"; Flags: runhidden; RunOnceId: "Dienst"

[Code]
var
  RestartNeeded: Boolean;

{ WinFsp 2.x wird gebraucht. Eine vorhandene Version bleibt unangetastet. }
function NeedsWinFsp: Boolean;
var
  Dir: String;
  Version: Cardinal;
  Minor: Cardinal;
begin
  Result := True;
  if RegQueryStringValue(HKLM32, 'SOFTWARE\WinFsp', 'InstallDir', Dir) then
    if GetVersionNumbers(AddBackslash(Dir) + 'bin\winfsp-x64.dll', Version, Minor) then
      Result := (Version shr 16) < 2;
end;

{ Ein laufender Dienst hält die Programmdatei fest. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Exe: String;
  Code: Integer;
begin
  Result := '';
  Exe := ExpandConstant('{app}\apfs-mount.exe');
  if FileExists(Exe) then
    if not Exec(Exe, 'uninstall', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
      Result := 'Der laufende Dienst ließ sich nicht anhalten. Bitte den PC neu starten und das Setup noch einmal ausführen.';
end;

procedure Fail(Text: String);
begin
  SuppressibleMsgBox(Text, mbCriticalError, MB_OK, IDOK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if CurStep <> ssPostInstall then
    exit;
  if NeedsWinFsp then
  begin
    WizardForm.StatusLabel.Caption := 'Der Treiber WinFsp wird installiert …';
    if not Exec('msiexec.exe', ExpandConstant('/i "{tmp}\winfsp.msi" /qn /norestart'), '',
      SW_HIDE, ewWaitUntilTerminated, Code) then
      Code := -1;
    if Code = 3010 then
      RestartNeeded := True
    else if Code <> 0 then
      Fail('Der Treiber WinFsp ließ sich nicht installieren (Fehler ' + IntToStr(Code) + '). '
        + 'Ohne ihn erscheinen keine Laufwerke. Er steht auch auf https://winfsp.dev bereit.');
  end;
  WizardForm.StatusLabel.Caption := 'Der Dienst wird gestartet …';
  if not Exec(ExpandConstant('{app}\apfs-mount.exe'), 'install', '', SW_HIDE,
    ewWaitUntilTerminated, Code) or (Code <> 0) then
    Fail('Der Dienst ließ sich nicht starten. In einer Eingabeaufforderung mit Adminrechten '
      + 'zeigt dieser Befehl den Grund:' + #13#10 + ExpandConstant('"{app}\apfs-mount.exe" install'));
end;

function NeedRestart: Boolean;
begin
  Result := RestartNeeded;
end;
