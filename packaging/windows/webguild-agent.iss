; WebGuild Agent installer for Windows (Inno Setup 6).
;
; Build:  python packaging/build_agent.py --tray
;         iscc /DAppVersion=0.1.0 /DServer=https://app.webguild.example packaging\windows\webguild-agent.iss
; Result: dist\agent\WebGuildAgentSetup-<version>.exe
;
; The installer asks for the one-time code from the dashboard (Systems -> Add system),
; connects the agent, and starts it at boot as the limited LOCAL SERVICE account.
; Silent install (for many machines):
;   WebGuildAgentSetup.exe /VERYSILENT /CODE=ABCD-2345 /SERVER=https://app.webguild.example
;
; Before the public release, sign the programs and the installer with our code-signing
; certificate so Windows SmartScreen does not block them: uncomment SignTool below and
; register a "webguild" sign tool in the Inno Setup IDE (Tools -> Configure Sign Tools).

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef Server
  #define Server "https://app.webguild.example"
#endif

[Setup]
AppId={{7C1E2B6A-4F0D-4B8E-9A55-2D7A9C0E5B31}
AppName=WebGuild Agent
AppVersion={#AppVersion}
AppPublisher=WebGuild
DefaultDirName={autopf}\WebGuild Agent
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist\agent
OutputBaseFilename=WebGuildAgentSetup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=WebGuild Agent
; SignTool=webguild
; SignedUninstaller=yes

[Tasks]
Name: "tray"; Description: "Show the WebGuild status icon next to the clock"; Flags: checkedonce

[Files]
Source: "..\..\dist\agent\webguild-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\agent\webguild-agent-tray.exe"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; \
  ValueName: "WebGuild Agent"; ValueData: """{app}\webguild-agent-tray.exe"""; \
  Flags: uninsdeletevalue; Tasks: tray

[Run]
Filename: "{app}\webguild-agent-tray.exe"; Description: "Show the status icon now"; \
  Flags: postinstall nowait skipifsilent; Tasks: tray

[UninstallRun]
Filename: "{app}\webguild-agent.exe"; Parameters: "uninstall"; Flags: runhidden; RunOnceId: "RemoveAgent"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\WebGuild"

[Code]
var
  ConnectPage: TInputQueryWizardPage;

function AlreadyEnrolled(): Boolean;
begin
  Result := FileExists(ExpandConstant('{commonappdata}\WebGuild\Agent\state.json'));
end;

procedure InitializeWizard();
begin
  ConnectPage := CreateInputQueryPage(wpSelectTasks,
    'Connect to WebGuild',
    'Enter the one-time code from your dashboard.',
    'In WebGuild, open Systems, click "Add system" and copy the code shown. ' +
    'It works once, for one hour.' + #13#10 + #13#10 +
    'Upgrading? Leave the code empty to keep the current connection.');
  ConnectPage.Add('Code (like ABCD-2345):', False);
  ConnectPage.Add('WebGuild address:', False);
  ConnectPage.Values[0] := ExpandConstant('{param:CODE|}');
  ConnectPage.Values[1] := ExpandConstant('{param:SERVER|{#Server}}');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = ConnectPage.ID) and (Trim(ConnectPage.Values[0]) = '') and
     not AlreadyEnrolled() then begin
    MsgBox('Enter the code from your WebGuild dashboard.', mbError, MB_OK);
    Result := False;
  end;
end;

function RunAgent(const Params: String; const What: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{app}\webguild-agent.exe'), Params, '', SW_HIDE,
                 ewWaitUntilTerminated, Code) and (Code = 0);
  if not Result then
    SuppressibleMsgBox('Could not ' + What + ' (code ' + IntToStr(Code) + ').' + #13#10 +
      'Check the code and the address, then run the installer again, or run ' +
      '"webguild-agent.exe enroll CODE --server ADDRESS" in the install folder.',
      mbError, MB_OK, IDOK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: String;
begin
  if CurStep = ssPostInstall then begin
    Code := Trim(ConnectPage.Values[0]);
    if Code <> '' then
      if not RunAgent('enroll ' + Code + ' --server "' + Trim(ConnectPage.Values[1]) + '"',
                      'connect to WebGuild') then
        Exit;
    RunAgent('install-service', 'start the agent service');
  end;
end;
