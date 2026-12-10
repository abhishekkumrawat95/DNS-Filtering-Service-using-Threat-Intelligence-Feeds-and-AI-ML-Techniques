#define MyAppName "DNS Filtering Service [Prototype]"
#define MyAppVersion "1.0.0-prototype"
#define MyAppPublisher "DNS Security Project"
#define MyAppExeName "dns_filter_gui.exe"
#define MyAppServiceExe "dns_filter_service.exe"
#define MyAppWatchdogExe "dns_filter_watchdog.exe"
#define MyAppRecoveryExe "dns_filter_recovery.exe"

[Setup]
AppId={{8B8A7E74-F29D-428E-98BF-73E84F170321}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\DNSFilteringService
DefaultGroupName=DNS Filtering Service
AllowNoIcons=yes
OutputDir=..\dist_installer
OutputBaseFilename=DNSFilteringSetup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
UsedUserAreasWarning=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "startuponboot"; Description: "Register boot-triggered crash recovery task (Runs under SYSTEM before login)"; GroupDescription: "System Resilience:"

[Files]
Source: "..\dist\DNSFilteringService\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\DNS Filtering Service (Desktop)"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\DNS Background Service"; Filename: "{app}\{#MyAppServiceExe}"
Name: "{group}\Emergency DNS Restoration"; Filename: "{app}\{#MyAppRecoveryExe}"; Parameters: "--force"
Name: "{group}\{cm:UninstallProgram,DNS Filtering Service}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\DNS Filtering Service"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "DNSFilterDesktopGUI"; ValueData: """{app}\{#MyAppExeName}"""; Flags: uninsdeletevalue

[Run]
Filename: "schtasks.exe"; Parameters: "/Create /TN ""DNSFilterStartupRecovery"" /TR """"{app}\{#MyAppRecoveryExe}"""" /SC ONSTART /RU ""NT AUTHORITY\SYSTEM"" /RL HIGHEST /F"; Tasks: startuponboot; Flags: runhidden
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,DNS Filtering Service}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""DNSFilterStartupRecovery"" /F"; Flags: runhidden; RunOnceId: "DelDNSFilterRecoveryTask"

[Code]
// Robust Uninstallation Safety Check
// Executes recovery BEFORE any uninstallation steps or file deletions occur.
// If DNS restoration succeeds (Exit Code 0: clean / not needed, Exit Code 1: restored successfully),
// uninstallation continues.
// If DNS restoration FAILS (Exit Code 2 or unexpected) or the helper cannot execute:
// UNINSTALLATION IS ABORTED IMMEDIATELY.
// All application files, backups, state files, and the boot recovery task are 100% PRESERVED.
function InitializeUninstall(): Boolean;
var
  RecoveryExe: String;
  ResultCode: Integer;
  ExecSuccess: Boolean;
  ManualMsg: String;
begin
  Result := True;
  RecoveryExe := ExpandConstant('{app}\{#MyAppRecoveryExe}');

  if not FileExists(RecoveryExe) then
  begin
    MsgBox('CRITICAL ERROR: Recovery executable not found:' + #13#10 +
           RecoveryExe + #13#10#13#10 +
           'Uninstallation has been ABORTED to protect your network connectivity.' + #13#10 +
           'Please verify and restore your network adapter DNS settings manually before removing files.',
           mbCriticalError, MB_OK);
    Result := False;
    Exit;
  end;

  // Execute recovery with --force and --no-probe
  ExecSuccess := Exec(RecoveryExe, '--force --no-probe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  if not ExecSuccess then
  begin
    MsgBox('CRITICAL ERROR: Failed to launch DNS restoration helper during uninstall.' + #13#10#13#10 +
           'Uninstallation has been ABORTED to prevent loss of internet connectivity.' + #13#10 +
           'All application files, backups, and recovery tasks have been preserved.' + #13#10#13#10 +
           'MANUAL RESTORATION INSTRUCTIONS:' + #13#10 +
           '1. Open Windows Network Connections (ncpa.cpl).' + #13#10 +
           '2. Right-click your active adapter -> Properties -> IPv4 / IPv6 Properties.' + #13#10 +
           '3. Select "Obtain DNS server address automatically" (or restore your preferred DNS).' + #13#10 +
           '4. Alternatively, run in an Administrator command prompt:' + #13#10 +
           '   netsh interface ip set dns name="YourAdapter" source=dhcp',
           mbCriticalError, MB_OK);
    Result := False;
    Exit;
  end;

  // Evaluate Exit Code:
  // Exit Code 0: System clean, no active/interrupted protection found.
  // Exit Code 1: Interrupted session detected; verified backup successfully restored!
  if (ResultCode = 0) or (ResultCode = 1) then
  begin
    Log('DNS restoration helper completed successfully (ResultCode=' + IntToStr(ResultCode) + '). Proceeding with uninstall.');
    Result := True;
  end
  else
  begin
    // Exit Code 2 or unexpected: Error encountered (admin missing, corrupted backup, etc.)
    ManualMsg := 'CRITICAL WARNING: Automatic DNS restoration failed (Exit Code: ' + IntToStr(ResultCode) + ').' + #13#10#13#10 +
                 'UNINSTALLATION HAS BEEN ABORTED to protect your internet connection.' + #13#10 +
                 'No application files or backups have been deleted, and the boot recovery task remains active.' + #13#10#13#10 +
                 'MANUAL RECOVERY INSTRUCTIONS:' + #13#10 +
                 '1. Open Windows Network Connections (ncpa.cpl).' + #13#10 +
                 '2. Right-click your active adapter -> Properties -> IPv4 / IPv6 Properties.' + #13#10 +
                 '3. Select "Obtain DNS server address automatically" (or restore your preferred DNS).' + #13#10 +
                 '4. Alternatively, run in an Administrator command prompt:' + #13#10 +
                 '   netsh interface ip set dns name="YourAdapter" source=dhcp' + #13#10 +
                 '5. Once DNS is restored, re-run this uninstaller.';
    MsgBox(ManualMsg, mbCriticalError, MB_OK);
    Result := False;
  end;
end;
