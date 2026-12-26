; TracnghiemLAN 2 - Inno Setup script
; Build server/client truoc: cargo build --release --target x86_64-pc-windows-gnu
#define AppName "TracnghiemLAN 2"
#define AppVersion "2.0.0"

[Setup]
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={autopf}\TracnghiemLAN2
DefaultGroupName=TracnghiemLAN2
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputBaseFilename=TracnghiemLAN2_Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Tasks]
Name: "server"; Description: "Cai dat cho May Giao vien (Server)"; GroupDescription: "Chon kieu cai dat:"; Flags: exclusive
Name: "client"; Description: "Cai dat cho May Hoc sinh (Client)"; GroupDescription: "Chon kieu cai dat:"; Flags: exclusive

[Files]
Source: "..\target\x86_64-pc-windows-gnu\release\tn-server.exe"; DestDir: "{app}"; DestName: "TN-Server.exe"; Tasks: server; Flags: ignoreversion
Source: "..\target\x86_64-pc-windows-gnu\release\tn-client.exe"; DestDir: "{app}"; DestName: "TN-Client.exe"; Tasks: client; Flags: ignoreversion

[Icons]
Name: "{commondesktop}\TN - Giao vien"; Filename: "{app}\TN-Server.exe"; Tasks: server
Name: "{commondesktop}\Trac nghiem - Hoc sinh"; Filename: "{app}\TN-Client.exe"; Tasks: client

[Run]
; Tu tao rule Firewall khi cai (da co quyen Admin) -> hoc sinh khong bi hoi quyen
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""TracnghiemLAN2 TCP 9410"""; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""TracnghiemLAN2 UDP 9411"""; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall add rule name=""TracnghiemLAN2 TCP 9410"" dir=in action=allow protocol=TCP localport=9410 profile=private,domain remoteip=localsubnet"; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall add rule name=""TracnghiemLAN2 UDP 9411"" dir=in action=allow protocol=UDP localport=9411 profile=private,domain remoteip=localsubnet"; Flags: runhidden

[UninstallRun]
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""TracnghiemLAN2 TCP 9410"""; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""TracnghiemLAN2 UDP 9411"""; Flags: runhidden
