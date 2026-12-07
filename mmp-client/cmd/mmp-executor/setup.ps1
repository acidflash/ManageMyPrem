# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# The MSI's setup (LLD Client 2.2, 2.3; slice 7), run by "mmp-executor.exe setup" from the MSI's deferred custom
# actions as SYSTEM (embedded in mmp-executor.exe). It does what scripts/windows/install-lab.ps1 did, minus copying
# the binaries (the MSI installs them):
#   -Mode install    TPM check, trust.json (TRUSTFILE, checked against CAFINGERPRINT when given), mmp-ro and its
#                    rights, the services, folders and ACLs, the firewall rules, the kept package (when no update is
#                    in progress), start MMPExecutor, the enrollment token (ENROLLTOKEN), start MMPAgent
#   -Mode stop       stop both services and wait for their processes (before files are replaced or removed)
#   -Mode uninstall  remove the services, the watchdog task, the firewall rules, the TPM key, mmp-ro and
#                    C:\ProgramData\MMP (not during an upgrade, not with MMPKEEPSTATE=1)
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('install', 'stop', 'uninstall')][string]$Mode,
    [string]$Bin = 'C:\Program Files\MMP',
    [string]$TrustFile = '',
    [string]$Token = '',
    [string]$CAFingerprint = '',
    [string]$Package = '',
    [string]$Version = '',
    [string]$SecurityVersion = '',
    [string]$Reenroll = ''
)
$ErrorActionPreference = 'Stop'
$Data = 'C:\ProgramData\MMP'
$SY = '*S-1-5-18'
$BA = '*S-1-5-32-544'
function Step($m) { Write-Output "== $m" }
function Invoke-Icacls([string[]]$a) {
    $out = & icacls.exe @a 2>&1
    if ($LASTEXITCODE -ne 0) { throw "icacls $($a -join ' '): $out" }
}
function Invoke-Sc([string[]]$a) {
    $out = & sc.exe @a 2>&1
    if ($LASTEXITCODE -ne 0) { throw "sc.exe $($a -join ' '): $out" }
}
function Stop-MMP {
    # The services' own processes, not this setup (itself a mmp-executor.exe process).
    $pids = @(Get-CimInstance Win32_Service -Filter "Name='MMPAgent' OR Name='MMPExecutor'" | Where-Object { $_.ProcessId } | ForEach-Object { $_.ProcessId })
    foreach ($n in 'MMPAgent', 'MMPExecutor') {
        if (Get-Service $n -ErrorAction SilentlyContinue) { Stop-Service $n -Force -ErrorAction SilentlyContinue }
    }
    $t = 0
    while (($pids | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }) -and $t -lt 60) { Start-Sleep 1; $t++ }
}

if ($Mode -eq 'stop') { Step 'stop services'; Stop-MMP; exit 0 }

if ($Mode -eq 'uninstall') {
    $ErrorActionPreference = 'Continue'
    Step 'stop services'; Stop-MMP
    Step 'watchdog task'
    & schtasks.exe /Delete /TN '\MMP\Watchdog' /F 2>$null | Out-Null
    Step 'TPM key'
    if (Test-Path "$Bin\mmp-executor.exe") { & "$Bin\mmp-executor.exe" key-delete }
    Step 'services'
    foreach ($n in 'MMPAgent', 'MMPExecutor') { if (Get-Service $n -ErrorAction SilentlyContinue) { & sc.exe delete $n | Out-Null } }
    Step 'firewall rules'
    foreach ($r in 'MMP-Executor-Block-Out', 'MMP-Executor-Block-In', 'MMP-RO-Block-Out') {
        Get-NetFirewallRule -Name $r -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
    Step 'account mmp-ro'
    $u = Get-LocalUser -Name 'mmp-ro' -ErrorAction SilentlyContinue
    if ($u) {
        if (Test-Path "$Bin\mmp-executor.exe") { & "$Bin\mmp-executor.exe" lsa-rights --account mmp-ro --revoke-all }
        $sid = $u.SID.Value
        Remove-LocalUser -Name 'mmp-ro'
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue | Remove-CimInstance
    }
    Step 'data'
    if (Test-Path $Data) {
        & takeown.exe /F $Data /R /A /D Y | Out-Null
        & icacls.exe $Data /grant '*S-1-5-32-544:(OI)(CI)F' /T /C /Q | Out-Null
        Remove-Item -Recurse -Force $Data
    }
    exit 0
}

Step 'TPM'
$tpm = Get-Tpm
if (-not $tpm.TpmPresent -or -not $tpm.TpmReady) {
    throw "No usable TPM (present $($tpm.TpmPresent), ready $($tpm.TpmReady)). The executor key is es256 in the TPM; there is no software fallback."
}

Step 'folders and ACLs'
foreach ($d in $Data, "$Data\agent", "$Data\executor", "$Data\logs", "$Data\logs\agent") { New-Item -ItemType Directory -Force $d | Out-Null }
Invoke-Icacls @($Data, '/inheritance:r', '/grant:r', "${SY}:(OI)(CI)F", "${BA}:(OI)(CI)F")
Invoke-Icacls @("$Data\executor", '/inheritance:r', '/grant:r', "${SY}:(OI)(CI)F")
Invoke-Icacls @("$Data\logs", '/inheritance:r', '/grant:r', "${SY}:(OI)(CI)F", "${BA}:(OI)(CI)RX")

Step 'trust.json'
if ($TrustFile) {
    $trust = Get-Content -Raw $TrustFile | ConvertFrom-Json
    if ($CAFingerprint -and $trust.server_tls_ca.spki_sha256 -ne $CAFingerprint) {
        throw "trust.json pins $($trust.server_tls_ca.spki_sha256), not $CAFingerprint; stopping."
    }
    Copy-Item -Force $TrustFile "$Data\trust.json"
} elseif (-not (Test-Path "$Data\trust.json")) {
    throw 'No TRUSTFILE given and no trust.json installed: msiexec /i mmp-client.msi TRUSTFILE=C:\path\trust.json ENROLLTOKEN=...'
}

Step 'account mmp-ro'
$users = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
if (-not (Get-LocalUser -Name 'mmp-ro' -ErrorAction SilentlyContinue)) {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $b = New-Object byte[] 48; $rng.GetBytes($b)
    $pw = ConvertTo-SecureString ('Aa1!' + [Convert]::ToBase64String($b)) -AsPlainText -Force
    New-LocalUser -Name 'mmp-ro' -Password $pw -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires `
        -Description 'MMP read-only tasks (S4U logon only)' | Out-Null
    Add-LocalGroupMember -Group $users -Member 'mmp-ro'
}
$roSid = (Get-LocalUser -Name 'mmp-ro').SID.Value
& "$Bin\mmp-executor.exe" lsa-rights --account mmp-ro --grant SeBatchLogonRight --grant SeDenyInteractiveLogonRight --grant SeDenyRemoteInteractiveLogonRight
if ($LASTEXITCODE -ne 0) { throw 'lsa-rights failed' }

Step 'services'
if (-not (Get-Service MMPExecutor -ErrorAction SilentlyContinue)) {
    New-Service -Name MMPExecutor -BinaryPathName "`"$Bin\mmp-executor.exe`" run" -StartupType Automatic -DisplayName 'MMP Executor' | Out-Null
}
if (-not (Get-Service MMPAgent -ErrorAction SilentlyContinue)) {
    New-Service -Name MMPAgent -BinaryPathName "`"$Bin\mmp-agent.exe`"" -StartupType Automatic -DisplayName 'MMP Agent' | Out-Null
    Invoke-Sc @('config', 'MMPAgent', 'obj=', 'NT SERVICE\MMPAgent')
}
foreach ($n in 'MMPExecutor', 'MMPAgent') {
    Invoke-Sc @('sidtype', $n, 'unrestricted')
    Invoke-Sc @('failure', $n, 'reset=', '86400', 'actions=', 'restart/5000/restart/5000/restart/5000')
}
# Security review finding #1: the agent keeps only SeChangeNotifyPrivilege. Without SeImpersonatePrivilege a token it
# could get from a SYSTEM client (a pipe or share it serves) is no use to it. Set on every install and upgrade; applies
# from the service's next start.
Invoke-Sc @('privs', 'MMPAgent', 'SeChangeNotifyPrivilege')
# NT SERVICE\MMPAgent exists from here on (the service SID).
Invoke-Icacls @("$Data\trust.json", '/inheritance:r', '/grant:r', "${SY}:F", "${BA}:F", 'NT SERVICE\MMPAgent:R')
Invoke-Icacls @("$Data\agent", '/inheritance:r', '/grant:r', "${SY}:(OI)(CI)F", 'NT SERVICE\MMPAgent:(OI)(CI)F')
Invoke-Icacls @("$Data\logs\agent", '/grant', 'NT SERVICE\MMPAgent:(OI)(CI)M')

Step 'firewall rules'
foreach ($r in 'MMP-Executor-Block-Out', 'MMP-Executor-Block-In', 'MMP-RO-Block-Out') {
    Get-NetFirewallRule -Name $r -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}
New-NetFirewallRule -Name 'MMP-Executor-Block-Out' -DisplayName 'MMP executor: block outbound' -Direction Outbound -Action Block `
    -Service MMPExecutor -Profile Any | Out-Null
New-NetFirewallRule -Name 'MMP-Executor-Block-In' -DisplayName 'MMP executor: block inbound' -Direction Inbound -Action Block `
    -Service MMPExecutor -Profile Any | Out-Null
New-NetFirewallRule -Name 'MMP-RO-Block-Out' -DisplayName 'MMP read-only tasks (mmp-ro): block outbound' -Direction Outbound -Action Block `
    -LocalUser "O:LSD:(A;;CC;;;$roSid)" -Profile Any | Out-Null

Step 'kept package (rollback source of the next client.update)'
$busy = $false
if (Test-Path "$Data\executor\update.json") {
    $u = Get-Content -Raw "$Data\executor\update.json" | ConvertFrom-Json
    $busy = $u.phase -eq 'armed' -or $u.phase -eq 'rolling_back'
}
if ($Package -and (Test-Path $Package) -and -not $busy) {
    New-Item -ItemType Directory -Force "$Data\executor\packages" | Out-Null
    Copy-Item -Force $Package "$Data\executor\packages\installed.msi"
    $info = [ordered]@{ file = 'installed.msi'; version = $Version; security_version = [int64]$SecurityVersion }
    [IO.File]::WriteAllText("$Data\executor\packages\installed.json", ($info | ConvertTo-Json))
}

Step 'start MMPExecutor'
$fresh = -not (Test-Path "$Data\executor-key.json")
Start-Service MMPExecutor
$deadline = (Get-Date).AddSeconds(60)
while ($fresh -and -not (Test-Path "$Data\executor-key.json")) {
    if ((Get-Service MMPExecutor).Status -eq 'Stopped' -or (Get-Date) -gt $deadline) { throw "MMPExecutor didn't start; see $Data\logs\executor.log" }
    Start-Sleep 1
}

Step 'enrollment token'
$agentDir = "$Data\agent"
if ($Token) {
    if ((Test-Path "$agentDir\tls.crt") -and $Reenroll -ne '1') {
        Write-Output 'This host already has an agent identity; ENROLLTOKEN ignored (REENROLL=1 replaces it).'
    } else {
        foreach ($f in 'tls.key', 'tls.crt', 'chain.crt', 'agent.json', 'enroll.json', 'tls.next.key', 'tls.next.crt', 'enroll-token') {
            Remove-Item -Force "$agentDir\$f" -ErrorAction SilentlyContinue
        }
        [IO.File]::WriteAllText("$agentDir\enroll-token", $Token.Trim())
        Invoke-Icacls @("$agentDir\enroll-token", '/reset')
    }
} elseif (-not (Test-Path "$agentDir\tls.crt")) {
    Write-Output 'No ENROLLTOKEN and no agent identity: the agent waits for a token.'
}
Step 'start MMPAgent'
# The agent starts once the executor's pipe exists (an agent that comes up first can hang on its first IPC call,
# backlog N239).
$deadline = (Get-Date).AddSeconds(60)
while (-not ([IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\mmp-executor') -and (Get-Date) -lt $deadline) { Start-Sleep 1 }
Start-Sleep 2
Start-Service MMPAgent
exit 0
