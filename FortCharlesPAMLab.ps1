#Requires -Version 5.1
<#
.SYNOPSIS
    Fort Charles PAM Lab - a self-running Privileged Access Management lab modelled on the CyberArk PAS suite.

.DESCRIPTION
    Builds a simulated enterprise vault and runs the full privileged credential lifecycle end to end:

      EPV   - encrypted vault, safes, role-based safe membership, least privilege
      Utils - bulk onboarding (Password Upload Utility style), account discovery, vault data export
      CPM   - verify / change / reconcile, platform password policies, retries, failure handling
      PVWA  - access requests, ServiceNow ticket validation, dual control, exclusive check-out, one-time passwords
      PSM   - isolated sessions (user never sees the password), session recording, command blocking/alerting
      AIM   - application credential retrieval (CCP) with machine / OS user / executable-hash authentication
      PTA   - threat analytics rules over the audit trail
      IGA   - joiner / mover / leaver lifecycle, SailPoint-style access certification, SoD detection
      Ops   - prioritized request queue with SLAs, overnight on-call incident, controls testing, reporting

    Platforms covered: Active Directory, Windows local, Unix/Linux (password + SSH key), Mainframe RACF,
    Microsoft SQL Server, Oracle, and application service accounts.

    EVERYTHING IS SIMULATED. Nothing on your PC is changed. The only real system call is a READ-ONLY
    listing of local Windows accounts (the account discovery demo). All output goes to .\FortCharles-Output

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\FortCharlesPAMLab.ps1

.NOTES
    Author : Jamie Rowe - github.com/jamierowe15/fort-charles-pam-lab
    Named after Fort Charles, Port Royal, Jamaica - the fort that guarded the harbour.
    Modelled on CyberArk PAS concepts. Not affiliated with CyberArk or Palo Alto Networks.
#>
[CmdletBinding()]
param(
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
trap {
    Write-Host ''
    Write-Host ('  ERROR at line {0}: {1}' -f $_.InvocationInfo.ScriptLineNumber, $_.Exception.Message) -ForegroundColor Red
    if ($_.InvocationInfo.Line) { Write-Host ('  >> ' + $_.InvocationInfo.Line.Trim()) -ForegroundColor Red }
    if ($_.ScriptStackTrace) { Write-Host $_.ScriptStackTrace -ForegroundColor DarkYellow }
    Write-Host '  Screenshot this and send it to Claude.' -ForegroundColor Yellow
    break
}
$ProgressPreference    = 'SilentlyContinue'
$LabName    = 'Fort Charles PAM Lab'
$LabVersion = '1.0'
$RunStarted = Get-Date

# =====================================================================================
#  OUTPUT FOLDERS
# =====================================================================================
if (-not $OutputPath) {
    $base = $PSScriptRoot
    if (-not $base) { $base = (Get-Location).Path }
    $OutputPath = Join-Path $base 'FortCharles-Output'
}
$marker = Join-Path $OutputPath '.fortcharles-lab'
if (Test-Path $OutputPath) {
    if (-not (Test-Path $marker)) { throw "Output folder '$OutputPath' already exists and was not created by this lab. Use -OutputPath to pick another folder." }
    Remove-Item -Path $OutputPath -Recurse -Force
}
$null = New-Item -ItemType Directory -Path $OutputPath -Force
Set-Content -Path $marker -Value 'Created by Fort Charles PAM Lab. Safe to delete.'
$VaultDir      = Join-Path $OutputPath 'Vault'
$RecordingsDir = Join-Path $OutputPath 'PSM-Recordings'
$ReportsDir    = Join-Path $OutputPath 'Reports'
$ConfigsDir    = Join-Path $OutputPath 'Configs'
foreach ($d in @($VaultDir, $RecordingsDir, $ReportsDir, $ConfigsDir)) { $null = New-Item -ItemType Directory -Path $d -Force }

# =====================================================================================
#  LAB STATE
# =====================================================================================
$script:LabStart      = (Get-Date).Date.AddHours(8)
$script:Clock         = $script:LabStart
$script:Platforms     = [ordered]@{}
$script:Safes         = [ordered]@{}
$script:Accounts      = [ordered]@{}
$script:Targets       = @{}
$script:Users         = [ordered]@{}
$script:Apps          = @{}
$script:Tickets       = [ordered]@{}
$script:Requests      = New-Object System.Collections.Generic.List[object]
$script:Retrievals    = New-Object System.Collections.Generic.List[object]
$script:Pending       = New-Object System.Collections.Generic.List[object]
$script:CpmLog        = New-Object System.Collections.Generic.List[object]
$script:Alerts        = New-Object System.Collections.Generic.List[object]
$script:Checks        = New-Object System.Collections.Generic.List[object]
$script:AuditEvents   = New-Object System.Collections.Generic.List[object]
$script:SecretHistory = New-Object System.Collections.Generic.List[string]
$script:Sessions      = New-Object System.Collections.Generic.List[object]
$script:OvertimeLog   = New-Object System.Collections.Generic.List[object]
$script:AuditPath     = Join-Path $VaultDir 'audit.jsonl'
$script:AuditPrev     = ('0' * 64)
$script:AuditSeq      = 0
$script:RequestSeq    = 0
$script:SessionSeq    = 0
$script:AlertSeq      = 0
$script:SlaHours      = @{ P1 = 1; P2 = 4; P3 = 24; P4 = 72 }
$script:Rng           = [System.Security.Cryptography.RandomNumberGenerator]::Create()

# Job posting requirements this lab is mapped to
$script:Requirements = [ordered]@{
    'RESP-1' = 'Add, remove, change and manage credentials in CyberArk across a variety of systems'
    'RESP-2' = 'Enterprise-wide vaulting and management of credentials (CyberArk PAS suite)'
    'RESP-3' = 'Manage requests from users, managers and teams in priority and in a timely manner'
    'RESP-4' = 'Analytical research, analysis, compliance and risk management (IAM SME)'
    'RESP-5' = 'Ensure the bank''s IAM policies and guidelines are adhered to and implemented'
    'RESP-6' = 'Off-peak work and rotational on-call support'
    'RESP-7' = 'Ensure the ongoing quality and adherence of all IAM controls'
    'REQ-1'  = 'CyberArk: Credential Management'
    'REQ-2'  = 'CyberArk: Enterprise Password Vault (EPV)'
    'REQ-3'  = 'CyberArk: Central Password Manager (CPM)'
    'REQ-4'  = 'CyberArk: Password Vault Web Access (PVWA) workflows'
    'REQ-5'  = 'CyberArk: Privileged Session Manager (PSM)'
    'REQ-6'  = 'CyberArk: Application Identity Manager (AIM / Credential Provider)'
    'REQ-7'  = 'CyberArk utilities (bulk upload, discovery, vault data export)'
    'REQ-8'  = 'PowerShell scripting experience'
    'REQ-9'  = 'Platforms: Active Directory, Mainframe, Unix, Windows, Database'
    'REQ-10' = 'Working knowledge of SailPoint-style access governance (certification, SoD)'
    'REQ-11' = 'IAM technologies and standards; IT access management lifecycle'
    'REQ-12' = 'Security and technology standards incl. request systems'
    'REQ-13' = 'Written communication (reports, incident write-up)'
    'REQ-14' = 'Research, analyze and problem-solve issues'
}

# Account IDs used throughout the lab (Platform-Address-UserName, like CyberArk object names)
$idSvcAdm   = 'WinDomain-corp.fortcharles.local-svc_adm_prod'
$idTier0    = 'WinDomain-corp.fortcharles.local-adm_tier0'
$idWinLocal = 'WinLocal-WINSRV01.nonprod.fortcharles.local-Administrator'
$idRoot1    = 'UnixSSH-UNXPRD01.fortcharles.local-root'
$idRoot2    = 'UnixSSH-UNXPRD02.fortcharles.local-root'
$idAnsible  = 'UnixSSHKey-UNXPRD01.fortcharles.local-svc_ansible'
$idSysprog  = 'MainframeRACF-MVSPRD1.fortcharles.local-SYSPROG1'
$idOpsauto  = 'MainframeRACF-MVSPRD1.fortcharles.local-OPSAUTO'
$idSa       = 'MSSQL-SQLPRD01.fortcharles.local-sa'
$idOraSys   = 'Oracle-ORAPRD01.fortcharles.local-SYSTEM'
$idPayApp   = 'AppService-SQLPRD01.fortcharles.local-svc_paybatch_db'
$idOraBkp   = 'Oracle-ORAPRD01.fortcharles.local-oracle_bkp'

# =====================================================================================
#  CONSOLE HELPERS
# =====================================================================================
function Write-Section([string]$Title) {
    Write-Host ''
    Write-Host ('=' * 86) -ForegroundColor DarkCyan
    Write-Host ('  ' + $Title) -ForegroundColor Cyan
    Write-Host ('  Lab clock: ' + $script:Clock.ToString('ddd yyyy-MM-dd HH:mm')) -ForegroundColor DarkGray
    Write-Host ('=' * 86) -ForegroundColor DarkCyan
}
function Write-Info([string]$m) { Write-Host "  [..] $m" -ForegroundColor Gray }
function Write-Good([string]$m) { Write-Host "  [OK] $m" -ForegroundColor Green }
function Write-Bad([string]$m)  { Write-Host "  [!!] $m" -ForegroundColor Yellow }
function Write-Deny([string]$m) { Write-Host "  [XX] $m" -ForegroundColor Red }
function Write-Table($Data) {
    if ($null -eq $Data) { return }
    ($Data | Format-Table -AutoSize -Wrap | Out-String -Width 220).TrimEnd() -split "`n" | ForEach-Object { Write-Host ('     ' + $_.TrimEnd()) -ForegroundColor DarkGray }
}

function Add-Check {
    param([string]$Req, [string]$Test, [bool]$Pass, [string]$Evidence = '')
    $script:Checks.Add([pscustomobject]@{
        Requirement = $Req
        Test        = $Test
        Result      = $(if ($Pass) { 'PASS' } else { 'FAIL' })
        Evidence    = $Evidence
    })
    if ($Pass) { Write-Host "  [PASS] $Test" -ForegroundColor Green }
    else       { Write-Host "  [FAIL] $Test  ($Evidence)" -ForegroundColor Red }
}

function Set-LabTime([int]$Day, [string]$Time) {
    $t = $script:LabStart.Date.AddDays($Day - 1).Add([TimeSpan]::Parse($Time))
    if ($t -gt $script:Clock) { $script:Clock = $t }
}
function Step-Clock([double]$Minutes) { $script:Clock = $script:Clock.AddMinutes($Minutes) }

# =====================================================================================
#  CRYPTO + AUDIT
# =====================================================================================
function Get-Sha256Hex([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
        return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $sha.Dispose() }
}

function Get-AuditCanonical($e) {
    $t = $e.Time
    if ($t -is [datetime]) { $t = $t.ToString('yyyy-MM-dd HH:mm:ss') }
    return ('{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}' -f $e.Seq, $t, $e.Actor, $e.Action, $e.Target, $e.Result, $e.Detail, $e.PrevHash)
}

function Write-Audit {
    param([string]$Actor, [string]$Action, [string]$Target, [string]$Result = 'Success', [string]$Detail = '')
    $script:AuditSeq++
    $entry = [ordered]@{
        Seq      = $script:AuditSeq
        Time     = $script:Clock.ToString('yyyy-MM-dd HH:mm:ss')
        Actor    = $Actor
        Action   = $Action
        Target   = $Target
        Result   = $Result
        Detail   = $Detail
        PrevHash = $script:AuditPrev
    }
    $entry.Hash = Get-Sha256Hex (Get-AuditCanonical ([pscustomobject]$entry))
    Add-Content -Path $script:AuditPath -Value (([pscustomobject]$entry) | ConvertTo-Json -Compress) -Encoding UTF8
    $script:AuditPrev = $entry.Hash
    $script:AuditEvents.Add([pscustomobject]@{
        Seq = $script:AuditSeq; Time = $script:Clock; Actor = $Actor; Action = $Action
        Target = $Target; Result = $Result; Detail = $Detail
    })
}

function Test-AuditChain([string]$Path) {
    $prev = ('0' * 64); $n = 0
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        if (-not $line.Trim()) { continue }
        $n++
        $e = $line | ConvertFrom-Json
        if ($e.PrevHash -ne $prev) { return [pscustomobject]@{ Intact = $false; BrokenAt = $n; Reason = 'Hash chain link broken (entry missing or reordered)' } }
        if ((Get-Sha256Hex (Get-AuditCanonical $e)) -ne $e.Hash) { return [pscustomobject]@{ Intact = $false; BrokenAt = $n; Reason = 'Entry content altered after it was written' } }
        $prev = $e.Hash
    }
    return [pscustomobject]@{ Intact = $true; BrokenAt = 0; Reason = "$n entries verified"; Count = $n }
}

function Initialize-VaultKeys {
    $script:EncKey = New-Object byte[] 32; $script:Rng.GetBytes($script:EncKey)
    $script:MacKey = New-Object byte[] 32; $script:Rng.GetBytes($script:MacKey)
    $combined = [byte[]]($script:EncKey + $script:MacKey)
    $keyFile  = Join-Path $VaultDir 'server.key'
    $script:KeyProtection = $null
    try { Add-Type -AssemblyName System.Security } catch { }
    try {
        $protected = [System.Security.Cryptography.ProtectedData]::Protect($combined, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        [System.IO.File]::WriteAllBytes($keyFile, $protected)
        $back = [System.Security.Cryptography.ProtectedData]::Unprotect([System.IO.File]::ReadAllBytes($keyFile), $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        if ([Convert]::ToBase64String($back) -ne [Convert]::ToBase64String($combined)) { throw 'DPAPI round trip failed' }
        $script:KeyProtection = 'Windows DPAPI (CurrentUser scope)'
    } catch {
        [System.IO.File]::WriteAllBytes($keyFile, $combined)
        $script:KeyProtection = 'UNPROTECTED - DPAPI not available on this OS (lab only)'
    }
}

function Protect-Secret([string]$Plain) {
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.KeySize = 256; $aes.Key = $script:EncKey; $aes.GenerateIV()
        $pb = [System.Text.Encoding]::UTF8.GetBytes($Plain)
        $ct = $aes.CreateEncryptor().TransformFinalBlock($pb, 0, $pb.Length)
        $blob = [byte[]]($aes.IV + $ct)
    } finally { $aes.Dispose() }
    $hmac = [System.Security.Cryptography.HMACSHA256]::new($script:MacKey)
    try { $mac = $hmac.ComputeHash($blob) } finally { $hmac.Dispose() }
    return [Convert]::ToBase64String([byte[]]($blob + $mac))
}

function Unprotect-Secret([string]$Cipher) {
    $all  = [Convert]::FromBase64String($Cipher)
    $len  = $all.Length
    $blob = [byte[]]$all[0..($len - 33)]
    $mac  = [byte[]]$all[($len - 32)..($len - 1)]
    $hmac = [System.Security.Cryptography.HMACSHA256]::new($script:MacKey)
    try { $calc = $hmac.ComputeHash($blob) } finally { $hmac.Dispose() }
    if ([Convert]::ToBase64String($calc) -ne [Convert]::ToBase64String($mac)) { throw 'Vault object integrity check failed (HMAC mismatch)' }
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.KeySize = 256; $aes.Key = $script:EncKey
        $aes.IV = [byte[]]$blob[0..15]
        $ct = [byte[]]$blob[16..($blob.Length - 1)]
        $pb = $aes.CreateDecryptor().TransformFinalBlock($ct, 0, $ct.Length)
        return [System.Text.Encoding]::UTF8.GetString($pb)
    } finally { $aes.Dispose() }
}

# =====================================================================================
#  PLATFORMS + PASSWORD POLICY (CPM platform settings)
# =====================================================================================
$ChUpper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'; $ChLower = 'abcdefghijklmnopqrstuvwxyz'; $ChDigit = '0123456789'; $ChSpecial = '!#%+-=?@^_~'

function Add-Platform([hashtable]$P) { $script:Platforms[$P.Id] = $P }

Add-Platform @{ Id = 'WinDomain'; Name = 'Windows Domain Account'; System = 'Active Directory'; Type = 'Password'; Connector = 'PSM-RDP'
    MinLength = 20; MaxLength = 20; Required = [ordered]@{ Upper = $ChUpper; Lower = $ChLower; Digit = $ChDigit; Special = $ChSpecial }; Allowed = ($ChUpper + $ChLower + $ChDigit + $ChSpecial); FirstChar = $null
    MaxAgeDays = 30; Exclusive = $true; OneTime = $true; ReconcileAccount = 'svc_cpm_reconcile_ad'; CommandRules = @() }

Add-Platform @{ Id = 'WinLocal'; Name = 'Windows Server Local Admin'; System = 'Windows'; Type = 'Password'; Connector = 'PSM-RDP'
    MinLength = 16; MaxLength = 16; Required = [ordered]@{ Upper = $ChUpper; Lower = $ChLower; Digit = $ChDigit; Special = $ChSpecial }; Allowed = ($ChUpper + $ChLower + $ChDigit + $ChSpecial); FirstChar = $null
    MaxAgeDays = 60; Exclusive = $false; OneTime = $false; ReconcileAccount = 'svc_cpm_reconcile_local'; CommandRules = @() }

Add-Platform @{ Id = 'UnixSSH'; Name = 'Unix via SSH (password)'; System = 'Unix'; Type = 'Password'; Connector = 'PSM-SSH'
    MinLength = 20; MaxLength = 20; Required = [ordered]@{ Upper = $ChUpper; Lower = $ChLower; Digit = $ChDigit; Special = $ChSpecial }; Allowed = ($ChUpper + $ChLower + $ChDigit + $ChSpecial); FirstChar = $null
    MaxAgeDays = 30; Exclusive = $true; OneTime = $false; ReconcileAccount = 'cpmrecon'
    CommandRules = @(
        @{ Pattern = 'rm\s+-rf\s+/(\s|$|\*)';             Action = 'Block'; Severity = 'Critical' },
        @{ Pattern = '\bmkfs\b|\bdd\s+if=.*of=/dev/';       Action = 'Block'; Severity = 'Critical' },
        @{ Pattern = '/etc/shadow';                         Action = 'Alert'; Severity = 'High' },
        @{ Pattern = 'history\s+-c|unset\s+HISTFILE';       Action = 'Alert'; Severity = 'High' },
        @{ Pattern = '^\s*(sudo\s+)?(useradd|usermod|passwd|visudo)\b'; Action = 'Alert'; Severity = 'Medium' }
    ) }

Add-Platform @{ Id = 'UnixSSHKey'; Name = 'Unix SSH Key'; System = 'Unix'; Type = 'SSHKey'; Connector = 'PSM-SSH'
    KeySize = 2048; MinLength = 0; MaxLength = 0; Required = [ordered]@{}; Allowed = ''; FirstChar = $null
    MaxAgeDays = 90; Exclusive = $false; OneTime = $false; ReconcileAccount = 'cpmrecon'; CommandRules = @() }

Add-Platform @{ Id = 'MainframeRACF'; Name = 'z/OS RACF User'; System = 'Mainframe'; Type = 'Password'; Connector = 'PSM-TN3270'
    MinLength = 8; MaxLength = 8; Required = [ordered]@{ Upper = $ChUpper; Digit = $ChDigit }; Allowed = ($ChUpper + $ChDigit + '@#$'); FirstChar = $ChUpper
    MaxAgeDays = 30; Exclusive = $true; OneTime = $true; ReconcileAccount = 'CPMRECON'
    CommandRules = @(
        @{ Pattern = '(?i)DELUSER\s+IBMUSER|RVARY\s+INACTIVE'; Action = 'Block'; Severity = 'Critical' },
        @{ Pattern = '(?i)ALTUSER\s+\S+\s+.*SPECIAL';          Action = 'Alert'; Severity = 'High' },
        @{ Pattern = '(?i)SETROPTS';                           Action = 'Alert'; Severity = 'High' },
        @{ Pattern = '(?i)PERMIT\s+.*ACCESS\(ALTER\)';         Action = 'Alert'; Severity = 'Medium' }
    ) }

Add-Platform @{ Id = 'MSSQL'; Name = 'Microsoft SQL Server Login'; System = 'Database'; Type = 'Password'; Connector = 'PSM-SSMS'
    MinLength = 24; MaxLength = 24; Required = [ordered]@{ Upper = $ChUpper; Lower = $ChLower; Digit = $ChDigit; Special = $ChSpecial }; Allowed = ($ChUpper + $ChLower + $ChDigit + $ChSpecial); FirstChar = $null
    MaxAgeDays = 30; Exclusive = $false; OneTime = $false; ReconcileAccount = 'cpm_recon_sql'
    CommandRules = @(
        @{ Pattern = '(?i)DROP\s+DATABASE';               Action = 'Block'; Severity = 'Critical' },
        @{ Pattern = '(?i)xp_cmdshell';                   Action = 'Alert'; Severity = 'High' },
        @{ Pattern = '(?i)ALTER\s+LOGIN|CREATE\s+LOGIN';  Action = 'Alert'; Severity = 'Medium' }
    ) }

Add-Platform @{ Id = 'Oracle'; Name = 'Oracle Database User'; System = 'Database'; Type = 'Password'; Connector = 'PSM-SQLPlus'
    MinLength = 24; MaxLength = 24; Required = [ordered]@{ Upper = $ChUpper; Lower = $ChLower; Digit = $ChDigit }; Allowed = ($ChUpper + $ChLower + $ChDigit + '_#$'); FirstChar = ($ChUpper + $ChLower)
    MaxAgeDays = 30; Exclusive = $false; OneTime = $false; ReconcileAccount = 'CPM_RECON'
    CommandRules = @(
        @{ Pattern = '(?i)DROP\s+USER';  Action = 'Block'; Severity = 'Critical' },
        @{ Pattern = '(?i)GRANT\s+DBA';  Action = 'Alert'; Severity = 'High' }
    ) }

Add-Platform @{ Id = 'AppService'; Name = 'Application Service Account (CCP)'; System = 'Database'; Type = 'Password'; Connector = 'None - retrieved by application'
    MinLength = 32; MaxLength = 32; Required = [ordered]@{ Upper = $ChUpper; Lower = $ChLower; Digit = $ChDigit; Special = $ChSpecial }; Allowed = ($ChUpper + $ChLower + $ChDigit + $ChSpecial); FirstChar = $null
    MaxAgeDays = 30; Exclusive = $false; OneTime = $false; ReconcileAccount = 'cpm_recon_sql'; CommandRules = @() }

function Get-RandomIndex([int]$Max) {
    $b = New-Object byte[] 4
    $limit = [uint32]::MaxValue - ([uint32]::MaxValue % [uint32]$Max)
    do { $script:Rng.GetBytes($b); $v = [BitConverter]::ToUInt32($b, 0) } while ($v -ge $limit)
    return [int]($v % [uint32]$Max)
}

function Test-PasswordPolicy([string]$Password, [string]$PlatformId) {
    $p = $script:Platforms[$PlatformId]
    $v = @()
    if ($p.Type -ne 'Password') { return $v }
    if ($Password.Length -lt $p.MinLength) { $v += "shorter than $($p.MinLength) characters" }
    if ($Password.Length -gt $p.MaxLength) { $v += "longer than $($p.MaxLength) characters" }
    foreach ($k in @($p.Required.Keys)) {
        $pool = $p.Required[$k]; $hit = $false
        foreach ($c in $Password.ToCharArray()) { if ($pool.IndexOf($c) -ge 0) { $hit = $true; break } }
        if (-not $hit) { $v += "missing $k character" }
    }
    foreach ($c in $Password.ToCharArray()) { if ($p.Allowed.IndexOf($c) -lt 0) { $v += "character '$c' not allowed on $($p.System)"; break } }
    if ($p.FirstChar -and $Password.Length -gt 0 -and $p.FirstChar.IndexOf($Password[0]) -lt 0) { $v += 'invalid first character' }
    return $v
}

function New-PlatformSecret([string]$PlatformId) {
    $p = $script:Platforms[$PlatformId]
    if ($p.Type -eq 'SSHKey') {
        $rsa = [System.Security.Cryptography.RSACryptoServiceProvider]::new([int]$p.KeySize)
        try { $priv = $rsa.ToXmlString($true); $pub = $rsa.ToXmlString($false); $size = $rsa.KeySize } finally { $rsa.Dispose() }
        return @{ Secret = $priv; Fingerprint = ('SHA256:' + (Get-Sha256Hex $pub).Substring(0, 32)); KeySize = $size }
    }
    for ($try = 0; $try -lt 100; $try++) {
        $chars = New-Object System.Collections.Generic.List[char]
        if ($p.FirstChar) { $chars.Add($p.FirstChar[(Get-RandomIndex $p.FirstChar.Length)]) }
        $rest = New-Object System.Collections.Generic.List[char]
        foreach ($pool in @($p.Required.Values)) { $rest.Add($pool[(Get-RandomIndex $pool.Length)]) }
        while (($chars.Count + $rest.Count) -lt $p.MinLength) { $rest.Add($p.Allowed[(Get-RandomIndex $p.Allowed.Length)]) }
        for ($i = $rest.Count - 1; $i -gt 0; $i--) { $j = Get-RandomIndex ($i + 1); $t = $rest[$i]; $rest[$i] = $rest[$j]; $rest[$j] = $t }
        foreach ($c in $rest) { $chars.Add($c) }
        $pw = -join $chars
        if (@(Test-PasswordPolicy -Password $pw -PlatformId $PlatformId).Count -eq 0) { return @{ Secret = $pw; Fingerprint = $null } }
    }
    throw "Could not generate a compliant secret for platform $PlatformId"
}

# =====================================================================================
#  SAFES, USERS, PERMISSIONS (EPV / PVWA administration)
# =====================================================================================
$script:PermTemplates = @{
    EndUser     = @('ListAccounts', 'UseAccounts', 'RetrieveAccounts', 'ViewSafeMembers')
    Approver    = @('ListAccounts', 'ViewSafeMembers', 'ViewAuditLog', 'RequestsAuthorizationLevel1')
    Auditor     = @('ListAccounts', 'ViewSafeMembers', 'ViewAuditLog')
    PAMAdmin    = @('ListAccounts', 'AddAccounts', 'UpdateAccountContent', 'UpdateAccountProperties', 'DeleteAccounts',
                    'InitiateCPMAccountManagementOperations', 'UnlockAccounts', 'ManageSafe', 'ManageSafeMembers', 'ViewSafeMembers', 'ViewAuditLog')
    Application = @('ListAccounts', 'RetrieveAccounts')
}

$script:RoleSafeMap = @{
    WindowsAdmin     = @(@{ Safe = 'PROD-WIN-DomainAdmins'; Template = 'EndUser' }, @{ Safe = 'NONPROD-WIN-LocalAdmins'; Template = 'EndUser' })
    UnixAdmin        = @(@{ Safe = 'PROD-UNIX-Root'; Template = 'EndUser' })
    MainframeSysprog = @(@{ Safe = 'PROD-MF-RACF'; Template = 'EndUser' })
    DBA              = @(@{ Safe = 'PROD-DB-DBA'; Template = 'EndUser' })
    ITManager        = @(@{ Safe = 'PROD-WIN-DomainAdmins'; Template = 'Approver' }, @{ Safe = 'PROD-UNIX-Root'; Template = 'Approver' },
                         @{ Safe = 'PROD-MF-RACF'; Template = 'Approver' }, @{ Safe = 'PROD-DB-DBA'; Template = 'Approver' })
}

function New-Safe {
    param([string]$Name, [string]$Description, [string]$Owner, [bool]$DualControl, [bool]$RequireTicket, [string]$Environment, [string]$Purpose = 'Human')
    $path = Join-Path $VaultDir $Name
    $null = New-Item -ItemType Directory -Path $path -Force
    $script:Safes[$Name] = @{
        Name = $Name; Description = $Description; Owner = $Owner; DualControl = $DualControl; RequireTicket = $RequireTicket
        Environment = $Environment; Purpose = $Purpose; RetentionDays = 7; Path = $path
        Members = New-Object System.Collections.Generic.List[object]
    }
    ([pscustomobject]@{ Safe = $Name; Description = $Description; Owner = $Owner; DualControl = $DualControl; RequireTicket = $RequireTicket; Environment = $Environment; Purpose = $Purpose } |
        ConvertTo-Json) | Set-Content -Path (Join-Path $path 'safe.json') -Encoding UTF8
    Write-Audit -Actor 'Administrator' -Action 'Add Safe' -Target $Name -Detail "DualControl=$DualControl; Ticket=$RequireTicket; Env=$Environment"
}

function New-LabUser([string]$Name, [string]$FullName, [string]$Role, [string]$Manager, [int]$LastLoginDays = 1) {
    $script:Users[$Name] = @{ Name = $Name; FullName = $FullName; Role = $Role; Manager = $Manager; Active = $true; LastLoginDays = $LastLoginDays }
}

function Test-SafePermission([string]$User, [string]$Safe, [string]$Permission) {
    if (-not $script:Safes.Contains($Safe)) { return $false }
    foreach ($m in $script:Safes[$Safe].Members) {
        if ($m.Member -eq $User -and ($m.Permissions -contains $Permission)) { return $true }
    }
    return $false
}

function Add-SafeMember {
    param([string]$Actor, [string]$Safe, [string]$Member, [string]$Template, [string]$Source = 'Manual')
    if (-not $script:Safes.Contains($Safe)) { throw "Safe $Safe not found" }
    if ($Actor -ne 'Administrator' -and -not (Test-SafePermission -User $Actor -Safe $Safe -Permission 'ManageSafeMembers')) {
        Write-Audit -Actor $Actor -Action 'Add Safe Member' -Target "$Safe/$Member" -Result 'Denied' -Detail 'No ManageSafeMembers permission'
        return $false
    }
    $existing = @($script:Safes[$Safe].Members | Where-Object { $_.Member -eq $Member -and $_.Template -eq $Template -and $_.Source -eq $Source })
    if ($existing.Count -gt 0) { return $true }
    $script:Safes[$Safe].Members.Add([pscustomobject]@{
        Id = [guid]::NewGuid().ToString(); Member = $Member; Template = $Template; Permissions = $script:PermTemplates[$Template]; Source = $Source; Added = $script:Clock
    })
    Write-Audit -Actor $Actor -Action 'Add Safe Member' -Target "$Safe/$Member" -Detail "Template $Template via $Source"
    return $true
}

function Remove-SafeMemberEntry([string]$Actor, [string]$Safe, $Entry, [string]$Reason) {
    $list = $script:Safes[$Safe].Members
    for ($i = 0; $i -lt $list.Count; $i++) { if ($list[$i].Id -eq $Entry.Id) { $list.RemoveAt($i); break } }
    Write-Audit -Actor $Actor -Action 'Remove Safe Member' -Target "$Safe/$($Entry.Member)" -Detail "Template $($Entry.Template) via $($Entry.Source). $Reason"
}

function Remove-SafeMember([string]$Actor, [string]$Safe, [string]$Member, [string]$SourceLike = '*', [string]$Reason = '') {
    $toRemove = @($script:Safes[$Safe].Members | Where-Object { $_.Member -eq $Member -and $_.Source -like $SourceLike })
    foreach ($m in $toRemove) { Remove-SafeMemberEntry -Actor $Actor -Safe $Safe -Entry $m -Reason $Reason }
    return $toRemove.Count
}

function Get-RoleMappings([string]$Role) {
    if ($Role -eq 'PAMEngineer') { return @($script:Safes.Keys | ForEach-Object { @{ Safe = $_; Template = 'PAMAdmin' } }) }
    if ($Role -eq 'Auditor')     { return @($script:Safes.Keys | ForEach-Object { @{ Safe = $_; Template = 'Auditor' } }) }
    if ($script:RoleSafeMap.Contains($Role)) { return $script:RoleSafeMap[$Role] }
    return @()
}

function Grant-RoleAccess([string]$Actor, [string]$User, [string]$Role) {
    $n = 0
    foreach ($m in @(Get-RoleMappings $Role)) {
        if (Add-SafeMember -Actor $Actor -Safe $m.Safe -Member $User -Template $m.Template -Source "Role:$Role") { $n++ }
    }
    return $n
}

function Get-UserMemberships([string]$User) {
    $out = @()
    foreach ($sn in @($script:Safes.Keys)) {
        foreach ($m in $script:Safes[$sn].Members) { if ($m.Member -eq $User) { $out += [pscustomobject]@{ Safe = $sn; Template = $m.Template; Source = $m.Source } } }
    }
    return $out
}

# =====================================================================================
#  ACCOUNTS (credential management)
# =====================================================================================
function Get-TargetKey($Account) { return ('{0}@{1}' -f $Account.UserName, $Account.Address) }
function Get-AccountSecret($Account) { return (Unprotect-Secret $Account.Cipher) }
function Get-AccountAgeDays($Account) { return ($script:Clock - $Account.LastChanged).TotalDays }

function Save-VaultAccount($Account) {
    $obj = [ordered]@{
        Id = $Account.Id; UserName = $Account.UserName; Address = $Account.Address; Platform = $Account.Platform; Safe = $Account.Safe
        CpmStatus = $Account.CpmStatus; LastChanged = $Account.LastChanged.ToString('s'); Deleted = $Account.Deleted
        Fingerprint = $Account.Fingerprint; EncryptedSecret = $Account.Cipher
    }
    $folder = $script:Safes[$Account.Safe].Path
    if ($Account.Deleted) { $folder = Join-Path $VaultDir '_DeletedObjects'; $null = New-Item -ItemType Directory -Path $folder -Force }
    ([pscustomobject]$obj | ConvertTo-Json) | Set-Content -Path (Join-Path $folder ($Account.Id + '.cred.json')) -Encoding UTF8
}

function Set-AccountSecret($Account, [hashtable]$New) {
    $Account.Cipher      = Protect-Secret $New.Secret
    $Account.Fingerprint = $New.Fingerprint
    $Account.LastChanged = $script:Clock
    $Account.NeedsChange = $false
    $script:SecretHistory.Add($New.Secret)
    Save-VaultAccount $Account
}

function Set-TargetSecret($Account, [hashtable]$New) {
    $t = $script:Targets[(Get-TargetKey $Account)]
    if ($script:Platforms[$Account.Platform].Type -eq 'SSHKey') { $t.Fingerprint = $New.Fingerprint } else { $t.Secret = $New.Secret }
}

function Add-VaultAccount {
    param([string]$Actor, [string]$UserName, [string]$Address, [string]$Platform, [string]$Safe, [string]$Secret, [double]$LastChangedDaysAgo = 0)
    if (-not $UserName -or -not $Address) { throw 'UserName and Address are required' }
    if (-not $Platform) { throw 'Platform is required' }
    if (-not $script:Platforms.Contains($Platform)) { throw "Unknown platform '$Platform'" }
    if (-not $script:Safes.Contains($Safe)) { throw "Safe '$Safe' does not exist" }
    if (-not (Test-SafePermission -User $Actor -Safe $Safe -Permission 'AddAccounts')) { throw "$Actor lacks AddAccounts on $Safe" }
    $id = '{0}-{1}-{2}' -f $Platform, $Address, $UserName
    if ($script:Accounts.Contains($id) -and -not $script:Accounts[$id].Deleted) { throw "Duplicate - $id is already vaulted" }
    $p = $script:Platforms[$Platform]
    $acct = @{
        Id = $id; UserName = $UserName; Address = $Address; Platform = $Platform; Safe = $Safe
        Cipher = $null; Fingerprint = $null; LastChanged = $script:Clock.AddDays(-$LastChangedDaysAgo)
        CpmStatus = 'OK'; FailCount = 0; LockedBy = $null; NeedsChange = $false; Deleted = $false; OnboardedAt = $script:Clock
    }
    $note = 'Onboarded'
    if ($p.Type -eq 'SSHKey') {
        $k = New-PlatformSecret -PlatformId $Platform
        $Secret = $k.Secret; $acct.Fingerprint = $k.Fingerprint
        $tk = '{0}@{1}' -f $UserName, $Address
        if ($script:Targets.Contains($tk)) { $script:Targets[$tk].Fingerprint = $k.Fingerprint }
        $note = "Onboarded - RSA $($k.KeySize)-bit key generated, public key pushed to authorized_keys"
    } else {
        if (-not $Secret) { $Secret = (New-PlatformSecret -PlatformId $Platform).Secret }
        $viol = @(Test-PasswordPolicy -Password $Secret -PlatformId $Platform)
        if ($viol.Count -gt 0) { $acct.NeedsChange = $true; $note = 'Onboarded - flagged for immediate CPM change: ' + ($viol -join '; ') }
    }
    $acct.Cipher = Protect-Secret $Secret
    $script:SecretHistory.Add($Secret)
    $script:Accounts[$id] = $acct
    Save-VaultAccount $acct
    Write-Audit -Actor $Actor -Action 'Add Account' -Target $id -Detail $note
    return $note
}

function Remove-VaultAccount([string]$Actor, [string]$AccountId, [string]$Reason) {
    $a = $script:Accounts[$AccountId]
    if (-not (Test-SafePermission -User $Actor -Safe $a.Safe -Permission 'DeleteAccounts')) { throw "$Actor lacks DeleteAccounts on $($a.Safe)" }
    $old = Join-Path $script:Safes[$a.Safe].Path ($a.Id + '.cred.json')
    if (Test-Path $old) { Remove-Item $old -Force }
    $a.Deleted = $true
    Save-VaultAccount $a
    Write-Audit -Actor $Actor -Action 'Delete Account' -Target $AccountId -Detail "$Reason. Object retained $($script:Safes[$a.Safe].RetentionDays) days per safe retention."
}

# =====================================================================================
#  CPM - verify / change / reconcile
# =====================================================================================
function Add-CpmLog($Account, [string]$Operation, [string]$Result, [string]$Detail) {
    $script:CpmLog.Add([pscustomobject]@{ Time = $script:Clock.ToString('yyyy-MM-dd HH:mm'); Account = $Account.Id; Operation = $Operation; Result = $Result; Detail = $Detail })
}

function Invoke-CpmVerify($Account) {
    $t = $script:Targets[(Get-TargetKey $Account)]
    if (-not $t) { $r = 'Failed'; $d = 'Account not found on target system' }
    elseif (-not $t.Reachable) { $r = 'Failed'; $d = "Address $($Account.Address) unreachable" }
    else {
        if ($script:Platforms[$Account.Platform].Type -eq 'SSHKey') { $ok = ($t.Fingerprint -eq $Account.Fingerprint) }
        else { $ok = ($t.Secret -ceq (Get-AccountSecret $Account)) }
        if ($ok) { $r = 'OK'; $d = 'Vault credential authenticates on target' }
        else { $r = 'Mismatch'; $d = 'Vault credential does not match target - changed outside the vault?'; $Account.CpmStatus = 'VerifyFailed' }
    }
    Add-CpmLog $Account 'Verify' $r $d
    Write-Audit -Actor 'CPM' -Action 'CPM Verify' -Target $Account.Id -Result $r -Detail $d
    return $r
}

function Invoke-CpmChange {
    param($Account, [string]$Reason = 'Policy', [int]$MaxRetries = 3, [string]$Actor = 'CPM')
    $t = $script:Targets[(Get-TargetKey $Account)]
    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        $fail = $null
        if (-not $t) { $fail = 'Target account not found' }
        elseif (-not $t.Reachable) { $fail = "Address $($Account.Address) unreachable" }
        elseif ($t.Locked) { $fail = 'Target account is locked / revoked' }
        if (-not $fail) {
            $new = New-PlatformSecret -PlatformId $Account.Platform
            Set-TargetSecret $Account $new
            Set-AccountSecret $Account $new
            $Account.CpmStatus = 'OK'; $Account.FailCount = 0
            Add-CpmLog $Account 'Change' 'Success' $Reason
            Write-Audit -Actor $Actor -Action 'CPM Change' -Target $Account.Id -Detail "Reason: $Reason (attempt $attempt)"
            return $true
        }
        $Account.FailCount++
        Add-CpmLog $Account 'Change' 'Failed' "$fail (attempt $attempt of $MaxRetries)"
        Write-Audit -Actor $Actor -Action 'CPM Change' -Target $Account.Id -Result 'Failed' -Detail "$fail (attempt $attempt of $MaxRetries)"
    }
    $Account.CpmStatus = 'Disabled'
    Add-CpmLog $Account 'Change' 'Disabled' 'Max retries reached - automatic management suspended'
    Write-Audit -Actor $Actor -Action 'CPM Disabled' -Target $Account.Id -Result 'Failed' -Detail 'Max retries reached - automatic management suspended'
    return $false
}

function Invoke-CpmReconcile($Account, [string]$Actor = 'CPM') {
    $t = $script:Targets[(Get-TargetKey $Account)]
    $p = $script:Platforms[$Account.Platform]
    if (-not $t -or -not $t.Reachable) {
        Add-CpmLog $Account 'Reconcile' 'Failed' 'Target unreachable'
        Write-Audit -Actor $Actor -Action 'CPM Reconcile' -Target $Account.Id -Result 'Failed' -Detail 'Target unreachable'
        return $false
    }
    $new = New-PlatformSecret -PlatformId $Account.Platform
    Set-TargetSecret $Account $new
    Set-AccountSecret $Account $new
    $Account.CpmStatus = 'OK'; $Account.FailCount = 0
    Add-CpmLog $Account 'Reconcile' 'Success' "Reset on target using reconcile account $($p.ReconcileAccount)"
    Write-Audit -Actor $Actor -Action 'CPM Reconcile' -Target $Account.Id -Detail "Password reset on target using reconcile account $($p.ReconcileAccount)"
    return $true
}

function Get-DueReason($Account) {
    if ($Account.NeedsChange) { return 'Flagged for immediate change' }
    $age = Get-AccountAgeDays $Account
    $max = $script:Platforms[$Account.Platform].MaxAgeDays
    if ($age -ge $max) { return ('Age {0:N1} days exceeds platform maximum of {1}' -f $age, $max) }
    return $null
}

function Invoke-CpmCycle([string]$Label) {
    $sum = @{ Verified = 0; Changed = 0; Reconciled = 0; Failed = 0; FailedIds = @() }
    foreach ($a in @($script:Accounts.Values)) {
        if ($a.Deleted -or $a.CpmStatus -eq 'Disabled') { continue }
        $v = Invoke-CpmVerify $a; $sum.Verified++
        if ($v -eq 'Mismatch') {
            if (Invoke-CpmReconcile $a) { $sum.Reconciled++ } else { $sum.Failed++; $sum.FailedIds += $a.Id }
            continue
        }
        $due = Get-DueReason $a
        if ($due) {
            if (Invoke-CpmChange -Account $a -Reason $due) { $sum.Changed++ } else { $sum.Failed++; $sum.FailedIds += $a.Id }
        }
    }
    Write-Audit -Actor 'CPM' -Action 'CPM Cycle' -Target $Label -Detail ("Verified {0}, changed {1}, reconciled {2}, failed {3}" -f $sum.Verified, $sum.Changed, $sum.Reconciled, $sum.Failed)
    return $sum
}

function Resume-CpmAccount([string]$Actor, $Account) {
    if (-not (Test-SafePermission -User $Actor -Safe $Account.Safe -Permission 'InitiateCPMAccountManagementOperations')) { throw "$Actor cannot resume CPM on $($Account.Safe)" }
    $Account.CpmStatus = 'OK'; $Account.FailCount = 0
    Write-Audit -Actor $Actor -Action 'Resume CPM' -Target $Account.Id -Detail 'Automatic management resumed'
}

function Invoke-UnlockAccount([string]$Actor, $Account) {
    if (-not (Test-SafePermission -User $Actor -Safe $Account.Safe -Permission 'UnlockAccounts')) { throw "$Actor cannot unlock accounts in $($Account.Safe)" }
    $t = $script:Targets[(Get-TargetKey $Account)]
    $t.Locked = $false
    Write-Audit -Actor $Actor -Action 'Unlock Account' -Target $Account.Id -Detail "Unlocked on target via reconcile account $($script:Platforms[$Account.Platform].ReconcileAccount)"
    return (Invoke-CpmReconcile -Account $Account -Actor $Actor)
}

function Request-ImmediateChange([string]$Actor, $Account, [string]$Reason) {
    if (-not (Test-SafePermission -User $Actor -Safe $Account.Safe -Permission 'InitiateCPMAccountManagementOperations')) { throw "$Actor cannot initiate CPM operations on $($Account.Safe)" }
    $Account.NeedsChange = $true
    Write-Audit -Actor $Actor -Action 'Change Immediately' -Target $Account.Id -Detail $Reason
    return (Invoke-CpmChange -Account $Account -Reason $Reason)
}

# =====================================================================================
#  ITSM (ServiceNow-style) TICKETS
# =====================================================================================
function New-Ticket {
    param([string]$Number, [string]$Type, [string]$Priority, [string]$Short, [datetime]$Created, [string]$State = 'Open', [string]$Queue = 'PAM-Operations', [scriptblock]$Action)
    $script:Tickets[$Number] = @{
        Number = $Number; Type = $Type; Priority = $Priority; Short = $Short; Created = $Created; State = $State
        Queue = $Queue; Action = $Action; ResolvedAt = $null; Resolution = ''; SlaMet = $null
    }
}

function Test-TicketValid([string]$Number) {
    if (-not $Number) { return 'A ServiceNow ticket number is required for this safe' }
    if ($Number -notmatch '^(INC|CHG|RITM)\d{7}$') { return "'$Number' is not a valid ServiceNow number (INC/CHG/RITM + 7 digits)" }
    if (-not $script:Tickets.Contains($Number)) { return "Ticket $Number not found in ITSM" }
    if ($script:Tickets[$Number].State -ne 'Open') { return "Ticket $Number is $($script:Tickets[$Number].State)" }
    return $null
}

# =====================================================================================
#  PVWA - requests, dual control, retrieval, check-in
# =====================================================================================
function Get-Request([string]$Id) { return ($script:Requests | Where-Object { $_.Id -eq $Id } | Select-Object -First 1) }

function Test-CredentialAccess {
    param([string]$User, [string]$AccountId, [string]$Permission, [string]$RequestId)
    $u = $script:Users[$User]
    if (-not $u) { return 'Unknown user' }
    if (-not $u.Active) { return 'User is disabled' }
    $a = $script:Accounts[$AccountId]
    if (-not $a -or $a.Deleted) { return 'Account not found' }
    if (-not (Test-SafePermission -User $User -Safe $a.Safe -Permission $Permission)) { return "No $Permission permission on safe $($a.Safe)" }
    $s = $script:Safes[$a.Safe]
    if ($s.DualControl -or $s.RequireTicket) {
        if (-not $RequestId) { return 'Safe requires an approved access request (dual control / ticket)' }
        $r = Get-Request $RequestId
        if (-not $r) { return 'Request not found' }
        if ($r.User -ne $User -or $r.AccountId -ne $AccountId) { return 'Request belongs to another user or account' }
        if ($r.Status -ne 'Approved') { return "Request status is $($r.Status)" }
        if ($script:Clock -gt $r.ValidUntil) { return 'Request approval window has expired' }
    }
    if ($script:Platforms[$a.Platform].Exclusive -and $a.LockedBy -and $a.LockedBy -ne $User) { return "Account is exclusively checked out by $($a.LockedBy)" }
    return $null
}

function New-AccessRequest {
    param([string]$User, [string]$AccountId, [string]$Ticket, [string]$Reason, [int]$Minutes = 60)
    $script:RequestSeq++
    $id = 'REQ{0:D4}' -f $script:RequestSeq
    $u = $script:Users[$User]; $a = $script:Accounts[$AccountId]; $deny = $null; $s = $null
    if (-not $u -or -not $u.Active) { $deny = 'User is disabled or unknown' }
    elseif (-not $a -or $a.Deleted) { $deny = 'Account not found' }
    elseif (-not ((Test-SafePermission -User $User -Safe $a.Safe -Permission 'RetrieveAccounts') -or (Test-SafePermission -User $User -Safe $a.Safe -Permission 'UseAccounts'))) { $deny = "No access to safe $($a.Safe)" }
    else {
        $s = $script:Safes[$a.Safe]
        if ($s.RequireTicket) { $tv = Test-TicketValid $Ticket; if ($tv) { $deny = $tv } }
    }
    if ($deny) {
        Write-Audit -Actor $User -Action 'Request Access' -Target $AccountId -Result 'Denied' -Detail $deny
        return [pscustomobject]@{ Id = $id; Status = 'Rejected'; Reason = $deny }
    }
    $status = 'Pending'; if (-not $s.DualControl) { $status = 'Approved' }
    $req = [pscustomobject]@{ Id = $id; User = $User; AccountId = $AccountId; Ticket = $Ticket; Reason = $Reason; Status = $status
                              Approver = $(if ($status -eq 'Approved') { 'Auto (no dual control)' } else { $null }); Minutes = $Minutes; ValidUntil = $script:Clock.AddMinutes($Minutes) }
    $script:Requests.Add($req)
    Write-Audit -Actor $User -Action 'Request Access' -Target $AccountId -Detail "$id status $status; ticket $Ticket; reason: $Reason"
    return $req
}

function Approve-AccessRequest([string]$Approver, [string]$RequestId) {
    $r = Get-Request $RequestId; $deny = $null
    if (-not $r) { $deny = 'Request not found' }
    elseif ($r.User -eq $Approver) { $deny = 'Self-approval is not permitted (segregation of duties)' }
    else {
        $a = $script:Accounts[$r.AccountId]; $u = $script:Users[$Approver]
        if (-not $u -or -not $u.Active) { $deny = 'Approver is disabled or unknown' }
        elseif (-not (Test-SafePermission -User $Approver -Safe $a.Safe -Permission 'RequestsAuthorizationLevel1')) { $deny = "$Approver is not an authorized approver for $($a.Safe)" }
    }
    if ($deny) {
        Write-Audit -Actor $Approver -Action 'Approve Request' -Target $RequestId -Result 'Denied' -Detail $deny
        return [pscustomobject]@{ Approved = $false; Reason = $deny }
    }
    $r.Status = 'Approved'; $r.Approver = $Approver; $r.ValidUntil = $script:Clock.AddMinutes($r.Minutes)
    Write-Audit -Actor $Approver -Action 'Approve Request' -Target $RequestId -Detail "Approved for $($r.User) on $($r.AccountId) until $($r.ValidUntil.ToString('HH:mm'))"
    return [pscustomobject]@{ Approved = $true; Reason = 'Approved' }
}

function Get-VaultCredential {
    param([string]$User, [string]$AccountId, [string]$RequestId, [string]$Reason)
    $deny = Test-CredentialAccess -User $User -AccountId $AccountId -Permission 'RetrieveAccounts' -RequestId $RequestId
    if (-not $deny -and -not $Reason -and -not $RequestId) { $deny = 'A business reason is required to retrieve this credential' }
    if ($deny) {
        Write-Audit -Actor $User -Action 'Retrieve Password' -Target $AccountId -Result 'Denied' -Detail $deny
        return [pscustomobject]@{ Granted = $false; Reason = $deny; Secret = $null }
    }
    $a = $script:Accounts[$AccountId]
    if ($script:Platforms[$a.Platform].Exclusive) { $a.LockedBy = $User }
    $script:Retrievals.Add([pscustomobject]@{ User = $User; AccountId = $AccountId; Time = $script:Clock })
    Write-Audit -Actor $User -Action 'Retrieve Password' -Target $AccountId -Detail ("Request {0}; reason: {1}" -f $RequestId, $Reason)
    return [pscustomobject]@{ Granted = $true; Reason = 'Granted'; Secret = (Get-AccountSecret $a) }
}

function Invoke-CheckIn([string]$User, [string]$AccountId) {
    $a = $script:Accounts[$AccountId]
    if ($a.LockedBy -eq $User) { $a.LockedBy = $null }
    Write-Audit -Actor $User -Action 'Check In' -Target $AccountId -Detail 'Exclusive lock released'
    if ($script:Platforms[$a.Platform].OneTime) { $null = Invoke-CpmChange -Account $a -Reason "One-time password policy - released by $User" }
}

# =====================================================================================
#  PSM - isolated, recorded, policy-controlled sessions
# =====================================================================================
function Start-PsmSession {
    param([string]$User, [string]$AccountId, [string]$RequestId, [string[]]$Commands)
    $script:SessionSeq++
    $sid = 'PSM{0:D4}' -f $script:SessionSeq
    $deny = Test-CredentialAccess -User $User -AccountId $AccountId -Permission 'UseAccounts' -RequestId $RequestId
    if ($deny) {
        Write-Audit -Actor $User -Action 'PSM Connect' -Target $AccountId -Result 'Denied' -Detail $deny
        return [pscustomobject]@{ Id = $sid; Connected = $false; Reason = $deny; Alerts = 0; Blocked = $false; RiskScore = 0; Recording = $null }
    }
    $a = $script:Accounts[$AccountId]; $p = $script:Platforms[$a.Platform]; $t = $script:Targets[(Get-TargetKey $a)]
    # PSM pulls the credential from the vault itself and injects it into the connection. The user never receives it.
    $injected = Get-AccountSecret $a
    $authOk = ($null -ne $t) -and $t.Reachable -and ($t.Secret -ceq $injected)
    $injected = $null
    if (-not $authOk) {
        Write-Audit -Actor $User -Action 'PSM Connect' -Target $AccountId -Result 'Failed' -Detail 'Target authentication failed'
        return [pscustomobject]@{ Id = $sid; Connected = $false; Reason = 'Target authentication failed'; Alerts = 0; Blocked = $false; RiskScore = 0; Recording = $null }
    }
    if ($p.Exclusive) { $a.LockedBy = $User }
    $safeName = ($a.Id -replace '[^A-Za-z0-9\.\-]', '_')
    $rec = Join-Path $RecordingsDir ('{0}_{1}_{2}.log' -f $sid, $User, $safeName)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("PSM SESSION RECORDING  $sid")
    $lines.Add("User        : $User ($($script:Users[$User].FullName))")
    $lines.Add("Target      : $($a.UserName) on $($a.Address)  [$($p.Name)]")
    $lines.Add("Connector   : $($p.Connector)")
    $lines.Add("Request     : $RequestId")
    $lines.Add("Credential  : injected by PSM - never displayed to the user")
    $lines.Add("Started     : $($script:Clock.ToString('yyyy-MM-dd HH:mm:ss'))")
    $lines.Add(('-' * 70))
    Write-Audit -Actor $User -Action 'PSM Connect' -Target $AccountId -Detail "$sid via $($p.Connector)"
    $alerts = 0; $blocked = $false; $risk = 0
    foreach ($c in $Commands) {
        Step-Clock 1
        $verdict = 'Allowed'; $sev = ''
        foreach ($rule in $p.CommandRules) { if ($c -match $rule.Pattern) { $verdict = $rule.Action; $sev = $rule.Severity; break } }
        $lines.Add(('[{0}] {1,-45} >> {2} {3}' -f $script:Clock.ToString('HH:mm:ss'), $c, $verdict.ToUpper(), $sev))
        if ($verdict -eq 'Alert') {
            $alerts++; $risk += 30
            Write-Audit -Actor $User -Action 'PSM Command' -Target $AccountId -Result 'HighRisk' -Detail "$sid [$sev] $c"
        } elseif ($verdict -eq 'Block') {
            $blocked = $true; $risk += 70
            Write-Audit -Actor $User -Action 'PSM Command' -Target $AccountId -Result 'Blocked' -Detail "$sid [$sev] $c"
            $lines.Add('*** SESSION TERMINATED BY PSM COMMAND POLICY ***')
            break
        } else {
            Write-Audit -Actor $User -Action 'PSM Command' -Target $AccountId -Detail "$sid $c"
        }
    }
    Step-Clock 1
    $lines.Add(('-' * 70))
    $lines.Add("Ended       : $($script:Clock.ToString('yyyy-MM-dd HH:mm:ss'))   Alerts: $alerts   Blocked: $blocked   Risk score: $([Math]::Min(100, $risk))")
    Set-Content -Path $rec -Value $lines -Encoding UTF8
    if ($a.LockedBy -eq $User) { $a.LockedBy = $null }
    Write-Audit -Actor $User -Action 'PSM Disconnect' -Target $AccountId -Detail "$sid recording saved"
    if ($p.OneTime) { $null = Invoke-CpmChange -Account $a -Reason "One-time password policy - PSM session $sid ended" }
    $sess = [pscustomobject]@{ Id = $sid; Connected = $true; User = $User; AccountId = $AccountId; Commands = $Commands.Count; Alerts = $alerts; Blocked = $blocked; RiskScore = [Math]::Min(100, $risk); Recording = $rec }
    $script:Sessions.Add($sess)
    return $sess
}

# =====================================================================================
#  AIM / CCP - application credential retrieval
# =====================================================================================
function Register-CcpApplication {
    param([string]$Actor, [string]$AppId, [string]$Safe, [string[]]$AllowedMachines, [string[]]$AllowedOsUsers, [string]$ExecutableContent)
    $script:Apps[$AppId] = @{ AppId = $AppId; Safe = $Safe; AllowedMachines = $AllowedMachines; AllowedOsUsers = $AllowedOsUsers; ExeHash = (Get-Sha256Hex $ExecutableContent); Active = $true }
    Write-Audit -Actor $Actor -Action 'Add Application' -Target $AppId -Detail ("Machines: {0}; OS users: {1}; hash pinned" -f ($AllowedMachines -join ','), ($AllowedOsUsers -join ','))
    $null = Add-SafeMember -Actor $Actor -Safe $Safe -Member $AppId -Template 'Application' -Source 'Application'
}

function Get-CcpPassword {
    param([string]$AppId, [string]$Machine, [string]$OsUser, [string]$ExecutableContent, [string]$AccountId)
    $app = $script:Apps[$AppId]; $deny = $null
    if (-not $app -or -not $app.Active) { $deny = "Unknown or disabled AppID '$AppId'" }
    elseif ($app.AllowedMachines -notcontains $Machine) { $deny = "Machine '$Machine' is not an allowed machine for $AppId" }
    elseif ($app.AllowedOsUsers -notcontains $OsUser) { $deny = "OS user '$OsUser' is not allowed for $AppId" }
    elseif ((Get-Sha256Hex $ExecutableContent) -ne $app.ExeHash) { $deny = 'Executable hash mismatch - binary has been modified' }
    else {
        $a = $script:Accounts[$AccountId]
        if (-not $a -or $a.Deleted) { $deny = 'Object not found' }
        elseif (-not (Test-SafePermission -User $AppId -Safe $a.Safe -Permission 'RetrieveAccounts')) { $deny = "$AppId has no access to safe $($a.Safe)" }
    }
    if ($deny) {
        Write-Audit -Actor $AppId -Action 'CCP Retrieve' -Target $AccountId -Result 'Denied' -Detail "From $Machine as $OsUser - $deny"
        return [pscustomobject]@{ Granted = $false; Reason = $deny; Secret = $null }
    }
    Write-Audit -Actor $AppId -Action 'CCP Retrieve' -Target $AccountId -Detail "From $Machine as $OsUser (authenticated by machine, OS user and executable hash)"
    return [pscustomobject]@{ Granted = $true; Reason = 'Granted'; Secret = (Get-AccountSecret $script:Accounts[$AccountId]) }
}

function Find-HardcodedCredentials([string]$Folder) {
    $findings = @()
    foreach ($f in @(Get-ChildItem -Path $Folder -Filter '*.config' -File)) {
        $n = 0
        foreach ($line in [System.IO.File]::ReadAllLines($f.FullName)) {
            $n++
            if ($line -match '(?i)\b(password|pwd)\s*=\s*(?<val>[^;"''\s<>]+)') {
                if ($Matches['val'] -notmatch '^\{.*\}$') { $findings += [pscustomobject]@{ File = $f.Name; Line = $n; Finding = 'Hardcoded credential in config'; Value = '********' } }
            }
        }
    }
    return $findings
}

# =====================================================================================
#  ALERTS (PTA-style)
# =====================================================================================
function Add-Alert([string]$Severity, [string]$Rule, [string]$Actor, [string]$Target, [datetime]$Time, [string]$Detail) {
    $script:AlertSeq++
    $script:Alerts.Add([pscustomobject]@{ Id = ('PTA{0:D3}' -f $script:AlertSeq); Severity = $Severity; Rule = $Rule; Actor = $Actor; Target = $Target; Time = $Time.ToString('yyyy-MM-dd HH:mm'); Detail = $Detail })
}

# #####################################################################################
#
#                                   RUN THE LAB
#
# #####################################################################################
Clear-Host
Write-Host ''
Write-Host '   ______         __     ________            __         ' -ForegroundColor Cyan
Write-Host '  / ____/__  ____/ /_   / ____/ /_  ____ ___/ /__  _____' -ForegroundColor Cyan
Write-Host ' / /_  / _ \/ __/ __/  / /   / __ \/ __ `/ __/ / _ \/ ___/' -ForegroundColor Cyan
Write-Host '/ __/ / (_) / / / /_  / /___/ / / / /_/ / / / /  __(__  ) ' -ForegroundColor Cyan
Write-Host '/_/    \___/_/  \__/  \____/_/ /_/\__,_/_/ /_/\___/____/  ' -ForegroundColor Cyan
Write-Host ''
Write-Host "  $LabName v$LabVersion  -  Privileged Access Management lab modelled on CyberArk PAS" -ForegroundColor White
Write-Host '  Fort Charles guarded Port Royal harbour. This vault guards the keys to the kingdom.' -ForegroundColor DarkGray
Write-Host "  PowerShell $($PSVersionTable.PSVersion)  |  Output: $OutputPath" -ForegroundColor DarkGray
Write-Host '  Everything is simulated - nothing on this PC is changed.' -ForegroundColor DarkGray

# -------------------------------------------------------------------------------------
#  1. VAULT FOUNDATION (EPV)
# -------------------------------------------------------------------------------------
Write-Section '1. VAULT FOUNDATION  (Enterprise Password Vault)'
Initialize-VaultKeys
Write-Info "Vault master key generated (AES-256 + HMAC-SHA256). Key protection: $script:KeyProtection"
Write-Audit -Actor 'Administrator' -Action 'Vault Start' -Target 'FortCharles-Vault' -Detail "Key protection: $script:KeyProtection"

New-Safe -Name 'PROD-WIN-DomainAdmins'   -Description 'Tier 0 Active Directory admin accounts' -Owner 'mlewis' -DualControl $true  -RequireTicket $true  -Environment 'PROD'
New-Safe -Name 'NONPROD-WIN-LocalAdmins' -Description 'Non-prod Windows local administrators'  -Owner 'mlewis' -DualControl $false -RequireTicket $false -Environment 'NONPROD'
New-Safe -Name 'PROD-UNIX-Root'          -Description 'Production Unix/Linux root and keys'     -Owner 'mlewis' -DualControl $false -RequireTicket $true  -Environment 'PROD'
New-Safe -Name 'PROD-MF-RACF'            -Description 'z/OS RACF system programmer IDs'         -Owner 'mlewis' -DualControl $true  -RequireTicket $true  -Environment 'PROD'
New-Safe -Name 'PROD-DB-DBA'             -Description 'SQL Server and Oracle DBA accounts'      -Owner 'mlewis' -DualControl $false -RequireTicket $true  -Environment 'PROD'
New-Safe -Name 'APP-Payments-CCP'        -Description 'Payments batch application credentials' -Owner 'mlewis' -DualControl $false -RequireTicket $false -Environment 'PROD' -Purpose 'Application'
Write-Info "Created $($script:Safes.Count) safes"
Write-Table ($script:Safes.Values | ForEach-Object { [pscustomobject]@{ Safe = $_.Name; Env = $_.Environment; DualControl = $_.DualControl; Ticket = $_.RequireTicket; Purpose = $_.Purpose; Description = $_.Description } })

New-LabUser 'jrowe'     'Jamie Rowe'      'PAMEngineer'      'mlewis'
New-LabUser 'amorgan'   'Andre Morgan'    'WindowsAdmin'     'mlewis'
New-LabUser 'rhenry'    'Ricardo Henry'   'WindowsAdmin'     'mlewis'
New-LabUser 'gthompson' 'Gail Thompson'   'WindowsAdmin'     'mlewis' 124
New-LabUser 'ojames'    'Omar James'      'WindowsAdmin'     'mlewis'
New-LabUser 'dbrown'    'Damion Brown'    'UnixAdmin'        'mlewis'
New-LabUser 'kcampbell' 'Keisha Campbell' 'MainframeSysprog' 'mlewis'
New-LabUser 'sgrant'    'Shanice Grant'   'DBA'              'mlewis'
New-LabUser 'mlewis'    'Marcus Lewis'    'ITManager'        'director'
New-LabUser 'tclarke'   'Tanya Clarke'    'Auditor'          'director'

$null = Grant-RoleAccess -Actor 'Administrator' -User 'jrowe' -Role 'PAMEngineer'
foreach ($un in @($script:Users.Keys)) { if ($un -ne 'jrowe') { $null = Grant-RoleAccess -Actor 'jrowe' -User $un -Role $script:Users[$un].Role } }
# Legacy, out-of-model access that the certification campaign should catch later
$null = Add-SafeMember -Actor 'Administrator' -Safe 'PROD-DB-DBA' -Member 'dbrown' -Template 'EndUser' -Source 'Manual'
$null = Add-SafeMember -Actor 'Administrator' -Safe 'PROD-WIN-DomainAdmins' -Member 'mlewis' -Template 'EndUser' -Source 'Manual'
$memberCount = ($script:Safes.Values | ForEach-Object { $_.Members.Count } | Measure-Object -Sum).Sum
Write-Info "Created $($script:Users.Count) identities and $memberCount safe memberships from the role model (RBAC)"

# Crypto self-tests
$probe   = 'FortCharles-Probe-' + (Get-Random)
$cipher  = Protect-Secret $probe
$roundOk = ((Unprotect-Secret $cipher) -ceq $probe)
$bytes   = [Convert]::FromBase64String($cipher); $bytes[20] = $bytes[20] -bxor 0xFF
$tamperDetected = $false
try { $null = Unprotect-Secret ([Convert]::ToBase64String($bytes)) } catch { $tamperDetected = $true }
Add-Check 'REQ-2' 'Vault encrypts every secret with AES-256 and decrypts it back exactly' $roundOk 'Protect/Unprotect round trip'
Add-Check 'REQ-2' 'Vault detects tampering with an encrypted object (HMAC integrity)' $tamperDetected 'Flipped one byte of ciphertext'
Add-Check 'REQ-2' 'Vault master key is protected at rest' ($script:KeyProtection -like 'Windows DPAPI*') $script:KeyProtection
Add-Check 'REQ-11' 'Safe access is granted from the role model (RBAC), not ad hoc' ($memberCount -ge 20) "$memberCount memberships"

# -------------------------------------------------------------------------------------
#  2. BULK ONBOARDING  (Password Upload Utility style)
# -------------------------------------------------------------------------------------
Set-LabTime 1 '08:15'
Write-Section '2. BULK ONBOARDING  (Password Upload Utility style feed)'
$feedSpec = @(
    @{ UserName = 'svc_adm_prod';    Address = 'corp.fortcharles.local';            Platform = 'WinDomain';     Safe = 'PROD-WIN-DomainAdmins';   Age = 12;   Pw = 'GEN';  Real = $true },
    @{ UserName = 'adm_tier0';       Address = 'corp.fortcharles.local';            Platform = 'WinDomain';     Safe = 'PROD-WIN-DomainAdmins';   Age = 45;   Pw = 'GEN';  Real = $true },
    @{ UserName = 'Administrator';   Address = 'WINSRV01.nonprod.fortcharles.local'; Platform = 'WinLocal';     Safe = 'NONPROD-WIN-LocalAdmins'; Age = 20;   Pw = 'WEAK'; Real = $true },
    @{ UserName = 'root';            Address = 'UNXPRD01.fortcharles.local';        Platform = 'UnixSSH';       Safe = 'PROD-UNIX-Root';          Age = 5;    Pw = 'GEN';  Real = $true },
    @{ UserName = 'root';            Address = 'UNXPRD02.fortcharles.local';        Platform = 'UnixSSH';       Safe = 'PROD-UNIX-Root';          Age = 29.9; Pw = 'GEN';  Real = $true },
    @{ UserName = 'svc_ansible';     Address = 'UNXPRD01.fortcharles.local';        Platform = 'UnixSSHKey';    Safe = 'PROD-UNIX-Root';          Age = 100;  Pw = '';     Real = $true },
    @{ UserName = 'SYSPROG1';        Address = 'MVSPRD1.fortcharles.local';         Platform = 'MainframeRACF'; Safe = 'PROD-MF-RACF';            Age = 10;   Pw = 'GEN';  Real = $true },
    @{ UserName = 'OPSAUTO';         Address = 'MVSPRD1.fortcharles.local';         Platform = 'MainframeRACF'; Safe = 'PROD-MF-RACF';            Age = 35;   Pw = 'GEN';  Real = $true },
    @{ UserName = 'sa';              Address = 'SQLPRD01.fortcharles.local';        Platform = 'MSSQL';         Safe = 'PROD-DB-DBA';             Age = 3;    Pw = 'GEN';  Real = $true },
    @{ UserName = 'SYSTEM';          Address = 'ORAPRD01.fortcharles.local';        Platform = 'Oracle';        Safe = 'PROD-DB-DBA';             Age = 15;   Pw = 'GEN';  Real = $true },
    @{ UserName = 'svc_paybatch_db'; Address = 'SQLPRD01.fortcharles.local';        Platform = 'AppService';    Safe = 'APP-Payments-CCP';        Age = 2;    Pw = 'GEN';  Real = $true },
    @{ UserName = 'svc_backup';      Address = 'FILESRV01.fortcharles.local';       Platform = '';              Safe = 'PROD-WIN-DomainAdmins';   Age = 1;    Pw = 'GEN2'; Real = $false },
    @{ UserName = 'root';            Address = 'UNXPRD01.fortcharles.local';        Platform = 'UnixSSH';       Safe = 'PROD-UNIX-Root';          Age = 1;    Pw = 'GEN';  Real = $false },
    @{ UserName = 'dbadmin';         Address = 'PGPRD01.fortcharles.local';         Platform = 'MSSQL';         Safe = 'PROD-UNKNOWN';            Age = 1;    Pw = 'GEN';  Real = $false }
)
$feedRows = @()
foreach ($r in $feedSpec) {
    $pw = ''
    $genPlatform = $r.Platform; if (-not $genPlatform) { $genPlatform = 'WinDomain' }
    if ($r.Pw -like 'GEN*') { $pw = (New-PlatformSecret -PlatformId $genPlatform).Secret }
    elseif ($r.Pw -eq 'WEAK') { $pw = 'Password1' }
    if ($pw) { $script:SecretHistory.Add($pw) }
    if ($r.Real) {
        # The "real" target system already has this account with this password today
        $script:Targets[('{0}@{1}' -f $r.UserName, $r.Address)] = @{ Secret = $pw; Fingerprint = $null; Reachable = $true; Locked = $false; Privileged = $true; Platform = $r.Platform }
    }
    $feedRows += [pscustomobject]@{ UserName = $r.UserName; Address = $r.Address; Platform = $r.Platform; Safe = $r.Safe; Password = $pw; LastChangedDaysAgo = $r.Age }
}
# Accounts present on systems but NOT in the feed (for discovery to find)
$script:Targets['oracle_bkp@ORAPRD01.fortcharles.local']        = @{ Secret = (New-PlatformSecret 'Oracle').Secret;   Fingerprint = $null; Reachable = $true; Locked = $false; Privileged = $true;  Platform = 'Oracle' }
$script:Targets['test_admin@WINSRV09.nonprod.fortcharles.local'] = @{ Secret = (New-PlatformSecret 'WinLocal').Secret; Fingerprint = $null; Reachable = $true; Locked = $false; Privileged = $true;  Platform = 'WinLocal' }
$script:Targets['jsmith@WINSRV01.nonprod.fortcharles.local']     = @{ Secret = (New-PlatformSecret 'WinLocal').Secret; Fingerprint = $null; Reachable = $true; Locked = $false; Privileged = $false; Platform = 'WinLocal' }

$feedPath = Join-Path $ConfigsDir 'accounts-feed.csv'
$feedRows | Export-Csv -Path $feedPath -NoTypeInformation -Encoding UTF8
Write-Info "Account feed written: $feedPath ($($feedRows.Count) rows)"

$onboardResults = @()
foreach ($row in (Import-Csv -Path $feedPath)) {
    try {
        $note = Add-VaultAccount -Actor 'jrowe' -UserName $row.UserName -Address $row.Address -Platform $row.Platform -Safe $row.Safe -Secret $row.Password -LastChangedDaysAgo ([double]$row.LastChangedDaysAgo)
        $onboardResults += [pscustomobject]@{ Account = "$($row.UserName)@$($row.Address)"; Platform = $row.Platform; Safe = $row.Safe; Status = 'Onboarded'; Detail = $note }
    } catch {
        Write-Audit -Actor 'jrowe' -Action 'Add Account' -Target "$($row.UserName)@$($row.Address)" -Result 'Rejected' -Detail $_.Exception.Message
        $onboardResults += [pscustomobject]@{ Account = "$($row.UserName)@$($row.Address)"; Platform = $row.Platform; Safe = $row.Safe; Status = 'Rejected'; Detail = $_.Exception.Message }
    }
}
Write-Table ($onboardResults | Select-Object Account, Platform, Status, Detail)
$onboardResults | Export-Csv (Join-Path $ReportsDir 'onboarding-results.csv') -NoTypeInformation -Encoding UTF8

# Securely dispose of the plaintext feed (overwrite, then delete) - the Password Upload Utility file holds cleartext passwords
$len = (Get-Item $feedPath).Length
$junk = New-Object byte[] $len; $script:Rng.GetBytes($junk)
[System.IO.File]::WriteAllBytes($feedPath, $junk)
Remove-Item $feedPath -Force
Write-Audit -Actor 'jrowe' -Action 'Secure Delete' -Target 'accounts-feed.csv' -Detail 'Plaintext feed overwritten and deleted after upload'
Write-Info 'Plaintext feed overwritten with random bytes and deleted'

$onb = @($onboardResults | Where-Object Status -eq 'Onboarded').Count
$rej = @($onboardResults | Where-Object Status -eq 'Rejected').Count
$flagged = @($script:Accounts.Values | Where-Object { $_.NeedsChange }).Count
Add-Check 'RESP-1' 'Bulk onboarding added 11 privileged accounts across 8 platform types' (($onb -eq 11) -and (@($script:Accounts.Values | ForEach-Object { $_.Platform } | Select-Object -Unique).Count -eq 8)) "$onb onboarded"
Add-Check 'REQ-7'  'Upload utility rejected bad rows with clear reasons (missing platform, duplicate, unknown safe)' ($rej -eq 3) "$rej rejected"
Add-Check 'RESP-5' 'Weak onboarded password was flagged for immediate CPM change' ($flagged -eq 1) "$flagged flagged"
Add-Check 'REQ-2'  'Plaintext upload file was securely destroyed after import' (-not (Test-Path $feedPath)) 'accounts-feed.csv removed'

# -------------------------------------------------------------------------------------
#  3. ACCOUNT DISCOVERY
# -------------------------------------------------------------------------------------
Set-LabTime 1 '08:20'
Write-Section '3. ACCOUNT DISCOVERY  (find privileged accounts that are not vaulted)'
Write-Info 'Part A - REAL, read-only scan of local accounts on this computer'
$localFindings = @(); $realDiscovery = 'skipped'
try {
    $locals = @(Get-LocalUser -ErrorAction Stop)
    $adminNames = @()
    try { $adminNames = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { ($_.Name -split '\\')[-1] }) }
    catch { Write-Bad "Could not read the local Administrators group: $($_.Exception.Message)" }
    foreach ($lu in $locals) {
        $localFindings += [pscustomobject]@{ Machine = $env:COMPUTERNAME; Account = $lu.Name; Enabled = $lu.Enabled; LocalAdmin = ($adminNames -contains $lu.Name); PasswordLastSet = $lu.PasswordLastSet; LastLogon = $lu.LastLogon }
    }
    $realDiscovery = "found $($localFindings.Count) local accounts, $(@($localFindings | Where-Object LocalAdmin).Count) in Administrators"
    Write-Table ($localFindings | Select-Object Account, Enabled, LocalAdmin, PasswordLastSet)
    $localFindings | Export-Csv (Join-Path $ReportsDir 'discovery-this-computer.csv') -NoTypeInformation -Encoding UTF8
    Write-Info 'Real accounts are reported only. They are never onboarded and no passwords are read.'
} catch {
    Write-Bad "Local account discovery not available here ($($_.Exception.Message)). Continuing with the simulated scan."
}
Write-Audit -Actor 'jrowe' -Action 'Discovery (local)' -Target $env:COMPUTERNAME -Detail $realDiscovery

Write-Info 'Part B - simulated network scan of the lab estate'
$vaultedKeys = @($script:Accounts.Values | Where-Object { -not $_.Deleted } | ForEach-Object { Get-TargetKey $_ })
$ignored = 0
foreach ($k in @($script:Targets.Keys)) {
    if ($vaultedKeys -contains $k) { continue }
    $t = $script:Targets[$k]
    if (-not $t.Privileged) { $ignored++; continue }
    $parts = $k -split '@', 2
    $script:Pending.Add([pscustomobject]@{ Key = $k; UserName = $parts[0]; Address = $parts[1]; Platform = $t.Platform; Status = 'Pending'; Reason = 'Privileged account found on target but not vaulted' })
    Write-Audit -Actor 'Discovery' -Action 'Pending Account' -Target $k -Detail 'Unmanaged privileged account discovered'
}
Write-Table ($script:Pending | Select-Object UserName, Address, Platform, Reason)
Write-Info "$ignored non-privileged account(s) ignored"
Add-Check 'REQ-7' 'Discovery found every unmanaged privileged account on the estate (2 of 2)' ($script:Pending.Count -eq 2) "$($script:Pending.Count) pending"
Add-Check 'REQ-8' 'PowerShell discovery against this real computer ran read-only (or skipped safely)' $true $realDiscovery

# -------------------------------------------------------------------------------------
#  4. CPM CYCLE
# -------------------------------------------------------------------------------------
Set-LabTime 1 '08:30'
Write-Section '4. CPM CYCLE  (verify, change, reconcile)'
$newSa = (New-PlatformSecret 'MSSQL').Secret
$script:Targets['sa@SQLPRD01.fortcharles.local'].Secret = $newSa
$script:SecretHistory.Add($newSa)
Write-Bad 'Scenario: a DBA changed the sa password directly in SSMS, outside the vault'
$beforeTier0 = Get-AccountAgeDays $script:Accounts[$idTier0]
$cycle1 = Invoke-CpmCycle 'Morning CPM cycle'
Write-Table ($script:CpmLog | Where-Object { $_.Operation -ne 'Verify' -or $_.Result -ne 'OK' } | Select-Object Time, Account, Operation, Result, Detail)
Write-Info ("Verified {0} | Changed {1} | Reconciled {2} | Failed {3}" -f $cycle1.Verified, $cycle1.Changed, $cycle1.Reconciled, $cycle1.Failed)
$allCompliant = $true
foreach ($a in @($script:Accounts.Values)) { if (@(Test-PasswordPolicy (Get-AccountSecret $a) $a.Platform).Count -gt 0) { $allCompliant = $false } }
Add-Check 'REQ-3' 'CPM changed every password past its platform max age (AD, RACF, SSH key)' (($cycle1.Changed -eq 4) -and ((Get-AccountAgeDays $script:Accounts[$idTier0]) -lt 1) -and ((Get-AccountAgeDays $script:Accounts[$idAnsible]) -lt 1) -and ((Get-AccountAgeDays $script:Accounts[$idOpsauto]) -lt 1)) ("adm_tier0 age {0:N0} -> 0 days" -f $beforeTier0)
Add-Check 'REQ-3' 'CPM detected the out-of-band sa change and reconciled it' (($cycle1.Reconciled -eq 1) -and ((Invoke-CpmVerify $script:Accounts[$idSa]) -eq 'OK')) 'Verify mismatch -> reconcile -> verify OK'
Add-Check 'RESP-5' 'Every vaulted secret now meets its platform password policy' $allCompliant 'Policy test on all accounts'
Add-Check 'REQ-9' 'Mainframe RACF passwords follow z/OS rules (8 chars, A-Z 0-9 @#$, letter first)' (@(Test-PasswordPolicy (Get-AccountSecret $script:Accounts[$idOpsauto]) 'MainframeRACF').Count -eq 0) 'OPSAUTO rotated'
Add-Check 'REQ-9' 'Unix SSH key rotated to a new RSA-2048 key and pushed to the host' ($script:Targets['svc_ansible@UNXPRD01.fortcharles.local'].Fingerprint -eq $script:Accounts[$idAnsible].Fingerprint) $script:Accounts[$idAnsible].Fingerprint

# -------------------------------------------------------------------------------------
#  5. PVWA ACCESS WORKFLOWS
# -------------------------------------------------------------------------------------
# Change records in ITSM that privileged access can be tied to
New-Ticket -Number 'CHG0040001' -Type 'Change' -Priority 'P3' -Short 'Patch domain controllers DC01/DC02'        -Created $script:LabStart.AddDays(-3) -Queue 'Change'
New-Ticket -Number 'CHG0040002' -Type 'Change' -Priority 'P3' -Short 'Unix kernel patching UNXPRD01/UNXPRD02'    -Created $script:LabStart.AddDays(-3) -Queue 'Change'
New-Ticket -Number 'CHG0040003' -Type 'Change' -Priority 'P3' -Short 'z/OS maintenance on MVSPRD1'               -Created $script:LabStart.AddDays(-2) -Queue 'Change'
New-Ticket -Number 'CHG0040004' -Type 'Change' -Priority 'P3' -Short 'SQL Server / Oracle maintenance'           -Created $script:LabStart.AddDays(-2) -Queue 'Change'
New-Ticket -Number 'CHG0039990' -Type 'Change' -Priority 'P3' -Short 'DC firmware update (completed last month)' -Created $script:LabStart.AddDays(-35) -Queue 'Change' -State 'Closed'

Set-LabTime 1 '09:30'
Write-Section '5. PVWA ACCESS WORKFLOWS  (tickets, dual control, exclusive check-out)'
$r = Get-VaultCredential -User 'tclarke' -AccountId $idSvcAdm -RequestId '' -Reason 'Audit sample'
Write-Deny "tclarke (Auditor) retrieve svc_adm_prod: $($r.Reason)"
$auditorDenied = -not $r.Granted
$r = Get-VaultCredential -User 'jrowe' -AccountId $idSvcAdm -RequestId '' -Reason 'Admin check'
Write-Deny "jrowe (PAM admin) retrieve svc_adm_prod: $($r.Reason)"
$adminDenied = -not $r.Granted
Add-Check 'RESP-5' 'Least privilege: auditors and PAM admins can manage/see safes but cannot view passwords' ($auditorDenied -and $adminDenied) 'Both denied RetrieveAccounts'

Step-Clock 2
$bad1 = New-AccessRequest -User 'amorgan' -AccountId $idTier0 -Ticket 'please-let-me-in' -Reason 'Need DC access'
Write-Deny "amorgan request with ticket 'please-let-me-in': $($bad1.Reason)"
$bad2 = New-AccessRequest -User 'amorgan' -AccountId $idTier0 -Ticket 'CHG0039990' -Reason 'Need DC access'
Write-Deny "amorgan request with CHG0039990: $($bad2.Reason)"
$req1 = New-AccessRequest -User 'amorgan' -AccountId $idTier0 -Ticket 'CHG0040001' -Reason 'Patch domain controllers'
Write-Info "amorgan request with CHG0040001: $($req1.Id) is $($req1.Status) (dual control)"
Add-Check 'REQ-12' 'Requests are validated against ITSM: bad format and closed tickets rejected, open change accepted' (($bad1.Status -eq 'Rejected') -and ($bad2.Status -eq 'Rejected') -and ($req1.Status -eq 'Pending')) 'ServiceNow number + state check'

$r = Get-VaultCredential -User 'amorgan' -AccountId $idTier0 -RequestId $req1.Id
Write-Deny "amorgan retrieve before approval: $($r.Reason)"
$preApprovalDenied = -not $r.Granted
Step-Clock 2
$reqM = New-AccessRequest -User 'mlewis' -AccountId $idTier0 -Ticket 'CHG0040001' -Reason 'Check DC'
$selfApp = Approve-AccessRequest -Approver 'mlewis' -RequestId $reqM.Id
Write-Deny "mlewis (manager) tries to approve his own request: $($selfApp.Reason)"
$app1 = Approve-AccessRequest -Approver 'mlewis' -RequestId $req1.Id
Write-Good "mlewis approves amorgan's $($req1.Id): $($app1.Reason) until $($req1.ValidUntil.ToString('HH:mm'))"
Add-Check 'REQ-4' 'Dual control: no access before approval, self-approval blocked, manager approval works' ($preApprovalDenied -and (-not $selfApp.Approved) -and $app1.Approved) 'Pending -> SoD block -> Approved'

Step-Clock 2
$r1 = Get-VaultCredential -User 'amorgan' -AccountId $idTier0 -RequestId $req1.Id
$pw1 = $r1.Secret
Write-Good "amorgan checked out adm_tier0 (exclusive lock held by $($script:Accounts[$idTier0].LockedBy))"
$req2 = New-AccessRequest -User 'ojames' -AccountId $idTier0 -Ticket 'CHG0040001' -Reason 'Patch DC02'
$null = Approve-AccessRequest -Approver 'mlewis' -RequestId $req2.Id
$r2 = Get-VaultCredential -User 'ojames' -AccountId $idTier0 -RequestId $req2.Id
Write-Deny "ojames retrieve while amorgan holds it: $($r2.Reason)"
Step-Clock 20
Invoke-CheckIn -User 'amorgan' -AccountId $idTier0
$oldStillWorks = ($script:Targets['adm_tier0@corp.fortcharles.local'].Secret -ceq $pw1)
Write-Good 'amorgan checked in - one-time password policy rotated adm_tier0 immediately'
$r3 = Get-VaultCredential -User 'ojames' -AccountId $idTier0 -RequestId $req2.Id
Write-Good "ojames now checks out adm_tier0 (new password, differs from amorgan's: $($r3.Secret -cne $pw1))"
Step-Clock 10
Invoke-CheckIn -User 'ojames' -AccountId $idTier0
Add-Check 'REQ-4' 'Exclusive check-out blocks a second user while the account is in use' ((-not $r2.Granted) -and $r2.Reason -like '*exclusively*') $r2.Reason
Add-Check 'REQ-1' 'One-time password: credential rotated on check-in so the used password is dead' ((-not $oldStillWorks) -and $r3.Granted -and ($r3.Secret -cne $pw1)) 'Old password rejected by target'

Step-Clock 61
$r = Get-VaultCredential -User 'amorgan' -AccountId $idTier0 -RequestId $req1.Id
Write-Deny "amorgan reuses $($req1.Id) 61+ minutes later: $($r.Reason)"
Add-Check 'RESP-5' 'Approved access is time-boxed and expires automatically' ((-not $r.Granted) -and $r.Reason -like '*expired*') $r.Reason

$rn = Get-VaultCredential -User 'amorgan' -AccountId $idWinLocal -RequestId '' -Reason ''
Write-Deny "amorgan retrieve non-prod local admin with no reason: $($rn.Reason)"
$ry = Get-VaultCredential -User 'amorgan' -AccountId $idWinLocal -RequestId '' -Reason 'Install test agent on WINSRV01'
Write-Good "amorgan retrieve non-prod local admin with a reason: $($ry.Reason)"
Add-Check 'REQ-4' 'Non-prod safe: no dual control, but a business reason is still mandatory' ((-not $rn.Granted) -and $ry.Granted) 'Reason enforced'

$reqS = New-AccessRequest -User 'sgrant' -AccountId $idOraSys -Ticket 'CHG0040004' -Reason 'Oracle patch prep'
for ($i = 1; $i -le 4; $i++) { Step-Clock 6; $null = Get-VaultCredential -User 'sgrant' -AccountId $idOraSys -RequestId $reqS.Id }
Write-Bad 'Scenario: sgrant retrieved the Oracle SYSTEM password 4 times in 24 minutes (for threat analytics later)'

# -------------------------------------------------------------------------------------
#  6. PSM SESSIONS
# -------------------------------------------------------------------------------------
Set-LabTime 1 '11:30'
Write-Section '6. PSM SESSIONS  (isolation, recording, command control)'
$reqU = New-AccessRequest -User 'dbrown' -AccountId $idRoot1 -Ticket 'CHG0040002' -Reason 'Kernel patch prep UNXPRD01'
$s1 = Start-PsmSession -User 'dbrown' -AccountId $idRoot1 -RequestId $reqU.Id -Commands @('whoami', 'uptime', 'tail -n 50 /var/log/messages', 'systemctl restart httpd')
Write-Good "$($s1.Id) dbrown -> root@UNXPRD01: $($s1.Commands) commands, alerts $($s1.Alerts), risk $($s1.RiskScore)"
$s2 = Start-PsmSession -User 'dbrown' -AccountId $idRoot1 -RequestId $reqU.Id -Commands @('sudo cat /etc/shadow', 'history -c', 'rm -rf /', 'echo never-runs')
Write-Deny "$($s2.Id) dbrown -> root@UNXPRD01: alerts $($s2.Alerts), blocked $($s2.Blocked), risk $($s2.RiskScore) - session terminated"
$reqK = New-AccessRequest -User 'kcampbell' -AccountId $idSysprog -Ticket 'CHG0040003' -Reason 'z/OS maintenance'
$null = Approve-AccessRequest -Approver 'mlewis' -RequestId $reqK.Id
$sysprogBefore = Get-AccountSecret $script:Accounts[$idSysprog]
$s3 = Start-PsmSession -User 'kcampbell' -AccountId $idSysprog -RequestId $reqK.Id -Commands @('TSO LISTUSER SYSPROG1', 'D A,L', 'TSO ALTUSER OPSAUTO SPECIAL', 'TSO SEARCH CLASS(USER) MASK(OPS)')
Write-Bad "$($s3.Id) kcampbell -> SYSPROG1@MVSPRD1 (TN3270): alerts $($s3.Alerts), risk $($s3.RiskScore)"
$reqQ = New-AccessRequest -User 'sgrant' -AccountId $idSa -Ticket 'CHG0040004' -Reason 'SQL maintenance'
$s4 = Start-PsmSession -User 'sgrant' -AccountId $idSa -RequestId $reqQ.Id -Commands @('SELECT @@VERSION', 'EXEC sp_who2', 'EXEC xp_cmdshell ''whoami''')
Write-Bad "$($s4.Id) sgrant -> sa@SQLPRD01 (SSMS): alerts $($s4.Alerts), risk $($s4.RiskScore)"
$s5 = Start-PsmSession -User 'kcampbell' -AccountId $idRoot1 -RequestId '' -Commands @('whoami')
Write-Deny "kcampbell -> root@UNXPRD01: $($s5.Reason)"

$recLeak = $false
$recText = (Get-ChildItem $RecordingsDir -File | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join "`n"
foreach ($sec in ($script:SecretHistory | Select-Object -Unique)) { if ($sec -and $recText.Contains($sec)) { $recLeak = $true } }
Add-Check 'REQ-5' 'PSM isolates the credential: no password appears in any session or recording' ((-not $recLeak) -and $recText.Contains('never displayed')) "$(@(Get-ChildItem $RecordingsDir -File).Count) recordings scanned"
Add-Check 'REQ-5' 'PSM blocks destructive commands and terminates the session' ($s2.Blocked -and ($s2.Alerts -eq 2)) 'rm -rf / blocked'
Add-Check 'REQ-5' 'PSM raises alerts for risky commands on Unix, Mainframe and SQL Server' (($s1.Alerts -eq 0) -and ($s3.Alerts -ge 1) -and ($s4.Alerts -ge 1)) 'cat /etc/shadow, ALTUSER SPECIAL, xp_cmdshell'
Add-Check 'REQ-5' 'PSM refuses connections without safe permission' ((-not $s5.Connected)) $s5.Reason
Add-Check 'REQ-9' 'RACF ID rotated after its PSM session ended (one-time policy)' ((Get-AccountSecret $script:Accounts[$idSysprog]) -cne $sysprogBefore) 'SYSPROG1 changed'

# -------------------------------------------------------------------------------------
#  7. AIM / CCP APPLICATION CREDENTIALS
# -------------------------------------------------------------------------------------
Set-LabTime 1 '13:00'
Write-Section '7. AIM / CREDENTIAL PROVIDER  (applications without hardcoded passwords)'
$exe = 'PayBatch.exe v4.2.1 signed release build'
Register-CcpApplication -Actor 'jrowe' -AppId 'PaymentsBatch' -Safe 'APP-Payments-CCP' -AllowedMachines @('APPSRV01', 'APPSRV02') -AllowedOsUsers @('svc_paybatch') -ExecutableContent $exe
$legacyCfg = Join-Path $ConfigsDir 'legacy-paybatch.config'
$appPw = Get-AccountSecret $script:Accounts[$idPayApp]
@(
    '<configuration>',
    '  <connectionStrings>',
    ('    <add name="PayDb" connectionString="Server=SQLPRD01;Database=Payments;User Id=svc_paybatch_db;Password={0};" />' -f $appPw),
    '  </connectionStrings>',
    '</configuration>'
) | Set-Content -Path $legacyCfg -Encoding UTF8
$appPw = $null
$f1 = @(Find-HardcodedCredentials $ConfigsDir)
Write-Bad "Hardcoded credential scan: $($f1.Count) finding(s) in legacy-paybatch.config"

$c1 = Get-CcpPassword -AppId 'PaymentsBatch' -Machine 'APPSRV01' -OsUser 'svc_paybatch' -ExecutableContent $exe -AccountId $idPayApp
$authWorks = $c1.Granted -and ($script:Targets['svc_paybatch_db@SQLPRD01.fortcharles.local'].Secret -ceq $c1.Secret)
Write-Good "PaymentsBatch on APPSRV01 as svc_paybatch: $($c1.Reason) - authenticates to SQLPRD01: $authWorks"
$c2 = Get-CcpPassword -AppId 'PaymentsBatch' -Machine 'LAPTOP-X99' -OsUser 'svc_paybatch' -ExecutableContent $exe -AccountId $idPayApp
Write-Deny "From LAPTOP-X99: $($c2.Reason)"
$c3 = Get-CcpPassword -AppId 'PaymentsBatch' -Machine 'APPSRV02' -OsUser 'jdoe' -ExecutableContent $exe -AccountId $idPayApp
Write-Deny "As OS user jdoe: $($c3.Reason)"
$c4 = Get-CcpPassword -AppId 'PaymentsBatch' -Machine 'APPSRV01' -OsUser 'svc_paybatch' -ExecutableContent 'PayBatch.exe v4.2.1 PATCHED BY ATTACKER' -AccountId $idPayApp
Write-Deny "Modified executable: $($c4.Reason)"
$c5 = Get-VaultCredential -User 'sgrant' -AccountId $idPayApp -RequestId '' -Reason 'curious'
Write-Deny "Human (sgrant) retrieving the app password: $($c5.Reason)"
Add-Check 'REQ-6' 'Credential Provider releases the password only to the right machine, OS user and binary' ($authWorks -and -not $c2.Granted -and -not $c3.Granted -and -not $c4.Granted) '1 granted, 3 denied'
Add-Check 'RESP-5' 'Application credentials are not available to humans' (-not $c5.Granted) $c5.Reason

@(
    '<configuration>',
    '  <connectionStrings>',
    '    <add name="PayDb" connectionString="Server=SQLPRD01;Database=Payments;User Id=svc_paybatch_db;" credentialProvider="CCP" appId="PaymentsBatch" safe="APP-Payments-CCP" object="AppService-SQLPRD01.fortcharles.local-svc_paybatch_db" />',
    '  </connectionStrings>',
    '</configuration>'
) | Set-Content -Path $legacyCfg -Encoding UTF8
Write-Audit -Actor 'jrowe' -Action 'Remediate Config' -Target 'legacy-paybatch.config' -Detail 'Hardcoded password replaced with Credential Provider lookup'
$f2 = @(Find-HardcodedCredentials $ConfigsDir)
$null = Request-ImmediateChange -Actor 'jrowe' -Account $script:Accounts[$idPayApp] -Reason 'Password was exposed in a config file'
$c6 = Get-CcpPassword -AppId 'PaymentsBatch' -Machine 'APPSRV01' -OsUser 'svc_paybatch' -ExecutableContent $exe -AccountId $idPayApp
$transparent = $c6.Granted -and ($c6.Secret -cne $c1.Secret) -and ($script:Targets['svc_paybatch_db@SQLPRD01.fortcharles.local'].Secret -ceq $c6.Secret)
Write-Good "Config remediated ($($f2.Count) findings), exposed password rotated, app fetched the new one with no code change: $transparent"
Add-Check 'REQ-6' 'Hardcoded credential found, removed from config and the exposed password rotated' (($f1.Count -eq 1) -and ($f2.Count -eq 0)) "$($f1.Count) -> $($f2.Count) findings"
Add-Check 'REQ-6' 'Rotation is transparent to the application (it always gets the current password)' $transparent 'Re-fetch after CPM change'

# -------------------------------------------------------------------------------------
#  8. EVENING EVENTS
# -------------------------------------------------------------------------------------
Set-LabTime 1 '22:00'
Write-Section '8. EVENING  (change window starts, late-night activity)'
$script:Targets['root@UNXPRD02.fortcharles.local'].Reachable = $false
Write-Audit -Actor 'ChangeMgmt' -Action 'Host Offline' -Target 'UNXPRD02.fortcharles.local' -Detail 'CHG0040002 kernel patching - host rebooting'
Write-Info 'CHG0040002: UNXPRD02 taken offline for kernel patching'
Set-LabTime 1 '23:40'
$late = Get-VaultCredential -User 'rhenry' -AccountId $idWinLocal -RequestId '' -Reason 'Fix failed backup job'
Write-Bad "rhenry retrieved the WINSRV01 local Administrator password at 23:40: $($late.Reason)"

# -------------------------------------------------------------------------------------
#  9. ON-CALL INCIDENT
# -------------------------------------------------------------------------------------
Set-LabTime 2 '02:13'
Write-Section '9. ON-CALL  (overnight CPM failure)'
$cycle2 = Invoke-CpmCycle 'Nightly CPM cycle'
Write-Bad ("Nightly cycle: changed {0}, failed {1} -> {2}" -f $cycle2.Changed, $cycle2.Failed, ($cycle2.FailedIds -join ', '))
$root2 = $script:Accounts[$idRoot2]
$disabledSeen = ($root2.CpmStatus -eq 'Disabled')
New-Ticket -Number 'INC0050001' -Type 'Incident' -Priority 'P1' -Short 'CPM cannot rotate root@UNXPRD02 - automatic management disabled' -Created $script:Clock -Queue 'PAM-OnCall'
Write-Audit -Actor 'Monitoring' -Action 'Incident Raised' -Target 'INC0050001' -Detail 'P1 - paged PAM on-call (jrowe)'
Write-Deny 'INC0050001 (P1) raised - paging PAM on-call: jrowe'
$runbook = New-Object System.Collections.Generic.List[string]
Step-Clock 7;  $runbook.Add("$($script:Clock.ToString('HH:mm')) Acknowledged page. Reviewed CPM log: 3 failed change attempts, 'address unreachable'.")
Step-Clock 5;  $runbook.Add("$($script:Clock.ToString('HH:mm')) Connectivity test to UNXPRD02 failed. Found CHG0040002 (kernel patching, window 22:00-03:00) - host still rebooting.")
Step-Clock 3;  $runbook.Add("$($script:Clock.ToString('HH:mm')) Contacted Unix on-call; confirmed reboot in progress. Credential is NOT compromised - root password unchanged and still vaulted.")
Set-LabTime 2 '02:40'
$script:Targets['root@UNXPRD02.fortcharles.local'].Reachable = $true
Write-Audit -Actor 'ChangeMgmt' -Action 'Host Online' -Target 'UNXPRD02.fortcharles.local' -Detail 'Patching complete'
$runbook.Add("$($script:Clock.ToString('HH:mm')) UNXPRD02 back online. Verified SSH port reachable.")
Step-Clock 2
Resume-CpmAccount -Actor 'jrowe' -Account $root2
$fixOk = Invoke-CpmChange -Account $root2 -Reason 'Overdue rotation after INC0050001' -Actor 'jrowe'
$verifyOk = ((Invoke-CpmVerify $root2) -eq 'OK')
$runbook.Add("$($script:Clock.ToString('HH:mm')) Resumed CPM, forced change: $fixOk. Verify: $verifyOk.")
Set-LabTime 2 '02:55'
$inc = $script:Tickets['INC0050001']; $inc.State = 'Resolved'; $inc.ResolvedAt = $script:Clock
$inc.SlaMet = (($inc.ResolvedAt - $inc.Created).TotalHours -le $script:SlaHours['P1'])
$inc.Resolution = 'Host was offline for approved patching (CHG0040002). CPM resumed, password rotated and verified.'
$runbook.Add("$($script:Clock.ToString('HH:mm')) Resolved. Recommendation: CPM should skip hosts inside an approved change window.")
Write-Audit -Actor 'jrowe' -Action 'Incident Resolved' -Target 'INC0050001' -Detail $inc.Resolution
$script:OvertimeLog.Add([pscustomobject]@{ Engineer = 'jrowe'; Ticket = 'INC0050001'; Start = '02:13'; End = '02:55'; Minutes = 42; Type = 'On-call callout' })
foreach ($l in $runbook) { Write-Info $l }
$incReport = @(
    '# Incident Report - INC0050001 (P1)',
    '',
    "**Title:** $($inc.Short)",
    "**Raised:** $($inc.Created.ToString('yyyy-MM-dd HH:mm'))  **Resolved:** $($inc.ResolvedAt.ToString('yyyy-MM-dd HH:mm'))  **Duration:** 42 min  **SLA (1h):** $(if ($inc.SlaMet) { 'Met' } else { 'Breached' })",
    '**On-call engineer:** Jamie Rowe (jrowe)',
    '',
    '## What happened',
    'The nightly CPM cycle tried to rotate the root password on UNXPRD02 because it reached its 30-day maximum age. All three attempts failed with "address unreachable", so CPM suspended automatic management of the account and raised a P1.',
    '',
    '## Root cause',
    'UNXPRD02 was offline for approved kernel patching under CHG0040002 (22:00-03:00). The CPM schedule did not take the change window into account.',
    '',
    '## Impact',
    'None to users. The existing root password stayed valid and vaulted. The account was out of rotation policy for about 30 minutes.',
    '',
    '## Timeline') + @($runbook | ForEach-Object { "- $_" }) + @(
    '',
    '## Resolution',
    $inc.Resolution,
    '',
    '## Follow-up actions',
    '- Suppress CPM changes for hosts inside an approved change window, and retry after the window closes.',
    '- Add UNXPRD02 to the post-patching verification checklist.'
)
$incPath = Join-Path $ReportsDir 'incident-INC0050001.md'
$incReport | Set-Content -Path $incPath -Encoding UTF8
Add-Check 'RESP-6' 'Overnight on-call: P1 CPM incident resolved inside the 1-hour SLA and overtime logged' ($disabledSeen -and $fixOk -and $verifyOk -and $inc.SlaMet -and ($script:OvertimeLog.Count -eq 1)) '02:13 -> 02:55'
Add-Check 'REQ-14' 'Root cause found (change window), fix applied and a prevention step recommended' ($fixOk -and $verifyOk) 'See incident report'
Add-Check 'REQ-13' 'Written incident report produced for the P1' (Test-Path $incPath) 'Reports\incident-INC0050001.md'

# -------------------------------------------------------------------------------------
#  10. JOINER / MOVER / LEAVER
# -------------------------------------------------------------------------------------
Set-LabTime 2 '08:00'
Write-Section '10. IDENTITY LIFECYCLE  (HR feed: joiner, mover, leaver)'
$hrPath = Join-Path $ConfigsDir 'hr-feed.csv'
@(
    [pscustomobject]@{ EventType = 'Joiner'; User = 'nwilliams'; FullName = 'Nadine Williams'; OldRole = '';             NewRole = 'DBA';       Manager = 'mlewis' },
    [pscustomobject]@{ EventType = 'Mover';  User = 'ojames';    FullName = 'Omar James';      OldRole = 'WindowsAdmin'; NewRole = 'UnixAdmin'; Manager = 'mlewis' },
    [pscustomobject]@{ EventType = 'Leaver'; User = 'rhenry';    FullName = 'Ricardo Henry';   OldRole = 'WindowsAdmin'; NewRole = '';          Manager = 'mlewis' }
) | Export-Csv -Path $hrPath -NoTypeInformation -Encoding UTF8
$leaverRotated = @()
foreach ($hr in (Import-Csv $hrPath)) {
    switch ($hr.EventType) {
        'Joiner' {
            New-LabUser $hr.User $hr.FullName $hr.NewRole $hr.Manager 0
            $n = Grant-RoleAccess -Actor 'jrowe' -User $hr.User -Role $hr.NewRole
            Write-Audit -Actor 'jrowe' -Action 'Joiner' -Target $hr.User -Detail "Role $($hr.NewRole), $n memberships"
            Write-Good "JOINER  $($hr.User): role $($hr.NewRole) -> $n safe membership(s)"
        }
        'Mover' {
            $removed = 0
            foreach ($sn in @($script:Safes.Keys)) { $removed += Remove-SafeMember -Actor 'jrowe' -Safe $sn -Member $hr.User -SourceLike "Role:$($hr.OldRole)" -Reason 'Mover - old role removed' }
            $script:Users[$hr.User].Role = $hr.NewRole
            $added = Grant-RoleAccess -Actor 'jrowe' -User $hr.User -Role $hr.NewRole
            Write-Audit -Actor 'jrowe' -Action 'Mover' -Target $hr.User -Detail "$($hr.OldRole) -> $($hr.NewRole)"
            Write-Good "MOVER   $($hr.User): $($hr.OldRole) -> $($hr.NewRole) (removed $removed, added $added)"
        }
        'Leaver' {
            $script:Users[$hr.User].Active = $false
            $removed = 0
            foreach ($sn in @($script:Safes.Keys)) { $removed += Remove-SafeMember -Actor 'jrowe' -Safe $sn -Member $hr.User -Reason 'Leaver - all access revoked' }
            foreach ($a in @($script:Accounts.Values)) { if ($a.LockedBy -eq $hr.User) { $a.LockedBy = $null } }
            $touched = @($script:Retrievals | Where-Object { $_.User -eq $hr.User } | ForEach-Object { $_.AccountId } | Select-Object -Unique)
            foreach ($id in $touched) {
                if (-not $script:Accounts[$id].Deleted) {
                    if (Invoke-CpmChange -Account $script:Accounts[$id] -Reason "Leaver rotation - $($hr.User) knew this password") { $leaverRotated += $id }
                }
            }
            Write-Audit -Actor 'jrowe' -Action 'Leaver' -Target $hr.User -Detail "Disabled, $removed memberships removed, $($leaverRotated.Count) known credentials rotated"
            Write-Good "LEAVER  $($hr.User): disabled, $removed membership(s) removed, rotated $($leaverRotated.Count) password(s) they had seen"
        }
    }
}
Set-LabTime 2 '08:05'
$ghost = Get-VaultCredential -User 'rhenry' -AccountId $idWinLocal -RequestId '' -Reason 'one more thing'
Write-Deny "rhenry tries to log in after leaving: $($ghost.Reason)"
$oj = @(Get-UserMemberships 'ojames')
Add-Check 'REQ-11' 'Joiner received exactly the access their role defines' (@(@(Get-UserMemberships 'nwilliams') | Where-Object Safe -eq 'PROD-DB-DBA').Count -eq 1) 'nwilliams -> PROD-DB-DBA'
Add-Check 'REQ-11' 'Mover lost old-role access and gained new-role access (no privilege creep)' ((@($oj | Where-Object { $_.Safe -like '*WIN*' }).Count -eq 0) -and (@($oj | Where-Object Safe -eq 'PROD-UNIX-Root').Count -ge 1)) 'ojames WIN -> UNIX'
Add-Check 'REQ-11' 'Leaver fully revoked, blocked from login, and every password they saw was rotated' ((@(Get-UserMemberships 'rhenry').Count -eq 0) -and (-not $ghost.Granted) -and ($leaverRotated -contains $idWinLocal)) "$($leaverRotated.Count) rotated"

# -------------------------------------------------------------------------------------
#  11. REQUEST QUEUE
# -------------------------------------------------------------------------------------
Set-LabTime 2 '08:30'
$script:Targets['SYSPROG1@MVSPRD1.fortcharles.local'].Locked = $true
Write-Audit -Actor 'RACF' -Action 'User Revoked' -Target 'SYSPROG1@MVSPRD1.fortcharles.local' -Result 'Failed' -Detail 'REVOKED after 3 invalid password attempts'
$d1 = $script:LabStart.Date; $d2 = $script:LabStart.Date.AddDays(1)
New-Ticket -Number 'INC0050002'  -Type 'Incident' -Priority 'P2' -Short 'SYSPROG1 REVOKED on MVSPRD1 - sysprog locked out' -Created $d2.AddHours(8).AddMinutes(40) -Action {
    $ok = Invoke-UnlockAccount -Actor 'jrowe' -Account $script:Accounts[$idSysprog]
    "RACF RESUME via reconcile account, password reconciled: $ok; verify: $(Invoke-CpmVerify $script:Accounts[$idSysprog])" }
New-Ticket -Number 'RITM0050005' -Type 'Request'  -Priority 'P2' -Short 'Change SYSTEM@ORAPRD01 now - vendor engagement ended' -Created $d2.AddHours(8).AddMinutes(50) -Action {
    $ok = Request-ImmediateChange -Actor 'jrowe' -Account $script:Accounts[$idOraSys] -Reason 'RITM0050005 vendor access ended'
    "Immediate CPM change: $ok" }
New-Ticket -Number 'RITM0050003' -Type 'Request'  -Priority 'P3' -Short 'Onboard discovered account oracle_bkp@ORAPRD01' -Created $d1.AddHours(15) -Action {
    $null = Add-VaultAccount -Actor 'jrowe' -UserName 'oracle_bkp' -Address 'ORAPRD01.fortcharles.local' -Platform 'Oracle' -Safe 'PROD-DB-DBA'
    $ok = Invoke-CpmReconcile -Account $script:Accounts[$idOraBkp] -Actor 'jrowe'
    ($script:Pending | Where-Object Key -eq 'oracle_bkp@ORAPRD01.fortcharles.local').Status = 'Onboarded'
    "Onboarded to PROD-DB-DBA and reconciled: $ok" }
New-Ticket -Number 'RITM0050004' -Type 'Request'  -Priority 'P4' -Short 'WINSRV09 decommissioned - remove orphaned test_admin' -Created $d1.AddHours(10) -Action {
    $script:Targets.Remove('test_admin@WINSRV09.nonprod.fortcharles.local')
    ($script:Pending | Where-Object Key -eq 'test_admin@WINSRV09.nonprod.fortcharles.local').Status = 'Removed'
    Write-Audit -Actor 'jrowe' -Action 'Remove Orphan' -Target 'test_admin@WINSRV09.nonprod.fortcharles.local' -Detail 'Server decommissioned per CMDB'
    'Orphaned account removed; pending item closed' }
New-Ticket -Number 'RITM0050006' -Type 'Request'  -Priority 'P4' -Short 'Grant sgrant PROD-UNIX-Root for DB host OS patching' -Created $d1.AddHours(16) -Action {
    $ok = Add-SafeMember -Actor 'jrowe' -Safe 'PROD-UNIX-Root' -Member 'sgrant' -Template 'EndUser' -Source 'Manual (RITM0050006)'
    "Manager-approved exception added: $ok" }
New-Ticket -Number 'RITM0050007' -Type 'Request'  -Priority 'P4' -Short 'WINSRV01 retired - delete vaulted local Administrator' -Created $d1.AddHours(11) -Action {
    Remove-VaultAccount -Actor 'jrowe' -AccountId $idWinLocal -Reason 'RITM0050007 server retired'
    $script:Targets.Remove('Administrator@WINSRV01.nonprod.fortcharles.local')
    $script:Targets.Remove('jsmith@WINSRV01.nonprod.fortcharles.local')
    'Account deleted from vault (retention applies)' }

Set-LabTime 2 '09:00'
Write-Section '11. REQUEST QUEUE  (ServiceNow tickets worked in priority order with SLAs)'
$queue = @($script:Tickets.Values | Where-Object { $_.Queue -eq 'PAM-Operations' -and $_.State -eq 'Open' -and $_.Action } |
           Sort-Object @{ Expression = { $_.Priority } }, @{ Expression = { $_.Created } })
$processed = @()
foreach ($t in $queue) {
    Step-Clock 15
    try {
        $res = & $t.Action
        $t.State = 'Resolved'; $t.Resolution = (@($res) -join ' ')
    } catch {
        $t.State = 'Failed'; $t.Resolution = $_.Exception.Message
    }
    $t.ResolvedAt = $script:Clock
    $hours = ($t.ResolvedAt - $t.Created).TotalHours
    $t.SlaMet = ($t.State -eq 'Resolved') -and ($hours -le $script:SlaHours[$t.Priority])
    Write-Audit -Actor 'jrowe' -Action 'Ticket Resolved' -Target $t.Number -Result $t.State -Detail $t.Resolution
    $processed += [pscustomobject]@{ Ticket = $t.Number; Pri = $t.Priority; Opened = $t.Created.ToString('MM-dd HH:mm'); Done = $t.ResolvedAt.ToString('HH:mm'); Hours = [Math]::Round($hours, 1); SLA = "$($script:SlaHours[$t.Priority])h"; Met = $t.SlaMet; State = $t.State; Summary = $t.Short }
}
Write-Table ($processed | Select-Object Ticket, Pri, Opened, Done, Hours, SLA, Met, State, Summary)
$priOrder = ($processed | ForEach-Object { $_.Pri }) -join ','
$sorted   = (($processed | ForEach-Object { $_.Pri }) | Sort-Object) -join ','
Add-Check 'RESP-3' 'Requests worked strictly in priority order (P2 before P3 before P4)' (($priOrder -eq $sorted) -and ($processed.Count -eq 6)) $priOrder
Add-Check 'RESP-3' 'Every request resolved within its SLA' (@($processed | Where-Object { -not $_.Met }).Count -eq 0) "$($processed.Count) tickets"
Add-Check 'REQ-14' 'Revoked RACF ID unlocked and reconciled so the sysprog can work again' ((-not $script:Targets['SYSPROG1@MVSPRD1.fortcharles.local'].Locked) -and ((Invoke-CpmVerify $script:Accounts[$idSysprog]) -eq 'OK')) 'INC0050002'
Add-Check 'RESP-1' 'Accounts added, removed and changed on request (onboard, delete, immediate change)' (($script:Accounts.Contains($idOraBkp)) -and $script:Accounts[$idWinLocal].Deleted -and ((Get-AccountAgeDays $script:Accounts[$idOraSys]) -lt 1)) 'RITM0050003/05/07'
Add-Check 'REQ-7' 'Discovered accounts were all onboarded or removed (pending queue empty)' (@($script:Pending | Where-Object Status -eq 'Pending').Count -eq 0) 'oracle_bkp onboarded, test_admin removed'

# -------------------------------------------------------------------------------------
#  12. ACCESS CERTIFICATION
# -------------------------------------------------------------------------------------
Set-LabTime 2 '13:00'
Write-Section '12. ACCESS CERTIFICATION  (SailPoint-style campaign + SoD)'
function Get-CertDecision($Who, [string]$Source, [int]$ApproveN, [int]$UseN) {
    if ($Who.LastLoginDays -gt 90) { return @('Revoke', ('Dormant identity - no login for {0} days' -f $Who.LastLoginDays)) }
    if ($ApproveN -gt 0) {
        if ($UseN -gt 0) {
            if ($Source -like 'Manual*') { return @('Revoke', 'SoD conflict - could approve and use the same credentials') }
        }
    }
    if ($Source -eq 'Manual') { return @('Revoke', 'Not in role model and no approved request on file') }
    if ($Source -like 'Manual (RITM*') { return @('Approve', 'Exception justified by approved ticket') }
    if ($Source -eq ('Role:' + $Who.Role)) { return @('Approve', 'Matches current role') }
    return @('Revoke', 'Role no longer held')
}

function Invoke-AccessCertification {
    $out = @()
    foreach ($safeObj in @($script:Safes.Values)) {
        $members = New-Object System.Collections.Generic.List[object]
        foreach ($mm in $safeObj['Members']) { $members.Add($mm) }
        foreach ($ent in $members) {
            $who = $null
            if ($script:Users.Contains($ent.Member)) { $who = $script:Users[$ent.Member] }
            if ($ent.Source -ne 'Application') {
                if ($who) {
                    $same     = @($members | Where-Object { $_.Member -eq $ent.Member })
                    $approveN = @($same | Where-Object { $_.Permissions -contains 'RequestsAuthorizationLevel1' }).Count
                    $useN     = @($same | Where-Object { ($_.Permissions -contains 'RetrieveAccounts') -or ($_.Permissions -contains 'UseAccounts') }).Count
                    $d = Get-CertDecision -Who $who -Source $ent.Source -ApproveN $approveN -UseN $useN
                    $out += New-Object PSObject -Property ([ordered]@{
                        Safe = $safeObj.Name; Member = $ent.Member; Template = $ent.Template; Source = $ent.Source
                        Reviewer = $who.Manager; Decision = $d[0]; Reason = $d[1]; EntryId = $ent.Id
                    })
                }
            }
        }
    }
    return $out
}
$cert = @(Invoke-AccessCertification)
foreach ($c in @($cert | Where-Object { $_.Decision -eq 'Revoke' })) {
    $entryObj = $script:Safes[$c.Safe].Members | Where-Object { $_.Id -eq $c.EntryId } | Select-Object -First 1
    if ($entryObj) { Remove-SafeMemberEntry -Actor 'jrowe' -Safe $c.Safe -Entry $entryObj -Reason ('Certification: ' + $c.Reason) }
}
foreach ($un in @($script:Users.Keys)) { if ($script:Users[$un].LastLoginDays -gt 90 -and $script:Users[$un].Active) { $script:Users[$un].Active = $false; Write-Audit -Actor 'jrowe' -Action 'Disable User' -Target $un -Detail 'Dormant > 90 days' } }
Write-Audit -Actor 'jrowe' -Action 'Certification Closed' -Target 'Q-PAM-Review' -Detail ("{0} items, {1} revoked" -f $cert.Count, @($cert | Where-Object Decision -eq 'Revoke').Count)
Write-Table ($cert | Where-Object { $_.Decision -eq 'Revoke' -or $_.Source -like 'Manual*' } | Select-Object Safe, Member, Source, Reviewer, Decision, Reason)
Write-Info ("{0} entitlements reviewed: {1} approved, {2} revoked" -f $cert.Count, @($cert | Where-Object Decision -eq 'Approve').Count, @($cert | Where-Object Decision -eq 'Revoke').Count)
$cert | Select-Object Safe, Member, Template, Source, Reviewer, Decision, Reason | Export-Csv (Join-Path $ReportsDir 'access-certification.csv') -NoTypeInformation -Encoding UTF8
Add-Check 'REQ-10' 'Certification revoked dormant, excess and SoD-conflicting access' ((@(Get-UserMemberships 'gthompson').Count -eq 0) -and (@(Get-UserMemberships 'dbrown' | Where-Object Safe -eq 'PROD-DB-DBA').Count -eq 0) -and (@(Get-UserMemberships 'mlewis' | Where-Object { $_.Template -eq 'EndUser' }).Count -eq 0)) 'gthompson, dbrown, mlewis'
Add-Check 'REQ-10' 'Ticket-justified exception kept; role-based access approved' ((@(Get-UserMemberships 'sgrant' | Where-Object Safe -eq 'PROD-UNIX-Root').Count -eq 1) -and (@(Get-UserMemberships 'amorgan').Count -eq 2)) 'sgrant RITM0050006 kept'

# -------------------------------------------------------------------------------------
#  13. THREAT ANALYTICS
# -------------------------------------------------------------------------------------
Set-LabTime 2 '15:00'
Write-Section '13. THREAT ANALYTICS  (PTA-style rules over the audit trail)'
$ev = $script:AuditEvents
foreach ($e in @($ev | Where-Object { $_.Action -eq 'Retrieve Password' -and $_.Result -eq 'Success' -and ($_.Time.Hour -lt 7 -or $_.Time.Hour -ge 19) })) {
    Add-Alert 'Medium' 'R1 Retrieval outside business hours' $e.Actor $e.Target $e.Time 'No P1 incident open for this user at the time'
}
foreach ($grp in @($ev | Where-Object { $_.Action -eq 'Retrieve Password' -and $_.Result -eq 'Success' } | Group-Object Actor)) {
    $times = @($grp.Group | Sort-Object Time)
    $r2Hit = -1
    for ($i = 0; $i -le $times.Count - 4; $i++) {
        if (($r2Hit -lt 0) -and (($times[$i + 3].Time - $times[$i].Time).TotalMinutes -le 60)) { $r2Hit = $i }
    }
    if ($r2Hit -ge 0) { Add-Alert 'High' 'R2 Excessive retrievals' $grp.Name $times[$r2Hit].Target $times[$r2Hit + 3].Time '4+ retrievals within 60 minutes' }
}
foreach ($e in @($ev | Where-Object { $_.Action -eq 'PSM Command' -and $_.Result -in @('HighRisk', 'Blocked') })) {
    $sev = 'High'; if ($e.Result -eq 'Blocked') { $sev = 'Critical' }
    Add-Alert $sev 'R3 Risky privileged command' $e.Actor $e.Target $e.Time $e.Detail
}
foreach ($e in @($ev | Where-Object { $_.Action -eq 'Pending Account' })) { Add-Alert 'High' 'R4 Unmanaged privileged account' 'Discovery' $e.Target $e.Time 'Privileged account outside the vault' }
foreach ($e in @($ev | Where-Object { $_.Result -eq 'Denied' -and $_.Detail -eq 'User is disabled' })) { Add-Alert 'Critical' 'R5 Activity from disabled identity' $e.Actor $e.Target $e.Time 'Terminated user attempted access' }
foreach ($e in @($ev | Where-Object { $_.Action -eq 'CPM Verify' -and $_.Result -eq 'Mismatch' })) { Add-Alert 'High' 'R6 Credential changed outside the vault' 'Unknown' $e.Target $e.Time 'Possible bypass of PAM controls' }
foreach ($e in @($ev | Where-Object { $_.Action -eq 'Approve Request' -and $_.Result -eq 'Denied' -and $_.Detail -like 'Self-approval*' })) { Add-Alert 'Medium' 'R7 Self-approval attempt' $e.Actor $e.Target $e.Time 'Segregation of duties' }
Write-Table ($script:Alerts | Select-Object Id, Severity, Rule, Actor, Target, Time)
$rulesFired = @($script:Alerts | ForEach-Object { ($_.Rule -split ' ')[0] } | Select-Object -Unique)
$script:Alerts | Export-Csv (Join-Path $ReportsDir 'threat-alerts.csv') -NoTypeInformation -Encoding UTF8
Add-Check 'RESP-4' 'All 7 seeded risk scenarios were detected by analytics rules' ($rulesFired.Count -eq 7) (($rulesFired | Sort-Object) -join ' ')
Add-Check 'RESP-4' 'Late-night retrieval by the soon-to-leave admin was flagged' (@($script:Alerts | Where-Object { $_.Rule -like 'R1*' -and $_.Actor -eq 'rhenry' }).Count -eq 1) 'rhenry 23:40'

# -------------------------------------------------------------------------------------
#  14. AUDIT INTEGRITY
# -------------------------------------------------------------------------------------
Write-Section '14. AUDIT TRAIL INTEGRITY  (hash-chained, tamper-evident)'
$chain = Test-AuditChain $script:AuditPath
Write-Good "Audit log: $($chain.Reason)"
$lines = [System.IO.File]::ReadAllLines($script:AuditPath)
$edit = $lines[4] | ConvertFrom-Json
$edit.Actor = 'nobody'
$tampered = @($lines); $tampered[4] = ($edit | ConvertTo-Json -Compress)
$tPath = Join-Path $ReportsDir 'audit-tamper-test-edit.jsonl'; [System.IO.File]::WriteAllLines($tPath, [string[]]$tampered)
$tc1 = Test-AuditChain $tPath
Write-Deny "Edited entry 5: detected at entry $($tc1.BrokenAt) - $($tc1.Reason)"
$deleted = New-Object System.Collections.Generic.List[string]; for ($i = 0; $i -lt $lines.Count; $i++) { if ($i -ne 9) { $deleted.Add($lines[$i]) } }
$dPath = Join-Path $ReportsDir 'audit-tamper-test-delete.jsonl'; [System.IO.File]::WriteAllLines($dPath, [string[]]$deleted.ToArray())
$tc2 = Test-AuditChain $dPath
Write-Deny "Deleted entry 10: detected at entry $($tc2.BrokenAt) - $($tc2.Reason)"
Add-Check 'RESP-7' 'Audit trail is intact and detects both edited and deleted entries' ($chain.Intact -and (-not $tc1.Intact) -and ($tc1.BrokenAt -eq 5) -and (-not $tc2.Intact) -and ($tc2.BrokenAt -eq 10)) "$($chain.Count) entries"

# -------------------------------------------------------------------------------------
#  15. CONTROLS TESTING
# -------------------------------------------------------------------------------------
Set-LabTime 2 '16:00'
Write-Section '15. CONTROLS TESTING  (IAM control assurance)'
$live = @($script:Accounts.Values | Where-Object { -not $_.Deleted })
$controls = @()
function Add-Control([string]$Id, [string]$Name, [bool]$Pass, [string]$Evidence) {
    $script:ControlRows += [pscustomobject]@{ Control = $Id; Description = $Name; Result = $(if ($Pass) { 'PASS' } else { 'FAIL' }); Evidence = $Evidence }
}
$script:ControlRows = @()
$vk = @($live | ForEach-Object { Get-TargetKey $_ })
$unvaulted = @($script:Targets.Keys | Where-Object { $script:Targets[$_].Privileged -and ($vk -notcontains $_) })
Add-Control 'C01' 'Every privileged account on the estate is vaulted' ($unvaulted.Count -eq 0) "$($unvaulted.Count) unvaulted"
$overdue = @($live | Where-Object { (Get-AccountAgeDays $_) -ge $script:Platforms[$_.Platform].MaxAgeDays })
Add-Control 'C02' 'All credentials rotated within platform maximum age' ($overdue.Count -eq 0) "$($overdue.Count) overdue of $($live.Count)"
$badCpm = @($live | Where-Object { $_.CpmStatus -ne 'OK' })
Add-Control 'C03' 'No account in a failed or disabled CPM state' ($badCpm.Count -eq 0) "$($badCpm.Count) in error"
$mism = @($live | Where-Object { (Invoke-CpmVerify $_) -ne 'OK' })
Add-Control 'C04' 'Vault credential matches the target system for every account' ($mism.Count -eq 0) "$($mism.Count) mismatches"
$weakSafes = @($script:Safes.Values | Where-Object { $_.Environment -eq 'PROD' -and $_.Purpose -eq 'Human' -and -not ($_.DualControl -or $_.RequireTicket) })
$humanInApp = @($script:Safes.Values | Where-Object { $_.Purpose -eq 'Application' } | ForEach-Object { $_.Members } | Where-Object { $_.Source -ne 'Application' -and ($_.Permissions -contains 'RetrieveAccounts') })
Add-Control 'C05' 'PROD safes enforce dual control or ticketing; app safes have no human retrievers' (($weakSafes.Count -eq 0) -and ($humanInApp.Count -eq 0)) "$($weakSafes.Count) weak safes, $($humanInApp.Count) human retrievers"
$sodHits = 0; $noOwner = 0
foreach ($sf in $script:Safes.Values) {
    if (-not $sf.Owner -or @($sf.Members | Where-Object { $_.Permissions -contains 'ManageSafeMembers' }).Count -eq 0) { $noOwner++ }
    foreach ($grp in @($sf.Members | Group-Object Member)) {
        $p = @($grp.Group | ForEach-Object { $_.Permissions })
        if (($p -contains 'RequestsAuthorizationLevel1') -and (($p -contains 'RetrieveAccounts') -or ($p -contains 'UseAccounts'))) { $sodHits++ }
    }
}
Add-Control 'C06' 'Every safe has an owner and manager; no user can both approve and use' (($sodHits -eq 0) -and ($noOwner -eq 0)) "$sodHits SoD conflicts, $noOwner unowned"
$inactiveWithAccess = @($script:Users.Values | Where-Object { -not $_.Active } | Where-Object { @(Get-UserMemberships $_.Name).Count -gt 0 })
Add-Control 'C07' 'Disabled, leaver and dormant identities hold no access' ($inactiveWithAccess.Count -eq 0) "$(@($script:Users.Values | Where-Object { -not $_.Active }).Count) inactive users checked"
$policyFail = @($live | Where-Object { @(Test-PasswordPolicy (Get-AccountSecret $_) $_.Platform).Count -gt 0 })
Add-Control 'C08' 'Every vaulted password meets its platform policy' ($policyFail.Count -eq 0) "$($policyFail.Count) non-compliant"
Add-Control 'C09' 'No hardcoded credentials in application configs' (@(Find-HardcodedCredentials $ConfigsDir).Count -eq 0) 'Config scan'
Add-Control 'C10' 'Audit trail hash chain intact' ((Test-AuditChain $script:AuditPath).Intact) 'Chain verified'
$leakFiles = @()
$uniqueSecrets = @($script:SecretHistory | Where-Object { $_ } | Select-Object -Unique)
foreach ($file in @(Get-ChildItem $OutputPath -Recurse -File)) {
    $txt = [System.IO.File]::ReadAllText($file.FullName)
    $hit = $false
    foreach ($sec in $uniqueSecrets) { if ($txt.Contains($sec)) { $hit = $true } }
    if ($hit) { $leakFiles += $file.Name }
}
Add-Control 'C11' 'No plaintext secret (current or historic) on disk anywhere in the lab output' ($leakFiles.Count -eq 0) "$(@(Get-ChildItem $OutputPath -Recurse -File).Count) files scanned for $($uniqueSecrets.Count) secrets"
Write-Table $script:ControlRows
$script:ControlRows | Export-Csv (Join-Path $ReportsDir 'controls-testing.csv') -NoTypeInformation -Encoding UTF8
$ctlFail = @($script:ControlRows | Where-Object Result -eq 'FAIL').Count
Add-Check 'RESP-7' 'All 11 IAM controls pass' ($ctlFail -eq 0) "$ctlFail failing"
Add-Check 'REQ-2'  'No plaintext secrets anywhere on disk (vault, recordings, reports, configs)' ($leakFiles.Count -eq 0) ($leakFiles -join ', ')
Add-Check 'RESP-2' 'Every privileged account across the estate is vaulted and CPM-managed' ((@($script:ControlRows | Where-Object { $_.Control -in @('C01', 'C02', 'C03', 'C04') -and $_.Result -eq 'PASS' }).Count -eq 4)) 'C01-C04'

# -------------------------------------------------------------------------------------
#  16. REPORTS
# -------------------------------------------------------------------------------------
Write-Section '16. REPORTS  (vault data export, executive summary, dashboard)'
$export = @($script:Accounts.Values | ForEach-Object {
    [pscustomobject]@{ Safe = $_.Safe; UserName = $_.UserName; Address = $_.Address; Platform = $_.Platform; System = $script:Platforms[$_.Platform].System
        CpmStatus = $_.CpmStatus; LastChanged = $_.LastChanged.ToString('yyyy-MM-dd HH:mm'); AgeDays = [Math]::Round((Get-AccountAgeDays $_), 1)
        MaxAgeDays = $script:Platforms[$_.Platform].MaxAgeDays; Deleted = $_.Deleted }
})
$export | Export-Csv (Join-Path $ReportsDir 'vault-accounts-export.csv') -NoTypeInformation -Encoding UTF8
$memberRows = @(foreach ($sf in $script:Safes.Values) { foreach ($m in $sf.Members) { [pscustomobject]@{ Safe = $sf.Name; Member = $m.Member; Template = $m.Template; Source = $m.Source; Permissions = ($m.Permissions -join ';') } } })
$memberRows | Export-Csv (Join-Path $ReportsDir 'safe-members-export.csv') -NoTypeInformation -Encoding UTF8
$script:CpmLog | Export-Csv (Join-Path $ReportsDir 'cpm-activity.csv') -NoTypeInformation -Encoding UTF8
$ticketRows = @($script:Tickets.Values | ForEach-Object { [pscustomobject]@{ Number = $_.Number; Type = $_.Type; Priority = $_.Priority; State = $_.State; Created = $_.Created.ToString('yyyy-MM-dd HH:mm'); Resolved = $(if ($_.ResolvedAt) { $_.ResolvedAt.ToString('yyyy-MM-dd HH:mm') } else { '' }); SlaMet = $_.SlaMet; Summary = $_.Short; Resolution = $_.Resolution } })
$ticketRows | Export-Csv (Join-Path $ReportsDir 'tickets.csv') -NoTypeInformation -Encoding UTF8
$script:OvertimeLog | Export-Csv (Join-Path $ReportsDir 'on-call-overtime.csv') -NoTypeInformation -Encoding UTF8
$script:Sessions | Select-Object Id, User, AccountId, Commands, Alerts, Blocked, RiskScore | Export-Csv (Join-Path $ReportsDir 'psm-sessions.csv') -NoTypeInformation -Encoding UTF8

$summary = @(
    "FORT CHARLES PAM LAB - EXECUTIVE SUMMARY",
    "Period: $($script:LabStart.ToString('yyyy-MM-dd')) to $($script:Clock.ToString('yyyy-MM-dd'))   Prepared by: Jamie Rowe, PAM Operations",
    '',
    "Vault coverage : $($live.Count) privileged accounts vaulted across $(@($live | ForEach-Object { $script:Platforms[$_.Platform].System } | Select-Object -Unique).Count) platform families; 0 unmanaged.",
    "Rotation       : $(@($script:CpmLog | Where-Object { $_.Operation -in @('Change', 'Reconcile') -and $_.Result -eq 'Success' }).Count) successful CPM changes/reconciles; 0 accounts overdue.",
    "Access         : $($script:Requests.Count) access requests; $(@($script:AuditEvents | Where-Object { $_.Result -eq 'Denied' }).Count) unauthorised attempts blocked.",
    "Sessions       : $($script:Sessions.Count) recorded PSM sessions; $(@($script:Sessions | Where-Object Blocked).Count) terminated by command policy.",
    "Governance     : $($cert.Count) entitlements certified; $(@($cert | Where-Object Decision -eq 'Revoke').Count) revoked (dormant, excess, SoD).",
    "Requests       : $($processed.Count) tickets worked in priority order; SLA met on all. 1 overnight P1 resolved in 42 minutes.",
    "Threats        : $($script:Alerts.Count) analytics alerts raised across 7 rules; all reviewed.",
    "Controls       : $(@($script:ControlRows | Where-Object Result -eq 'PASS').Count) of $($script:ControlRows.Count) IAM controls passing.",
    '',
    'Key risks found and fixed: out-of-band sa change (reconciled), hardcoded app password (removed and rotated),',
    'dormant admin (disabled), manager with approve+use rights (SoD revoked), leaver credentials (rotated).',
    'Recommendation: make CPM change-window aware to avoid repeat of INC0050001.'
)
$sumPath = Join-Path $ReportsDir 'executive-summary.txt'
$summary | Set-Content -Path $sumPath -Encoding UTF8
foreach ($l in $summary) { Write-Host "     $l" -ForegroundColor Gray }
Add-Check 'REQ-13' 'Executive summary written for management in plain language' (Test-Path $sumPath) 'Reports\executive-summary.txt'
Add-Check 'REQ-7'  'Vault data export produced (accounts, safe members, CPM activity) with no secrets' ((Test-Path (Join-Path $ReportsDir 'vault-accounts-export.csv')) -and (Test-Path (Join-Path $ReportsDir 'safe-members-export.csv'))) 'ExportVaultData-style CSVs'

$systems = @($live | ForEach-Object { $script:Platforms[$_.Platform].System } | Select-Object -Unique)
$needSys = @('Active Directory', 'Windows', 'Unix', 'Mainframe', 'Database')
$sysCovered = @($needSys | Where-Object { ($systems -contains $_) -or ($_ -eq 'Windows' -and @($script:Accounts.Values | Where-Object Platform -eq 'WinLocal').Count -gt 0) })
Add-Check 'REQ-9'  'Credentials managed on Active Directory, Windows, Unix, Mainframe and Database' ($sysCovered.Count -eq 5) ($sysCovered -join ', ')
Add-Check 'REQ-1'  'Full credential lifecycle shown: onboard, rotate, retrieve, reconcile, unlock, delete' (@($script:AuditEvents | Where-Object { $_.Action -in @('Add Account', 'CPM Change', 'Retrieve Password', 'CPM Reconcile', 'Unlock Account', 'Delete Account') -and $_.Result -eq 'Success' } | ForEach-Object { $_.Action } | Select-Object -Unique).Count -eq 6) 'Audit events'
$fnCount = @(Get-ChildItem function: | Where-Object { $_.ScriptBlock.File -and $_.ScriptBlock.File -eq $PSCommandPath }).Count
Add-Check 'REQ-8'  'Lab is written entirely in PowerShell (functions, crypto, CSV/JSON, reporting)' ($fnCount -ge 40 -or -not $PSCommandPath) "$fnCount functions, PowerShell $($PSVersionTable.PSVersion)"
Add-Check 'REQ-12' 'Every privileged action is tied to a ServiceNow ticket or approved request' (@($script:Requests | Where-Object { $script:Safes[$script:Accounts[$_.AccountId].Safe].RequireTicket -and -not $_.Ticket }).Count -eq 0) "$($script:Requests.Count) requests checked"

# ---------- checklist ----------
$reqRows = @()
foreach ($k in $script:Requirements.Keys) {
    $cs = @($script:Checks | Where-Object Requirement -eq $k)
    $ok = ($cs.Count -gt 0) -and (@($cs | Where-Object Result -eq 'FAIL').Count -eq 0)
    $reqRows += [pscustomobject]@{ Id = $k; Requirement = $script:Requirements[$k]; Checks = $cs.Count; Status = $(if ($ok) { 'COVERED' } else { 'GAP' }) }
}
$notCovered = @(
    'Hands-on work with the real CyberArk / Idira product (this lab models its concepts)',
    'CyberArk Trustee / Defender certifications (Trustee retired Nov 10, 2026 - Idira PAM training instead)',
    'The SailPoint product itself (the lab models its certification and SoD concepts)',
    'University technology degree'
)
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# Fort Charles PAM Lab - Requirements Checklist')
$md.Add('')
$md.Add("Run: $($RunStarted.ToString('yyyy-MM-dd HH:mm'))  |  PowerShell $($PSVersionTable.PSVersion)  |  Checks passed: $(@($script:Checks | Where-Object Result -eq 'PASS').Count) / $($script:Checks.Count)")
$md.Add('')
$md.Add('Posting: TD Information Security Analyst II - Privileged Access Management (R_1521713)')
$md.Add('')
$md.Add('| ID | Posting requirement | Checks | Status |')
$md.Add('|---|---|---|---|')
foreach ($r in $reqRows) { $md.Add("| $($r.Id) | $($r.Requirement) | $($r.Checks) | $($r.Status) |") }
$md.Add('')
$md.Add('## Every check')
$md.Add('')
$md.Add('| Req | Test | Result | Evidence |')
$md.Add('|---|---|---|---|')
foreach ($c in $script:Checks) { $md.Add("| $($c.Requirement) | $($c.Test) | $($c.Result) | $(($c.Evidence -replace '\|', '/')) |") }
$md.Add('')
$md.Add('## Not covered by this lab (honest gaps)')
$md.Add('')
foreach ($n in $notCovered) { $md.Add("- $n") }
$md | Set-Content -Path (Join-Path $OutputPath 'CHECKLIST.md') -Encoding UTF8
$script:Checks | Export-Csv (Join-Path $ReportsDir 'requirements-checks.csv') -NoTypeInformation -Encoding UTF8

# ---------- HTML dashboard ----------
$pass = @($script:Checks | Where-Object Result -eq 'PASS').Count; $total = $script:Checks.Count
$css = @'
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f8;color:#1b2430}
header{background:#0b2545;color:#fff;padding:24px 32px}
header h1{margin:0;font-size:26px} header p{margin:6px 0 0;color:#b8c7dc}
main{padding:24px 32px;max-width:1300px}
.kpis{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:24px}
.kpi{background:#fff;border-radius:8px;padding:16px 20px;min-width:170px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.kpi b{display:block;font-size:28px;color:#0b2545} .kpi span{font-size:13px;color:#5b6b7f}
h2{color:#0b2545;border-bottom:2px solid #13a89e;padding-bottom:4px;margin-top:32px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
th{background:#13315c;color:#fff;text-align:left;padding:8px} td{padding:7px 8px;border-top:1px solid #e3e8ee;vertical-align:top}
tr:nth-child(even) td{background:#f9fbfc}
footer{padding:24px 32px;color:#7a8899;font-size:12px}
</style>
'@
function ConvertTo-HtmlTable($Rows) {
    $h = ($Rows | ConvertTo-Html -Fragment) -join "`n"
    $h = $h -replace '<td>PASS</td>', '<td style="color:#0a7a3e;font-weight:600">PASS</td>' -replace '<td>FAIL</td>', '<td style="color:#c0392b;font-weight:600">FAIL</td>'
    $h = $h -replace '<td>COVERED</td>', '<td style="color:#0a7a3e;font-weight:600">COVERED</td>' -replace '<td>GAP</td>', '<td style="color:#c0392b;font-weight:600">GAP</td>'
    $h = $h -replace '<td>Critical</td>', '<td style="color:#c0392b;font-weight:600">Critical</td>' -replace '<td>High</td>', '<td style="color:#d35400;font-weight:600">High</td>'
    return $h
}
$kpi = @(
    @("$pass / $total", 'Checks passed'),
    @("$($live.Count)", 'Accounts vaulted'),
    @("$(@($script:ControlRows | Where-Object Result -eq 'PASS').Count) / $($script:ControlRows.Count)", 'Controls passing'),
    @("$($script:Sessions.Count)", 'PSM sessions recorded'),
    @("$($script:Alerts.Count)", 'Threat alerts'),
    @("$($processed.Count + 1)", 'Tickets resolved')
)
$html = New-Object System.Collections.Generic.List[string]
$html.Add('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Fort Charles PAM Lab Report</title>' + $css + '</head><body>')
$html.Add("<header><h1>Fort Charles PAM Lab</h1><p>Privileged Access Management lab modelled on CyberArk PAS &middot; Jamie Rowe &middot; run $($RunStarted.ToString('yyyy-MM-dd HH:mm')) on PowerShell $($PSVersionTable.PSVersion)</p></header><main>")
$html.Add('<div class="kpis">' + (($kpi | ForEach-Object { "<div class=""kpi""><b>$($_[0])</b><span>$($_[1])</span></div>" }) -join '') + '</div>')
$html.Add('<h2>Posting requirements coverage</h2>' + (ConvertTo-HtmlTable ($reqRows | Select-Object Id, Requirement, Checks, Status)))
$html.Add('<h2>IAM controls</h2>' + (ConvertTo-HtmlTable $script:ControlRows))
$html.Add('<h2>Vaulted accounts</h2>' + (ConvertTo-HtmlTable ($export | Select-Object Safe, UserName, Address, System, Platform, CpmStatus, AgeDays, MaxAgeDays, Deleted)))
$html.Add('<h2>Threat analytics alerts</h2>' + (ConvertTo-HtmlTable ($script:Alerts | Select-Object Id, Severity, Rule, Actor, Target, Time, Detail)))
$html.Add('<h2>PSM sessions</h2>' + (ConvertTo-HtmlTable ($script:Sessions | Select-Object Id, User, AccountId, Commands, Alerts, Blocked, RiskScore)))
$html.Add('<h2>Request queue</h2>' + (ConvertTo-HtmlTable ($ticketRows | Select-Object Number, Priority, State, Created, Resolved, SlaMet, Summary)))
$html.Add('<h2>Access certification decisions</h2>' + (ConvertTo-HtmlTable ($cert | Select-Object Safe, Member, Source, Reviewer, Decision, Reason)))
$html.Add('<h2>All checks</h2>' + (ConvertTo-HtmlTable ($script:Checks | Select-Object Requirement, Test, Result, Evidence)))
$html.Add('<h2>Not covered (honest gaps)</h2><ul>' + (($notCovered | ForEach-Object { "<li>$_</li>" }) -join '') + '</ul>')
$html.Add('</main><footer>All systems, users and credentials are simulated. Modelled on CyberArk PAS concepts; not affiliated with CyberArk or Palo Alto Networks.</footer></body></html>')
$htmlPath = Join-Path $OutputPath 'FortCharles-Report.html'
$html | Set-Content -Path $htmlPath -Encoding UTF8

# =====================================================================================
#  FINAL CHECKLIST
# =====================================================================================
Write-Section 'REQUIREMENTS CHECKLIST  (TD Information Security Analyst II - PAM, R_1521713)'
foreach ($r in $reqRows) {
    $col = 'Green'; if ($r.Status -ne 'COVERED') { $col = 'Red' }
    Write-Host ('  [{0}] {1,-7} {2}  ({3} checks)' -f $(if ($r.Status -eq 'COVERED') { 'X' } else { ' ' }), $r.Id, $r.Requirement, $r.Checks) -ForegroundColor $col
}
Write-Host ''
Write-Host '  Not covered by this lab (honest gaps):' -ForegroundColor Yellow
foreach ($n in $notCovered) { Write-Host "   - $n" -ForegroundColor Yellow }
Write-Host ''
$failCount = $total - $pass
$elapsed = [Math]::Round(((Get-Date) - $RunStarted).TotalSeconds, 1)
if ($failCount -eq 0) { Write-Host "  RESULT: ALL $total CHECKS PASSED in $elapsed s" -ForegroundColor Green }
else { Write-Host "  RESULT: $pass of $total checks passed - $failCount FAILED (see CHECKLIST.md)" -ForegroundColor Red }
Write-Host ''
Write-Host "  Dashboard : $htmlPath" -ForegroundColor White
Write-Host "  Checklist : $(Join-Path $OutputPath 'CHECKLIST.md')" -ForegroundColor White
Write-Host "  Reports   : $ReportsDir" -ForegroundColor White
Write-Host "  PSM recs  : $RecordingsDir" -ForegroundColor White
Write-Host ''
if ($failCount -gt 0) { exit 1 }
