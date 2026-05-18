
<#
.SUMMARY
  Enable WinCS Secure Boot configuration F33E0C8E002

.DESCRIPTION
  Enable WinCS Secure Boot configuration F33E0C8E002 if not present,
  optionally trigger servicing, and verify status — with audit to Windows Event Log. 

.PARAMETERS
  -TriggerServicing : Start the Secure-Boot-Update task to process Secure Boot flags.
  -Verify           : Verify Secure Boot enabled and DB contains 'Windows UEFI CA 2023'.
  -ForceSource      : Recreate the event log source if needed.

  Examples:
 
  Minimalist: query/apply, log to Event Log
    .\Set-WinCS-SecureBoot-1.0.18.ps1

  Apply and trigger servicing task, log to Event Log
    .\Set-WinCS-SecureBoot-1.0.18.ps1 -TriggerServicing

  Apply, trigger servicing, and verify status, log to Event Log (recommended for automated deployment)
    .\Set-WinCS-SecureBoot-1.0.18.ps1 -TriggerServicing -Verify

  Recreate event source (if the source got misconfigured), log to Event Log
    .\Set-WinCS-SecureBoot-1.0.18.ps1 -ForceSource

  Verify configuration and certficates, log to Event Log
    .\Set-WinCS-SecureBoot-1.0.18.ps1 -Verify

.NOTES/REFERENCES
  Current Version=1.0.18

  Notes:
  Requires elevation and WinCS updates (WinCsFlags.exe available, included in Nov 20205 updates).
  
  Changelog:
  12.3.2025 = WinCS KB (query/apply, servicing task, verification). v1.0.8
    - https://support.microsoft.com/en-gb/topic/windows-configuration-system-wincs-apis-for-secure-boot-d3e64aa0-6095-4f8a-b8e4-fbfda254a8fe
    - https://learn.microsoft.com/en-us/powershell/module/secureboot/get-securebootuefi?view=windowsserver2025-ps
    - https://learn.microsoft.com/en-us/powershell/module/secureboot/confirm-securebootuefi?view=windowsserver2025-ps
  12.18.2025 = Corrected script documentation and Commandlines switches and Added enhance logging of entire script. v1.0.12
  1.8.2026 = Removed <, "$env:SystemRoot\SysWOW64\WinCsFlags.exe"> from WinCSFlags.exe check (No 32bit redirection) v1.0.13
  2.4.2026 = Added 64-bit runtime check. v1.0.14
  5.18.2026 = Fixed logic error. v1.0.18
  
#>

[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [switch]$TriggerServicing,
    [switch]$Verify,
    [switch]$ForceSource,
    [string]$WinCsKey = 'F33E0C8E002',
    [string]$EventLogName = 'Application',
    [string]$EventSource = 'WinCS-SecureBoot'
)

# LOGGING
$LogPath = "C:\Windows\Logs\SET-WINCS-SECUREBOOT.log"
$LogDir = Split-Path $LogPath
if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}

Start-Transcript -Path $logPath -Append

# RUNTIME STATUS

[Environment]::Is64BitProcess

Write-Host "STARTING SET-WINCS-SECUREBOOT"

# ---- Event IDs ----
# 1000 start, 1001 query, 1002 apply-start, 1003 apply-result,
# 1004 servicing-trigger, 1005 verify-SB, 1006 verify-DB,
# 1900 already-enabled, 2000 warning (DB not yet updated), 9000 error.


# ---- Helpers ----
function Assert-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this script in an elevated PowerShell session (Administrator)."
    }
}

function Ensure-EventSource {
    param(
        [string]$LogName,
        [string]$Source,
        [switch]$Force
    )
    try {
        if ($Force -and [System.Diagnostics.EventLog]::SourceExists($Source)) {
            # Re-create source if requested
            Remove-EventLog -Source $Source -ErrorAction SilentlyContinue
        }
        if (-not [System.Diagnostics.EventLog]::SourceExists($Source)) {
            New-EventLog -LogName $LogName -Source $Source
        }
    } catch {
        Write-Warning "Event source creation failed: $($_.Exception.Message)"
    }
}

function Write-Audit {
    param(
        [int]$Id,
        [string]$Message,
        [ValidateSet('Information','Warning','Error')]
        [string]$Level = 'Information'
    )
    Ensure-EventSource -LogName $EventLogName -Source $EventSource -Force:$ForceSource
    $type = switch ($Level) {
        'Information' { 'Information' }
        'Warning'     { 'Warning' }
        'Error'       { 'Error' }
    }
    try {
        Write-EventLog -LogName $EventLogName -Source $EventSource -EventId $Id -EntryType $type -Message $Message
    } catch {
        Write-Warning "Audit write failed: $($_.Exception.Message)"
    }
}

function Get-WinCsFlagsExe {
    $candidates = @("$env:SystemRoot\System32\WinCsFlags.exe")
    foreach ($p in $candidates) { if (Test-Path $p) { return $p } }
    throw "WinCsFlags.exe not found. Ensure WinCS Secure Boot updates are installed (KB guidance)."
}

function Invoke-WinCsFlags {
    param(
        [ValidateSet('query','apply')]
        [string]$Action,
        [string]$Key
    )
    $exe = Get-WinCsFlagsExe
    $args = if ($Action -eq 'query') { "/query --key $Key" } else { "/apply --key `"$Key`"" }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = $args
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false

    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()

    if ($proc.ExitCode -ne 0 -and $stderr) {
        throw "WinCsFlags.exe exit $($proc.ExitCode): $stderr"
    }

    # Parse simple fields from KB sample output
    $lines = $stdout -split "`r?`n" | Where-Object { $_.Trim() -ne '' }
    $getVal = {
        param($name)
        ($lines | Where-Object { $_ -match "^$name\s*:" } | Select-Object -First 1) -replace "^$name\s*:\s*", ''
    }

    [pscustomobject]@{
        Raw                  = $stdout
        Flag                 = & $getVal 'Flag'
        CurrentConfiguration = & $getVal 'Current Configuration'
        State                = & $getVal 'State'
        ExitCode             = $proc.ExitCode
    }
}

function Trigger-ServicingTask {
    try {
        Start-ScheduledTask -TaskName "\Microsoft\Windows\PI\Secure-Boot-Update"
        Write-Audit -Id 1004 -Message "Triggered scheduled task: \Microsoft\Windows\PI\Secure-Boot-Update."
        return $true
    } catch {
        Write-Audit -Id 9000 -Level Error -Message "Failed to trigger servicing task: $($_.Exception.Message)"
        return $false
    }
}

function Verify-SecureBoot {
    $enabled = $false
    $has2023 = $false

    try {
        $enabled = Confirm-SecureBootUEFI
        Write-Audit -Id 1005 -Message "Secure Boot enabled: $enabled"
    } catch {
        Write-Audit -Id 9000 -Level Error -Message "Confirm-SecureBootUEFI error: $($_.Exception.Message)"
    }

    try {
        $dbBytes = (Get-SecureBootUEFI -Name db).Bytes
        $text = [System.Text.Encoding]::ASCII.GetString($dbBytes)
        $has2023 = ($text -match 'Windows UEFI CA 2023')
        Write-Audit -Id 1006 -Message "DB contains 'Windows UEFI CA 2023': $has2023"
        if (-not $has2023) {
            Write-Audit -Id 2000 -Level Warning -Message "Windows UEFI CA 2023 not present yet; may require task run/reboots."
        }
    } catch {
        Write-Audit -Id 9000 -Level Error -Message "Get-SecureBootUEFI db read error: $($_.Exception.Message)"
    }

    [pscustomobject]@{ SecureBootEnabled = $enabled; DbHasWindowsUefiCA2023 = $has2023 }
}


# ---- Main ----
try {
    Assert-Admin
    $hostInfo = "$env:COMPUTERNAME | OS=$([System.Environment]::OSVersion.VersionString)"
    Write-Audit -Id 1000 -Message "Start. Params: TriggerServicing=$TriggerServicing; Verify=$Verify; Key=$WinCsKey; Host=$hostInfo"

    $q = Invoke-WinCsFlags -Action query -Key $WinCsKey
    Write-Host $q.Raw
    Write-Audit -Id 1001 -Message "WinCS query: State=$($q.State); Current=$($q.CurrentConfiguration); Flag=$($q.Flag)"

    $needsApply = ($q.CurrentConfiguration -ne $WinCsKey) -or ($q.State -ne 'Enabled')

    if ($needsApply) {
        if ($PSCmdlet.ShouldProcess("Secure Boot key $WinCsKey","Enable via WinCS")) {
            Write-Host "Applying WinCS key $WinCsKey ..."
            Write-Audit -Id 1002 -Message "Applying key $WinCsKey"
            $apply = Invoke-WinCsFlags -Action apply -Key $WinCsKey
            Write-Host $apply.Raw
            Write-Audit -Id 1003 -Message "Apply result: State=$($apply.State); Current=$($apply.CurrentConfiguration)"
        }
    } else {
        Write-Host "WinCS key $WinCsKey is already enabled; no change needed."
        Write-Audit -Id 1900 -Message "No change: key $WinCsKey already enabled."
    }

    if ($TriggerServicing) {
        Write-Host "Triggering Secure Boot servicing task..."
        Trigger-ServicingTask
        Write-Host "Note: certificates may install on next cycles; consider rebooting twice for faster completion."
        # KB recommends two reboots for confirmation (see reference).
    }

    if ($Verify) {
        Write-Host "Verifying Secure Boot and DB..."
        $result = Verify-SecureBoot
        Write-Host ("Secure Boot enabled: {0}" -f $result.SecureBootEnabled)
        Write-Host ("DB has Windows UEFI CA 2023: {0}" -f $result.DbHasWindowsUefiCA2023)
    }

    Write-Host "Done."
}
catch {
    Write-Audit -Id 9000 -Level Error -Message "Unhandled error: $($_.Exception.Message)"
    Write-Error $_
    exit 1
}


# ---- WinCsFlags Verification ---- 

# Expected configuration value
$ExpectedConfig = 'F33E0C8E002'

# Optional: set to full path if not in PATH, e.g. "C:\Program Files\WinCSFlags\wincsflags.exe"
$WinCsFlagsExe = 'wincsflags.exe'

# Run query and capture output
try {
    $queryOutput = & $WinCsFlagsExe /query 2>&1 | Out-String
} catch {
    $queryOutput = $_ | Out-String
}

# Try to extract a configuration token from the output.
# If the tool outputs exactly the code, this still works; otherwise, we attempt to find the token.
# Adjust the regex below if the tool uses a different output format.
$ConfigRegex = '(?i)\b([A-F0-9]{11})\b'
$MatchedValue = $null
$match = [regex]::Match($queryOutput, $ConfigRegex)
if ($match.Success) {
    $MatchedValue = $match.Groups[1].Value
}

# Prepare event log source
$EventLogName = 'Application'
$EventSource  = 'WinCS-SecureBoot'

try {
    if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
        New-EventLog -LogName $EventLogName -Source $EventSource
    }
} catch {
    # In constrained environments, creating a source may require elevation; we continue regardless.
    Write-Host "Warning: Could not create event source '$EventSource'. $_"
}

# Compose and write event based on results
if (-not $MatchedValue) {
    $message = @"
WinCsFlags query failed to parse a configuration value.
Command: $WinCsFlagsExe /query
Raw Output:
$queryOutput
"@
    try {
        Write-EventLog -LogName $EventLogName -Source $EventSource -EntryType Error -EventId 1002 -Message $message
    } catch {
        Write-Host "EventLog write failed: $_"
    }
    Write-Host "WinCsFlags: No configuration value found in output."
    exit 2
}
elseif ($MatchedValue -eq $ExpectedConfig) {
    $message = "WinCsFlags current configuration verified: $MatchedValue (expected: $ExpectedConfig)."
    try {
        Write-EventLog -LogName $EventLogName -Source $EventSource -EntryType Information -EventId 1000 -Message $message
    } catch {
        Write-Host "EventLog write failed: $_"
    }
    Write-Host $message
    exit 0
}
else {
    $message = @"
WinCsFlags configuration mismatch.
Current:  $MatchedValue
Expected: $ExpectedConfig

Raw Output:
$queryOutput
"@
    try {
        Write-EventLog -LogName $EventLogName -Source $EventSource -EntryType Warning -EventId 1001 -Message $message
    } catch {
        Write-Host "EventLog write failed: $_"
    }
    Write-Host "WinCsFlags configuration mismatch. Current: $MatchedValue, Expected: $ExpectedConfig"
    exit 1
}

# ENDING LOGGING
#Write to log file
Write-Host "SET-WINCS-SECUREBOOT COMPLETE"

Stop-Transcript
