# ---------------------------------------------------------------------------
# Bellator Agent installer for Windows
# Usage:
#   $env:BELLATOR_TOKEN = "<token>"
#   $env:BELLATOR_SERVER = "<url>"
#   .\install.ps1
# ---------------------------------------------------------------------------

$ErrorActionPreference = "Stop"

# -- Helpers ----------------------------------------------------------------
function Write-Info    { param([string]$Msg) Write-Host "[INFO]  $Msg" -ForegroundColor Cyan }
function Write-Ok      { param([string]$Msg) Write-Host "[OK]    $Msg" -ForegroundColor Green }
function Write-Warn    { param([string]$Msg) Write-Host "[WARN]  $Msg" -ForegroundColor Yellow }
function Write-Fatal   { param([string]$Msg) Write-Host "[ERROR] $Msg" -ForegroundColor Red; exit 1 }

function Test-Admin {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# -- Preflight --------------------------------------------------------------
if (-not $env:BELLATOR_TOKEN)  { Write-Fatal "BELLATOR_TOKEN environment variable is required." }
if (-not $env:BELLATOR_SERVER) { Write-Fatal "BELLATOR_SERVER environment variable is required." }

$IsAdmin = Test-Admin
$ApiBase = "$($env:BELLATOR_SERVER.TrimEnd('/'))/api/v1"

# -- Resolve version via Bellator API ---------------------------------------
function Resolve-Version {
    Write-Info "Resolving latest agent version..."
    try {
        $release = Invoke-RestMethod -Uri "$ApiBase/agent/releases/" -UseBasicParsing
    } catch {
        Write-Fatal "Failed to query Bellator API for releases: $_"
    }
    if (-not $release.has_release) { Write-Fatal "No agent release available. Contact your administrator." }
    $ver = $release.version
    Write-Ok "Resolved version: $ver"
    return $ver
}

# -- Download binaries via Bellator API proxy --------------------------------
function Get-Binaries {
    param([string]$Ver)

    $agentName = "bellator-agent-windows-amd64.exe"
    $hookName  = "bellator-hook-windows-amd64.exe"

    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) "bellator-install-$(Get-Random)"
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

    Write-Info "Downloading $agentName..."
    Invoke-WebRequest -Uri "$ApiBase/agent/download/$agentName" -OutFile (Join-Path $tmpDir $agentName) -UseBasicParsing

    Write-Info "Downloading $hookName..."
    Invoke-WebRequest -Uri "$ApiBase/agent/download/$hookName" -OutFile (Join-Path $tmpDir $hookName) -UseBasicParsing

    Write-Ok "Downloads complete."
    return $tmpDir
}

# -- Install -----------------------------------------------------------------
function Install-Binaries {
    param([string]$TmpDir)

    if ($IsAdmin) {
        $installDir = Join-Path $env:ProgramFiles "Bellator"
    } else {
        $installDir = Join-Path $env:LOCALAPPDATA "Bellator"
    }

    if (-not (Test-Path $installDir)) {
        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    }

    $agentSrc = Join-Path $TmpDir "bellator-agent-windows-amd64.exe"
    $hookSrc  = Join-Path $TmpDir "bellator-hook-windows-amd64.exe"

    Copy-Item -Path $agentSrc -Destination (Join-Path $installDir "bellator-agent.exe") -Force
    Copy-Item -Path $hookSrc  -Destination (Join-Path $installDir "bellator-hook.exe")  -Force

    Write-Ok "Binaries installed to $installDir"

    # Add to PATH for the current process so enrollment works
    $env:PATH = "$installDir;$env:PATH"

    # Suggest permanent PATH addition for non-admin installs
    if (-not $IsAdmin) {
        $userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
        if ($userPath -notlike "*$installDir*") {
            Write-Warn "Add $installDir to your PATH permanently by running:"
            Write-Host "  [Environment]::SetEnvironmentVariable('PATH', `"$installDir;`$env:PATH`", 'User')" -ForegroundColor White
        }
    }

    return $installDir
}

# -- Enroll ------------------------------------------------------------------
function Invoke-Enroll {
    param([string]$InstallDir)

    $agentExe = Join-Path $InstallDir "bellator-agent.exe"
    Write-Info "Enrolling agent with server $env:BELLATOR_SERVER..."
    & $agentExe enroll --token $env:BELLATOR_TOKEN --server $env:BELLATOR_SERVER
    if ($LASTEXITCODE -ne 0) { Write-Fatal "Enrollment failed with exit code $LASTEXITCODE" }
    Write-Ok "Agent enrolled."
}

# -- Service setup -----------------------------------------------------------
function Install-Service {
    param([string]$InstallDir)

    $agentExe = Join-Path $InstallDir "bellator-agent.exe"

    if ($IsAdmin) {
        Write-Info "Registering Bellator Agent as a Windows service..."

        # Remove existing service if present
        $existing = Get-Service -Name "BellatorAgent" -ErrorAction SilentlyContinue
        if ($existing) {
            Stop-Service -Name "BellatorAgent" -Force -ErrorAction SilentlyContinue
            sc.exe delete "BellatorAgent" | Out-Null
        }

        New-Service -Name "BellatorAgent" `
                    -DisplayName "Bellator Agent" `
                    -Description "Bellator endpoint agent" `
                    -BinaryPathName "`"$agentExe`" run" `
                    -StartupType Automatic | Out-Null

        Start-Service -Name "BellatorAgent"
        Write-Ok "Windows service 'BellatorAgent' created and started."
    } else {
        Write-Info "Creating scheduled task for Bellator Agent (runs at logon)..."

        $taskName = "BellatorAgent"

        # Remove existing task if present
        $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($existing) {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        }

        $action  = New-ScheduledTaskAction -Execute "`"$agentExe`"" -Argument "run"
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
                                                  -DontStopIfGoingOnBatteries `
                                                  -RestartCount 3 `
                                                  -RestartInterval (New-TimeSpan -Minutes 1) `
                                                  -ExecutionTimeLimit ([TimeSpan]::Zero)

        Register-ScheduledTask -TaskName $taskName `
                               -Action $action `
                               -Trigger $trigger `
                               -Settings $settings `
                               -Description "Bellator endpoint agent" | Out-Null

        Start-ScheduledTask -TaskName $taskName
        Write-Ok "Scheduled task '$taskName' created and started."
    }
}

# -- Cleanup helper ----------------------------------------------------------
function Remove-TmpDir {
    param([string]$TmpDir)
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

# -- Main --------------------------------------------------------------------
function Main {
    Write-Host ""
    Write-Host "Bellator Agent Installer" -ForegroundColor White
    Write-Host ""

    $ver       = Resolve-Version
    $tmpDir    = Get-Binaries -Ver $ver
    try {
        $installDir = Install-Binaries -TmpDir $tmpDir
        Invoke-Enroll -InstallDir $installDir
        Install-Service -InstallDir $installDir
    } finally {
        Remove-TmpDir -TmpDir $tmpDir
    }

    Write-Host ""
    Write-Ok "Bellator Agent v$ver installed and running."
    Write-Host ""
}

Main
