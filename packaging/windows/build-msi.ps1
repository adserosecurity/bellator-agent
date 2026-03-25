param(
    [Parameter(Mandatory = $true)]
    [string]$Version
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$AgentDir = Split-Path -Parent (Split-Path -Parent $ScriptDir)
$DistDir = Join-Path $AgentDir "dist"

if (-not (Test-Path $DistDir)) {
    New-Item -ItemType Directory -Path $DistDir | Out-Null
}

$OutputPath = Join-Path $DistDir "bellator-agent-${Version}-windows-amd64.msi"

Write-Host "Building MSI package v${Version}..."

wix build `
    (Join-Path $ScriptDir "bellator-agent.wxs") `
    -o $OutputPath `
    -d Version=$Version

Write-Host "Package built: $OutputPath"
