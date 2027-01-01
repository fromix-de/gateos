# Local workspace checks only. Does not build media or run VM commands.
[CmdletBinding()]
param([ValidateSet('all','gateos','patchgate','sysloggate','libgate')][string]$Scope='all')
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$logDir = Join-Path $root ('gateos/test/out/checks/' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $logDir | Out-Null
Write-Host "Logs $logDir"
function Invoke-WorkspaceCheck([string]$Name,[string]$Program,[string[]]$Arguments) {
    $log = Join-Path $logDir "$Name.log"
    $exe = (Get-Command -Name $Program -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    # Windows PowerShell wraps native stderr as ErrorRecord, even on success.
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = $null
    & $exe @Arguments > $log 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($null -eq $code -or $code -ne 0) {
        Get-Content -LiteralPath $log -Tail 16
        throw "$Name failed ($code)"
    }
    Write-Host "OK $Name"
}
$saved = @{}
foreach ($key in 'GOOS','GOARCH','CGO_ENABLED','GOWORK') {
    $saved[$key] = [Environment]::GetEnvironmentVariable($key)
}
Push-Location $root
try {
    $env:GOWORK = (Resolve-Path go.work).Path
    $env:GOOS = $null
    $env:GOARCH = $null
    $env:CGO_ENABLED = '0'
    $full = $Scope -in 'all','libgate'
    $gate = $full -or $Scope -eq 'gateos'
    $packages = @()
    if ($gate) {
        $packages += './gateos','./gateos/internal/...','./gateos/cmd/...','./gateos/tests/...'
        Invoke-WorkspaceCheck profile python @('gateos/tests/check_profile.py')
    }
    foreach ($module in 'libgate','patchgate','sysloggate') {
        if ($full -or $Scope -eq $module) { $packages += "./$module/..." }
    }
    Invoke-WorkspaceCheck host-tests go (@('test','-count=1') + $packages)
    foreach ($platform in 'host','openbsd') {
        if ($platform -eq 'openbsd') { $env:GOOS='openbsd'; $env:GOARCH='amd64' }
        Invoke-WorkspaceCheck "$platform-vet" go (@('vet') + $packages)
    }
    foreach ($module in 'gateos','libgate','patchgate','sysloggate') {
        if (!$full -and $Scope -ne $module) { continue }
        Push-Location $module
        try {
            $patterns = @('./...')
            if ($module -eq 'gateos') { $patterns = @('.','./internal/...','./cmd/...','./tests/...') }
            Invoke-WorkspaceCheck "$module-target-scan" govulncheck $patterns
        } finally { Pop-Location }
    }
} finally {
    Pop-Location
    foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key,$saved[$key]) }
}
