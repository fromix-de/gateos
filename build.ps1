# Checks gatectl and builds it for OpenBSD into build\bundles, where
# build\build.sh takes it. Development uses the libgate of the workspace, a
# release the version pinned in go.mod.
param([ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9._+-]*$')][string]$Version = 'dev')
$ErrorActionPreference = 'Stop'
$workspace = $env:GOWORK
try {
    if ($Version -ne 'dev') { $env:GOWORK = 'off' }
    $libgate = & go -C $PSScriptRoot list -m -f '{{.Dir}}' github.com/fromix-de/libgate
    if ($LASTEXITCODE -ne 0 -or -not $libgate) { throw 'libgate not found: pin a published version in go.mod and run go mod download.' }
    . (Join-Path $libgate 'release\common.ps1')
    Invoke-Build $PSScriptRoot {
        # Without the local helpers of the lab below test\out.
        Test-Packages '.', './internal/...', './cmd/...'
        $bundles = Join-Path $PSScriptRoot 'build\bundles'
        New-Item -ItemType Directory -Path $bundles -Force | Out-Null
        $gatectl = Join-Path $bundles 'gatectl'
        Invoke-Go build -trimpath -ldflags "-s -w -X main.version=$Version" -o $gatectl ./cmd/gatectl
        Write-Text "$gatectl.sha256" (Get-Sum $gatectl)
        Write-Text "$gatectl.version" "$Version`n"
        # build.sh describes the medium with it.
        $sbom = Join-Path $bundles 'sbom'
        Invoke-Go build -trimpath -ldflags '-s -w' -o $sbom github.com/fromix-de/libgate/cmd/sbom
        Write-Text "$sbom.sha256" (Get-Sum $sbom)
        Write-Host "Bundle: $gatectl"
    }
}
finally { $env:GOWORK = $workspace }
