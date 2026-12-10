param(
    [string]$SkillsDir = (Join-Path $HOME ".agents\skills"),
    [string]$DistDir = ""
)

$ErrorActionPreference = "Stop"

$ProjectDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($DistDir)) {
    $DistDir = Join-Path $ProjectDir "dist"
}

$clientCandidates = @(
    (Join-Path $DistDir "sudo-helper.exe"),
    (Join-Path $DistDir "sudo-helper-windows-amd64.exe")
)
$clientBin = $clientCandidates | Where-Object { Test-Path $_ -PathType Leaf } | Select-Object -First 1
if (-not $clientBin) {
    throw "Missing client binary in $DistDir (expected sudo-helper.exe or sudo-helper-windows-amd64.exe)."
}

$serverAmd64 = Join-Path $DistDir "sudo-helper-server-linux-amd64"
$serverArm64 = Join-Path $DistDir "sudo-helper-server-linux-arm64"
foreach ($artifact in @($serverAmd64, $serverArm64)) {
    if (-not (Test-Path $artifact -PathType Leaf)) {
        throw "Missing server binary $artifact."
    }
}

New-Item -ItemType Directory -Path $SkillsDir -Force | Out-Null

$Destination = Join-Path $SkillsDir "sudo-helper"
$WorkDir = Join-Path $SkillsDir (".sudo-helper-install-" + [Guid]::NewGuid().ToString("N"))
$Staged = Join-Path $WorkDir "new"
$Previous = Join-Path $WorkDir "previous"

try {
    New-Item -ItemType Directory -Path (Join-Path $Staged "bin") -Force | Out-Null
    Copy-Item -Path (Join-Path $ProjectDir "skills\sudo-helper\*") -Destination $Staged -Recurse -Force
    Copy-Item -Path (Join-Path $ProjectDir "LICENSE") -Destination (Join-Path $Staged "LICENSE") -Force
    Copy-Item -Path $clientBin -Destination (Join-Path $Staged "bin\sudo-helper.exe") -Force
    Copy-Item -Path $serverAmd64 -Destination (Join-Path $Staged "bin\sudo-helper-server-linux-amd64") -Force
    Copy-Item -Path $serverArm64 -Destination (Join-Path $Staged "bin\sudo-helper-server-linux-arm64") -Force

    if (Test-Path $Destination) {
        Move-Item -Path $Destination -Destination $Previous -Force
    }
    Move-Item -Path $Staged -Destination $Destination -Force
    Write-Output "Installed sudo-helper Skill at $Destination"
}
catch {
    if ((Test-Path $Previous) -and -not (Test-Path $Destination)) {
        Move-Item -Path $Previous -Destination $Destination -Force
    }
    throw
}
finally {
    if (Test-Path $WorkDir) {
        Remove-Item -Path $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
