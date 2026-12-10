param(
    [string]$SkillsDir = (Join-Path $HOME ".agents\skills"),
    [string]$DistDir = ""
)

$ErrorActionPreference = "Stop"
$ProjectDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $DistDir) { $DistDir = Join-Path $ProjectDir "dist" }

$clientBin = @("sudo-helper.exe", "sudo-helper-windows-amd64.exe") |
    ForEach-Object { Join-Path $DistDir $_ } |
    Where-Object { Test-Path $_ -PathType Leaf } | Select-Object -First 1
if (-not $clientBin) { throw "Missing sudo-helper.exe in $DistDir." }

$servers = @("sudo-helper-server-linux-amd64", "sudo-helper-server-linux-arm64") | ForEach-Object { Join-Path $DistDir $_ }
foreach ($s in $servers) { if (-not (Test-Path $s -PathType Leaf)) { throw "Missing $s." } }

New-Item -ItemType Directory -Path $SkillsDir -Force | Out-Null
$dest = Join-Path $SkillsDir "sudo-helper"
$work = Join-Path $SkillsDir (".sudo-helper-install-" + [Guid]::NewGuid().ToString("N"))
$staged = Join-Path $work "new"
$prev = Join-Path $work "previous"

try {
    New-Item -ItemType Directory -Path (Join-Path $staged "bin") -Force | Out-Null
    Copy-Item (Join-Path $ProjectDir "skills\sudo-helper\*") $staged -Recurse -Force
    Copy-Item (Join-Path $ProjectDir "LICENSE") (Join-Path $staged "LICENSE") -Force
    Copy-Item $clientBin (Join-Path $staged "bin\sudo-helper.exe") -Force
    foreach ($s in $servers) { Copy-Item $s (Join-Path $staged "bin") -Force }

    if (Test-Path $dest) { Move-Item $dest $prev -Force }
    Move-Item $staged $dest -Force
    Write-Output "Installed sudo-helper Skill at $dest"
} catch {
    if ((Test-Path $prev) -and -not (Test-Path $dest)) { Move-Item $prev $dest -Force }
    throw
} finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
