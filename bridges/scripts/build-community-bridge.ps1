param(
    [Parameter(Mandatory = $true)]
    [string]$GitHubUrl,
    [string]$BridgeName = "community-bridge"
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$communityRoot = Resolve-Path (Join-Path $scriptDir "..\community")
$targetDir = Join-Path $communityRoot $BridgeName

if (Test-Path $targetDir) {
    Write-Host "[Beryllium Build] Removing previous source checkout at $targetDir..."
    Remove-Item -Recurse -Force $targetDir
}

Write-Host "[Beryllium Build] Cloning $GitHubUrl..."
git clone --depth 1 $GitHubUrl $targetDir

Write-Host "[Beryllium Build] Running safety lint..."
& (Join-Path $scriptDir "lint-community-bridge.ps1") -RepoPath $targetDir

if (Test-Path (Join-Path $targetDir "Cargo.toml")) {
    Write-Host "[Beryllium Build] Building Rust community bridge (release)..."
    Push-Location $targetDir
    cargo build --release
    Pop-Location
} elseif (Test-Path (Join-Path $targetDir "CMakeLists.txt")) {
    Write-Host "[Beryllium Build] Building C++ community bridge via CMake..."
    $buildDir = Join-Path $targetDir "build"
    cmake -S $targetDir -B $buildDir -DCMAKE_BUILD_TYPE=Release
    cmake --build $buildDir --config Release
} else {
    Write-Error "No Cargo.toml or CMakeLists.txt found in $targetDir."
}

Write-Host "[Beryllium Build] Build complete. Run Beryllium Bridge Trust scanner to verify output." -ForegroundColor Green