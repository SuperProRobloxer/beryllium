param(
    [Parameter(Mandatory = $true)]
    [string]$RepoPath
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $RepoPath)) {
    Write-Error "Repository path not found: $RepoPath"
}

Write-Host "[Beryllium Lint] Checking GPL-3.0 license..."
$licenseFile = Get-ChildItem -Path $RepoPath -Filter "LICENSE*" | Select-Object -First 1
if (-not $licenseFile -or -not (Select-String -Path $licenseFile.FullName -Pattern "GNU GENERAL PUBLIC LICENSE" -Quiet)) {
    Write-Error "Blocked: Community bridge must include a valid GPL-3.0 LICENSE file."
}

Write-Host "[Beryllium Lint] Checking for precompiled binary blobs (.dll/.exe/.sys)..."
$precompiled = Get-ChildItem -Path $RepoPath -Recurse -Include *.dll, *.exe, *.sys, *.so, *.dylib
if ($precompiled) {
    Write-Error "Blocked: Precompiled binaries found in source repo ($($precompiled.Name -join ', ')). Plain-text source only."
}

Write-Host "[Beryllium Lint] Checking for banned packer/anti-debug markers..."
$banned = Select-String -Path "$RepoPath\**\*" -Include *.c, *.cpp, *.h, *.hpp, *.rs -Pattern "VMProtect|Themida|IsDebuggerPresent|URLDownloadToFile" -ErrorAction SilentlyContinue
if ($banned) {
    Write-Error "Blocked: Suspicious anti-analysis or downloader pattern detected in source."
}

Write-Host "[Beryllium Lint] PASSED: Repository is clean plain-text GPL-3.0 source." -ForegroundColor Green