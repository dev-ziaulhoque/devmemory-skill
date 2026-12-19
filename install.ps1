# Installs devmemory for Claude Code on Windows (PowerShell). No admin rights needed.
$ErrorActionPreference = "Stop"
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest = Join-Path $HOME ".claude\skills\devmemory"
New-Item -ItemType Directory -Force -Path (Split-Path $dest) | Out-Null
if (Test-Path $dest) {
    Write-Host "Already installed: $dest"
} else {
    try { New-Item -ItemType Junction -Path $dest -Target $src | Out-Null }
    catch { Copy-Item -Recurse $src $dest }
    Write-Host "Installed: $dest"
}
$py = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { "py" }
& $py (Join-Path $dest "scripts\devmemory.py") verify
Write-Host "Now run /devmemory init inside a project."
