<#
.SYNOPSIS
  Install SecureCode Guardian into a repository (Windows / PowerShell).
.EXAMPLE
  .\install.ps1                         # install into the current folder
  .\install.ps1 -Target C:\src\my-agent # install into another repo
  .\install.ps1 -Target . -CI -CodeOwners
  .\install.ps1 -Target . -CI -CIProvider azure,gitlab,jenkins
  .\install.ps1 -Ide all                # every IDE (default: Cursor, VS Code, Antigravity, Claude Code, Codex)
  .\install.ps1 -Target . -Force        # update even if kit files were edited (they are backed up first)
#>
param(
  [string]$Target = ".",
  [string[]]$Ide = @(),
  [switch]$CI,
  [ValidateSet("all", "github", "azure", "gitlab", "jenkins")]
  [string[]]$CIProvider = @("github"),
  [switch]$CodeOwners,
  [switch]$NoHook,
  [switch]$Force
)
$ErrorActionPreference = "Stop"
$kit = Join-Path $PSScriptRoot "securecode\scg.py"
if (-not (Test-Path $kit)) { throw "Kit not found next to this script: $kit" }
$Target = (Resolve-Path $Target).Path

$py = $null
foreach ($c in @(@("py", "-3"), @("python"), @("python3"))) {
  $exe = $c[0]; $pre = @($c | Select-Object -Skip 1)
  if (Get-Command $exe -ErrorAction SilentlyContinue) {
    & $exe @pre -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" 2>$null
    if ($LASTEXITCODE -eq 0) { $py = $c; break }
  }
}
if (-not $py) {
  Write-Host "Python 3.8+ is required. Install it from https://www.python.org/downloads/ (tick 'Add to PATH'), then re-run." -ForegroundColor Yellow
  exit 1
}
if (-not (Test-Path (Join-Path $Target ".git"))) {
  Write-Host "Note: $Target is not a git repository yet; the pre-commit hook will be skipped (run 'git init' and re-run to add it)." -ForegroundColor Yellow
}

$exe = $py[0]; $pre = @($py | Select-Object -Skip 1)
$installArgs = @("install", "--repo", $Target, "--copy-kit", "--ignore-files")
if ($Ide.Count -gt 0) { $installArgs += @("--ide") + $Ide }
if ($CI) { $installArgs += @("--ci", "--ci-provider") + $CIProvider }
if ($CodeOwners) { $installArgs += "--codeowners" }
if ($NoHook) { $installArgs += "--no-hook" }
if ($Force) { $installArgs += "--force" }
& $exe @pre $kit @installArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "Done. Try it:" -ForegroundColor Green
Write-Host "  cd `"$Target`""
Write-Host "  $($py -join ' ') .securecode\scg.py scan --all        # first full scan"
Write-Host "  In your IDE chat: /security-review  (or ask: 'run a security review')"
