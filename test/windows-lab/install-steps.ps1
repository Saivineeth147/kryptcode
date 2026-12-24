# After a fresh install from the live site: use it, update it while it runs, go back to the
# last version and update from that, install into a folder with a space, uninstall as the docs say.
param([string]$Shell = 'powershell')
$ErrorActionPreference = 'Stop'
$new = "kryptcode $env:NEW"; $old = "kryptcode $env:OLD"
$home2 = Join-Path $env:USERPROFILE '.kryptcode'
$prog = Join-Path $env:LOCALAPPDATA 'Programs\kryptcode'
function OK([string]$m) { Write-Host "OK    $m" }
function Need([bool]$c, [string]$m) { if ($c) { OK $m } else { throw "FAILED: $m" } }
function FreshPath { $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User') }
function Installer([string]$more) {
    # as a user types it, in the shell under test
    $line = if ($more) { "& ([scriptblock]::Create((irm $env:SITE/install.ps1))) $more" } else { "irm $env:SITE/install.ps1 | iex" }
    & $Shell -NoProfile -ExecutionPolicy Bypass -Command $line | ForEach-Object { Write-Host "      $_" }
    if ($LASTEXITCODE) { throw "the installer failed: $line" }
}
function Sums { Get-ChildItem $home2 -Recurse -File | Where-Object Name -ne 'audit.jsonl' | Sort-Object FullName | ForEach-Object { "$($_.Name) $([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($_.FullName))))" } | Out-String }

FreshPath
Need ((Get-Command kryptcode).Source -eq "$prog\kryptcode.exe") 'a new terminal finds it'
Need ((kryptcode version) -eq $new) "it is $new"
kryptcode init | Out-Null; Need ($LASTEXITCODE -eq 0) 'init'
$env:GITHUB_TOKEN = 'made-up-value-0123456789'
kryptcode check | Out-Null; Need ($LASTEXITCODE -eq 0) 'check'
$run = Start-Process kryptcode run -PassThru -WindowStyle Hidden; Start-Sleep 3
Need (-not $run.HasExited) 'run'
kryptcode doctor | Out-Host; Need ($LASTEXITCODE -eq 0) 'doctor'
kryptcode exec --agent claude-code -- cmd /c "echo %GITHUB_TOKEN%" | Tee-Object -Variable said | Out-Host
Need ("$said" -like '*kcp_github*' -and "$said" -notlike '*made-up*') 'an agent sees the placeholder'
$before = Sums # exec has written its curl settings by now
Installer; Need (-not $run.HasExited) 'an update leaves the running copy alone'
Stop-Process $run.Id; Start-Sleep 1
Installer "-Version v$env:OLD"; Need ((kryptcode version) -eq $old) "back to $old"
kryptcode check | Out-Null; Need ($LASTEXITCODE -eq 0) 'the old version reads the setup'
Installer; Need ((kryptcode version) -eq $new) "update from $old to $new"
kryptcode check | Out-Null; Need ($LASTEXITCODE -eq 0) 'the setup still works'
Need ((Sums) -eq $before) 'config, CA and agent tokens are unchanged'
Need (@(Get-ChildItem $prog | Where-Object Name -ne 'kryptcode.exe').Count -eq 0) 'nothing left behind by the updates'
Need (@([Environment]::GetEnvironmentVariable('Path', 'User').Split(';') -like '*Programs\kryptcode').Count -eq 1) 'PATH lists it once'
Installer "-Dir 'C:\my tools\kc' -NoPath"
Need ((& 'C:\my tools\kc\kryptcode.exe' version) -eq $new) 'a folder with a space'
# docs/UNINSTALL.md
Remove-Item -Recurse -Force "$env:USERPROFILE\.kryptcode"
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\Programs\kryptcode"
Need (-not (Test-Path $prog) -and -not (Test-Path $home2)) 'uninstall'
