$ErrorActionPreference = 'Stop'
foreach ($n in 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP') { [Environment]::SetEnvironmentVariable($n, $null) } # the caller's
$env:USERPROFILE = [Environment]::GetFolderPath('UserProfile'); $env:LOCALAPPDATA = [Environment]::GetFolderPath('LocalApplicationData')
$env:APPDATA = [Environment]::GetFolderPath('ApplicationData'); $env:TEMP = $env:TMP = "$env:LOCALAPPDATA\Temp"; $env:CI = '1'
Remove-Item Env:HOME, Env:GITHUB_TOKEN -ErrorAction SilentlyContinue
$local = Join-Path $env:USERPROFILE 'AppData\Local'
Write-Output "AppData\Local there: $(Test-Path -LiteralPath $local); LocalApplicationData: '$env:LOCALAPPDATA'"
if (-not $env:LOCALAPPDATA) { # a first sign-in at the screen makes it; this start may not have
    [IO.Directory]::CreateDirectory("$local\Temp") | Out-Null
    $env:LOCALAPPDATA = $local; $env:TEMP = $env:TMP = "$local\Temp"
    Write-Output "LocalApplicationData now: '$([Environment]::GetFolderPath('LocalApplicationData'))'"
}
function Need([bool]$c, [string]$m) { if ($c) { Write-Output "OK    $m" } else { Write-Output "FAILED: $m"; exit 1 } }
Write-Output "user $([Security.Principal.WindowsIdentity]::GetCurrent().Name), profile $env:USERPROFILE"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Need (-not $admin) 'not an administrator'
try { irm https://kryptcode.com/install.ps1 | iex } catch { Write-Output "FAILED: $_ $($_.ScriptStackTrace)"; exit 1 }
$exe = "$env:LOCALAPPDATA\Programs\kryptcode\kryptcode.exe"
Need (Test-Path -LiteralPath $exe) 'installed without administrator rights'
Need ([Environment]::GetEnvironmentVariable('Path', 'User') -like '*Programs\kryptcode*') 'on the user PATH'
$ErrorActionPreference = 'Continue' # 5.1 turns stderr of programs into errors
& $exe init; Need ($LASTEXITCODE -eq 0) 'init'
$env:GITHUB_TOKEN = 'made-up-value-0123456789'
& $exe check | Out-Null; Need ($LASTEXITCODE -eq 0) 'check'
$run = Start-Process $exe run -PassThru -WindowStyle Hidden -RedirectStandardError "$env:TEMP\run.txt"; Start-Sleep 4
Need (-not $run.HasExited) 'run'
& $exe doctor --agent codex; Need ($LASTEXITCODE -eq 0) 'doctor'
$out = & $exe exec --agent codex -- cmd /c 'echo %GITHUB_TOKEN% %HTTPS_PROXY%'
Need ("$out" -like 'kcp_github http://codex:*') 'exec'
$code = & $exe exec --agent codex -- curl.exe -s -o NUL -w '%{http_code}' https://api.github.com/zen
Need ("$code" -match '^(200|401|403)$') "curl.exe goes through it to a real host ($code)"
$code = & $exe exec --agent codex -- curl.exe -s -o NUL -w '%{http_connect}' https://example.org/
Need ("$code" -eq '403') "a host that no rule allows is refused ($code)"
& $exe refusals --agent codex; Need ($LASTEXITCODE -eq 0) 'refusals'
& $exe why --agent codex https://example.org/; & $exe status | Out-Null
$acl = (Get-Acl -LiteralPath "$env:USERPROFILE\.kryptcode\ca-key.pem").Access | ForEach-Object { "$($_.IdentityReference)" }
Write-Output "      who can read the CA key: $($acl -join ', ')"
Need (-not ($acl -match 'Users$|Everyone|Authenticated')) 'other ordinary accounts cannot read the CA key'
Stop-Process $run.Id; Start-Sleep 1
irm https://kryptcode.com/install.ps1 | iex
Remove-Item -Recurse -Force "$env:USERPROFILE\.kryptcode"; Remove-Item -Recurse -Force "$env:LOCALAPPDATA\Programs\kryptcode"
Need (-not (Test-Path -LiteralPath $exe)) 'uninstalled'
Write-Output 'ALL OK'
exit 0
