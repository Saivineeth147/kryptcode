# An ordinary account (no administrator) whose name has a space and letters outside ASCII:
# its profile folder is C:\Users\Zoë Müller. Everything below runs as that user.
$ErrorActionPreference = 'Stop'
$name = "Zo$([char]0xEB) M$([char]0xFC)ller"
$pw = ConvertTo-SecureString ('Aa1!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
New-LocalUser $name -Password $pw | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
$share = 'C:\share'; mkdir $share | Out-Null
icacls $share /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
Copy-Item "$PSScriptRoot\account-steps.ps1" $share
$cred = [pscredential]::new($name, $pw)
$p = Start-Process powershell.exe -Credential $cred -LoadUserProfile -UseNewEnvironment -WorkingDirectory $share -PassThru -ArgumentList @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "& $share\account-steps.ps1 *> $share\out.txt; exit `$LASTEXITCODE")
if (-not $p.WaitForExit(480000)) { Write-Host "still running after 8 minutes" }
Get-Content "$share\out.txt"
if (-not (Select-String -Path "$share\out.txt" -Pattern '^ALL OK' -Quiet)) { throw "failed ($($p.ExitCode))" }
