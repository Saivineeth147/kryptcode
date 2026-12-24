# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
#
# Installs kryptcode.exe from its release on Windows (PowerShell 5.1 or newer).
#
#   irm https://kryptcode.com/install.ps1 | iex
#   & ([scriptblock]::Create((irm https://kryptcode.com/install.ps1))) -Version v0.5.1 -Dir C:\tools
#
# It downloads the release zip for this CPU, checks it against the release's
# checksums.txt (and the Sigstore signature of checksums.txt when cosign is
# installed), puts kryptcode.exe in -Dir, and adds that folder to your user
# PATH. It needs no administrator rights. In a terminal it then asks whether to
# run "kryptcode init".
#
# Keep this file plain ASCII: PowerShell 5.1 misreads anything else from a pipe.
param(
    [string]$Version,   # release to install (default: the latest)
    [string]$Dir,       # default: %LOCALAPPDATA%\Programs\kryptcode
    [switch]$NoPath,    # do not touch PATH
    [switch]$NoInit,    # do not offer to run "kryptcode init"
    [switch]$NoCosign,  # check the SHA-256 only, also when cosign is installed
    [switch]$DryRun,    # show what would happen, change nothing
    [switch]$Help
)

# Everything runs inside this block, so a download that is cut off half way does
# not parse and does nothing. It throws and never calls exit, which would close
# the window of someone who used iex.
& {
    param($Version, $Dir, $NoPath, $NoInit, $NoCosign, $DryRun, $Help)

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue' # the progress bar makes 5.1 downloads crawl
    $repo = 'Saivineeth147/kryptcode'
    $page = 'https://kryptcode.com/docs/install'

    function Fail([string]$Message) { throw "kryptcode install: $Message" }
    function EnvOr([string]$Value, [string]$Name, [string]$Default) {
        if ($Value) { return $Value }
        $fromEnv = [Environment]::GetEnvironmentVariable($Name)
        if ($fromEnv) { return $fromEnv }
        return $Default
    }

    if ($Help) {
        Write-Host @'
Usage: & ([scriptblock]::Create((irm https://kryptcode.com/install.ps1))) [-Version vX.Y.Z] [-Dir DIR] [-NoPath] [-NoInit] [-NoCosign] [-DryRun]

  -Version   release to install (default: the latest)
  -Dir       where to put kryptcode.exe (default: %LOCALAPPDATA%\Programs\kryptcode)
  -NoPath    do not add that folder to your user PATH
  -NoInit    do not offer to run "kryptcode init" afterwards
  -NoCosign  check the SHA-256 only, also when cosign is installed
  -DryRun    show what would be downloaded and where it would go, change nothing

The same as environment variables: KRYPTCODE_VERSION, KRYPTCODE_INSTALL_DIR,
KRYPTCODE_NO_PATH=1, KRYPTCODE_NO_INIT=1, KRYPTCODE_NO_COSIGN=1.
'@
        return
    }

    # $IsWindows does not exist in Windows PowerShell 5.1.
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
        Fail 'this script is for Windows. On macOS and Linux run: curl -fsSL https://kryptcode.com/install.sh | sh'
    }
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Fail "PowerShell is restricted on this computer, so the installer cannot run. Download the zip by hand: $page"
    }

    $Version = EnvOr $Version 'KRYPTCODE_VERSION' 'latest'
    if ($Version -match '^[0-9]') { $Version = "v$Version" }
    if ($Version -ne 'latest' -and $Version -notmatch '^v[0-9][A-Za-z0-9.+-]*$') { Fail "version must look like v1.2.3, got: $Version" }
    if ((EnvOr '' 'KRYPTCODE_NO_PATH' '0') -ne '0') { $NoPath = $true }
    if ((EnvOr '' 'KRYPTCODE_NO_INIT' '0') -ne '0') { $NoInit = $true }
    if ((EnvOr '' 'KRYPTCODE_NO_COSIGN' '0') -ne '0') { $NoCosign = $true }
    # For tests: where releases are served from, in GitHub's layout. Plain http
    # only from this computer.
    $base = EnvOr '' 'KRYPTCODE_DOWNLOAD_BASE' "https://github.com/$repo/releases"
    if ($base -notmatch '^(https://|http://(127\.0\.0\.1|localhost):)[A-Za-z0-9.:/_-]+$') { Fail "KRYPTCODE_DOWNLOAD_BASE must be a plain https:// address, got: $base" }

    $Dir = EnvOr $Dir 'KRYPTCODE_INSTALL_DIR' ''
    if (-not $Dir) {
        $local = [Environment]::GetFolderPath('LocalApplicationData')
        if (-not $local) { Fail 'cannot find your LocalAppData folder; choose a folder with -Dir' }
        $Dir = Join-Path $local 'Programs\kryptcode'
    }
    if ($Dir -match '[;"]') { Fail "the folder name cannot contain ; or a quote: $Dir" }
    # Also turns ~\bin and relative folders into full paths.
    $Dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Dir)
    if ($Dir.Length -gt 3) { $Dir = $Dir.TrimEnd('\') }
    $bin = Join-Path $Dir 'kryptcode.exe'

    # The machine's own setting names the real CPU, also when this PowerShell is
    # a 32-bit or an emulated one. The process variables are the fallback.
    $cpu = $null
    try { $cpu = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE } catch { $cpu = $null }
    if (-not $cpu) { $cpu = $env:PROCESSOR_ARCHITEW6432 }
    if (-not $cpu) { $cpu = $env:PROCESSOR_ARCHITECTURE }
    switch ($cpu) {
        'AMD64' { $arch = 'amd64' }
        'ARM64' { $arch = 'arm64' }
        default { Fail "no release for CPU $cpu; kryptcode needs 64-bit Windows (x64 or Arm64)" }
    }

    # Older Windows 10 builds do not offer TLS 1.2 by default.
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    function Fetch([string]$Url, [string]$File) {
        for ($try = 1; ; $try++) {
            try { Invoke-WebRequest -Uri $Url -OutFile $File -UseBasicParsing; return }
            catch {
                $why = $_.Exception.Message
                $status = 0
                if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
                if ($try -ge 3 -or ($status -ge 400 -and $status -lt 500)) { Fail "download failed: $Url ($why)" }
                Start-Sleep -Seconds $try
            }
        }
    }
    # Runs a program quietly and says whether it succeeded. 5.1 turns what a
    # program writes to stderr into errors, so they must not stop the script here.
    function Quietly([string]$Exe, [string[]]$Arguments) {
        $ErrorActionPreference = 'Continue'
        try { $all = @(& $Exe @Arguments 2>&1); $code = $LASTEXITCODE } catch { $all = @($_); $code = 1 }
        $out = @($all | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] })
        # 5.1 shows an empty line on stderr as the name of its exception type.
        $said = @($all | ForEach-Object { "$_" } | Where-Object { $_ -and $_ -ne 'System.Management.Automation.RemoteException' })
        return New-Object PSObject -Property @{ Ok = ($code -eq 0); Out = "$out".Trim(); Said = $said }
    }

    if ($Version -eq 'latest') {
        # The latest-release page redirects to .../tag/vX.Y.Z.
        $final = ''
        try {
            $answer = Invoke-WebRequest -Uri "$base/latest" -Method Head -UseBasicParsing
            $response = $answer.BaseResponse
            if ($response.PSObject.Properties['ResponseUri']) { $final = $response.ResponseUri.AbsoluteUri }
            else { $final = $response.RequestMessage.RequestUri.AbsoluteUri }
        } catch { Fail "could not find the latest release; check your connection, or pick one with -Version ($($_.Exception.Message))" }
        $Version = $final.Split('/')[-1]
        if ($Version -notmatch '^v[0-9][A-Za-z0-9.+-]*$') { Fail "could not find the latest release (got $final)" }
    }
    $archive = "kryptcode_$($Version.Substring(1))_windows_$arch.zip"
    $dl = "$base/download/$Version"

    if ($DryRun) {
        Write-Host "would download $dl/$archive"
        Write-Host "would check it against $dl/checksums.txt"
        Write-Host "would install $bin"
        if (-not $NoPath) { Write-Host "would add $Dir to your user PATH if it is missing" }
        return
    }

    $id = [Guid]::NewGuid().ToString('N')
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "kryptcode-$id"
    $new = Join-Path $Dir "kryptcode-$id.new.exe"
    try {
        New-Item -ItemType Directory -Path $tmp | Out-Null
        Write-Host "Downloading kryptcode $Version for windows/$arch"
        $zip = Join-Path $tmp $archive
        $sums = Join-Path $tmp 'checksums.txt'
        Fetch "$dl/$archive" $zip
        Fetch "$dl/checksums.txt" $sums

        $cosign = Get-Command cosign -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($NoCosign) {
            Write-Host 'Not checking the release signature, as asked: checking the SHA-256 only'
        } elseif ($cosign) {
            Fetch "$dl/checksums.txt.pem" "$sums.pem"
            Fetch "$dl/checksums.txt.sig" "$sums.sig"
            $check = Quietly $cosign.Path @(
                'verify-blob', '--certificate', "$sums.pem", '--signature', "$sums.sig",
                '--certificate-identity-regexp', "^https://github.com/$repo/\.github/workflows/release\.yml@refs/tags/v",
                '--certificate-oidc-issuer', 'https://token.actions.githubusercontent.com', $sums)
            if (-not $check.Ok) {
                $check.Said | ForEach-Object { Write-Host $_ }
                # A check that could not be made is not a bad signature. cosign also
                # warns about the network before other errors, so warnings don't count.
                if (@($check.Said | Where-Object { $_ -cnotmatch '^WARNING' -and $_ -cmatch '(Get|Post) "https://|unknown flag' }).Count -gt 0) {
                    Fail 'cosign could not check the signature on checksums.txt (its message is above), so nothing was installed. It needs to reach sigstore.dev. To install with the SHA-256 check alone, set $env:KRYPTCODE_NO_COSIGN = 1 and run this again'
                }
                Fail "the signature on checksums.txt does not verify (cosign's message is above); not installing"
            }
            Write-Host 'Signature on checksums.txt verified with cosign'
        } else {
            Write-Host 'cosign not found: checking the SHA-256 only (install cosign to also check the release signature)'
        }

        $want = ''
        foreach ($line in [IO.File]::ReadAllLines($sums)) {
            $parts = $line.Trim() -split '\s+'
            if ($parts.Count -eq 2 -and $parts[1] -ceq $archive) { $want = $parts[0]; break }
        }
        if (-not $want) { Fail "$archive is not listed in checksums.txt" }
        # .NET and not Get-FileHash or Expand-Archive: those fail to load when
        # 5.1 is started from PowerShell 7.
        $sha = [Security.Cryptography.SHA256]::Create()
        $stream = [IO.File]::OpenRead($zip)
        try { $got = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') } finally { $stream.Dispose(); $sha.Dispose() }
        if ($got -ne $want) { Fail "checksum mismatch for $archive; not installing" }
        Write-Host 'SHA-256 matches checksums.txt'

        if (Test-Path -LiteralPath $bin -PathType Container) { Fail "$bin is a folder; move it, or choose another place with -Dir" }
        try { [IO.Directory]::CreateDirectory($Dir) | Out-Null } catch { Fail "cannot create $Dir; choose another with -Dir ($($_.Exception.Message))" }
        # Copies that were running during an earlier update.
        Get-ChildItem -LiteralPath $Dir -Filter 'kryptcode-*.old.exe' -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue

        Add-Type -AssemblyName System.IO.Compression
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $opened = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $entry = $opened.GetEntry('kryptcode.exe')
            if (-not $entry) { Fail 'the archive has no kryptcode.exe' }
            try { [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $new) } catch { Fail "cannot write to $Dir; choose another with -Dir ($($_.Exception.Message))" }
        } finally { $opened.Dispose() }

        # Try the new binary before it replaces anything.
        $ran = Quietly $new @('version')
        if (-not $ran.Ok) { Fail 'the downloaded kryptcode.exe does not run on this computer (an antivirus or a company policy may block it); nothing was changed' }
        $before = ''
        if (Test-Path -LiteralPath $bin) { $before = (Quietly $bin @('version')).Out }

        # Windows does not let a running program be overwritten, but it can be
        # renamed. Antivirus may hold a new file for a moment, so try again.
        $old = Join-Path $Dir "kryptcode-$id.old.exe"
        for ($try = 1; ; $try++) {
            try {
                if (Test-Path -LiteralPath $bin) { [IO.File]::Move($bin, $old) }
                [IO.File]::Move($new, $bin)
                break
            } catch {
                $why = $_.Exception.Message
                if ((Test-Path -LiteralPath $old) -and -not (Test-Path -LiteralPath $bin)) { [IO.File]::Move($old, $bin) }
                if ($try -ge 5) { Fail "cannot replace $bin ($why)" }
                Start-Sleep -Milliseconds 400
            }
        }
        Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        $wasRunning = Test-Path -LiteralPath $old
    } finally {
        Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($before -and $before -ne $ran.Out) { Write-Host "Replaced $before with $($ran.Out -replace '^kryptcode ', '') in $bin" }
    else { Write-Host "Installed $($ran.Out) to $bin" }

    function SameDir([string]$A, [string]$B) {
        $A = [Environment]::ExpandEnvironmentVariables($A.Trim().Trim('"')).TrimEnd('\')
        return $A -eq $B.TrimEnd('\')
    }
    $pathNote = ''
    $listed = @("$env:Path".Split(';') | Where-Object { $_ -and (SameDir $_ $Dir) }).Count -gt 0
    if (-not $NoPath) {
        # Read and write the registry value itself: SetEnvironmentVariable would
        # replace entries such as %USERPROFILE%\bin with today's value.
        $key = $null
        try {
            $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
            $current = $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($null -ne $current) { $kind = $key.GetValueKind('Path') }
            if ($null -ne $current -and $current -isnot [string]) { throw 'the Path value has an unexpected type' }
            $entries = @("$current".Split(';') | Where-Object { $_ })
            if (@($entries | Where-Object { SameDir $_ $Dir }).Count -eq 0) {
                $key.SetValue('Path', ((@($entries) + $Dir) -join ';'), $kind)
                # Setting and removing a variable tells running programs, such as
                # Explorer, to read the new PATH.
                $probe = "KRYPTCODE_$id"
                [Environment]::SetEnvironmentVariable($probe, '1', 'User')
                [Environment]::SetEnvironmentVariable($probe, [NullString]::Value, 'User')
                $pathNote = "Added $Dir to your user PATH. Terminals that are already open need a restart to see it."
            }
        } catch {
            $pathNote = "Could not add $Dir to your PATH ($($_.Exception.Message)). Add it in Settings, under `"Edit environment variables for your account`"."
        } finally { if ($key) { $key.Dispose() } }
        if (-not $listed) { $env:Path = "$env:Path".TrimEnd(';') + ";$Dir"; $listed = $true }
    } elseif (-not $listed) {
        $pathNote = "$Dir is not on your PATH, and -NoPath left it that way."
    }
    if ($pathNote) { Write-Host $pathNote }
    if ($wasRunning) { Write-Host 'The old version is still running.' }
    Write-Host ''

    $cmd = 'kryptcode'
    if (-not $listed) { $cmd = "& `"$bin`"" }
    $config = $env:KRYPTCODE_CONFIG
    if (-not $config) { $config = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.kryptcode\kryptcode.yaml' }
    $failed = $false
    if (Test-Path -LiteralPath $config) {
        Write-Host 'Your setup is unchanged. If kryptcode is running, restart it to use this version.'
    } else {
        $answer = 'n'
        if (-not $NoInit -and -not $env:CI -and [Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
            # Read-Host throws when PowerShell runs with -NonInteractive.
            try { $answer = Read-Host "Set it up now? This runs `"kryptcode init`", which creates $(Split-Path $config) [Y/n]" } catch { $answer = 'n' }
        }
        if ("$answer".Trim() -match '^(y.*)?$') {
            Write-Host ''
            & $bin init
            $failed = $LASTEXITCODE -ne 0
        } else { Write-Host "Next: $cmd init" }
    }

    $first = Get-Command kryptcode -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($listed -and $first -and $first.Path -ne $bin) {
        Write-Host ''
        Write-Host "Another copy comes first on your PATH: $($first.Path). Remove it, or `"kryptcode`" keeps running that one."
    }
    Write-Host ''
    Write-Host 'Quick start: https://kryptcode.com/docs/quickstart'
    if ($failed) { Fail 'kryptcode is installed, but "kryptcode init" failed; see the message above' }
} $Version $Dir $NoPath $NoInit $NoCosign $DryRun $Help
