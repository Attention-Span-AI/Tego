# SPDX-License-Identifier: Apache-2.0
# Requires Windows PowerShell 5.1 or PowerShell 7. No module installation.
& {
param([switch]$Yes, [switch]$Uninstall, [switch]$DisableWslg, [switch]$LoadOnly, [int]$LauncherPid = 0)
$ErrorActionPreference = 'Stop'
$TegoRepository = 'Attention-Span-AI/Tego'

function Stop-TegoInstall([int]$Code, [string]$Message) {
    Write-Host "  X $Message"
    $exception = New-Object System.Exception($Message)
    $exception.Data['TegoExitCode'] = $Code
    throw $exception
}
function Test-TegoInteractive { return !([Console]::IsInputRedirected -or ![Environment]::UserInteractive) }
function Confirm-TegoStep([string]$Question, [string]$Command, [bool]$DefaultNo = $false, [bool]$Explicit = $false) {
    if ($TegoYes -and !$Explicit) {
        if ($DefaultNo) { Write-Host '  Skipped (optional). Nothing was changed.'; return $false }
        Write-Host "    $Question yes"
        return $true
    }
    if (!(Test-TegoInteractive)) {
        if ($DefaultNo) { Write-Host '  Skipped. Nothing was changed.' }
        else { Write-Host "  To finish, $Command" }
        return $false
    }
    $hint = '[Y/n]'
    if ($DefaultNo) { $hint = '[y/N]' }
    # Anything that is not clearly yes or no is asked again (up to three times), so "ja" or a typo is never taken for an answer.
    for ($ask = 0; $ask -lt 3; $ask++) {
        $answer = (Read-Host "    $Question $hint").Trim()
        if ($answer -eq '') { return !$DefaultNo }
        if ($answer -match '^[yY](es)?$') { return $true }
        if ($answer -match '^[nN]o?$') { return $false }
        Write-Host '  Please type y for yes or n for no (English letters).'
    }
    return $false
}

# Get-TegoPlatform reads the machine from the registry and WMI, never from the words of a command. The native
# architecture comes from the registry so an x64 PowerShell on an ARM64 PC (emulated) still gets the ARM64 launcher.
# Unknown virtualization is not "off": when WMI cannot say, wsl.exe is left to report it.
function Get-TegoPlatform {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { Stop-TegoInstall 3 'This installer needs Windows. Next: use install.sh on Linux.' }
    $native = ''
    try { $native = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { $native = '' }
    $virtualization = $true
    try {
        $system = Get-CimInstance Win32_ComputerSystem
        $cpu = @(Get-CimInstance Win32_Processor)[0]
        $firmware = $cpu.VirtualizationFirmwareEnabled
        $virtualization = [bool]($system.HypervisorPresent -or $firmware -eq $true -or $null -eq $firmware)
        if (!$native) { if ($cpu.Architecture -eq 12) { $native = 'ARM64' } elseif ($cpu.Architecture -eq 9) { $native = 'AMD64' } }
    } catch { $virtualization = $true }
    $arch = 'unsupported'
    if ($native -eq 'ARM64') { $arch = 'ARM64' } elseif ($native -eq 'AMD64') { $arch = 'AMD64' }
    $sMode = $false
    try { $sMode = ((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name SkuPolicyRequired -ErrorAction Stop).SkuPolicyRequired -eq 1) } catch { $sMode = $false }
    return @{ Build = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber; Arch = $arch; Virtualization = $virtualization; SMode = $sMode }
}
# A company policy can put PowerShell in Constrained Language Mode, where this installer's .NET calls are refused.
function Get-TegoLanguageMode { return [string]$ExecutionContext.SessionState.LanguageMode }
function Test-TegoElevated {
    try { return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { return $false }
}
# Get-TegoFreeSpace says how many bytes are free where Path is; -1 when it cannot be told (a network share): never a refusal.
function Get-TegoFreeSpace([string]$Path) {
    try { return [long](New-Object IO.DriveInfo([IO.Path]::GetPathRoot($Path))).AvailableFreeSpace } catch { return -1 }
}
# ConvertTo-TegoArgument quotes one argument for a Windows command line (the CommandLineToArgvW rules), so a path with
# spaces or non-ASCII letters (a profile such as C:\Users\Jörg Müller) reaches wsl.exe as one argument.
function ConvertTo-TegoArgument([string]$Value) {
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $text = $Value -replace '(\\*)"', '$1$1\"'
    $text = $text -replace '(\\+)$', '$1$1'
    return '"' + $text + '"'
}
# Convert-TegoWslBytes decodes what wsl.exe wrote. Current WSL writes UTF-8 when WSL_UTF8=1 is set; older and inbox WSL
# writes UTF-16LE whatever is set. UTF-8 text holds no NUL byte, so a NUL (or a UTF-16 byte order mark) means UTF-16LE.
# It never looks at words: the text is for the person, and only exit codes and registry values decide anything.
function Convert-TegoWslBytes([byte[]]$Bytes) {
    if (!$Bytes -or $Bytes.Length -eq 0) { return '' }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { $text = [Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2) }
    elseif ($Bytes -contains 0) { $text = [Text.Encoding]::Unicode.GetString($Bytes) }
    else { $text = (New-Object System.Text.UTF8Encoding($false)).GetString($Bytes) }
    return (($text -replace "`0", '') -replace [string][char]0xFEFF, '')
}
function Invoke-TegoWsl([string[]]$Arguments, [string]$InputText) {
    # All native argv are fixed words, base64 or a folder path, never caller shell text. The output is read as bytes and
    # decoded by Convert-TegoWslBytes, so a non-English Windows shows its own words correctly.
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = Join-Path $env:SystemRoot 'System32/wsl.exe'
    $info.Arguments = (@($Arguments | ForEach-Object { ConvertTo-TegoArgument $_ }) -join ' ')
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.EnvironmentVariables['WSL_UTF8'] = '1'
    $out = New-Object IO.MemoryStream
    $err = New-Object IO.MemoryStream
    try {
        $process = [System.Diagnostics.Process]::Start($info)
        try {
            $outTask = $process.StandardOutput.BaseStream.CopyToAsync($out)
            $errTask = $process.StandardError.BaseStream.CopyToAsync($err)
            if ($PSBoundParameters.ContainsKey('InputText') -and $InputText) {
                $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($InputText)
                try { $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length); $process.StandardInput.BaseStream.Flush() } catch [IO.IOException] { }
            }
            try { $process.StandardInput.Close() } catch [IO.IOException] { }
            $process.WaitForExit()
            $outTask.Wait()
            $errTask.Wait()
            $nativeCode = $process.ExitCode
        } finally { $process.Dispose() }
    } catch {
        return @{ Code = 1; Text = "wsl.exe could not be started: $_" }
    }
    $text = (Convert-TegoWslBytes $out.ToArray()) + (Convert-TegoWslBytes $err.ToArray())
    return @{ Code = $nativeCode; Text = $text }
}
# Get-TegoWslVersion reads the number on the first line of wsl --version: digits and dots, the same in every language.
function Get-TegoWslVersion {
    if (!(Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32/wsl.exe'))) { return $null }
    $result = Invoke-TegoWsl @('--version')
    $first = @($result.Text -split '\r?\n' | Where-Object { $_.Trim() })[0]
    if ($result.Code -eq 0 -and $first -match '([0-9]+\.[0-9]+\.[0-9]+)') { return [version]$Matches[1] }
    return $null
}
# Get-TegoWslFault names what a failed wsl.exe output points at, from the hexadecimal error identifiers it prints (they are
# the same in every language; its sentences are not read). 'feature': a Windows feature WSL needs is off (the virtual
# machine could not start); 'update': the WSL package is out of date. It only chooses what to offer, never whether it worked.
function Get-TegoWslFault([string]$Text) {
    if ($Text -match '(?i)0x80370102|0x80370114|0x8007019e') { return 'feature' }
    if ($Text -match '(?i)0x800701bc') { return 'update' }
    return ''
}
# Test-TegoElevationRefused: Windows' administrator prompt was cancelled, or the account has no administrator rights to
# type a password for. Win32 error 1223 (ERROR_CANCELLED), found by type and number, not by the words of the error.
function Test-TegoElevationRefused($Exception) {
    for ($x = $Exception; $x; $x = $x.InnerException) {
        if ($x -is [ComponentModel.Win32Exception] -and $x.NativeErrorCode -eq 1223) { return $true }
    }
    return $false
}
# The one pattern for a release name: v, three numbers, and an optional pre-release part of letters, digits, dots and hyphens that
# does not begin with a hyphen. No build metadata (+): no release has one. TEGO_VERSION and every tag read from the network
# pass through it before they reach a URL, a file name or the line printed for after a restart. A leading v is optional on input.
function Test-TegoVersionName([string]$Name) {
    return [bool]($Name -cmatch '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$')
}
# Get-TegoElevatedScript is the fixed text the administrator PowerShell runs, from -EncodedCommand. The only parts that vary
# are the wsl.exe arguments, and they must be from a fixed list: they are embedded as literals. Kept short on purpose: ShellExecute,
# which Start-Process -Verb RunAs goes through, is safest below about 2,000 characters of arguments (CreateProcess allows 32,767;
# cmd.exe 8,191); the encoded text is about 1,600. Exit codes: 0 done; 10 done, a restart is needed; 20 the WSL step failed
# (also after the --web-download try); 21 the helper itself failed.
function Get-TegoElevatedScript([string[]]$Arguments) {
    foreach ($a in $Arguments) { if ($a -cnotin @('--install','--no-distribution','--update')) { throw "unexpected wsl argument: $a" } }
    $list = '@(' + (($Arguments | ForEach-Object { "'$_'" }) -join ',') + ')'
    $text = @'
$ErrorActionPreference='Stop'
try{
$w=Join-Path $env:SystemRoot 'System32\wsl.exe'
$a=@ARGS@
$p=Start-Process $w $a -Wait -PassThru
if($p.ExitCode -notin 0,3010,1641){$p=Start-Process $w ($a+'--web-download') -Wait -PassThru}
$c=$p.ExitCode
if($c -notin 0,3010,1641){Write-Host 'The WSL step failed.';Start-Sleep 6;exit 20}
$f=Get-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform
if((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or $f.State -eq 'EnablePending' -or $c -in 3010,1641){exit 10}
exit 0
}catch{Write-Host 'The WSL step could not run.';Start-Sleep 6;exit 21}
'@
    return $text.Replace('@ARGS@', $list)
}
function Get-TegoElevatedOutcome($Code) {
    switch ($Code) {
        0  { return @{ Ok = $true; Restart = $false; Message = '' } }
        10 { return @{ Ok = $true; Restart = $true; Message = '' } }
        20 { return @{ Ok = $false; Restart = $false; Message = 'WSL could not be enabled: its install step failed, also from its GitHub release.' } }
        21 { return @{ Ok = $false; Restart = $false; Message = 'Windows could not run the administrator step.' } }
        default { return @{ Ok = $false; Restart = $false; Message = 'Windows did not return an answer from the administrator step.' } }
    }
}
function Update-TegoWsl([bool]$Installed, [string]$Reason = '') {
    $arguments = @('--install', '--no-distribution')
    if ($Installed) { $arguments = @('--update') }
    $line = 'wsl.exe ' + ($arguments -join ' ')
    if ($Reason) { Write-Host "  $Reason" } else { Write-Host '  Tego needs WSL, the Windows feature that runs Linux. It is missing or needs an update.' }
    Write-Host '  Next Windows will ask for administrator permission. Choose Yes to enable this feature.'
    Write-Host '  A separate window will show the work and then close. Your other Linux installations are kept.'
    if (!(Confirm-TegoStep 'Install or update it now?' "right-click Start, choose Terminal (Admin), and run: $line")) {
        Write-Host '  Nothing was changed. Run the installer again when you are ready.'
        return $false
    }
    try {
        # A real elevated console is necessary for the in-box WSL bootstrap. The helper travels in the command line
        # itself and the answer is the exit code.
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes((Get-TegoElevatedScript $arguments)))
        $hostPS = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
        $elevated = Start-Process -FilePath $hostPS -ArgumentList @('-NoLogo','-NoProfile','-EncodedCommand',$encoded) -Verb RunAs -Wait -PassThru
        $outcome = Get-TegoElevatedOutcome $elevated.ExitCode
        if (!$outcome.Ok) { Stop-TegoInstall 2 "$($outcome.Message) Next: right-click Start, choose Terminal (Admin), and run: $line. If that fails too, your organisation may block WSL or the Microsoft Store: ask whoever manages this PC." }
        $result = @{ Restart = $outcome.Restart }
        if ($result.Restart) {
            Write-Host '  Windows must restart now. Save your work and restart.'
            Write-Host '  After restarting, open PowerShell from Start and paste this line again:'
            $again = "irm https://github.com/$TegoRepository/releases/latest/download/install.ps1 | iex"
            # A chosen version does not survive the restart (an environment variable set in this window is gone), so the line
            # carries it and fetches that version's own installer. Get-TegoRelease has not run yet: a value it would refuse
            # is not built into a URL here, and the person gets the plain line and that refusal after the restart.
            if (Test-TegoVersionName $env:TEGO_VERSION) {
                $settings = @()
                foreach ($name in @('TEGO_BASE_URL','TEGO_VERSION','TEGO_TEST_HTTP','TEGO_CHECKSUMS_SHA256','TEGO_YES')) {
                    $value = [Environment]::GetEnvironmentVariable($name)
                    if ($value) { $settings += ('$env:' + $name + "='" + $value.Replace("'", "''") + "'") }
                }
                $base = "https://github.com/$TegoRepository/releases/download"
                if ($env:TEGO_BASE_URL) { $base = $env:TEGO_BASE_URL.TrimEnd('/') }
                $tag = $env:TEGO_VERSION
                if (!$tag.StartsWith('v')) { $tag = 'v' + $tag }
                $url = $base + '/' + $tag + '/install.ps1'
                $again = ($settings -join '; ') + "; irm '" + $url.Replace("'", "''") + "' | iex"
            }
            Write-Host ('    ' + $again)
            return $false
        }
        return $true
    } catch {
        if ($_.Exception.Data.Contains('TegoExitCode')) { throw }
        if (Test-TegoElevationRefused $_.Exception) { Stop-TegoInstall 2 "Windows did not give administrator permission (the prompt was cancelled, or this account is not an administrator). Nothing was changed. Next: run the installer again and choose Yes, or ask an administrator to run $line in Terminal (Admin); then restart if Windows asks and paste the installer line again." }
        Stop-TegoInstall 2 "Windows could not enable WSL: $_. Next: right-click Start, choose Terminal (Admin), and run: $line. If that fails too, your organisation may block WSL or the Microsoft Store: ask whoever manages this PC."
    }
}

# Enable-TegoTls12 lets Windows PowerShell 5.1 on an older system speak TLS 1.2 (GitHub accepts nothing older). It returns the
# earlier setting, which Invoke-TegoInstall puts back, so the session is left as it was. PowerShell 7 needs nothing.
function Enable-TegoTls12([bool]$Desktop = ($PSVersionTable.PSEdition -ne 'Core')) {
    if (!$Desktop) { return $null }
    $before = [Net.ServicePointManager]::SecurityProtocol
    if (($before -band [Net.SecurityProtocolType]::Tls12) -eq 0) { [Net.ServicePointManager]::SecurityProtocol = $before -bor [Net.SecurityProtocolType]::Tls12 }
    return $before
}
# Get-TegoWebOptions gives Invoke-WebRequest the proxy this person's network needs. An HTTPS_PROXY (or HTTP_PROXY) in the
# environment wins, minus NO_PROXY; Windows PowerShell 5.1 does not read it itself. Otherwise Windows' own proxy setting is
# used. Only that Windows proxy gets the signed-in user's credentials, as a browser sends them; a proxy named in the environment never does.
function Get-TegoWebOptions([string]$Url, [bool]$Desktop = ($PSVersionTable.PSEdition -ne 'Core')) {
    $uri = [Uri]$Url
    $names = @('HTTPS_PROXY','https_proxy')
    if ($uri.Scheme -eq 'http') { $names = @('HTTP_PROXY','http_proxy') }
    $proxy = ''
    foreach ($name in $names) { $value = [Environment]::GetEnvironmentVariable($name); if ($value -and !$proxy) { $proxy = $value.Trim() } }
    if ($proxy) {
        $skip = [Environment]::GetEnvironmentVariable('NO_PROXY'); if (!$skip) { $skip = [Environment]::GetEnvironmentVariable('no_proxy') }
        foreach ($entry in @($skip -split ',' | ForEach-Object { $_.Trim().TrimStart('.').ToLowerInvariant() } | Where-Object { $_ })) {
            if ($entry -eq '*' -or $uri.Host -eq $entry -or $uri.Host.EndsWith('.' + $entry)) { return @{} }
        }
        if ($proxy -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') { $proxy = 'http://' + $proxy }
        return @{ Proxy = $proxy }
    }
    if ($Desktop) {
        try {
            $system = [Net.WebRequest]::GetSystemWebProxy()
            if (!$system.IsBypassed($uri)) {
                $found = $system.GetProxy($uri)
                if ($found -and $found.AbsoluteUri -ne $uri.AbsoluteUri) { return @{ Proxy = $found.AbsoluteUri; ProxyUseDefaultCredentials = $true } }
            }
        } catch { }
    }
    return @{}
}
# Get-TegoDownloadHint turns a failed download into the next thing to do, from the status code and the exception TYPES
# (never the words, which are in the person's language).
function Test-TegoTrustFailure($ErrorRecord) {
    for ($x = $ErrorRecord.Exception; $x; $x = $x.InnerException) {
        if ($x -is [System.Security.Authentication.AuthenticationException]) { return $true }
        if ($x -is [Net.WebException] -and $x.Status -in @([Net.WebExceptionStatus]::TrustFailure, [Net.WebExceptionStatus]::SecureChannelFailure)) { return $true }
    }
    return $false
}
function Get-TegoDownloadHint($ErrorRecord, [string]$Url, [int]$Status) {
    $unreachable = $false
    for ($x = $ErrorRecord.Exception; $x; $x = $x.InnerException) {
        if ($x -is [Net.WebException] -and $x.Status -in @([Net.WebExceptionStatus]::NameResolutionFailure, [Net.WebExceptionStatus]::ConnectFailure, [Net.WebExceptionStatus]::Timeout, [Net.WebExceptionStatus]::ProxyNameResolutionFailure)) { $unreachable = $true }
    }
    if (Test-TegoTrustFailure $ErrorRecord) { return 'Next: your network or a security program is replacing secure connections, so this computer does not trust the site. Ask whoever manages the network to allow github.com, or use another network.' }
    if ($Status -eq 407) {
        if ($env:HTTPS_PROXY -or $env:https_proxy -or $env:HTTP_PROXY -or $env:http_proxy) { return 'Next: the proxy named in HTTPS_PROXY wants a sign-in. Your Windows sign-in is not sent to it; if you choose, put your own credentials in its address (http://user:password@host:port) and run the installer again.' }
        return 'Next: your network proxy wants a sign-in. Sign in to it in your browser, then run the installer again.'
    }
    if ($Status -in @(403,429) -and $Url -match '/releases/latest$') { return 'Next: GitHub refused the lookup of the latest version (a limit shared by everyone on this network). Choose the version yourself, for example $env:TEGO_VERSION=''v0.2.0'', and run the installer again.' }
    if ($unreachable) { return 'Next: this computer cannot reach the site. Check the internet connection, a VPN or a proxy, then run the installer again.' }
    return 'Next: check your internet connection and run the installer again.'
}
# Receive-TegoFile downloads one file. A connection that drops or a server that is busy is tried up to three times (waits of
# 2 and 6 seconds, one line each); a missing file, a refusal or a distrusted certificate is not retried.
function Receive-TegoFile([string]$Url, [string]$Destination, [int]$MissingCode = 5) {
    $ProgressPreference = 'SilentlyContinue'
    $options = Get-TegoWebOptions $Url
    $waits = @(2, 6)
    for ($attempt = 1; $true; $attempt++) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Destination -TimeoutSec 300 @options
            if (!(Test-Path -LiteralPath $Destination) -or (Get-Item -LiteralPath $Destination).Length -eq 0) {
                Stop-TegoInstall 6 "The download of $Url finished but the file is missing or empty. A security program may have removed it. Next: allow the download in that program (or pause it for a few minutes) and run the installer again."
            }
            return
        } catch {
            if ($_.Exception.Data.Contains('TegoExitCode')) { throw }
            $status = 0
            if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
            if ($status -in @(404,410)) { Stop-TegoInstall $MissingCode "Download failed: $Url. The file is not there. Next: check the version name, or try again later. Details: $_" }
            $again = ($status -eq 0 -or $status -ge 500 -or $status -in @(408,429)) -and $attempt -le $waits.Count
            $hint = Get-TegoDownloadHint $_ $Url $status
            if (Test-TegoTrustFailure $_) { $again = $false }
            if (!$again) { Stop-TegoInstall 6 "Download failed: $Url. $hint Details: $_" }
            Write-Host "  Download interrupted; trying again in $($waits[$attempt - 1]) seconds ($attempt of 3)."
            Start-Sleep -Seconds $waits[$attempt - 1]
            Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
        }
    }
}
function Get-TegoHash([string]$Path) { return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }
function Assert-TegoAsset([string]$Path, [string]$Name, [string]$Checksums) {
    if (!(Test-Path -LiteralPath $Path)) { Stop-TegoInstall 6 "$Name was downloaded but is gone. A security program may have removed it. Next: allow the download in that program (or pause it for a few minutes) and run the installer again." }
    $entries = [regex]::Matches($Checksums, ('(?m)^([0-9a-f]{64})  ' + [regex]::Escape($Name) + '\r?$'))
    if ($entries.Count -ne 1 -or (Get-TegoHash $Path) -ne $entries[0].Groups[1].Value) { Stop-TegoInstall 7 "Checksum mismatch or missing entry for $Name. No unchecked file was used. Next: retry the installer (a security program or a network filter can alter a download); if it repeats, report it at https://github.com/$TegoRepository/issues." }
}
function Get-TegoRelease([string]$Work, [string]$Arch = 'AMD64') {
    $tag = $env:TEGO_VERSION
    $base = $env:TEGO_BASE_URL
    if (!$base) { $base = "https://github.com/$TegoRepository/releases/download" }
    if ($base -notmatch '^https://[^\s''"`]+$' -and !($env:TEGO_TEST_HTTP -eq '1' -and $base -match '^http://[^\s''"`]+$')) { Stop-TegoInstall 2 'TEGO_BASE_URL requires HTTPS. Next: use an HTTPS release URL (HTTP needs the explicit TEGO_TEST_HTTP=1 test switch).' }
    if (!$tag) {
        $api = $env:TEGO_API_URL
        if (!$api) { $api = "https://api.github.com/repos/$TegoRepository/releases/latest" }
        Receive-TegoFile $api (Join-Path $Work 'latest.json')
        $tag = (Get-Content -Raw -LiteralPath (Join-Path $Work 'latest.json') | ConvertFrom-Json).tag_name
    }
    if (!$tag -or !(Test-TegoVersionName ([string]$tag))) { Stop-TegoInstall 5 'No valid release tag. Next: set TEGO_VERSION=vX.Y.Z to a published release.' }
    if (!$tag.StartsWith('v')) { $tag = 'v' + $tag }
    $sumName = 'tego_' + $tag.Substring(1) + '_checksums.txt'
    $sumPath = Join-Path $Work $sumName
    Receive-TegoFile "$base/$tag/$sumName" $sumPath
    $digest = Get-TegoHash $sumPath
    if ($env:TEGO_CHECKSUMS_SHA256 -and $digest -ne $env:TEGO_CHECKSUMS_SHA256) { Stop-TegoInstall 7 'Pinned checksums digest differs. Next: obtain the intended release again.' }
    $verify = $env:TEGO_VERIFY
    if (!$verify) { $verify = 'auto' }
    $cosign = Get-Command cosign -ErrorAction SilentlyContinue
    if ($verify -eq 'cosign' -or ($verify -eq 'auto' -and $cosign)) {
        if (!$cosign) { Stop-TegoInstall 2 'TEGO_VERIFY=cosign needs cosign on PATH. Next: install cosign and retry.' }
        Receive-TegoFile "$base/$tag/$sumName.sigstore.json" "$sumPath.sigstore.json" 9
        $identity = "https://github.com/$TegoRepository/.github/workflows/release.yml@refs/tags/$tag"
        & cosign verify-blob --bundle "$sumPath.sigstore.json" --certificate-identity $identity --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' $sumPath
        if ($LASTEXITCODE -ne 0) { Stop-TegoInstall 9 'Release signature did not verify. Next: obtain an authentic release; installation stopped.' }
    } elseif ($verify -in @('auto','sha256')) {
        if ($base.StartsWith('https://')) { Write-Host '  Download checksums came over HTTPS. Who published them was not checked (advanced: install cosign).' }
        else { Write-Host '  TEST ONLY: HTTP mirror; publisher identity and transport were not verified.' }
    } else { Stop-TegoInstall 2 'TEGO_VERIFY must be auto, sha256 or cosign. Next: choose one and rerun.' }
    $checksums = Get-Content -Raw -LiteralPath $sumPath
    $binaryArch = 'amd64'
    if ($Arch -eq 'ARM64') { $binaryArch = 'arm64' }
    $launcher = 'tego_' + $tag.Substring(1) + '_windows_' + $binaryArch + '.exe'
    foreach ($asset in @('install.sh','install.ps1','windows-provision.sh','windows-entry.py',$launcher)) {
        $path = Join-Path $Work $asset
        Receive-TegoFile "$base/$tag/$asset" $path
        Assert-TegoAsset $path $asset $checksums
    }
    return @{ Tag = $tag; Base = $base; Digest = $digest; InstallerHash = (Get-TegoHash (Join-Path $Work 'install.sh')); Launcher = $launcher }
}
function Get-TegoWslConfigPath { return Join-Path $env:USERPROFILE '.wslconfig' }
function Set-TegoWslg([string]$Root, [bool]$OptIn = $false) {
    if (!$OptIn) { Write-Host '  Kept Linux windows and sound settings. Optional: -DisableWslg turns them off for ALL your Linux installations.'; return }
    try {
    $path = Get-TegoWslConfigPath
    $text = ''
    if (Test-Path -LiteralPath $path) { $text = [IO.File]::ReadAllText($path) }
    $lines = @($text -split '\r?\n')
    $section = ''
    $sectionIndex = -1
    $keyIndex = -1
    for ($i=0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*\[([^]]+)\]\s*(?:[#;].*)?$') {
            $section = $Matches[1].ToLowerInvariant()
            if ($section -eq 'wsl2') {
                if ($sectionIndex -ge 0) { Stop-TegoInstall 8 'Duplicate [wsl2] sections. Next: resolve them in .wslconfig; it was not changed.' }
                $sectionIndex = $i
            }
        } elseif ($section -eq 'wsl2' -and $lines[$i] -match '^\s*guiApplications\s*=\s*(.*?)\s*(?:[#;].*)?$') {
            if ($keyIndex -ge 0) { Stop-TegoInstall 8 'Duplicate guiApplications keys. Next: resolve them in .wslconfig; it was not changed.' }
            $keyIndex = $i
        }
    }
    if ($keyIndex -ge 0 -and $lines[$keyIndex] -match '=\s*false\s*(?:[#;].*)?$') {
        Write-Host '  OK Linux windows and sound are already set to off. The setting applies after all your Linux installations restart.'
        return
    }
    Write-Host '  -DisableWslg: turns off Linux windows and sound for ALL Linux on this PC, including your own installations.'
    [void](New-Item -ItemType Directory -Force -Path $Root)
    $backup = Join-Path $Root 'wslconfig-before'
    if ((Test-Path -LiteralPath $path) -and !(Test-Path -LiteralPath $backup)) { Copy-Item -LiteralPath $path -Destination $backup }
    if ($keyIndex -ge 0) { $lines[$keyIndex] = 'guiApplications=false' }
    elseif ($sectionIndex -ge 0) {
        $lines[$sectionIndex] += "`r`nguiApplications=false"
    } else { $lines += @('[wsl2]','guiApplications=false') }
    $current = ''
    if (Test-Path -LiteralPath $path) { $current = [IO.File]::ReadAllText($path) }
    if ($current -cne $text) { Stop-TegoInstall 8 'Global settings changed while asking. Next: review .wslconfig and retry; it was not overwritten.' }
    $pending = $path + '.tego-' + [Guid]::NewGuid().ToString('N')
    $previous = $pending + '.previous'
    try {
        [IO.File]::WriteAllText($pending, ($lines -join "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
        if (Test-Path -LiteralPath $path) { [IO.File]::Replace($pending, $path, $previous) }
        else { [IO.File]::Move($pending, $path) }
    } finally {
        if (Test-Path -LiteralPath $pending) { Remove-Item -LiteralPath $pending -Force }
        if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Force }
    }
    Copy-Item -LiteralPath $path -Destination (Join-Path $Root 'wslconfig-written') -Force
    Write-Host "  OK WSLg global setting saved; the previous file, if any, is at $backup."
    Write-Host '  It applies only after ALL your WSL distributions stop. Save their work and restart them yourself; this installer will not stop them.'
    } catch { Write-Host "  Optional Linux windows/sound setting was skipped: $_. Nothing else in the install was stopped." }
}
function Get-TegoInstallRoot { return Join-Path $env:LOCALAPPDATA 'Tego' }
function Set-TegoUserPath([string]$Bin, [bool]$Remove) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        $value = $key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        if ($key.GetValueNames() -contains 'Path') { $kind = $key.GetValueKind('Path') }
        $state = Join-Path (Split-Path $Bin -Parent) 'path-before.json'
        if (!$Remove -and !(Test-Path -LiteralPath $state)) {
            @{ Existed = ($key.GetValueNames() -contains 'Path'); Value = $value; Kind = [string]$kind } | ConvertTo-Json | Set-Content -LiteralPath $state -Encoding UTF8
        }
        $parts = @($value -split ';' | Where-Object { $_ -ne $Bin })
        if (!$Remove -and $parts -notcontains $Bin) { $parts += $Bin }
        $updated = $parts -join ';'
        $delete = $false
        if ($Remove -and $updated -eq '' -and (Test-Path -LiteralPath $state)) {
            $before = Get-Content -Raw -LiteralPath $state | ConvertFrom-Json
            $delete = !$before.Existed
        }
        if ($delete) { $key.DeleteValue('Path', $false) }
        else { $key.SetValue('Path', $updated, $kind) }
    } finally { $key.Dispose() }
    $launcher = Join-Path $Bin 'tego.exe'
    if (Test-Path -LiteralPath $launcher) { & $launcher __path-changed }
    if (!$Remove) { $env:PATH = $Bin + ';' + $env:PATH }
    else { $env:PATH = (($env:PATH -split ';' | Where-Object { $_ -ne $Bin }) -join ';') }
}

# The dashboard relay (tego.exe __relay, docs/adr/0123) runs the installed tego.exe, which Windows keeps open while
# it runs. Stop it before that file is replaced or removed: only the process relay.json names, still running that
# file with the recorded start time. Never fatal: removal also ends it when its Linux side is unregistered.
function Stop-TegoRelay([string]$Root) {
    $record = Join-Path $Root 'relay.json'
    if (!(Test-Path -LiteralPath $record)) { return }
    try {
        $relay = Get-Content -Raw -LiteralPath $record | ConvertFrom-Json
        $p = Get-Process -Id ([int]$relay.pid) -ErrorAction Stop
        if ($p.Path -eq (Join-Path $Root 'bin\tego.exe') -and [string]$p.StartTime.ToFileTimeUtc() -eq [string]$relay.start) {
            Stop-Process -Id $p.Id -Force -ErrorAction Stop
            [void]$p.WaitForExit(10000)
            Write-Host '  Stopped the dashboard relay.'
        }
    } catch {
        Write-Host '  The dashboard relay was not running.'
    }
    Remove-Item -LiteralPath $record -Force -ErrorAction SilentlyContinue
}

function Add-TegoCommand([string]$Work, [string]$Root, [string]$Launcher) {
    if (!(Confirm-TegoStep 'Add the tego command so you can type tego in PowerShell?' 'run the installer again and accept the command step.')) {
        Write-Host '  Skipped the command. Nothing was added to your Windows command path.'
        return $false
    }
    $bin = Join-Path $Root 'bin'
    [void](New-Item -ItemType Directory -Force -Path $bin)
    Copy-Item -LiteralPath (Join-Path $Work 'install.ps1') -Destination (Join-Path $Root 'install.ps1') -Force
    $installed = Join-Path $bin 'tego.exe'
    $staged = Join-Path $Work $Launcher
    if (!(Test-Path -LiteralPath $installed) -or (Get-TegoHash $installed) -ne (Get-TegoHash $staged)) {
        Stop-TegoRelay $Root
        Copy-Item -LiteralPath $staged -Destination $installed -Force
        if (!(Test-Path -LiteralPath $installed)) { Stop-TegoInstall 8 'tego.exe was removed right after it was copied. A security program probably quarantined it. Next: allow tego.exe in that program (it is checksummed against the release) and run the installer again.' }
    }
    foreach ($name in @('tego.ps1','tego.cmd','tego-windows.ps1')) {
        $legacy = Join-Path $bin $name
        if (Test-Path -LiteralPath $legacy) { Remove-Item -LiteralPath $legacy -Force }
    }
    Set-TegoUserPath $bin $false
    Write-Host '  OK tego command added. New PowerShell windows will see the updated command path.'
    return $true
}

# Test-TegoFromCmd says whether the window this installer was started from is cmd.exe: its parent process is
# cmd.exe (powershell -Command "irm ... | iex" typed at a cmd prompt). Unknown is not cmd.
function Test-TegoFromCmd {
    try {
        $self = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId=" + $PID)
        $parent = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId=" + $self.ParentProcessId)
        return ([string]$parent.Name -ieq 'cmd.exe')
    } catch { return $false }
}

# Get-TegoNextSteps is what the installer's closing lines say to type, for the window the person is in. PowerShell
# takes & before a quoted path and cmd does not know it (& was unexpected at this time), so each shell gets its own
# line, the one for the window the installer came from first. The command path is already updated for new windows.
function Get-TegoNextSteps([string]$Exe, [bool]$FromCmd) {
    $ps = '  PowerShell: & "' + $Exe + '" start'
    $cmd = '  cmd:        "' + $Exe + '" start'
    $here = @($ps, $cmd)
    if ($FromCmd) { $here = @($cmd, $ps) }
    return @('  Open a new terminal window and type: tego start',
        '  Or, in this window, type the line for your shell:') + $here
}

# Move-TegoInterruptedImport sets aside the files of an import that did not finish, so the import can start again. A folder
# that a registered distribution uses, or one this installer did not create, is never moved.
function Move-TegoInterruptedImport([string]$Root, [string]$Marker) {
    $distroPath = Join-Path $Root 'distro'
    if (!(Test-Path -LiteralPath $distroPath)) { return }
    if (!(Test-Path -LiteralPath $Marker) -or (Test-TegoDistroPathInUse $distroPath)) { Stop-TegoInstall 8 'The import folder is already in use. Nothing was moved. Next: inspect wsl --list --verbose before retrying.' }
    $saved = Join-Path $Root ('distro-interrupted-' + [Guid]::NewGuid().ToString('N'))
    Move-Item -LiteralPath $distroPath -Destination $saved
    Write-Host "  Kept files from an interrupted import at $saved. Retrying the import."
}
function Convert-TegoRegistrationPath([string]$Path) {
    if ($Path.StartsWith('\\?\')) { $Path = $Path.Substring(4) }
    return [IO.Path]::GetFullPath($Path).TrimEnd('\')
}
function Test-TegoDistroPathInUse([string]$Path) {
    $expected = Convert-TegoRegistrationPath $Path
    foreach ($key in @(Get-ChildItem -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue)) {
        $distro = Get-ItemProperty -LiteralPath $key.PSPath
        if ((Convert-TegoRegistrationPath $distro.BasePath) -eq $expected) { return $true }
    }
    return $false
}
# The WSL version (1 or 2) of the distribution named tego, from two sources that need no words.
# Registry: the Lxss key's `Version` value is NOT the truth (it stayed 2 after `wsl --set-version tego 1`); its `Flags` is.
# Observed on a Windows 11 guest with WSL 2.6.x: Flags 15 for a WSL 2 distribution and 7 after the conversion to WSL 1,
# so WSL 2 is bit 8 of Flags. Command: `wsl --list --verbose` rows end in the version number whatever the language.
function Get-TegoDistroFlagsVersion {
    foreach ($key in @(Get-ChildItem -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue)) {
        $distro = Get-ItemProperty -LiteralPath $key.PSPath
        if ($distro.DistributionName -eq 'tego' -and $null -ne $distro.Flags) { if (([int]$distro.Flags -band 8) -ne 0) { return 2 } else { return 1 } }
    }
    return $null
}
# ConvertFrom-TegoVerboseList: the row whose name (after an optional leading *) is the distribution, its last field when it is 1 or 2.
function ConvertFrom-TegoVerboseList([string]$Text, [string]$Name = 'tego') {
    foreach ($line in @($Text -split '\r?\n')) {
        $fields = @($line.Trim() -split '\s+' | Where-Object { $_ -and $_ -ne '*' })
        if ($fields.Count -ge 2 -and $fields[0] -ceq $Name -and $fields[-1] -match '^[12]$') { return [int]$fields[-1] }
    }
    return $null
}
function Get-TegoDistroListVersion {
    $listed = Invoke-TegoWsl @('--list','--verbose')
    if ($listed.Code -ne 0) { return $null }
    return ConvertFrom-TegoVerboseList $listed.Text
}
# When the two sources disagree the command is trusted; the registry alone answers only when the command cannot.
function Get-TegoDistroVersion {
    $fromCommand = Get-TegoDistroListVersion
    if ($null -ne $fromCommand) { return $fromCommand }
    return Get-TegoDistroFlagsVersion
}
function Test-TegoRegistration([string]$Root) {
    $lxss = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
    $expected = Convert-TegoRegistrationPath (Join-Path $Root 'distro')
    foreach ($key in @(Get-ChildItem -LiteralPath $lxss -ErrorAction SilentlyContinue)) {
        $distro = Get-ItemProperty -LiteralPath $key.PSPath
        if ($distro.DistributionName -eq 'tego') {
            return (Convert-TegoRegistrationPath $distro.BasePath) -eq $expected
        }
    }
    return $false
}
function Restore-TegoWslg([string]$Root) {
    $backup = Join-Path $Root 'wslconfig-before'
    $ours = Join-Path $Root 'wslconfig-written'
    if (!(Test-Path -LiteralPath $ours)) { return }
    $path = Get-TegoWslConfigPath
    if ((Test-Path -LiteralPath $path) -and (Get-TegoHash $path) -eq (Get-TegoHash $ours)) {
        if (Test-Path -LiteralPath $backup) { Copy-Item -LiteralPath $backup -Destination $path -Force }
        else { Remove-Item -LiteralPath $path -Force }
        Write-Host '  Restored the Linux windows and sound settings from before the install.'
    } else {
        Write-Host "  Kept your later edits to $path; review its guiApplications setting to restore Linux windows and sound."
    }
}
function Remove-TegoWindows([string]$Root) {
    if (!$TegoRemovalYes -and !(Confirm-TegoStep 'Delete Tego and EVERYTHING in it (your projects and every run record)? This cannot be undone. Recommended: no.' 'run tego uninstall -Yes only when you intend to delete it.' $true $true)) {
        Write-Host '  Nothing was changed.'
        return $false
    }
    $marker = Join-Path $Root 'installer-owned'
    if (!(Test-Path -LiteralPath $marker) -and !(Test-TegoRegistration $Root)) { Stop-TegoInstall 8 'Cannot establish ownership. Nothing was removed. Next: inspect wsl --list --verbose; wsl --unregister tego deletes that installation and ALL its files if you choose to remove it.' }
    if ($LauncherPid -gt 0) {
        $launcher = Get-Process -Id $LauncherPid -ErrorAction Stop
        if ($launcher.Path -ne (Join-Path $Root 'bin/tego.exe')) { Stop-TegoInstall 8 'The removal caller is not the installed command. Next: run the saved install.ps1 -Uninstall -Yes from PowerShell.' }
        $start = $launcher.StartTime.ToFileTimeUtc()
    }
    $listed = Invoke-TegoWsl @('--list','--quiet')
    if ($listed.Code -ne 0) { Stop-TegoInstall 8 'Cannot check removal ownership. Nothing was removed. Next: run wsl --status and retry.' }
    # Whether tego is registered comes from the list (names only), never from the words of an error.
    $registered = @($listed.Text -split '\r?\n' | ForEach-Object { $_.Trim() }) -contains 'tego'
    if ($registered -and !(Test-TegoRegistration $Root)) { Stop-TegoInstall 8 'The registered tego is outside the installer folder. Nothing was removed. Next: inspect wsl --list --verbose before choosing which installation to remove.' }
    Stop-TegoRelay $Root
    if ($registered) {
        $result = Invoke-TegoWsl @('--unregister','tego')
        if ($result.Code -ne 0) { Stop-TegoInstall 8 "Unregister failed: $($result.Text). Next: run wsl --status and retry removal." }
    }
    Restore-TegoWslg $Root
    Set-TegoUserPath (Join-Path $Root 'bin') $true
    if ($LauncherPid -gt 0) {
        $quotedRoot = $Root.Replace("'", "''")
        # Windows keeps a running image open. A system PowerShell waits for this
        # exact launcher to exit, then removes the folder; no batch file or
        # on-disk cleanup program is left behind.
        $cleanup = @'
$ErrorActionPreference='Stop'
$p=Get-Process -Id @PID@ -ErrorAction SilentlyContinue
if ($p -and $p.StartTime.ToFileTimeUtc() -eq @START@) { $p.WaitForExit() }
for ($i=0; $i -lt 50; $i++) {
    try { Remove-Item -LiteralPath '@ROOT@' -Recurse -Force; break }
    catch { Start-Sleep -Milliseconds 100 }
}
if (Test-Path -LiteralPath '@ROOT@') { [Console]::Error.WriteLine('Tego removal could not delete @ROOT@. Close programs using it, then remove that folder.') }
'@
        $cleanup = $cleanup.Replace('@PID@',[string]$LauncherPid).Replace('@START@',[string]$start).Replace('@ROOT@',$quotedRoot)
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cleanup))
        [void](Start-Process -FilePath (Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe') -ArgumentList @('-NoLogo','-NoProfile','-EncodedCommand',$encoded) -WindowStyle Hidden -PassThru)
    } else { Remove-Item -LiteralPath $Root -Recurse -Force }
    Write-Host '  OK Removed Tego, its projects, records and Windows command. WSL and your other Linux installations remain.'
}

function Invoke-TegoInstall([bool]$AcceptAll = $false, [bool]$Remove = $false, [bool]$GlobalWslg = $false) {
    $TegoYes = $AcceptAll -or (!$Remove -and $env:TEGO_YES -eq '1')
    $TegoRemovalYes = $Remove -and $AcceptAll
    $work = $null
    $tlsBefore = $null
    # Constrained Language Mode refuses method calls on most types and New-Object of most types. So this stop comes first,
    # outside the try, and uses only Write-Host and return; a test reads this path's syntax tree for anything the mode refuses.
    if ((Get-TegoLanguageMode) -ne 'FullLanguage') {
        Write-Host '  X PowerShell is limited by a policy on this PC (Constrained Language Mode), which this installer cannot run in. Next: ask whoever manages this PC to allow it or to install WSL for you; nothing was changed.'
        return 3
    }
    try {
        $tlsBefore = Enable-TegoTls12
        $platform = Get-TegoPlatform
        $root = Get-TegoInstallRoot
        if ($Remove) {
            if ($AcceptAll) { $TegoYes = $false; $TegoRemovalYes = $true }
            if (@(Remove-TegoWindows $root) -contains $false) { return 2 }
            return 0
        }
        Write-Host "  Tego keeps AI agents inside rules. It needs Linux; this installer sets up Tego's Linux, inside Windows."
        Write-Host '  First setup downloads about 500 MB and needs at least 5 GB free. Allow about 5 to 10 minutes.'
        if (Test-TegoElevated) { Write-Host '  Running as administrator is not needed; Tego is set up for this window''s account.' }
        if ($platform.Build -lt 19044) { Stop-TegoInstall 3 "Your Windows (build $($platform.Build)) is too old for WSL 2. Next: open Settings > Windows Update, install updates (Windows 10 needs version 21H2 or later), restart, and run this again." }
        if ($platform.SMode) { Stop-TegoInstall 3 'Windows is in S mode, which runs only Microsoft Store apps, so Tego cannot be installed. Next: open Settings > System > Activation, choose Switch out of S mode (free; it cannot be undone), then run this again.' }
        Write-Host '  OK Windows is recent enough'
        if ($platform.Arch -notin @('AMD64','ARM64')) { Stop-TegoInstall 4 'Tego supports x64 and arm64. Next: use a supported Windows machine.' }
        Write-Host '  OK 64-bit PC'
        if (!$platform.Virtualization) { Stop-TegoInstall 3 'Your PC cannot run Linux yet. Next: enable Intel VT-x or AMD-V (SVM) in BIOS/UEFI setup, then restart and run this again; your PC maker has instructions.' }
        Write-Host '  OK Virtualization is on'
        $version = Get-TegoWslVersion
        # Source-audited floor, not a claim that old flags first appeared here.
        if (!$version -or $version -lt [version]'2.6.3') {
            if (!(Update-TegoWsl ([bool]$version))) { return 2 }
            $version = Get-TegoWslVersion
            if (!$version -or $version -lt [version]'2.6.3') { Stop-TegoInstall 2 'WSL is still unavailable or too old. Next: open Terminal (Admin) from Start and run wsl --update, then rerun this installer.' }
        }
        Write-Host "  OK WSL (the Windows Linux feature) $version"
        $listed = Invoke-TegoWsl @('--list','--quiet')
        if ($listed.Code -ne 0) { Stop-TegoInstall 8 "Cannot list distributions: $($listed.Text). Next: run wsl --status." }
        $exists = @($listed.Text -split '\r?\n' | ForEach-Object { $_.Trim() }) -contains 'tego'
        $marker = Join-Path $root 'installer-owned'
        if ($exists -and !(Test-TegoRegistration $root)) { Stop-TegoInstall 8 'The name tego belongs to another installation. Nothing was changed. Next: inspect wsl --list --verbose; wsl --unregister tego deletes it and ALL its files if you choose to remove it.' }
        if (!(Confirm-TegoStep 'Set up or repair Tego now? Your other Linux installations are kept.' 'run the installer again in PowerShell when you are ready.')) { Write-Host '  Nothing was changed.'; return 2 }
        if ($exists -and !(Test-Path -LiteralPath $marker)) { [IO.File]::WriteAllText($marker, 'tego-windows-installer-v1') }
        if ($exists -and (Get-TegoDistroVersion) -eq 1) {
            Write-Host "  Tego's Linux is on WSL 1, which cannot run Tego's protection. It can be converted to WSL 2; your files are kept and it takes a few minutes."
            if (!(Confirm-TegoStep 'Convert it to WSL 2 now?' 'run: wsl --set-version tego 2, then rerun this installer.')) { Write-Host '  Nothing was changed.'; return 2 }
            $converted = Invoke-TegoWsl @('--set-version','tego','2')
            if ($converted.Code -ne 0) { Stop-TegoInstall 8 "Converting to WSL 2 failed (exit status $($converted.Code)): $($converted.Text.Trim().TrimEnd('.')). Next: run wsl --set-version tego 2 yourself, then rerun this installer." }
            Write-Host '  OK Tego now runs on WSL 2.'
        }
        # The Linux disk goes under the install folder (5 GB); the downloads go to the temp folder (1 GB), maybe another drive.
        foreach ($need in @(@{ Path = $root; Bytes = 5GB; Name = 'your Windows drive' }, @{ Path = [IO.Path]::GetTempPath(); Bytes = 1GB; Name = 'the drive for temporary files' })) {
            $free = Get-TegoFreeSpace $need.Path
            if ($free -ge 0 -and $free -lt $need.Bytes) { Stop-TegoInstall 3 ("Tego needs at least {0} GB free on {1} ({2} GB is free). Next: free space there (Settings > System > Storage), then rerun this installer." -f ($need.Bytes / 1GB), $need.Name, [Math]::Round($free / 1GB, 1)) }
        }
        $work = Join-Path ([IO.Path]::GetTempPath()) ('tego-install-' + [Guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $work)
        $release = Get-TegoRelease $work $platform.Arch
        if (!$exists) {
            $imageArch = 'amd64'
            $imageHash = 'bb415d824822c4b878125729af451a5d18fb13d1cf5cbed9a7393ad64ac6039e'
            if ($platform.Arch -eq 'ARM64') { $imageArch = 'arm64'; $imageHash = '74478b5024d9047397ba79d17c27f73caf85ada4988f88cffc2892d65e6a806b' }
            $image = Join-Path $work 'ubuntu.wsl'
            $imageUrl = "https://releases.ubuntu.com/24.04.5/ubuntu-24.04.5-wsl-amd64.wsl"
            if ($imageArch -eq 'arm64') { $imageUrl = 'https://cdimages.ubuntu.com/releases/24.04.5/release/ubuntu-24.04.5-wsl-arm64.wsl' }
            Write-Host '  Downloading Linux (about 500 MB)...'
            try { Receive-TegoFile $imageUrl $image }
            catch { Stop-TegoInstall 5 ("The pinned Ubuntu Linux image could not be fetched. $($_.Exception.Message) If it repeats, report the Ubuntu image on the Tego issues page.") }
            if ((Get-TegoHash $image) -ne $imageHash) { Stop-TegoInstall 7 'Ubuntu image SHA-256 differs from the release pin. Next: retry; no distribution was imported.' }
            [void](New-Item -ItemType Directory -Force -Path $root)
            Move-TegoInterruptedImport $root $marker
            [IO.File]::WriteAllText($marker, 'tego-windows-installer-v1', [Text.Encoding]::ASCII)
            $result = Invoke-TegoWsl @('--import','tego',(Join-Path $root 'distro'),$image,'--version','2')
            $fault = ''
            if ($result.Code -ne 0) { $fault = Get-TegoWslFault $result.Text }
            if ($fault -eq 'feature') {
                if (!(Update-TegoWsl $false 'Windows could not start its virtual machine: a Windows feature WSL needs (Virtual Machine Platform) is off. Enabling it is safe and keeps your files.')) { return 2 }
                Move-TegoInterruptedImport $root $marker
                $result = Invoke-TegoWsl @('--import','tego',(Join-Path $root 'distro'),$image,'--version','2')
            } elseif ($fault -eq 'update') {
                if (!(Update-TegoWsl $true 'WSL is out of date: its Linux kernel cannot start Tego.')) { return 2 }
                Move-TegoInterruptedImport $root $marker
                $result = Invoke-TegoWsl @('--import','tego',(Join-Path $root 'distro'),$image,'--version','2')
            }
            if ($result.Code -ne 0) { Stop-TegoInstall 8 "Import failed (exit status $($result.Code)): $($result.Text.Trim().TrimEnd('.')). Next: if it names virtualization, turn it on in the BIOS/UEFI setup of this PC (VT-x or AMD-V; software cannot do that); otherwise run wsl --status, restart if requested, then rerun." }
        }
        Write-Host "  OK Tego's own Linux is ready (your other Linux installations were kept)"
        $provision = Get-Content -Raw -LiteralPath (Join-Path $work 'windows-provision.sh')
        $entry = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $work 'windows-entry.py')))
        $needsRestart = $true
        if ($exists) {
            $running = Invoke-TegoWsl @('--list','--running','--quiet')
            if ($running.Code -ne 0) { Stop-TegoInstall 8 'Cannot check running installations. Next: run wsl --status, then retry.' }
            $wasRunning = @($running.Text -split '\r?\n' | ForEach-Object { $_.Trim() }) -contains 'tego'
            $check = Invoke-TegoWsl @('--distribution','tego','--user','root','--exec','bash','-s','--',$entry,'check') $provision
            if ($check.Code -notin @(0,10)) { Stop-TegoInstall 8 "Cannot check repair settings: $($check.Text). Next: run wsl --status and retry." }
            $needsRestart = $check.Code -eq 10
            if ($needsRestart -and $wasRunning -and !(Confirm-TegoStep 'This repair changes Linux startup settings and must stop all work running in Tego. Stop it now? Recommended: no.' 'save your work in Tego and rerun this installer.' $true $true)) {
                Write-Host '  Nothing in Tego was changed.'; return 2
            }
        }
        Write-Host '  Setting up Linux (a few minutes on the first run)...'
        $result = Invoke-TegoWsl @('--distribution','tego','--user','root','--exec','bash','-s','--',$entry) $provision
        if ($result.Code -ne 0) { Stop-TegoInstall 8 "Provision failed (exit status $($result.Code)): $($result.Text.Trim().TrimEnd('.')). Next: rerun to repair tego." }
        if ($needsRestart) {
            Write-Host "  Restarting Tego's Linux to apply its startup settings."
            $result = Invoke-TegoWsl @('--terminate','tego')
            if ($result.Code -ne 0) { Stop-TegoInstall 8 "Could not restart Tego: $($result.Text). Next: run wsl --terminate tego, then rerun the installer." }
        }
        $fields = @($release.Tag,$release.Base,$release.Digest,$release.InstallerHash,([string]($env:TEGO_TEST_HTTP -eq '1')))
        $encoded = @($fields | ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_)) })
        $result = Invoke-TegoWsl (@('--distribution','tego','--user','tego','--exec','/usr/local/lib/tego/windows-entry','--install') + $encoded)
        if ($result.Text.Trim()) { Write-Host $result.Text } elseif ($result.Code -ne 0) { Write-Host '  (Linux gave no message.)' }
        $added = $false
        if ($result.Code -in @(0,211,212)) {
            # Leave a verified, reachable diagnostics/removal command even when
            # Linux installed but a later capability or guide check refused.
            $added = Add-TegoCommand $work $root $release.Launcher
            if ($added) { Set-TegoWslg $root $GlobalWslg }
        }
        $diagnostic = 'doctor'
        if ($result.Code -eq 212) { $diagnostic = 'setup --json' }
        $next = 'wsl -d tego -u tego --exec /usr/local/lib/tego/windows-entry WyJkb2N0b3IiXQ=='
        if ($result.Code -eq 212) { $next = 'wsl -d tego -u tego --exec /usr/local/lib/tego/windows-entry WyJzZXR1cCIsIi0tanNvbiJd' }
        if ($added) { $next = '& "' + (Join-Path $root 'bin/tego.exe') + '" ' + $diagnostic }
        if ($result.Code -eq 211) { Stop-TegoInstall 8 ("The protection check found no usable level. Next: " + $next) }
        if ($result.Code -eq 212) { Stop-TegoInstall 8 ("The guide is not ready on this WSL setup. Next: " + $next) }
        if ($result.Code -ne 0) { Stop-TegoInstall 8 "Linux installation did not finish (exit status $($result.Code)). Its message is printed above. Next: fix what it names (a download or a network error is the usual cause; a VPN or proxy can block Linux's own downloads) and rerun this installer in PowerShell." }
        Write-Host '  OK Linux install, protection and guide checks completed'
        if ($added) {
            Write-Host '  Next steps: choose your agent and a safe test project.'
            foreach ($line in (Get-TegoNextSteps (Join-Path $root 'bin/tego.exe') (Test-TegoFromCmd))) { Write-Host $line }
        } else { Write-Host '  Next: wsl -d tego -u tego --exec /usr/local/lib/tego/windows-entry W10=' }
        return 0
    } catch {
        $stopCode = $_.Exception.Data['TegoExitCode']
        if ($null -ne $stopCode) { return [int]$stopCode }
        Write-Host "  X Install failed: $_"
        Write-Host '  Next: check the message above and rerun this installer in PowerShell; if it repeats, send that message to the Tego issues page.'
        return 8
    } finally {
        if ($null -ne $tlsBefore) { [Net.ServicePointManager]::SecurityProtocol = $tlsBefore }
        if ($work -and (Test-Path -LiteralPath $work)) { Remove-Item -Recurse -Force -LiteralPath $work }
    }
}
if (!$LoadOnly) {
    $code = Invoke-TegoInstall -AcceptAll ([bool]$Yes) -Remove ([bool]$Uninstall) -GlobalWslg ([bool]$DisableWslg)
    if ($MyInvocation.MyCommand.ScriptBlock.File) { exit $code }
    $global:LASTEXITCODE = $code
}
} @args
