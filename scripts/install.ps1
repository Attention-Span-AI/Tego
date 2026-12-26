# SPDX-License-Identifier: AGPL-3.0-only
# Requires Windows PowerShell 5.1 or PowerShell 7. No module installation.
& {
param([switch]$Yes, [switch]$Uninstall, [switch]$DisableWslg, [switch]$LoadOnly, [switch]$Verbose, [int]$LauncherPid = 0)
$ErrorActionPreference = 'Stop'
$TegoRepository = 'Attention-Span-AI/Tego'
# The release this copy of the installer belongs to; empty in the repository. The release writes its tag into the copy it
# publishes (scripts/stamp-installers.sh, which replaces exactly this line), so a release candidate's own install line
# installs that candidate although releases/latest never names one.
$TegoOwnRelease = ''
# The one place the live line (a progress or "still working" line) is remembered: Active when one is on screen. Quiet keeps
# a stop's words off the screen while something is tried that has a fallback.
$TegoLive = @{ Active = $false; Width = 0; LastLine = $null; LastPrint = $null; Clock = $null; Label = ''; Quiet = $false }
# Setup names the installed tego.exe when the person said yes to setting up an agent. The last lines of this file run it,
# outside any function: a program started inside one would write into the function's result instead of the window.
$TegoGuide = @{ Setup = ''; Closing = @() }

# The words follow one style: plain, present tense, at most 90 columns, no specialist words. -Verbose (or TEGO_VERBOSE=1,
# for the pasted line) adds what the short flow leaves out, and the raw detail of a failure.
function Test-TegoVerbose { return [bool]($Verbose -or $env:TEGO_VERBOSE -eq '1') }
# Write-TegoWrapped writes Text in lines of at most 90 columns: the first after First, the others after Rest. A wsl command
# (wsl.exe --install --no-distribution) is kept whole on one line, so the person can copy it.
function Write-TegoWrapped([string]$First, [string]$Text, [string]$Rest = '    ') {
    $chunks = New-Object System.Collections.Generic.List[string]
    $glue = $false
    $values = 0
    foreach ($word in @($Text -split '\s+' | Where-Object { $_ })) {
        $bare = $word.TrimEnd('.', ',', ';', ':')
        $ends = ($bare -ne $word)
        if ($glue -and ($bare -match '^-{1,2}[A-Za-z][A-Za-z-]*$' -or $values -gt 0)) {
            $chunks[$chunks.Count - 1] += ' ' + $word
            if ($values -gt 0 -and $bare -notmatch '^-') { $values-- }
        } else {
            $chunks.Add($word)
            $glue = ($bare -ceq 'wsl' -or $bare -ceq 'wsl.exe')
            $values = 0
        }
        if ($bare -ceq '--set-version') { $values = 2 } elseif ($bare -cin @('--terminate','--unregister','--distribution','-d')) { $values = 1 }
        if ($ends) { $glue = $false; $values = 0 }
    }
    $line = $First
    $empty = $true
    foreach ($chunk in $chunks) {
        if (!$empty -and ($line.Length + 1 + $chunk.Length) -gt 90) { Write-Host $line; $line = $Rest + $chunk }
        elseif ($empty) { $line += $chunk }
        else { $line += ' ' + $chunk }
        $empty = $false
    }
    Write-Host $line
}
function Write-TegoDetail([string]$Text) { if (Test-TegoVerbose) { Write-TegoWrapped '  ' $Text '  ' } }
# A live line is rewritten in place on a real console window; anywhere else (a pipe, a log, an editor) it is a line of its own.
function Test-TegoInPlace {
    try { return ($Host.Name -eq 'ConsoleHost' -and ![Console]::IsOutputRedirected) } catch { return $false }
}
function Write-TegoLive([string]$Text) {
    if (!(Test-TegoInPlace)) { return }
    if ($Text.Length -gt $TegoLive.Width) { $TegoLive.Width = $Text.Length }
    Write-Host ("`r" + $Text.PadRight($TegoLive.Width)) -NoNewline
    $TegoLive.Active = $true
}
function Clear-TegoLive {
    if ($TegoLive.Active) { Write-Host ("`r" + (' ' * $TegoLive.Width) + "`r") -NoNewline; $TegoLive.Active = $false }
}
function Write-TegoOk([string]$Text) { Clear-TegoLive; Write-Host "  OK $Text" }
# Show-TegoWorking says that a long step is alive: the minutes so far, once a second in place, or a new line each minute.
function Show-TegoWorking {
    if (!$TegoLive.Label -or !$TegoLive.Clock) { return }
    $elapsed = $TegoLive.Clock.Elapsed
    $minutes = [int][Math]::Floor($elapsed.TotalMinutes)
    if (Test-TegoInPlace) { Write-TegoLive ('  {0}... {1}:{2:00}' -f $TegoLive.Label, $minutes, $elapsed.Seconds) }
    elseif ($minutes -ge 1 -and $minutes -ne $TegoLive.LastLine) {
        $TegoLive.LastLine = $minutes
        $word = 'minutes'; if ($minutes -eq 1) { $word = 'minute' }
        Write-Host ('  {0}: {1} {2} so far' -f $TegoLive.Label, $minutes, $word)
    }
}
function Start-TegoWorking([string]$Label) {
    $TegoLive.Label = $Label
    $TegoLive.LastLine = $null
    $TegoLive.Clock = [Diagnostics.Stopwatch]::StartNew()
    if (Test-TegoInPlace) { Show-TegoWorking } else { Write-Host "  $Label (this can take a few minutes)..." }
}
function Stop-TegoWorking { $TegoLive.Label = ''; $TegoLive.Clock = $null; Clear-TegoLive }

# Stop-TegoInstall ends the run with the exit status Code. The screen gets "X what happened." and, when the message holds
# " Next: ", "Do this: what to do." on the next line; the exception keeps the whole sentence for the tests and the callers.
function Stop-TegoInstall([int]$Code, [string]$Message) {
    Stop-TegoWorking
    $parts = @([regex]::Split($Message, ' Next: ', 2))
    if (!$TegoLive.Quiet) {
        Write-TegoWrapped '  X ' $parts[0]
        if ($parts.Count -gt 1) {
            # A line to paste is written whole on a line of its own: a wrapped line would not paste.
            if ($parts[1] -match '^(.*?)(\$env:.*\| iex|& ".*"(?: [A-Za-z -]+)?|Remove-Item -LiteralPath ''.*'' -Recurse -Force)\s*$') { Write-TegoWrapped '  Do this: ' ($Matches[1].Trim().TrimEnd(':') + ':'); Write-Host ('    ' + $Matches[2]) }
            else { Write-TegoWrapped '  Do this: ' $parts[1] }
        }
    }
    $exception = New-Object System.Exception($Message)
    $exception.Data['TegoExitCode'] = $Code
    throw $exception
}
function Test-TegoInteractive { return !([Console]::IsInputRedirected -or ![Environment]::UserInteractive) }
# Clear-TegoTypedAhead throws away the keys that wait in the window, so that an Enter pressed during a download does not
# answer the question that comes next. A host with no key buffer has nothing to throw away.
function Clear-TegoTypedAhead { try { $Host.UI.RawUI.FlushInputBuffer() } catch { } }
function Confirm-TegoStep([string]$Question, [string]$Command, [bool]$DefaultNo = $false, [bool]$Explicit = $false) {
    Clear-TegoLive
    if ($TegoYes -and !$Explicit) {
        if ($DefaultNo) { Write-Host '  Skipped (optional). Nothing was changed.'; return $false }
        Write-Host "  $Question yes"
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
        Clear-TegoTypedAhead
        $answer = (Read-Host "  $Question $hint").Trim()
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
            while (!$process.WaitForExit(1000)) { Show-TegoWorking }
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
# ConvertTo-TegoShown is Tego's Linux's words as the window may show them: line ends and tabs stay, and every other
# control character, which could move the cursor or rewrite what is on the screen, is dropped.
function ConvertTo-TegoShown([string]$Text) {
    return (($Text -replace "`r`n?", "`n") -replace '[\p{Cc}-[\n\t]]', '').Trim()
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
# ConvertTo-TegoQuoted is a value as one single-quoted PowerShell string. PowerShell ends such a string at any of four quote-like
# characters (the ASCII apostrophe and U+2018 to U+201B, which a profile folder such as O<U+2019>Brien holds) and takes the same
# character twice in a row as that character, so each of the four is doubled.
function ConvertTo-TegoQuoted([string]$Value) {
    return "'" + [regex]::Replace($Value, "['\u2018\u2019\u201A\u201B]", '$0$0') + "'"
}
# Get-TegoRemoveLine is the line a person pastes to delete the folder that is still there.
function Get-TegoRemoveLine([string]$Root) {
    return 'Remove-Item -LiteralPath ' + (ConvertTo-TegoQuoted $Root) + ' -Recurse -Force'
}
# The one pattern for a release name: v, three numbers, and an optional pre-release part of letters, digits, dots and hyphens that
# does not begin with a hyphen. No build metadata (+): no release has one. TEGO_VERSION and every tag read from the network
# pass through it before they reach a URL, a file name or the line printed for after a restart. A leading v is optional on input.
function Test-TegoVersionName([string]$Name) {
    return [bool]($Name -cmatch '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$')
}
# Compare-TegoDigits orders two strings of digits as numbers of any length: -1, 0 or 1.
function Compare-TegoDigits([string]$First, [string]$Second) {
    $a = $First.TrimStart('0'); $b = $Second.TrimStart('0')
    if ($a.Length -ne $b.Length) { return [Math]::Sign($a.Length - $b.Length) }
    return [Math]::Sign([string]::CompareOrdinal($a, $b))
}
# Test-TegoVersionOlder: First has lower SemVer precedence than Second (the three numbers, then the pre-release parts, a
# number before a word; a release is above its pre-releases), as semver_older in install.sh. Both pass Test-TegoVersionName.
function Test-TegoVersionOlder([string]$First, [string]$Second) {
    $aCore, $aPre = ($First -replace '^v', '') -split '-', 2
    $bCore, $bPre = ($Second -replace '^v', '') -split '-', 2
    $x = $aCore.Split('.'); $y = $bCore.Split('.')
    for ($i = 0; $i -lt 3; $i++) { $c = Compare-TegoDigits $x[$i] $y[$i]; if ($c) { return ($c -lt 0) } }
    if (!$aPre -or !$bPre) { return [bool]($aPre -and !$bPre) }
    $x = $aPre.Split('.'); $y = $bPre.Split('.')
    for ($i = 0; $i -lt $x.Count -and $i -lt $y.Count; $i++) {
        $xNumber = $x[$i] -match '^[0-9]+$'; $yNumber = $y[$i] -match '^[0-9]+$'
        if ($xNumber -and $yNumber) { $c = Compare-TegoDigits $x[$i] $y[$i] }
        elseif ($xNumber) { $c = -1 }
        elseif ($yNumber) { $c = 1 }
        else { $c = [string]::CompareOrdinal($x[$i], $y[$i]) }
        if ($c) { return ($c -lt 0) }
    }
    return ($x.Count -lt $y.Count)
}
# Get-TegoElevatedScript is the fixed text the administrator PowerShell runs, from -EncodedCommand. The only parts that vary
# are the wsl.exe arguments, and they must be from a fixed list: they are embedded as literals. Kept short on purpose: ShellExecute,
# which Start-Process -Verb RunAs goes through, is safest below about 2,000 characters of arguments (CreateProcess allows 32,767;
# cmd.exe 8,191); the encoded text is about 1,600. Exit codes: 0 done; 10 done, a restart is needed; 20 the WSL step failed
# (also after the --web-download try); 21 the helper itself failed.
function Get-TegoElevatedScript([string[]]$Arguments) {
    foreach ($a in $Arguments) { if ($a -cnotin @('--install','--no-distribution','--update')) { throw "unexpected wsl argument: $a" } }
    $list = '@(' + (($Arguments | ForEach-Object { "'$_'" }) -join ',') + ')'
    # The first line keeps the person's own module folder out of the administrator's commands, and wsl.exe comes from the
    # folder Windows names, not from a variable.
    $text = @'
$env:PSModulePath="$PSHOME\Modules"
$ErrorActionPreference='Stop'
try{
$w=Join-Path ([Environment]::SystemDirectory) 'wsl.exe'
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
        $hostPS = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell/v1.0/powershell.exe')
        $elevated = Start-Process -FilePath $hostPS -ArgumentList @('-NoLogo','-NoProfile','-EncodedCommand',$encoded) -Verb RunAs -Wait -PassThru
        $outcome = Get-TegoElevatedOutcome $elevated.ExitCode
        if (!$outcome.Ok) { Stop-TegoInstall 2 "$($outcome.Message) Next: right-click Start, choose Terminal (Admin), and run: $line. If that fails too, your organisation may block WSL or the Microsoft Store: ask whoever manages this PC." }
        $result = @{ Restart = $outcome.Restart }
        if ($result.Restart) {
            Write-Host '  Windows must restart now. Save your work and restart.'
            Write-Host '  After restarting, open PowerShell from Start and paste this line again:'
            $again = "irm https://github.com/$TegoRepository/releases/latest/download/install.ps1 | iex"
            # releases/latest never names a release candidate: a candidate's copy names its own installer.
            if ($TegoOwnRelease -like '*-*' -and (Test-TegoVersionName $TegoOwnRelease)) { $again = "irm https://github.com/$TegoRepository/releases/download/$TegoOwnRelease/install.ps1 | iex" }
            # A chosen version does not survive the restart (an environment variable set in this window is gone), so the line
            # carries it and fetches that version's own installer. Get-TegoRelease has not run yet: a value it would refuse
            # is not built into a URL here, and the person gets the plain line and that refusal after the restart.
            if (Test-TegoVersionName $env:TEGO_VERSION) {
                $settings = @()
                foreach ($name in @('TEGO_BASE_URL','TEGO_VERSION','TEGO_TEST_HTTP','TEGO_CHECKSUMS_SHA256','TEGO_YES')) {
                    $value = [Environment]::GetEnvironmentVariable($name)
                    if ($value) { $settings += ('$env:' + $name + '=' + (ConvertTo-TegoQuoted $value)) }
                }
                $base = "https://github.com/$TegoRepository/releases/download"
                if ($env:TEGO_BASE_URL) { $base = $env:TEGO_BASE_URL.TrimEnd('/') }
                $tag = $env:TEGO_VERSION
                if (!$tag.StartsWith('v')) { $tag = 'v' + $tag }
                $url = $base + '/' + $tag + '/install.ps1'
                $again = ($settings -join '; ') + "; irm " + (ConvertTo-TegoQuoted $url) + " | iex"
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
# Get-TegoHttpStatus is the status number the server answered with (404, 503), or 0 when it did not answer: PowerShell wraps
# a .NET method's failure, so the WebException that holds the response is found down the chain.
function Get-TegoHttpStatus($ErrorRecord) {
    for ($x = $ErrorRecord.Exception; $x; $x = $x.InnerException) {
        if ($x -is [Net.WebException] -and $x.Response) { return [int]$x.Response.StatusCode }
    }
    return 0
}
function Get-TegoDownloadHint($ErrorRecord, [string]$Url, [int]$Status) {
    $unreachable = $false
    for ($x = $ErrorRecord.Exception; $x; $x = $x.InnerException) {
        if ($x -is [Net.WebException] -and $x.Status -in @([Net.WebExceptionStatus]::NameResolutionFailure, [Net.WebExceptionStatus]::ConnectFailure, [Net.WebExceptionStatus]::Timeout, [Net.WebExceptionStatus]::ProxyNameResolutionFailure)) { $unreachable = $true }
    }
    if (Test-TegoTrustFailure $ErrorRecord) { return 'This computer does not trust the site: your network or a security program is replacing secure connections. Next: ask whoever manages the network to allow github.com, or use another network.' }
    if ($Status -eq 407) {
        if ($env:HTTPS_PROXY -or $env:https_proxy -or $env:HTTP_PROXY -or $env:http_proxy) { return 'The proxy named in HTTPS_PROXY wants a sign-in. Next: your Windows sign-in is not sent to it; if you choose, put your own credentials in its address (http://user:password@host:port) and run the same line again.' }
        return 'Your network proxy wants a sign-in. Next: sign in to it in your browser, then run the same line again.'
    }
    if ($Status -in @(403,429) -and $Url -match '/releases/latest$') { return 'GitHub refused the lookup of the latest version (a limit shared by everyone on this network). Next: choose the version yourself, for example $env:TEGO_VERSION=''v0.2.0'', and run the same line again.' }
    if ($Status -eq 403) { return 'The site refused the download. Next: try again in a few minutes; if it stays, a security program or network filter may be blocking it: ask whoever manages this PC.' }
    if ($unreachable) { return 'This computer cannot reach the site. Next: check the internet connection, a VPN or a proxy, then run the same line again.' }
    return 'The download kept breaking off before it finished. Next: check the internet connection (a VPN or a proxy can cut it), then run the same line again.'
}
# Assert-TegoAnsweredOverHttps stops before anything of an answer is kept when it did not come over https (the tests'
# TEGO_TEST_HTTP=1 allows http).
function Assert-TegoAnsweredOverHttps([Uri]$Uri) {
    if ($Uri.Scheme -eq 'https' -or ($env:TEGO_TEST_HTTP -eq '1' -and $Uri.Scheme -eq 'http')) { return }
    $from = $Uri.GetLeftPart([UriPartial]::Authority)
    Stop-TegoInstall 6 "A download was answered from $from, which is not https, so nothing was kept. Next: check the network (a proxy or a sign-in page can send a download elsewhere), then run the same line again."
}
# Save-TegoDownload fetches one URL to a file, in pieces, so a long download can show its progress. A failure is the
# WebException (with its Response when the server answered) or an IOException, the same shapes for both PowerShell editions.
function Save-TegoDownload([string]$Url, [string]$Destination, $Options, [string]$Label = '', [long]$Expected = 0, [switch]$Redirect) {
    $request = [Net.HttpWebRequest][Net.WebRequest]::Create($Url)
    $request.UserAgent = 'tego-installer'
    $request.Timeout = 300000
    $request.ReadWriteTimeout = 300000
    # -Redirect asks where a page sends a browser and does not go there: a small answer, waited for half a minute.
    if ($Redirect) { $request.AllowAutoRedirect = $false; $request.Timeout = 30000 }
    if ($Options -and $Options.Proxy) {
        $proxyUri = [Uri]$Options.Proxy
        $proxy = New-Object Net.WebProxy($proxyUri.GetLeftPart([UriPartial]::Authority))
        if ($proxyUri.UserInfo -match '^([^:]*):(.*)$') { $proxy.Credentials = New-Object Net.NetworkCredential([Uri]::UnescapeDataString($Matches[1]), [Uri]::UnescapeDataString($Matches[2])) }
        elseif ($Options.ProxyUseDefaultCredentials) { $proxy.UseDefaultCredentials = $true }
        $request.Proxy = $proxy
    }
    try { $response = $request.GetResponse() }
    catch {
        # PowerShell 7 reports a redirect that was not followed as a failure that carries the answer.
        $answer = $null
        for ($x = $_.Exception; $x -and $Redirect; $x = $x.InnerException) { if ($x -is [Net.WebException] -and $x.Response) { $answer = $x.Response } }
        if (!$answer -or [int]$answer.StatusCode -ge 400) { throw }
        $response = $answer
    }
    # Windows PowerShell 5.1 follows a redirect from https to plain http: what answered counts, not what was asked.
    try { Assert-TegoAnsweredOverHttps $response.ResponseUri } catch { $response.Dispose(); throw }
    if ($Redirect) {
        # The status and where it points, for the caller to judge.
        try { [IO.File]::WriteAllText($Destination, ('{0} {1}' -f [int]$response.StatusCode, $response.Headers['Location'])) }
        finally { $response.Dispose() }
        return
    }
    try {
        $total = $response.ContentLength
        $size = $total
        if ($size -le 0) { $size = $Expected }
        $show = ($Label -and $size -ge 20MB)
        $source = $response.GetResponseStream()
        $target = [IO.File]::Create($Destination)
        try {
            $buffer = New-Object byte[] 65536
            $written = [long]0
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $shown = -1.0
            while (($count = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $target.Write($buffer, 0, $count)
                $written += $count
                if ($show -and ($clock.Elapsed.TotalSeconds - $shown) -ge 1) {
                    $shown = $clock.Elapsed.TotalSeconds
                    $text = '  {0}: {1}% ({2} of {3} MB)' -f $Label, [Math]::Min(99, [int](100 * $written / $size)), [int]($written / 1MB), [int]($size / 1MB)
                    if (Test-TegoInPlace) { Write-TegoLive $text }
                    elseif ($null -eq $TegoLive.LastPrint -or ($clock.Elapsed.TotalSeconds - $TegoLive.LastPrint) -ge 8) { $TegoLive.LastPrint = $clock.Elapsed.TotalSeconds; Write-Host $text }
                }
            }
        } finally { $target.Dispose(); $source.Dispose() }
        if ($total -gt 0 -and $written -ne $total) { throw (New-Object IO.IOException('The connection closed before the whole file arrived.')) }
        if ($show) { $TegoLive.LastPrint = $null }
    } finally { $response.Dispose() }
}
# Receive-TegoFile downloads one file. A connection that drops or a server that is busy is tried up to three times (waits of
# 2 and 6 seconds, one line each); a missing file, a refusal or a distrusted certificate is not retried. What is printed never
# holds the server's page or an exception text: that detail is for -Verbose.
function Receive-TegoFile([string]$Url, [string]$Destination, [int]$MissingCode = 5, [string]$Label = '', [long]$Expected = 0, [string]$MissingText = '', [int]$FailCode = 6, [switch]$Redirect) {
    $options = Get-TegoWebOptions $Url
    $waits = @(2, 6)
    for ($attempt = 1; $true; $attempt++) {
        try {
            Save-TegoDownload $Url $Destination $options $Label $Expected -Redirect:$Redirect
            if (!(Test-Path -LiteralPath $Destination) -or (Get-Item -LiteralPath $Destination).Length -eq 0) {
                Stop-TegoInstall $FailCode 'A downloaded file is missing or empty. A security program may have removed it. Next: allow the download in that program (or pause it for a few minutes) and run the same line again.'
            }
            return
        } catch {
            if ($_.Exception.Data.Contains('TegoExitCode')) { throw }
            Clear-TegoLive
            $status = Get-TegoHttpStatus $_
            $deep = $_.Exception
            while ($deep.InnerException) { $deep = $deep.InnerException }
            Write-TegoDetail "Download of $Url failed: $($deep.Message)"
            if ($status -in @(404,410)) {
                if (!$MissingText) { $MissingText = 'A file the installer needs is not on GitHub for this version. Next: check the version in TEGO_VERSION, or try again in a few minutes.' }
                Stop-TegoInstall $MissingCode $MissingText
            }
            $again = ($status -eq 0 -or $status -ge 500 -or $status -in @(408,429)) -and $attempt -le $waits.Count
            $hint = Get-TegoDownloadHint $_ $Url $status
            if (Test-TegoTrustFailure $_) { $again = $false }
            if (!$again) { Stop-TegoInstall $FailCode $hint }
            Write-Host "  The download was interrupted. Trying again in $($waits[$attempt - 1]) seconds ($attempt of 3)."
            Start-Sleep -Seconds $waits[$attempt - 1]
            Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
        }
    }
}
# Get-TegoHash is the file's SHA-256 in lower-case hex, by .NET itself and not by Get-FileHash: that command is a script
# function of a module, and Windows PowerShell started from PowerShell 7 inherits a module path it cannot load its own
# modules from, so the command is "not recognized" there. The file may be a running program: it is opened to read only.
function Get-TegoHash([string]$Path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try { return ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant() }
    finally { $stream.Dispose(); $sha.Dispose() }
}
function Assert-TegoAsset([string]$Path, [string]$Name, [string]$Checksums) {
    if (!(Test-Path -LiteralPath $Path)) { Stop-TegoInstall 6 "$Name was downloaded but is gone. A security program may have removed it. Next: allow the download in that program (or pause it for a few minutes) and run the installer again." }
    $entries = [regex]::Matches($Checksums, ('(?m)^([0-9a-f]{64})  ' + [regex]::Escape($Name) + '\r?$'))
    if ($entries.Count -ne 1 -or (Get-TegoHash $Path) -ne $entries[0].Groups[1].Value) { Stop-TegoInstall 7 "Checksum mismatch or missing entry for $Name. No unchecked file was used. Next: retry the installer (a security program or a network filter can alter a download); if it repeats, report it at https://github.com/$TegoRepository/issues." }
}
# Confirm-TegoNotOlder stops before an older release that nobody named goes over a newer Tego, unless the person says
# yes; -Yes and TEGO_YES do not answer. The version in Tego's Linux counts, as `tego update` there moves it on, and the
# one this installer noted when Linux cannot say.
function Confirm-TegoNotOlder($Release, [string]$VersionFile) {
    $have = ''
    $said = Invoke-TegoWsl @('-d','tego','-u','tego','--exec','/home/tego/.local/bin/tego','version')
    if ($said.Code -eq 0 -and $said.Text -match '(?m)^tego=(\S+)') { $have = $Matches[1] }
    # What Linux says counts only when it has a version's shape.
    if (!(Test-TegoVersionName $have) -and (Test-Path -LiteralPath $VersionFile)) { $have = ([string](Get-Content -Raw -LiteralPath $VersionFile)).Trim() }
    if (!(Test-TegoVersionName $have) -or !(Test-TegoVersionOlder $Release.Tag $have)) { return }
    $words = "$($Release.From) ($($Release.Tag)) is older than the Tego you have ($have)"
    if (Test-TegoInteractive) {
        Write-TegoWrapped '  ' "$words."
        if (Confirm-TegoStep "Install $($Release.Tag) over it?" '' $true $true) { return }
    }
    Stop-TegoInstall 2 "$words, so nothing was changed. Next: to install $($Release.Tag) anyway, set `$env:TEGO_VERSION to $($Release.Tag) and run the same line again."
}
# Get-TegoInstallLine is the one line a person pastes to install the release Tag: its own installer address, with the
# version and any test setting it needs set first. The tag must pass Test-TegoVersionName before it is built into the line.
function Get-TegoInstallLine([string]$Tag, [string]$Base) {
    if (!$Tag.StartsWith('v')) { $Tag = 'v' + $Tag }
    $settings = @()
    foreach ($name in @('TEGO_BASE_URL','TEGO_TEST_HTTP','TEGO_CHECKSUMS_SHA256','TEGO_YES')) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($value) { $settings += ('$env:' + $name + '=' + (ConvertTo-TegoQuoted $value)) }
    }
    $settings += ('$env:TEGO_VERSION=' + "'" + $Tag + "'")
    $url = $Base.TrimEnd('/') + '/' + $Tag + '/install.ps1'
    return ($settings -join '; ') + "; irm " + (ConvertTo-TegoQuoted $url) + " | iex"
}
# Find-TegoWindowsRelease names the newest release that has Windows files (candidates included), from the releases list:
# one anonymous request, never fatal. Empty when it cannot be told.
function Find-TegoWindowsRelease([string]$Work) {
    try {
        $api = $env:TEGO_API_URL
        if (!$api) { $api = "https://api.github.com/repos/$TegoRepository/releases/latest" }
        $list = $api -replace '/latest$', '?per_page=15'
        $path = Join-Path $Work 'releases.json'
        # One plain try, nothing printed: a failed lookup only means the line below names the documented release.
        Save-TegoDownload $list $path (Get-TegoWebOptions $list)
        # Windows PowerShell 5.1 hands a JSON array over as one object: ForEach-Object unrolls it in both editions.
        $parsed = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json
        foreach ($release in @($parsed | ForEach-Object { $_ })) {
            $name = [string]$release.tag_name
            if ($release.draft -or !(Test-TegoVersionName $name)) { continue }
            if (@($release.assets | Where-Object { $_.name -ceq 'install.ps1' }).Count -gt 0) { return $name }
        }
    } catch { Clear-TegoLive }
    return ''
}
# Get-TegoLatestTag names GitHub's latest published release, or stops and says why. It asks the releases/latest page where
# it sends a browser (no API, so no limit shared by a network); TEGO_API_URL, when set, names a JSON document with a
# tag_name instead (a mirror, or a test).
function Get-TegoLatestTag([string]$Work) {
    $missing = 'GitHub does not list a latest release. Next: choose one yourself: set $env:TEGO_VERSION to a release name such as v0.2.0, then run the same line again.'
    if ($env:TEGO_API_URL) {
        $path = Join-Path $Work 'latest.json'
        Receive-TegoFile $env:TEGO_API_URL $path 5 '' 0 $missing
        $tag = [string](Get-Content -Raw -LiteralPath $path | ConvertFrom-Json).tag_name
    } else {
        $page = $env:TEGO_LATEST_URL
        if (!$page) { $page = "https://github.com/$TegoRepository/releases/latest" }
        if ($page -notmatch '^https://' -and !($env:TEGO_TEST_HTTP -eq '1' -and $page -match '^http://')) { Stop-TegoInstall 2 'TEGO_LATEST_URL requires HTTPS. Next: use an HTTPS address (HTTP needs the explicit TEGO_TEST_HTTP=1 test switch).' }
        $path = Join-Path $Work 'latest.txt'
        Receive-TegoFile $page $path 5 '' 0 $missing -Redirect
        $status, $location = (Get-Content -Raw -LiteralPath $path) -split ' ', 2
        if ([int]$status -lt 300 -or [int]$status -ge 400) { Stop-TegoInstall 6 'A web page answered instead of GitHub: a network login page or a proxy is in the way. Next: sign in to the network (or fix the proxy), then run the same line again.' }
        # Only the address the releases page itself gives is a release: <releases page>/tag/<version>.
        $prefix = ($page -replace '/latest$', '') + '/tag/'
        $tag = ''
        if ($location -and $location.StartsWith($prefix, [StringComparison]::Ordinal)) { $tag = $location.Substring($prefix.Length) }
    }
    if (!(Test-TegoVersionName $tag)) { Stop-TegoInstall 5 'No valid release tag. Next: set TEGO_VERSION=vX.Y.Z to a published release.' }
    return $tag
}
function Get-TegoRelease([string]$Work, [string]$Arch = 'AMD64') {
    $tag = $env:TEGO_VERSION
    $base = $env:TEGO_BASE_URL
    if (!$base) { $base = "https://github.com/$TegoRepository/releases/download" }
    if ($base -notmatch '^https://[^\s''"`]+$' -and !($env:TEGO_TEST_HTTP -eq '1' -and $base -match '^http://[^\s''"`]+$')) { Stop-TegoInstall 2 'TEGO_BASE_URL requires HTTPS. Next: use an HTTPS release URL (HTTP needs the explicit TEGO_TEST_HTTP=1 test switch).' }
    # Which release was taken when nobody named one; the question about an older one says it.
    $from = 'The latest release'
    if (!$tag) {
        # The newer of the latest published release and this installer's own, so a candidate's install line installs the
        # candidate and a copy saved long ago installs today's release. Its own too when the latest cannot be learned.
        if (!$TegoOwnRelease) { $tag = Get-TegoLatestTag $Work }
        else {
            if (!(Test-TegoVersionName $TegoOwnRelease)) { Stop-TegoInstall 5 'This copy of the installer names a release that is not a release version. Next: download the installer again, or set $env:TEGO_VERSION to a release name such as v0.2.0.' }
            $latest = ''
            $TegoLive.Quiet = $true
            try { $latest = Get-TegoLatestTag $Work } catch { Clear-TegoLive } finally { $TegoLive.Quiet = $false }
            if (!$latest) { Write-Host "  GitHub did not name the latest version. Installing $TegoOwnRelease, the release this installer belongs to." }
            $tag = $TegoOwnRelease
            if ($latest -and !(Test-TegoVersionOlder $latest $TegoOwnRelease)) { $tag = $latest }
            else { $from = 'This installer''s release' }
        }
    }
    if (!$tag -or !(Test-TegoVersionName ([string]$tag))) { Stop-TegoInstall 5 'No valid release tag. Next: set TEGO_VERSION=vX.Y.Z to a published release.' }
    if (!$tag.StartsWith('v')) { $tag = 'v' + $tag }
    $sumName = 'tego_' + $tag.Substring(1) + '_checksums.txt'
    $sumPath = Join-Path $Work $sumName
    $noRelease = 'There is no release named ' + $tag + '. Next: choose one from https://github.com/' + $TegoRepository + '/releases, set $env:TEGO_VERSION to its name, and run the same line again.'
    Receive-TegoFile "$base/$tag/$sumName" $sumPath 5 '' 0 $noRelease
    $digest = Get-TegoHash $sumPath
    if ($env:TEGO_CHECKSUMS_SHA256 -and $digest -ne $env:TEGO_CHECKSUMS_SHA256) { Stop-TegoInstall 7 'Pinned checksums digest differs. Next: obtain the intended release again.' }
    $verify = $env:TEGO_VERIFY
    if (!$verify) { $verify = 'auto' }
    $cosign = Get-Command cosign -ErrorAction SilentlyContinue
    $verified = $false
    if ($verify -eq 'cosign' -or ($verify -eq 'auto' -and $cosign)) {
        if (!$cosign) { Stop-TegoInstall 2 'TEGO_VERIFY=cosign needs cosign on PATH. Next: install cosign and retry.' }
        Receive-TegoFile "$base/$tag/$sumName.sigstore.json" "$sumPath.sigstore.json" 9
        $identity = "https://github.com/$TegoRepository/.github/workflows/release.yml@refs/tags/$tag"
        & cosign verify-blob --bundle "$sumPath.sigstore.json" --certificate-identity $identity --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' $sumPath
        if ($LASTEXITCODE -ne 0) { Stop-TegoInstall 9 'Release signature did not verify. Next: obtain an authentic release; installation stopped.' }
        $verified = $true
    } elseif ($verify -in @('auto','sha256')) {
        if ($base.StartsWith('https://')) { Write-TegoDetail 'The release checksums came over HTTPS; who published them was not checked (install cosign to check).' }
        else { Write-Host '  TEST ONLY: HTTP mirror; publisher identity and transport were not verified.' }
    } else { Stop-TegoInstall 2 'TEGO_VERIFY must be auto, sha256 or cosign. Next: choose one and rerun.' }
    $checksums = Get-Content -Raw -LiteralPath $sumPath
    $binaryArch = 'amd64'
    if ($Arch -eq 'ARM64') { $binaryArch = 'arm64' }
    $launcher = 'tego_' + $tag.Substring(1) + '_windows_' + $binaryArch + '.exe'
    # A release from before Windows support lists no Windows launcher: say so by name, with the line that works.
    if (!([regex]::IsMatch($checksums, ('(?m)^[0-9a-f]{64}  ' + [regex]::Escape($launcher) + '\r?$')))) {
        $newest = Find-TegoWindowsRelease $Work
        $lead = "paste this line to install ${newest}, the newest release for Windows:"
        if (!$newest) { $newest = 'v0.2.0'; $lead = 'paste this line to install v0.2.0:' }
        Stop-TegoInstall 5 ("Release $tag has no Windows installer: Windows support starts with v0.2.0. Next: $lead " + (Get-TegoInstallLine $newest $base))
    }
    $downloaded = (Get-Item -LiteralPath $sumPath).Length
    foreach ($asset in @('install.sh','install.ps1','windows-provision.sh','windows-entry.py',$launcher)) {
        $path = Join-Path $Work $asset
        Receive-TegoFile "$base/$tag/$asset" $path 5 'Downloading Tego'
        Assert-TegoAsset $path $asset $checksums
        $downloaded += (Get-Item -LiteralPath $path).Length
    }
    return @{ Tag = $tag; Base = $base; Digest = $digest; InstallerHash = (Get-TegoHash (Join-Path $Work 'install.sh')); Launcher = $launcher; Verified = $verified; Bytes = [long]$downloaded; From = $from }
}
function Get-TegoWslConfigPath { return Join-Path $env:USERPROFILE '.wslconfig' }
function Set-TegoWslg([string]$Root, [bool]$OptIn = $false) {
    if (!$OptIn) { Write-TegoDetail 'Kept Linux windows and sound settings. Optional: -DisableWslg turns them off for ALL your Linux installations.'; return }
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
# The user command path comes in small parts so each can be tested without the registry: reading it, deciding what to write (a
# pure function of what is there, what the install saved and the folder), and writing it.
function Get-TegoPathEntries([string]$Value) { return @($Value -split ';' | Where-Object { $_ -ne '' }) }
function Test-TegoPathEntry([string]$Entry, [string]$Bin) { return ($Entry.TrimEnd('\') -ieq $Bin.TrimEnd('\')) }
# The same entries in the same order, ignoring empty entries and case.
function Test-TegoSamePathEntries([string[]]$First, [string[]]$Second) {
    $a = @(Get-TegoPathEntries ($First -join ';'))
    $b = @(Get-TegoPathEntries ($Second -join ';'))
    if ($a.Count -ne $b.Count) { return $false }
    for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -ine $b[$i]) { return $false } }
    return $true
}
function Read-TegoUserPath {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        $existed = $key.GetValueNames() -contains 'Path'
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        if ($existed) { $kind = $key.GetValueKind('Path') }
        return @{ Existed = [bool]$existed; Value = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); Kind = [string]$kind }
    } finally { $key.Dispose() }
}
function Save-TegoUserPath([string]$Value, [string]$Kind, [bool]$Delete) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        if ($Delete) { $key.DeleteValue('Path', $false) }
        else { $key.SetValue('Path', $Value, [Enum]::Parse([Microsoft.Win32.RegistryValueKind], $Kind)) }
    } finally { $key.Dispose() }
}
# Test-TegoUserPathHas: Tego's folder is already an entry of the user command path. Unreadable is "no".
function Test-TegoUserPathHas([string]$Bin) {
    try { foreach ($entry in @(Get-TegoPathEntries (Read-TegoUserPath).Value)) { if (Test-TegoPathEntry $entry $Bin) { return $true } } } catch { return $false }
    return $false
}
# Get-TegoPathPlan: what to write. Current and Saved hold Existed, Value and Kind (Saved is what the install found, or $null).
# Adding leaves the value alone when Tego's entry is there, and otherwise appends it with no empty entry. Removing writes back
# exactly the saved value and kind when, apart from Tego's entry, the person changed nothing since the install (or deletes the
# value when there was none); after any later edit it takes out Tego's entry only and says so (Restored false, Saved present).
function Get-TegoPathPlan($Current, $Saved, [string]$Bin, [bool]$Remove) {
    $entries = @(Get-TegoPathEntries $Current.Value)
    if (!$Remove) {
        foreach ($entry in $entries) { if (Test-TegoPathEntry $entry $Bin) { return @{ Action = 'keep'; Restored = $false } } }
        return @{ Action = 'set'; Value = ((@($entries) + @($Bin)) -join ';'); Kind = $Current.Kind; Restored = $false }
    }
    $rest = @($entries | Where-Object { !(Test-TegoPathEntry $_ $Bin) })
    if ($Saved -and (Test-TegoSamePathEntries $rest @(Get-TegoPathEntries ([string]$Saved.Value)))) {
        # The saved file is the person's own and can be edited: it is believed only as far as it can do no harm. The value is deleted
        # only when it was not there before AND nothing but Tego's entry is left; the kind is taken only when it is one Windows uses
        # for a command path.
        if (!$Saved.Existed -and $rest.Count -eq 0) { return @{ Action = 'delete'; Restored = $true } }
        if ($Saved.Existed) {
            $kind = [string]$Saved.Kind
            $ignored = (@('ExpandString', 'String') -ccontains $kind) -eq $false
            if ($ignored) { $kind = [string]$Current.Kind }
            return @{ Action = 'set'; Value = [string]$Saved.Value; Kind = $kind; Restored = $true; KindIgnored = $ignored }
        }
    }
    $value = (@([string]$Current.Value -split ';' | Where-Object { !(Test-TegoPathEntry $_ $Bin) })) -join ';'
    if ($value -eq '' -and $Saved -and !$Saved.Existed) { return @{ Action = 'delete'; Restored = $false } }
    return @{ Action = 'set'; Value = $value; Kind = $Current.Kind; Restored = $false }
}
function Set-TegoUserPath([string]$Bin, [bool]$Remove) {
    $current = Read-TegoUserPath
    $state = Join-Path (Split-Path $Bin -Parent) 'path-before.json'
    $saved = $null
    if (Test-Path -LiteralPath $state) { try { $saved = Get-Content -Raw -LiteralPath $state | ConvertFrom-Json } catch { $saved = $null } }
    elseif (!$Remove) {
        # What the install found, without Tego's own entry if an earlier run left it there.
        $found = (@([string]$current.Value -split ';' | Where-Object { !(Test-TegoPathEntry $_ $Bin) })) -join ';'
        @{ Existed = $current.Existed; Value = $found; Kind = $current.Kind } | ConvertTo-Json | Set-Content -LiteralPath $state -Encoding UTF8
    }
    $plan = Get-TegoPathPlan $current $saved $Bin $Remove
    if ($plan.Action -eq 'set') { Save-TegoUserPath $plan.Value $plan.Kind $false }
    elseif ($plan.Action -eq 'delete') { Save-TegoUserPath '' '' $true }
    if ($plan.KindIgnored) { Write-Host '  The kind saved for your Windows command path is not one Windows uses for it, so the path kept the kind it has now.' }
    if ($Remove -and $saved -and !$plan.Restored) { Write-Host '  Your Windows command path was changed after Tego was installed, so only the tego entry was taken out of it.' }
    $launcher = Join-Path $Bin 'tego.exe'
    if (Test-Path -LiteralPath $launcher) { & $launcher __path-changed }
    if (!$Remove) { if (!(@($env:PATH -split ';') -contains $Bin)) { $env:PATH = $Bin + ';' + $env:PATH } }
    else { $env:PATH = (($env:PATH -split ';' | Where-Object { $_ -ne $Bin }) -join ';') }
}

# The dashboard relay (tego.exe __relay, docs/adr/0123) runs the installed tego.exe, which Windows keeps open while
# it runs. Stop it before that file is replaced or removed: only the process relay.json names, still running that
# file with the recorded start time. Never fatal: removal also ends it when its Linux side is unregistered.
function Stop-TegoRelay([string]$Root) {
    $record = Join-Path $Root 'relay.json'
    if (!(Test-Path -LiteralPath $record)) { return }
    $relay = $null; $p = $null
    try {
        $relay = Get-Content -Raw -LiteralPath $record | ConvertFrom-Json
        $p = Get-Process -Id ([int]$relay.pid) -ErrorAction Stop
    } catch {
        Write-TegoDetail 'The dashboard connection was not running.'
    }
    if ($p) {
        # For a process an administrator started, an ordinary window is not told all of these, or may not end it. The
        # record stays then: that relay still runs.
        $start = $null
        try { $start = [string]$p.StartTime.ToFileTimeUtc() } catch { $start = $null }
        $refused = !$start -or ($start -eq [string]$relay.start -and !$p.Path)
        if (!$refused -and $start -eq [string]$relay.start -and $p.Path -eq (Join-Path $Root 'bin\tego.exe')) {
            try {
                Stop-Process -Id $p.Id -Force -ErrorAction Stop
                [void]$p.WaitForExit(10000)
                Write-Host '  Stopped the dashboard connection. tego dashboard starts it again.'
            } catch { $refused = [bool](Get-Process -Id $p.Id -ErrorAction SilentlyContinue) }
        }
        if ($refused) {
            Write-Host "  The dashboard's connection was started from an administrator window. Run tego dashboard --stop there."
            return
        }
    }
    Remove-Item -LiteralPath $record -Force -ErrorAction SilentlyContinue
}

# Copy-TegoLauncher puts the new tego.exe in its place. Windows does not let a running program's file be written over
# and does let it be renamed, so a tego.exe that another window holds open is moved aside: the next install deletes it,
# and so does the removal with the rest of the folder.
function Copy-TegoLauncher([string]$From, [string]$To) {
    try { Copy-Item -LiteralPath $From -Destination $To -Force; return } catch {
        if (!(Test-Path -LiteralPath $To)) { throw }
    }
    $aside = Join-Path (Split-Path $To -Parent) ('tego-old-' + [Guid]::NewGuid().ToString('N') + '.exe')
    try { Move-TegoFile $To $aside } catch { Stop-TegoInstall 8 'Tego is open in another window. Close it, then run the same line again.' }
    try { Copy-Item -LiteralPath $From -Destination $To -Force } catch {
        # Back to the program that was there, over whatever part of the new one was written.
        Remove-Item -LiteralPath $To -Force -ErrorAction SilentlyContinue
        Move-TegoFile $aside $To
        throw
    }
}
# Remove-TegoMovedAside deletes what earlier updates moved aside; one that still runs stays for the next time.
function Remove-TegoMovedAside([string]$Bin) {
    foreach ($item in @(Get-ChildItem -LiteralPath $Bin -Force -ErrorAction SilentlyContinue)) {
        if ($item.Name -cmatch '^tego-old-[0-9a-f]{32}\.exe$') { Remove-Item -LiteralPath $item.FullName -Force -ErrorAction SilentlyContinue }
    }
}

function Add-TegoCommand([string]$Work, [string]$Root, [string]$Launcher) {
    $bin = Join-Path $Root 'bin'
    # A second run finds the command on the path already: that is a line, not a question.
    if (Test-TegoUserPathHas $bin) { Write-TegoOk 'The tego command is already on your Windows command path.' }
    elseif (!(Confirm-TegoStep 'Add the tego command to Windows, so you can type tego?' 'run the installer again and accept the command step.')) {
        Write-Host '  Skipped the command. Nothing was added to your Windows command path.'
        return $false
    }
    [void](New-Item -ItemType Directory -Force -Path $bin)
    Copy-Item -LiteralPath (Join-Path $Work 'install.ps1') -Destination (Join-Path $Root 'install.ps1') -Force
    $installed = Join-Path $bin 'tego.exe'
    $staged = Join-Path $Work $Launcher
    Remove-TegoMovedAside $bin
    if (!(Test-Path -LiteralPath $installed) -or (Get-TegoHash $installed) -ne (Get-TegoHash $staged)) {
        Stop-TegoRelay $Root
        Copy-TegoLauncher $staged $installed
        if (!(Test-Path -LiteralPath $installed)) { Stop-TegoInstall 8 'tego.exe was removed right after it was copied. A security program probably quarantined it. Next: allow tego.exe in that program (it is checksummed against the release) and run the installer again.' }
    }
    foreach ($name in @('tego.ps1','tego.cmd','tego-windows.ps1')) {
        $legacy = Join-Path $bin $name
        if (Test-Path -LiteralPath $legacy) { Remove-Item -LiteralPath $legacy -Force }
    }
    Set-TegoUserPath $bin $false
    Write-TegoOk "Installed in $Root"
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

# Test-TegoWindowKeepsPath says whether the command path this installer sets is still there in the window the person
# types in next: the pasted line runs in their own PowerShell window, which keeps it; a saved file or a line given to
# powershell -Command at a prompt runs in a process that ends. Unknown is "no": the exact line is printed then.
function Test-TegoWindowKeepsPath([bool]$FromFile) {
    if ($FromFile) { return $false }
    try {
        $self = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId=" + $PID)
        return !([string]$self.CommandLine -match '(?i)\s-(c|command|encodedcommand|ec|file|f)(\s|:|$)')
    } catch { return $false }
}
# Get-TegoNextSteps is what the installer's closing lines say to type. PowerShell takes & before a quoted path and cmd does
# not know it (& was unexpected at this time), so the line for this window is the one for the shell the installer came from.
function Get-TegoNextSteps([string]$Exe, [bool]$FromCmd, [bool]$KeepsPath = $false) {
    $lines = @('Next: tego setup')
    if ($KeepsPath) { return $lines }
    $line = '  & "' + $Exe + '" setup'
    if ($FromCmd) { $line = '  "' + $Exe + '" setup' }
    return $lines + @('  This window does not know the command yet. Open a new window, or type:', $line)
}

function Test-TegoAtTerminal { return ((Test-TegoInteractive) -and ![Console]::IsOutputRedirected) }
# Test-TegoAskSetup says whether the closing may offer to run tego setup: a person at the window, no -Yes, no CI job, not
# as administrator, typing tego finds no other program, and no rules of an agent are saved in Tego's Linux yet.
function Test-TegoAskSetup([string]$Exe) {
    if ($TegoYes -or $env:CI -or !(Test-TegoAtTerminal) -or (Test-TegoElevated)) { return $false }
    $found = Get-Command tego -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found -and [IO.Path]::GetFullPath($found.Source) -ne [IO.Path]::GetFullPath($Exe)) { return $false }
    $saved = Invoke-TegoWsl @('-d','tego','-u','tego','--exec','/bin/ls','/home/tego/.config/tego/agents')
    return !($saved.Code -eq 0 -and $saved.Text -match '\.yaml')
}

# Request-TegoSetup asks whether to set up a first agent and prints the closing lines on anything but a yes. Everything is
# installed by then: a window that cannot be asked gets the lines, not a failed install. The finally block prints them
# after a Ctrl-C at the question too, which no catch sees.
function Request-TegoSetup([string[]]$Closing) {
    $yes = $false
    try {
        try { $yes = Confirm-TegoStep 'Set up your first agent now?' 'type: tego setup' } catch { Write-TegoDetail "The question could not be asked: $_" }
    } finally {
        if (!$yes) { foreach ($line in $Closing) { Write-Host $line } }
    }
    return $yes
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
# The folder Windows keeps a running image in must be emptied first: Get-TegoMoveTarget names a file for it on its own volume
# (the temp folder when that is the same drive, else beside the install folder), unguessable (a random name), never an existing file.
function Get-TegoMoveTarget([string]$Root, [bool]$Beside = $false) {
    $name = 'tego-removed-' + [Guid]::NewGuid().ToString('N') + '.exe'
    $temp = [IO.Path]::GetTempPath()
    $dir = Split-Path $Root -Parent
    if (!$Beside -and ([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($Root)) -ieq [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($temp)))) { $dir = $temp }
    return Join-Path $dir $name
}
# Move-TegoFile is the one place a file is moved, so a test can stand in for Windows refusing it.
function Move-TegoFile([string]$From, [string]$To) { [IO.File]::Move($From, $To) }
# Move-TegoLauncherAway moves the installed launcher out of the folder and returns what the helper needs to know it again
# (path, size, SHA-256), or $null when it is not there or cannot be moved (the folder removal then says what is left).
function Move-TegoLauncherAway([string]$Root) {
    $script:TegoMoveError = ''
    $script:TegoLauncherSeen = $null
    $exe = Join-Path $Root 'bin/tego.exe'
    if (!(Test-Path -LiteralPath $exe)) { return $null }
    try {
        $size = (Get-Item -LiteralPath $exe -Force).Length
        $hash = Get-TegoHash $exe
    } catch { $script:TegoMoveError = $_.Exception.Message; return $null }
    $script:TegoLauncherSeen = @{ Size = [long]$size; Hash = [string]$hash }
    # A scanner can hold the file for a moment, and a temporary folder can refuse it. So the move is tried for about three
    # seconds: into the temporary folder first, then beside the install folder.
    for ($i = 0; $i -lt 12; $i++) {
        $target = Get-TegoMoveTarget $Root ($i -ge 6)
        try {
            Move-TegoFile $exe $target
            return @{ Path = $target; Size = [long]$size; Hash = [string]$hash }
        } catch {
            $script:TegoMoveError = $_.Exception.Message
            Write-TegoDetail "Windows said: $($_.Exception.Message)"
            if ($i -lt 11) { Start-Sleep -Milliseconds 250 }
        }
    }
    return $null
}
# Remove-TegoFolder empties the folder item by item and removes it, tries again for a moment (a scanner can hold a file
# briefly), then looks. It returns the paths still there: none when the folder is gone. It never calls Remove-Item -Recurse:
# Windows PowerShell 5.1 goes through a junction or symbolic link inside the folder and deletes what the link points to.
function Remove-TegoFolder([string]$Root) {
    $script:TegoRemoveError = ''
    for ($i = 0; $i -lt 5; $i++) {
        $said = $false
        foreach ($item in @(Get-TegoFolderItems $Root)) {
            # A folder or a link to one: [IO.Directory]::Delete takes a link away and leaves its target.
            if ($item.PSIsContainer) { try { [IO.Directory]::Delete($item.FullName, $false) } catch { } ; continue }
            # Only a file's own refusal is the reason worth showing: a folder that will not go is just not empty yet.
            try { Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop } catch {
                $script:TegoRemoveError = $_.Exception.Message
                if (!$said) { $said = $true; Write-TegoDetail "Windows said: $($_.Exception.Message)" }
            }
        }
        try { [IO.Directory]::Delete($Root, $false) } catch { }
        if (!(Test-Path -LiteralPath $Root)) { return @() }
        if ($i -lt 4) { Start-Sleep -Milliseconds 400 }
    }
    $left = @(Get-TegoFolderItems $Root | Where-Object { !$_.PSIsContainer } | ForEach-Object { $_.FullName })
    if ($left.Count -eq 0) { $left = @($Root) }
    return $left
}
# Get-TegoFolderItems lists what is in a folder, deepest first. It never looks inside a link to another folder: the link
# itself is listed, and deleting it leaves what it points to. A folder that is itself a link lists nothing.
function Get-TegoFolderItems([string]$Dir) {
    $self = Get-Item -LiteralPath $Dir -Force -ErrorAction SilentlyContinue
    if ($self -and ($self.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return @() }
    $out = @()
    foreach ($item in @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue)) {
        if ($item.PSIsContainer -and !($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $out += @(Get-TegoFolderItems $item.FullName) }
        $out += $item
    }
    return $out
}
# Get-TegoMovedCleanupScript is the helper's whole program. It deletes ONE literal file, the one this run moved, and only while
# it is still that file (a plain file with that name pattern, the same size and SHA-256); anything else is left alone. It
# first waits for the exact launcher (pid and start time) to end, then tries for a minute.
function Get-TegoMovedCleanupScript([string]$Path, [long]$Size, [string]$Hash, [int]$ProcessId, [long]$Start) {
    if ([IO.Path]::GetFileName($Path) -cnotmatch '^tego-removed-[0-9a-f]{32}\.exe$') { throw 'not a moved launcher name' }
    if ($Hash -cnotmatch '^[0-9a-f]{64}$') { throw 'not a SHA-256' }
    $script = @'
$ErrorActionPreference='SilentlyContinue'
$p=Get-Process -Id @PID@
if ($p -and $p.StartTime.ToFileTimeUtc() -eq @START@) { [void]$p.WaitForExit(900000) }
$f=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('@PATH@'))
for ($i=0; $i -lt 120; $i++) {
    $item=Get-Item -LiteralPath $f -Force
    if (!$item) { break }
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne @SIZE@) { break }
    $h=''; try { $s=[IO.File]::Open($f,'Open','Read','ReadWrite,Delete'); try { $h=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($s)) -replace '-','') } finally { $s.Dispose() } } catch { }
    if ($h -ine '@HASH@') { break }
    try { Remove-Item -LiteralPath $f -Force -ErrorAction Stop; break } catch { Start-Sleep -Milliseconds 500 }
}
'@
    return $script.Replace('@PID@', [string]$ProcessId).Replace('@START@', [string]$Start).Replace('@SIZE@', [string]$Size).Replace('@HASH@', $Hash).Replace('@PATH@', [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Path)))
}
# Start-TegoMovedCleanup starts that helper outside this window's job where it can (a WMI process belongs to no window,
# terminal or remote session), else as an ordinary hidden process. It returns 'cim', 'process' or '' (not started).
function Start-TegoMovedCleanup($Moved, [int]$ProcessId, [long]$Start) {
    try { $script = Get-TegoMovedCleanupScript $Moved.Path $Moved.Size $Moved.Hash $ProcessId $Start } catch { return '' }
    return Start-TegoCleanupProcess $script
}
# Get-TegoInPlaceCleanupScript is the helper for a launcher that could not be moved aside: it waits for the exact launcher to
# end, deletes that ONE file where it is (the installed tego.exe, and only while it has the same size and SHA-256), then
# removes its folder and the install folder when each is empty. It deletes nothing else and follows no link.
function Get-TegoInPlaceCleanupScript([string]$Root, [long]$Size, [string]$Hash, [int]$ProcessId, [long]$Start) {
    if ($Hash -cnotmatch '^[0-9a-f]{64}$') { throw 'not a SHA-256' }
    $script = @'
$ErrorActionPreference='SilentlyContinue'
$p=Get-Process -Id @PID@
if ($p -and $p.StartTime.ToFileTimeUtc() -eq @START@) { [void]$p.WaitForExit(900000) }
$root=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('@ROOT@'))
$bin=Join-Path $root 'bin'
$f=Join-Path $bin 'tego.exe'
$ours=$true
for ($i=0; $i -lt 120; $i++) {
    $item=Get-Item -LiteralPath $f -Force
    if (!$item) { break }
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne @SIZE@) { $ours=$false; break }
    $h=''; try { $s=[IO.File]::Open($f,'Open','Read','ReadWrite,Delete'); try { $h=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($s)) -replace '-','') } finally { $s.Dispose() } } catch { }
    if ($h -ine '@HASH@') { $ours=$false; break }
    try { Remove-Item -LiteralPath $f -Force -ErrorAction Stop; break } catch { Start-Sleep -Milliseconds 500 }
}
if ($ours) {
    foreach ($d in @($bin, $root)) {
        $item=Get-Item -LiteralPath $d -Force
        if ($item -and $item.PSIsContainer -and !($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and @(Get-ChildItem -LiteralPath $d -Force).Count -eq 0) { [IO.Directory]::Delete($d, $false) }
    }
}
'@
    return $script.Replace('@PID@', [string]$ProcessId).Replace('@START@', [string]$Start).Replace('@SIZE@', [string]$Size).Replace('@HASH@', $Hash).Replace('@ROOT@', [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Root)))
}
function Start-TegoInPlaceCleanup([string]$Root, $Seen, [int]$ProcessId, [long]$Start) {
    if (!$Seen) { return '' }
    try { $script = Get-TegoInPlaceCleanupScript $Root $Seen.Size $Seen.Hash $ProcessId $Start } catch { return '' }
    return Start-TegoCleanupProcess $script
}
# Start-TegoCleanupProcess starts a helper script outside this window's job where it can, else as an ordinary hidden process.
function Start-TegoCleanupProcess([string]$script) {
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
    $exe = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    try {
        $made = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = ('"' + $exe + '" -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand ' + $encoded) } -ErrorAction Stop
        if ($made.ReturnValue -eq 0) { return 'cim' }
    } catch { Write-TegoDetail "The cleanup could not start outside this window: $($_.Exception.Message)" }
    try { [void](Start-Process -FilePath $exe -ArgumentList @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encoded) -WindowStyle Hidden -PassThru); return 'process' } catch { return '' }
}
# Clear-TegoLeftover: an earlier uninstall (v0.2.0-rc.4 and before) could leave the files below in the install folder with no
# Tego Linux registered. Such a folder, with this installer's marker, is this installer's own: its known files go, so the install
# starts clean. Nothing else in the folder is touched, and a folder with an interrupted import is left to its own handling.
function Clear-TegoLeftover([string]$Root) {
    $marker = Join-Path $Root 'installer-owned'
    if (!(Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath (Join-Path $Root 'distro'))) { return }
    $bin = Join-Path $Root 'bin'
    $names = @('bin/tego.exe', 'install.ps1', 'installed-version', 'relay.json', 'relay.log')
    # The saved path value is stale (and goes) only when Tego's entry is no longer on the path.
    if (!(Test-TegoUserPathHas $bin)) { $names += 'path-before.json' }
    $found = @($names | Where-Object { Test-Path -LiteralPath (Join-Path $Root $_) })
    if ($found.Count -eq 0) { return }
    Stop-TegoRelay $Root
    foreach ($name in $found) {
        $path = Join-Path $Root $name
        if (!(Test-Path -LiteralPath $path)) { continue } # stopping the relay removes its record itself
        try { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
        catch { Stop-TegoInstall 8 "An earlier removal left $path and it cannot be deleted now. Next: close any window or program that uses it, then run the same line again." }
    }
    if ((Test-Path -LiteralPath $bin) -and @(Get-ChildItem -LiteralPath $bin -Force).Count -eq 0) { Remove-Item -LiteralPath $bin -Force }
    Write-TegoOk "Cleaned the files an earlier removal left in $Root"
}
# Get-TegoCopyLine is the line a person pastes to copy one project out of Tego's Linux. Its files are not looked at in
# File Explorer, and it leaves out what Windows or git would act on: shortcuts, desktop.ini, .git and junctions.
function Get-TegoCopyLine([string]$Project) {
    return 'robocopy "\\wsl$\tego\home\tego\' + $Project + '" "$HOME\' + $Project + '" /E /XJ /R:1 /W:1 /XD .git /XF .git *.lnk *.url desktop.ini'
}
# Write-TegoCopyOut gives the copy line for the projects in Tego's Linux. The names come from that Linux and go into a
# line a person pastes, so only letters, digits, spaces, dots, hyphens and underscores are taken as they are.
function Write-TegoCopyOut {
    $listed = Invoke-TegoWsl @('-d','tego','-u','tego','--exec','/bin/ls','-1p','/home/tego')
    $names = @('<project>')
    if ($listed.Code -eq 0) {
        $folders = @($listed.Text -split '\r?\n' | Where-Object { $_.EndsWith('/') } | ForEach-Object { $_.TrimEnd('/') })
        if ($folders.Count -eq 0) { return }
        $names = @($folders | Where-Object { $_ -cmatch '^[\p{L}\p{Nd}_]([\p{L}\p{M}\p{Nd}_ .-]*[\p{L}\p{M}\p{Nd}_-])?\z' })
        if ($names.Count -ne $folders.Count -and $names.Count -le 3) { $names += '<project>' }
    }
    Write-TegoWrapped '  ' 'To keep a project, answer no and copy it to Windows first, into a folder that is not there yet:' '  '
    $first = $names
    if ($names.Count -gt 3) { $first = @($names[0]) }
    foreach ($name in $first) { Write-Host ('    ' + (Get-TegoCopyLine $name)) }
    if ($names.Count -gt 3) { Write-Host '  and the same for the others.' }
    Write-TegoWrapped '  ' "The project's .git folder is left out, because git on Windows runs what is written in it." '  '
}
function Remove-TegoWindows([string]$Root) {
    # The projects go with Tego's Linux, so how to take one out is said before the question that deletes them.
    if (!$TegoRemovalYes -and (Test-TegoInteractive) -and (Test-TegoRegistration $Root)) { Write-TegoCopyOut }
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
    # Windows keeps a running image open and refuses to delete it, but lets it be moved on its own volume. So the running launcher
    # is moved out of the folder to one uniquely named file, the whole folder is deleted here and now, and only that one file is
    # left for a helper that waits for the launcher to end. Nothing depends on a process that outlives this window.
    $moved = $null
    if ($LauncherPid -gt 0) { $moved = Move-TegoLauncherAway $Root }
    $left = @(Remove-TegoFolder $Root)
    $helper = ''
    if ($moved) { $helper = Start-TegoMovedCleanup $moved $LauncherPid $start }
    $launcher = [IO.Path]::GetFullPath((Join-Path $Root 'bin/tego.exe'))
    if (!$moved -and $LauncherPid -gt 0 -and $left.Count -eq 1 -and [IO.Path]::GetFullPath($left[0]) -ieq $launcher) {
        # Windows would not let the running program be moved either. Everything else is gone; the program and its folder go
        # once this command has ended, by a helper that deletes that one file and the two folders when they are empty.
        $helper = Start-TegoInPlaceCleanup $Root $script:TegoLauncherSeen $LauncherPid $start
        Write-Host '  OK Removed Tego''s Linux, its projects and records, and the tego command from your command path. WSL and your other Linux installations remain.'
        $why = ''
        if ($script:TegoMoveError) { $why = " (Windows said: $($script:TegoMoveError))" }
        Write-TegoWrapped '  ' ("The running tego.exe could not be moved aside$why, so it is still here until this command ends:")
        Write-Host ('    ' + $launcher)
        if ($helper -ne '') { Write-TegoWrapped '  ' 'It and its folder go away by themselves a moment later. If they are still there, run:' }
        else { Write-TegoWrapped '  ' 'Once this window is closed, run:' }
        Write-Host ('    ' + (Get-TegoRemoveLine $Root))
        return
    }
    if ($left.Count -gt 0) {
        $shown = (@($left | Select-Object -First 8) -join ', ')
        if ($left.Count -gt 8) { $shown += (" and {0} more" -f ($left.Count - 8)) }
        $said = ''
        if ($script:TegoRemoveError) { $said = " Windows said: $($script:TegoRemoveError)" }
        Stop-TegoInstall 8 ("Tego's Linux and its command are removed, but the folder $Root is still there. Left: $shown.$said Next: close any window or program that uses them, then run: " + (Get-TegoRemoveLine $Root))
    }
    Write-Host '  OK Removed Tego, its projects, records and Windows command. WSL and your other Linux installations remain.'
    # The moved file's path stands on a line of its own, whole and without a full stop after it, so it can be copied.
    if ($moved -and $helper -ne '') { Write-TegoWrapped '  ' 'The running tego.exe was moved to this file. It goes away by itself a moment after this command ends; you can also delete it:'; Write-Host ('    ' + $moved.Path) }
    elseif ($moved) { Write-TegoWrapped '  ' 'The running tego.exe was moved to this file. Delete it once this window is closed:'; Write-Host ('    ' + $moved.Path) }
}

function Invoke-TegoInstall([bool]$AcceptAll = $false, [bool]$Remove = $false, [bool]$GlobalWslg = $false, [bool]$FromFile = $false) {
    $TegoYes = $AcceptAll -or (!$Remove -and $env:TEGO_YES -eq '1')
    $TegoRemovalYes = $Remove -and $AcceptAll
    $work = $null
    $tlsBefore = $null
    # Constrained Language Mode refuses method calls on most types and New-Object of most types. So this stop comes first,
    # outside the try, and uses only Write-Host and return; a test reads this path's syntax tree for anything the mode refuses.
    if ((Get-TegoLanguageMode) -ne 'FullLanguage') {
        Write-Host '  X A policy limits PowerShell here (Constrained Language Mode), so this cannot run.'
        Write-Host '  Do this: ask whoever manages this PC to allow it, or to install WSL for you.'
        Write-Host '  Nothing was changed.'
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
        $installedBefore = (Test-Path -LiteralPath (Join-Path $root 'bin/tego.exe')) -and (Test-TegoRegistration $root)
        $versionFile = Join-Path $root 'installed-version'
        Write-Host 'Tego keeps AI agents inside rules and records what they do.'
        if ($installedBefore) { Write-Host 'Tego is already installed here. This checks it and updates it: about 2 minutes.' }
        else { Write-Host 'This sets up Tego inside Windows, in its own Linux: about 600 MB, about 5 minutes.' }
        if (Test-TegoElevated) { Write-Host '  Running as administrator is not needed; Tego is set up for this window''s account.' }
        if ($platform.Build -lt 19044) { Stop-TegoInstall 3 "Your Windows (build $($platform.Build)) is too old for WSL 2. Next: open Settings > Windows Update, install updates (Windows 10 needs version 21H2 or later), restart, and run this again." }
        if ($platform.SMode) { Stop-TegoInstall 3 'Windows is in S mode, which runs only Microsoft Store apps, so Tego cannot be installed. Next: open Settings > System > Activation, choose Switch out of S mode (free; it cannot be undone), then run this again.' }
        Write-TegoDetail "OK Windows build $($platform.Build) is recent enough"
        if ($platform.Arch -notin @('AMD64','ARM64')) { Stop-TegoInstall 4 'Tego supports x64 and arm64. Next: use a supported Windows machine.' }
        Write-TegoDetail 'OK 64-bit PC'
        if (!$platform.Virtualization) { Stop-TegoInstall 3 'Your PC cannot run Linux yet. Next: enable Intel VT-x or AMD-V (SVM) in BIOS/UEFI setup, then restart and run this again; your PC maker has instructions.' }
        Write-TegoDetail 'OK Virtualization is on'
        $version = Get-TegoWslVersion
        # Source-audited floor, not a claim that old flags first appeared here.
        if (!$version -or $version -lt [version]'2.6.3') {
            if (!(Update-TegoWsl ([bool]$version))) { return 2 }
            $version = Get-TegoWslVersion
            if (!$version -or $version -lt [version]'2.6.3') { Stop-TegoInstall 2 'WSL is still unavailable or too old. Next: open Terminal (Admin) from Start and run wsl --update, then rerun this installer.' }
        }
        Write-TegoDetail "OK WSL (the Windows Linux feature) $version"
        $listed = Invoke-TegoWsl @('--list','--quiet')
        if ($listed.Code -ne 0) { Stop-TegoInstall 8 'Windows could not list its Linux installations. Next: run wsl --status, then run the same line again.' }
        $exists = @($listed.Text -split '\r?\n' | ForEach-Object { $_.Trim() }) -contains 'tego'
        $marker = Join-Path $root 'installer-owned'
        if ($exists -and !(Test-TegoRegistration $root)) { Stop-TegoInstall 8 'The name tego belongs to another installation. Nothing was changed. Next: inspect wsl --list --verbose; wsl --unregister tego deletes it and ALL its files if you choose to remove it.' }
        Write-TegoOk 'Windows can run Tego'
        $question = 'Set up Tego now? Your other Linux installations are kept.'
        if ($exists) { $question = 'Update Tego now? Your other Linux installations are kept.' }
        if (!(Confirm-TegoStep $question 'run the same line again in PowerShell when you are ready.')) { Write-Host '  Nothing was changed.'; return 2 }
        if ($exists -and !(Test-Path -LiteralPath $marker)) { [IO.File]::WriteAllText($marker, 'tego-windows-installer-v1') }
        if (!$exists) { Clear-TegoLeftover $root }
        if ($exists -and (Get-TegoDistroVersion) -eq 1) {
            Write-Host "  Tego's Linux is on WSL 1, which cannot run Tego's protection. It can be converted to WSL 2; your files are kept and it takes a few minutes."
            if (!(Confirm-TegoStep 'Convert it to WSL 2 now?' 'run: wsl --set-version tego 2, then rerun this installer.')) { Write-Host '  Nothing was changed.'; return 2 }
            $converted = Invoke-TegoWsl @('--set-version','tego','2')
            if ($converted.Code -ne 0) { Write-TegoDetail "Windows said: $($converted.Text.Trim())"; Stop-TegoInstall 8 "Converting to WSL 2 failed (exit status $($converted.Code)). Next: run wsl --set-version tego 2 yourself, then run the same line again." }
            Write-TegoOk 'Tego now runs on WSL 2'
        }
        # The Linux disk goes under the install folder (5 GB); the downloads go to the temp folder (1 GB), maybe another drive.
        foreach ($need in @(@{ Path = $root; Bytes = 5GB; Name = 'your Windows drive' }, @{ Path = [IO.Path]::GetTempPath(); Bytes = 1GB; Name = 'the drive for temporary files' })) {
            $free = Get-TegoFreeSpace $need.Path
            if ($free -ge 0 -and $free -lt $need.Bytes) { Stop-TegoInstall 3 ("Tego needs at least {0} GB free on {1} ({2} GB is free). Next: free space there (Settings > System > Storage), then run the same line again." -f ($need.Bytes / 1GB), $need.Name, [Math]::Round($free / 1GB, 1)) }
        }
        $work = Join-Path ([IO.Path]::GetTempPath()) ('tego-install-' + [Guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $work)
        $release = Get-TegoRelease $work $platform.Arch
        $downloaded = [long]$release.Bytes
        $image = $null
        if (!$exists) {
            $imageArch = 'amd64'
            $imageHash = 'bb415d824822c4b878125729af451a5d18fb13d1cf5cbed9a7393ad64ac6039e'
            if ($platform.Arch -eq 'ARM64') { $imageArch = 'arm64'; $imageHash = '74478b5024d9047397ba79d17c27f73caf85ada4988f88cffc2892d65e6a806b' }
            $image = Join-Path $work 'ubuntu.wsl'
            $imageUrl = "https://releases.ubuntu.com/24.04.5/ubuntu-24.04.5-wsl-amd64.wsl"
            if ($imageArch -eq 'arm64') { $imageUrl = 'https://cdimages.ubuntu.com/releases/24.04.5/release/ubuntu-24.04.5-wsl-arm64.wsl' }
            Receive-TegoFile $imageUrl $image 5 'Downloading Linux' 0 'The Linux image is not on its download site any more. Next: tell us at the Tego issues page.' 5
            if ((Get-TegoHash $image) -ne $imageHash) { Stop-TegoInstall 7 'Ubuntu image SHA-256 differs from the release pin. Next: retry; no distribution was imported.' }
            $downloaded += (Get-Item -LiteralPath $image).Length
        }
        $label = 'Downloaded Tego'
        if (!$exists) { $label = 'Downloaded Tego and Linux' }
        Write-TegoOk ('{0} ({1} MB)' -f $label, [Math]::Max(1, [int][Math]::Round($downloaded / 1MB)))
        if ($release.Verified) { Write-TegoOk "The publisher's signature on the release is valid" }
        Write-TegoOk "The download matches the release's checksums"
        $wasRunning = $false
        if ($exists) {
            # Asked before anything starts Tego's Linux: the repair below must not take such a start for the person's work.
            $running = Invoke-TegoWsl @('--list','--running','--quiet')
            if ($running.Code -ne 0) { Stop-TegoInstall 8 'Windows could not say which Linux installations are running. Next: run wsl --status, then run the same line again.' }
            $wasRunning = @($running.Text -split '\r?\n' | ForEach-Object { $_.Trim() }) -contains 'tego'
            if (!$env:TEGO_VERSION) { Confirm-TegoNotOlder $release $versionFile }
        }
        $workLabel = "Setting up Linux"
        if ($exists) { $workLabel = "Checking Tego's Linux" }
        Start-TegoWorking $workLabel
        if (!$exists) {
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
            if ($result.Code -ne 0) { Write-TegoDetail "Windows said: $($result.Text.Trim())"; Stop-TegoInstall 8 "Windows could not create Tego's Linux (exit status $($result.Code)). Next: if it names virtualization, turn it on in the BIOS/UEFI setup of this PC (VT-x or AMD-V; software cannot do that); otherwise run wsl --status, restart if requested, then run the same line again." }
        }
        $provision = Get-Content -Raw -LiteralPath (Join-Path $work 'windows-provision.sh')
        $entry = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $work 'windows-entry.py')))
        $needsRestart = $true
        if ($exists) {
            $check = Invoke-TegoWsl @('--distribution','tego','--user','root','--exec','bash','-s','--',$entry,'check') $provision
            if ($check.Code -notin @(0,10)) { Write-TegoDetail "Linux said: $(ConvertTo-TegoShown $check.Text)"; Stop-TegoInstall 8 'Tego could not check its Linux settings. Next: run wsl --status, then run the same line again.' }
            $needsRestart = $check.Code -eq 10
            if ($needsRestart -and $wasRunning -and !(Confirm-TegoStep 'This repair changes Linux startup settings and must stop all work running in Tego. Stop it now? Recommended: no.' 'save your work in Tego and rerun this installer.' $true $true)) {
                Write-Host '  Nothing in Tego was changed.'; return 2
            }
        }
        $result = Invoke-TegoWsl @('--distribution','tego','--user','root','--exec','bash','-s','--',$entry) $provision
        if ($result.Code -ne 0) { Write-TegoDetail "Linux said: $(ConvertTo-TegoShown $result.Text)"; Stop-TegoInstall 8 "Setting up Linux failed (exit status $($result.Code)). Next: run the same line again; if it stops again, run it with `$env:TEGO_VERBOSE='1' set first to see why." }
        if ($needsRestart) {
            Write-TegoDetail "Restarting Tego's Linux to apply its startup settings."
            $result = Invoke-TegoWsl @('--terminate','tego')
            if ($result.Code -ne 0) { Write-TegoDetail "Windows said: $($result.Text.Trim())"; Stop-TegoInstall 8 'Tego could not restart its Linux. Next: run wsl --terminate tego, then run the same line again.' }
        }
        $fields = @($release.Tag,$release.Base,$release.Digest,$release.InstallerHash,([string]($env:TEGO_TEST_HTTP -eq '1')),([string]$TegoYes))
        $encoded = @($fields | ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_)) })
        $result = Invoke-TegoWsl (@('--distribution','tego','--user','tego','--exec','/usr/local/lib/tego/windows-entry','--install') + $encoded)
        Stop-TegoWorking
        # Tego's own words from Linux are shown when something is wrong (or with -Verbose); a success needs no extra line.
        $said = ConvertTo-TegoShown $result.Text
        if ($said -and ($result.Code -ne 0 -or (Test-TegoVerbose))) { Write-Host $said } elseif ($result.Code -ne 0) { Write-Host '  (Linux gave no message.)' }
        $added = $false
        if ($result.Code -in @(0,211,212)) {
            if ($result.Code -eq 0) {
                $linuxLine = "Tego's Linux is set up"
                if ($exists) { $linuxLine = 'Already installed: updated and checked' }
                if ($exists -and (Test-Path -LiteralPath $versionFile) -and ((Get-Content -Raw -LiteralPath $versionFile).Trim() -eq $release.Tag)) { $linuxLine = 'Already up to date: checked' }
                Write-TegoOk $linuxLine
            }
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
        if ($result.Code -ne 0) { Stop-TegoInstall 8 "Linux installation did not finish (exit status $($result.Code)). Its message is printed above. Next: fix what it names (a download or a network error is the usual cause; a VPN or proxy can block Linux's own downloads) and run the same line again." }
        if ($added) { [IO.File]::WriteAllText($versionFile, [string]$release.Tag, [Text.Encoding]::ASCII) }
        Write-Host ''
        Write-Host ('Tego is installed. (' + $release.Tag + ')')
        $closing = @('Next: wsl -d tego -u tego --exec /usr/local/lib/tego/windows-entry W10=')
        $exe = Join-Path $root 'bin/tego.exe'
        $keepsPath = $false
        if ($added) {
            $keepsPath = Test-TegoWindowKeepsPath $FromFile
            $closing = @(Get-TegoNextSteps $exe (Test-TegoFromCmd) $keepsPath)
        }
        $ask = $added -and (Test-TegoAskSetup $exe)
        if (!$ask) { foreach ($line in $closing) { Write-Host $line } }
        if (!$release.Verified -and $release.Base.StartsWith('https://')) {
            Write-Host "Optional extra check of who published it: https://github.com/$TegoRepository/blob/main/docs/INSTALL.md#check-the-publisher-windows"
            Write-TegoDetail 'To check it yourself, install cosign (https://docs.sigstore.dev) and run the installer with $env:TEGO_VERIFY=''cosign''.'
        }
        if ($ask) {
            Write-Host ''
            if (!$keepsPath) { Write-Host '  This window does not know the tego command yet. New windows do.' }
            if (Request-TegoSetup $closing) { $TegoGuide.Setup = $exe; $TegoGuide.Closing = $closing }
        }
        return 0
    } catch {
        $stopCode = $_.Exception.Data['TegoExitCode']
        if ($null -ne $stopCode) { return [int]$stopCode }
        # Only Write-Host here: this block can run in a mode that refuses method calls.
        Write-Host ''
        Write-Host '  X The install stopped before it finished.'
        Write-Host '  Do this: run the same line again. If it stops again, run it with $env:TEGO_VERBOSE=''1'' set'
        Write-Host '    first and send what it prints to the Tego issues page.'
        if ($Verbose -or $env:TEGO_VERBOSE -eq '1') { Write-Host "  Detail: $_" }
        return 8
    } finally {
        Stop-TegoWorking
        if ($null -ne $tlsBefore) { [Net.ServicePointManager]::SecurityProtocol = $tlsBefore }
        if ($work -and (Test-Path -LiteralPath $work)) { Remove-Item -Recurse -Force -LiteralPath $work }
    }
}
if (!$LoadOnly) {
    $code = Invoke-TegoInstall -AcceptAll ([bool]$Yes) -Remove ([bool]$Uninstall) -GlobalWslg ([bool]$DisableWslg) -FromFile ([bool]$MyInvocation.MyCommand.ScriptBlock.File)
    # The install's own result stays the line's: setup's exit status is not the installer's.
    if ($TegoGuide.Setup) {
        # A program that was blocked or removed since it was installed does not start: the closing lines are said then.
        try { & $TegoGuide.Setup setup } catch {
            Write-Host '  X The setup could not start.'
            foreach ($line in $TegoGuide.Closing) { Write-Host $line }
        }
    }
    if ($MyInvocation.MyCommand.ScriptBlock.File) { exit $code }
    $global:LASTEXITCODE = $code
}
} @args
