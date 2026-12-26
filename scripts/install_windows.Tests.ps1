# SPDX-License-Identifier: AGPL-3.0-only
# Tests that stand a shell script in for wsl.exe or run python3 are for a Linux host: they are skipped on Windows, where the real wsl.exe exists.
$OnWindowsHost = ($PSVersionTable.PSEdition -eq 'Desktop') -or ($IsWindows -eq $true)
BeforeAll {
    $source = Get-Content -Raw (Join-Path $PSScriptRoot 'install.ps1')
    $body = $source.Substring($source.IndexOf('& {') + 3)
    $body = $body.Substring(0, $body.LastIndexOf('} @args'))
    . ([scriptblock]::Create($body)) -LoadOnly
    # Some tests set SystemRoot to a scratch folder: their Describe puts it back after each, or on Windows the next test cannot load its own libraries.
    $script:OriginalSystemRoot = $env:SystemRoot
    # The PowerShell that runs these tests starts the real-subprocess ones: powershell.exe in Windows PowerShell, pwsh in PowerShell 7.
    $script:PsHost = Join-Path $PSHOME 'pwsh'
    if ($PSVersionTable.PSEdition -eq 'Desktop') { $script:PsHost = Join-Path $PSHOME 'powershell.exe' }
}
Describe 'dedicated Windows install state machine (Linux stand-ins)' {
    AfterEach { $env:SystemRoot = $script:OriginalSystemRoot }
    BeforeEach {
        $script:Calls = New-Object 'System.Collections.Generic.List[string]'
        $script:Root = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $script:Version = [version]'2.6.3'
        $script:Existing = $false
        $script:Failure = ''
        $script:Platform = @{Build=26100;Arch='AMD64';Virtualization=$true}
        $env:TEGO_YES = ''
        $env:TEGO_VERIFY = 'sha256'
        Mock Get-TegoPlatform { return $script:Platform }
        Mock Get-TegoWslVersion { return $script:Version }
        Mock Get-TegoInstallRoot { return $script:Root }
        Mock Get-TegoLanguageMode { return 'FullLanguage' }
        Mock Test-TegoElevated { return $false }
        # The last question is asked only at a terminal: the cases about it say they are at one.
        Mock Test-TegoAtTerminal { return $false }
        Mock Get-TegoDistroVersion { return 2 }
        Mock Set-TegoWslg {}
        Mock Test-TegoRegistration { return Test-Path (Join-Path $script:Root 'installer-owned') }
        Mock Restore-TegoWslg {}
        Mock Set-TegoUserPath { $script:Calls.Add('path:'+$Remove) }
        Mock Confirm-TegoStep { return $true }
        Mock Start-Process {
            return @{ExitCode=10}
        }
        Mock Get-TegoRelease {
            foreach ($asset in @('install.ps1','windows-provision.sh','windows-entry.py')) {
                Copy-Item (Join-Path $PSScriptRoot $asset) (Join-Path $Work $asset)
            }
            [IO.File]::WriteAllText((Join-Path $Work 'tego_0.2.0_windows_amd64.exe'),'native fixture')
            return @{Launcher='tego_0.2.0_windows_amd64.exe';Tag='v0.2.0';Base='https://mirror.invalid';Digest=('a'*64);InstallerHash=('b'*64);From='The latest release'}
        }
        Mock Receive-TegoFile { [IO.File]::WriteAllText($Destination,'image fixture') }
        Mock Get-TegoHash { return 'bb415d824822c4b878125729af451a5d18fb13d1cf5cbed9a7393ad64ac6039e' }
        Mock Invoke-TegoWsl {
            $line = $Arguments -join ' '
            $script:Calls.Add($line)
            if ($script:Failure -and $line.Contains($script:Failure)) { return @{Code=1;Text='fixture failure'} }
            if ($line -eq '--list --quiet') {
                $names = "Ubuntu-24.04`nDebian"
                if ($script:Existing) { $names += "`ntego" }
                return @{Code=0;Text=$names}
            }
            return @{Code=0;Text='Tego protection: landlock'}
        }
    }
    It 'creates only tego, closes host channels, installs a command, and carries the release digest' {
        Invoke-TegoInstall $true | Should -Be 0
        ($script:Calls -join "`n") | Should -Match '--import tego'
        ($script:Calls -join "`n") | Should -Match '--terminate tego'
        ($script:Calls -join "`n") | Should -Not -Match '--shutdown|--set-default|--distribution Ubuntu'
        Test-Path (Join-Path $script:Root 'bin/tego.exe') | Should -BeTrue
        Test-Path (Join-Path $script:Root 'bin/tego-windows.ps1') | Should -BeFalse
        Test-Path (Join-Path $script:Root 'bin/tego.ps1') | Should -BeFalse
        (Get-Content -Raw (Join-Path $script:Root 'bin/tego.exe')) | Should -Be 'native fixture'
        (Get-Content -Raw (Join-Path $PSScriptRoot 'install.ps1')) | Should -Not -Match 'Set-ExecutionPolicy'
        $call = @($script:Calls | Where-Object { $_ -match 'windows-entry --install' })[0]
        $call | Should -Match ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('a'*64)))
        $provision = Get-Content -Raw (Join-Path $PSScriptRoot 'windows-provision.sh')
        $provision | Should -Match 'enabled=false'
        $provision | Should -Match 'mountFsTab=false'
        $provision | Should -Match 'appendWindowsPath=false'
        $provision | Should -Not -Match 'NOPASSWD|usermod.*sudo'
    }
    It 'repairs an existing owned distribution and a missing command without importing or touching Ubuntu' {
        $script:Existing=$true
        [void](New-Item -ItemType Directory -Force $script:Root)
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        Invoke-TegoInstall $true | Should -Be 0
        Invoke-TegoInstall $true | Should -Be 0
        ($script:Calls -join "`n") | Should -Not -Match '--import|Ubuntu-24.04.*--exec'
        Test-Path (Join-Path $script:Root 'bin/tego.exe') | Should -BeTrue
    }
    It 'sends the yes on to the installer in Linux, and only a yes: <Word>' -TestCases @(
        @{All=$true;Yes='';Word='True'}, @{All=$false;Yes='1';Word='True'}, @{All=$false;Yes='';Word='False'}
    ) {
        param($All,$Yes,$Word)
        $env:TEGO_YES=$Yes
        Invoke-TegoInstall $All | Should -Be 0
        $call = @($script:Calls | Where-Object { $_ -match 'windows-entry --install' })[0]
        ($call -split ' ')[-1] | Should -Be ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Word)))
    }
    It 'accepts TEGO_YES as well as the file switch' {
        $env:TEGO_YES='1'
        Mock Confirm-TegoStep { return [bool]$TegoYes }
        Invoke-TegoInstall | Should -Be 0
        Test-Path (Join-Path $script:Root 'bin/tego.exe') | Should -BeTrue
    }
    It 'refuses a pre-existing distribution without an ownership marker' {
        $script:Existing=$true
        Invoke-TegoInstall $true | Should -Be 8
        $script:Calls.Count | Should -Be 1
    }
    It 'stops after WSL installation or updating and gives reboot instructions' {
        $script:Version=$null
        $env:SystemRoot=$TestDrive
        Invoke-TegoInstall $true | Should -Be 2
        Should -Invoke Start-Process -Times 1 -ParameterFilter { $Verb -eq 'RunAs' -and $FilePath -match 'powershell.exe$' }
        $script:Calls.Count | Should -Be 0
        $script:Version=[version]'0.67.6'
        Invoke-TegoInstall $true | Should -Be 2
        Should -Invoke Start-Process -Times 2 -ParameterFilter { $Verb -eq 'RunAs' }
    }
    It 'explains the administrator prompt before elevation and prints the restart action' {
        $script:Version=$null
        $env:SystemRoot=$TestDrive
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Start-Process {
            ($script:Messages -join "`n") | Should -Match 'administrator permission'
            return @{ExitCode=10}
        }
        Invoke-TegoInstall $true | Should -Be 2
        ($script:Messages -join "`n") | Should -Match 'Windows must restart now'
        $script:Messages[-1] | Should -Match 'irm .*install.ps1.*iex'
        Should -Invoke Invoke-TegoWsl -Times 0
    }
    It 'keeps a chosen version in the line to paste after the restart' -TestCases @(
        @{Version='v0.2.0-rc.1';Base='';Line='$env:TEGO_VERSION=''v0.2.0-rc.1''; irm ''https://github.com/{repo}/releases/download/v0.2.0-rc.1/install.ps1'' | iex'},
        @{Version='0.2.0-rc.1';Base='';Line='$env:TEGO_VERSION=''0.2.0-rc.1''; irm ''https://github.com/{repo}/releases/download/v0.2.0-rc.1/install.ps1'' | iex'},
        @{Version='v0.2.0';Base='https://mirror.invalid/tego/';Line='$env:TEGO_BASE_URL=''https://mirror.invalid/tego/''; $env:TEGO_VERSION=''v0.2.0''; irm ''https://mirror.invalid/tego/v0.2.0/install.ps1'' | iex'},
        @{Version='v1;bad';Base='';Line='irm https://github.com/{repo}/releases/latest/download/install.ps1 | iex'},
        @{Version='';Base='https://mirror.invalid/tego';Line='irm https://github.com/{repo}/releases/latest/download/install.ps1 | iex'}
    ) {
        # The line is read by a person after Windows has restarted: nothing set in this window is left, so the line itself
        # must name the version and fetch that version's installer. A value the installer would refuse is never built into it.
        $script:Version=$null
        $env:SystemRoot=$TestDrive
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        $names=@('TEGO_VERSION','TEGO_BASE_URL','TEGO_TEST_HTTP','TEGO_CHECKSUMS_SHA256')
        $saved=@{}; foreach ($name in $names) { $saved[$name]=[Environment]::GetEnvironmentVariable($name) }
        try {
            foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name,$null) }
            if ($Version) { $env:TEGO_VERSION=$Version }
            if ($Base) { $env:TEGO_BASE_URL=$Base }
            Invoke-TegoInstall $true | Should -Be 2
        } finally { foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name,$saved[$name]) } }
        ($script:Messages -join "`n") | Should -Match 'Windows must restart now'
        $script:Messages[-1].Trim() | Should -BeExactly $Line.Replace('{repo}',$TegoRepository)
        Should -Invoke Invoke-TegoWsl -Times 0
    }
    It 'does not elevate or import when the WSL question is declined' {
        $script:Version=$null
        Mock Confirm-TegoStep { return $false }
        Invoke-TegoInstall | Should -Be 2
        Should -Invoke Start-Process -Times 0
        $script:Calls.Count | Should -Be 0
    }
    It 'does not create anything when distribution creation is declined' {
        Mock Confirm-TegoStep { return $false }
        Invoke-TegoInstall | Should -Be 2
        Should -Invoke Get-TegoRelease -Times 0
        Test-Path $script:Root | Should -BeFalse
    }
    It 'can decline adding a Windows command after provisioning' {
        Mock Confirm-TegoStep { return $Question -notmatch 'so you can type tego' }
        Invoke-TegoInstall | Should -Be 0
        Test-Path (Join-Path $script:Root 'bin/tego.exe') | Should -BeFalse
    }
    It 'closes with the headline and the next step, and gives the exact line for this window only when the command is not found here' -ForEach @(
        @{FromCmd=$false;Keeps=$true},
        @{FromCmd=$false;Keeps=$false},
        @{FromCmd=$true;Keeps=$false}
    ) {
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        $script:FromCmd=$FromCmd
        $script:Keeps=$Keeps
        Mock Test-TegoFromCmd { return $script:FromCmd }
        Mock Test-TegoWindowKeepsPath { return $script:Keeps }
        Invoke-TegoInstall $true | Should -Be 0
        $exe=Join-Path $script:Root 'bin/tego.exe'
        $text=$script:Messages -join "`n"
        $text | Should -Match '(?m)^Tego is installed\. \(v0\.2\.0\)$'
        $text | Should -Match '(?m)^Next: tego setup$'
        $lines=@($script:Messages | Where-Object { $_ -match 'tego\.exe' -and $_ -match ' setup$' })
        if ($Keeps) { $lines.Count | Should -Be 0 }
        else {
            $lines.Count | Should -Be 1
            if ($FromCmd) { $lines[0] | Should -Be ('  "'+$exe+'" setup') }
            else { $lines[0] | Should -Be ('  & "'+$exe+'" setup') }
            $text | Should -Match 'does not know the command yet'
        }
    }
    It 'names no shell to type in when the command was not added' {
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Confirm-TegoStep { return $Question -notmatch 'so you can type tego' }
        Invoke-TegoInstall | Should -Be 0
        ($script:Messages -join "`n") | Should -Not -Match 'tego.exe" setup|Open a new window'
    }
    It 'places a diagnostic command without claiming ready when Linux checks refuse' -ForEach @(
        @{Readiness=211;Diagnostic='doctor'}, @{Readiness=212;Diagnostic='setup --json'}
    ) {
        $script:ReadinessCode=$Readiness
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Invoke-TegoWsl {
            $line=$Arguments -join ' '
            $script:Calls.Add($line)
            if($line -eq '--list --quiet'){return @{Code=0;Text='Ubuntu-24.04'}}
            if($line -match 'windows-entry --install '){return @{Code=$script:ReadinessCode;Text='Linux check refused'}}
            return @{Code=0;Text='fixture'}
        }
        Invoke-TegoInstall $true | Should -Be 8
        Test-Path (Join-Path $script:Root 'bin/tego.exe') | Should -BeTrue
        ($script:Messages -join "`n") | Should -Not -Match 'Type this.*start|OK Linux install'
        ($script:Messages[-3..-1] -join ' ') | Should -Match ('Do this:.*'+[regex]::Escape($Diagnostic))
    }
    It 'reports unsupported build, architecture and virtualization with the matching Linux exit scheme' {
        $script:Platform.Build=18362
        Invoke-TegoInstall $true | Should -Be 3
        $script:Platform.Build=26100
        $script:Platform.Arch='x86'
        Invoke-TegoInstall $true | Should -Be 4
        $script:Platform.Arch='AMD64'
        $script:Platform.Virtualization=$false
        Invoke-TegoInstall $true | Should -Be 3
        $script:Calls.Count | Should -Be 0
    }
    It 'stops with one line each for S mode, Constrained Language Mode and too little disk, before anything changes' {
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        $script:Platform.SMode=$true
        Invoke-TegoInstall $true | Should -Be 3
        ($script:Messages -join "`n") | Should -Match 'S mode'
        $script:Platform.SMode=$false
        Mock Get-TegoLanguageMode { return 'ConstrainedLanguage' }
        Invoke-TegoInstall $true | Should -Be 3
        ($script:Messages -join "`n") | Should -Match 'Constrained Language Mode'
        Mock Get-TegoLanguageMode { return 'FullLanguage' }
        Mock Get-TegoFreeSpace { return 2GB }
        Invoke-TegoInstall $true | Should -Be 3
        ($script:Messages -join "`n") | Should -Match 'at least 5 GB free on your Windows drive \(2 GB is free\)'
        Mock Get-TegoFreeSpace { return -1 }
        Invoke-TegoInstall $true | Should -Be 0
        $script:Calls.Count | Should -BeGreaterThan 0
    }
    It 'says the build number when Windows is too old, and notes an elevated window' {
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Test-TegoElevated { return $true }
        $script:Platform.Build=19043
        Invoke-TegoInstall $true | Should -Be 3
        ($script:Messages -join "`n") | Should -Match 'build 19043'
        ($script:Messages -join "`n") | Should -Match 'Running as administrator is not needed'
    }
    It 'offers the Windows feature step when the virtual machine cannot start, then imports once more' {
        $script:Imports=0
        Mock Invoke-TegoWsl {
            $line=$Arguments -join ' '
            $script:Calls.Add($line)
            if ($line -eq '--list --quiet') { return @{Code=0;Text="Debian"} }
            if ($line -match '^--import') { $script:Imports++; if ($script:Imports -eq 1) { return @{Code=-1;Text='Error code: Wsl/Service/CreateInstance/CreateVm/HCS/0x80370102'} } }
            return @{Code=0;Text='Tego protection: landlock'}
        }
        Mock Start-Process {
            return @{ExitCode=0}
        }
        $env:SystemRoot=$TestDrive
        Invoke-TegoInstall $true | Should -Be 0
        $script:Imports | Should -Be 2
        Should -Invoke Start-Process -Times 1 -ParameterFilter { $Verb -eq 'RunAs' }
    }
    It 'stops with the restart line when enabling the feature needs a restart, and asks first (declined: nothing runs)' {
        Mock Invoke-TegoWsl {
            $script:Calls.Add($Arguments -join ' ')
            if (($Arguments -join ' ') -eq '--list --quiet') { return @{Code=0;Text="Debian"} }
            if ($Arguments[0] -eq '--import') { return @{Code=-1;Text='0x80370114'} }
            return @{Code=0;Text=''}
        }
        Mock Confirm-TegoStep { if ($Question -match 'Install or update') { return $false }; return $true }
        Invoke-TegoInstall $true | Should -Be 2
        Should -Invoke Start-Process -Times 0
    }
    It 'says plainly when Windows did not give administrator permission' {
        $script:Version=$null
        $env:SystemRoot=$TestDrive
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Start-Process { throw (New-Object InvalidOperationException('refused', (New-Object ComponentModel.Win32Exception(1223)))) }
        Invoke-TegoInstall $true | Should -Be 2
        ($script:Messages -join "`n") | Should -Match 'did not give administrator permission'
        ($script:Messages -join "`n") | Should -Match 'Nothing was changed'
    }
    It 'retries the WSL step from its GitHub release where the Store or Windows Update is blocked' {
        $script:Version=$null
        $env:SystemRoot=$TestDrive
        $script:Helper=''
        Mock Start-Process {
            $script:Helper=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($ArgumentList[-1]))
            return @{ExitCode=10}

        }
        Invoke-TegoInstall $true | Should -Be 2
        $script:Helper | Should -Match "--web-download"
        $script:Helper | Should -Match "-notin 0,3010,1641"
    }
    It 'asks, then converts a Tego Linux that is on WSL 1, and declining changes nothing' {
        $script:Existing=$true
        [void](New-Item -ItemType Directory -Force $script:Root)
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        Mock Get-TegoDistroVersion { return 1 }
        Mock Confirm-TegoStep { if ($Question -match 'WSL 2') { return $false }; return $true }
        Invoke-TegoInstall $true | Should -Be 2
        @($script:Calls | Where-Object { $_ -match '--set-version' }).Count | Should -Be 0
        Mock Confirm-TegoStep { return $true }
        Invoke-TegoInstall $true | Should -Be 0
        @($script:Calls | Where-Object { $_ -eq '--set-version tego 2' }).Count | Should -Be 1
    }
    It 'brings the Linux installer status and message through' {
        Mock Invoke-TegoWsl {
            $line=$Arguments -join ' '
            $script:Calls.Add($line)
            if ($line -eq '--list --quiet') { return @{Code=0;Text="Debian"} }
            if ($line -match 'windows-entry --install|windows-entry\s+--install') { return @{Code=23;Text='curl: (6) could not resolve host'} }
            return @{Code=0;Text=''}
        }
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Invoke-TegoInstall $true | Should -Be 8
        ($script:Messages -join "`n") | Should -Match 'could not resolve host'
        ($script:Messages -join "`n") | Should -Match 'exit status 23'
    }
    It 'ends with status 2 wherever it printed the command instead of asking (nothing was done, the person must act)' -ForEach @(
        @{Name='WSL missing';Question='Install or update';Setup='missing'},
        @{Name='set up';Question='Set up Tego now';Setup='fresh'},
        @{Name='convert from WSL 1';Question='Convert it to WSL 2';Setup='wsl1'},
        @{Name='stop running Tego';Question='stop all work';Setup='running'},
        @{Name='removal';Question='Delete Tego';Setup='removal'}
    ) {
        $script:Declined=$Question
        Mock Confirm-TegoStep { if ($Question -match $script:Declined) { return $false }; return $true }
        $removal=$false
        if ($Setup -eq 'missing') { $script:Version=$null; $env:SystemRoot=$TestDrive }
        if ($Setup -in @('wsl1','running','removal')) {
            $script:Existing=$true
            [void](New-Item -ItemType Directory -Force $script:Root)
            Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        }
        if ($Setup -eq 'wsl1') { Mock Get-TegoDistroVersion { return 1 } }
        if ($Setup -eq 'removal') { $removal=$true }
        if ($Setup -eq 'running') {
            Mock Invoke-TegoWsl {
                $line=$Arguments -join ' '
                $script:Calls.Add($line)
                if ($line -eq '--list --quiet' -or $line -eq '--list --running --quiet') { return @{Code=0;Text='tego'} }
                if ($line -match 'bash -s .* check$') { return @{Code=10;Text='settings differ'} }
                return @{Code=0;Text='fixture'}
            }
        }
        Invoke-TegoInstall $false $removal | Should -Be 2
        Should -Invoke Confirm-TegoStep -Times 1 -ParameterFilter { $Question -match $script:Declined }
        @($script:Calls | Where-Object { $_ -match '--unregister|--import|--set-version|--terminate' }).Count | Should -Be 0
    }
    It 'stops on each native failure and permits rerunning the installer' -ForEach @(
        @{Fail='--list';Expected=8}, @{Fail='--import';Expected=8},
        @{Fail='bash -s';Expected=8}, @{Fail='--terminate';Expected=8}, @{Fail='--install ';Expected=8}
    ) {
        $script:Failure=$Fail
        Invoke-TegoInstall $true | Should -Be $Expected
        $script:Calls[-1] | Should -Match ([regex]::Escape($Fail))
        Test-Path (Join-Path $script:Root 'bin/tego.exe') | Should -BeFalse
    }
    It 'rejects a mismatched image before import (with the valid image case above as control)' {
        Mock Get-TegoHash { return '0'*64 }
        Invoke-TegoInstall $true | Should -Be 7
        @($script:Calls | Where-Object { $_ -match '--import|--install ' }).Count | Should -Be 0
    }
    It 'requires fresh explicit removal consent even with TEGO_YES left by installation' {
        [void](New-Item -ItemType Directory -Force $script:Root)
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        $env:TEGO_YES='1'
        Mock Confirm-TegoStep { return $false }
        Invoke-TegoInstall $false $true | Should -Be 2
        Should -Invoke Confirm-TegoStep -Times 1 -ParameterFilter { $DefaultNo -and $Explicit }
        @($script:Calls | Where-Object { $_ -match '--unregister' }).Count | Should -Be 0
        Test-Path $script:Root | Should -BeTrue
    }
    It 'says where the projects are before it asks to delete them, and only where there are any: <Name>' -ForEach @(
        @{Name='installed';Registered=$true;Agreed=$false;Said=$true},
        @{Name='no Tego Linux left';Registered=$false;Agreed=$false;Said=$false},
        @{Name='consent given on the command line';Registered=$true;Agreed=$true;Said=$false}
    ) {
        [void](New-Item -ItemType Directory -Force $script:Root)
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        $script:Registered=$Registered
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Test-TegoInteractive { return $true }
        Mock Test-TegoRegistration { return $script:Registered }
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Confirm-TegoStep { $script:Messages.Add('ASKED ' + $Question); return $false }
        Mock Invoke-TegoWsl { $script:Calls.Add($Arguments -join ' '); if ($script:Failure) { return @{Code=1;Text='fixture failure'} }; return @{Code=0;Text="app/`n"} }
        if ($Agreed) { $script:Failure='--list' } # consent is given, so the removal goes on: it stops at its first look at WSL
        [void](Invoke-TegoInstall $Agreed $true)
        $text=$script:Messages -join "`n"
        $at=$text.IndexOf('\\wsl$\tego\home\tego')
        ($at -ge 0) | Should -Be $Said
        if ($Said) { $text.IndexOf('ASKED Delete Tego') | Should -BeGreaterThan $at }
        @($script:Calls | Where-Object { $_ -match '--unregister' }).Count | Should -Be 0
    }
    It 'gives a command that copies a project out, not a folder to open, before it asks to delete: <Name>' -ForEach @(
        @{Name='two projects'; Code=0; Listed="app/`nmy web app/`nnotes.txt`n"; Lines=@('app','my web app'); Others=$false},
        @{Name='more than three'; Code=0; Listed="a/`nb/`nc/`nd/`n"; Lines=@('a'); Others=$true},
        @{Name='a name a window would act on'; Code=0; Listed="app/`nx`$(calc)/`ny`"z/`n"; Lines=@('app','<project>'); Others=$false},
        @{Name='Linux cannot say'; Code=1; Listed='no answer'; Lines=@('<project>'); Others=$false},
        @{Name='no project'; Code=0; Listed=''; Lines=@(); Others=$false}
    ) {
        [void](New-Item -ItemType Directory -Force $script:Root)
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        $script:Listed=$Listed; $script:ListCode=$Code
        Mock Test-TegoInteractive { return $true }
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Confirm-TegoStep { $script:Messages.Add('ASKED ' + $Question); return $false }
        Mock Invoke-TegoWsl { $script:Calls.Add($Arguments -join ' '); return @{Code=$script:ListCode;Text=$script:Listed} }
        Invoke-TegoInstall $false $true | Should -Be 2
        $text=$script:Messages -join "`n"
        $text | Should -Not -Match 'File Explorer'
        $commands=@($script:Messages | Where-Object { $_ -match '^\s*robocopy ' } | ForEach-Object { $_.Trim() })
        $want=@($Lines | ForEach-Object { 'robocopy "\\wsl$\tego\home\tego\' + $_ + '" "$HOME\' + $_ + '" /E /XJ /R:1 /W:1 /XD .git /XF .git *.lnk *.url desktop.ini' })
        ($commands -join "`n") | Should -BeExactly ($want -join "`n")
        ($text -match 'the same for the others') | Should -Be $Others
        if ($want.Count) {
            ($text -replace '\s+', ' ') | Should -Match "The project's \.git folder is left out, because git on Windows runs what is written in it\."
            $text.IndexOf('ASKED Delete Tego') | Should -BeGreaterThan $text.IndexOf($want[0])
        }
        @($script:Calls | Where-Object { $_ -match '--unregister' }).Count | Should -Be 0
    }
    It 'prints what Linux says without its control characters: <Name>' -ForEach @(
        @{Name='the install step'; Step='windows-entry --install '; Verbose=''},
        @{Name='the Linux setup step, with -Verbose'; Step='bash -s'; Verbose='1'}
    ) {
        $esc=[string][char]27
        $script:Spoken="one${esc}[2J red`r`ntwo`tthree$([char]7)`rfour$([char]0x9b)5n$([char]8)`n"
        $script:Step=$Step
        Mock Invoke-TegoWsl {
            $line=$Arguments -join ' '
            $script:Calls.Add($line)
            if ($line -eq '--list --quiet') { return @{Code=0;Text='Debian'} }
            if ($line.Contains($script:Step)) { return @{Code=23;Text=$script:Spoken} }
            return @{Code=0;Text=''}
        }
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Test-TegoInPlace { return $false } # a console window's live line rewrites itself with a carriage return
        $was=$env:TEGO_VERBOSE
        try { $env:TEGO_VERBOSE=$Verbose; Invoke-TegoInstall $true | Should -Be 8 }
        finally { $env:TEGO_VERBOSE=$was }
        $text=$script:Messages -join "`n"
        $text | Should -Not -Match '[\x00-\x08\x0B-\x1F\x7F-\x9F]'
        $text | Should -Match 'one\[2J red'
        $text | Should -Match 'two\s+three' # the detail line wraps, which turns a tab into a space
        $text | Should -Match 'four5n'
    }
    It 'does not inherit removal consent from a caller variable' {
        [void](New-Item -ItemType Directory -Force $script:Root)
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        $script:TegoRemovalYes=$true
        try {
            Mock Confirm-TegoStep { return $false }
            Invoke-TegoInstall $false $true | Should -Be 2
            @($script:Calls | Where-Object { $_ -match '--unregister' }).Count | Should -Be 0
            Test-Path $script:Root | Should -BeTrue
        } finally { Remove-Variable TegoRemovalYes -Scope Script }
    }
    It 'keeps a running installation alive when startup settings already match' {
        $script:Existing=$true
        [void](New-Item -ItemType Directory -Force $script:Root)
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        Invoke-TegoInstall $true | Should -Be 0
        @($script:Calls | Where-Object { $_ -match '--terminate' }).Count | Should -Be 0
        @($script:Calls | Where-Object { $_ -match 'bash -s' }).Count | Should -Be 2
        @($script:Calls | Where-Object { $_ -match 'windows-entry --install ' }).Count | Should -Be 1
    }
    It 'does not overwrite the same native image during a rerun' {
        Invoke-TegoInstall $true | Should -Be 0
        $script:Existing = $true
        Mock Copy-Item {} -ParameterFilter { $Destination -eq (Join-Path $script:Root 'bin/tego.exe') }
        Invoke-TegoInstall $true | Should -Be 0
        Should -Invoke Copy-Item -Times 0 -ParameterFilter { $Destination -eq (Join-Path $script:Root 'bin/tego.exe') }
    }
    It 'preserves an interrupted imports files before importing again' {
        [void](New-Item -ItemType Directory -Force (Join-Path $script:Root 'distro'))
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        Set-Content (Join-Path $script:Root 'distro/interrupted.vhdx') 'keep'
        Invoke-TegoInstall $true | Should -Be 0
        $saved=@(Get-ChildItem -LiteralPath $script:Root -Directory -Filter 'distro-interrupted-*')
        $saved.Count | Should -Be 1
        Get-Content (Join-Path $saved[0].FullName 'interrupted.vhdx') | Should -Be 'keep'
        @($script:Calls | Where-Object { $_ -match '--import tego' }).Count | Should -Be 1
    }
    It 'keeps files when an interrupted import folder belongs to a registered distribution' {
        [void](New-Item -ItemType Directory -Force (Join-Path $script:Root 'distro'))
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        Set-Content (Join-Path $script:Root 'distro/keep.vhdx') 'keep'
        Mock Test-TegoDistroPathInUse { return $true }
        Invoke-TegoInstall $true | Should -Be 8
        Get-Content (Join-Path $script:Root 'distro/keep.vhdx') | Should -Be 'keep'
        @($script:Calls | Where-Object { $_ -match '--import' }).Count | Should -Be 0
    }
    It 'requires fresh consent to changed startup settings while Tego is running' -ForEach @(
        @{Consent=$false;Restarts=0}, @{Consent=$true;Restarts=1}
    ) {
        $script:Existing=$true
        [void](New-Item -ItemType Directory -Force $script:Root)
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        Mock Invoke-TegoWsl {
            $line=$Arguments -join ' '
            $script:Calls.Add($line)
            if ($line -eq '--list --quiet' -or $line -eq '--list --running --quiet') { return @{Code=0;Text='tego'} }
            if ($line -match 'bash -s .* check$') { return @{Code=10;Text='settings differ'} }
            return @{Code=0;Text='fixture'}
        }
        $script:RestartConsent=$Consent
        Mock Confirm-TegoStep { if ($Explicit) { return $script:RestartConsent }; return $true }
        Invoke-TegoInstall $true | Should -Be (2 * [int](-not $Consent))
        Should -Invoke Confirm-TegoStep -Times 1 -ParameterFilter { $Explicit -and $DefaultNo -and $Question -match 'stop all work' }
        @($script:Calls | Where-Object { $_ -match '--terminate' }).Count | Should -Be $Restarts
        @($script:Calls | Where-Object { $_ -match 'bash -s' }).Count | Should -Be (1+[int]$Consent)
    }
    It 'unregisters only tego and removes only the two commands' {
        Invoke-TegoInstall $true | Should -Be 0
        Set-Content (Join-Path $script:Root 'bin/keep.txt') 'keep'
        $script:Calls.Clear()
        $script:Existing=$true
        $code = Invoke-TegoInstall $true $true
        $code | Should -Be 0 -Because ($script:Said -join " | ")
        @($script:Calls | Where-Object { $_ -match '--unregister' }) | Should -Be @('--unregister tego')
        Test-Path (Join-Path $script:Root 'bin/tego.exe') | Should -BeFalse
        Test-Path $script:Root | Should -BeFalse
    }
    Context 'a release nobody named is older than the Tego here' {
        BeforeEach {
            $script:WasVersion = $env:TEGO_VERSION
            $env:TEGO_VERSION = ''
            $script:Existing = $true
            [void](New-Item -ItemType Directory -Force $script:Root)
            Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
            $script:Said = New-Object 'System.Collections.Generic.List[string]'
            Mock Write-Host { $script:Said.Add(($Object -join ' ')) }
            Mock Test-TegoInteractive { return $true }
            $script:InLinux = 'v0.3.0'
            $script:Over = $false
            Mock Invoke-TegoWsl {
                $line = $Arguments -join ' '
                $script:Calls.Add($line)
                if ($line -eq '--list --quiet' -or $line -eq '--list --running --quiet') { return @{Code=0;Text='tego'} }
                if ($line -match '/tego version$') {
                    if ($script:InLinux) { return @{Code=0;Text="tego=$($script:InLinux)`ncontrol_sha256=abc`n"} }
                    return @{Code=1;Text='no such file'}
                }
                return @{Code=0;Text='fixture'}
            }
            Mock Confirm-TegoStep { if ($Question -like 'Install * over it?') { return $script:Over } return $true }
        }
        AfterEach { $env:TEGO_VERSION = $script:WasVersion }
        It 'asks with No as the default, -Yes or not, and installs nothing on a no: -Yes <yes>' -ForEach @(@{yes=$false}, @{yes=$true}) {
            Invoke-TegoInstall $yes | Should -Be 2
            Should -Invoke Confirm-TegoStep -Times 1 -ParameterFilter { $Question -eq 'Install v0.2.0 over it?' -and $DefaultNo -and $Explicit }
            @($script:Calls | Where-Object { $_ -match 'windows-entry --install |bash -s' }).Count | Should -Be 0
            (($script:Said -join ' ') -replace '\s+', ' ') | Should -Match 'The latest release \(v0\.2\.0\) is older than the Tego you have \(v0\.3\.0\), so nothing was changed\.'
        }
        It 'installs the older release on a yes' {
            $script:Over = $true
            Invoke-TegoInstall | Should -Be 0
            @($script:Calls | Where-Object { $_ -match 'windows-entry --install ' }).Count | Should -Be 1
        }
        It 'stops and says how to go on when nobody can answer' {
            Mock Test-TegoInteractive { return $false }
            Invoke-TegoInstall $true | Should -Be 2
            Should -Invoke Confirm-TegoStep -Times 0 -ParameterFilter { $Question -like 'Install * over it?' }
            (($script:Said -join ' ') -replace '\s+', ' ') | Should -Match 'set \$env:TEGO_VERSION to v0\.2\.0 and run the same line again\.'
            @($script:Calls | Where-Object { $_ -match 'windows-entry --install ' }).Count | Should -Be 0
        }
        It 'goes by the version it noted when Linux cannot say' {
            $script:InLinux = ''
            Set-Content (Join-Path $script:Root 'installed-version') 'v0.3.0'
            Invoke-TegoInstall | Should -Be 2
            Should -Invoke Confirm-TegoStep -Times 1 -ParameterFilter { $Question -eq 'Install v0.2.0 over it?' }
        }
        It 'goes by the version it noted when Linux answers with something that is no version' {
            $script:InLinux = 'v0.1.0' + [char]27 + '[2J'
            Set-Content (Join-Path $script:Root 'installed-version') 'v0.3.0'
            Invoke-TegoInstall | Should -Be 2
            Should -Invoke Confirm-TegoStep -Times 1 -ParameterFilter { $Question -eq 'Install v0.2.0 over it?' }
            ($script:Said -join ' ').Contains([string][char]27) | Should -BeFalse
        }
        It 'does not ask: <why>' -ForEach @(
            @{why='the release is newer'; linux='v0.1.0'; named=''},
            @{why='the release is the same'; linux='v0.2.0'; named=''},
            @{why='no version can be read'; linux=''; named=''},
            @{why='the person named the release'; linux='v0.3.0'; named='v0.2.0'}
        ) {
            $script:InLinux = $linux
            $env:TEGO_VERSION = $named
            Invoke-TegoInstall | Should -Be 0
            Should -Invoke Confirm-TegoStep -Times 0 -ParameterFilter { $Question -like 'Install * over it?' }
        }
    }
    Context 'removal started by the running launcher (tego uninstall)' {
        BeforeEach {
            $script:Said = New-Object 'System.Collections.Generic.List[string]'
            Mock Write-Host { $script:Said.Add([string]$Object) }
            Mock Start-Sleep {}
            $script:Existing = $true
            [void](New-Item -ItemType Directory -Force (Join-Path $script:Root 'bin'))
            [void](New-Item -ItemType Directory -Force (Join-Path $script:Root 'distro'))
            Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
            Set-Content (Join-Path $script:Root 'install.ps1') 'saved installer'
            Set-Content (Join-Path $script:Root 'installed-version') 'v0.2.0'
            Set-Content (Join-Path $script:Root 'path-before.json') '{}'
            Set-Content (Join-Path $script:Root 'relay.log') 'log'
            Set-Content (Join-Path $script:Root 'distro/ext4.vhdx') 'disk'
            [IO.File]::WriteAllText((Join-Path $script:Root 'bin/tego.exe'), 'running launcher image')
            $script:LauncherStart = [datetime]'2026-12-01T10:00:00Z'
            Mock Get-Process { return [pscustomobject]@{ Path = (Join-Path $script:Root 'bin/tego.exe'); StartTime = $script:LauncherStart; Id = 4242 } }
            $script:Helper = $null
            Mock Start-TegoMovedCleanup { $script:Helper = $Moved; return 'cim' }
        }
        It 'deletes the whole folder before it says Removed, moving only the running launcher to one literal file' {
            $LauncherPid = 4242
            $code = Invoke-TegoInstall $true $true
            $code | Should -Be 0 -Because ($script:Said -join " | ")
            Test-Path -LiteralPath $script:Root | Should -BeFalse
            $script:Helper | Should -Not -BeNullOrEmpty
            [IO.Path]::GetFileName($script:Helper.Path) | Should -Match '^tego-removed-[0-9a-f]{32}\.exe$'
            [IO.File]::ReadAllText($script:Helper.Path) | Should -Be 'running launcher image'
            $script:Helper.Size | Should -Be ('running launcher image'.Length)
            ($script:Said -join "`n") | Should -Match 'OK Removed Tego, its projects, records and Windows command'
            (($script:Said -join ' ') -replace '\s+', ' ') | Should -Match 'The running tego\.exe was moved to this file\. It goes away by itself a moment after this command ends; you can also delete it:'
            $script:Said | Should -Contain ('    ' + $script:Helper.Path)
            Should -Invoke Start-TegoMovedCleanup -Times 1 -ParameterFilter { $ProcessId -eq 4242 -and $Start -eq $script:LauncherStart.ToFileTimeUtc() }
            Remove-Item -LiteralPath $script:Helper.Path -Force
        }
        It 'says where the file is, and to delete it, when the helper could not be started' {
            Mock Start-TegoMovedCleanup { $script:Helper = $Moved; return '' }
            $LauncherPid = 4242
            $code = Invoke-TegoInstall $true $true
            $code | Should -Be 0 -Because ($script:Said -join " | ")
            ($script:Said -join "`n") | Should -Match 'OK Removed Tego'
            (($script:Said -join ' ') -replace '\s+', ' ') | Should -Match 'moved to this file\. Delete it once this window is closed:'
            $script:Said | Should -Contain ('    ' + $script:Helper.Path)
            Remove-Item -LiteralPath $script:Helper.Path -Force
        }
        It 'never says Removed when a file in the folder is held: it names the file, Windows'' reason, what to do, and exits 8' {
            # The folder as a whole will not go, and one file in it is held by another program: everything else is deleted.
            Mock Remove-Item { throw 'The process cannot access the file because it is being used by another process.' } -ParameterFilter { $LiteralPath -eq $script:Root -or $LiteralPath -like '*ext4.vhdx' }
            $LauncherPid = 4242
            Invoke-TegoInstall $true $true | Should -Be 8
            $text = $script:Said -join "`n"
            $flat = $text -replace '\s+', ' '
            $text | Should -Not -Match 'OK Removed'
            $flat | Should -Match "X Tego's Linux and its command are removed, but the folder .* is still there\. Left: "
            $flat | Should -Match 'Windows said: The process cannot access the file because it is being used by another process\.'
            $flat | Should -Match 'Do this: close any window or program that uses them, then run:'
            $text | Should -Match ("(?m)^    Remove-Item -LiteralPath '" + [regex]::Escape($script:Root) + "' -Recurse -Force$")
            $flat | Should -Match 'ext4\.vhdx'
            $flat | Should -Not -Match 'installed-version' -Because 'what could be deleted was deleted, so only the held file is named'
            Test-Path -LiteralPath (Join-Path $script:Root 'distro/ext4.vhdx') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $script:Root 'install.ps1') | Should -BeFalse
            if ($script:Helper) { Remove-Item -LiteralPath $script:Helper.Path -Force -ErrorAction SilentlyContinue }
        }
        It 'tries the move again when Windows refuses it for a moment, the temporary folder first and then beside the install folder' {
            $script:Moves = New-Object 'System.Collections.Generic.List[string]'
            Mock Move-TegoFile {
                $script:Moves.Add($To)
                if ($script:Moves.Count -lt 8) { throw 'The process cannot access the file because it is being used by another process.' }
                [IO.File]::Move($From, $To)
            }
            $LauncherPid = 4242
            $code = Invoke-TegoInstall $true $true
            $code | Should -Be 0 -Because ($script:Said -join " | ")
            Test-Path -LiteralPath $script:Root | Should -BeFalse
            $script:Moves.Count | Should -Be 8
            $beside = [IO.Path]::GetFullPath((Split-Path $script:Root -Parent)).TrimEnd('\', '/')
            [IO.Path]::GetFullPath([IO.Path]::GetDirectoryName($script:Moves[7])).TrimEnd('\', '/') | Should -Be $beside
            ($script:Said -join "`n") | Should -Match 'OK Removed Tego, its projects, records and Windows command'
            Remove-Item -LiteralPath $script:Helper.Path -Force
        }
        It 'when the running launcher cannot be moved at all: removes everything else, says so with Windows'' reason, and leaves only the launcher to a helper' {
            Mock Move-TegoFile { throw 'Access to the path is denied.' }
            # The launcher is held as a running image is: neither the folder as a whole nor that one file can be deleted.
            Mock Remove-Item { throw 'in use' } -ParameterFilter { $LiteralPath -eq $script:Root -or $LiteralPath -like '*tego.exe' }
            $script:InPlace = $null
            Mock Start-TegoInPlaceCleanup { $script:InPlace = @{ Root = $Root; Seen = $Seen; ProcessId = $ProcessId; Start = $Start }; return 'cim' }
            $LauncherPid = 4242
            $code = Invoke-TegoInstall $true $true
            $code | Should -Be 0 -Because ($script:Said -join " | ")
            foreach ($gone in @('install.ps1', 'installed-version', 'installer-owned', 'path-before.json', 'relay.log', 'distro')) {
                Test-Path -LiteralPath (Join-Path $script:Root $gone) | Should -BeFalse -Because "$gone is not the running program"
            }
            Test-Path -LiteralPath (Join-Path $script:Root 'bin/tego.exe') | Should -BeTrue
            $flat = ($script:Said -join ' ') -replace '\s+', ' '
            $flat | Should -Match "OK Removed Tego's Linux, its projects and records, and the tego command from your command path"
            $flat | Should -Match 'The running tego\.exe could not be moved aside \(Windows said: Access to the path is denied\.\), so it is still here until this command ends:'
            $flat | Should -Match 'It and its folder go away by themselves a moment later\. If they are still there, run:'
            $script:Said | Should -Contain ("    Remove-Item -LiteralPath '" + $script:Root + "' -Recurse -Force")
            $flat | Should -Not -Match 'X Tego'
            $script:InPlace.Root | Should -Be $script:Root
            $script:InPlace.ProcessId | Should -Be 4242
            $script:InPlace.Seen.Hash | Should -Match '^[0-9a-f]{64}$'
            $script:InPlace.Seen.Size | Should -Be ('running launcher image'.Length)
            Should -Invoke Start-TegoMovedCleanup -Times 0
        }
        It 'says to remove the folder by hand when that helper could not be started either' {
            Mock Move-TegoFile { throw 'Access to the path is denied.' }
            Mock Remove-Item { throw 'in use' } -ParameterFilter { $LiteralPath -eq $script:Root -or $LiteralPath -like '*tego.exe' }
            Mock Start-TegoInPlaceCleanup { return '' }
            $LauncherPid = 4242
            Invoke-TegoInstall $true $true | Should -Be 0
            $flat = ($script:Said -join ' ') -replace '\s+', ' '
            $flat | Should -Match 'Once this window is closed, run:'
            $flat | Should -Not -Match 'go away by themselves'
        }
        It 'keeps every ownership check: a caller that is not the installed command removes nothing' {
            Mock Get-Process { return [pscustomobject]@{ Path = (Join-Path $TestDrive 'other.exe'); StartTime = $script:LauncherStart; Id = 4242 } }
            $LauncherPid = 4242
            Invoke-TegoInstall $true $true | Should -Be 8
            Test-Path -LiteralPath (Join-Path $script:Root 'bin/tego.exe') | Should -BeTrue
            @($script:Calls | Where-Object { $_ -match '--unregister' }).Count | Should -Be 0
            $script:Helper | Should -BeNullOrEmpty
        }
        It 'removes a folder without a launcher to move (a saved installer run by hand) and starts no helper' {
            Remove-Item -LiteralPath (Join-Path $script:Root 'bin/tego.exe') -Force
            $code = Invoke-TegoInstall $true $true
            $code | Should -Be 0 -Because ($script:Said -join " | ")
            Test-Path -LiteralPath $script:Root | Should -BeFalse
            $script:Helper | Should -BeNullOrEmpty
        }
    }
    Context 'a leftover folder from an older uninstall (no registered distribution)' {
        BeforeEach {
            $script:Said = New-Object 'System.Collections.Generic.List[string]'
            Mock Write-Host { $script:Said.Add([string]$Object) }
            Mock Test-TegoUserPathHas { return $false }
            Mock Test-TegoRegistration { return $false }
            [void](New-Item -ItemType Directory -Force (Join-Path $script:Root 'bin'))
            Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
            Set-Content (Join-Path $script:Root 'install.ps1') 'old saved installer'
            Set-Content (Join-Path $script:Root 'installed-version') 'v0.2.0-rc.4'
            Set-Content (Join-Path $script:Root 'path-before.json') '{"stale":true}'
            Set-Content (Join-Path $script:Root 'relay.log') 'old relay log'
            [IO.File]::WriteAllText((Join-Path $script:Root 'bin/tego.exe'), 'old launcher')
        }
        It 'treats it as its own: cleans the six files and installs, replacing them with this release' {
            Invoke-TegoInstall $true | Should -Be 0
            ($script:Said -join "`n") | Should -Match 'OK Cleaned the files an earlier removal left in '
            Test-Path (Join-Path $script:Root 'relay.log') | Should -BeFalse
            Test-Path (Join-Path $script:Root 'path-before.json') | Should -BeFalse
            (Get-Content -Raw (Join-Path $script:Root 'bin/tego.exe')) | Should -Be 'native fixture'
            (Get-Content -Raw (Join-Path $script:Root 'installed-version')).Trim() | Should -Be 'v0.2.0'
            (Get-Content -Raw (Join-Path $script:Root 'install.ps1')) | Should -Not -Be 'old saved installer'
            @($script:Calls | Where-Object { $_ -match '--import tego' }).Count | Should -Be 1
            ($script:Said -join "`n") | Should -Not -Match 'Tego is already installed here'
        }
        It 'keeps the saved path value while Tego is still on the path, and never touches a file that is not one of the six' {
            Mock Test-TegoUserPathHas { return $true }
            Set-Content (Join-Path $script:Root 'notes.txt') 'mine'
            Invoke-TegoInstall $true | Should -Be 0
            Test-Path (Join-Path $script:Root 'path-before.json') | Should -BeTrue
            (Get-Content -Raw (Join-Path $script:Root 'notes.txt')).Trim() | Should -Be 'mine'
        }
        It 'leaves a folder without the installer marker, and one with an interrupted import, alone' {
            Remove-Item (Join-Path $script:Root 'installer-owned')
            Clear-TegoLeftover $script:Root
            Test-Path (Join-Path $script:Root 'relay.log') | Should -BeTrue
            Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
            [void](New-Item -ItemType Directory -Force (Join-Path $script:Root 'distro'))
            Clear-TegoLeftover $script:Root
            Test-Path (Join-Path $script:Root 'relay.log') | Should -BeTrue
        }
    }
    Context 'a second run of the install line' {
        BeforeEach {
            $script:Said = New-Object 'System.Collections.Generic.List[string]'
            Mock Write-Host { $script:Said.Add([string]$Object) }
        }
        It 'does not ask to add the command when it is on the user path: one OK line instead' {
            Mock Test-TegoUserPathHas { return $true }
            Invoke-TegoInstall $true | Should -Be 0
            Should -Invoke Confirm-TegoStep -Times 0 -ParameterFilter { $Question -match 'Add the tego command' }
            ($script:Said -join "`n") | Should -Match 'OK The tego command is already on your Windows command path\.'
            Test-Path (Join-Path $script:Root 'bin/tego.exe') | Should -BeTrue
            $script:Calls | Should -Contain 'path:False'
        }
        It 'still asks when the command is not on the path' {
            Mock Test-TegoUserPathHas { return $false }
            Invoke-TegoInstall $true | Should -Be 0
            Should -Invoke Confirm-TegoStep -Times 1 -ParameterFilter { $Question -match 'Add the tego command' }
            ($script:Said -join "`n") | Should -Not -Match 'already on your Windows command path'
        }
    }
    Context 'the question at the end: set up a first agent now' {
        BeforeEach {
            $TegoGuide.Setup = ''
            $script:Said = New-Object 'System.Collections.Generic.List[string]'
            $script:Asked = New-Object 'System.Collections.Generic.List[string]'
            $script:Answer = $true
            # The runners that run these tests set it: no question is asked in a CI job.
            $script:WasCI = $env:CI
            $env:CI = ''
            Mock Write-Host { $script:Said.Add(($Object -join ' ')) }
            Mock Test-TegoAtTerminal { return $true }
            Mock Test-TegoWindowKeepsPath { return $true }
            Mock Get-Command { } -ParameterFilter { $Name -eq 'tego' }
            Mock Confirm-TegoStep {
                $script:Asked.Add($Question)
                if ($Question -like 'Set up your first*') { return $script:Answer }
                return $true
            }
        }
        AfterEach { $env:CI = $script:WasCI }
        It 'a yes names the installed tego.exe for the last lines to run, and prints no next step' {
            Invoke-TegoInstall | Should -Be 0
            $TegoGuide.Setup | Should -Be (Join-Path $script:Root 'bin/tego.exe')
            $script:Asked[-1] | Should -Be 'Set up your first agent now?'
            ($script:Said -join "`n") | Should -Not -Match 'Next:'
        }
        It 'a no prints the closing lines and runs nothing' {
            $script:Answer = $false
            Invoke-TegoInstall | Should -Be 0
            $TegoGuide.Setup | Should -Be ''
            @($script:Asked | Where-Object { $_ -like 'Set up your first*' }).Count | Should -Be 1
            $script:Said | Should -Contain 'Next: tego setup'
        }
        It 'a window that does not know the command yet is told before the question' {
            Mock Test-TegoWindowKeepsPath { return $false }
            Mock Confirm-TegoStep {
                if ($Question -like 'Set up your first*') { $script:Asked.Add($script:Said -join "`n") }
                return $true
            }
            Invoke-TegoInstall | Should -Be 0
            $script:Asked[0] | Should -Match 'This window does not know the tego command yet\. New windows do\.'
        }
        It 'a window that cannot be asked still ends a finished install with its closing lines' {
            Mock Confirm-TegoStep {
                if ($Question -like 'Set up your first*') { throw 'PowerShell is in NonInteractive mode' }
                return $true
            }
            Invoke-TegoInstall | Should -Be 0
            $TegoGuide.Setup | Should -Be ''
            $script:Said | Should -Contain 'Next: tego setup'
        }
        It 'asks when the folder of saved rules is not there yet' {
            Mock Invoke-TegoWsl { if ($Arguments -contains '/bin/ls') { return @{Code=2;Text='No such file or directory'} } return @{Code=0;Text=''} }
            Invoke-TegoInstall | Should -Be 0
            $TegoGuide.Setup | Should -Not -BeNullOrEmpty
        }
        It 'does not ask: <why>' -TestCases @(
            @{ why = 'the file switch -Yes'; set = 'switch' }
            @{ why = 'TEGO_YES'; set = 'env' }
            @{ why = 'a CI job'; set = 'ci' }
            @{ why = 'nobody at a terminal'; set = 'noterminal' }
            @{ why = 'run as administrator'; set = 'elevated' }
            @{ why = 'another tego comes first'; set = 'other' }
            @{ why = 'rules are saved already'; set = 'saved' }
            @{ why = 'the tego command was not added'; set = 'nocommand' }
        ) {
            param($why, $set)
            if ($set -eq 'env') { $env:TEGO_YES = '1' }
            if ($set -eq 'ci') { $env:CI = 'true' }
            if ($set -eq 'noterminal') { Mock Test-TegoAtTerminal { return $false } }
            if ($set -eq 'elevated') { Mock Test-TegoElevated { return $true } }
            if ($set -eq 'other') { Mock Get-Command { return @{ Source = (Join-Path $TestDrive 'elsewhere/tego.exe') } } -ParameterFilter { $Name -eq 'tego' } }
            if ($set -eq 'saved') {
                Mock Invoke-TegoWsl { if ($Arguments -contains '/bin/ls') { return @{Code=0;Text="codex.yaml`n"} } return @{Code=0;Text=''} }
            }
            if ($set -eq 'nocommand') {
                Mock Test-TegoUserPathHas { return $false }
                Mock Confirm-TegoStep {
                    $script:Asked.Add($Question)
                    return ($Question -notlike 'Add the tego command*')
                }
            }
            Invoke-TegoInstall ($set -eq 'switch') | Should -Be 0
            $TegoGuide.Setup | Should -Be ''
            @($script:Asked | Where-Object { $_ -like 'Set up your first*' }).Count | Should -Be 0
            ($script:Said -join "`n") | Should -Match 'Next: '
        }
    }
}

Describe 'the helper that deletes the one moved launcher file' {
    BeforeEach {
        $script:Dir = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory $script:Dir)
        $script:Moved = Join-Path $script:Dir ('tego-removed-' + ('a1' * 16) + '.exe')
        [IO.File]::WriteAllText($script:Moved, 'launcher image')
        $script:Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $script:Moved).Hash.ToLowerInvariant()
        $script:Neighbour = Join-Path $script:Dir ('tego-removed-' + ('b2' * 16) + '.exe')
        [IO.File]::WriteAllText($script:Neighbour, 'launcher image')
        $script:Ghost = 2147483646
        function script:Invoke-Helper([string]$Path, [long]$Size, [string]$Hash) {
            & ([scriptblock]::Create((Get-TegoMovedCleanupScript $Path $Size $Hash $script:Ghost 1)))
        }
    }
    It 'deletes exactly that file and nothing beside it' {
        Invoke-Helper $script:Moved 14 $script:Hash
        Test-Path -LiteralPath $script:Moved | Should -BeFalse
        Test-Path -LiteralPath $script:Neighbour | Should -BeTrue
    }
    It 'leaves a file that is no longer the one that was moved (other bytes, same size or other size)' {
        [IO.File]::WriteAllText($script:Moved, 'LAUNCHER IMAGE')
        Invoke-Helper $script:Moved 14 $script:Hash
        Test-Path -LiteralPath $script:Moved | Should -BeTrue
        [IO.File]::WriteAllText($script:Moved, 'launcher image, longer')
        Invoke-Helper $script:Moved 14 $script:Hash
        Test-Path -LiteralPath $script:Moved | Should -BeTrue
    }
    It 'leaves a folder or a link that took the name' {
        Remove-Item -LiteralPath $script:Moved
        [void](New-Item -ItemType Directory $script:Moved)
        Set-Content (Join-Path $script:Moved 'inside.txt') 'keep'
        Invoke-Helper $script:Moved 14 $script:Hash
        Test-Path -LiteralPath (Join-Path $script:Moved 'inside.txt') | Should -BeTrue
        $unix = -not ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop')
        if (-not $unix) { return }
        Remove-Item -LiteralPath $script:Moved -Recurse -Force
        [void](New-Item -ItemType SymbolicLink -Path $script:Moved -Target $script:Neighbour)
        Invoke-Helper $script:Moved 14 $script:Hash
        Test-Path -LiteralPath $script:Neighbour | Should -BeTrue
        Test-Path -LiteralPath $script:Moved | Should -BeTrue
    }
    It 'is not made for a name that is not a moved launcher, or a hash that is not a SHA-256' {
        { Get-TegoMovedCleanupScript (Join-Path $script:Dir 'tego.exe') 14 $script:Hash 1 1 } | Should -Throw
        { Get-TegoMovedCleanupScript (Join-Path $script:Dir 'tego-removed-abc.exe') 14 $script:Hash 1 1 } | Should -Throw
        { Get-TegoMovedCleanupScript $script:Moved 14 'abc' 1 1 } | Should -Throw
    }
    It 'keeps a quote in the path inside the one literal string' {
        $quoted = Join-Path $script:Dir "o'brien"
        [void](New-Item -ItemType Directory $quoted)
        $file = Join-Path $quoted ('tego-removed-' + ('c3' * 16) + '.exe')
        [IO.File]::WriteAllText($file, 'launcher image')
        Invoke-Helper $file 14 $script:Hash
        Test-Path -LiteralPath $file | Should -BeFalse
    }
}

Describe 'a path with a typographic apostrophe or another quote-like character in the helper and in the lines a person pastes' {
    BeforeAll {
        $script:Tricky = @("O$([char]0x2019)Brien", "a$([char]0x2018)b", "a$([char]0x201A)b", "a$([char]0x201B)b", "o'brien", "it$([char]0x2019)s $([char]0x2018)ok$([char]0x2019)", 'dollar $HOME `tick` (x)', 'two  spaces')
    }
    It 'quotes any value so that PowerShell reads exactly it back' -ForEach @(0..7) {
        $value = $script:Tricky[$_]
        $text = ConvertTo-TegoQuoted $value
        $text | Should -Match "^'.*'$"
        $back = & ([scriptblock]::Create('return ' + $text))
        $back | Should -BeExactly $value
    }
    It 'deletes the moved launcher when its folder has such a name' -ForEach @(0..7) {
        $dir = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N') + $script:Tricky[$_])
        [void](New-Item -ItemType Directory $dir)
        $file = Join-Path $dir ('tego-removed-' + ('c3' * 16) + '.exe')
        [IO.File]::WriteAllText($file, 'launcher image')
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
        & ([scriptblock]::Create((Get-TegoMovedCleanupScript $file 14 $hash 2147483646 1)))
        Test-Path -LiteralPath $file | Should -BeFalse
    }
    It 'does not put the path inside single quotes in the helper at all' {
        $file = Join-Path $TestDrive ("O$([char]0x2019)Brien/tego-removed-" + ('c3' * 16) + '.exe')
        $script = Get-TegoMovedCleanupScript $file 14 ('ab' * 32) 1 1
        $script.Contains('Brien') | Should -BeFalse
        $script.Contains($file) | Should -BeFalse
    }
    It 'prints a removal line that PowerShell runs as written, for a folder with such a name' -ForEach @(0..7) {
        $dir = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N') + $script:Tricky[$_])
        [void](New-Item -ItemType Directory $dir)
        [IO.File]::WriteAllText((Join-Path $dir 'x'), 'x')
        $line = Get-TegoRemoveLine $dir
        $line | Should -Match '^Remove-Item -LiteralPath .* -Recurse -Force$'
        Invoke-Expression $line
        Test-Path -LiteralPath $dir | Should -BeFalse
    }
    It 'builds the install line a person pastes with such a value in a setting' {
        $saved = $env:TEGO_BASE_URL
        $want = "https://mirror.example/O$([char]0x2019)Brien"
        try {
            $env:TEGO_BASE_URL = $want
            $line = Get-TegoInstallLine 'v0.2.0' 'https://example.invalid/base'
            $settingsOnly = $line.Substring(0, $line.LastIndexOf('; irm '))
            $env:TEGO_BASE_URL = $null
            & ([scriptblock]::Create($settingsOnly))
            $env:TEGO_BASE_URL | Should -BeExactly $want
        } finally { $env:TEGO_BASE_URL = $saved }
    }
}

Describe 'starting the helper outside the window, with a plain process as the fallback' {
    BeforeAll {
        if (!(Get-Command Invoke-CimMethod -ErrorAction SilentlyContinue)) { function global:Invoke-CimMethod { [CmdletBinding()] param($ClassName, $MethodName, $Arguments) } ; $script:FakedCim = $true }
    }
    AfterAll {
        if ($script:FakedCim) { Remove-Item function:global:Invoke-CimMethod -ErrorAction SilentlyContinue }
    }
    AfterEach { $env:SystemRoot = $script:SavedRoot }
    BeforeEach {
        $script:SavedRoot = $env:SystemRoot
        $env:SystemRoot = (Join-Path $TestDrive 'winroot')
        $script:Moved = @{ Path = (Join-Path $TestDrive ('tego-removed-' + ('d4' * 16) + '.exe')); Size = 14; Hash = ('e5' * 32) }
        Mock Start-Process { return @{ Id = 1 } }
    }
    It 'starts it through WMI, so it belongs to no window, terminal or remote session' {
        Mock Invoke-CimMethod { return [pscustomobject]@{ ReturnValue = 0; ProcessId = 99 } }
        Start-TegoMovedCleanup $script:Moved 4242 5 | Should -Be 'cim'
        Should -Invoke Invoke-CimMethod -Times 1 -ParameterFilter { $ClassName -eq 'Win32_Process' -and $MethodName -eq 'Create' -and $Arguments.CommandLine -match '-EncodedCommand ' }
        Should -Invoke Start-Process -Times 0
    }
    It 'falls back to a hidden process when WMI is not available or refuses' -ForEach @(@{ How = 'throws' }, @{ How = 'refuses' }) {
        if ($How -eq 'throws') { Mock Invoke-CimMethod { throw 'not available' } } else { Mock Invoke-CimMethod { return [pscustomobject]@{ ReturnValue = 2 } } }
        Start-TegoMovedCleanup $script:Moved 4242 5 | Should -Be 'process'
        Should -Invoke Start-Process -Times 1
    }
    It 'says it was not started when both fail' {
        Mock Invoke-CimMethod { throw 'not available' }
        Mock Start-Process { throw 'blocked' }
        Start-TegoMovedCleanup $script:Moved 4242 5 | Should -Be ''
    }
}

Describe 'hashing does not need a module command (Windows PowerShell started from PowerShell 7 cannot load Get-FileHash)' {
    It 'Get-TegoHash gives the SHA-256 in lower-case hex with Get-FileHash unavailable' {
        Mock Get-FileHash { throw "The term 'Get-FileHash' is not recognized as the name of a cmdlet" }
        $file = Join-Path $TestDrive 'hash-me.bin'
        [IO.File]::WriteAllText($file, 'abc')
        Get-TegoHash $file | Should -Be 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        Should -Invoke Get-FileHash -Times 0
    }
    It 'the uninstall moves the running launcher with Get-FileHash unavailable' {
        Mock Get-FileHash { throw "The term 'Get-FileHash' is not recognized as the name of a cmdlet" }
        $root = Join-Path $TestDrive 'Tego-nohash'
        [void](New-Item -ItemType Directory -Force (Join-Path $root 'bin'))
        [IO.File]::WriteAllText((Join-Path $root 'bin/tego.exe'), 'launcher image')
        $moved = Move-TegoLauncherAway $root
        $moved | Should -Not -BeNullOrEmpty
        $moved.Hash | Should -Match '^[0-9a-f]{64}$'
        Remove-Item -LiteralPath $moved.Path -Force
    }
    It 'neither helper script calls Get-FileHash' {
        (Get-TegoMovedCleanupScript (Join-Path $TestDrive ('tego-removed-' + ('a1' * 16) + '.exe')) 1 ('ab' * 32) 1 1) | Should -Not -Match 'Get-FileHash'
        (Get-TegoInPlaceCleanupScript (Join-Path $TestDrive 'Tego') 1 ('ab' * 32) 1 1) | Should -Not -Match 'Get-FileHash'
    }
    It 'the moved-file helper still deletes only the file with the same hash' {
        $file = Join-Path $TestDrive ('tego-removed-' + ('b2' * 16) + '.exe')
        [IO.File]::WriteAllText($file, 'launcher image')
        & ([scriptblock]::Create((Get-TegoMovedCleanupScript $file 14 ('00' * 32) 999999 1)))
        Test-Path -LiteralPath $file | Should -BeTrue
        & ([scriptblock]::Create((Get-TegoMovedCleanupScript $file 14 (Get-TegoHash $file) 999999 1)))
        Test-Path -LiteralPath $file | Should -BeFalse
    }
}

Describe 'the helper for a launcher that could not be moved deletes that one file and then the two folders when empty' {
    It 'is built from the install folder, the size, the SHA-256 and the launcher, with the folder passed as data' {
        $root = "C:\Users\O’Brien\AppData\Local\Tego"
        $script = Get-TegoInPlaceCleanupScript $root 42 ('ab' * 32) 4242 7
        $script | Should -Match ([regex]::Escape([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($root))))
        $script | Should -Not -Match 'O.Brien' -Because 'the folder is never placed in the script as text'
        $script | Should -Match '\$item\.Length -ne 42'
        $script | Should -Match ("-ine '" + ('ab' * 32) + "'")
        $script | Should -Match 'Get-Process -Id 4242'
        $script | Should -Not -Match '-Recurse'
    }
    It 'refuses a hash that is not a SHA-256' {
        { Get-TegoInPlaceCleanupScript 'C:\x\Tego' 1 'zz' 1 1 } | Should -Throw
    }
    It 'run on a folder that holds only the launcher, it deletes the launcher and both folders; on a different file it deletes nothing' {
        $root = Join-Path $TestDrive 'Tego-inplace'
        [void](New-Item -ItemType Directory -Force (Join-Path $root 'bin'))
        $exe = Join-Path $root 'bin/tego.exe'
        [IO.File]::WriteAllText($exe, 'launcher image')
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
        # a different file under the same name is not ours to delete
        & ([scriptblock]::Create((Get-TegoInPlaceCleanupScript $root 14 ('00' * 32) 999999 1)))
        Test-Path -LiteralPath $exe | Should -BeTrue
        & ([scriptblock]::Create((Get-TegoInPlaceCleanupScript $root 14 $hash 999999 1)))
        Test-Path -LiteralPath $root | Should -BeFalse
    }
    It 'leaves a folder that holds anything else' {
        $root = Join-Path $TestDrive 'Tego-inplace2'
        [void](New-Item -ItemType Directory -Force (Join-Path $root 'bin'))
        $exe = Join-Path $root 'bin/tego.exe'
        [IO.File]::WriteAllText($exe, 'launcher image')
        Set-Content (Join-Path $root 'notes.txt') 'the person put this here'
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
        & ([scriptblock]::Create((Get-TegoInPlaceCleanupScript $root 14 $hash 999999 1)))
        Test-Path -LiteralPath $exe | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $root 'notes.txt') | Should -BeTrue
    }
}

Describe 'the user command path comes back byte for byte' {
    BeforeAll {
        $script:Bin = 'C:\Users\you\AppData\Local\Tego\bin'
        function script:Plan($beforeValue, $beforeKind, $existed, $afterValue, $afterKind) {
            $saved = @{ Existed = $existed; Value = $beforeValue; Kind = $beforeKind }
            Get-TegoPathPlan @{ Existed = $true; Value = $afterValue; Kind = $afterKind } $saved $script:Bin $true
        }
    }
    It 'writes back the saved value and kind when the person changed nothing else' -ForEach @(
        @{ Name = 'a trailing semicolon'; Before = 'C:\A;C:\Apps;'; Kind = 'ExpandString'; After = 'C:\A;C:\Apps;C:\Users\you\AppData\Local\Tego\bin' }
        @{ Name = 'no trailing semicolon'; Before = 'C:\A;C:\Apps'; Kind = 'ExpandString'; After = 'C:\A;C:\Apps;C:\Users\you\AppData\Local\Tego\bin' }
        @{ Name = 'a plain string (REG_SZ)'; Before = 'C:\A;C:\Apps;'; Kind = 'String'; After = 'C:\A;C:\Apps;C:\Users\you\AppData\Local\Tego\bin' }
        @{ Name = 'an unexpanded variable'; Before = '%USERPROFILE%\bin;%SystemRoot%;'; Kind = 'ExpandString'; After = '%USERPROFILE%\bin;%SystemRoot%;C:\Users\you\AppData\Local\Tego\bin' }
        @{ Name = 'empty entries inside'; Before = 'C:\A;;C:\B;'; Kind = 'ExpandString'; After = 'C:\A;C:\B;C:\Users\you\AppData\Local\Tego\bin' }
        @{ Name = 'a different letter case in the entry'; Before = 'C:\A;'; Kind = 'ExpandString'; After = 'c:\a;c:\users\YOU\appdata\local\tego\BIN\' }
    ) {
        $plan = Plan $Before $Kind $true $After $Kind
        $plan.Action | Should -Be 'set'
        $plan.Value | Should -BeExactly $Before
        $plan.Kind | Should -Be $Kind
        $plan.Restored | Should -BeTrue
    }
    It 'deletes the value when there was none before the install' {
        $plan = Plan '' 'ExpandString' $false $script:Bin 'ExpandString'
        $plan.Action | Should -Be 'delete'
        $plan.Restored | Should -BeTrue
    }
    It 'keeps what the person added after the install and takes out only the tego entry, saying so' {
        $plan = Plan 'C:\A;C:\Apps;' 'ExpandString' $true ('C:\A;C:\Apps;' + $script:Bin + ';C:\Mine') 'ExpandString'
        $plan.Action | Should -Be 'set'
        $plan.Value | Should -BeExactly 'C:\A;C:\Apps;C:\Mine'
        $plan.Restored | Should -BeFalse
        $plan = Plan 'C:\A;' 'ExpandString' $true 'C:\A;C:\Gone' 'ExpandString'
        $plan.Value | Should -BeExactly 'C:\A;C:\Gone'
        $plan.Restored | Should -BeFalse
    }
    It 'with no saved value, or a value that was not there and something added since, takes out only the tego entry' {
        $plan = Get-TegoPathPlan @{ Existed = $true; Value = ('C:\A;' + $script:Bin + ';'); Kind = 'ExpandString' } $null $script:Bin $true
        $plan.Value | Should -BeExactly 'C:\A;'
        $plan = Plan '' 'ExpandString' $false ($script:Bin + ';C:\New') 'ExpandString'
        $plan.Action | Should -Be 'set'
        $plan.Value | Should -BeExactly 'C:\New'
        $plan = Get-TegoPathPlan @{ Existed = $true; Value = $script:Bin; Kind = 'ExpandString' } @{ Existed = $false; Value = ''; Kind = 'ExpandString' } $script:Bin $true
        $plan.Action | Should -Be 'delete'
    }
    It 'takes a saved kind only when it is ExpandString or String, and says so when it keeps the current one' -ForEach @(
        @{ Kind = 'DWord' }, @{ Kind = 'Binary' }, @{ Kind = 'None' }, @{ Kind = 'nonsense' }, @{ Kind = '' }, @{ Kind = 'expandstring' }
    ) {
        $plan = Plan 'C:\A;' $Kind $true ('C:\A;' + $script:Bin) 'String'
        $plan.Action | Should -Be 'set'
        $plan.Kind | Should -BeExactly 'String'
        $plan.KindIgnored | Should -BeTrue
    }
    It 'keeps a saved kind that Windows uses for a command path' -ForEach @(@{ Kind = 'ExpandString' }, @{ Kind = 'String' }) {
        $plan = Plan 'C:\A;' $Kind $true ('C:\A;' + $script:Bin) 'ExpandString'
        $plan.Kind | Should -BeExactly $Kind
        $plan.KindIgnored | Should -BeFalse
    }
    It 'deletes the value only when it was not there before and nothing but the tego entry is left' {
        # a saved file that says "not there before" while it lists the person's entries is not believed
        $plan = Plan 'C:\Mine;C:\Other' 'ExpandString' $false ('C:\Mine;C:\Other;' + $script:Bin) 'ExpandString'
        $plan.Action | Should -Be 'set'
        $plan.Value | Should -BeExactly 'C:\Mine;C:\Other'
        $plan.Restored | Should -BeFalse
        $plan = Plan '' 'ExpandString' $false ($script:Bin + ';') 'ExpandString'
        $plan.Action | Should -Be 'delete'
        $plan = Plan '' 'ExpandString' $false ($script:Bin + ';C:\New') 'ExpandString'
        $plan.Action | Should -Be 'set'
    }
    It 'adds the entry without an empty one, and leaves the value alone when the entry is there' {
        $plan = Get-TegoPathPlan @{ Existed = $true; Value = 'C:\one;C:\two;'; Kind = 'String' } $null $script:Bin $false
        $plan.Value | Should -BeExactly (('C:\one;C:\two;' -replace ';$', '') + ';' + $script:Bin)
        $plan.Kind | Should -Be 'String'
        (Get-TegoPathPlan @{ Existed = $true; Value = ('C:\one;;' + $script:Bin.ToUpperInvariant()); Kind = 'String' } $null $script:Bin $false).Action | Should -Be 'keep'
        $plan = Get-TegoPathPlan @{ Existed = $false; Value = ''; Kind = 'ExpandString' } $null $script:Bin $false
        $plan.Value | Should -BeExactly $script:Bin
    }
}

Describe 'the user command path in the real registry (Windows only)' {
    BeforeAll {
        $script:OnWindows = ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop')
        function script:Get-RawPath {
            $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
            try {
                if ($key.GetValueNames() -notcontains 'Path') { return @{ Existed = $false; Value = ''; Kind = 'None' } }
                return @{ Existed = $true; Value = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames'); Kind = [string]$key.GetValueKind('Path') }
            } finally { $key.Dispose() }
        }
        function script:Set-RawPath($state) {
            $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
            try { if ($state.Existed) { $key.SetValue('Path', $state.Value, [Enum]::Parse([Microsoft.Win32.RegistryValueKind], $state.Kind)) } else { $key.DeleteValue('Path', $false) } } finally { $key.Dispose() }
        }
        if ($script:OnWindows) { $script:Original = Get-RawPath }
    }
    AfterAll { if ($script:OnWindows) { Set-RawPath $script:Original } }
    It 'round-trips install then removal: <Name>' -ForEach @(
        @{ Name = 'trailing semicolon, REG_EXPAND_SZ'; Existed = $true; Value = 'C:\one;%SystemRoot%\bin;'; Kind = 'ExpandString' }
        @{ Name = 'no trailing semicolon, REG_EXPAND_SZ'; Existed = $true; Value = 'C:\one;%SystemRoot%\bin'; Kind = 'ExpandString' }
        @{ Name = 'trailing semicolon, REG_SZ'; Existed = $true; Value = 'C:\one;C:\two;'; Kind = 'String' }
        @{ Name = 'no value before'; Existed = $false; Value = ''; Kind = 'None' }
    ) {
        if (-not $script:OnWindows) { Set-ItResult -Skipped -Because 'the user path lives in the Windows registry'; return }
        $bin = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N') + '/Tego/bin')
        [void](New-Item -ItemType Directory -Force $bin)
        Set-RawPath @{ Existed = $Existed; Value = $Value; Kind = $Kind }
        Mock Write-Host {}
        Set-TegoUserPath $bin $false
        (Get-RawPath).Value | Should -Match ([regex]::Escape($bin) + '$')
        Set-TegoUserPath $bin $true
        $after = Get-RawPath
        $after.Existed | Should -Be $Existed
        $after.Value | Should -BeExactly $Value
        $after.Kind | Should -Be $Kind
        Should -Invoke Write-Host -Times 0
    }
    It 'keeps an entry the person added after the install' {
        if (-not $script:OnWindows) { Set-ItResult -Skipped -Because 'the user path lives in the Windows registry'; return }
        $bin = Join-Path $TestDrive 'Tego2/bin'
        [void](New-Item -ItemType Directory -Force $bin)
        Set-RawPath @{ Existed = $true; Value = 'C:\one;'; Kind = 'ExpandString' }
        $script:Said = New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Said.Add([string]$Object) }
        Set-TegoUserPath $bin $false
        Set-RawPath @{ Existed = $true; Value = ((Get-RawPath).Value + ';C:\mine'); Kind = 'ExpandString' }
        Set-TegoUserPath $bin $true
        (Get-RawPath).Value | Should -BeExactly 'C:\one;C:\mine'
        ($script:Said -join "`n") | Should -Match 'changed after Tego was installed, so only the tego entry was taken out'
    }
    It 'does not add the entry twice on a second run' {
        if (-not $script:OnWindows) { Set-ItResult -Skipped -Because 'the user path lives in the Windows registry'; return }
        $bin = Join-Path $TestDrive 'Tego3/bin'
        [void](New-Item -ItemType Directory -Force $bin)
        Set-RawPath @{ Existed = $true; Value = 'C:\one;'; Kind = 'ExpandString' }
        Set-TegoUserPath $bin $false
        $once = (Get-RawPath).Value
        Set-TegoUserPath $bin $false
        (Get-RawPath).Value | Should -BeExactly $once
        Test-TegoUserPathHas $bin | Should -BeTrue
    }
}

Describe 'a running program cannot be deleted but can be moved, and a held file is reported (Windows only)' {
    BeforeAll { $script:OnWindows = ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop') }
    It 'moves a running launcher out of the folder, then the folder can be deleted and the moved file after the program ends' {
        if (-not $script:OnWindows) { Set-ItResult -Skipped -Because 'only Windows keeps a running image open'; return }
        $root = Join-Path $TestDrive 'Tego'
        [void](New-Item -ItemType Directory -Force (Join-Path $root 'bin'))
        $exe = Join-Path $root 'bin/tego.exe'
        Copy-Item (Join-Path ([Environment]::GetFolderPath('System')) 'ping.exe') $exe
        Set-Content (Join-Path $root 'install.ps1') 'saved'
        $proc = Start-Process -FilePath $exe -ArgumentList @('-n', '30', '127.0.0.1') -PassThru -WindowStyle Hidden
        try {
            { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop } | Should -Throw
            $moved = Move-TegoLauncherAway $root
            $moved | Should -Not -BeNullOrEmpty
            Test-Path -LiteralPath $exe | Should -BeFalse
            @(Remove-TegoFolder $root).Count | Should -Be 0
            Test-Path -LiteralPath $root | Should -BeFalse
            Test-Path -LiteralPath $moved.Path | Should -BeTrue
            $script = Get-TegoMovedCleanupScript $moved.Path $moved.Size $moved.Hash $proc.Id $proc.StartTime.ToFileTimeUtc()
            Stop-Process -Id $proc.Id -Force
            $proc.WaitForExit(10000) | Should -BeTrue
            & ([scriptblock]::Create($script))
            Test-Path -LiteralPath $moved.Path | Should -BeFalse
        } finally { if (!$proc.HasExited) { Stop-Process -Id $proc.Id -Force } }
    }
    It 'reports a file another program holds open, by path, and does not call the folder gone' {
        if (-not $script:OnWindows) { Set-ItResult -Skipped -Because 'a file held open blocks deletion only on Windows'; return }
        $root = Join-Path $TestDrive 'Tego-held'
        [void](New-Item -ItemType Directory -Force $root)
        $held = Join-Path $root 'relay.log'
        Set-Content $held 'x'
        Mock Start-Sleep {}
        $stream = [IO.File]::Open($held, 'Open', 'ReadWrite', 'None')
        try {
            $left = @(Remove-TegoFolder $root)
            $left | Should -Contain $held
            Test-Path -LiteralPath $root | Should -BeTrue
        } finally { $stream.Dispose() }
        @(Remove-TegoFolder $root).Count | Should -Be 0
    }
}
Describe 'removing the folder never goes through a link inside it' {
    BeforeAll {
        $script:OnWindows = ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop')
        # A made folder tree with a link in it: $script:Outside holds a file the removal must not touch.
        function New-LinkedTree([string]$Name, [scriptblock]$MakeLink) {
            $root = Join-Path $TestDrive $Name
            $outside = Join-Path $TestDrive "$Name-outside"
            [void](New-Item -ItemType Directory -Force (Join-Path $root 'bin'))
            [void](New-Item -ItemType Directory -Force (Join-Path $outside 'deeper'))
            Set-Content (Join-Path $root 'bin/tego.exe') 'program'
            Set-Content (Join-Path $outside 'precious.txt') 'keep'
            Set-Content (Join-Path $outside 'deeper/also.txt') 'keep'
            & $MakeLink (Join-Path $root 'linked') $outside
            return @{ Root = $root; Outside = $outside }
        }
    }
    It 'leaves what a symbolic link inside the folder points to, and the folder is gone' {
        $t = New-LinkedTree 'Tego-symlink' { param($link, $target) [void](New-Item -ItemType SymbolicLink -Path $link -Target $target) }
        @(Remove-TegoFolder $t.Root).Count | Should -Be 0
        Test-Path -LiteralPath $t.Root | Should -BeFalse
        Get-Content (Join-Path $t.Outside 'precious.txt') | Should -Be 'keep'
        Get-Content (Join-Path $t.Outside 'deeper/also.txt') | Should -Be 'keep'
    }
    It 'never asks Remove-Item to go through the folder recursively (Windows PowerShell 5.1 would follow a link)' {
        # PowerShell 7 does not follow a link on -Recurse, so only the function's own text can show it is not used
        (Get-Command Remove-TegoFolder).ScriptBlock.ToString() | Should -Not -Match '-Recurse'
    }
    It 'leaves what a symbolic link to a file points to' {
        $root = Join-Path $TestDrive 'Tego-filelink'
        [void](New-Item -ItemType Directory -Force $root)
        $target = Join-Path $TestDrive 'Tego-filelink-target.txt'
        Set-Content $target 'keep'
        [void](New-Item -ItemType SymbolicLink -Path (Join-Path $root 'notes.txt') -Target $target)
        @(Remove-TegoFolder $root).Count | Should -Be 0
        Test-Path -LiteralPath $root | Should -BeFalse
        Get-Content $target | Should -Be 'keep'
    }
    It 'removes a folder that is itself a link as a link only' {
        $outside = Join-Path $TestDrive 'Tego-rootlink-outside'
        [void](New-Item -ItemType Directory -Force $outside)
        Set-Content (Join-Path $outside 'precious.txt') 'keep'
        $root = Join-Path $TestDrive 'Tego-rootlink'
        [void](New-Item -ItemType SymbolicLink -Path $root -Target $outside)
        @(Remove-TegoFolder $root).Count | Should -Be 0
        Test-Path -LiteralPath $root | Should -BeFalse
        Get-Content (Join-Path $outside 'precious.txt') | Should -Be 'keep'
    }
    It 'removes a plain folder tree' {
        $root = Join-Path $TestDrive 'Tego-plain'
        [void](New-Item -ItemType Directory -Force (Join-Path $root 'a/b'))
        Set-Content (Join-Path $root 'a/b/f.txt') 'x'
        Set-Content (Join-Path $root 'g.txt') 'x'
        @(Remove-TegoFolder $root).Count | Should -Be 0
        Test-Path -LiteralPath $root | Should -BeFalse
    }
    It 'leaves what a junction inside the folder points to (Windows only)' {
        if (-not $script:OnWindows) { Set-ItResult -Skipped -Because 'a junction exists only on Windows'; return }
        $t = New-LinkedTree 'Tego-junction' { param($link, $target) [void](New-Item -ItemType Junction -Path $link -Target $target) }
        @(Remove-TegoFolder $t.Root).Count | Should -Be 0
        Test-Path -LiteralPath $t.Root | Should -BeFalse
        Get-Content (Join-Path $t.Outside 'precious.txt') | Should -Be 'keep'
        Get-Content (Join-Path $t.Outside 'deeper/also.txt') | Should -Be 'keep'
    }
}
Describe 'real confirmation and digest functions' {
    It 'throws away what was typed earlier, before it reads the answer' {
        $script:TegoYes=$false
        Mock Test-TegoInteractive { return $true }
        Mock Write-Host {}
        $script:Order = New-Object 'System.Collections.Generic.List[string]'
        Mock Clear-TegoTypedAhead { $script:Order.Add('clear') }
        Mock Read-Host { $script:Order.Add('read'); return 'y' }
        Confirm-TegoStep 'go?' 'cmd' | Should -BeTrue
        $script:Order -join ',' | Should -Be 'clear,read'
        { Clear-TegoTypedAhead } | Should -Not -Throw
    }
    It 'asks again for an answer that is not clearly yes or no, and takes the default on Enter' {
        $script:TegoYes=$false
        Mock Test-TegoInteractive { return $true }
        Mock Write-Host {}
        $script:Answers = New-Object 'System.Collections.Generic.Queue[string]'
        Mock Read-Host { $script:Answers.Dequeue() }
        'ja','x','y' | ForEach-Object { $script:Answers.Enqueue($_) }
        Confirm-TegoStep 'go?' 'cmd' | Should -BeTrue
        Should -Invoke Read-Host -Times 3
        'ja','nein','nope' | ForEach-Object { $script:Answers.Enqueue($_) }
        Confirm-TegoStep 'go?' 'cmd' | Should -BeFalse
        'n' | ForEach-Object { $script:Answers.Enqueue($_) }
        Confirm-TegoStep 'go?' 'cmd' | Should -BeFalse
        '' | ForEach-Object { $script:Answers.Enqueue($_) }
        Confirm-TegoStep 'go?' 'cmd' $true | Should -BeFalse
        '' | ForEach-Object { $script:Answers.Enqueue($_) }
        Confirm-TegoStep 'go?' 'cmd' | Should -BeTrue
    }
    It 'accepts installation yes and declines default-no independently of terminal presence' {
        $script:TegoYes=$true
        Confirm-TegoStep 'change?' 'manual command' | Should -BeTrue
        $script:TegoYes=$false
        Confirm-TegoStep 'change?' 'manual command' $true | Should -BeFalse
    }
    It 'keeps default-no even under an install-time blanket yes' {
        $script:TegoYes=$true
        Confirm-TegoStep 'optional global change?' 'manual command' $true | Should -BeFalse
    }
    It 'checks actual bytes and rejects duplicate or missing checksums' {
        $file=Join-Path $TestDrive 'asset'
        [IO.File]::WriteAllText($file, 'checked bytes')
        $hash=Get-TegoHash $file
        Assert-TegoAsset $file 'asset' "$hash  asset`n"
        { Assert-TegoAsset $file 'asset' '' } | Should -Throw '*Checksum*'
        { Assert-TegoAsset $file 'asset' "$hash  asset`n$hash  asset`n" } | Should -Throw '*Checksum*'
        Set-Content $file 'changed'
        { Assert-TegoAsset $file 'asset' "$hash  asset`n" } | Should -Throw '*Checksum*'
    }
}

Describe 'dashboard relay stop before tego.exe is replaced or removed' {
    BeforeEach {
        $script:Root = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Force $script:Root)
        $script:Stopped = @()
        $script:Started = [datetime]::FromFileTimeUtc(133000000000000000)
        Mock Stop-Process { $script:Stopped += $Id }
    }
    It 'stops only the recorded relay still running the installed tego.exe with its recorded start' {
        $exe = Join-Path $script:Root 'bin\tego.exe'
        Mock Get-Process { $p = [pscustomobject]@{Id=$Id;Path=$exe;StartTime=$script:Started}; $p | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($t) $true }; return $p }
        [IO.File]::WriteAllText((Join-Path $script:Root 'relay.json'), '{"pid":4242,"start":133000000000000000,"port":8484,"exe":"x"}')
        Stop-TegoRelay $script:Root
        $script:Stopped | Should -Be @(4242)
        Test-Path (Join-Path $script:Root 'relay.json') | Should -BeFalse
    }
    It 'leaves a reused pid or another program alone, and drops the stale record' {
        foreach ($case in @(@{Path=(Join-Path $script:Root 'bin\tego.exe');Start='133000000000000001'}, @{Path='C:\Windows\notepad.exe';Start='133000000000000000'})) {
            $script:Case = $case
            Mock Get-Process { $p = [pscustomobject]@{Id=$Id;Path=$script:Case.Path;StartTime=$script:Started}; return $p }
            [IO.File]::WriteAllText((Join-Path $script:Root 'relay.json'), '{"pid":4242,"start":'+$case.Start+',"port":8484,"exe":"x"}')
            Stop-TegoRelay $script:Root
            Test-Path (Join-Path $script:Root 'relay.json') | Should -BeFalse
        }
        $script:Stopped.Count | Should -Be 0
    }
    It 'keeps the record and says where to stop it when this window cannot end the relay: <Name>' -ForEach @(
        @{Name='nothing about it can be read'; Path=$false; Start=$false},
        @{Name='its program cannot be read'; Path=$false; Start=$true},
        @{Name='Windows refuses to end it'; Path=$true; Start=$true}
    ) {
        $script:Seen = @{Path=$null;StartTime=$null}
        if ($Path) { $script:Seen.Path = Join-Path $script:Root 'bin\tego.exe' }
        if ($Start) { $script:Seen.StartTime = $script:Started }
        Mock Get-Process { return [pscustomobject]@{Id=$Id;Path=$script:Seen.Path;StartTime=$script:Seen.StartTime} }
        Mock Stop-Process { throw 'Access is denied' }
        $script:Messages = New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        [IO.File]::WriteAllText((Join-Path $script:Root 'relay.json'), '{"pid":4242,"start":133000000000000000,"port":8484,"exe":"x"}')
        { Stop-TegoRelay $script:Root } | Should -Not -Throw
        Test-Path (Join-Path $script:Root 'relay.json') | Should -BeTrue
        ($script:Messages -join "`n") | Should -Match "The dashboard's connection was started from an administrator window\. Run tego dashboard --stop there\."
        ($script:Messages -join "`n") | Should -Not -Match 'Stopped the dashboard connection'
    }
    It 'cleans up after an earlier removal that left the relay record' {
        [IO.File]::WriteAllText((Join-Path $script:Root 'installer-owned'), '')
        [IO.File]::WriteAllText((Join-Path $script:Root 'relay.json'), '{"pid":4242,"start":1,"port":8484,"exe":"x"}')
        Mock Get-Process { throw 'Cannot find a process with the process identifier 4242.' }
        Mock Test-TegoUserPathHas { return $true }
        Mock Write-Host {}
        { Clear-TegoLeftover $script:Root } | Should -Not -Throw
        Test-Path (Join-Path $script:Root 'relay.json') | Should -BeFalse
    }
    It 'never fails the install when the relay is gone or its record is unreadable' {
        Mock Get-Process { throw 'Cannot find a process with the process identifier 4242.' }
        [IO.File]::WriteAllText((Join-Path $script:Root 'relay.json'), '{"pid":4242,"start":1,"port":8484,"exe":"x"}')
        { Stop-TegoRelay $script:Root } | Should -Not -Throw
        [IO.File]::WriteAllText((Join-Path $script:Root 'relay.json'), 'not json')
        { Stop-TegoRelay $script:Root } | Should -Not -Throw
        { Stop-TegoRelay (Join-Path $TestDrive 'absent') } | Should -Not -Throw
        $script:Stopped.Count | Should -Be 0
    }
}

Describe 'release selection and authenticated asset boundary' {
    BeforeAll {
        function cosign { $global:LASTEXITCODE = $script:CosignCode }
    }
    BeforeEach {
        $script:ReleaseWork = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $script:Origin = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory $script:ReleaseWork)
        [void](New-Item -ItemType Directory $script:Origin)
        $env:TEGO_VERSION='0.2.0'
        $env:TEGO_BASE_URL='https://release.invalid'
        $env:TEGO_CHECKSUMS_SHA256=''
        $env:TEGO_VERIFY='sha256'
        $script:CosignCode=0
        $script:Tamper=$false
        $sums=''
        foreach ($asset in @('install.sh','install.ps1','windows-provision.sh','windows-entry.py','tego_0.2.0_windows_amd64.exe')) {
            $path=Join-Path $script:Origin $asset
            [IO.File]::WriteAllText($path,'checked '+$asset)
            $sums += (Get-TegoHash $path)+'  '+$asset+"`n"
        }
        [IO.File]::WriteAllText((Join-Path $script:Origin 'tego_0.2.0_checksums.txt'),$sums)
        Mock Receive-TegoFile {
            $name=($Url -split '/')[-1]
            if ($name -eq 'latest') { [IO.File]::WriteAllText($Destination,"302 https://github.com/$TegoRepository/releases/tag/v0.2.0"); return }
            if ($name.EndsWith('.sigstore.json')) { [IO.File]::WriteAllText($Destination,'bundle'); return }
            Copy-Item -LiteralPath (Join-Path $script:Origin $name) -Destination $Destination
            if ($script:Tamper -and $name -eq 'windows-entry.py') { Add-Content -LiteralPath $Destination 'changed' }
        }
    }
    It 'normalizes the selected release and carries the checksums digest' {
        $release=Get-TegoRelease $script:ReleaseWork
        $release.Tag | Should -Be 'v0.2.0'
        $release.Digest | Should -Be (Get-TegoHash (Join-Path $script:Origin 'tego_0.2.0_checksums.txt'))
        Should -Invoke Receive-TegoFile -Times 0 -ParameterFilter { $Url.EndsWith('/latest') }
    }
    It 'resolves latest once before using only that selected release' {
        $env:TEGO_VERSION=''
        (Get-TegoRelease $script:ReleaseWork).Tag | Should -Be 'v0.2.0'
        Should -Invoke Receive-TegoFile -Times 1 -ParameterFilter { $Url.EndsWith('/latest') }
    }
    It 'rejects changed guest code before it can be executed' {
        $script:Tamper=$true
        { Get-TegoRelease $script:ReleaseWork } | Should -Throw '*Checksum*'
    }
    It 'rejects a changed pinned checksums file before interpreting assets' {
        $env:TEGO_CHECKSUMS_SHA256='0'*64
        { Get-TegoRelease $script:ReleaseWork } | Should -Throw '*Pinned checksums*'
        Should -Invoke Receive-TegoFile -Times 1
    }
    It 'rejects a bad signer result and never falls back to SHA256' {
        $env:TEGO_VERIFY='cosign'
        $script:CosignCode=1
        { Get-TegoRelease $script:ReleaseWork } | Should -Throw '*signature did not verify*'
        Should -Invoke Receive-TegoFile -Times 0 -ParameterFilter { $Url.EndsWith('/windows-entry.py') }
    }
    It 'refuses HTTP without an explicit test transport switch before any download' {
        $env:TEGO_BASE_URL='http://release.invalid'
        $env:TEGO_TEST_HTTP=''
        { Get-TegoRelease $script:ReleaseWork } | Should -Throw '*HTTPS*'
        Should -Invoke Receive-TegoFile -Times 0
    }
    It 'rejects unsafe version, mirror and verification modes with a next step' {
        $env:TEGO_VERSION='v1;bad'
        { Get-TegoRelease $script:ReleaseWork } | Should -Throw '*No valid release tag*'
        $env:TEGO_VERSION='v0.2.0'
        $env:TEGO_BASE_URL='https://host/space here'
        { Get-TegoRelease $script:ReleaseWork } | Should -Throw '*TEGO_BASE_URL*'
        $env:TEGO_BASE_URL='https://release.invalid'
        $env:TEGO_VERIFY='bad'
        { Get-TegoRelease $script:ReleaseWork } | Should -Throw '*TEGO_VERIFY must*'
    }
}

Describe 'a published copy knows its own release' {
    BeforeEach {
        $env:TEGO_VERSION = ''; $env:TEGO_BASE_URL = ''; $env:TEGO_API_URL = ''; $env:TEGO_LATEST_URL = ''; $env:TEGO_TEST_HTTP = ''
        $env:TEGO_VERIFY = 'sha256'; $env:TEGO_CHECKSUMS_SHA256 = ''
        $script:W = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')); [void](New-Item -ItemType Directory $script:W)
        $script:Messages = New-Object 'System.Collections.Generic.List[string]'
        $script:Got = New-Object 'System.Collections.Generic.List[string]'
        $script:Latest = 'v0.2.0'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        # The lookup answers as the releases page does; the first download of the chosen release ends the case.
        Mock Receive-TegoFile {
            $script:Got.Add($Url)
            if ($Url.EndsWith('/releases/latest')) {
                if (!$script:Latest) { Stop-TegoInstall 6 'The site refused the download. Next: try again in a few minutes.' }
                [IO.File]::WriteAllText($Destination, "302 https://github.com/$TegoRepository/releases/tag/$($script:Latest)"); return
            }
            Stop-TegoInstall 9 'the case ends here'
        }
        function Get-Picked {
            try { Get-TegoRelease $script:W } catch { }
            $asked = @($script:Got | Where-Object { $_ -match '_checksums\.txt$' })
            if ($asked.Count -ne 1) { return '' }
            return ($asked[0] -split '/')[-2]
        }
    }
    It 'installs the newer of its own release and the latest: own <Own>, latest <Latest>' -ForEach @(
        @{Own='v0.3.0';Latest='v0.2.0';Want='v0.3.0'}, @{Own='v0.2.0';Latest='v0.3.0';Want='v0.3.0'}, @{Own='v0.2.0';Latest='v0.2.0';Want='v0.2.0'},
        @{Own='v0.2.0-rc.8';Latest='v0.1.3';Want='v0.2.0-rc.8'}, @{Own='v0.2.0-rc.8';Latest='v0.2.0';Want='v0.2.0'}
    ) {
        $TegoOwnRelease = $Own; $script:Latest = $Latest
        Get-Picked | Should -Be $Want
        ($script:Messages -join "`n") | Should -Not -Match 'did not name the latest version'
    }
    It 'installs its own release, saying so in one line, when the latest cannot be learned' {
        $TegoOwnRelease = 'v0.2.0-rc.8'; $script:Latest = ''
        Get-Picked | Should -Be 'v0.2.0-rc.8'
        @($script:Messages | Where-Object { $_ -ceq '  GitHub did not name the latest version. Installing v0.2.0-rc.8, the release this installer belongs to.' }).Count | Should -Be 1
        ($script:Messages -join "`n") | Should -Not -Match 'refused'
    }
    It 'installs its own release when the answer names no release' {
        $TegoOwnRelease = 'v0.2.0'; $script:Latest = 'latest'
        Get-Picked | Should -Be 'v0.2.0'
        ($script:Messages -join "`n") | Should -Match 'did not name the latest version'
    }
    It 'stops as before when the latest cannot be learned and there is no own release' {
        $TegoOwnRelease = ''; $script:Latest = ''
        $failure = $null
        try { Get-TegoRelease $script:W } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be 6
        $script:Messages[0] | Should -Be '  X The site refused the download.'
        $script:Got.Count | Should -Be 1
    }
    It 'stops on an own release that is not one, before anything is asked of the network: <Own>' -ForEach @(
        @{Own='v0.2.0;x'}, @{Own='latest'}, @{Own='v0.2.0/../x'}
    ) {
        $TegoOwnRelease = $Own
        $failure = $null
        try { Get-TegoRelease $script:W } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be 5
        ($script:Messages -join ' ') | Should -Match 'names a release that is not a release version'
        $script:Got.Count | Should -Be 0
    }
    It 'lets TEGO_VERSION win over its own release, with no lookup' {
        $TegoOwnRelease = 'v0.3.0'; $env:TEGO_VERSION = 'v0.2.0'
        Get-Picked | Should -Be 'v0.2.0'
        @($script:Got | Where-Object { $_.EndsWith('/releases/latest') }).Count | Should -Be 0
    }
    It 'gives a candidate''s own installer in the line to paste after a restart' {
        $TegoOwnRelease = 'v0.2.0-rc.8'
        $env:SystemRoot = $TestDrive
        Mock Confirm-TegoStep { return $true }
        Mock Start-Process { return @{ExitCode=10} }
        Update-TegoWsl $false | Should -BeFalse
        $script:Messages[-1].Trim() | Should -BeExactly "irm https://github.com/$TegoRepository/releases/download/v0.2.0-rc.8/install.ps1 | iex"
        $env:SystemRoot = $script:OriginalSystemRoot
    }
    It 'orders release names by SemVer precedence: <First> before <Second>' -ForEach @(
        @{First='v0.2.0-rc.1';Second='v0.2.0'}, @{First='v0.2.0-rc.2';Second='v0.2.0-rc.10'}, @{First='v0.1.3';Second='v0.2.0-rc.1'},
        @{First='v0.9.0';Second='v0.10.0'}, @{First='v0.2.0-alpha';Second='v0.2.0-beta'}, @{First='v0.2.0-1';Second='v0.2.0-alpha'},
        @{First='v0.2.0-rc';Second='v0.2.0-rc.1'}, @{First='0.2.0';Second='v0.2.1'}
    ) {
        Test-TegoVersionOlder $First $Second | Should -BeTrue
        Test-TegoVersionOlder $Second $First | Should -BeFalse
        Test-TegoVersionOlder $First $First | Should -BeFalse
    }
}

Describe 'explicit optional global WSLg change' {
    BeforeEach {
        $script:ConfigRoot = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory $script:ConfigRoot)
        $script:ConfigFile = Join-Path $script:ConfigRoot '.wslconfig'
        Mock Get-TegoWslConfigPath { return $script:ConfigFile }
    }
    It 'leaves the file absent on default-no and explains remaining channels' {
        Set-TegoWslg $script:ConfigRoot
        Test-Path $script:ConfigFile | Should -BeFalse
    }
    It 'preserves unrelated settings and creates a backup after explicit yes' {
        [IO.File]::WriteAllText($script:ConfigFile,"[wsl2]`nmemory=4GB`n[experimental]`nsparseVhd=true`n")
        Mock Confirm-TegoStep { return $true }
        Set-TegoWslg $script:ConfigRoot $true
        $text=[IO.File]::ReadAllText($script:ConfigFile)
        $text | Should -Match 'memory=4GB'
        $text | Should -Match 'sparseVhd=true'
        $text | Should -Match 'guiApplications=false'
        Test-Path (Join-Path $script:ConfigRoot 'wslconfig-before') | Should -BeTrue
        Set-TegoWslg $script:ConfigRoot $true
        ([regex]::Matches([IO.File]::ReadAllText($script:ConfigFile),'guiApplications=')).Count | Should -Be 1
    }
    It 'refuses ambiguous repeated sections instead of rewriting them' {
        [IO.File]::WriteAllText($script:ConfigFile,"[wsl2]`n[wsl2]`n")
        Mock Confirm-TegoStep { return $true }
        { Set-TegoWslg $script:ConfigRoot $true } | Should -Not -Throw
        [IO.File]::ReadAllText($script:ConfigFile) | Should -Be "[wsl2]`n[wsl2]`n"
    }
}

Describe 'installer entry and caller scope (real PowerShell subprocesses)' {
    It 'irm-style execution leaves preferences, helpers and installer variables out of the caller' {
        $env:TEGO_TEST_INSTALLER = Join-Path $PSScriptRoot 'install.ps1'
        $probe = @'
$ErrorActionPreference='Continue'
$before=@(Get-Variable | Select-Object -ExpandProperty Name)
Get-Content -Raw $env:TEGO_TEST_INSTALLER | Invoke-Expression
if ($ErrorActionPreference -ne 'Continue') { throw 'caller preference changed' }
if (Get-Command Stop-TegoInstall -ErrorAction SilentlyContinue) { throw 'installer function escaped' }
if (Get-Variable TegoRepository,TegoOwnRelease,TegoLive,TegoGuide,Yes,Uninstall,LoadOnly -ErrorAction SilentlyContinue) { throw 'installer variable escaped' }
'SCOPE_OK'
'@
        $output = & $script:PsHost -NoLogo -NoProfile -NonInteractive -Command $probe
        $LASTEXITCODE | Should -Be 0
        $output | Should -Contain 'SCOPE_OK'
    }
    It 'runs setup of the installed program after the install, and keeps the install result: <how>' -TestCases @(
        @{ how = 'as a file' }
        @{ how = 'irm-style' }
    ) {
        param($how)
        # A stand-in program that ends with 3, and a stand-in install that ends well and asks for it to be run.
        $guide = Join-Path $TestDrive 'stand-in-tego.ps1'
        [IO.File]::WriteAllText($guide, 'Write-Host "guide ran: $args"; exit 3')
        $stub = 'function Invoke-TegoInstall { $TegoGuide.Setup = $env:TEGO_TEST_GUIDE; return 0 }; '
        $source = Get-Content -Raw (Join-Path $PSScriptRoot 'install.ps1')
        $source = $source.Replace('if (!$LoadOnly) {', $stub + 'if (!$LoadOnly) {')
        $file = Join-Path $TestDrive 'guide-install.ps1'
        [IO.File]::WriteAllText($file, $source)
        $env:TEGO_TEST_GUIDE = $guide
        $env:TEGO_TEST_OBSERVED_INSTALLER = $file
        if ($how -eq 'as a file') {
            $output = & $script:PsHost -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $file
            $LASTEXITCODE | Should -Be 0
        } else {
            $probe = 'Get-Content -Raw $env:TEGO_TEST_OBSERVED_INSTALLER | Invoke-Expression; "after=$LASTEXITCODE"'
            $output = & $script:PsHost -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $probe
            $output | Should -Contain 'after=0'
        }
        ($output -join "`n") | Should -Match 'guide ran: setup'
    }
    It 'says the closing lines and keeps the install result when the installed program cannot start' {
        $stub = 'function Invoke-TegoInstall { $TegoGuide.Setup = $env:TEGO_TEST_GUIDE; $TegoGuide.Closing = @(''Next: tego setup''); return 0 }; '
        $source = Get-Content -Raw (Join-Path $PSScriptRoot 'install.ps1')
        $file = Join-Path $TestDrive 'gone-install.ps1'
        [IO.File]::WriteAllText($file, $source.Replace('if (!$LoadOnly) {', $stub + 'if (!$LoadOnly) {'))
        $env:TEGO_TEST_GUIDE = Join-Path $TestDrive 'removed-since/tego.exe'
        $output = & $script:PsHost -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $file
        $LASTEXITCODE | Should -Be 0
        $output | Should -Contain '  X The setup could not start.'
        $output | Should -Contain 'Next: tego setup'
    }
    It 'says the closing lines when Ctrl-C stops the question' {
        # What Ctrl-C at Read-Host raises: no catch sees it, and the statements after it do not run.
        $probe = 'function Confirm-TegoStep { throw [System.Management.Automation.PipelineStoppedException]::new() }; [void](Request-TegoSetup @(''Next: tego setup'')); ''not reached''; return; '
        $source = Get-Content -Raw (Join-Path $PSScriptRoot 'install.ps1')
        $file = Join-Path $TestDrive 'stopped-install.ps1'
        [IO.File]::WriteAllText($file, $source.Replace('if (!$LoadOnly) {', $probe + 'if (!$LoadOnly) {'))
        $output = & $script:PsHost -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $file
        $output | Should -Contain 'Next: tego setup'
        $output | Should -Not -Contain 'not reached'
    }
    It 'observes every file switch before any platform action' {
        $source=Get-Content -Raw (Join-Path $PSScriptRoot 'install.ps1')
        $probe='@{Yes=[bool]$Yes;Uninstall=[bool]$Uninstall;DisableWslg=[bool]$DisableWslg;LoadOnly=[bool]$LoadOnly;LauncherPid=$LauncherPid} | ConvertTo-Json -Compress; return; '
        $source=$source.Replace('if (!$LoadOnly) {',$probe+'if (!$LoadOnly) {')
        $file=Join-Path $TestDrive 'observed-install.ps1'
        [IO.File]::WriteAllText($file,$source)
        $output=& $script:PsHost -NoLogo -NoProfile -NonInteractive -File $file -Yes -Uninstall -DisableWslg -LoadOnly -LauncherPid 321
        $LASTEXITCODE | Should -Be 0
        $values=($output -join "`n") | ConvertFrom-Json
        $values.Yes | Should -BeTrue
        $values.Uninstall | Should -BeTrue
        $values.DisableWslg | Should -BeTrue
        $values.LoadOnly | Should -BeTrue
        $values.LauncherPid | Should -Be 321
    }
    It 'irm-style entry does not inherit a containing scripts removal arguments' {
        $source=Get-Content -Raw (Join-Path $PSScriptRoot 'install.ps1')
        $probe='@{Yes=[bool]$Yes;Uninstall=[bool]$Uninstall;DisableWslg=[bool]$DisableWslg;LauncherPid=$LauncherPid} | ConvertTo-Json -Compress; return; '
        $source=$source.Replace('if (!$LoadOnly) {',$probe+'if (!$LoadOnly) {')
        $file=Join-Path $TestDrive 'observed-iex.ps1'
        [IO.File]::WriteAllText($file,$source)
        $env:TEGO_TEST_OBSERVED_INSTALLER=$file
        $driver=Join-Path $TestDrive 'containing-script.ps1'
        [IO.File]::WriteAllText($driver,'Get-Content -Raw $env:TEGO_TEST_OBSERVED_INSTALLER | Invoke-Expression')
        $output=& $script:PsHost -NoLogo -NoProfile -NonInteractive -File $driver -Uninstall -Yes -DisableWslg -LauncherPid 321
        $LASTEXITCODE | Should -Be 0
        $values=($output -join "`n") | ConvertFrom-Json
        $values.Yes | Should -BeFalse
        $values.Uninstall | Should -BeFalse
        $values.DisableWslg | Should -BeFalse
        $values.LauncherPid | Should -Be 0
    }
    It 'file switch binding returns the Linux rejection exit rather than falling through' -Skip:$OnWindowsHost {
        & $script:PsHost -NoLogo -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'install.ps1') -Yes
        $LASTEXITCODE | Should -Be 3
    }
}

Describe 'wsl.exe output is decoded from bytes, whatever the language' -Skip:$OnWindowsHost {
    BeforeAll {
        $script:OldRoot = $env:SystemRoot
        $env:SystemRoot = Join-Path $TestDrive 'fakeroot'
        $dir = Join-Path $env:SystemRoot 'System32'
        [void](New-Item -ItemType Directory -Force $dir)
        $fake = Join-Path $dir 'wsl.exe'
        [IO.File]::WriteAllText($fake, @'
#!/bin/sh
case "$1" in
  utf16) printf 'A\000\026\004\r\000\n\000B\000'; exit 3 ;;
  utf16bom) printf '\377\376h\000i\000'; exit 0 ;;
  utf8) printf '\320\226 ok\n'; exit 0 ;;
  stderr) printf 'out\n'; printf 'oops\n' >&2; exit 9 ;;
  echo) cat; exit 0 ;;
  args) for a in "$@"; do printf '[%s]' "$a"; done; exit 7 ;;
esac
'@.Replace("`r`n","`n"))
        & chmod +x $fake
    }
    AfterAll { $env:SystemRoot = $script:OldRoot }
    It 'decodes UTF-16LE with letters outside ASCII, a byte order mark, and UTF-8, and returns the exit code' {
        $r = Invoke-TegoWsl @('utf16')
        $r.Code | Should -Be 3
        $r.Text | Should -BeExactly ("A" + [char]0x0416 + "`r`nB")
        (Invoke-TegoWsl @('utf16bom')).Text | Should -BeExactly 'hi'
        (Invoke-TegoWsl @('utf8')).Text | Should -BeExactly ([string][char]0x0416 + " ok`n")
    }
    It 'keeps what the program wrote on its error stream, and passes standard input unchanged' {
        $r = Invoke-TegoWsl @('stderr')
        $r.Code | Should -Be 9
        $r.Text | Should -Match 'out'
        $r.Text | Should -Match 'oops'
        (Invoke-TegoWsl @('echo') "line1`nline2`n").Text | Should -BeExactly "line1`nline2`n"
    }
    It 'passes an argument with spaces, quotes and a trailing backslash as one argument' {
        $folder = 'C:\Users\J' + [char]0x00F6 + 'rg M' + [char]0x00FC + 'ller\Tego\distro'
        $r = Invoke-TegoWsl @('args', $folder, 'say "hi"', 'dir\', '')
        $r.Code | Should -Be 7
        $r.Text | Should -BeExactly "[args][$folder][say `"hi`"][dir\][]"
    }
    It 'quotes by the Windows command-line rules' {
        ConvertTo-TegoArgument 'plain' | Should -BeExactly 'plain'
        ConvertTo-TegoArgument 'a b' | Should -BeExactly '"a b"'
        ConvertTo-TegoArgument 'a b\' | Should -BeExactly '"a b\\"'
        ConvertTo-TegoArgument 'x"y' | Should -BeExactly '"x\"y"'
        ConvertTo-TegoArgument '' | Should -BeExactly '""'
    }
    It 'reads the version from the digits of the first line only' {
        Mock Invoke-TegoWsl { return @{Code=0;Text="WSL-Version: 2.6.3.0`nKernel: 6.6.87.2`n"} }
        Get-TegoWslVersion | Should -Be ([version]'2.6.3')
        Mock Invoke-TegoWsl { return @{Code=1;Text="Invalid 9.9.9"} }
        Get-TegoWslVersion | Should -BeNullOrEmpty
    }
}

Describe 'downloads: retries, proxy, TLS and what a failure says' {
    BeforeEach {
        $script:Tries = 0
        $script:Said = New-Object 'System.Collections.Generic.List[string]'
        $script:Sleeps = New-Object 'System.Collections.Generic.List[int]'
        Mock Write-Host { $script:Said.Add([string]$Object) }
        Mock Start-Sleep { $script:Sleeps.Add([int]$Seconds) }
        Mock Get-TegoWebOptions { return @{} }
        $script:Dest = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
    }
    It 'retries a dropped connection up to three times with growing waits, one line each, then succeeds' {
        Mock Save-TegoDownload {
            $script:Tries++
            if ($script:Tries -lt 3) { throw (New-Object Net.WebException('connection closed')) }
            [IO.File]::WriteAllText($Destination, 'data')
        }
        Receive-TegoFile 'https://x.invalid/a' $script:Dest
        $script:Tries | Should -Be 3
        ($script:Sleeps -join ',') | Should -Be '2,6'
        @($script:Said | Where-Object { $_ -match 'trying again' }).Count | Should -Be 2
        Get-Content -Raw $script:Dest | Should -Be 'data'
    }
    It 'gives up after the third try with the download exit status and what to do' {
        Mock Save-TegoDownload { $script:Tries++; throw (New-Object Net.WebException('down', [Net.WebExceptionStatus]::NameResolutionFailure)) }
        $failure = $null
        try { Receive-TegoFile 'https://x.invalid/a' $script:Dest } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be 6
        $script:Tries | Should -Be 3
        ($script:Said -join "`n") | Should -Match 'cannot reach the site'
    }
    It 'does not retry a distrusted certificate and says so' {
        Mock Save-TegoDownload { $script:Tries++; throw (New-Object Net.WebException('x', [Net.WebExceptionStatus]::TrustFailure)) }
        $failure = $null
        try { Receive-TegoFile 'https://x.invalid/a' $script:Dest } catch { $failure = $_ }
        $script:Tries | Should -Be 1
        $failure.Exception.Message | Should -Match 'replacing secure connections'
    }
    It 'says a file removed after the download is probably a security program, and an empty one too' {
        Mock Save-TegoDownload { $script:Tries++; [IO.File]::WriteAllText($Destination, '') }
        $failure = $null
        try { Receive-TegoFile 'https://x.invalid/a' $script:Dest } catch { $failure = $_ }
        $failure.Exception.Message | Should -Match 'security program'
        $failure.Exception.Data['TegoExitCode'] | Should -Be 6
        $gone = Join-Path $TestDrive 'gone'
        $failure = $null
        try { Assert-TegoAsset $gone 'gone' '' } catch { $failure = $_ }
        $failure.Exception.Message | Should -Match 'security program'
    }
}

Describe 'proxy and TLS settings of a download' {
    BeforeEach {
        $script:Saved = @{}
        foreach ($name in @('HTTPS_PROXY','https_proxy','HTTP_PROXY','http_proxy','NO_PROXY','no_proxy')) { $script:Saved[$name] = [Environment]::GetEnvironmentVariable($name); [Environment]::SetEnvironmentVariable($name, $null) }
    }
    AfterEach { foreach ($name in $script:Saved.Keys) { [Environment]::SetEnvironmentVariable($name, $script:Saved[$name]) } }
    It 'uses no proxy when none is set, and the environment proxy with the signed-in user otherwise' {
        (Get-TegoWebOptions 'https://github.com/x' $false).Count | Should -Be 0
        $env:HTTPS_PROXY = 'proxy.corp:8080'
        $o = Get-TegoWebOptions 'https://github.com/x' $false
        $o.Proxy | Should -Be 'http://proxy.corp:8080'
        $o.ContainsKey('ProxyUseDefaultCredentials') | Should -BeFalse
        $env:NO_PROXY = 'localhost, .github.com'
        (Get-TegoWebOptions 'https://api.github.com/x' $false).Count | Should -Be 0
        (Get-TegoWebOptions 'https://example.org/x' $false).Proxy | Should -Be 'http://proxy.corp:8080'
    }
    It 'turns TLS 1.2 on for Windows PowerShell and returns the earlier setting; PowerShell 7 is left alone' {
        Enable-TegoTls12 $false | Should -BeNullOrEmpty
        $before = [Net.ServicePointManager]::SecurityProtocol
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls
            $old = Enable-TegoTls12 $true
            $old | Should -Be ([Net.SecurityProtocolType]::Tls)
            ([Net.ServicePointManager]::SecurityProtocol -band [Net.SecurityProtocolType]::Tls12) | Should -Not -Be 0
        } finally { [Net.ServicePointManager]::SecurityProtocol = $before }
    }
    It 'names the limit of a GitHub lookup and the proxy sign-in' {
        Get-TegoDownloadHint ([Management.Automation.ErrorRecord]::new((New-Object Exception('x')),'x','NotSpecified',$null)) 'https://api.github.com/repos/o/r/releases/latest' 403 | Should -Match 'TEGO_VERSION'
        Get-TegoDownloadHint ([Management.Automation.ErrorRecord]::new((New-Object Exception('x')),'x','NotSpecified',$null)) 'https://github.com/a' 407 | Should -Match '(?i)sign in to it in your browser'
    }
}

Describe 'the version of the Tego distribution comes from the command first, then the registry Flags' {
    It 'reads the row of the named distribution by its last field, in any language' {
        $text = "  NOM   \u00c9TAT   VERSION`r`n* tego   Stopped   1`r`n  Ubuntu   Running   2`r`n".Replace('\u00c9',[string][char]0x00C9)
        ConvertFrom-TegoVerboseList $text | Should -Be 1
        ConvertFrom-TegoVerboseList "  NAME STATE VERSION`n  tego Running 2`n" | Should -Be 2
        ConvertFrom-TegoVerboseList "  NAME STATE VERSION`n  tego-old Running 1`n  Ubuntu Running 2`n" | Should -BeNullOrEmpty
        ConvertFrom-TegoVerboseList 'no installed distributions' | Should -BeNullOrEmpty
    }
    It 'agrees with 2, agrees with 1, trusts the command when they disagree, and falls back to the registry' -ForEach @(
        @{Flags=2;Command=2;Expect=2}, @{Flags=1;Command=1;Expect=1},
        @{Flags=2;Command=1;Expect=1}, @{Flags=1;Command=2;Expect=2},
        @{Flags=1;Command=$null;Expect=1}, @{Flags=2;Command=$null;Expect=2}, @{Flags=$null;Command=$null;Expect=$null}
    ) {
        $script:F=$Flags; $script:C=$Command
        Mock Get-TegoDistroFlagsVersion { return $script:F }
        Mock Get-TegoDistroListVersion { return $script:C }
        Get-TegoDistroVersion | Should -Be $Expect
    }
}

Describe 'the Constrained Language Mode stop uses only what that mode allows' {
    It 'has no method call, type use, New-Object or Add-Type before the stop, in the stop, or in the catch block' {
        $errors = $null
        $tree = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'install.ps1'), [ref]$null, [ref]$errors)
        $fn = $tree.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-TegoInstall' }, $true)
        $mode = $tree.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-TegoLanguageMode' }, $true)
        $statements = $fn.Body.EndBlock.Statements
        $tryIndex = 0
        while ($statements[$tryIndex] -isnot [Management.Automation.Language.TryStatementAst]) { $tryIndex++ }
        $try = $statements[$tryIndex]
        $early = @($statements[0..($tryIndex - 1)]) + @($try.CatchClauses.Body) + @($mode)
        $early.Count | Should -BeGreaterThan 3
        $allowedCommands = @('Write-Host', 'Get-TegoLanguageMode')
        foreach ($node in $early) {
            @($node.FindAll({ param($n) $n -is [Management.Automation.Language.InvokeMemberExpressionAst] -or $n -is [Management.Automation.Language.TypeExpressionAst] -or $n -is [Management.Automation.Language.UsingExpressionAst] }, $true)).Count | Should -Be 0
            foreach ($c in @($node.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true))) { $allowedCommands | Should -Contain $c.GetCommandName() }
        }
        # The stop itself: before the try, prints, returns 3, never throws.
        $stop = $statements[0..($tryIndex - 1)] | Where-Object { $_.Extent.Text -match 'Constrained Language Mode' }
        $stop.Extent.Text | Should -Match 'return 3'
        $stop.Extent.Text | Should -Not -Match 'throw|Stop-TegoInstall'
    }
    It 'returns 3 without entering the try (nothing else is called)' {
        Mock Get-TegoLanguageMode { return 'ConstrainedLanguage' }
        Mock Get-TegoPlatform { throw 'must not run' }
        Mock Write-Host {}
        Invoke-TegoInstall $true | Should -Be 3
        Should -Invoke Get-TegoPlatform -Times 0
        Should -Invoke Write-Host -Times 1 -ParameterFilter { $Object -match 'Constrained Language Mode' }
    }
}

Describe 'the administrator step passes the helper in the command line and answers by exit code' {
    AfterEach { $env:SystemRoot = $script:OriginalSystemRoot }
    BeforeEach {
        $script:Said = New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Said.Add([string]$Object) }
        Mock Confirm-TegoStep { return $true }
        $env:SystemRoot = $TestDrive
    }
    It 'passes the whole fixed helper in -EncodedCommand, with no path under TEMP or the profile, under 2000 characters' -ForEach @(
        @{Installed=$false;WslArgs=@('--install','--no-distribution')}, @{Installed=$true;WslArgs=@('--update')}
    ) {
        $script:Seen = $null
        Mock Start-Process { $script:Seen = @{ File = $FilePath; Args = @($ArgumentList); Verb = $Verb }; return @{ExitCode=0} }
        Update-TegoWsl $Installed | Should -BeTrue
        $script:Seen.Verb | Should -Be 'RunAs'
        $i = [array]::IndexOf($script:Seen.Args, '-EncodedCommand')
        $i | Should -BeGreaterThan -1
        $encoded = $script:Seen.Args[$i + 1]
        $text = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
        $text | Should -BeExactly (Get-TegoElevatedScript $WslArgs)
        ($script:Seen.Args -join ' ').Length | Should -BeLessThan 2000
        $joined = ($script:Seen.Args -join ' ') + $text
        $joined | Should -Not -Match ([regex]::Escape([IO.Path]::GetTempPath().TrimEnd('/','\')))
        $joined | Should -Not -Match '(?i)tego-wsl|\.ps1|result\.json|AppData|USERPROFILE|Users\\'
        $script:Seen.Args | Should -Not -Contain '-File'
        @(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Directory -Filter 'tego-wsl-*' -ErrorAction SilentlyContinue).Count | Should -Be 0
    }
    It 'embeds only the fixed arguments' {
        { Get-TegoElevatedScript @('--install; calc') } | Should -Throw '*unexpected wsl argument*'
        (Get-TegoElevatedScript @('--update')) | Should -Match "\$a=@\('--update'\)"
        (Get-TegoElevatedScript @('--install','--no-distribution')) | Should -Match "--web-download"
    }
    It 'maps each exit code to a result and a message' -ForEach @(
        @{Code=0;Ok=$true;Restart=$false;Say=''}, @{Code=10;Ok=$true;Restart=$true;Say=''},
        @{Code=20;Ok=$false;Restart=$false;Say='could not be enabled'}, @{Code=21;Ok=$false;Restart=$false;Say='could not run'},
        @{Code=1223;Ok=$false;Restart=$false;Say='did not return an answer'}, @{Code=$null;Ok=$false;Restart=$false;Say='did not return an answer'}
    ) {
        $o = Get-TegoElevatedOutcome $Code
        $o.Ok | Should -Be $Ok
        $o.Restart | Should -Be $Restart
        $o.Message | Should -Match $Say
    }
    It 'stops with a plain message and the command for each failing code, and prints the restart line for 10' -ForEach @(
        @{Code=20;Want='could not be enabled'}, @{Code=21;Want='could not run'}, @{Code=99;Want='did not return an answer'}
    ) {
        Mock Start-Process { return @{ExitCode=$script:Return} }
        $script:Return = $Code
        { Update-TegoWsl $false } | Should -Throw
        ($script:Said -join "`n") | Should -Match $Want
        ($script:Said -join "`n") | Should -Match 'wsl.exe --install --no-distribution'
    }
}

Describe 'one strict release-name pattern' {
    It 'accepts v-three-numbers with an optional pre-release part and nothing else' -ForEach @(
        @{Name='v0.2.0';Ok=$true}, @{Name='0.2.0';Ok=$true}, @{Name='v0.2.0-rc.1';Ok=$true}, @{Name='v1.10.3-beta-2';Ok=$true},
        @{Name='v0.2.0-';Ok=$false}, @{Name='v0.2.0--x';Ok=$false}, @{Name='v0.2.0+build';Ok=$false}, @{Name='v0.2';Ok=$false},
        @{Name='v1;bad';Ok=$false}, @{Name='v0.2.0 ';Ok=$false}, @{Name='v0.2.0/../x';Ok=$false}, @{Name='-v0.2.0';Ok=$false},
        @{Name='v0.2.0-$x';Ok=$false}, @{Name='';Ok=$false}, @{Name='v0.2.0?a=b';Ok=$false}, @{Name='v0.2.0#x';Ok=$false}
    ) {
        Test-TegoVersionName $Name | Should -Be $Ok
    }
}

Describe 'the network tag and the proxy credentials' {
    BeforeEach {
        $env:TEGO_VERSION=''; $env:TEGO_BASE_URL='https://release.invalid'; $env:TEGO_VERIFY='sha256'; $env:TEGO_CHECKSUMS_SHA256=''
        $script:W = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')); [void](New-Item -ItemType Directory $script:W)
        $script:Got = New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host {}
    }
    It 'refuses a tag read from the network that is not a release name, before any URL is built' -ForEach @(
        @{Tag='v0.2.0;calc'}, @{Tag='v0.2.0+x'}, @{Tag='../../evil'}, @{Tag='latest'}
    ) {
        $script:Tag = $Tag
        Mock Receive-TegoFile { $script:Got.Add($Url); if ($Url -match 'latest') { [IO.File]::WriteAllText($Destination, "302 https://github.com/$TegoRepository/releases/tag/$($script:Tag)") } }
        $failure = $null
        try { Get-TegoRelease $script:W } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be 5
        @($script:Got | Where-Object { $_ -notmatch 'latest' }).Count | Should -Be 0
    }
    It 'refuses TEGO_VERSION that is not a release name' {
        $env:TEGO_VERSION = 'v0.2.0;x'
        Mock Receive-TegoFile { }
        $failure = $null
        try { Get-TegoRelease $script:W } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be 5
        Should -Invoke Receive-TegoFile -Times 0
    }
    It 'sends the Windows sign-in only to the Windows proxy, never to one from the environment, and a 407 says how' {
        $env:HTTPS_PROXY = 'http://proxy.corp:8080'
        try {
            $o = Get-TegoWebOptions 'https://github.com/x' $true
            $o.Proxy | Should -Be 'http://proxy.corp:8080'
            $o.ContainsKey('ProxyUseDefaultCredentials') | Should -BeFalse
            $hint = Get-TegoDownloadHint ([Management.Automation.ErrorRecord]::new((New-Object Exception('x')),'x','NotSpecified',$null)) 'https://github.com/a' 407
            $hint | Should -Match 'Your Windows sign-in is not sent'
            $hint | Should -Match 'user:password@host'
        } finally { $env:HTTPS_PROXY = $null }
    }
}

Describe 'the first-install screen: short, plain, in one order' {
    BeforeEach {
        $script:Calls = New-Object 'System.Collections.Generic.List[string]'
        $script:Root = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $script:Existing = $false
        $script:Verified = $false
        $script:SavedVerbose = $env:TEGO_VERBOSE
        $env:TEGO_VERBOSE = ''
        $env:TEGO_YES = ''
        $script:Messages = New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Get-TegoPlatform { return @{Build=26100;Arch='AMD64';Virtualization=$true} }
        Mock Get-TegoWslVersion { return [version]'2.6.3' }
        Mock Get-TegoInstallRoot { return $script:Root }
        Mock Get-TegoLanguageMode { return 'FullLanguage' }
        Mock Test-TegoElevated { return $false }
        Mock Get-TegoDistroVersion { return 2 }
        Mock Test-TegoRegistration { return Test-Path (Join-Path $script:Root 'installer-owned') }
        Mock Set-TegoUserPath {}
        Mock Test-TegoFromCmd { return $false }
        Mock Test-TegoWindowKeepsPath { return $true }
        Mock Confirm-TegoStep { return $true }
        Mock Get-TegoRelease {
            foreach ($asset in @('install.ps1','windows-provision.sh','windows-entry.py')) { Copy-Item (Join-Path $PSScriptRoot $asset) (Join-Path $Work $asset) }
            [IO.File]::WriteAllText((Join-Path $Work 'tego_0.2.0_windows_amd64.exe'),'native fixture')
            return @{Launcher='tego_0.2.0_windows_amd64.exe';Tag='v0.2.0';Base='https://github.com/x/y/releases/download';Digest=('a'*64);InstallerHash=('b'*64);Verified=$script:Verified;Bytes=[long]30MB}
        }
        Mock Receive-TegoFile { [IO.File]::WriteAllText($Destination,'image fixture') }
        Mock Get-TegoHash { return 'bb415d824822c4b878125729af451a5d18fb13d1cf5cbed9a7393ad64ac6039e' }
        Mock Invoke-TegoWsl {
            $line = $Arguments -join ' '
            if ($line -eq '--list --quiet') { if ($script:Existing) { return @{Code=0;Text="tego"} }; return @{Code=0;Text='Debian'} }
            if ($line -match 'windows-entry --install') { return @{Code=0;Text='Tego is installed. Basic protection is available here. Details: tego doctor.'} }
            return @{Code=0;Text=''}
        }
    }
    AfterEach { $env:TEGO_VERBOSE = $script:SavedVerbose }
    It 'prints the two opening lines, the step lines in order, the headline, the next command and the optional check' {
        Invoke-TegoInstall $true | Should -Be 0
        $m = @($script:Messages)
        $m[0] | Should -Be 'Tego keeps AI agents inside rules and records what they do.'
        $m[1] | Should -Match '^This sets up Tego inside Windows, in its own Linux: about \d+ MB, about \d+ minutes\.$'
        $steps = @($m | Where-Object { $_ -match '^  OK ' })
        $steps.Count | Should -Be 5
        $steps[0] | Should -Be '  OK Windows can run Tego'
        $steps[1] | Should -Be '  OK Downloaded Tego and Linux (30 MB)'.Replace('30 MB', ([string][Math]::Max(1,[int][Math]::Round((30MB + 'image fixture'.Length)/1MB)))+' MB')
        $steps[2] | Should -Be "  OK The download matches the release's checksums"
        $steps[3] | Should -Be "  OK Tego's Linux is set up"
        $steps[4] | Should -Be ('  OK Installed in ' + $script:Root)
        $head = [Array]::IndexOf($m, 'Tego is installed. (v0.2.0)')
        $head | Should -BeGreaterThan 0
        $m[$head - 1] | Should -Be ''
        $m[$head + 1] | Should -Be 'Next: tego setup'
        $m[$head + 2] | Should -Be 'Optional extra check of who published it: https://github.com/attention-span-ai/tego/blob/main/docs/INSTALL.md#check-the-publisher-windows'
        $m.Count | Should -Be ($head + 3)
        # Question lines are the only others, and none is longer than 90 columns or uses a specialist word.
        foreach ($line in @($m | Where-Object { $_ -notmatch '^  OK Installed in|https://' })) { if ($line.Length -gt 90) { throw "too long: $line" } }
        ($m -join "`n") | Should -Not -Match '(?i)cosign|provenance|cgroup|namespace|\btier\b|WSLg|came over HTTPS|virtualization|build \d'
    }
    It 'says the publisher was checked, and no optional line, when the signature was verified' {
        $script:Verified = $true
        Invoke-TegoInstall $true | Should -Be 0
        $text = $script:Messages -join "`n"
        $text | Should -Match "OK The publisher's signature on the release is valid"
        $text | Should -Not -Match 'Optional extra check'
    }
    It 'prints what the short flow leaves out under TEGO_VERBOSE, and the Linux words' {
        $env:TEGO_VERBOSE = '1'
        Invoke-TegoInstall $true | Should -Be 0
        $text = $script:Messages -join "`n"
        $text | Should -Match 'OK WSL \(the Windows Linux feature\) 2\.6\.3'
        $text | Should -Match 'OK Virtualization is on'
        $text | Should -Match 'Basic protection is available here'
        $text | Should -Match 'Kept Linux windows and sound settings'
    }
    It 'says what is true on a second run' {
        $script:Existing = $true
        [void](New-Item -ItemType Directory -Force (Join-Path $script:Root 'bin'))
        Set-Content (Join-Path $script:Root 'bin/tego.exe') 'x'
        Set-Content (Join-Path $script:Root 'installer-owned') 'tego-windows-installer-v1'
        Invoke-TegoInstall $true | Should -Be 0
        $text = $script:Messages -join "`n"
        $text | Should -Match 'Tego is already installed here\. This checks it and updates it'
        $text | Should -Match 'OK Already installed: updated and checked'
        $text | Should -Not -Match "Tego's Linux is set up|Downloaded Tego and Linux"
        $script:Messages.Clear()
        Invoke-TegoInstall $true | Should -Be 0
        ($script:Messages -join "`n") | Should -Match 'OK Already up to date: checked'
    }
    It 'prints the Linux installer words when it fails, never when it succeeds' {
        Mock Invoke-TegoWsl {
            $line = $Arguments -join ' '
            if ($line -eq '--list --quiet') { return @{Code=0;Text='Debian'} }
            if ($line -match 'windows-entry --install') { return @{Code=23;Text='curl: (6) could not resolve host'} }
            return @{Code=0;Text=''}
        }
        Invoke-TegoInstall $true | Should -Be 8
        ($script:Messages -join "`n") | Should -Match 'could not resolve host'
    }
    It 'answers an error with what happened and one thing to do, in two lines' {
        Mock Get-TegoRelease { Stop-TegoInstall 5 'There is no release named v9.9.9. Next: choose one from the releases page.' }
        Invoke-TegoInstall $true | Should -Be 5
        $m = @($script:Messages | Where-Object { $_ -match '^  (X|Do this)' })
        $m[-2] | Should -Be '  X There is no release named v9.9.9.'
        $m[-1] | Should -Be '  Do this: choose one from the releases page.'
    }
    It 'keeps a command to paste whole on one line' {
        $line = '$env:TEGO_VERSION=''v0.2.0-rc.3''; irm ''https://github.com/Attention-Span-AI/Tego/releases/download/v0.2.0-rc.3/install.ps1'' | iex'
        { Stop-TegoInstall 5 "Release v0.1.3 has no Windows installer: Windows support starts with v0.2.0. Next: paste this line to install v0.2.0-rc.3, the newest release for Windows: $line" } | Should -Throw
        @($script:Messages) -contains ('    ' + $line) | Should -BeTrue
        $script:Messages[0] | Should -Be '  X Release v0.1.3 has no Windows installer: Windows support starts with v0.2.0.'
    }
    It 'keeps a wsl command whole when it wraps' {
        { Stop-TegoInstall 8 'It failed. Next: right-click Start, choose Terminal (Admin), and run: wsl.exe --install --no-distribution. If that fails too, your organisation may block WSL or the Microsoft Store: ask whoever manages this PC.' } | Should -Throw
        @($script:Messages | Where-Object { $_ -match 'wsl\.exe --install --no-distribution' }).Count | Should -Be 1
    }
}

Describe 'the release with no Windows files, and a missing release' {
    BeforeEach {
        $env:TEGO_VERSION = 'v0.1.3'; $env:TEGO_BASE_URL = 'https://release.invalid/download'; $env:TEGO_VERIFY = 'sha256'; $env:TEGO_CHECKSUMS_SHA256 = ''; $env:TEGO_API_URL = ''
        $env:TEGO_TEST_HTTP = ''; $env:TEGO_YES = ''
        $script:W = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')); [void](New-Item -ItemType Directory $script:W)
        $script:Messages = New-Object 'System.Collections.Generic.List[string]'
        $script:List = '[{"tag_name":"v0.2.0-rc.4","draft":false,"assets":[{"name":"install.sh"}]},{"tag_name":"v0.2.0-rc.3","draft":false,"assets":[{"name":"install.sh"},{"name":"install.ps1"}]},{"tag_name":"v0.1.3","assets":[{"name":"install.sh"}]}]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Get-TegoWebOptions { return @{} }
        Mock Save-TegoDownload { if ($Url -match '/releases\?per_page=') { [IO.File]::WriteAllText($Destination, $script:List); return }; throw 'must not download anything else' }
        Mock Receive-TegoFile {
            if ($Url -match 'checksums') { [IO.File]::WriteAllText($Destination, (('a'*64) + "  install.sh`n" + ('b'*64) + "  tego_0.1.3_linux_amd64`n")); return }
            throw 'must not download anything else'
        }
    }
    AfterEach { $env:TEGO_API_URL = '' }
    It 'names the release, says Windows starts with v0.2.0 and gives the line for the newest release that has Windows files' {
        $failure = $null
        try { Get-TegoRelease $script:W } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be 5
        $script:Messages[0] | Should -Be '  X Release v0.1.3 has no Windows installer: Windows support starts with v0.2.0.'
        $script:Messages[1] | Should -Be '  Do this: paste this line to install v0.2.0-rc.3, the newest release for Windows:'
        $script:Messages[2] | Should -Be ('    $env:TEGO_BASE_URL=''https://release.invalid/download''; $env:TEGO_VERSION=''v0.2.0-rc.3''; irm ''https://release.invalid/download/v0.2.0-rc.3/install.ps1'' | iex')
        Should -Invoke Receive-TegoFile -Times 0 -ParameterFilter { $Url -match 'install\.ps1|windows-' }
        ($script:Messages -join "`n") | Should -Not -Match 'Trying again|interrupted'
    }
    It 'falls back to the documented line when the releases list cannot be read' {
        Mock Save-TegoDownload { throw 'no network' }
        Mock Receive-TegoFile { [IO.File]::WriteAllText($Destination, (('a'*64) + "  install.sh`n")) }
        $failure = $null
        try { Get-TegoRelease $script:W } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be 5
        $script:Messages[1] | Should -Be '  Do this: paste this line to install v0.2.0:'
        $script:Messages[2] | Should -Match "TEGO_VERSION='v0.2.0'; irm 'https://release.invalid/download/v0.2.0/install.ps1' \| iex"
    }
    It 'never offers a release name that is not a release name' {
        $script:List = '[{"tag_name":"v0.2.0;calc","assets":[{"name":"install.ps1"}]}]'
        (Find-TegoWindowsRelease $script:W) | Should -Be ''
    }
    It 'says a release that does not exist is not there, once, with the way to choose another' {
        Mock Receive-TegoFile { Stop-TegoInstall $MissingCode $MissingText }
        $env:TEGO_VERSION = 'v9.9.9'
        $failure = $null
        try { Get-TegoRelease $script:W } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be 5
        $script:Messages[0] | Should -Be '  X There is no release named v9.9.9.'
        $script:Messages[1] | Should -Match '^  Do this: choose one from https://github.com/attention-span-ai/tego/releases'
    }
}

Describe 'a download shows its progress and never prints a page' -Skip:$OnWindowsHost {
    BeforeAll {
        $script:ServerFolder = Join-Path $TestDrive 'srv'
        [void](New-Item -ItemType Directory $script:ServerFolder)
        $code = @'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    tries = {}
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == '/big':
            n = 22 * 1024 * 1024
            self.send_response(200); self.send_header('Content-Length', str(n)); self.end_headers()
            for _ in range(22): self.wfile.write(b'x' * 1024 * 1024)
        elif self.path == '/cut':
            self.send_response(200); self.send_header('Content-Length', '100000'); self.end_headers()
            self.wfile.write(b'x' * 50000); self.wfile.flush(); self.connection.close()
        elif self.path.startswith('/busy'):
            H.tries[self.path] = H.tries.get(self.path, 0) + 1
            if H.tries[self.path] < 2:
                self.send_response(503); self.send_header('Content-Length', '4'); self.end_headers(); self.wfile.write(b'busy')
            else:
                self.send_response(200); self.send_header('Content-Length', '2'); self.end_headers(); self.wfile.write(b'ok')
        elif self.path == '/forbidden' or self.path == '/refused/releases/latest':
            body = b'<!DOCTYPE html><html><body>Forbidden: GitHub page</body></html>'
            self.send_response(403); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
        elif self.path == '/new/releases/latest':
            self.send_response(302); self.send_header('Location', 'http://127.0.0.1:%d/new/releases/tag/v0.9.0' % self.server.server_address[1]); self.send_header('Content-Length', '0'); self.end_headers()
        elif self.path == '/away/releases/latest':
            self.send_response(302); self.send_header('Location', 'http://127.0.0.1:%d/other/releases/tag/v0.9.0' % self.server.server_address[1]); self.send_header('Content-Length', '0'); self.end_headers()
        elif self.path == '/page/releases/latest':
            body = b'<!DOCTYPE html><html><body>log in</body></html>'
            self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
        else:
            body = b'<!DOCTYPE html><html><body>Page not found: a whole GitHub page</body></html>'
            self.send_response(404); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
s = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
open(sys.argv[1], 'w').write(str(s.server_address[1]))
s.serve_forever()
'@
        $code = $code.Replace("        elif self.path == '/forbidden'", @'
        elif self.path == '/ok':
            self.send_response(200); self.send_header('Content-Length', '2'); self.end_headers(); self.wfile.write(b'ok')
        elif self.path == '/hop':
            self.send_response(302); self.send_header('Location', 'http://127.0.0.1:%d/ok' % self.server.server_address[1]); self.send_header('Content-Length', '0'); self.end_headers()
        elif self.path == '/forbidden'
'@.TrimEnd())
        $script = Join-Path $script:ServerFolder 'srv.py'
        Set-Content -LiteralPath $script -Value $code
        $portFile = Join-Path $script:ServerFolder 'port'
        $script:Server = Start-Process python3 -ArgumentList @('-I', $script, $portFile) -PassThru
        for ($i = 0; $i -lt 100 -and !(Test-Path $portFile) ; $i++) { Start-Sleep -Milliseconds 100 }
        $script:Base = 'http://127.0.0.1:' + (Get-Content -Raw $portFile).Trim()
    }
    AfterAll { if ($script:Server) { Stop-Process -Id $script:Server.Id -Force -ErrorAction SilentlyContinue } }
    BeforeEach {
        $script:Said = New-Object 'System.Collections.Generic.List[string]'
        $script:Dest = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        Mock Write-Host { $script:Said.Add([string]$Object) }
        Mock Start-Sleep {}
        Mock Get-TegoWebOptions { return @{} }
        Mock Test-TegoInPlace { return $false }
        $env:TEGO_VERBOSE = ''
        # The server here speaks http only: the tests' own switch lets its answers be kept.
        $env:TEGO_TEST_HTTP = '1'
    }
    AfterEach { $env:TEGO_TEST_HTTP = '' }
    It 'keeps nothing that was answered over http, also after a redirect, and says where the answer came from' {
        $env:TEGO_TEST_HTTP = ''
        foreach ($path in @('ok', 'hop')) {
            $failure = $null
            try { Receive-TegoFile "$script:Base/$path" $script:Dest } catch { $failure = $_ }
            $failure.Exception.Data['TegoExitCode'] | Should -Be 6
            (Test-Path -LiteralPath $script:Dest) | Should -BeFalse
            (($script:Said -join ' ') -replace '\s+', ' ') | Should -Match 'was answered from http://127\.0\.0\.1:\d+, which is not https, so nothing was kept'
        }
        $env:TEGO_TEST_HTTP = '1'
        Receive-TegoFile "$script:Base/hop" $script:Dest
        Get-Content -Raw $script:Dest | Should -Be 'ok'
    }
    It 'shows percent and megabytes for a download over 20 MB, on a line of its own in a window that cannot rewrite a line' {
        Receive-TegoFile "$script:Base/big" $script:Dest 5 'Downloading Linux'
        (Get-Item $script:Dest).Length | Should -Be (22MB)
        @($script:Said | Where-Object { $_ -match '^  Downloading Linux: \d+% \(\d+ of 22 MB\)$' }).Count | Should -BeGreaterThan 0
    }
    It 'shows nothing for a small file' {
        Receive-TegoFile "$script:Base/busy?small$([Guid]::NewGuid().ToString('N'))" $script:Dest 5 'Downloading Linux'
        @($script:Said | Where-Object { $_ -match 'Downloading' }).Count | Should -Be 0
    }
    It 'tries a download that was cut in the middle again, with a plain line, and then says it kept breaking off' {
        { Receive-TegoFile "$script:Base/cut" $script:Dest } | Should -Throw
        @($script:Said | Where-Object { $_ -match '^  The download was interrupted\. Trying again in [26] seconds \([12] of 3\)\.$' }).Count | Should -Be 2
        ($script:Said -join "`n") | Should -Match 'kept breaking off'
    }
    It 'tries a busy server again, then succeeds' {
        Receive-TegoFile "$script:Base/busy?$([Guid]::NewGuid().ToString('N'))" $script:Dest
        @($script:Said | Where-Object { $_ -match 'Trying again in 2 seconds \(1 of 3\)' }).Count | Should -Be 1
        Get-Content -Raw $script:Dest | Should -Be 'ok'
    }
    It 'does not try a missing file or a refusal again, and prints no page' -ForEach @(@{Path='missing';Code=5}, @{Path='forbidden';Code=6}) {
        $failure = $null
        try { Receive-TegoFile "$script:Base/$Path" $script:Dest } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be $Code
        ($script:Said -join "`n") | Should -Not -Match 'Trying again|DOCTYPE|<html|GitHub page'
    }
    It 'reads the latest release from where the releases page sends a browser, without going there' {
        $env:TEGO_API_URL = ''; $env:TEGO_TEST_HTTP = '1'; $env:TEGO_LATEST_URL = "$script:Base/new/releases/latest"
        try { Get-TegoLatestTag $TestDrive | Should -Be 'v0.9.0' }
        finally { $env:TEGO_LATEST_URL = ''; $env:TEGO_TEST_HTTP = '' }
    }
    It 'takes no release from <Path>' -ForEach @(@{Path='away';Code=5}, @{Path='page';Code=6}, @{Path='missing';Code=5}, @{Path='refused';Code=6}) {
        $env:TEGO_API_URL = ''; $env:TEGO_TEST_HTTP = '1'; $env:TEGO_LATEST_URL = "$script:Base/$Path/releases/latest"
        $failure = $null
        try { Get-TegoLatestTag $TestDrive } catch { $failure = $_ }
        finally { $env:TEGO_LATEST_URL = ''; $env:TEGO_TEST_HTTP = '' }
        $failure.Exception.Data['TegoExitCode'] | Should -Be $Code
    }
    It 'keeps the server text and the address for -Verbose only' {
        $env:TEGO_VERBOSE = '1'
        try { Receive-TegoFile "$script:Base/missing" $script:Dest } catch { }
        ($script:Said -join "`n") | Should -Match 'Download of http://127.0.0.1:\d+/missing failed'
        ($script:Said -join "`n") | Should -Not -Match 'DOCTYPE|<html'
    }
}

Describe 'the live line and the user command path' {
    It 'rewrites one line in a console window and prints one line a minute elsewhere' {
        $script:Said = New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Said.Add([string]$Object) }
        Mock Test-TegoInPlace { return $false }
        Start-TegoWorking 'Setting up Linux'
        $script:Said[0] | Should -Be '  Setting up Linux (this can take a few minutes)...'
        $TegoLive.Clock = [Diagnostics.Stopwatch]::StartNew()
        Mock Test-TegoInPlace { return $true }
        Show-TegoWorking
        $script:Said[-1] | Should -Match "^`r  Setting up Linux\.\.\. 0:0\d"
        Stop-TegoWorking
        $script:Said[-1] | Should -Match "^`r +`r$"
        $TegoLive.Label | Should -Be ''
    }
    It 'does not double the semicolon of a user path that already ends in one' {
        $script:PathBefore = $null
        $unix = -not ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop')
        if ($unix) { Set-ItResult -Skipped -Because 'the user path lives in the Windows registry'; return }
        $bin = Join-Path $TestDrive 'bin'
        [void](New-Item -ItemType Directory $bin)
        Mock Test-Path { $false } -ParameterFilter { $LiteralPath -like '*tego.exe' }
        $before = [Environment]::GetEnvironmentVariable('Path', 'User')
        try {
            [Environment]::SetEnvironmentVariable('Path', 'C:\one;C:\two;', 'User')
            Set-TegoUserPath $bin $false
            [Environment]::GetEnvironmentVariable('Path', 'User') | Should -Be (('C:\one;C:\two;' -replace ';$', '') + ';' + $bin)
        } finally { [Environment]::SetEnvironmentVariable('Path', $before, 'User') }
    }
}

Describe 'the step that runs as administrator takes Windows'' own parts only' {
    AfterEach { $env:SystemRoot = $script:OriginalSystemRoot }
    It 'sets the module path first and takes wsl.exe from the system folder, in a command line short enough to start: <Arguments>' -ForEach @(
        @{Arguments=@('--update')}, @{Arguments=@('--install','--no-distribution')}
    ) {
        $text = Get-TegoElevatedScript $Arguments
        @($text -split '\r?\n')[0] | Should -BeExactly '$env:PSModulePath="$PSHOME\Modules"'
        $text | Should -Match ([regex]::Escape("Join-Path ([Environment]::SystemDirectory) 'wsl.exe'"))
        $text | Should -Not -Match 'SystemRoot'
        [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text)).Length | Should -BeLessThan 2000
    }
    It 'starts Windows PowerShell from the system folder, whatever SystemRoot says' {
        $env:SystemRoot = $TestDrive
        $script:Started = ''
        Mock Write-Host {}
        Mock Confirm-TegoStep { return $true }
        Mock Start-Process { $script:Started = $FilePath; return @{ExitCode=0} }
        [void](Update-TegoWsl $true)
        $script:Started | Should -Be ([IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell/v1.0/powershell.exe'))
    }
}

Describe 'an update over a tego.exe that is open in another window' {
    BeforeEach {
        $script:Root = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $script:Work = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $script:Bin = Join-Path $script:Root 'bin'
        $script:Exe = Join-Path $script:Root 'bin/tego.exe'
        [void](New-Item -ItemType Directory -Force $script:Bin)
        [void](New-Item -ItemType Directory -Force $script:Work)
        [IO.File]::WriteAllText((Join-Path $script:Work 'install.ps1'), 'installer')
        [IO.File]::WriteAllText((Join-Path $script:Work 'new.exe'), 'new program')
        [IO.File]::WriteAllText($script:Exe, 'old program')
        $script:Open = $true
        $script:Said = New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Said.Add([string]$Object) }
        Mock Test-TegoUserPathHas { return $true }
        Mock Set-TegoUserPath {}
        # Windows refuses to write over a running program and to delete it, and lets it be renamed.
        Mock Copy-Item { throw (New-Object IO.IOException('The file is being used by another process.')) } -ParameterFilter { $Destination -eq $script:Exe -and (Test-Path -LiteralPath $script:Exe) }
        Mock Remove-Item {} -ParameterFilter { $script:Open -and "$LiteralPath" -like '*tego-old-*' }
        function Get-MovedAside { @(Get-ChildItem -LiteralPath $script:Bin -Force | Where-Object { $_.Name -cmatch '^tego-old-[0-9a-f]{32}\.exe$' }) }
    }
    It 'moves the open program aside, puts the new one in its place, and deletes the old one at the next install' {
        Add-TegoCommand $script:Work $script:Root 'new.exe' | Should -BeTrue
        [IO.File]::ReadAllText($script:Exe) | Should -Be 'new program'
        $old = Get-MovedAside
        $old.Count | Should -Be 1
        [IO.File]::ReadAllText($old[0].FullName) | Should -Be 'old program'
        $script:Open = $false
        Add-TegoCommand $script:Work $script:Root 'new.exe' | Should -BeTrue
        (Get-MovedAside).Count | Should -Be 0
        [IO.File]::ReadAllText($script:Exe) | Should -Be 'new program'
    }
    It 'leaves what an earlier update moved aside to the removal too' {
        Add-TegoCommand $script:Work $script:Root 'new.exe' | Should -BeTrue
        $script:Open = $false
        @(Remove-TegoFolder $script:Root).Count | Should -Be 0
        Test-Path -LiteralPath $script:Root | Should -BeFalse
    }
    It 'says to close the other window when the program cannot be renamed either, and keeps it' {
        Mock Move-TegoFile { throw (New-Object IO.IOException('Access is denied.')) }
        $failure = $null
        try { Add-TegoCommand $script:Work $script:Root 'new.exe' } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be 8
        (($script:Said -join ' ') -replace '\s+', ' ') | Should -Match 'Tego is open in another window\. Close it, then run the same line again\.'
        [IO.File]::ReadAllText($script:Exe) | Should -Be 'old program'
    }
    It 'puts the old program back when the new one cannot be written even then' {
        Mock Copy-Item { throw (New-Object IO.IOException('Access is denied.')) } -ParameterFilter { $Destination -eq $script:Exe }
        { Add-TegoCommand $script:Work $script:Root 'new.exe' } | Should -Throw
        [IO.File]::ReadAllText($script:Exe) | Should -Be 'old program'
        (Get-MovedAside).Count | Should -Be 0
    }
    It 'replaces a tego.exe that is running (Windows only)' -Skip:(!$OnWindowsHost) {
        $script:Open = $false
        Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32/PING.EXE') -Destination $script:Exe -Force
        Mock Copy-Item { [IO.File]::Copy($LiteralPath, $Destination, $true) } -ParameterFilter { $Destination -eq $script:Exe }
        $running = Start-Process -FilePath $script:Exe -ArgumentList @('-n','30','127.0.0.1') -PassThru -WindowStyle Hidden
        try {
            Add-TegoCommand $script:Work $script:Root 'new.exe' | Should -BeTrue
            [IO.File]::ReadAllText($script:Exe) | Should -Be 'new program'
            (Get-MovedAside).Count | Should -Be 1
        } finally { $running.Kill(); [void]$running.WaitForExit(10000) }
        Add-TegoCommand $script:Work $script:Root 'new.exe' | Should -BeTrue
        (Get-MovedAside).Count | Should -Be 0
    }
}
