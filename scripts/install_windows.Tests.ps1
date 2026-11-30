# SPDX-License-Identifier: Apache-2.0
BeforeAll {
    $source = Get-Content -Raw (Join-Path $PSScriptRoot 'install.ps1')
    $body = $source.Substring($source.IndexOf('& {') + 3)
    $body = $body.Substring(0, $body.LastIndexOf('} @args'))
    . ([scriptblock]::Create($body)) -LoadOnly
}
Describe 'dedicated Windows install state machine (Linux stand-ins)' {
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
            return @{Launcher='tego_0.2.0_windows_amd64.exe';Tag='v0.2.0';Base='https://mirror.invalid';Digest=('a'*64);InstallerHash=('b'*64)}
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
    It 'closes with a line that works in the shell the person is in (PowerShell takes &, cmd does not)' -ForEach @(
        @{FromCmd=$false;First='PowerShell:';Second='cmd:'}, @{FromCmd=$true;First='cmd:';Second='PowerShell:'}
    ) {
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        $script:FromCmd=$FromCmd
        Mock Test-TegoFromCmd { return $script:FromCmd }
        Invoke-TegoInstall $true | Should -Be 0
        $exe=Join-Path $script:Root 'bin/tego.exe'
        $text=$script:Messages -join "`n"
        $text | Should -Match 'Open a new terminal window and type: tego start'
        $shellLines=@($script:Messages | Where-Object { $_ -match '^\s+(PowerShell|cmd):' })
        $shellLines.Count | Should -Be 2
        $shellLines[0] | Should -Match ('^\s+'+[regex]::Escape($First))
        $shellLines[1] | Should -Match ('^\s+'+[regex]::Escape($Second))
        $cmdLine=@($shellLines | Where-Object { $_ -match '^\s+cmd:' })[0]
        $cmdLine | Should -Be ('  cmd:        "'+$exe+'" start')
        $cmdLine | Should -Not -Match '&'
        @($shellLines | Where-Object { $_ -match '^\s+PowerShell:' })[0] | Should -Be ('  PowerShell: & "'+$exe+'" start')
    }
    It 'names no shell to type in when the command was not added' {
        $script:Messages=New-Object 'System.Collections.Generic.List[string]'
        Mock Write-Host { $script:Messages.Add([string]$Object) }
        Mock Confirm-TegoStep { return $Question -notmatch 'so you can type tego' }
        Invoke-TegoInstall | Should -Be 0
        ($script:Messages -join "`n") | Should -Not -Match 'PowerShell:|cmd:|Open a new terminal'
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
        $script:Messages[-1] | Should -Match ('Next:.*'+[regex]::Escape($Diagnostic))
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
        @{Name='set up or repair';Question='Set up or repair';Setup='fresh'},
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
        Invoke-TegoInstall $true $true | Should -Be 0
        @($script:Calls | Where-Object { $_ -match '--unregister' }) | Should -Be @('--unregister tego')
        Test-Path (Join-Path $script:Root 'bin/tego.exe') | Should -BeFalse
        Test-Path $script:Root | Should -BeFalse
    }
}
Describe 'real confirmation and digest functions' {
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
            if ($name -eq 'latest') { [IO.File]::WriteAllText($Destination,'{"tag_name":"v0.2.0"}'); return }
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
if (Get-Variable TegoRepository,Yes,Uninstall,LoadOnly -ErrorAction SilentlyContinue) { throw 'installer variable escaped' }
'SCOPE_OK'
'@
        $output = & (Join-Path $PSHOME 'pwsh') -NoLogo -NoProfile -NonInteractive -Command $probe
        $LASTEXITCODE | Should -Be 0
        $output | Should -Contain 'SCOPE_OK'
    }
    It 'observes every file switch before any platform action' {
        $source=Get-Content -Raw (Join-Path $PSScriptRoot 'install.ps1')
        $probe='@{Yes=[bool]$Yes;Uninstall=[bool]$Uninstall;DisableWslg=[bool]$DisableWslg;LoadOnly=[bool]$LoadOnly;LauncherPid=$LauncherPid} | ConvertTo-Json -Compress; return; '
        $source=$source.Replace('if (!$LoadOnly) {',$probe+'if (!$LoadOnly) {')
        $file=Join-Path $TestDrive 'observed-install.ps1'
        [IO.File]::WriteAllText($file,$source)
        $output=& (Join-Path $PSHOME 'pwsh') -NoLogo -NoProfile -NonInteractive -File $file -Yes -Uninstall -DisableWslg -LoadOnly -LauncherPid 321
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
        $output=& (Join-Path $PSHOME 'pwsh') -NoLogo -NoProfile -NonInteractive -File $driver -Uninstall -Yes -DisableWslg -LauncherPid 321
        $LASTEXITCODE | Should -Be 0
        $values=($output -join "`n") | ConvertFrom-Json
        $values.Yes | Should -BeFalse
        $values.Uninstall | Should -BeFalse
        $values.DisableWslg | Should -BeFalse
        $values.LauncherPid | Should -Be 0
    }
    It 'file switch binding returns the Linux rejection exit rather than falling through' {
        & (Join-Path $PSHOME 'pwsh') -NoLogo -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'install.ps1') -Yes
        $LASTEXITCODE | Should -Be 3
    }
}

Describe 'wsl.exe output is decoded from bytes, whatever the language' {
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
        Mock Invoke-WebRequest {
            $script:Tries++
            if ($script:Tries -lt 3) { throw (New-Object Net.WebException('connection closed')) }
            [IO.File]::WriteAllText($OutFile, 'data')
        }
        Receive-TegoFile 'https://x.invalid/a' $script:Dest
        $script:Tries | Should -Be 3
        ($script:Sleeps -join ',') | Should -Be '2,6'
        @($script:Said | Where-Object { $_ -match 'trying again' }).Count | Should -Be 2
        Get-Content -Raw $script:Dest | Should -Be 'data'
    }
    It 'gives up after the third try with the download exit status and what to do' {
        Mock Invoke-WebRequest { $script:Tries++; throw (New-Object Net.WebException('down', [Net.WebExceptionStatus]::NameResolutionFailure)) }
        $failure = $null
        try { Receive-TegoFile 'https://x.invalid/a' $script:Dest } catch { $failure = $_ }
        $failure.Exception.Data['TegoExitCode'] | Should -Be 6
        $script:Tries | Should -Be 3
        ($script:Said -join "`n") | Should -Match 'cannot reach the site'
    }
    It 'does not retry a distrusted certificate and says so' {
        Mock Invoke-WebRequest { $script:Tries++; throw (New-Object Net.WebException('x', [Net.WebExceptionStatus]::TrustFailure)) }
        $failure = $null
        try { Receive-TegoFile 'https://x.invalid/a' $script:Dest } catch { $failure = $_ }
        $script:Tries | Should -Be 1
        $failure.Exception.Message | Should -Match 'replacing secure connections'
    }
    It 'says a file removed after the download is probably a security program, and an empty one too' {
        Mock Invoke-WebRequest { $script:Tries++; [IO.File]::WriteAllText($OutFile, '') }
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
        Mock Receive-TegoFile { $script:Got.Add($Url); if ($Url -match 'latest') { [IO.File]::WriteAllText($Destination, (@{tag_name=$script:Tag} | ConvertTo-Json)) } }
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
