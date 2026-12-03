param([switch]$ConfigurationDialog)

$ErrorActionPreference = 'Stop'

function Get-EtsSettings {
    foreach ($hive in @([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryHive]::LocalMachine)) {
        foreach ($view in @([Microsoft.Win32.RegistryView]::Registry32, [Microsoft.Win32.RegistryView]::Registry64)) {
            $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
            try {
                foreach ($suffix in @('', '\Common\HostCom', '\Common\EtsDebug')) {
                    $key = $root.OpenSubKey('Software\PharLap\ETS' + $suffix)
                    "$hive|$view|$suffix|Exists=$($null -ne $key)"
                    if ($key) {
                        try {
                            foreach ($name in $key.GetValueNames()) {
                                if ($suffix -ne '' -or $name -eq 'BaseDir') {
                                    "$hive|$view|$suffix|$name|$($key.GetValueKind($name))|$($key.GetValue($name))"
                                }
                            }
                        }
                        finally { $key.Dispose() }
                    }
                }
            }
            finally { $root.Dispose() }
        }
    }
}

$before = @(Get-EtsSettings | Sort-Object)
$captureId = [Guid]::NewGuid().ToString('N')
$stdout = Join-Path $PSScriptRoot "test-stdout-$captureId.log"
$stderr = Join-Path $PSScriptRoot "test-stderr-$captureId.log"
try {
    $probe = Join-Path $PSScriptRoot 'EtsProbe.exe'
    & $probe activate 'C:\Tools\ETS\bin\etsvc5.dll'
    if ($LASTEXITCODE -ne 0) { throw 'Registration-free activation failed.' }
    & $probe load (Join-Path $PSScriptRoot 'missing.dll')
    if ($LASTEXITCODE -ne 1) { throw 'Missing-file error handling failed.' }

    $modes = @('inspect', 'probe-com1', 'probe-com2', 'probe-com3', 'probe-com4',
        'probe-lpt1', 'probe-lpt2', 'probe-lpt3')
    if ($ConfigurationDialog) { $modes += 'config-check' }
    foreach ($mode in $modes) {
        $process = Start-Process -FilePath (Join-Path $PSScriptRoot 'EtsConfigHost.exe') `
            -ArgumentList $mode -WorkingDirectory $PSScriptRoot `
            -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
        try {
            if (-not $process.WaitForExit(15000)) {
                Stop-Process -Id $process.Id
                $process.WaitForExit()
                throw "Helper timed out in mode $mode; process terminated."
            }
            $process.Refresh()
            $output = Get-Content -LiteralPath $stdout -Raw
            $errorOutput = Get-Content -LiteralPath $stderr -Raw
            Write-Output $output
            Write-Output $errorOutput
            if ($process.ExitCode -ne 0) { throw "Helper failed in mode $mode`: $($process.ExitCode)" }
            if ($mode -eq 'config-check' -and
                $output -notmatch 'Posted Cancel to the original configuration dialog') {
                throw 'Expected configuration dialog was not verified.'
            }
            if ($mode -eq 'config-check' -and
                ($output -notmatch 'option 6: COM4' -or $output -notmatch 'option 5: 115200')) {
                throw 'Expected configuration options were not enumerated.'
            }
            if ($mode -match '^probe-com([1-4])$') {
                $port = $Matches[1]
                if ($output -notmatch "Vendor transport settings: type=0 port=$port baud=0 fixed=0" -or
                    $output -notmatch "Isolated HostCom settings: type=0 port=$port baud=0 fixBaud=0 parallelPort=0" -or
                    $output -notmatch "TDEMB options: port=$port baudDivisor=12 fixedBaud=0 parallelPort=0" -or
                    $output -notmatch 'Configuration probe complete; no monitor initialization or connection') {
                    throw "Offline settings probe failed for COM$port."
                }
            }
            if ($mode -match '^probe-lpt([1-3])$') {
                $port = $Matches[1]
                if ($output -notmatch "Vendor transport settings: type=1 port=$port baud=0 fixed=0" -or
                    $output -notmatch "Isolated HostCom settings: type=1 port=$port baud=0 fixBaud=0 parallelPort=0" -or
                    $output -notmatch "TDEMB options: port=$port baudDivisor=12 fixedBaud=0 parallelPort=$port" -or
                    $output -notmatch 'Configuration probe complete; no monitor initialization or connection' -or
                    $errorOutput -notmatch "LPT$port requires a compatible vendor I/O driver.*LPT transport is unverified" -or
                    $output -match 'Observed dialog:') {
                    throw "Offline settings probe failed for LPT$port."
                }
            }
        }
        finally { $process.Dispose() }
    }
}
finally {
    Remove-Item -LiteralPath $stdout, $stderr
    $after = @(Get-EtsSettings | Sort-Object)
    if (($before -join "`n") -cne ($after -join "`n")) {
        throw 'Targeted ETS registry settings changed during testing.'
    }
}
Write-Output 'PASS: helper tests completed; targeted ETS settings unchanged.'

$testDir = Join-Path $PSScriptRoot ('ets-recovery-test-' + [Guid]::NewGuid().ToString('N'))
$testObject = Join-Path $testDir 'test_ets_recovery.obj'
$testExecutable = Join-Path $testDir 'test_ets_recovery.exe'
$testPassed = $false
New-Item -ItemType Directory -Path $testDir | Out-Null
try {
    $oldInclude = $env:INCLUDE
    $oldLib = $env:LIB
    try {
        $env:INCLUDE = 'C:\Tools\VC98\include;C:\Tools\ETS\INCLUDE'
        $env:LIB = 'C:\Tools\VC98\lib'
        & 'C:\Tools\VC98\bin\cl.exe' /nologo /W3 /WX /EHsc /MT `
            (Join-Path $PSScriptRoot 'test_ets_recovery.cpp') "/Fo$testObject" "/Fe$testExecutable"
        if ($LASTEXITCODE -ne 0) { throw 'Native recovery fixture compilation failed.' }
    }
    finally {
        $env:INCLUDE = $oldInclude
        $env:LIB = $oldLib
    }
    Push-Location -LiteralPath $testDir
    try {
        & $testExecutable
        if ($LASTEXITCODE -ne 0) { throw 'Native recovery fixture failed.' }
        if (Test-Path -LiteralPath (Join-Path $testDir 'EtsPendingBreakpoint.bin')) {
            throw 'Native recovery fixture left a journal.'
        }
    }
    finally { Pop-Location }
    $testPassed = $true
}
finally {
    if ($testPassed) {
        Remove-Item -LiteralPath $testObject, $testExecutable
        Remove-Item -LiteralPath $testDir
    }
    else {
        Write-Warning "Native recovery fixture artifacts retained at $testDir"
    }
}

$guardDir = Join-Path $PSScriptRoot ('ets-guard-test-' + [Guid]::NewGuid().ToString('N'))
$guardObject = Join-Path $guardDir 'test_ets_target_guard.obj'
$guardExecutable = Join-Path $guardDir 'test_ets_target_guard.exe'
$offlineObject = Join-Path $guardDir 'EtsConfigHostOffline.obj'
$offlineExecutable = Join-Path $guardDir 'EtsConfigHostOffline.exe'
$loaderObject = Join-Path $guardDir 'test_ets_loader.obj'
$loaderExecutable = Join-Path $guardDir 'test_ets_loader.exe'
$guardPassed = $false
New-Item -ItemType Directory -Path $guardDir | Out-Null
try {
    $oldInclude = $env:INCLUDE
    $oldLib = $env:LIB
    try {
        $env:INCLUDE = 'C:\Tools\VC98\include;C:\Tools\ETS\INCLUDE'
        $env:LIB = 'C:\Tools\VC98\lib'
        & 'C:\Tools\VC98\bin\cl.exe' /nologo /W3 /WX /EHsc /MT `
            (Join-Path $PSScriptRoot 'test_ets_target_guard.cpp') "/Fo$guardObject" "/Fe$guardExecutable"
        if ($LASTEXITCODE -ne 0) { throw 'Native target guard fixture compilation failed.' }
        & 'C:\Tools\VC98\bin\cl.exe' /nologo /W3 /WX /EHsc /MT /DETS_OFFLINE_TARGET_TEST `
            (Join-Path $PSScriptRoot 'EtsConfigHost.cpp') "/Fo$offlineObject" "/Fe$offlineExecutable" `
            /link ole32.lib oleaut32.lib uuid.lib user32.lib advapi32.lib shlwapi.lib
        if ($LASTEXITCODE -ne 0) { throw 'Offline-only native helper compilation failed.' }
        & 'C:\Tools\VC98\bin\cl.exe' /nologo /W3 /WX /EHsc /MT `
            (Join-Path $PSScriptRoot 'test_ets_loader.cpp') "/Fo$loaderObject" "/Fe$loaderExecutable" `
            /link ole32.lib oleaut32.lib uuid.lib user32.lib advapi32.lib shlwapi.lib
        if ($LASTEXITCODE -ne 0) { throw 'Offline vendor loader fixture compilation failed.' }
    }
    finally {
        $env:INCLUDE = $oldInclude
        $env:LIB = $oldLib
    }
    Push-Location -LiteralPath $guardDir
    try {
        & $guardExecutable $offlineExecutable
        if ($LASTEXITCODE -ne 0) { throw 'Native target guard fixture failed.' }
    }
    finally { Pop-Location }
    $oldFixture = $env:ETS_LOADER_FIXTURE
    Push-Location -LiteralPath $PSScriptRoot
    try {
        $env:ETS_LOADER_FIXTURE = $loaderExecutable
        & python -m unittest -v test_ets_loader
        if ($LASTEXITCODE -ne 0) { throw 'Offline vendor loader tests failed.' }
    }
    finally {
        $env:ETS_LOADER_FIXTURE = $oldFixture
        Pop-Location
    }
    $guardPassed = $true
}
finally {
    if ($guardPassed) {
        Remove-Item -LiteralPath $guardObject, $guardExecutable, $offlineObject, $offlineExecutable, $loaderObject, $loaderExecutable
        Remove-Item -LiteralPath $guardDir
    }
    else {
        Write-Warning "Native target guard fixture artifacts retained at $guardDir"
    }
}

Push-Location $PSScriptRoot
try {
    & python -m unittest -v test_ets_debug test_ets_dap
    if ($LASTEXITCODE -ne 0) { throw 'ETS symbol/protocol tests failed.' }
}
finally { Pop-Location }
