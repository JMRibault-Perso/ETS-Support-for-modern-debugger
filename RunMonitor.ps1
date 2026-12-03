param([switch]$Registers)

$ErrorActionPreference = 'Stop'
$stdout = [IO.Path]::GetTempFileName()
$stderr = [IO.Path]::GetTempFileName()
$process = $null
try {
    $mode = if ($Registers) { 'monitor-state-com4' } else { 'monitor-com4' }
    $process = Start-Process -FilePath (Join-Path $PSScriptRoot 'EtsConfigHost.exe') `
        -ArgumentList $mode -WorkingDirectory $PSScriptRoot `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    if (-not $process.WaitForExit(20000)) {
        Stop-Process -Id $process.Id
        $process.WaitForExit()
        # A terminated process cannot remove its own disposable registry tree.
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            [Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Registry32)
        try {
            $base.DeleteSubKeyTree(
                "Software\PPM-SharedRam-Investigation\EtsConfigHost-$($process.Id)", $false)
        }
        finally { $base.Dispose() }
        throw 'Monitor query timed out after 20 seconds; helper stopped. Target state is unconfirmed; no retry made.'
    }
    $process.Refresh()
    Get-Content -LiteralPath $stdout
    Get-Content -LiteralPath $stderr
    if ($process.ExitCode -ne 0) { throw "Monitor query failed: exit $($process.ExitCode)" }
}
finally {
    if ($process) { $process.Dispose() }
    Remove-Item -LiteralPath $stdout, $stderr
}
