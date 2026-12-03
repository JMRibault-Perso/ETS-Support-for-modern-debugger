$ErrorActionPreference = 'Stop'
$oldInclude = $env:INCLUDE
$oldLib = $env:LIB
Push-Location -LiteralPath $PSScriptRoot
try {
    & 'C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe' /nologo /platform:x86 /warnaserror+ /out:EtsProbe.exe EtsProbe.cs
    if ($LASTEXITCODE -ne 0) { throw "EtsProbe compilation failed: $LASTEXITCODE" }

    $env:INCLUDE = 'C:\Tools\VC98\include;C:\Tools\ETS\INCLUDE'
    $env:LIB = 'C:\Tools\VC98\lib'
    & 'C:\Tools\VC98\bin\cl.exe' /nologo /W3 /WX /EHsc /MT EtsConfigHost.cpp /link ole32.lib oleaut32.lib uuid.lib user32.lib advapi32.lib shlwapi.lib
    if ($LASTEXITCODE -ne 0) { throw "EtsConfigHost compilation failed: $LASTEXITCODE" }
}
finally {
    $env:INCLUDE = $oldInclude
    $env:LIB = $oldLib
    Pop-Location
}
