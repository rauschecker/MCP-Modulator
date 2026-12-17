param([int]$Port = 8765, [switch]$Vulnerable)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (-not (Test-Path 'build\tests\dev\mcpmodulator\VulnerableDemoServer.class')) {
    throw 'Run .\build.ps1 first.'
}
$demoArgs = @("$Port")
if ($Vulnerable) { $demoArgs += '--vulnerable' }
& java.exe -cp 'build\tests;build\classes;.deps\gson-2.11.0.jar;.deps\h2-2.3.232.jar' dev.mcpmodulator.VulnerableDemoServer @demoArgs
if ($LASTEXITCODE -ne 0) { throw 'Local demo server failed.' }
