param([switch]$SkipTests, [switch]$RebuildLoader)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$java = (Get-Command java.exe).Source
$javaHome = $env:JAVA_HOME
if (-not $javaHome) {
    $ErrorActionPreference = 'Continue'
    $settings = & $java -XshowSettings:properties -version 2>&1
    $ErrorActionPreference = 'Stop'
    $javaHome = ($settings | Select-String '^\s*java.home = (.+)$').Matches.Groups[1].Value
}
$javac = Join-Path $javaHome 'bin\javac.exe'
$jar = Join-Path $javaHome 'bin\jar.exe'
if (-not (Test-Path $javac)) { throw 'Java 21 JDK is required. Set JAVA_HOME to its directory.' }
New-Item -ItemType Directory -Force '.deps','build','build\classes','build\loader','build\tests' | Out-Null
foreach ($directory in @('build\classes', 'build\loader', 'build\tests')) {
    Get-ChildItem -LiteralPath $directory -Force | Remove-Item -Recurse -Force
}
$dependencies = @{
    'montoya-api-2025.2.jar' = 'https://repo.maven.apache.org/maven2/net/portswigger/burp/extensions/montoya-api/2025.2/montoya-api-2025.2.jar'
    'gson-2.11.0.jar' = 'https://repo.maven.apache.org/maven2/com/google/code/gson/gson/2.11.0/gson-2.11.0.jar'
    'h2-2.3.232.jar' = 'https://repo.maven.apache.org/maven2/com/h2database/h2/2.3.232/h2-2.3.232.jar'
}
foreach ($name in $dependencies.Keys) {
    $path = Join-Path '.deps' $name
    if (-not (Test-Path $path)) {
        & curl.exe --fail --location --silent --show-error $dependencies[$name] --output "$path.download"
        if ($LASTEXITCODE -ne 0) { throw "Dependency download failed: $name" }
        Move-Item "$path.download" $path
    }
}
$hashes = @{
    'montoya-api-2025.2.jar' = '8DA5ACBDAB1AD64F26E2151AA292B7AFDCBEE917F57D07442087D9BEF0E7F29F'
    'gson-2.11.0.jar' = '57928D6E5A6EDEB2ABD3770A8F95BA44DCE45F3B23B7A9DC2B309C581552A78B'
    'h2-2.3.232.jar' = '8DAE62D22DB8982C3DCB3826EDB9C727C5D302063A67EEF7D63D82DE401F07D3'
}
foreach ($name in $hashes.Keys) {
    if ((Get-FileHash (Join-Path '.deps' $name) -Algorithm SHA256).Hash -ne $hashes[$name]) {
        throw "Dependency checksum mismatch: $name"
    }
}
$cp = ".deps\montoya-api-2025.2.jar;.deps\gson-2.11.0.jar"
function Compile($source, $destination, $classpath) {
    $files = @(Get-ChildItem $source -Recurse -Filter '*.java' | ForEach-Object FullName)
    & $javac --release 21 -encoding UTF-8 -cp $classpath -d $destination $files
    if ($LASTEXITCODE -ne 0) { throw "Compilation failed: $source" }
}
Compile 'src\main\java' 'build\classes' $cp
Compile 'src\loader\java' 'build\loader' $cp
if (-not $SkipTests) {
    $testCp = "$cp;.deps\h2-2.3.232.jar;build\classes;build\loader;build\tests"
    Compile 'src\test\java' 'build\tests' $testCp
    & $java -ea -cp $testCp dev.mcpmodulator.ProtocolTest
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed; implementation JAR was not published.' }
}
# Build into a clean staging directory, then publish atomically for the loader.
$stage = Join-Path $PSScriptRoot 'build\package'
if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory $stage | Out-Null
Copy-Item 'build\classes\*' $stage -Recurse
Push-Location $stage
try {
    & $jar xf "$PSScriptRoot\.deps\gson-2.11.0.jar"
    if ($LASTEXITCODE -ne 0) { throw 'Dependency extraction failed.' }
    Get-ChildItem $stage -Recurse -Filter 'module-info.class' | Remove-Item -Force
    & $jar cf "$PSScriptRoot\build\mcp-modulator.jar.new" .
    if ($LASTEXITCODE -ne 0) { throw 'JAR packaging failed.' }
} finally { Pop-Location }
if ($RebuildLoader -or -not (Test-Path 'build\mcp-modulator-loader.jar')) {
    & $jar cf 'build\mcp-modulator-loader.jar' -C 'build\loader' .
    if ($LASTEXITCODE -ne 0) { throw 'Loader packaging failed. Unload the loader in Burp before replacing it.' }
}
if (-not $SkipTests) {
    New-Item -ItemType Directory -Force 'build\verify' | Out-Null
    Copy-Item 'build\mcp-modulator.jar.new' 'build\verify\mcp-modulator.jar'
    try {
        & $java -ea '-Djava.awt.headless=true' -cp ".deps\montoya-api-2025.2.jar;build\loader;build\tests" dev.mcpmodulator.LoaderSmokeTest "$PSScriptRoot\build\verify\mcp-modulator-loader.jar"
        if ($LASTEXITCODE -ne 0) { throw 'Packaged loader smoke test failed.' }
    } finally { Remove-Item -LiteralPath 'build\verify\mcp-modulator.jar' -Force }
}
Move-Item -Force 'build\mcp-modulator.jar.new' 'build\mcp-modulator.jar'
Write-Host 'Built build\mcp-modulator.jar and build\mcp-modulator-loader.jar'
