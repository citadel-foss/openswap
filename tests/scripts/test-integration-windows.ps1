$ErrorActionPreference = "Stop"

# Exercise the helper with a fake checkout and cargo command; no daemons or
# network access are needed. Include spaces to cover Windows checkout paths.
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("openswap-helper-test-" + [guid]::NewGuid())
$repoRoot = Join-Path $tempRoot "checkout with spaces"
$helper = Join-Path $repoRoot "scripts\test-integration-windows.ps1"
$envNames = @(
    "BITCOIND_TARBALL_FILE",
    "CARGO_NET_OFFLINE",
    "CXXFLAGS",
    "CXXFLAGS_x86_64_pc_windows_msvc",
    "CC_SHELL_ESCAPED_FLAGS",
    "ELECTRS_EXEC",
    "OPENSWAP_TEST_LOG"
)
$savedEnv = @{}
foreach ($name in $envNames) {
    $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name)
}

function Assert-Equal($actual, $expected, [string]$message) {
    if ($actual -cne $expected) {
        throw "$message`: expected '$expected', got '$actual'"
    }
}

function cargo {
    $global:OpenSwapHelperCalls += ,@{
        args = @($args)
        directory = (Get-Location).Path
        bitcoinArchive = $env:BITCOIND_TARBALL_FILE
        offline = $env:CARGO_NET_OFFLINE
        flags = $env:CXXFLAGS
        targetFlags = $env:CXXFLAGS_x86_64_pc_windows_msvc
        shellFlags = $env:CC_SHELL_ESCAPED_FLAGS
        electrs = $env:ELECTRS_EXEC
        log = $env:OPENSWAP_TEST_LOG
    }
    $global:LASTEXITCODE = $global:OpenSwapHelperCargoExitCode
}

try {
    New-Item -ItemType Directory -Force -Path (Split-Path $helper), (Join-Path $repoRoot "bin"), (Join-Path $repoRoot "runner") | Out-Null
    Copy-Item (Join-Path $PSScriptRoot "..\..\scripts\test-integration-windows.ps1") $helper
    $archive = Join-Path $repoRoot "bin\bitcoin-28.1-win64.zip"
    $electrs = Join-Path $repoRoot "electrs.exe"
    New-Item -ItemType File -Path $archive, $electrs | Out-Null

    $env:BITCOIND_TARBALL_FILE = "original archive"
    $env:CARGO_NET_OFFLINE = "false"
    $env:CXXFLAGS = "/DNATIVE"
    $env:CXXFLAGS_x86_64_pc_windows_msvc = '/IC:\native\include'
    Remove-Item Env:CC_SHELL_ESCAPED_FLAGS -ErrorAction SilentlyContinue
    $env:ELECTRS_EXEC = "..\electrs.exe"
    $env:OPENSWAP_TEST_LOG = "debug"
    $global:OpenSwapHelperCargoExitCode = 0

    Push-Location (Join-Path $repoRoot "runner")
    try {
        foreach ($mode in @("filtered", "full", "focused")) {
            $global:OpenSwapHelperCalls = @()
            switch ($mode) {
                "filtered" { & $helper -Filter "electrum" }
                "full" { & $helper -FullSuite }
                "focused" { & $helper }
            }

            $expectedCount = if ($mode -eq "focused") { 4 } else { 1 }
            Assert-Equal $global:OpenSwapHelperCalls.Count $expectedCount "$mode cargo invocation count"
            foreach ($call in $global:OpenSwapHelperCalls) {
                Assert-Equal $call.directory $repoRoot "$mode working directory"
                Assert-Equal $call.bitcoinArchive $archive "$mode Bitcoin archive"
                Assert-Equal $call.offline "true" "$mode offline setting"
                Assert-Equal $call.flags "/DNATIVE /UZMQ_HAVE_IPC" "$mode compiler flags"
                Assert-Equal $call.targetFlags '/IC:\native\include' "$mode target compiler flags"
                Assert-Equal $call.shellFlags $null "$mode shell flag parsing"
                Assert-Equal $call.electrs $electrs "$mode electrs path"
                Assert-Equal $call.log "debug" "$mode log level"
                if ($call.args -notcontains "--test-threads=1") {
                    throw "$mode must run tests serially"
                }
                if ($call.args -notcontains "integration-test") {
                    throw "$mode must enable the integration-test feature"
                }
                if ($mode -eq "filtered" -and $call.args -notcontains "electrum") {
                    throw "Filtered mode must pass the selected filter to cargo"
                }
                if ($mode -eq "focused" -and $call.args -notcontains "--exact") {
                    throw "Focused mode must select each test exactly"
                }
            }
            Assert-Equal (Get-Location).Path (Join-Path $repoRoot "runner") "$mode restored directory"
            Assert-Equal $env:BITCOIND_TARBALL_FILE "original archive" "$mode restored Bitcoin archive"
            Assert-Equal $env:CARGO_NET_OFFLINE "false" "$mode restored offline setting"
            Assert-Equal $env:CXXFLAGS "/DNATIVE" "$mode restored compiler flags"
            Assert-Equal $env:ELECTRS_EXEC "..\electrs.exe" "$mode restored electrs path"
        }

        $global:OpenSwapHelperCalls = @()
        $global:OpenSwapHelperCargoExitCode = 17
        & $helper -Filter "electrum"
        Assert-Equal $LASTEXITCODE 17 "cargo failure exit code"
        Assert-Equal $env:CARGO_NET_OFFLINE "false" "cargo failure restored offline setting"
        Assert-Equal $env:CXXFLAGS "/DNATIVE" "cargo failure restored compiler flags"
        Assert-Equal $env:ELECTRS_EXEC "..\electrs.exe" "cargo failure restored electrs path"

        $global:OpenSwapHelperCalls = @()
        & $helper
        Assert-Equal $LASTEXITCODE 17 "focused cargo failure exit code"
        Assert-Equal $global:OpenSwapHelperCalls.Count 1 "focused cargo failure stops after one test"
        Assert-Equal (Get-Location).Path (Join-Path $repoRoot "runner") "focused cargo failure restored directory"
        Assert-Equal $env:BITCOIND_TARBALL_FILE "original archive" "focused cargo failure restored Bitcoin archive"
        Assert-Equal $env:CARGO_NET_OFFLINE "false" "focused cargo failure restored offline setting"
        Assert-Equal $env:CXXFLAGS "/DNATIVE" "focused cargo failure restored compiler flags"
        Assert-Equal $env:ELECTRS_EXEC "..\electrs.exe" "focused cargo failure restored electrs path"

        $env:ELECTRS_EXEC = "..\missing-electrs.exe"
        $global:OpenSwapHelperCalls = @()
        $threw = $false
        try {
            & $helper -FullSuite
        }
        catch {
            $threw = $true
        }
        if (-not $threw) {
            throw "Missing electrs should fail before invoking cargo"
        }
        Assert-Equal $global:OpenSwapHelperCalls.Count 0 "validation failure cargo invocation count"
        Assert-Equal $env:BITCOIND_TARBALL_FILE "original archive" "validation failure restored Bitcoin archive"
        Assert-Equal $env:CARGO_NET_OFFLINE "false" "validation failure restored offline setting"
        Assert-Equal $env:CXXFLAGS "/DNATIVE" "validation failure restored compiler flags"
        Assert-Equal $env:ELECTRS_EXEC "..\missing-electrs.exe" "validation failure restored electrs path"

        $env:ELECTRS_EXEC = "..\electrs.exe"
        $global:OpenSwapHelperCalls = @()
        Remove-Item -LiteralPath $archive
        $errorMessage = $null
        try {
            & $helper -Filter "electrum"
        }
        catch {
            $errorMessage = $_.Exception.Message
        }
        if ($errorMessage -notlike "Missing local Bitcoin Core 28.1 binary and archive*") {
            throw "Missing Bitcoin inputs should be rejected before invoking cargo"
        }
        Assert-Equal $global:OpenSwapHelperCalls.Count 0 "missing Bitcoin inputs cargo invocation count"
        Assert-Equal (Get-Location).Path (Join-Path $repoRoot "runner") "missing Bitcoin inputs restored directory"
        Assert-Equal $env:BITCOIND_TARBALL_FILE "original archive" "missing Bitcoin inputs restored archive"
        Assert-Equal $env:CARGO_NET_OFFLINE "false" "missing Bitcoin inputs restored offline setting"
        Assert-Equal $env:CXXFLAGS "/DNATIVE" "missing Bitcoin inputs restored compiler flags"
        Assert-Equal $env:ELECTRS_EXEC "..\electrs.exe" "missing Bitcoin inputs restored electrs path"
        New-Item -ItemType File -Path $archive | Out-Null

        Remove-Item Env:BITCOIND_TARBALL_FILE -ErrorAction SilentlyContinue
        Remove-Item Env:CARGO_NET_OFFLINE -ErrorAction SilentlyContinue
        Remove-Item Env:CXXFLAGS -ErrorAction SilentlyContinue
        $env:ELECTRS_EXEC = "..\electrs.exe"
        $global:OpenSwapHelperCargoExitCode = 0
        & $helper -Filter "electrum"
        Assert-Equal $env:BITCOIND_TARBALL_FILE $null "restored absent Bitcoin archive"
        Assert-Equal $env:CARGO_NET_OFFLINE $null "restored absent offline setting"
        Assert-Equal $env:CXXFLAGS $null "restored absent compiler flags"
        Write-Output "Windows integration helper regression checks passed."
    }
    finally {
        Pop-Location
    }
}
finally {
    foreach ($name in $envNames) {
        if ($null -eq $savedEnv[$name]) {
            Remove-Item "Env:$name" -ErrorAction SilentlyContinue
        }
        else {
            [Environment]::SetEnvironmentVariable($name, $savedEnv[$name])
        }
    }
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force
    }
    Remove-Variable OpenSwapHelperCalls, OpenSwapHelperCargoExitCode -Scope Global -ErrorAction SilentlyContinue
}

# The mocked failure above deliberately sets this; do not fail a CI shell that
# propagates the last native-command exit status after this script succeeds.
$global:LASTEXITCODE = 0
