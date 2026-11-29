param(
    [string]$Filter,
    [switch]$FullSuite
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$zmqHeader = Join-Path $PSScriptRoot "zmq-windows-no-ipc.h"
$bitcoinExe = Join-Path $repoRoot "bin\bitcoin-28.1\bin\bitcoind.exe"
$bitcoinArchive = Join-Path $repoRoot "bin\bitcoin-28.1-win64.zip"

if ($Filter -and $FullSuite) {
    throw "Use either -Filter or -FullSuite, not both."
}

# $env: writes are process-wide. Invoking this helper from an existing session
# would otherwise leave the caller's Cargo and compiler flags changed, including
# when a check below throws before the tests start.
$envNames = @(
    "BITCOIND_TARBALL_FILE",
    "CARGO_NET_OFFLINE",
    "CC_SHELL_ESCAPED_FLAGS",
    "CXXFLAGS",
    "ELECTRS_EXEC"
)
$savedEnv = @{}
foreach ($name in $envNames) {
    $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name)
}

$pushedLocation = $false
try {
    # The test framework otherwise downloads Bitcoin Core when its cached binary
    # is missing. Require the local archive in that case so this helper stays offline.
    if (-not (Test-Path $bitcoinExe)) {
        if (-not (Test-Path $bitcoinArchive)) {
            throw "Missing local Bitcoin Core 28.1 binary and archive; refusing the test framework's download fallback."
        }
        $env:BITCOIND_TARBALL_FILE = $bitcoinArchive
    }

    # Keep dependency resolution offline as well as the test daemons.
    $env:CARGO_NET_OFFLINE = "true"

    $needsElectrs = $FullSuite -or -not $Filter -or $Filter -match "electrum"
    if ($needsElectrs -and ([string]::IsNullOrWhiteSpace($env:ELECTRS_EXEC) -or -not (Test-Path -LiteralPath $env:ELECTRS_EXEC))) {
        throw "Set ELECTRS_EXEC to a local electrs executable for the focused default tests, Electrum filters, or -FullSuite."
    }
    if (-not [string]::IsNullOrWhiteSpace($env:ELECTRS_EXEC) -and (Test-Path -LiteralPath $env:ELECTRS_EXEC)) {
        $env:ELECTRS_EXEC = (Resolve-Path -LiteralPath $env:ELECTRS_EXEC).ProviderPath
    }

    # zeromq-src enables Windows IPC in its bundled libzmq build. This project
    # uses TCP endpoints only; undefining the IPC feature avoids a Windows poller
    # crash in libzmq 4.3.4.
    # cc's default flag parser splits on spaces even inside quotes. Its shell
    # parser keeps the header path together and single quotes preserve backslashes.
    $escapedHeader = $zmqHeader.Replace("'", "'\''")
    $env:CC_SHELL_ESCAPED_FLAGS = "true"
    $env:CXXFLAGS = "/FI'$escapedHeader'"

    Push-Location $repoRoot
    $pushedLocation = $true

    if ($FullSuite) {
        cargo test --features integration-test -- --nocapture --test-threads=1
        $testExitCode = $LASTEXITCODE
    }
    elseif ($Filter) {
        cargo test --features integration-test --test integration $Filter -- --nocapture --test-threads=1
        $testExitCode = $LASTEXITCODE
    }
    else {
        $focusedTests = @(
            "swap::standard::legacy_two_maker_swap_completes",
            "swap::taproot::taproot_two_maker_swap_completes",
            "swap::electrum::legacy_swap_completes",
            "swap::electrum::taproot_swap_completes"
        )
        $testExitCode = 0
        foreach ($testName in $focusedTests) {
            cargo test --features integration-test --test integration $testName -- --exact --nocapture --test-threads=1
            if ($LASTEXITCODE -ne 0) {
                $testExitCode = $LASTEXITCODE
                break
            }
        }
    }
}
finally {
    if ($pushedLocation) {
        Pop-Location
    }
    foreach ($name in $envNames) {
        if ($null -eq $savedEnv[$name]) {
            Remove-Item "Env:$name" -ErrorAction SilentlyContinue
        }
        else {
            [Environment]::SetEnvironmentVariable($name, $savedEnv[$name])
        }
    }
}

exit $testExitCode
