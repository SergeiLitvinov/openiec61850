param([string]$Executable)
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath("$PSScriptRoot/../..")
if (-not $Executable) {
    Push-Location $repo
    try {
        cargo build --locked -p openiec61850-security --features rustls-ring,stream --example tls_mms
        if ($LASTEXITCODE -ne 0) { throw 'TLS example build failed' }
    } finally { Pop-Location }
    $Executable = Join-Path $repo 'target/debug/examples/tls_mms.exe'
}
$executablePath = [IO.Path]::GetFullPath($Executable)
$run = Join-Path $repo ("target/peer-tests/tls-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $run | Out-Null
$credentials = Join-Path $run 'credentials'
$server = $null
$client = $null
try {
    & $executablePath init $credentials
    if ($LASTEXITCODE -ne 0) { throw 'TLS fixture initialization failed' }
    $credentialArgument = '"{0}"' -f $credentials
    $server = Start-Process -FilePath $executablePath -ArgumentList @('server','127.0.0.1:0',$credentialArgument) -WindowStyle Hidden -PassThru -RedirectStandardOutput "$run/server.txt" -RedirectStandardError "$run/server-error.txt"
    $readyDeadline = [DateTime]::UtcNow.AddSeconds(5)
    $address = $null
    while ([DateTime]::UtcNow -lt $readyDeadline -and -not $server.HasExited) {
        $reader = [IO.StreamReader]::new([IO.File]::Open("$run/server.txt", [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite))
        try { $log = $reader.ReadToEnd() } finally { $reader.Dispose() }
        if ($log -match 'TLS MMS LISTENING (127\.0\.0\.1:\d+)') { $address = $Matches[1]; break }
        Start-Sleep -Milliseconds 25
    }
    if (-not $address) { throw 'TLS server did not become ready' }
    $client = Start-Process -FilePath $executablePath -ArgumentList @('client',$address,$credentialArgument) -WindowStyle Hidden -PassThru -RedirectStandardOutput "$run/client.txt" -RedirectStandardError "$run/client-error.txt"
    if (-not $client.WaitForExit(35000)) { throw 'TLS client exceeded deadline' }
    if (-not $server.WaitForExit(5000)) { throw 'TLS server exceeded shutdown deadline' }
    $client.Refresh()
    $server.Refresh()
    $clientExit = $client.ExitCode
    $serverExit = $server.ExitCode
    $clientLog = Get-Content -LiteralPath "$run/client.txt"
    $serverLog = Get-Content -LiteralPath "$run/server.txt"
    $complete = ($clientLog -contains 'TLS MMS CLIENT COMPLETE: Identify, devices, nodes, Read/Write/Read, release, close-notify, EOF') -and
        ($serverLog -contains 'TLS MMS SERVER COMPLETE: authorization, release, close-notify, EOF')
    $record = [ordered]@{
        profile = 'loopback mutual TLS, generation 1, revocation BestEffort, resumption disabled'
        projectHead = (git -C $repo rev-parse HEAD)
        executableSha256 = (Get-FileHash -LiteralPath $executablePath -Algorithm SHA256).Hash
        clientExit = $clientExit
        serverExit = $serverExit
        lifecycleComplete = $complete
        commands = @('tls_mms init credentials', 'tls_mms server 127.0.0.1:0 credentials', 'tls_mms client <server-address> credentials')
    }
    $record | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$run/run.json" -Encoding utf8
    $clientLog
    $serverLog
    Get-Content -LiteralPath "$run/client-error.txt"
    Get-Content -LiteralPath "$run/server-error.txt"
    Write-Output "Evidence: $run"
    if ($clientExit -ne 0 -or $serverExit -ne 0 -or -not $complete) { throw 'TLS MMS scenario failed' }
} finally {
    foreach ($process in @($client,$server)) {
        if ($null -ne $process -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
    }
    foreach ($name in @('client.der', 'client.key.der', 'server.der', 'server.key.der')) {
        $credentialFile = Join-Path $credentials $name
        if (Test-Path -LiteralPath $credentialFile -PathType Leaf) {
            Remove-Item -LiteralPath $credentialFile
        }
    }
    if ((Test-Path -LiteralPath $credentials -PathType Container) -and
        -not (Get-ChildItem -LiteralPath $credentials -Force)) {
        Remove-Item -LiteralPath $credentials
    }
}
