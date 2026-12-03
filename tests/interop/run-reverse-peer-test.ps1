param([switch]$Types, [switch]$Floats, [switch]$Octets, [switch]$ConcludeRefusal, [switch]$AsyncConclude, [switch]$PrimitiveConcludeError, [switch]$ExpectStrictPeerTimeout)
if ($PrimitiveConcludeError -and -not $ConcludeRefusal) { throw "-PrimitiveConcludeError requires -ConcludeRefusal" }
if ($AsyncConclude -and -not $ConcludeRefusal) { throw "-AsyncConclude requires -ConcludeRefusal" }
if ($ExpectStrictPeerTimeout -and (-not $ConcludeRefusal -or $PrimitiveConcludeError)) { throw '-ExpectStrictPeerTimeout requires constructed ConcludeError' }
if ((@($Types,$Floats,$Octets,$ConcludeRefusal) | Where-Object { $_ }).Count -gt 1) { throw "Select only one of -Types, -Floats, -Octets or -ConcludeRefusal" }
# Run the pinned upstream client against the project SCL server through a bounded TCP relay.
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$evidence = Join-Path $repo ('target/peer-tests/' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($evidence) | Out-Null
function Start-HiddenProcess([string]$File, [string]$Arguments) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $File
    $info.Arguments = $Arguments
    $info.WorkingDirectory = $repo
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    return [Diagnostics.Process]::Start($info)
}
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$clientPort = $listener.LocalEndpoint.Port
$server = $null
$client = $null
$incoming = $null
$outgoing = $null
$c2s = [IO.MemoryStream]::new()
$s2c = [IO.MemoryStream]::new()
$timer = [Diagnostics.Stopwatch]::StartNew()
$startup = ''
$runExit = 1
try {
    $serverArguments = if ($Octets) {
        '127.0.0.1:0 --scl crates/openiec61850-server/examples/fixtures/octet_values.icd --kind icd --edition 2.0 --ied TypesIED --ap AP1'
    } elseif ($Floats) {
        '127.0.0.1:0 --scl crates/openiec61850-server/examples/fixtures/float_values.icd --kind icd --edition 2.0 --ied TypesIED --ap AP1'
    } elseif ($Types) {
        '127.0.0.1:0 --scl crates/openiec61850-server/examples/fixtures/type_metadata.icd --kind icd --edition 2.0 --ied TypesIED --ap AP1'
    } else { '127.0.0.1:0' }
    $serverExample = if ($PrimitiveConcludeError) { 'scl_conclude_compat_server' } elseif ($ConcludeRefusal) { 'scl_conclude_server' } else { 'scl_server' }
    $server = Start-HiddenProcess (Join-Path $repo "target/debug/examples/$serverExample.exe") $serverArguments
    do {
        $lineTask = $server.StandardOutput.ReadLineAsync()
        if (-not $lineTask.Wait(5000) -or $null -eq $lineTask.Result -or $timer.ElapsedMilliseconds -gt 5000) {
            throw 'Project server readiness failed'
        }
        $line = $lineTask.Result
        $startup += $line + [Environment]::NewLine
    } while ($line -notmatch '^LISTENING 127\.0\.0\.1:(\d+)$')
    $serverPort = [int]$Matches[1]
    $serverOutput = $server.StandardOutput.ReadToEndAsync()
    $serverError = $server.StandardError.ReadToEndAsync()
    $accept = $listener.AcceptTcpClientAsync()
    $clientArguments = if ($ConcludeRefusal -and $AsyncConclude) { "$clientPort conclude-refusal-async" } elseif ($ConcludeRefusal) { "$clientPort conclude-refusal" } elseif ($Octets) { "$clientPort octets" } elseif ($Floats) { "$clientPort floats" } elseif ($Types) { "$clientPort types" } else { "$clientPort" }
    $client = Start-HiddenProcess (Join-Path $repo 'toolchains/interop/windows-x86_64-gnu/upstream_client.exe') $clientArguments
    $clientOutput = $client.StandardOutput.ReadToEndAsync()
    $clientError = $client.StandardError.ReadToEndAsync()
    if (-not $accept.Wait(5000)) { throw 'Upstream client did not connect' }
    $incoming = $accept.Result
    $outgoing = [Net.Sockets.TcpClient]::new()
    $outgoing.Connect([Net.IPAddress]::Loopback, $serverPort)
    $incomingStream = $incoming.GetStream()
    $outgoingStream = $outgoing.GetStream()
    $buffer = New-Object byte[] 8192
    $clientEof = $false
    $serverEof = $false
    while ((-not $client.HasExited -or -not $server.HasExited -or -not $clientEof -or -not $serverEof) -and $timer.ElapsedMilliseconds -lt 35000) {
        foreach ($direction in @(0,1)) {
            $source = if ($direction -eq 0) { $incoming } else { $outgoing }
            $destination = if ($direction -eq 0) { $outgoing } else { $incoming }
            $sourceStream = if ($direction -eq 0) { $incomingStream } else { $outgoingStream }
            $destinationStream = if ($direction -eq 0) { $outgoingStream } else { $incomingStream }
            $capture = if ($direction -eq 0) { $c2s } else { $s2c }
            $ended = if ($direction -eq 0) { $clientEof } else { $serverEof }
            if ($ended) { continue }
            if ($source.Available -gt 0) {
                $count = $sourceStream.Read($buffer, 0, [Math]::Min($buffer.Length, $source.Available))
                if ($capture.Length + $count -gt 1048576) { throw 'Capture exceeds 1 MiB' }
                $capture.Write($buffer, 0, $count)
                $destinationStream.Write($buffer, 0, $count)
            } elseif ($source.Client.Poll(0, [Net.Sockets.SelectMode]::SelectRead) -and $source.Available -eq 0) {
                $destination.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)
                if ($direction -eq 0) { $clientEof = $true } else { $serverEof = $true }
            }
        }
        Start-Sleep -Milliseconds 1
    }
    if (-not $client.HasExited -or -not $server.HasExited -or -not $clientEof -or -not $serverEof) { throw 'Reverse test exceeded 35-second deadline' }
    $runExit = if ($client.ExitCode -eq 0 -and $server.ExitCode -eq 0) { 0 } else { 1 }
    if ($ExpectStrictPeerTimeout) {
        $clientText = $clientOutput.Result
        $serverText = $serverOutput.Result + $serverError.Result
        $strictFrame = '0300001B02F08001000100610E300C020103A007AD05A003890101'
        $serverWire = [BitConverter]::ToString($s2c.ToArray()).Replace('-', '')
        $verified = $client.ExitCode -eq 1 -and $server.ExitCode -eq 1 -and
            $clientText -match '(?m)^READ expected=0 error=0 ok=1\r?$' -and
            $clientText -match '(?m)^CONCLUDE REFUSED error=3 open=1\r?$' -and
            $serverText -match 'MMS CONCLUDE REFUSED: continue communication' -and
            $serverText -match 'Connection\(EndOfStream\)' -and
            [regex]::Matches($serverWire, $strictFrame).Count -eq 1
        if ($AsyncConclude) {
            $verified = $verified -and $clientText -match '(?m)^CONCLUDE CALLBACK completed=1 error=3 success=0 calls=1 elapsed_ms=\d+\r?$'
        }
        $runExit = if ($verified) { 0 } else { 1 }
        if ($verified) { Write-Output 'STRICT CONCLUDE PEER LIMIT: constructed refusal sent; upstream timed out' }
    }
} finally {
    [IO.File]::WriteAllBytes((Join-Path $evidence 'client-to-server.bin'), $c2s.ToArray())
    [IO.File]::WriteAllBytes((Join-Path $evidence 'server-to-client.bin'), $s2c.ToArray())
    if ($null -ne $incoming) { $incoming.Dispose() }
    if ($null -ne $outgoing) { $outgoing.Dispose() }
    $listener.Stop()
    foreach ($process in @($client, $server)) {
        if ($null -ne $process -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
    }
    if ($null -ne $clientOutput) {
        $output = $clientOutput.Result + $clientError.Result
        [IO.File]::WriteAllText((Join-Path $evidence 'client.txt'), $output)
        Write-Output $output
    }
    if ($null -ne $serverOutput) {
        $output = $startup + $serverOutput.Result + $serverError.Result
        [IO.File]::WriteAllText((Join-Path $evidence 'server.txt'), $output)
        Write-Output $output
    }
    $clientExit = if ($null -ne $client) { $client.ExitCode } else { 'NOT_STARTED' }
    $serverExit = if ($null -ne $server) { $server.ExitCode } else { 'NOT_STARTED' }
    [IO.File]::WriteAllText((Join-Path $evidence 'run.txt'), "Role: upstream client -> project $serverExample; Types=$Types; Floats=$Floats; Octets=$Octets; ConcludeRefusal=$ConcludeRefusal; AsyncConclude=$AsyncConclude; PrimitiveConcludeError=$PrimitiveConcludeError; ExpectStrictPeerTimeout=$ExpectStrictPeerTimeout`nClientExit: $clientExit`nServerExit: $serverExit`nHarnessExit: $runExit`nElapsedMs: $($timer.ElapsedMilliseconds)`n")
    if ($null -ne $client) { $client.Dispose() }
    if ($null -ne $server) { $server.Dispose() }
    $c2s.Dispose()
    $s2c.Dispose()
    Write-Output "EVIDENCE $evidence"
}
exit $runExit
