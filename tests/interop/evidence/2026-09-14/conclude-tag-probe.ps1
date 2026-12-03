# Frozen diagnostic relay derived from the project harness; intentionally modifies specified test frames.
param([switch]$Types, [switch]$Floats, [switch]$Octets, [switch]$ConcludeRefusal, [switch]$AsyncConclude, [switch]$PrimitiveConcludeError, [ValidateSet('standard-only','empty-primitive','standard-then-primitive')][string]$Probe = 'standard-only')
if (-not $ConcludeRefusal -or -not $AsyncConclude -or $PrimitiveConcludeError) { throw 'Diagnostic requires -ConcludeRefusal -AsyncConclude with standard server' }
$probeCount = 0
if ($PrimitiveConcludeError -and -not $ConcludeRefusal) { throw "-PrimitiveConcludeError requires -ConcludeRefusal" }
if ($AsyncConclude -and -not $ConcludeRefusal) { throw "-AsyncConclude requires -ConcludeRefusal" }
if ((@($Types,$Floats,$Octets,$ConcludeRefusal) | Where-Object { $_ }).Count -gt 1) { throw "Select only one of -Types, -Floats, -Octets or -ConcludeRefusal" }
# Run the pinned upstream client against the project SCL server through a bounded TCP relay.
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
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
    $client = Start-HiddenProcess (Join-Path $repo 'target/upstream-probe-build/conclude_tag_probe.exe') $clientArguments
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
                # Diagnostic only: require one whole known frame; fail if the probe was not applied.
                if ($direction -eq 1 -and $count -eq 27 -and [Convert]::ToHexString($buffer, 0, $count) -eq '0300001B02F08001000100610E300C020103A007AD05A003890101') {
                    $probeCount++
                    if ($Probe -eq 'empty-primitive') {
                        $replacement = [Convert]::FromHexString('0300001602F0800100010061093007020103A0028D00')
                        [Array]::Copy($replacement, $buffer, $replacement.Length)
                        $count = $replacement.Length
                    } elseif ($Probe -eq 'standard-then-primitive') {
                        # Preserve AD first, append the same body with only the P/C bit changed.
                        $replacement = [Convert]::FromHexString('0300001B02F08001000100610E300C020103A0078D05A003890101')
                        [Array]::Copy($replacement, 0, $buffer, $count, $replacement.Length)
                        $count += $replacement.Length
                    }
                    Write-Output "TAG PROBE $Probe applied=$probeCount"
                }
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
    if ($probeCount -ne 1) { throw 'Diagnostic frame was not seen as one complete relay read; result invalid' }
    $runExit = if ($client.ExitCode -eq 0 -and $server.ExitCode -eq 0) { 0 } else { 1 }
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
    [IO.File]::WriteAllText((Join-Path $evidence 'run.txt'), "Probe: $Probe; Applied: $probeCount`nRole: upstream client -> project $serverExample; Types=$Types; Floats=$Floats; Octets=$Octets; ConcludeRefusal=$ConcludeRefusal; AsyncConclude=$AsyncConclude; PrimitiveConcludeError=$PrimitiveConcludeError`nClientExit: $clientExit`nServerExit: $serverExit`nHarnessExit: $runExit`nElapsedMs: $($timer.ElapsedMilliseconds)`n")
    if ($null -ne $client) { $client.Dispose() }
    if ($null -ne $server) { $server.Dispose() }
    $c2s.Dispose()
    $s2c.Dispose()
    Write-Output "EVIDENCE $evidence"
}
exit $runExit
