param(
    [ValidateSet('mms_read', 'mms_browse', 'mms_dataset', 'mms_abort', 'mms_types', 'mms_discover', 'ied_application', 'ied_async')][string]$Client = 'mms_read',
    [string]$ClientArguments
)
$ErrorActionPreference = 'Stop'
if (-not $PSBoundParameters.ContainsKey('ClientArguments')) {
    $ClientArguments = switch ($Client) {
        'mms_read' { 'simpleIOGenericIO GGIO1$ST$SPCSO1$stVal' }
        'mms_types' { 'simpleIOGenericIO GGIO1$ST$SPCSO1$stVal' }
        'mms_dataset' { '@test simpleIOGenericIO GGIO1$ST$SPCSO1$stVal' }
        'ied_application' { 'identify' }
        default { '' }
    }
}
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
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    return [Diagnostics.Process]::Start($info)
}
# Reserve an available port then pass it to the external library's fixed-port API.
$reservation = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$reservation.Start()
$peerPort = $reservation.LocalEndpoint.Port
$reservation.Stop()
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$clientPort = $listener.LocalEndpoint.Port
$peer = $null
$process = $null
$incoming = $null
$outgoing = $null
$c2s = [IO.MemoryStream]::new()
$s2c = [IO.MemoryStream]::new()
try {
    $peer = Start-HiddenProcess (Join-Path $repo 'toolchains/interop/windows-x86_64-gnu/upstream_server.exe') "$peerPort"
    $startup = ''
    $readyTimer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $lineTask = $peer.StandardOutput.ReadLineAsync()
        if (-not $lineTask.Wait(5000) -or $null -eq $lineTask.Result -or $readyTimer.ElapsedMilliseconds -gt 5000) {
            throw 'Upstream readiness failed'
        }
        $startup += $lineTask.Result + [Environment]::NewLine
    } while ($lineTask.Result -ne "LISTENING 127.0.0.1:$peerPort")
    $peerOutput = $peer.StandardOutput.ReadToEndAsync()
    $peerError = $peer.StandardError.ReadToEndAsync()
    $accept = $listener.AcceptTcpClientAsync()
    $process = Start-HiddenProcess (Join-Path $repo "target/debug/examples/$Client.exe") ("127.0.0.1:$clientPort " + $ClientArguments)
    $clientOutput = $process.StandardOutput.ReadToEndAsync()
    $clientError = $process.StandardError.ReadToEndAsync()
    if (-not $accept.Wait(5000)) { throw 'Client did not connect' }
    $incoming = $accept.Result
    $outgoing = [Net.Sockets.TcpClient]::new()
    $outgoing.Connect([Net.IPAddress]::Loopback, $peerPort)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $buffer = New-Object byte[] 8192
    $clientEof = $false
    $peerEof = $false
    while ((-not $process.HasExited -or -not $clientEof -or -not $peerEof) -and $timer.ElapsedMilliseconds -lt 35000) {
        foreach ($direction in @(0,1)) {
            $source = if ($direction -eq 0) { $incoming } else { $outgoing }
            $destination = if ($direction -eq 0) { $outgoing } else { $incoming }
            $capture = if ($direction -eq 0) { $c2s } else { $s2c }
            $ended = if ($direction -eq 0) { $clientEof } else { $peerEof }
            if ($ended) { continue }
            if ($source.Available -gt 0) {
                $count = $source.GetStream().Read($buffer, 0, [Math]::Min($buffer.Length, $source.Available))
                if ($capture.Length + $count -gt 1048576) { throw 'Capture exceeds 1 MiB' }
                $capture.Write($buffer, 0, $count)
                $destination.GetStream().Write($buffer, 0, $count)
            } elseif ($source.Client.Poll(0, [Net.Sockets.SelectMode]::SelectRead) -and $source.Available -eq 0) {
                $destination.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)
                if ($direction -eq 0) { $clientEof = $true } else { $peerEof = $true }
            }
        }
        Start-Sleep -Milliseconds 1
    }
    if (-not $process.HasExited -or -not $clientEof -or -not $peerEof) { throw 'Client/relay EOF exceeded 35-second harness deadline' }
    $output = $clientOutput.Result + $clientError.Result
    [IO.File]::WriteAllText((Join-Path $evidence 'client.txt'), $output)
    [IO.File]::WriteAllText((Join-Path $evidence 'run.txt'), "Client: $Client $ClientArguments`nExit: $($process.ExitCode)`nElapsedMs: $($timer.ElapsedMilliseconds)`n")
    $clientExit = $process.ExitCode
    Write-Output ("CLIENT EXIT " + $clientExit)
    Write-Output $output
} finally {
    [IO.File]::WriteAllBytes((Join-Path $evidence 'client-to-peer.bin'), $c2s.ToArray())
    [IO.File]::WriteAllBytes((Join-Path $evidence 'peer-to-client.bin'), $s2c.ToArray())
    if ($null -ne $incoming) { $incoming.Dispose() }
    if ($null -ne $outgoing) { $outgoing.Dispose() }
    $listener.Stop()
    if ($null -ne $process) {
        if (-not $process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
    if ($null -ne $peer) {
        if (-not $peer.HasExited) { $peer.StandardInput.WriteLine(); $peer.StandardInput.Flush() }
        if (-not $peer.WaitForExit(5000)) { $peer.Kill(); $peer.WaitForExit() }
        if ($null -ne $peerOutput) {
            [IO.File]::WriteAllText((Join-Path $evidence 'peer.txt'), $startup + $peerOutput.Result + $peerError.Result)
        }
        $peer.Dispose()
    }
    $c2s.Dispose()
    $s2c.Dispose()
    Write-Output "EVIDENCE $evidence"
}

if ($Client -eq 'mms_abort' -and $clientExit -eq 0) {
    $abortPeerLog = [IO.File]::ReadAllText((Join-Path $evidence 'peer.txt'))
    if ($abortPeerLog -notmatch 'session abort indication') {
        throw 'Abort client exited successfully but the pinned peer did not report Session Abort'
    }
}
exit $clientExit
