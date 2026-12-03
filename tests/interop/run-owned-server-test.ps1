# Separate-process shared-model and silent-peer regression for the owned server.
param([switch]$SilentPeer)
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$evidence = Join-Path $repo ('target/peer-tests/owned-server-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($evidence) | Out-Null
$processes = @()
$idle = $null
$runExit = 1
function Start-OwnedExample([string]$Name, [string]$Address) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = Join-Path $repo ("target/debug/examples/" + $Name + ".exe")
    $info.Arguments = $Address
    $info.WorkingDirectory = $repo
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    # Hash before starting: a metadata failure must not leave an untracked child.
    # Use the shared .NET API; child Windows PowerShell may inherit PS7 module paths.
    $algorithm = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($info.FileName)
    try {
        $hash = [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-', '')
    } finally {
        $stream.Dispose()
        $algorithm.Dispose()
    }
    $process = [Diagnostics.Process]::Start($info)
    return [pscustomobject]@{
        Name = $Name
        Process = $process
        Prefix = ''
        Output = $null
        Error = $process.StandardError.ReadToEndAsync()
        Sha256 = $hash
    }
}
function Wait-OwnedLine($Entry, [string]$Pattern) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.ElapsedMilliseconds -lt 5000) {
        $read = $Entry.Process.StandardOutput.ReadLineAsync()
        if (-not $read.Wait([int][Math]::Max(1, 5000 - $timer.ElapsedMilliseconds)) -or $null -eq $read.Result) {
            throw ("Readiness failed: " + $Entry.Name)
        }
        $Entry.Prefix += $read.Result + [Environment]::NewLine
        if ($read.Result -match $Pattern) {
            $Entry.Output = $Entry.Process.StandardOutput.ReadToEndAsync()
            return $read.Result
        }
    }
    throw ("Readiness deadline: " + $Entry.Name)
}
try {
    $server = Start-OwnedExample 'scl_multi_server' '127.0.0.1:0'
    $processes += $server
    $line = Wait-OwnedLine $server '^LISTENING 127\.0\.0\.1:\d+$'
    $address = $line.Substring(10)
    if ($SilentPeer) {
        $idle = [Net.Sockets.TcpClient]::new()
        $idle.Connect([Net.IPAddress]::Loopback, [int]($address.Split(':')[1]))
    } else {
        $observer = Start-OwnedExample 'scl_observer' $address
        $processes += $observer
        Wait-OwnedLine $observer '^OBSERVING false:' | Out-Null
    }
    $writer = Start-OwnedExample 'scl_client' $address
    $writer.Output = $writer.Process.StandardOutput.ReadToEndAsync()
    $processes += $writer
    foreach ($entry in $processes) {
        if (-not $entry.Process.WaitForExit(10000)) { throw ("Process deadline: " + $entry.Name) }
    }
    $expectedServerExit = if ($SilentPeer) { 1 } else { 0 }
    if ($server.Process.ExitCode -ne $expectedServerExit -or $writer.Process.ExitCode -ne 0) {
        throw 'Unexpected server/writer exit'
    }
    if (-not $SilentPeer -and $observer.Process.ExitCode -ne 0) { throw 'Observer failed' }
    if ($SilentPeer) {
        if ($server.Output.Result -match 'MULTI SERVER COMPLETE') { throw 'Silent peer counted as success' }
    } elseif ($observer.Output.Result -notmatch 'OBSERVED true' -or $server.Output.Result -notmatch 'MULTI SERVER COMPLETE') {
        throw 'Missing shared-model/cleanup evidence'
    }
    $runExit = 0
} finally {
    if ($null -ne $idle) { $idle.Dispose() }
    $records = @()
    foreach ($entry in $processes) {
        if (-not $entry.Process.HasExited) { $entry.Process.Kill(); $entry.Process.WaitForExit() }
        $output = $entry.Prefix
        if ($null -ne $entry.Output) { $output += $entry.Output.Result }
        [IO.File]::WriteAllText((Join-Path $evidence ($entry.Name + '.txt')), $output)
        [IO.File]::WriteAllText((Join-Path $evidence ($entry.Name + '.err.txt')), $entry.Error.Result)
        $records += @{ name = $entry.Name; exit = $entry.Process.ExitCode; sha256 = $entry.Sha256 }
        $entry.Process.Dispose()
    }
    $record = @{ scenario = $(if ($SilentPeer) { 'silent peer plus writer' } else { 'observer plus writer' });
        harnessExit = $runExit; processes = $records; capture = 'process logs, no wire capture' }
    [IO.File]::WriteAllText((Join-Path $evidence 'run.json'), ($record | ConvertTo-Json -Depth 5))
    Write-Output ("EVIDENCE " + $evidence)
}
exit $runExit

