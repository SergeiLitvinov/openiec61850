param(
    [string]$OpenOcd,
    [string]$Scripts,
    [string]$Elf,
    [ValidateSet('multicast','ied')][string]$Profile = 'multicast',
    [switch]$Reload,
    [switch]$InspectOnly
)
$ErrorActionPreference = 'Stop'
if (-not $Elf) {
    $buildDirectory = if ($Profile -eq 'ied') { 'stm32f746-ied' } else { 'stm32f746' }
    $Elf = "$PSScriptRoot/../../target/$buildDirectory/thumbv7em-none-eabihf/release/stm32f746-multicast"
}
$ramLower = if ($Profile -eq 'ied') { 0x20000000 } else { 0x20010000 }
$stackLower = if ($Profile -eq 'ied') { 0x20000000 } else { 0x20030000 }
$stackUpper = if ($Profile -eq 'ied') { 0x20010000 } else { 0x20050000 }
$codeUpper = if ($Profile -eq 'ied') { 0x2004c000 } else { 0x20030000 }
$rttSetup = if ($Profile -eq 'ied') { 'rtt setup 0x20000000 0x10000 "SEGGER RTT"' } else { 'rtt setup 0x20030000 0x20000 "SEGGER RTT"' }
$image = (Resolve-Path -LiteralPath $Elf).Path
if ($image.Contains('}') -or $image.Contains('{')) { throw 'ELF path cannot contain Tcl braces' }
$bytes = [IO.File]::ReadAllBytes($image)
if ($bytes.Length -lt 52 -or [BitConverter]::ToUInt32($bytes,0) -ne 0x464c457f -or $bytes[4] -ne 1 -or $bytes[5] -ne 1) {
    throw 'Expected a little-endian ELF32 image'
}
if ([BitConverter]::ToUInt16($bytes,18) -ne 40) { throw 'Expected ARM ELF' }
$entry = [BitConverter]::ToUInt32($bytes,24)
$offset = [BitConverter]::ToUInt32($bytes,28)
$size = [BitConverter]::ToUInt16($bytes,42)
$count = [BitConverter]::ToUInt16($bytes,44)
$stack = $null
$loads = 0
[uint64]$initializedBytes = 0
[uint64]$zeroBytes = 0
for ($i=0; $i -lt $count; $i++) {
    $header = $offset + $i * $size
    if ($header + 32 -gt $bytes.Length) { throw 'Truncated ELF program header' }
    if ([BitConverter]::ToUInt32($bytes,$header) -ne 1) { continue }
    $fileOffset = [BitConverter]::ToUInt32($bytes,$header+4)
    $address = [BitConverter]::ToUInt32($bytes,$header+12)
    $fileSize = [BitConverter]::ToUInt32($bytes,$header+16)
    $memorySize = [BitConverter]::ToUInt32($bytes,$header+20)
    if ($memorySize -eq 0) { continue }
    if ($address -lt $ramLower -or [uint64]$address + $memorySize -gt 0x20050000 -or $fileOffset + [uint64]$fileSize -gt $bytes.Length) {
        throw 'ELF contains an invalid or non-SRAM load region; refusing hardware access'
    }
    if ($address -eq 0x20010000 -and $fileSize -ge 8) { $stack = [BitConverter]::ToUInt32($bytes,$fileOffset) }
    Write-Output ('SRAM LOAD 0x{0:x8}, file={1}, memory={2}' -f $address,$fileSize,$memorySize)
    if ($memorySize -lt $fileSize) { throw 'Invalid ELF load memory size' }
    $initializedBytes += $fileSize
    $zeroBytes += $memorySize - $fileSize
    $loads++
}
if ($loads -eq 0 -or $null -eq $stack -or $stack -le $stackLower -or $stack -gt $stackUpper -or $entry -lt 0x20010001 -or $entry -ge $codeUpper -or ($entry -band 1) -eq 0) {
    throw 'Invalid SRAM vector table/stack/Thumb entry'
}
Write-Output ('ELF on PC: {0} bytes; initialized MCU LOAD: {1} bytes; zero-initialized: {2} bytes' -f $bytes.Length,$initializedBytes,$zeroBytes)
Write-Output 'Stack, DMA rings and automatic variables require additional RAM; linker region capacity is not measured usage.'
if ($InspectOnly) { return }
if ($Reload) {
    # Use the same validated ELF and vector addresses as the initial load.
    $client = [Net.Sockets.TcpClient]::new('127.0.0.1',6666)
    try {
        $stream = $client.GetStream()
        $stream.ReadTimeout = 20000
        foreach ($command in @('reset halt',('load_image {' + $image.Replace('\','/') + '}'),
                    ('reg msp 0x{0:x8}' -f $stack),'reg psp 0','reg control 0',
                    'reg xpsr 0x01000000','reg primask 0','reg basepri 0','reg faultmask 0',
                    ('reg pc 0x{0:x8}' -f $entry),'resume')) {
            $bytes = [Text.Encoding]::UTF8.GetBytes($command + [char]26)
            $stream.Write($bytes,0,$bytes.Length)
            $reply = [Text.StringBuilder]::new()
            while (($value = $stream.ReadByte()) -ne 26) {
                if ($value -lt 0) { throw 'OpenOCD closed the connection' }
                [void]$reply.Append([char]$value)
            }
            if ($reply.ToString() -match '(?i)error|failed|invalid') { throw $reply.ToString() }
        }
    } finally { $client.Dispose() }
    return
}
if (-not $OpenOcd) { throw 'Specify -OpenOcd to run, or -InspectOnly to inspect without device access' }
if (-not $Scripts) { $Scripts = Join-Path (Split-Path (Split-Path $OpenOcd)) 'share/openocd/scripts' }
$arguments = @('-s',$Scripts,
    '-c','bindto 127.0.0.1','-c','gdb port disabled','-c','telnet_port disabled',
    '-f','interface/stlink.cfg','-f','target/stm32f7x.cfg',
    '-c','adapter speed 400','-c','init','-c','reset halt','-c','adapter speed 400',
    '-c',('load_image {' + $image.Replace('\','/') + '}'),
    '-c',('reg msp 0x{0:x8}' -f $stack),'-c','reg psp 0','-c','reg control 0',
    '-c','reg xpsr 0x01000000','-c','reg primask 0','-c','reg basepri 0','-c','reg faultmask 0',
    '-c',('reg pc 0x{0:x8}' -f $entry),'-c','resume',
    '-c','sleep 200','-c',$rttSetup,
    '-c','rtt start','-c','rtt server start 9090 0')
Write-Output 'Starting RAM-only image; RTT: 127.0.0.1:9090, OpenOCD Tcl: 127.0.0.1:6666'
& $OpenOcd @arguments
exit $LASTEXITCODE
