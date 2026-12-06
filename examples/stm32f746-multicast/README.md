# STM32F746 Discovery: GOOSE and SV lab

Independent board example using the library's allocation-free codecs, GOOSE publisher and
`EthernetPort` interface. Board HAL/driver dependencies stay in this consumer's separate
Cargo workspace and lockfile. No other project is required.

## Default GOOSE/SV profile

- STM32F746G-DISCO, Cortex-M7 hard-float, polling, HSI-derived 96 MHz core clock.
- RAM-only ELF: code/vector table in SRAM at `0x20010000`, data/stack/DMA rings in
  SRAM at `0x20030000`. DTCM and external SDRAM are unused. No Flash erase/program is needed.
- Four RX and four TX descriptors; fixed packet buffers; no allocator. Caches are disabled.
  Enabling D-cache requires a separate MPU/cache-coherency implementation and acceptance.
- GOOSE uses the existing publisher retransmission engine: 20 ms minimum, 1 s maximum,
  ConfRev 1, one Boolean from the debounced PI11 user button. A pending encoded frame is
  retained on TX backpressure. An admitted peer Boolean controls the PI1 green LED.
- SV is a synthetic four-channel signed `i32` ramp plus four-byte test Quality per channel,
  nominally 100 samples/s, one ASDU, `smpCnt` wrapping at 100. Numeric fields use the explicit
  `FixedWidth` profile. `smpSynch=0`, `smpMod=1`; no synchronized/physical measurements,
  9-2LE/IEC 61869-9 profile, ADC acquisition or sampling-jitter guarantee is claimed.
- Untagged Ethernet, GOOSE APPID `0x1000`, SV APPID `0x4000`. Destinations are
  `01:0c:cd:01:7f:01` and `01:0c:cd:04:7f:01`. Lab board/host source MACs are
  `02:00:00:f7:46:01` and `02:00:00:f7:46:02`. Do not reuse these identities in a production network.
- Exact source/destination/APPID/stream profile filtering; receive validation is codec-level.
  No authenticated control, application GOOSE expiry handling or SV stream recovery is claimed.
- RTT reports startup self-checks and cumulative TX/RX/errors/retries once per second.
  The demonstration stops on the 32-bit millisecond counter wrapping.

RMII pins: PA1 REF_CLK, PA7 CRS_DV, PC4/PC5 RXD0/1, PG11 TX_EN,
PG13/PG14 TXD0/1, PA2 MDIO and PC1 MDC. The board binding initializes LAN8742A,
waits up to five seconds for negotiated link and sets the actual MAC speed/duplex
before sending. Startup does not depend on time spent constructing the model.
This is a fixed-board binding, not a general-purpose timeout-safe PHY driver.

SV runs from SysTick through the original codec and the shared `PeriodicDeadline`.
One DMA owner is protected by short interrupt-masked frame copies; parsing, MMS
services and model callbacks run outside that lock. SV admission advances its
counter only on success, records missed periods/retries and never creates catch-up
bursts. GOOSE and receive/model work remain in the main loop. The Flash performance
profile below uses HSE25; the RAM profile's internal RC clock is not a calibrated
100 Hz reference.

## Retained GOOSE through Ethernet DMA

Build with `--features goose-driver` and use `run-ram.ps1 -Elf` with the resulting RAM
image. This variant prepares the debounced button value in the caller-owned GOOSE
arena, binds the authored lab frame plan and submits the due ticket through
`openiec61850_goose_arena_flush_bound_frame`. The callback maps a full STM32 TX ring to
WouldBlock and commits only after the DMA driver accepts the frame. RTT identifies the
path with `GOOSE_DRIVER arena=4384 scratch=3022` on the tested Cortex-M7 build. These
are the arena extent and codec workspace, not a stack usage measurement. The board
reserves 5120 bytes for the arena. The C runtime panic hook writes `GOOSE_DRIVER panic`
and stops the application.

The RAM-only image inspection and load accounted for 34,872 initialized bytes and
13,864 zero-initialized bytes. A 10-second Ethernet check observed 11 board GOOSE and
1011 board SV frames on the host with no SV counter gaps. Board counters advanced by
99 received GOOSE and 99 received SV, with no additional errors or TX retries. The
observed host SV rate was 101.175 Hz in the HSI-clocked RAM profile. This run covers
steady-state lab exchange.

Build `goose-driver-stress` for a repeatable state-change and backpressure test. It takes
the Boolean stimulus from the existing admitted host GOOSE stream through the same
debounce path. Before the first true-state transmission, the callback fills the real DMA
TX ring with bounded unicast test traffic using EtherType `0x88b5`. On DMA WouldBlock it
copies the refused frame and compares every retry byte before sending. `check-link.py
--goose-stress` requires the RTT retry marker, an increased retry counter and at least two
wire transitions with consecutive stNum, reset sqNum and alternating values. Use the
isolated lab link for this opt-in image.

For rate measurements, build with `--features goose-driver-stress,board-hse` and run
`check-link.py` with `--goose-stress --strict-sv-rate`. The SRAM image keeps the 96 MHz
CPU clock and uses the board's 25 MHz reference instead of HSI. The host check requires
99.9–100.1 Hz on the wire.

A 20-second SRAM run measured 99.997 Hz over 2000 SV frames with zero counter gaps,
equal timestamps or regressions. The host observed 112 GOOSE frames and 19 state transitions.
The board verified one byte-identical retry after DMA backpressure and reported zero
receive errors. Physical PI11 button operation remains a separate check.

## Routed multicast RAM lab

Enable `phy-recovery` to poll link status every 100 ms during the main loop.
After observing a down link, the driver defers new DMA admissions until the
PHY reports a negotiated mode and the MAC speed/duplex has been updated.
Recovery starts a new SV DWT interval window before the first post-outage
DMA admission. The lifetime transmit, retry and missed-deadline counters
continue across that boundary, so the outage remains visible separately.
The isolated `phy-recovery-stress` build restarts PHY negotiation once, five
seconds after initialization. With `ied-services`, it instead powers the PHY
down for 12 seconds starting 30 seconds after initialization. Both scenarios
report confirmed recovery through RTT. Use `check-routed.py` after that marker
to check network delivery.
For a standalone speed-change test, build with
`--features routed-lab,phy-recovery-10mbps`. The PHY starts with its normal
advertisement and then renegotiates using only 10 Mbit/s modes. The RTT recovery
marker includes the MAC mode selected after renegotiation.
For the Flash outage case, boot the stress image with OpenOCD RTT on local
port 9090 and start `python tests/interop/run-brcb-history-peer-test.py
--device <board-IPv4> --phy-outage` before the scheduled outage. The runner
arms the pinned BRCB peer after the `IED TCP` startup marker, waits for the
ordered PHY loss and recovery markers and then lets the peer reconnect.
The peer requires refusal on the original association, checks eviction of
the oldest EntryID and verifies replay of retained offline reports.

Build with `--features routed-lab` for the standalone SRAM image with the external board
oscillator. Set `OPENIEC61850_BOARD_IPV4` to the board address and prefix and
`OPENIEC61850_ROUTED_HOST_IPV4` to the isolated peer address on the same subnet.
Use `run-ram.ps1` to load the image. The example retains the existing L2
GOOSE/SV loop and uses the same Ethernet DMA driver for IPv4/UDP.

The lab joins ingress group `239.192.77.2` and admits R-GOOSE on port 12000
and R-SV on 12001. Unicast to the board address is also accepted on these ports.
The matching peer source ports are 12100 and 12101. Send V2 datagrams with key
ID 7, HMAC-SHA256-128 and a public test key of sixteen `0x46` bytes, with
plus-two APDU lengths. The board emits each admitted APDU in a newly signed
datagram to `239.192.77.1` on the matching service port. RTT reports accepted,
queued and rejected datagrams for each stream. This is an isolated echo test
using a public test key and volatile replay state.

The physical lab check observes the multicast response at Ethernet ingress with
Npcap. A host UDP multicast socket also needs matching group, interface and host
delivery configuration.

With a freshly loaded RAM image and a built host C library, run
`python examples/stm32f746-multicast/check-routed.py <Npcap-interface> <host-IPv4> <board-IPv4>`.
The check exercises multicast in both directions and verifies foreign-source,
replay and tamper rejection.

Use `--features ied-flash,routed-lab --profile release-ied` to combine this
lab with the caller-memory TCP/MMS IED. Both routed sockets share the existing
Ethernet device, IP poller and socket set with MMS. Each turn processes at most
one datagram per routed channel. The combined build exceeds the IED SRAM code
region when all IED services are selected and uses the Flash linker profile.
For the basic MMS profile, `--features ied,routed-lab --release` fits the SRAM
linker layout with the HMAC-only provider. Load it with `run-ram.ps1 -Profile ied`.

The physical combined test passed both routed multicast checks inside a 15-second
upstream MMS load of 4,276 requests, including schema, journal and BRCB reads.
The tested image contained 642,692 Flash payload bytes.

For a recovery soak with continuous routed traffic, boot a fresh combined
image, prepare the journal with the physical services peer, and add
`--routed-host <host-IPv4>` to `soak-recovery.py`. A separate capture process
targets ten R-GOOSE/R-SV pairs per second and verifies every echoed sequence
and APDU. The L2 monitor retains the original board timing and deadline checks.
The 360-second run passed 62,457 mixed MMS requests, 11 TCP faults and six
BRCB recovery checks. The routed workload verified 3,616 pairs over 364 seconds.
The board measured 100.000 Hz L2 SV at DMA admission, with a maximum interval
of 10.043 ms. The host received 35,999 L2 SV frames without a counter gap.

## Caller-memory TCP/MMS profile

Enable `ied` to run the original caller-memory MMS server over the library's smoltcp
adapter while the GOOSE/SV loop keeps polling the same Ethernet driver. The build
script generates the target model from the authored [ied.icd](ied.icd); SCL parsing
and generation run on the build host. The MCU has no allocator or XML parser.

This bounded lab profile supplies public Identify/Status, domain/variable discovery,
retained variable schemas, Read and local atomic Write. Its 26 process rows include
`F746LD/LLN0$ST$Mod$stVal`, `F746LD/GGIO1$ST$Ind$stVal` (the debounced button), and
`F746LD/GGIO1$SP$Set$setVal`, plus CSWI1.Pos and retained RCB/LCB/SGCB metadata and setting rows.
Only `GGIO1$SP$Set$setVal` permits ordinary peer Write; it is an isolated
test setting, not a physical actuator. Read-only/access-denied Write batches receive
the explicit data-access-denied profile, preserving the association. Other unsupported
operations/errors close this lab association. Dynamic lists, CO actuation, reports,
SGCB and LCB delivery are not installed in the base RAM profile; their shared library runtimes
remain separate from this hardware acceptance subset.

One TCP listener uses port 102, two incoming MMS invocation slots, one outgoing slot,
1024-byte TCP RX/TX rings and a 1024-byte complete MMS PDU cap. The shared
`CallerMmsBufferLayout` partitions 18,688 caller bytes into disjoint original stack
regions. The upstream TPDU-size offer extension is explicitly enabled and negotiated
down to the local frame bound. The 1536-byte COTP/session and frame-queue capacities
include protocol envelopes around the advertised 1024-byte MMS PDU. A give-tokens
session uses COTP fragmentation; its segment-payload bound must hold the complete
SSDU. A 589-byte directory reply previously exceeded a 400-byte SSDU bound and
could not be admitted even by repeated saved-response retries. Healthy established
connections have no absolute lifetime. The shared `ConnectionWatchdog` uses a
ten-second establishment bound and a five-second pending-work byte-stall budget;
the original TCP socket uses two-second keepalive and a ten-second liveness timeout.
Shutdown and pending reset admission have a two-second drain bound. Every new association uses
a new local owner identity; process values survive reconnect. Admission is explicitly
open on the isolated lab link, with a test TCP seed and no authentication/TLS.

The default static address is `192.168.77.2/24`. Supply a numeric unicast IPv4/prefix
at build time to use the existing lab subnet, without DNS or DHCP. The recorded
physical run used the PC's existing link-local subnet:

```powershell
$env:OPENIEC61850_BOARD_IPV4 = '169.254.77.2/16'
cargo build --locked --manifest-path examples/stm32f746-multicast/Cargo.toml --features ied --release --target thumbv7em-none-eabihf --target-dir target/stm32f746-ied
./examples/stm32f746-multicast/run-ram.ps1 -Profile ied -InspectOnly
./examples/stm32f746-multicast/run-ram.ps1 -Profile ied -OpenOcd /path/to/openocd.exe
python tests/interop/run-stm32-ied-test.py 169.254.77.2
```

The independent pinned C peer checks discovery, button Read, setting Write/readback,
read-only Write denial, restoration and Conclude in two connection lifecycles. The
GOOSE/SV physical check can run concurrently. This proves that finite lab workload,
not full IED/device/edition acceptance or sampling-jitter bounds.

### SNTP on the IED network loop

Add `sntp-lab` to the `ied-flash` build features. The optional profile uses a
dedicated caller-owned UDP socket on the same IP interface as MMS. It queries
the on-link peer `192.168.77.1:10123` by default. Set `OPENIEC61850_SNTP_PEER`
to the lab host's numeric IPv4 address and port when using another subnet.

```powershell
python examples/stm32f746-multicast/sntp-peer.py 192.168.77.1
cargo build --locked --manifest-path examples/stm32f746-multicast/Cargo.toml --features ied-flash,routed-lab,sntp-lab --profile release-ied --target thumbv7em-none-eabihf --target-dir target/stm32f746-ied-flash
```

Start the peer in its own terminal and look for `SNTP LAB sample` over RTT.
For an automated bench check, use the command below with the firmware running
and OpenOCD exposing RTT on TCP port 9090. The verifier requires a UDP request
from the board and an RTT measurement matching the exact request it answered.
The fixture gives its receive and transmit timestamps different values from the
request timestamp and checks the resulting offset and round-trip calculation.

```powershell
python examples/stm32f746-multicast/sntp-peer.py 192.168.77.1 --verify-board 192.168.77.2
```

Add `--drop-first` to exercise recovery. The fixture withholds the first reply,
then sends the stale reply before the next valid reply. A pass requires the board
to report the first query's timeout, wait for the next scheduled query, and
publish a sample only for the fresh reply.

Use `--samples 5 --timeout 120` to collect five distinct measurements at the
20-second query interval. The verifier reports the minimum, median and maximum
round-trip times and rejects duplicate samples for the same request.
For a series, it also estimates the board clock's relative rate in ppm from
the first and last request timestamps and their host monotonic arrival times.
Network and scheduling jitter affect this estimate. Absolute UTC accuracy
requires a calibrated reference.

For a RAM-only bench run, build `--features sntp-lab --release` and pass the
resulting ELF to `run-ram.ps1 -Profile ied -Elf <path> -OpenOcd <path>`.
Set `OPENIEC61850_BOARD_IPV4` and `OPENIEC61850_SNTP_PEER` to the existing
Ethernet subnet before building. Wait for OpenOCD to announce the RTT port
before starting the verifier. Loading this image over SWD can take tens of seconds.

The board and peer exchange synthetic SNTP v4 timestamps for testing packet
flow, round-trip delay and timeouts. This profile applies no correction to IED
timestamps. Production UTC accuracy requires a separately validated clock source.

For the three-endpoint Ethernet test, compile the RAM image with `--features sntp-multi`
and the same release target as the single-peer RAM example. Start
`python examples/stm32f746-multicast/sntp-multi-peer.py` before starting that image
with `run-ram.ps1`. The responder binds the configured host and three consecutive
UDP ports starting at 10123. The board alternates v3 and v4 and uses a two-of-three
selection policy. The eight rounds cover baseline, one silent and one delayed
endpoint, total reply loss, and recovery. Start with a fresh board image for every run.

The host anchors its monotonic clock to receipt of the first board request. Round
offset changes are relative to that anchor. During total reply loss the host
compares request origins with arrival times over the still-connected Ethernet link.
The three endpoints share one host clock. Board timestamps have 1 ms resolution,
and software packet timestamps include path and scheduler jitter.

The IED RAM layout uses 240 KiB executable SRAM, 16 KiB DMA-accessible SRAM and 64 KiB
DTCM for CPU data/stack. DMA singletons have their own initialized section; linker
assertions keep startup zeroing/copying inside DTCM. Caches remain disabled. In the
checked size-optimized build, initialized MCU load is 241,848 bytes (including 12,704 DMA bytes),
plus 1,208 BSS bytes and automatic storage/call/interrupt stack in DTCM. The ELF is
4,403,476 bytes including debugging metadata. **Flash programmed: zero bytes.**
The 16 KiB DMA reservation and 64 KiB DTCM region are capacities, not measured peak usage.
The loader checks the selected profile before hardware access. Use the matching
`-Profile ied`; the default multicast profile retains its own memory map.

### CO service profile

`ied-control` installs the generated CSWI1.Pos normal-security SBO endpoint over
that same model and MMS runner. `ied-flash` enables it together with `ied-services`. The model's
CO/CF/ST rows remain read-only to ordinary peer Write. Read(SBO), Oper and Cancel
use the original library state machine, a 10-second monotonic selection timeout,
original connection identity, retained command/outcome buffers and explicit owner
disconnect. Failed local transport admission retries retained information without
repeating the actuator. All CO refusals use the explicit lab access-denied mapping.

The actuator changes a **virtual** Boolean output, then device feedback updates
`F746LD/CSWI1$ST$Pos$stVal`. It does not compete with the GOOSE-controlled LED.
Test operations and requested interlock/synchrocheck are refused without changing
that output; UTC scheduling is denied without an engineered UTC clock conversion.
This is not a physical switch, protection/interlock model or CDC conformance claim.
The base `ied` RAM build advertises the retained model metadata but does not
install CO actuation. The larger control profile uses the Flash image; the bounded
SRAM linker refuses an oversized RAM executable rather than truncating it.

`python tests/embedded/check-startup.py --arm --profile stm32_ied` executes the
actual SCL/actuator on the host without an allocator and compiles it for Cortex-M7.
It checks metadata, unselected refusal, selection expiry, disconnect/reconnect,
refused Test, selection consumption, successful operation, explicit feedback and
forbidden peer status writes. These are host/runtime and target-build checks;
CO has not yet been accepted on the physical board.

### Reports, settings and journal

`ied-services` installs the remaining configured service families over that same
model; `ied-flash` includes it. The SCL model defines static dataset `LLN0$signals`
with one button member, URCB `LLN0$RP$events`, BRCB `LLN0$BR$buffered`, LCB `LLN0$LG$logger`, journal
`LLN0$history`, and an LLN0 SGCB with two groups of one integer setting.

`with_ied_discovery` composes original CO/SGCB/RCB/LCB/ordinary services and protected
model/list discovery. Static dataset attributes and ReadJournal use the original
retained definitions/history. The extended profile allows eight request members;
ordinary-only Write remains atomic, while mixed service Write has explicit ordered
per-member outcomes. Dynamic Define/Delete and live engineering reconfiguration
remain denied by the lab policy. Identify/Status still declare limited lab services.

The device loop polls URCB data-change windows, GI and periodic snapshots and admits
immutable report bytes through a two-packet caller-owned outbox. Saved replies and
reports retry transport admission without repeating their handlers. Expired local
report admission ends the connection. Original-owner disconnect releases report
reservation and private setting edits; log recording remains a device-owned task.
Setting selection/edit/confirmation/activation uses the original private storage
and model activation engine. These integer settings have no physical actuator.

Button updates stage the model, URCB window and enabled LCB history through the
original shared transaction. Integrity logging polls the same declared dataset.
History has eight 256-byte slots; the explicit lab policy stops LogEna on full
storage, preserving all retained records and allowing further model/report updates.
No implicit eviction or durable/power-loss history is provided. Journal times use a
declared day-zero millisecond lab epoch; activation UTC is marked failed/unsynchronized.

The no-heap host/Cortex-M7 check uses the actual SCL, device admission policy and
service/event functions. Its TCP peer drops one packet, then checks reservation,
enable/GI, LCB enable, private setting edit/confirmation/activation, a five-family
Read, control/feedback, ReadJournal, all 26 variable names in a reply larger than
512 bytes, and static dataset attributes. It verifies report sequence continuity
and distinct data-change/GI/integrity reason bits, exact log integrity deadline,
and stop-on-full retention. Cargo JSON selects the exact no-std dependency artifacts;
files from a different feature build are not selected by modification time.

The extended profile runs from Flash on STM32F746. The pinned upstream C client
accepts CO/URCB/SGCB/LCB and the separate BRCB reconnect check described below.
Broader engineering, GPIO actuation, durable storage and normative/edition
conformance remain open.

### Flash image

`ied-flash` includes `ied-control` and `ied-services` and places code/constants in the MCU's
1 MiB internal Flash and CPU data/stack/DMA in its 256 KiB DMA-accessible SRAM.
The SRAM singletons join normal BSS, so the original Cortex-M startup initializes
their ownership flags on every boot; no debugger-loaded DMA section is required.
DTCM is unused in this variant. Instruction cache is enabled; data cache stays off
for DMA coherence. The Flash IED uses the board's external 25 MHz source and the
MCU's rated 216 MHz profile; HAL configures PLL, power and Flash wait states.
See [ST UM1907](https://www.st.com/resource/en/user_manual/um1907-discovery-kit-for-stm32f7-series-with-stm32f746ng-mcu-stmicroelectronics.pdf)
and [AN4839](https://www.st.com/resource/en/application_note/an4839-level-1-cache-on-stm32f7-series-and-stm32h7-series-stmicroelectronics.pdf).
Clock/cache/execution-memory choices require separate acceptance from RAM builds.

```powershell
cargo build --locked --manifest-path examples/stm32f746-multicast/Cargo.toml --features ied-flash --profile release-ied --target thumbv7em-none-eabihf --target-dir target/stm32f746-ied-flash
python examples/stm32f746-multicast/inspect-image.py target/stm32f746-ied-flash/thumbv7em-none-eabihf/release-ied/stm32f746-multicast --profile ied-flash
```

The same build-time `OPENIEC61850_BOARD_IPV4` setting applies. The checked build
contains 606,052 initialized Flash bytes (606,056-byte image span), 13,884 BSS bytes and additional automatic/call/
interrupt storage. The remaining SRAM capacity is not a measured peak-stack budget.
The 9,899,896-byte ELF includes debug/symbol information. The `release-ied` Cargo
profile optimizes throughput; ordinary `release` retains size optimization for
the RAM-only consumers. Optional Arm GNU `objcopy` can export BIN/Intel HEX;
the image span includes four bytes of alignment padding.
The M7 has no security gateway stubs; exclude the zero-length `.gnu.sgstubs`
section so gap filling does not append an additional alignment tail. Fill gaps
with erased Flash bytes (0xff). This export is byte-identical to the measured
physical readback over the initialized payload.

```text
arm-none-eabi-objcopy --gap-fill 0xff --remove-section .gnu.sgstubs -O binary target/stm32f746-ied-flash/thumbv7em-none-eabihf/release-ied/stm32f746-multicast target/stm32f746-ied-flash/thumbv7em-none-eabihf/release-ied/stm32f746-ied.bin
arm-none-eabi-objcopy -O ihex target/stm32f746-ied-flash/thumbv7em-none-eabihf/release-ied/stm32f746-multicast target/stm32f746-ied-flash/thumbv7em-none-eabihf/release-ied/stm32f746-ied.hex
```

The inspector reads only the final ELF and checks selected load/vector/Thumb-entry/
stack ranges, original startup copy/zeroing symbols, segment overlap and DMA placement.
It requires the unstripped ELF and does not program a device or prove boot behavior.
Its regression tests include the startup-zeroing error that previously crossed
executable SRAM. The RAM loader rejects Flash load regions before probe access.

The Flash image is programmed and verified on the physical board. A full 1 MiB
original backup is retained in `target/stm32f746-original-flash.bin`, SHA256
`9f5ca38319fc39f430fb341fea1b7ccbab1a3b1d218d85131dd2139b353f6273`.
Programming touches the first 768 KiB of Flash sectors; full readback confirms
the remainder is preserved. Preserve this original backup when cleaning target.

The exported BIN SHA256 is
`df1220b850f90ed9a8527c087dce912c1372bf61bf02c9d57c7971c661732b7a`.
Three resets after poisoning all SRAM and DTCM pass the independent discovery,
Read/Write/restore/reconnect checks. Distinct hardware-RNG boot namespaces are
required. This checks startup without debugger-initialized RAM; it does not
substitute for physically removing and restoring power.

### Retained BRCB and device checks

The authored SCL also installs `LLN0$BR$buffered`, using eight caller-owned 1024-byte
history slots. Original change/GI/integrity producers append complete logical reports
before consuming their causes. Reports continue accumulating without a client.
Wire delivery uses the shared BRCB history engine, original owner/generation,
ResvTms, exclusive EntryID cursor and commit-after-local-queue-admission contract.
Complete retained values and timestamps are replayed; live model values do not
replace old records. Unknown or evicted IDs are refused. History is volatile.

The lab principal is the remote IPv4 address; it is not authentication. Hardware RNG
chooses a per-boot EntryID namespace, reducing accidental stale-ID reuse without
claiming persistence or a cryptographic identity guarantee. Dynamic report/dataset
engineering remains denied by this device policy.

With the board address explicitly configured at build time, run:

```text
python examples/stm32f746-multicast/test-flash.py <ELF> --backup target/new-before-program.bin --program
python examples/stm32f746-multicast/check-flash-startup.py <ELF> --original-backup target/stm32f746-original-flash.bin --readback target/current-flash-readback.bin --peer target/interop/upstream_stm32_ied_client.exe --address <board-IPv4> --cycles 3 --require-epoch
python tests/interop/run-stm32-services-test.py --device <board-IPv4>
python tests/interop/run-brcb-history-peer-test.py --device <board-IPv4>
python tests/interop/run-stm32-ied-test.py <board-IPv4> --bench
python tests/interop/run-stm32-ied-test.py <board-IPv4> --schema-bench
```

The programmer refuses to overwrite a backup and checks ELF/layout before writing.
The startup checker verifies the whole readback and untouched sector tail before
poisoning RAM/resetting. It retries initial network readiness only; protocol or value
failures fail the run. Services cover virtual CO feedback, SGCB edits/activation,
URCB GI/integrity/sequence and LCB values. With available journal space the
services peer enables logging, validates entries and disables it. On a running
board with a full lab journal it instead checks that logging stays stopped and
all eight entries remain readable. BRCB checks full parent, purge/reservation,
loss while enabled, offline accumulation, bad-ID refusal and valid-ID replay/release.
For the physical input profile, add `--button` to the services command. This
clears the lab BRCB history before the check. After `STM32 BUTTON READY`, press
and release the user button within 15 seconds. Both URCB and BRCB must report
both Boolean values with the data-change reason.

### TCP/MMS and BRCB recovery

The caller-owned device loop keeps the original model, setting storage, journals
and BRCB history across sockets. It retires the exact lost CO/SGCB/RCB/AA-list owner,
drains the pending reset with a bound and reuses the original TCP socket storage
with a fresh association identity. Saved replies are retried without repeating
handlers. A healthy idle association is kept alive by TCP rather than being closed
on a fixed application lifetime. The watchdog tracks actual byte progress, not
mere polling or callback execution; it is not an absolute slow-trickle PDU quota.

The installed BR runtime has persistent local buffering enabled before clients
connect. Qualified model/report/log staging binds the actual retained SCL dataset
and versioned model. Local history preparation and the shared atomic group commit
use that same runtime without a synthetic capture owner. This board profile has
one BRCB; two-stream atomic capture has separate host/native peer acceptance.
`BRCB_CAPTURE` telemetry records committed local events and capture refusals.
Local input/report/log/history work also runs during the orderly Conclude transmit
drain. Closing transport delivery does not suspend the device's original producers;
history capture continues without queuing new reports on the closing connection.

BRCB publishes its EntryID/TimeOfEntry checkpoint only after the logical report's
last segment is admitted locally. A new association restarts a partial report at
subsequence zero; old receipts cannot commit against the new cursor. An evicted
in-flight receipt fails and delivery resumes at an intact oldest retained record
with overflow indication. A client's explicit evicted EntryID remains an error;
the caller must deliberately select another position, including all-zero/oldest.
These checkpoints concern local admission, not proof of reception by a remote client.

Run the physical service check first to populate the journal, build the current
raw peer and pinned C clients, and release their connections before the soak:

Start the service check from a reset lab device: its eight-entry journal deliberately
stops logging when full, so repeatedly enabling a previously filled journal does
not reproduce the initial service-test precondition. Reset before the whole run,
never between recovery phases.

The soak passes `--timing-profile --device-timing` to `check-link.py`. On Windows
this records the selected Npcap GUID's moderation/EEE/Green policy without modifying
Windows. Device timing does not require privileged NIC tuning. Low-latency NIC
settings may reduce interference but do not guarantee valid host timestamps.

**The timing sources measure different boundaries.** `SV_CYCLES` observes successful
SV DMA admission using the original Cortex-M DWT counter and the configured HCLK,
independently of SysTick and Windows. It retains count, 64-bit accumulated cycles,
min/max and the number of intervals within 10.5 ms, without a sample array or heap.
Consecutive wrapping 32-bit DWT readings are unambiguous over the short SV period;
continuous MCU telemetry and complete raw packet/count coverage additionally fence
stalls and resets. The soak requires mean 99.5–100.5 Hz, at least 95% of device
intervals within 10.5 ms, maximum 15 ms and complete observation coverage.
This measures producer/DMA admission, not MAC/PHY departure or calibrated wire jitter.

Host timestamps describe delivery to the capture stack. Interrupt batching and
cross-CPU processing can produce equal or regressing timestamps; the
[Npcap timestamp contract](https://npcap.com/guide/wpcap/pcap-tstamp.html) explicitly
permits this. A reproduced pair had consecutive SV counters 40/41 and identical
capture timestamps even with all three low-latency options disabled. Therefore
host jitter is reported separately and cannot establish the device's jitter bound.
`--device-timing` retains every timestamp and reports equal/regressing pairs through
`SV-CLOCK`/`SV-CLOCK-PAIR`, including signed host intervals. It neither repairs nor
discards timestamps. Standalone host-timing mode retains strict monotonic refusal;
the full soak always requires original MCU DWT evidence and cannot fall back to
host timestamps. Any capture/decode/count error still stops an active load promptly.

```text
cargo build --locked -p openiec61850-ethernet --example stm32_multicast_peer --features pcap-backend
python tests/interop/run-stm32-ied-test.py <board-IPv4> --build-only
python tests/interop/run-brcb-history-peer-test.py
python tests/interop/run-stm32-services-test.py --device <board-IPv4>
python examples/stm32f746-multicast/soak-recovery.py <Npcap-interface> <board-IPv4> --seconds 600
```

The bounded soak includes a 120-second continuously loaded association, a
75-second idle association verified afterward without reconnect, silent and
partial/malformed TPKT peers, eight resets, five BRCB replay cycles and an eleven-second
offline BRCB eviction/recovery. A second mixed workload spans the remaining window.
One capture/RTT reader covers the whole run. Acceptance requires complete SV timing
coverage and the device DWT mean/p95/maximum bounds above,
no sample-counter gaps and no extra MCU missed periods, decode errors or TX retries.
After a board restart, run the physical services peer in the sequence above before
starting the soak. It enables the lab logger and confirms that the volatile journal
contains an entry. The mixed workload requires populated journal reads.
The soak waits for live board counters before opening the first MMS association.
If the workload aborts, the supervisor closes the capture process's control pipe so
the Ethernet peer stops sending test traffic.
The current acceptance also requires local-capture telemetry in at least 90% of
observation windows, advancing event counts and zero capture refusals.
The declared one-second BR profile also rejects a capture-progress gap over 2.1
seconds across service phases, including orderly Conclude and socket reuse.
The script caps host duration, stored evidence and timestamp memory; the MCU allocates
no heap. Shared TCP tests separately drop every Ethernet frame to verify keepalive
expiry and reuse of the original socket after recovery. Physical cable/switch outages,
speed renegotiation and multi-day endurance are distinct acceptance scenarios.

### Measured resources and performance

The current qualified local-capture/Conclude image passes the complete 600-second
physical load/recovery run. Measurements use
`release-ied`, HSE25-derived 216 MHz CPU,
instruction cache on, data cache off, untagged Ethernet and one MMS client. No
allocator entry symbols are linked. These are bounded observations, not worst-case
or normative timing guarantees. Hardware clock/cache and optimization choices are
part of the measured profile; this is not an isolated language comparison.

| Metric | Observed |
|---|---|
| Flash initialized payload / exported span | 606,052 / 606,056 bytes; four alignment bytes |
| Static zero-initialized SRAM | 13,884 bytes, including DMA storage |
| Declared stack region | 248,172 bytes; not measured usage |
| Conservative observed painted-stack watermark | 88,964 bytes; includes 1 KiB guard and timer frames |
| MCU service-6 dispatch maximum | 2,776,246 cycles / 12.853 ms |
| IPv4 poll without MMS dispatch, observed windows | Weighted mean 2,559 cycles / 11.85 microseconds; maximum 21,486 cycles / 99.47 microseconds |
| Continuous mixed MMS associations | 120 s / 34,485 requests and 345 s / 98,240 requests, both without reconnect; 287.37 and 284.75 calls/s |
| Included mixed requests, aggregate | 4,148 Writes, 8,295 SGCB Reads, 2,074 directories, 1,037 BRCB parents, 1,036 populated journal queries and 8,296 queries across seven schema profiles; 107,839 ordinary Reads |
| Mixed MMS API latency | Means 3.480 / 3.512 ms, p95 5.926 / 5.930 ms; largest observed call 36.348 ms |
| Idle MMS association | 75 s, then Read and Conclude on the same connection; no forced reconnect |
| TCP fault/reuse matrix | Silent TCP, two-byte TPKT, malformed length and eight resets; fresh MMS cycles accepted afterward |
| Fault observation to transport retirement | Silent/partial cases 7.031 / 7.015 s; malformed case 2.031 s, including bounded drain and host/connect scheduling |
| BRCB recovery | Five ordinary transport-loss/replay cycles and offline eviction recovery; stale EntryID refused, deliberate oldest replay carries overflow |
| SV at MCU DMA admission, DWT | 60,053 intervals; 100.000 Hz; maximum 10.031944 ms; every interval within 10.5 ms |
| SV at host capture across 600 s | 59,998 frames; 99.997 Hz; interval min 8.597 ms, p50 10.000 ms, p95 10.012 ms, max 11.401 ms; no host clock anomalies in this run |
| Local BRCB capture | 612 new logical records; zero refusals; maximum observed progress gap 1,012 ms, including Conclude |
| Independent MCU/raw observations | No missed periods, lateness, publication retries, decode errors or sample-counter gaps; 5,964 injected frames of each type received |

The separate Read/schema reference benchmark below uses the earlier 591,392-byte
payload image. Its 128 serial Boolean Reads have mean 3.046 ms, p50 3.030 ms,
p95 3.081 ms, maximum 4.757 ms and 328.27 calls/s. Capture pairs 132 Reads including
setup with mean request-to-first-response 3.013 ms and zero capture drops.
Those numbers are not remeasurements of the current image.

`--schema-bench` measures 16 sequential requests for each original retained or
explicitly engineered schema using the separately linked upstream public C API.
It checks the root type and named child types, not just successful reception.
These API timings include host/network scheduling; the separate MCU service-6
maximum above measures dispatch and includes interrupt interference.

| Schema | API p50 / mean / max, ms |
|---|---|
| Ordinary Boolean | 1.094 / 1.102 / 1.161 |
| CO Oper | 2.776 / 2.780 / 2.831 |
| CO parent | 13.165 / 15.574 / 26.569 |
| SGCB parent | 3.243 / 3.248 / 3.287 |
| LCB parent | 2.354 / 2.351 / 2.374 |
| LG group | 10.012 / 10.129 / 11.763 |
| ctlModel | 1.111 / 1.321 / 4.474 |

SGCB metadata is explicitly enabled on the original service dispatch. LCB metadata
uses the original journal's eight-byte ID/six-octet-time profile. Both service
policies independently permit schema disclosure. The shared discovery adapter
routes owned metadata before ordinary model fallback and intersects request and
service type limits. No current value is substituted for a missing schema.

DWT sampling includes interrupts and measures dispatch separately from IP poll.
The stack painter touches only unused stack below a 1 KiB live-stack guard; its
watermark is conservative and cannot establish maximum interrupt/recursive depth.
The host benchmark uses a high-resolution timer. `measure-mms.py <Npcap-interface>
<board-IPv4>` adds read-only packet timing to the same C peer. `check-link.py`
checks both physical directions, capture timestamps, counter gaps and timing.
`check-mms-load.py <Npcap-interface> <board-IPv4> --seconds 20` requires the same
MMS client to remain active for the entire raw measurement. It accepts mean SV
rate only within 0.5% of 100 Hz and requires no increase in MCU missed-period
counters. Run the device-services check first to populate the journal, then release
its connection before starting load. The workload includes ordinary Read/Write,
SGCB Read, discovery, full BRCB parent, populated ReadJournal and all seven schema profiles; no idle interval
is substituted for the declared load.

The shared MMS writer avoids repeated nested length-only traversals. Public preflight
still mirrors emission work budgets; short buffers and late quota refusals preserve
output. Attributes additionally prepare immutable schema validation and exact envelope
sizes once per request before disclosure permission. The same-board CO-parent API
median falls from 171.876 to 13.165 ms; no permission or quota is cached across requests.
Ordinary Reads check model identity without reparsing unrelated CO/SG contracts;
owned requests and every Write retain full validation.

Calibrated physical timing, adversarial worst-case bounds, higher SV rates,
D-cache/MPU acceptance, link recovery,
power removal and multi-day endurance remain open. No matching upstream C firmware was run
on this MCU, so no Rust/C speed ratio is claimed.

## Build and run

From the repository root, with Rust's `thumbv7em-none-eabihf` target installed:

```text
cargo build --locked --manifest-path examples/stm32f746-multicast/Cargo.toml --release --target thumbv7em-none-eabihf --target-dir target/stm32f746
./examples/stm32f746-multicast/run-ram.ps1 -OpenOcd /path/to/openocd.exe -Scripts /path/to/openocd/scripts
```

Connect the ST-LINK USB connector and Ethernet to an isolated lab link. Windows needs the
official signed ST-LINK WinUSB driver. The tested loader is OpenOCD 0.12 with ST-LINK and
STM32F7 support. `run-ram.ps1` validates all ELF load ranges before opening the probe,
reads stack/entry from the image and starts local RTT on port 9090 and Tcl on port 6666.
The runtime's `set-vtor` feature relocates the interrupt table for RAM execution.
Device enumeration alone does not prove a working connection to the MCU core.

Confirm the ELF's load regions are SRAM before loading. Do not use `--chip-erase`, change
option bytes, update ST-LINK firmware or copy a Flash image to the board's USB drive as part
of this example. RAM execution changes current runtime state; a reset restores the existing
Flash application. Use a normal reset to recover from a failed run.

## Image size and RAM accounting

The loader reports ELF file size, initialized load segments and zero-initialized
storage separately. Debugging information, symbols and section tables remain on
PC. The current default multicast build has a 757,516-byte ELF, 28,120 initialized
bytes (456 vectors, 23,136 code, 4,528 constants) and 13,784 BSS bytes. DMA rings now
reside in owned SRAM singletons and are included in BSS; do not add their buffers
again as stack storage. Call/interrupt stack and other automatic storage are extra.
The IED profile's separate accounting is above.

The release profile uses size optimization `z`, LTO, one codegen unit, abort panic
and retained debugging information. This is a size choice, not a measured speed
advantage over `s` or a C/C++ implementation. The IED example avoids formatting
large nested error enums on fatal static-configuration paths; panic locations remain
available through RTT. Removing DWARF mainly shrinks the host file. Exact stack
high-water and timing still require measurement with matching clocks, caches,
execution memory, diagnostics and workload on the comparison implementation.

## Finite PC peer

The host helper uses the existing Npcap/libpcap backend. Select an explicit Ethernet device;
it never selects an interface automatically. On Windows the device is
`\Device\NPF_{interface-GUID}`. The following run lasts 30 seconds:

```text
cargo run --locked -p openiec61850-ethernet --features pcap-backend --example stm32_multicast_peer -- "\Device\NPF_{interface-GUID}" 30
```

The host first waits for both exact board streams, then sends at most ten GOOSE/SV pairs
per second. GOOSE toggles the LED command once per second. It checks every received SV
sample/Quality byte, GOOSE fields and SV counter continuity, and reports any gaps. A host
PASS proves reception/decoding of the board streams; independently check the board RTT
`rx_goose`/`rx_sv` counters and LED for the reverse direction. A self-round-trip is local
integration evidence, not independent protocol conformance or hardware acceptance.

```text
cargo test --locked -p openiec61850-ethernet --features pcap-backend --example stm32_multicast_peer
python examples/stm32f746-multicast/check-link.py "\Device\NPF_{interface-GUID}" --seconds 30
```

Set `OPENIEC61850_LAB_SV_ASDUS` before building to select 1–8 consecutive
ASDUs per frame. The default is one. The `sv-multi-asdu` feature selects
two when the variable is absent. The synthetic stream stays at 100
samples/s. The DWT cycle counter determines publication phase and SysTick
wakes the sampler. Run the host peer with `--receive-only --asdus=N` to
check every payload and counter across and within frames. Its timestamp
statistics measure Ethernet frames.

The optional `sv-tim2` feature uses TIM2 for sampler wake-up. At the default
100 samples/s it wakes every 100 µs. For other rates, set
`OPENIEC61850_LAB_SV_HZ` before building. The rate must yield an integral
frame rate that divides the TIM2 clock. DWT still determines the phase,
and SysTick serves the millisecond application clock. Pass the matching
`--rate=sample-hz` to the host peer to check the observed average rate.

For a basic SRAM IED with a configured SV rate, run
`check-mms-load.py <Npcap-interface> <board-IPv4> --read-only --sv-asdus N --sv-sample-rate HZ --max-device-jitter-us 50`.
It overlaps MMS Read and directory traffic from the pinned C peer with
the Ethernet capture and checks DWT DMA-admission intervals.

Tests cover truncated frames, wrong-source filtering, Ethernet padding, exact sample payloads
and GOOSE state/sequence retention. `check-link.py` additionally reads live board RTT counters
before and after the finite peer run and requires both board RX paths and TX counters to advance
without new board errors. Its logs stay under `target/`. A successful cross-build alone is not
an on-device result.

The observed 30-second physical link run received 30 board GOOSE and 3045 board SV frames
on the PC, with no decode errors or SV counter gaps. The MCU separately counted 292 GOOSE
and 292 SV from the PC, with zero receive/decode errors and zero TX retries. The nominal
sampling clock uses uncalibrated HSI; these counts are not a calibrated sampling-rate claim.
Physical button actuation, visual LED inspection, long runs, link recovery, load/resource bounds,
VLANs, numeric edge profiles and normative/independent interoperability remain separate checks.

## Sources and dependencies

Board identity/pins: [ST UM1907](https://www.st.com/resource/en/user_manual/dm00190424-discovery-kit-for-stm32f7-series-with-stm32f746ng-mcu-stmicroelectronics.pdf)
and the official STM32746G-Discovery Ethernet example in
[STM32CubeF7](https://github.com/STMicroelectronics/STM32CubeF7).
The adapter uses the public API of [stm32-eth 0.8.2](https://docs.rs/stm32-eth/0.8.2/)
(Apache-2.0), its STM32F7 HAL, Cortex-M runtime and RTT crates under their declared licenses.
No GPL implementation code or restricted IEC source is embedded. Development-tool binaries
and signed Windows drivers belong outside this repository.

## GOOSE receive capture

From the repository root, build the receive-only RAM image in its own target
directory so a normal lab build cannot replace it.

```text
cargo build --locked --manifest-path examples/stm32f746-multicast/Cargo.toml --features goose-rx-capture --release --target thumbv7em-none-eabihf --target-dir target/stm32f746-goose-rx
```

The board polls Ethernet in receive-only mode
without publishing GOOSE or SV. Generate background traffic from a separate
source for the loaded series. The mode enables a separate binary RTT up channel
1 named `GOOSE-RX`. Save that channel byte-for-byte from target startup.
Channel 0 carries text diagnostics. Leave the receiver running for a status
record after the last GOOSE frame, then stop recording.

```text
python examples/stm32f746-multicast/export-goose-rx.py rx.rtt target/stm32f746-goose-rx/thumbv7em-none-eabihf/release/stm32f746-multicast rx.pcap rx.json
```

The PCAP uses Ethernet link type 1 and nanosecond fields in the board's
boot-relative clock domain. The firmware samples Cortex-M DWT at DMA dequeue,
before copying the frame into the application buffer. The capture preserves
the Ethernet bytes supplied by DMA, including VLAN tags and GOOSE APPID.
It excludes FCS and uses polling timestamps, whose delay relative to physical
reception depends on DMA queueing and scheduling.

Keep the exact loaded ELF with each raw RTT recording. The JSON records the
SHA-256 of the supplied ELF, raw recording and exported PCAP and reports the nominal DWT
step, receive errors, export drops and cumulative DMA losses. The firmware
samples `ETH_DMAMFBOCR` every 10 ms while polling and retains both counter
overflow flags. The FIFO counter includes runt frames. These counters cover
all ingress traffic. Any reported loss, counter overflow or timestamp
discontinuity marks the series incomplete. Supply `--clock-error-ppm` only
after comparison with a measured reference. This value describes frequency
error only. Polling and DMA queueing delay require a separate measurement.
For hardware acceptance, record
separate captures at idle and under background Ethernet traffic.
[ST RM0385](https://www.st.com/resource/en/reference_manual/dm00124865.pdf)

**SV receive-only RAM image / Приём SV в RAM**

Build and inspect offline from the repository root. The GOOSE image stays separate.
Соберите и проверьте образ из корня проекта без подключения к плате. Образ GOOSE хранится отдельно.

```powershell
$p = "examples/stm32f746-multicast"
$elf = "target/stm32f746-sv-rx/thumbv7em-none-eabihf/release/stm32f746-multicast"
cargo build --locked --manifest-path "$p/Cargo.toml" --features sv-rx-hardware --release --target thumbv7em-none-eabihf --target-dir target/stm32f746-sv-rx
& "$p/run-ram.ps1" -InspectOnly -Elf $elf
python "$p/test-rx-export.py"
```

When ready to interrupt the board application, run the loader below. Record binary
RTT up channel 1 (SV-RX) from startup through the status following the last frame.
Export the raw dump with the same ELF. The image accepts SV (0x88ba) and markers
(0x88b5), including stacked VLAN tags. PCAP preserves MAC timestamps and received
Ethernet bytes up to 1522 bytes without FCS. Reject captures with reported errors,
DMA losses, missing timestamps or export drops. The 64 KiB internal SRAM ring
needs continuous draining for sustained traffic. At 4000 frames/s and 128 bytes
per frame, 24-byte headers bring the stream to 608 kB/s before status records.
An empty ring holds about 107 ms without draining. Hardware throughput is unverified.

Загрузчик ниже прервёт текущее приложение платы. Сохраните двоичный поток RTT
канала 1 (SV-RX) от запуска до записи состояния после последнего кадра.
Для выгрузки укажите тот же ELF. Принимаются SV (0x88ba) и маркеры (0x88b5),
в том числе с несколькими VLAN-тегами. PCAP сохраняет метки MAC и принятые
байты Ethernet до 1522 байт без FCS. При ошибках, потерях DMA, пропуске меток
или потерях выгрузки результат непригоден. Кольцевой буфер внутренней SRAM
объёмом 64 КиБ требует непрерывного чтения. При 4000 кадрах/с по 128 байт
с заголовком записи 24 байта поток занимает 608 кБ/с без учёта записей состояния.
Пустого буфера без чтения хватит примерно на 107 мс. Скорость на плате не проверена.

```powershell
& "$p/run-ram.ps1" -Elf $elf -OpenOcd $OpenOcd
# Save RTT channel 1 to rx.rtt / Сохраните канал RTT 1 в rx.rtt
python "$p/export-goose-rx.py" rx.rtt $elf rx.pcap rx.json
```

**GOOSE MAC timestamps**

For MAC receive timestamps, select `--features goose-rx-hardware` and use
`--target-dir target/stm32f746-goose-rx-hardware`. The STM32F746's
`ETH_PTPTSCR.TSSARFE` enables snapshots for all received frames, including
L2 GOOSE. The profile reads the valid timestamp from the enhanced RX
descriptor. A GOOSE frame without a valid descriptor timestamp increments
`missing_timestamps` and makes the series incomplete. There is no DWT fallback.
For this profile, `export_drops` excludes frames without valid MAC timestamps.
`unexported_goose_frames` counts both causes.
The JSON names the MAC clock and reports its configured subsecond step.
It also reports the minimum, mean and maximum delay from the RX descriptor
timestamp to DMA dequeue, measured in the same MAC clock domain. PCAP retains
the original RX descriptor timestamp.
Use the matching firmware and exporter. Early MAC images wrote the same
frame record type as DWT. The exporter retains those frames in the PCAP
but marks the series incomplete and leaves the clock source unset.
The clock starts on Ethernet initialization and is unsynchronized.
Hardware verification requires GOOSE captures on the board, both idle and
under background load.
# GMAC-64 receive benchmark

Build the RAM image with `--features gmac64-bench` and load it using
`run-ram.ps1`. Use the isolated Ethernet adapter at 192.168.77.1 and the
loader's default loopback RTT port 9090. Set `OPENIEC61850_STM32_GMAC_RTT=1`
for `cargo test -p openiec61850-r-session --all-features --test group_key_delivery -- --nocapture`.
The host provisions a fresh test key through the physically trusted ST-LINK,
relays one authorization to a TLS authority and sends 100 multicast packets to
239.192.77.2:12001 at 10 ms intervals. The board checks the tag, sequence and
sample counter and reports processing cycles and deadline misses. Reset the
board after the run to boot its installed firmware.

For renewal and outage under simultaneous MMS load, build `--features grant-lab`
into the IED RAM layout and load with `run-ram.ps1 -Profile ied`. Use board
192.168.77.2 and host 192.168.77.1. Set `OPENIEC61850_BOARD_MMS_PEER` to the
pinned `upstream_stm32_ied_client` executable, then run
`cargo test -p openiec61850-r-session --all-features --test group_key_delivery stm32_grant_network_mms_sv -- --ignored --nocapture`.
RTT commissions fresh test secrets. The board requests and renews its grants on
Ethernet from UDP 12011 to the host on 12012. The test withholds authority
responses between seconds two and five of an eight-second, 100 Hz R-SV stream
and checks all 800 packets against the board's acceptance/refusal counters.

### Autonomous Flash enrollment

Build the `cold-grant` feature with the `release-ied` profile. The template
requires personalization. In a private temporary directory, run
`cold-grant-soak.py WORK --personalize ELF` to create a unique device root and
personalized `board.elf`. Treat both files as secrets. Install the personalized
image with `test-flash.py --program --no-rtt` and a fresh verified backup.
Disconnect the programmer before the acceptance run. Physical-access protection
for the root in this Discovery-board lab is supplied by the operator.

Build the R-Session `group_key_delivery` test executable with all features.
Run `cold-grant-soak.py WORK --run TEST_EXECUTABLE --peer UPSTREAM_MMS_CLIENT`
on the dedicated Ethernet link. The script reads authenticated device telemetry,
terminates and relaunches the authority process, and displays
`POWER_CYCLE_NOW` when the original boot has recovered. Remove all board power,
restore it, then leave the same network connection in place. The script checks
at least 65 seconds of post-boot operation. During this procedure the receiver
reobtains its traffic and session keys over Ethernet. Restore and verify the
original Flash backup before removing the disposable credentials.


### Missed group-key revocation on STM32

Build the SRAM IED image with `--features missed-revoke --release` for
`thumbv7em-none-eabihf`, using `--target-dir target/stm32f746-ied`. Start
it with `run-ram.ps1 -Profile ied -OpenOcd <path>`. The fixture uses the
network polling loop and the board at 192.168.77.2/24. The host uses
192.168.77.1. Start a fresh SRAM session for each run.

Add `--sigma-gdoi-source <pinned-iec62351-checkout> --stm32-missed-revoke`
to the R-Session interop harness. Each test stream uses a new disposable
center and certificate-authenticated host member. RTT supplies a one-run
device root and boot nonce; group keys travel in authenticated Ethernet
envelopes. The board checks R-GOOSE and R-SV under the original key,
during the management outage and after re-enrollment. Reset the board
after the run to resume its installed Flash image.

With the same freshly loaded SRAM firmware, run
`cargo test --locked -p openiec61850-r-session --features host-group-keys --test sha3_peer restored_center_requires_fresh_board_offer -- --ignored --nocapture`.
For each stream this test interrupts the Ethernet PHY, rotates the center key,
restores both SQLite files to generation 1 and reconciles them to the authenticated
generation-2 point before reconnecting. Board telemetry must show rejection of the
previous enrollment offer and old traffic, then acceptance with the new key.
The host test retains the trusted revision and checkpoint across store reopen.

To exercise a full center process restart, use the same test command with
`stm32_center_process_restart` on a fresh SRAM launch. The first center exits
after publishing its signed checkpoint. The harness restores both ledgers
from generation 1, then starts another center which binds the same UDP port,
reads revision 2 from a separate file and verifies the SQLite vault record.
Board telemetry confirms rejection of the old offer and old traffic and acceptance
of generation-2 traffic for each stream. The vault and revision file are local
test storage outside the two restored files.

Run `stm32_center_publication_crash` with the same command and a fresh SRAM
launch to interrupt checkpoint publication. The parent kills the center after
revision 2 commits to SQLite while the separate anchor still reads 1. Restart
refuses recovery. After Ethernet reconnects and the lease expires, the board
reports closed admission for packets from both generations. The fixture checks
the pending tag against the independently retained authority and witness state
before explicitly completing publication. A fresh process then recovers from
the anchored record and supplies the next enrollment offer.

Run `stm32_center_anchor_crash` on a fresh SRAM launch for the other publication
boundary. The center synchronizes revision 2 to its separate anchor file and
blocks before issuing a new offer. With the Ethernet PHY down, the harness kills
that process, verifies the anchor still reads 2 and restores both ledgers from
generation 1. The replacement process authenticates the checkpoint against
revision 2 directly. For both R-GOOSE and R-SV, board telemetry confirms
refusal of the old offer and old traffic and acceptance under generation 2.

Run `stm32_center_offer_crash` on a fresh SRAM launch to kill the center
after its generation-2 offer has been sent. A replacement process verifies the
vault checkpoint and resends the exact saved envelope. Board telemetry identifies
the duplicate. A packet accepted before redelivery is refused on replay; old-key
traffic is refused and the next generation-2 sequence is accepted for each stream.

Run `stm32_center_lost_offer_crash` on a fresh SRAM launch to discard the
first generation-2 offer in the board's UDP receive path before enrollment
processes it. After the sender is killed, a new process loads and resends the
saved envelope. For each stream the board reports the drop, installs generation
2 on redelivery, refuses old-key traffic and accepts the new-key packet. This
case exercises redelivery within the lifetime of the outstanding enrollment request.

Use `--stm32-phy-revoke` in place of `--stm32-missed-revoke` to drop the
physical link during each withdrawal. Keep the Ethernet and USB cables
connected. RTT controls the PHY power-down and reports link status while
Ethernet is unavailable. The fixture waits for lease expiry before restoring
the link, then checks the old and replacement keys on the board.

Use `--stm32-short-revoke` to restore the PHY as soon as the independent
publisher receives the replacement key. The board closes admission on
observed carrier loss and requires fresh enrollment. The test requires the
board to reject an old-key datagram while its original lease still has time
remaining. RTT reports that time in milliseconds for each stream.

For on-device AES-256-CBC and ECDSA-P256 verification build the same SRAM
target with `--features signed-push`. Launch the R-Session harness with
`--sigma-gdoi-source <pinned-checkout> --stm32-signed-push`. The USB
provisioning channel carries disposable trust material. The test routes
the center's encrypted PUSH over Ethernet and checks both streams with a
damaged signature, a valid replacement and a duplicate.

Build the SRAM image with `--features native-pull` and run it with the IED
loader for certificate registration on the board. Pass `--stm32-native-pull`
and `--sigma-gdoi-source <pinned-checkout>` to the R-Session harness. The
center binds 192.168.77.1:12012 and the board uses 192.168.77.2:12011.
USB provisions commissioning credentials, the issuing CA, authorized center
subject, trusted UTC, group selectors and the current signed CRL. Both groups
obtain their KEK and traffic keys over Ethernet using fresh hardware entropy.
The harness updates the CRL, checks refusal of the revoked center and stale
CRL, and starts a successor center process. It then resets the MCU and reloads
the validated SRAM ELF through the existing OpenOCD connection. After the
center rotates keys offline the harness restores the device commissioning
inputs over RTT and checks authenticated traffic from both groups.

### Autonomous certificate registration on STM32F746

Build the board example with `--target thumbv7em-none-eabihf --release --features cold-native`.
The image fits in the first 256 KiB of the 1 MiB Flash bank. The final two 64 KiB sectors of the board's
16 MiB QSPI NOR alternate as replay journals. The first 8 KiB of sector 7
hold the device identity, center name, root and intermediate certificates,
both signed CRLs, two group selectors and a separate lab time-service key.
After each power-up the device gets UTC over Ethernet using a fresh hardware
nonce and an authenticated reply, then runs GROUPKEY-PULL for each group.
Boot and registration require no RTT connection. The lab clock service must
be available when the board powers up.

The rest of sector 7 holds 248 issuer CRL update slots. The device checks the
issuer signature, validity and advancing CRL number, writes and verifies the
record, then commits it and withdraws both groups' admission. On boot it uses
the latest committed update. Incomplete writes consume a slot. Once the slots
are full, the device retains its last committed CRL.

The replay journal tracks the highest sequence for each traffic key and group.
For consecutive sequences it programs one byte per packet and shares an
authenticated header across up to 256 sequence numbers. On sector rollover
it copies all remembered key floors, verifies them, then commits the new
generation. Each packet reaches the application only after Flash readback.
The journal retains up to 64 distinct group/key pairs and refuses additional
pairs at capacity. After committing a new sector the board starts erasing the
retired sector. It can suspend that erase to program and verify a sequence in
the active sector, then resume. The image and commissioned trust remain in
internal Flash. This fixture requires commissioning with fresh traffic keys
when moving from the internal journal to the external NOR.

Run `--erase-benchmark` for the combined 100 Hz baseline, occupied-sector
reuse and physical power-cycle test. It requires every sent packet to have a
hardware receive timestamp and durable admission within 10 ms. The runner
backs up and verifies the 128 KiB QSPI journal area and full internal Flash
before use, then restores and verifies both after the run.
Recommissioning erases trust updates and replay history and requires fresh keys.

`cold-native-pull.py --help` describes the hardware test inputs. The test
uses the independent Go center in `cold-center` mode and the managed test
APDU vectors. It verifies a full backup before programming, closes the probe,
and waits for a physical power cycle after two journal rollovers and a live
issuer CRL update. It checks the old center's refusal, a valid successor's
registration with the same traffic keys, duplicate refusal and fresh delivery.
It restores and verifies the backup on exit.
