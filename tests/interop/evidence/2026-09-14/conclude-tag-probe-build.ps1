# Diagnostic build using only public headers and the documented raw-message build flag.
param([string]$Upstream = '.standards/upstream/libiec61850')
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
Set-Location $repo
if ((git -C $Upstream rev-parse HEAD) -ne '664aa00b447292afdf86330745df1b25328aa98f') { throw 'Unexpected peer revision' }
if (git -C $Upstream status --porcelain) { throw 'Upstream source must be unchanged' }
cmake -S $Upstream -B target/upstream-probe-build -G 'MinGW Makefiles' '-DCMAKE_POLICY_VERSION_MINIMUM=3.5' -DBUILD_EXAMPLES=OFF -DBUILD_TESTS=OFF -DCONFIG_IEC61850_L2_GOOSE=OFF -DCONFIG_IEC61850_L2_SMV=OFF -DCMAKE_BUILD_TYPE=Release -DDEBUG_COTP=ON -DDEBUG_ISO_SERVER=ON
if ($LASTEXITCODE -ne 0) { throw 'Configure failed' }
# The public API documents enabling this flag in stack_config.h. Modify only generated configuration.
$configPath = Join-Path $repo 'target/upstream-probe-build/config/stack_config.h'
$config = [IO.File]::ReadAllText($configPath)
if (-not $config.Contains('#define CONFIG_MMS_RAW_MESSAGE_LOGGING 0')) { throw 'Unexpected raw logging default' }
[IO.File]::WriteAllText($configPath, $config.Replace('#define CONFIG_MMS_RAW_MESSAGE_LOGGING 0', '#define CONFIG_MMS_RAW_MESSAGE_LOGGING 1'))
cmake --build target/upstream-probe-build --target iec61850 -j 4
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
$includes = @('hal/inc','src/common/inc','src/mms/inc') | ForEach-Object { '-I' + $Upstream + '/' + $_ }
& gcc -std=c11 -O2 -Wall -Wextra -Werror -Itarget/upstream-probe-build/config -Itools/interop @includes docs/interop/2026-09-14/conclude-tag-probe.c target/upstream-probe-build/src/libiec61850.a target/upstream-probe-build/hal/libhal.a -lws2_32 -lwinmm -o target/upstream-probe-build/conclude_tag_probe.exe
if ($LASTEXITCODE -ne 0) { throw 'Diagnostic client build failed' }
