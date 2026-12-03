param([string]$Upstream = '.standards/upstream/libiec61850',
      [ValidateRange(1, 65535)][int]$SettingReservationSeconds = 1)
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
Set-Location $repo
$revision = git -C $Upstream rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $revision -ne '664aa00b447292afdf86330745df1b25328aa98f') {
    throw 'Expected the pinned upstream post-v1.6.2.1 development commit; supply an external checkout'
}
if (git -C $Upstream status --porcelain) { throw 'Upstream checkout must be clean' }
cmake -S $Upstream -B target/upstream-peer-build -G 'MinGW Makefiles' '-DCMAKE_POLICY_VERSION_MINIMUM=3.5' -DBUILD_EXAMPLES=OFF -DBUILD_TESTS=OFF -DCONFIG_IEC61850_L2_GOOSE=OFF -DCONFIG_IEC61850_L2_SMV=OFF "-DCONFIG_IEC61850_SG_RESVTMS=$SettingReservationSeconds" -DCMAKE_BUILD_TYPE=Release -DDEBUG_COTP=ON -DDEBUG_ISO_SERVER=ON
if ($LASTEXITCODE -ne 0) { throw 'Upstream configuration failed' }
cmake --build target/upstream-peer-build --target iec61850 -j 4
if ($LASTEXITCODE -ne 0) { throw 'Upstream build failed' }
New-Item -ItemType Directory -Path 'toolchains/interop/windows-x86_64-gnu' -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $Upstream 'COPYING') -Destination 'toolchains/interop/windows-x86_64-gnu/COPYING'
$includes = @('hal/inc','src/common/inc','src/mms/inc','src/iec61850/inc','src/goose','src/sampled_values','src/logging','src/tls','examples/server_example_basic_io') | ForEach-Object { '-I' + $Upstream + '/' + $_ }
& gcc -std=c11 -O2 -Itarget/upstream-peer-build/config @includes tests/interop/upstream_server.c "$Upstream/examples/server_example_basic_io/static_model.c" target/upstream-peer-build/src/libiec61850.a target/upstream-peer-build/hal/libhal.a -lws2_32 -lwinmm -o toolchains/interop/windows-x86_64-gnu/upstream_server.exe
if ($LASTEXITCODE -ne 0) { throw 'Peer harness build failed' }

& gcc -std=c11 -O2 -Wall -Wextra -Werror -Itarget/upstream-peer-build/config @includes tests/interop/upstream_client.c target/upstream-peer-build/src/libiec61850.a target/upstream-peer-build/hal/libhal.a -lws2_32 -lwinmm -o toolchains/interop/windows-x86_64-gnu/upstream_client.exe
if ($LASTEXITCODE -ne 0) { throw 'Client peer harness build failed' }

& gcc -std=c11 -O2 -Wall -Wextra -Werror -Itarget/upstream-peer-build/config @includes tests/interop/upstream_settings_server.c target/upstream-peer-build/src/libiec61850.a target/upstream-peer-build/hal/libhal.a -lws2_32 -lwinmm -o toolchains/interop/windows-x86_64-gnu/upstream_settings_server.exe
if ($LASTEXITCODE -ne 0) { throw 'Setting-group peer harness build failed' }
