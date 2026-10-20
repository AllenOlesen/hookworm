# Build the hookworm_capi cdylib and the C harness, link them, and run it.
# Windows. Expects the MSVC toolchain (`cl` on PATH, e.g. from a
# "x64 Native Tools" prompt or after importing vcvars). Adjust the compile line
# for clang/MinGW if that's your toolchain.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# capi is a workspace member, so cargo builds into the workspace root's target\.
$lib = "..\target\debug"

Write-Host "==> building cdylib"
cargo build
# ErrorActionPreference doesn't cover native commands; don't link stale artifacts.
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

# cargo emits the import library for a cdylib as `<name>.dll.lib` (older
# toolchains) or `<name>.lib`. Both can linger in a reused target dir, so take
# the newest, which is the current toolchain's.
$importLib = Get-ChildItem $lib -Filter "hookworm_capi*.lib" |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($null -eq $importLib) {
    throw "import library hookworm_capi*.lib not found in $lib"
}

Write-Host "==> compiling C harness with cl"
& cl harness.c /nologo "/Fe:$lib\harness.exe" /link $importLib.FullName
if ($LASTEXITCODE -ne 0) { throw "cl failed" }

Write-Host "==> running"
# The .dll must be findable at runtime; prepend its directory to PATH.
$env:PATH = "$(Resolve-Path $lib);$env:PATH"
& "$lib\harness.exe"
exit $LASTEXITCODE
