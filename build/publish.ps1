# Builds the package: one file, "APFS Access.exe", that contains the whole program, and a ZIP with the same
# programs unpacked for people who prefer a folder.
# Needs Rust, CMake and the Visual Studio C++ build tools.
param(
    [string]$Configuration = "Release",
    [ValidateSet("win-x64")][string]$Runtime = "win-x64",
    [switch]$SkipNativeRebuild = $false,
    # The result goes to <OutputRoot>\publish; default: artifacts in the repository.
    [string]$OutputRoot = "",
    # Native programs that are already built; nothing native is built then.
    [string]$NativeOutDir = "",
    [switch]$SkipRootLauncherCopy = $false,
    [int]$Jobs = 0
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$isDefaultOutput = [string]::IsNullOrWhiteSpace($OutputRoot)
$output = if ($isDefaultOutput) { Join-Path $repoRoot "artifacts" } else { [IO.Path]::GetFullPath($OutputRoot) }
$publish = Join-Path $output "publish"
$program = Join-Path $publish "program"
$portable = Join-Path $publish "portable"
$launcherName = "APFS Access.exe"

$nativeToolNames = @(
    "ApfsAccess.FsHost.exe", "ApfsObserver.exe",
    "ApfsEncryptedReadTool.exe", "ApfsAccess.ApfsImageKeyManagementTool.exe",
    "DriveErase.exe", "DriveCheck.exe", "DriveVolumes.exe"
)
# The Visual C++ libraries the native programs use, so that nobody has to install them.
$runtimeLibraries = @("msvcp140.dll", "msvcp140_1.dll", "msvcp140_atomic_wait.dll", "vcruntime140.dll", "vcruntime140_1.dll")

function Clear-OutputFolder([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing to clear linked output: $Path" }
        Remove-Item -LiteralPath $Path -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
}

Clear-OutputFolder $publish
New-Item -ItemType Directory -Force -Path $program, $portable | Out-Null

$visualStudio = foreach ($version in "18", "2022") {
    foreach ($programs in ${env:ProgramFiles(x86)}, $env:ProgramFiles) {
        Get-ChildItem -Path (Join-Path $programs "Microsoft Visual Studio\$version") -Directory -ErrorAction SilentlyContinue
    }
}

$native = if ([string]::IsNullOrWhiteSpace($NativeOutDir)) { Join-Path $output "native/$Configuration" } else { [IO.Path]::GetFullPath($NativeOutDir) }
if ([string]::IsNullOrWhiteSpace($NativeOutDir) -and -not $SkipNativeRebuild) {
    Write-Host "[publish] building the native programs..."
    # Never package an old file after a build that went wrong.
    foreach ($name in $nativeToolNames) { Remove-Item -LiteralPath (Join-Path $native $name) -Force -ErrorAction SilentlyContinue }
    $buildRoot = if ($env:APFSACCESS_NATIVE_BUILD_ROOT) { $env:APFSACCESS_NATIVE_BUILD_ROOT } else { Join-Path ([IO.Path]::GetTempPath()) "apfsaccess_native" }
    $generator = if (@($visualStudio)[0].FullName -match "\\18\\") { "Visual Studio 18 2026" } else { "Visual Studio 17 2022" }
    pwsh -NoProfile -File (Join-Path $repoRoot "scripts/build_native_host.ps1") -Configuration $Configuration `
        -BuildDir (Join-Path $buildRoot "publish_host_vs/$Configuration") -OutputDir $native -Generator $generator
    if ($LASTEXITCODE -ne 0) { throw "The native build failed with exit code $LASTEXITCODE." }
}
elseif (-not $SkipNativeRebuild) {
    # Files built earlier must not be older than what they are made from.
    $source = Get-ChildItem -Path (Join-Path $repoRoot "src-native") -Recurse -File -Include *.cpp, *.h |
        Where-Object FullName -NotMatch "\\tests\\" | Sort-Object LastWriteTime | Select-Object -Last 1
    $built = Get-ChildItem -Path $native -Filter *.exe | Sort-Object LastWriteTime | Select-Object -Last 1
    if (-not $built -or $built.LastWriteTime -lt $source.LastWriteTime) { throw "The native programs in $native are older than $($source.Name). Build them again." }
}
foreach ($name in $nativeToolNames) {
    $file = Join-Path $native $name
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "A native program is missing: $file" }
    Copy-Item -LiteralPath $file -Destination $program
}
$libraries = $visualStudio | ForEach-Object { Get-ChildItem -Path (Join-Path $_.FullName "VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT") -Directory -ErrorAction SilentlyContinue }
$libraries = $libraries | Sort-Object { [version]$_.Parent.Parent.Name } | Select-Object -Last 1
if ($null -eq $libraries) { throw "The Visual C++ redistributable files were not found in Visual Studio." }
foreach ($name in $runtimeLibraries) { Copy-Item -LiteralPath (Join-Path $libraries.FullName $name) -Destination $program }

$cargo = (Get-Command cargo -ErrorAction SilentlyContinue).Source
if (-not $cargo) { $cargo = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe" }
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path ([IO.Path]::GetTempPath()) "apfsaccess_rust" }
$profileFolder = if ($Configuration -eq "Debug") { "debug" } else { "release" }
function Invoke-Cargo([string]$Package) {
    $arguments = @("build", "--manifest-path", (Join-Path $repoRoot "rust/Cargo.toml"), "--locked", "--target-dir", $target, "-p", $Package)
    if ($profileFolder -eq "release") { $arguments += "--release" }
    if ($Jobs -gt 0) { $arguments += "-j", $Jobs }
    & $cargo @arguments
    if ($LASTEXITCODE -ne 0) { throw "Building $Package failed with exit code $LASTEXITCODE." }
}
$before = $env:CARGO_ENCODED_RUSTFLAGS, $env:APFSACCESS_PACKAGE
try {
    # The launcher must start on a PC where nothing is installed yet, and no program may name the
    # folders of the person who built it. The flags are separated by the character 31.
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
    $env:CARGO_ENCODED_RUSTFLAGS = "-Ctarget-feature=+crt-static", "--remap-path-prefix=$cargoHome=cargo", "--remap-path-prefix=$repoRoot=source" -join [char]31
    $env:APFSACCESS_PACKAGE = $null
    Write-Host "[publish] building the app and the command line program..."
    Invoke-Cargo "apfs-ui"
    Invoke-Cargo "apfs-cli"
    Copy-Item -LiteralPath (Join-Path $target "$profileFolder\apfs-tray.exe") -Destination (Join-Path $program "ApfsAccess.Tray.exe")
    Copy-Item -LiteralPath (Join-Path $target "$profileFolder\apfs-cli.exe") -Destination (Join-Path $program "ApfsAccess.Cli.exe")
    Copy-Item -LiteralPath (Join-Path $repoRoot "rust/crates/apfs-service/appsettings.json") -Destination $program
    & (Join-Path $PSScriptRoot "copy_package_notices.ps1") -OutputDirectory $program -RepositoryDirectory $repoRoot -Cargo $cargo

    Write-Host "[publish] packing everything into $launcherName..."
    $env:APFSACCESS_PACKAGE = $program
    Invoke-Cargo "apfs-launcher"
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS, $env:APFSACCESS_PACKAGE = $before
}
$launcher = Join-Path $portable $launcherName
Copy-Item -LiteralPath (Join-Path $target "$profileFolder\apfs-launcher.exe") -Destination $launcher

$version = [regex]::Match((Get-Content -LiteralPath (Join-Path $repoRoot "rust/Cargo.toml") -Raw), '(?m)^version = "([^"]+)"').Groups[1].Value
$bundle = Join-Path $publish "click-run"
New-Item -ItemType Directory -Force -Path $bundle | Out-Null
Copy-Item -Path (Join-Path $program "*") -Destination $bundle -Recurse
Copy-Item -Path (Join-Path $PSScriptRoot "click-run\*") -Destination $bundle
$zip = Join-Path $publish "APFSAccess-$version-$Runtime-click-run.zip"
Compress-Archive -Path (Join-Path $bundle "*") -DestinationPath $zip -CompressionLevel Optimal -Force
if ($isDefaultOutput -and -not $SkipRootLauncherCopy) { Copy-Item -LiteralPath $launcher -Destination $repoRoot -Force }

$size = { param($bytes) "{0:N1} MB" -f ($bytes / 1MB) }
$unpacked = (Get-ChildItem -LiteralPath $program -Recurse -File | Measure-Object -Property Length -Sum).Sum
Write-Host "[publish] done"
Write-Host " program : $program ($(& $size $unpacked))"
Write-Host " package : $launcher ($(& $size (Get-Item -LiteralPath $launcher).Length))"
Write-Host " zip     : $zip ($(& $size (Get-Item -LiteralPath $zip).Length))"
Write-Host " SHA-256 : $((Get-FileHash -LiteralPath $launcher -Algorithm SHA256).Hash.ToLowerInvariant())"
