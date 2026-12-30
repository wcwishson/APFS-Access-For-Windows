# Puts the licenses of everything in the package into it.
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$RepositoryDirectory = (Split-Path $PSScriptRoot),
    [string]$Cargo = 'cargo'
)
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath($RepositoryDirectory)
$output = (Get-Item -LiteralPath $OutputDirectory).FullName
if ($output -eq $repo) { throw 'A separate package output directory is required.' }

foreach ($relative in 'THIRD_PARTY_NOTICES.md', 'third_party/utf8proc/LICENSE.md', 'third_party/lzfse/LICENSE',
    'third_party/zlib/LICENSE', 'third_party/lzbitmap/LZBITMAP-LICENSE.txt') {
    $destination = Join-Path $output $relative
    New-Item -ItemType Directory -Path (Split-Path $destination) -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $repo $relative) -Destination $destination -Force
}

# The Rust packages that are part of the programs, found from our own packages.
$metadata = & $Cargo metadata --manifest-path (Join-Path $repo 'rust/Cargo.toml') --locked --offline --format-version 1 `
    --filter-platform x86_64-pc-windows-msvc | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed.' }
$nodes = @{}; foreach ($node in $metadata.resolve.nodes) { $nodes[$node.id] = $node }
$used = [Collections.Generic.HashSet[string]]::new()
$open = [Collections.Generic.Queue[string]]::new([string[]]$metadata.workspace_members)
while ($open.Count) {
    $id = $open.Dequeue()
    if (!$used.Add($id)) { continue }
    foreach ($dependency in $nodes[$id].deps) {
        if ($dependency.dep_kinds | Where-Object { $null -eq $_.kind }) { $open.Enqueue($dependency.pkg) }
    }
}
$texts = [ordered]@{}
foreach ($package in $metadata.packages | Where-Object { $_.source -and $used.Contains($_.id) } | Sort-Object name, version) {
    $name = "$($package.name) $($package.version) ($($package.license))"
    $files = @(Get-ChildItem -LiteralPath (Split-Path $package.manifest_path) -File | Where-Object { $_.Name -match '^(LICEN[CS]E|COPYING|NOTICE|UNLICENSE)' })
    if (!$files.Count -and !$package.license) { throw "No license was found for the Rust package $name." }
    $text = if ($files.Count) { ($files | ForEach-Object { (Get-Content -LiteralPath $_.FullName -Raw).Trim() }) -join "`n`n" } else { 'The license named above applies; the package contains no text of it.' }
    if (!$texts.Contains($text)) { $texts[$text] = [Collections.Generic.List[string]]::new() }
    $texts[$text].Add($name)
}
$parts = foreach ($entry in $texts.GetEnumerator()) { ($entry.Value -join "`n") + "`n`n" + $entry.Key }
New-Item -ItemType Directory -Path (Join-Path $output 'licenses') -Force | Out-Null
$rule = "`n`n" + ('-' * 80) + "`n`n"
[IO.File]::WriteAllText((Join-Path $output 'licenses/rust-packages.txt'), "Rust packages in APFS Access and their licenses`n`n" + ($parts -join $rule) + "`n")
Write-Output "Package notices copied: $output"
