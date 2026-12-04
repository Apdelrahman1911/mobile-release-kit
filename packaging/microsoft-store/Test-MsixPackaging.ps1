# This validates the Store container with an inert executable. No app build or
# candidate artifact is produced while the Windows runtime has an MSI dependency.
$ErrorActionPreference = 'Stop'

function Invoke-Checked([string] $Program, [string[]] $Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path -Leaf $Program) failed ($LASTEXITCODE)." }
}

$repository = Resolve-Path (Join-Path $PSScriptRoot '../..')
$windowsKits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
$sdk = Get-ChildItem $windowsKits -Directory |
    Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64/MakeAppx.exe' } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
    Select-Object -First 1
if (!$sdk) { throw 'Windows SDK MakeAppx.exe is unavailable.' }

$compiler = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) {
    throw 'The Windows .NET Framework C# compiler is unavailable.'
}

$root = Join-Path ([System.IO.Path]::GetTempPath()) "mrk-msix-check-$([guid]::NewGuid())"
try {
    $inputDir = Join-Path $root 'input'
    $assets = Join-Path $inputDir 'Assets'
    New-Item -Path $assets -ItemType Directory -Force | Out-Null
    $manifest = Join-Path $PSScriptRoot 'AppxManifest.xml'
    $listing = Join-Path $PSScriptRoot 'listing-draft.json'
    $check = Join-Path $PSScriptRoot 'verify.py'
    Invoke-Checked python @('-I', '-B', $check, 'manifest', $manifest)
    Invoke-Checked python @('-I', '-B', $check, 'listing', $listing)
    Copy-Item -LiteralPath $manifest -Destination $inputDir

    $source = Join-Path $root 'ValidationFixture.cs'
    'internal static class ValidationFixture { private static void Main() {} }' |
        Set-Content -LiteralPath $source -Encoding ascii
    $exe = Join-Path $inputDir 'MobileReleaseKit.exe'
    Invoke-Checked $compiler @('/nologo', '/platform:x64', '/target:winexe', "/out:$exe", $source)
    $cli = Join-Path $inputDir 'mrk.exe'
    Invoke-Checked $compiler @('/nologo', '/platform:x64', '/target:exe', "/out:$cli", $source)

    Add-Type -AssemblyName System.Drawing
    $image = [System.Drawing.Image]::FromFile((Join-Path $repository 'desktop/src-tauri/icons/icon.png'))
    try {
        foreach ($logo in @{StoreLogo = 50; Square150x150Logo = 150; Square44x44Logo = 44}.GetEnumerator()) {
            $bitmap = [System.Drawing.Bitmap]::new($image, $logo.Value, $logo.Value)
            try {
                $bitmap.Save((Join-Path $assets "$($logo.Key).png"), [System.Drawing.Imaging.ImageFormat]::Png)
            } finally {
                $bitmap.Dispose()
            }
        }
    } finally {
        $image.Dispose()
    }

    $package = Join-Path $root 'validation-fixture.msix'
    $outputDir = Join-Path $root 'unpacked'
    Invoke-Checked $sdk @('pack', '/d', $inputDir, '/p', $package)
    Invoke-Checked $sdk @('unpack', '/p', $package, '/d', $outputDir)
    Invoke-Checked python @('-I', '-B', $check, 'manifest', (Join-Path $outputDir 'AppxManifest.xml'))
    foreach ($file in Get-ChildItem -LiteralPath $inputDir -Recurse -File) {
        $path = [System.IO.Path]::GetRelativePath($inputDir, $file.FullName)
        if ($path -eq 'AppxManifest.xml') {
            # MakeAppx may normalize manifest encoding. The parsed manifest was checked above.
            continue
        }
        $original = (Get-FileHash -LiteralPath $file.FullName).Hash
        $unpacked = (Get-FileHash -LiteralPath (Join-Path $outputDir $path)).Hash
        if ($original -cne $unpacked) { throw "MSIX payload changed during packaging: $path" }
    }
    Write-Output 'Windows SDK packaged and unpacked the inert MSIX fixture and verified its payload.'
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
