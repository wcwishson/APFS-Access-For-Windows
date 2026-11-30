$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$outputDir = Join-Path $repoRoot "assets\icons"
$sourcesDir = Join-Path $outputDir "sources"
New-Item -ItemType Directory -Force -Path $outputDir | Out-Null

$appMasterPath = Join-Path $sourcesDir "app_master.png"
if (-not (Test-Path -LiteralPath $appMasterPath)) {
    throw "Required master icon artwork is missing: $appMasterPath"
}

$script:AppMaster = New-Object System.Drawing.Bitmap($appMasterPath)

function Draw-TrayIconBitmap {
    param(
        [int]$Size,
        [string]$State # app | idle | rw | ro | error
    )

    $bmp = New-Object System.Drawing.Bitmap($Size, $Size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    [float]$s = $Size
    $isSmall = $Size -le 24
    [float]$shift = if ($State -in @("app", "idle")) { 0.0 } elseif ($isSmall) { -$s * 0.05 } else { -$s * 0.04 }
    [float]$scale = if ($State -in @("app", "idle")) { 1.0 } else { 0.94 }
    [float]$destSize = $s * $scale
    [float]$origin = (($s - $destSize) / 2.0) + $shift
    if ($origin -lt 0.0) { $origin = 0.0 }

    $g.DrawImage(
        $script:AppMaster,
        (New-Object System.Drawing.RectangleF($origin, $origin, $destSize, $destSize)),
        (New-Object System.Drawing.RectangleF(0.0, 0.0, [float]$script:AppMaster.Width, [float]$script:AppMaster.Height)),
        [System.Drawing.GraphicsUnit]::Pixel
    )

    if ($State -in @("rw", "ro", "error")) {
        [float]$badgeFactor = if ($Size -le 16) { 0.48 } elseif ($isSmall) { 0.44 } else { 0.39 }
        [float]$badgeD = $s * $badgeFactor
        [float]$bMargin = $s * 0.025
        [float]$bX = $s - $badgeD - $bMargin
        [float]$bY = $s - $badgeD - $bMargin

        [float]$haloPad = [Math]::Max(1.2, $s * 0.045)
        $haloBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(245, 11, 16, 28))
        $g.FillEllipse($haloBrush, [float]($bX - $haloPad), [float]($bY - $haloPad), [float]($badgeD + 2.0 * $haloPad), [float]($badgeD + 2.0 * $haloPad))
        $haloBrush.Dispose()

        $badgeColor = switch ($State) {
            "rw"    { [System.Drawing.Color]::FromArgb(255, 16, 185, 129) } # Emerald green
            "ro"    { [System.Drawing.Color]::FromArgb(255, 245, 158, 11) } # Warm amber
            "error" { [System.Drawing.Color]::FromArgb(255, 239, 68, 68) }  # Vivid crimson
        }
        $badgeBrush = New-Object System.Drawing.SolidBrush($badgeColor)
        $g.FillEllipse($badgeBrush, $bX, $bY, $badgeD, $badgeD)
        $badgeBrush.Dispose()

        if ($Size -ge 20) {
            [float]$glyphStroke = [Math]::Max(1.4, $badgeD * 0.19)
            if ($State -eq "rw") {
                $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, $glyphStroke)
                $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
                $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
                $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
                [System.Drawing.PointF[]]$pts = @(
                    (New-Object System.Drawing.PointF([float]($bX + $badgeD * 0.26), [float]($bY + $badgeD * 0.54))),
                    (New-Object System.Drawing.PointF([float]($bX + $badgeD * 0.44), [float]($bY + $badgeD * 0.72))),
                    (New-Object System.Drawing.PointF([float]($bX + $badgeD * 0.75), [float]($bY + $badgeD * 0.32)))
                )
                $g.DrawLines($pen, $pts)
                $pen.Dispose()
            }
            elseif ($State -eq "ro") {
                $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 24, 24, 27), $glyphStroke)
                $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
                $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
                [float]$yBar = $bY + ($badgeD * 0.50)
                $g.DrawLine($pen, [float]($bX + $badgeD * 0.28), $yBar, [float]($bX + $badgeD * 0.72), $yBar)
                $pen.Dispose()
            }
            elseif ($State -eq "error") {
                $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, $glyphStroke)
                $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
                [float]$cxB = $bX + ($badgeD * 0.5)
                $g.DrawLine($pen, $cxB, [float]($bY + $badgeD * 0.24), $cxB, [float]($bY + $badgeD * 0.54))
                [float]$dotR = [Math]::Max(0.9, $glyphStroke * 0.55)
                $dotBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
                $g.FillEllipse($dotBrush, [float]($cxB - $dotR), [float]($bY + $badgeD * 0.73 - $dotR), [float]($dotR * 2.0), [float]($dotR * 2.0))
                $pen.Dispose()
                $dotBrush.Dispose()
            }
        }
    }

    $g.Dispose()
    return $bmp
}

function Save-MultiSizeIcon {
    param(
        [string]$Path,
        [string]$State
    )

    $sizes = @(16, 20, 24, 32, 40, 48, 64, 128, 256)
    $pngChunks = @()
    foreach ($sz in $sizes) {
        $bmp = Draw-TrayIconBitmap -Size $sz -State $State
        $ms = New-Object System.IO.MemoryStream
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
        $pngChunks += [PSCustomObject]@{
            Size  = $sz
            Bytes = $ms.ToArray()
        }
        $ms.Dispose()
    }

    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
    $bw = New-Object System.IO.BinaryWriter($fs)

    $bw.Write([uint16]0)
    $bw.Write([uint16]1)
    $bw.Write([uint16]$pngChunks.Count)

    $offset = 6 + (16 * $pngChunks.Count)
    foreach ($chunk in $pngChunks) {
        $dimByte = if ($chunk.Size -ge 256) { [byte]0 } else { [byte]$chunk.Size }
        $bw.Write($dimByte)
        $bw.Write($dimByte)
        $bw.Write([byte]0)
        $bw.Write([byte]0)
        $bw.Write([uint16]1)
        $bw.Write([uint16]32)
        $bw.Write([uint32]$chunk.Bytes.Length)
        $bw.Write([uint32]$offset)
        $offset += $chunk.Bytes.Length
    }

    foreach ($chunk in $pngChunks) {
        $bw.Write($chunk.Bytes)
    }

    $bw.Flush()
    $bw.Dispose()
    $fs.Dispose()
}

try {
    $states = @(
        @{ File = "app.ico";             State = "app" },
        @{ File = "tray_idle.ico";       State = "idle" },
        @{ File = "tray_mounted_rw.ico"; State = "rw" },
        @{ File = "tray_mounted_ro.ico"; State = "ro" },
        @{ File = "tray_error.ico";      State = "error" }
    )

    foreach ($spec in $states) {
        $targetPath = Join-Path $outputDir $spec.File
        Save-MultiSizeIcon -Path $targetPath -State $spec.State
        Write-Output "Generated $targetPath"
    }
}
finally {
    if ($null -ne $script:AppMaster) {
        $script:AppMaster.Dispose()
    }
}
