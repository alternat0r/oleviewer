# Generates the application icon and the tree-view node icons (PNG-in-ICO, multi-size).
#   powershell -ExecutionPolicy Bypass -File tools\mkicons.ps1 [resDir]
param([string]$ResDir = (Join-Path $PSScriptRoot '..\res'))
Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'Stop'

function C($a, $r, $g, $b) { [System.Drawing.Color]::FromArgb($a, $r, $g, $b) }
function B($c) { New-Object System.Drawing.SolidBrush $c }
function P($c, $w) { $p = New-Object System.Drawing.Pen $c, $w; $p.LineJoin = 'Round'; $p.StartCap = 'Round'; $p.EndCap = 'Round'; $p }
function Pt($x, $y) { New-Object System.Drawing.PointF ([float]$x), ([float]$y) }

# --- shape helpers (coordinates on a 16x16 grid, scaled by $f) ---
function Page($g, $f, $fill, $edge) {
    $pts = @((Pt (2.5*$f) (0.5*$f)), (Pt (10*$f) (0.5*$f)), (Pt (13.5*$f) (4*$f)), (Pt (13.5*$f) (15.5*$f)), (Pt (2.5*$f) (15.5*$f)))
    $g.FillPolygon((B $fill), $pts)
    $g.DrawPolygon((P $edge ([Math]::Max(1, $f))), $pts)
    $g.FillPolygon((B (C 255 220 225 235)), @((Pt (10*$f) (0.5*$f)), (Pt (13.5*$f) (4*$f)), (Pt (10*$f) (4*$f))))
}
function Folder($g, $f, $back, $front) {
    $g.FillPolygon((B $back), @((Pt (0.5*$f) (2.5*$f)), (Pt (6*$f) (2.5*$f)), (Pt (7.5*$f) (4*$f)), (Pt (15.5*$f) (4*$f)), (Pt (15.5*$f) (14*$f)), (Pt (0.5*$f) (14*$f))))
    $g.FillPolygon((B $front), @((Pt (0.5*$f) (6*$f)), (Pt (15.5*$f) (6*$f)), (Pt (15.5*$f) (14*$f)), (Pt (0.5*$f) (14*$f))))
}
function Diamond($g, $cx, $cy, $r, $fill) {
    $g.FillPolygon((B $fill), @((Pt $cx ($cy-$r)), (Pt ($cx+$r) $cy), (Pt $cx ($cy+$r)), (Pt ($cx-$r) $cy)))
}

$draw = @{
    'app' = {
        param($g, $f)
        $g.FillPolygon((B (C 255 30 90 170)), @((Pt (2*$f) (1*$f)), (Pt (10*$f) (1*$f)), (Pt (14*$f) (5*$f)), (Pt (14*$f) (15*$f)), (Pt (2*$f) (15*$f))))
        $g.FillPolygon((B (C 255 140 180 230)), @((Pt (10*$f) (1*$f)), (Pt (14*$f) (5*$f)), (Pt (10*$f) (5*$f))))
        $wb = B (C 230 255 255 255)
        if ($f -ge 1.5) { $g.FillRectangle($wb, 4*$f, 4*$f, 5*$f, 1*$f) }
        $g.FillRectangle($wb, 4*$f, 7*$f, 8*$f, 1*$f)
        Diamond $g (9.5*$f) (11.5*$f) (3.3*$f) (C 255 245 150 30)
    }
    'storage' = { param($g, $f) Folder $g $f (C 255 214 160 40) (C 255 245 196 75) }
    'zipfolder' = {
        param($g, $f)
        Folder $g $f (C 255 70 120 190) (C 255 120 170 230)
        $g.FillRectangle((B (C 255 255 255 255)), 7*$f, 6*$f, 2*$f, 8*$f)
        for ($y = 6.5; $y -lt 14; $y += 2) { $g.FillRectangle((B (C 255 90 90 90)), 7.5*$f, $y*$f, 1*$f, 1*$f) }
    }
    'stream' = {
        param($g, $f)
        Page $g $f (C 255 250 250 250) (C 255 120 125 135)
        $lp = P (C 255 150 155 165) ([Math]::Max(1, $f * 0.9))
        foreach ($y in 6, 8.5, 11, 13.5) { $g.DrawLine($lp, 4.5*$f, $y*$f, ($(if ($y -eq 13.5) { 8.5 } else { 11.5 }))*$f, $y*$f) }
    }
    'part' = {
        param($g, $f)
        Page $g $f (C 255 250 250 250) (C 255 120 125 135)
        $pp = P (C 255 40 150 80) ([Math]::Max(1.2, $f * 1.3))
        $g.DrawLines($pp, @((Pt (6.5*$f) (7*$f)), (Pt (4.5*$f) (10*$f)), (Pt (6.5*$f) (13*$f))))
        $g.DrawLines($pp, @((Pt (9.5*$f) (7*$f)), (Pt (11.5*$f) (10*$f)), (Pt (9.5*$f) (13*$f))))
    }
    'nested' = {
        param($g, $f)
        Page $g $f (C 255 250 250 250) (C 255 120 125 135)
        $lp = P (C 255 150 155 165) ([Math]::Max(1, $f * 0.9))
        $g.DrawLine($lp, 4.5*$f, 6*$f, 11.5*$f, 6*$f)
        Diamond $g (10*$f) (11.5*$f) (4*$f) (C 255 30 90 170)
        Diamond $g (10*$f) (11.5*$f) (2*$f) (C 255 245 150 30)
    }
    'payload' = {
        param($g, $f)
        # isometric package box
        $g.FillPolygon((B (C 255 250 180 70)), @((Pt (8*$f) (1*$f)), (Pt (15*$f) (4.5*$f)), (Pt (8*$f) (8*$f)), (Pt (1*$f) (4.5*$f))))
        $g.FillPolygon((B (C 255 225 130 20)), @((Pt (1*$f) (4.5*$f)), (Pt (8*$f) (8*$f)), (Pt (8*$f) (15.5*$f)), (Pt (1*$f) (12*$f))))
        $g.FillPolygon((B (C 255 190 100 10)), @((Pt (15*$f) (4.5*$f)), (Pt (8*$f) (8*$f)), (Pt (8*$f) (15.5*$f)), (Pt (15*$f) (12*$f))))
        $g.DrawLine((P (C 200 255 240 200) ([Math]::Max(1, $f))), 4.5*$f, 2.75*$f, 11.5*$f, 6.25*$f)
    }
    'vba' = {
        param($g, $f)
        $cx = 8 * $f; $cy = 8 * $f
        $red = B (C 255 205 45 50)
        $st = $g.Save()
        $g.TranslateTransform($cx, $cy)
        for ($i = 0; $i -lt 8; $i++) { $g.FillRectangle($red, -1.6*$f, -7.5*$f, 3.2*$f, 4*$f); $g.RotateTransform(45) }
        $g.Restore($st)
        $g.FillEllipse($red, $cx - 5.3*$f, $cy - 5.3*$f, 10.6*$f, 10.6*$f)
        $g.FillEllipse((B (C 255 255 255 255)), $cx - 2.3*$f, $cy - 2.3*$f, 4.6*$f, 4.6*$f)
    }
    'object' = {
        param($g, $f)
        $g.FillRectangle((B (C 255 95 105 125)), 1.5*$f, 1.5*$f, 13*$f, 13*$f)
        Diamond $g (8*$f) (8*$f) (4.5*$f) (C 255 245 150 30)
    }
}

function Save-Ico($name, $sizes) {
    $pngs = @()
    foreach ($s in $sizes) {
        $bmp = New-Object System.Drawing.Bitmap $s, $s
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'
        $g.Clear([System.Drawing.Color]::Transparent)
        & $draw[$name] $g ($s / 16.0)
        $g.Dispose()
        $ms = New-Object System.IO.MemoryStream
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
        $pngs += , ($ms.ToArray())
    }
    $out = Join-Path $ResDir ($(if ($name -eq 'app') { 'app.ico' } else { "node_$name.ico" }))
    $fs = [System.IO.File]::Create($out); $bw = New-Object System.IO.BinaryWriter $fs
    $bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]$sizes.Count)
    $off = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $s = $sizes[$i]
        $bw.Write([byte]($s % 256)); $bw.Write([byte]($s % 256)); $bw.Write([UInt16]0)
        $bw.Write([UInt16]1); $bw.Write([UInt16]32); $bw.Write([UInt32]$pngs[$i].Length); $bw.Write([UInt32]$off)
        $off += $pngs[$i].Length
    }
    foreach ($p in $pngs) { $bw.Write($p) }
    $bw.Close()
    "{0,-24} {1,6} bytes" -f (Split-Path $out -Leaf), (Get-Item $out).Length
}

New-Item -ItemType Directory -Force $ResDir | Out-Null
Save-Ico 'app' @(16, 20, 24, 32, 48, 64)
foreach ($n in 'storage', 'zipfolder', 'stream', 'part', 'nested', 'payload', 'vba', 'object') { Save-Ico $n @(16, 20, 24, 32) }
