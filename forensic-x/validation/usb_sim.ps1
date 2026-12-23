# FORENSIC-X pendrive rehearsal on a VIRTUAL USB-style disk. Run as Administrator.
# 1. creates a 128 MiB virtual disk (VHD) in validation\test_images\usb, FAT32 like a typical pendrive,
#    copies photos/documents onto it and deletes two of them (the way a suspect would)
# 2. runs validation\usb_sim.py: write blocker -> write attempt -> image -> verify -> analyse -> recover
# 3. detaches the disk and compares the image with the disk's own bytes
# Only the VHD file it creates is touched. Log: validation\results\usb_sim.log
param([string]$Py = "$env:USERPROFILE\.venvs\tracesure\Scripts\python.exe")
$ErrorActionPreference = "Stop"
$fx = Split-Path $PSScriptRoot -Parent
Set-Location $fx
$log = Join-Path $PSScriptRoot "results\usb_sim.log"
New-Item -ItemType Directory -Force (Split-Path $log) | Out-Null
Start-Transcript -Path $log -Force | Out-Null
try {
    $work = Join-Path $PSScriptRoot "test_images\usb"
    New-Item -ItemType Directory -Force $work | Out-Null
    $vhd = Join-Path $work "pendrive.vhd"
    if (Test-Path $vhd) { Dismount-DiskImage -ImagePath $vhd -ErrorAction SilentlyContinue | Out-Null; Remove-Item -Force $vhd }
    $dp = Join-Path $work "dp.txt"
    "create vdisk file=`"$vhd`" maximum=128 type=fixed" | Set-Content -Encoding ascii $dp
    diskpart /s $dp | Out-Null
    Mount-DiskImage -ImagePath $vhd | Out-Null
    $disk = Get-DiskImage -ImagePath $vhd | Get-Disk
    Initialize-Disk -Number $disk.Number -PartitionStyle MBR
    $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
    $part | Format-Volume -FileSystem FAT32 -NewFileSystemLabel "PENDRIVE" -Confirm:$false | Out-Null
    $L = (Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber).DriveLetter
    Write-Host "Virtual pendrive: disk $($disk.Number), drive ${L}:"
    $payload = Join-Path $work "payload"
    if (Test-Path $payload) { Remove-Item -Recurse -Force $payload }
    & $Py -c "import sys; from pathlib import Path; from validation.builders import write_payload; write_payload(Path(sys.argv[1]), seed=91)" $payload
    New-Item -ItemType Directory -Force "${L}:\Documents", "${L}:\Photos" | Out-Null
    $i = 0
    foreach ($f in Get-ChildItem $payload -File) {
        $dst = if ($f.Extension -in ".jpg", ".png") { "${L}:\Photos" } else { "${L}:\Documents" }
        Copy-Item $f.FullName $dst
        $i++
    }
    Copy-Item (Get-ChildItem $payload -File | Where-Object Extension -eq ".pdf" | Select-Object -First 1).FullName "${L}:\Documents\report_final.pdf"
    $del = @(Get-ChildItem "${L}:\Photos" -File | Select-Object -First 1) + @(Get-ChildItem "${L}:\Documents" -File | Where-Object Name -ne "report_final.pdf" | Select-Object -First 1)
    foreach ($d in $del) { Write-Host "Deleting $($d.Name) (as a suspect would)"; Remove-Item -Force $d.FullName }
    Write-VolumeCache -DriveLetter $L
    Write-Host "Copied $i files, deleted $($del.Count). Starting the FORENSIC-X pendrive workflow..."
    & $Py -m validation.usb_sim acquire $disk.Number $L
    Dismount-DiskImage -ImagePath $vhd | Out-Null
    & $Py -m validation.usb_sim compare $vhd
} catch {
    Write-Host "ERROR: $_"
    if ($vhd) { Dismount-DiskImage -ImagePath $vhd -ErrorAction SilentlyContinue | Out-Null }
} finally {
    Stop-Transcript | Out-Null
}
