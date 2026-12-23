# FORENSIC-X validation: controlled test DEVICES made by Windows itself.  Run as Administrator.
#
# For each of NTFS, exFAT and FAT32 this script:
#   1. creates a 256 MiB fixed VHD inside validation\test_images\windows (nothing else is touched)
#   2. attaches it, makes an MBR partition, formats it with Windows' own formatter,
#      copies synthetic files onto it, deletes three of them, flushes and detaches
#   3. re-attaches it READ-ONLY (a software write block) and images it through FORENSIC-X's normal
#      code path as a real Windows disk (\\.\PhysicalDriveN) and as a volume (\\.\X:)
#   4. compares the images with the VHD file's own bytes, then detaches
# These are VIRTUAL disks: they exercise the Windows disk stack, not a USB bridge or a hardware write blocker.
param([string]$Py = "$env:USERPROFILE\.venvs\tracesure\Scripts\python.exe")
$ErrorActionPreference = "Stop"
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this script as Administrator." }
$fx = Split-Path $PSScriptRoot -Parent
Set-Location $fx
$work = Join-Path $PSScriptRoot "test_images\windows"
New-Item -ItemType Directory -Force $work | Out-Null
$payload = Join-Path $work "payload"
if (Test-Path $payload) { Remove-Item -Recurse -Force $payload }
& $Py -c "import json,sys; from pathlib import Path; from validation.builders import write_payload; print(json.dumps(write_payload(Path(sys.argv[1]), seed=70)))" $payload | Set-Content -Encoding utf8 (Join-Path $work "payload.json")
$meta = Get-Content (Join-Path $work "payload.json") -Raw | ConvertFrom-Json
$truth = @{}

foreach ($fs in @("NTFS", "exFAT", "FAT32")) {
    $vhd = Join-Path $work "$($fs.ToLower()).vhd"
    if (Test-Path $vhd) { Dismount-DiskImage -ImagePath $vhd -ErrorAction SilentlyContinue | Out-Null; Remove-Item -Force $vhd }
    Write-Host "== $fs : creating $vhd"
    $dp = Join-Path $work "dp.txt"
    "create vdisk file=`"$vhd`" maximum=256 type=fixed" | Set-Content -Encoding ascii $dp
    diskpart /s $dp | Out-Null
    Mount-DiskImage -ImagePath $vhd | Out-Null
    $disk = Get-DiskImage -ImagePath $vhd | Get-Disk
    Initialize-Disk -Number $disk.Number -PartitionStyle MBR
    $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
    $fmt = @{ FileSystem = $fs; NewFileSystemLabel = "FX_$fs"; Confirm = $false }
    if ($fs -eq "FAT32") { $fmt.AllocationUnitSize = 2048 }
    $part | Format-Volume @fmt | Out-Null
    $part = Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber
    $L = $part.DriveLetter
    Copy-Item -Recurse -Force (Join-Path $payload "*") "$($L):\"
    foreach ($d in $meta.deleted) { Remove-Item -Force "$($L):\$d" }
    Write-VolumeCache -DriveLetter $L
    $truth[$fs] = @{ vhd = $vhd; partition_offset = [int64]$part.Offset; partition_size = [int64]$part.Size; deleted = $meta.deleted; files = $meta.files }
    Dismount-DiskImage -ImagePath $vhd | Out-Null
}
$truth | ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 (Join-Path $work "windows_truth.json")

foreach ($fs in @("NTFS", "exFAT", "FAT32")) {
    $vhd = $truth[$fs].vhd
    Write-Host "== $fs : attaching READ-ONLY and imaging through FORENSIC-X"
    Mount-DiskImage -ImagePath $vhd -Access ReadOnly | Out-Null
    Start-Sleep -Seconds 2
    $disk = Get-DiskImage -ImagePath $vhd | Get-Disk
    $L = (Get-Partition -DiskNumber $disk.Number | Where-Object DriveLetter | Select-Object -First 1).DriveLetter
    & $Py -m validation.device_tests --fs $fs --disk $disk.Number --letter "$L" --vhd $vhd
    Dismount-DiskImage -ImagePath $vhd | Out-Null
}
& $Py -m validation.device_tests --finish
Write-Host "Done. Results: validation\results\device_results.json"
