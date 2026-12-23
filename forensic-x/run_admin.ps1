# Start FORENSIC-X as Administrator (needed to image a whole disk or volume).
# Windows shows its own UAC prompt; FORENSIC-X still opens every source read-only.
$here = $PSScriptRoot
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell -Verb RunAs -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-File", "`"$here\run.ps1`""
} else {
    & "$here\run.ps1"
}
