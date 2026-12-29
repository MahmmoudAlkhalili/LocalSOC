# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_diag_03_bitsadmin_driver_pkg
# Category  : transfer_archive_diagnostics
# Split     : test (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Program Files\Dell\CommandUpdate\dcu-cli.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
bitsadmin.exe /transfer DellDriver_{p} /download /priority normal https://downloads.dell.com/FOLDER11/Chipset_Driver.exe C:\ProgramData\Dell\Drivers\Chipset_Driver.exe
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_diag_03_bitsadmin_driver_pkg Category=transfer_archive_diagnostics"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
