# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_sys_01_vss_prune_backup
# Category  : sys_admin_maintenance
# Split     : dev (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Program Files\Veeam\Endpoint Backup\Veeam.EndPoint.Service.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
vssadmin.exe delete shadows /for=D: /oldest /quiet
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_sys_01_vss_prune_backup Category=sys_admin_maintenance"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
