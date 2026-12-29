# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_sys_04_wmic_shadow_rotate
# Category  : sys_admin_maintenance
# Split     : test (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
wmic.exe shadowcopy delete /nointeractive
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_sys_04_wmic_shadow_rotate Category=sys_admin_maintenance"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
