# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_sys_06_robocopy_mirror
# Category  : sys_admin_maintenance
# Split     : test (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Windows\System32\taskeng.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
robocopy.exe "D:\Share\Finance" "\\nas02\backup\Finance_{p}" /MIR /R:1 /W:5 /NP
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_sys_06_robocopy_mirror Category=sys_admin_maintenance"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
