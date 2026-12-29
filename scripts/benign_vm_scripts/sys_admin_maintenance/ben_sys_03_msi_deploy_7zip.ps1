# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_sys_03_msi_deploy_7zip
# Category  : sys_admin_maintenance
# Split     : test (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Windows\CCM\CcmExec.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
msiexec.exe /i "\\fs01.corp.local\deploy\7z2408-x64.msi" /qn /norestart /l*v C:\Windows\Temp\7zip_{p}.log
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_sys_03_msi_deploy_7zip Category=sys_admin_maintenance"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
