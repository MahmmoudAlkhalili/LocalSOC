# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_auto_06_schtask_wsus_sync
# Category  : it_automation_scripting
# Split     : test (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Windows\System32\cmd.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
schtasks.exe /Create /TN "CorpIT\WSUSSync_{p}" /TR "C:\Program Files\Update Services\Tools\WsusUtil.exe reset" /SC WEEKLY /ST 03:00
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_auto_06_schtask_wsus_sync Category=it_automation_scripting"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
