# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_auto_02_schtask_nightly_backup
# Category  : it_automation_scripting
# Split     : dev (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Windows\System32\cmd.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
schtasks.exe /Create /TN "CorpIT\NightlyBackup_{p}" /TR "C:\Program Files\IT-Ops\backup.exe" /SC DAILY /ST 02:30 /RU SYSTEM
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_auto_02_schtask_nightly_backup Category=it_automation_scripting"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
