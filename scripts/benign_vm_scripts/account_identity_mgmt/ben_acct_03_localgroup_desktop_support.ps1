# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_acct_03_localgroup_desktop_support
# Category  : account_identity_mgmt
# Split     : test (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Windows\System32\cmd.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
net.exe localgroup Administrators CORP\desktop-support /add
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_acct_03_localgroup_desktop_support Category=account_identity_mgmt"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
