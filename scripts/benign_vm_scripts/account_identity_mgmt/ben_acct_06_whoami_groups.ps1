# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_acct_06_whoami_groups
# Category  : account_identity_mgmt
# Split     : test (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Windows\System32\cmd.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
whoami.exe /groups /fo csv
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_acct_06_whoami_groups Category=account_identity_mgmt"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
