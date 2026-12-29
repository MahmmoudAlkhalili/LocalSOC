# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_dev_06_git_pull
# Category  : user_developer_workflows
# Split     : test (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Program Files\Microsoft VS Code\Code.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
git.exe pull --ff-only origin main
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_dev_06_git_pull Category=user_developer_workflows"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
