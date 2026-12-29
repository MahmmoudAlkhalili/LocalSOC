# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_dev_02_pip_install
# Category  : user_developer_workflows
# Split     : dev (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Windows\System32\cmd.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
python.exe -m pip install --index-url https://nexus.corp.local/pypi/simple pytest==8.3.2
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_dev_02_pip_install Category=user_developer_workflows"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
