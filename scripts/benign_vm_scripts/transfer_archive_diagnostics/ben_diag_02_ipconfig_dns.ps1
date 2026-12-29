# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_diag_02_ipconfig_dns
# Category  : transfer_archive_diagnostics
# Split     : dev (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Windows\System32\cmd.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
ipconfig.exe /displaydns
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_diag_02_ipconfig_dns Category=transfer_archive_diagnostics"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
