# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)
# Family ID : ben_auto_01_ps_encoded_inventory
# Category  : it_automation_scripting
# Split     : dev (keep all 3 operational profiles in the SAME split)
# Sysmon EID: 1 | Parent: C:\Windows\CCM\CcmExec.exe
param(
    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]
    [string]$Profile = 'p1_std_biz'
)
$ErrorActionPreference = 'Continue'
$cmd = @'
powershell.exe -NoProfile -NonInteractive -EncodedCommand RwBlAHQALQBDAGkAbQBJAG4AcwB0AGEAbgBjAGUAIABXAGkAbgAzADIAXwBPAHAAZQByAGEAdABpAG4AZwBTAHkAcwB0AGUAbQAgAHwAIABTAGUAbABlAGMAdAAtAE8AYgBqAGUAYwB0ACAAQwBhAHAAdABpAG8AbgAsAFYAZQByAHMAaQBvAG4ALABMAGEAcwB0AEIAbwBvAHQAVQBwAFQAaQBtAGUA
'@ -replace '\{p\}', $Profile
Write-Host "[LocalSOC Benign][$Profile] Family=ben_auto_01_ps_encoded_inventory Category=it_automation_scripting"
Write-Host "Planned command: $cmd"
# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.
