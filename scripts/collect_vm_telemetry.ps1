# Collect real Windows Sysmon (and Security fallback) telemetry inside an isolated VM
# Exports BOTH raw .evtx AND normalized JSONL tagged for import_vm_evtx_to_committee.py.
param(
    [Parameter(Mandatory=$true)][string]$ScenarioGroup,
    [Parameter(Mandatory=$true)][ValidateSet("dev","test","atomic_original")][string]$Split,
    [Parameter(Mandatory=$true)][bool]$IsAttack,
    [string]$TechniqueId = "",
    [string]$Category = "vm_capture",
    [string]$ProfileId = "p1_std_biz",
    [int]$WindowMinutes = 5,
    [string]$OutDir = "C:\LocalSOC_Captures"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$base = "${ScenarioGroup}_${ProfileId}_${stamp}"
$start = (Get-Date).AddMinutes(-$WindowMinutes)

$sysmonLog = "Microsoft-Windows-Sysmon/Operational"
$hasSysmon = $null -ne (Get-WinEvent -ListLog $sysmonLog -ErrorAction SilentlyContinue)
$logName = if ($hasSysmon) { $sysmonLog } else { "Security" }

Write-Host "[LocalSOC Collector] Log=$logName | Since=$start | Scenario=$ScenarioGroup | Split=$Split"
$evtxPath = Join-Path $OutDir "$base.evtx"
wevtutil.exe epl $logName $evtxPath "/q:*[System[TimeCreated[timediff(@SystemTime) <= $($WindowMinutes * 60000)]]]"

$events = Get-WinEvent -FilterHashtable @{LogName=$logName; StartTime=$start} -ErrorAction SilentlyContinue
$jsonlPath = Join-Path $OutDir "$base.jsonl"
$idx = 1001
$lines = foreach ($ev in $events) {
    $xml = [xml]$ev.ToXml()
    $row = [ordered]@{
        CaseEventId = $idx
        EventID = [int]$ev.Id
        UtcTime = $ev.TimeCreated.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss.fff")
        Channel = $ev.LogName
        Hostname = $ev.MachineName
        _scenario = $ScenarioGroup
        _split = $Split
        _label_is_attack = $IsAttack
        _label_technique_id = $TechniqueId
        _category = $Category
        _profile_id = $ProfileId
    }
    foreach ($d in $xml.Event.EventData.Data) {
        if ($d.Name) { $row[$d.Name] = [string]$d.'#text' }
    }
    $idx++
    ($row | ConvertTo-Json -Compress -Depth 4)
}
$lines | Set-Content -Path $jsonlPath -Encoding UTF8
Write-Host "[LocalSOC Collector] Exported $($events.Count) events -> $evtxPath & $jsonlPath"
