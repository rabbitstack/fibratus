<#
.SYNOPSIS
Runs test binaries against a single Fibratus rule and reports a verdict per case.

.DESCRIPTION
Starts the sensor with only the given rule and the macros, runs the cases one by
one, looks for the alert of the rule in the sensor log and stops the sensor.
Needs an elevated prompt. Results go to results.json in the output directory.

The cases file is a JSON array:

  [
    {"name": "baseline",      "kind": "baseline", "exe": "bin\\case.exe", "args": "baseline"},
    {"name": "native-api",    "kind": "evasion",  "exe": "bin\\case.exe", "args": "native-api"},
    {"name": "own-directory", "kind": "benign",   "exe": "bin\\case.exe", "args": "own-directory"}
  ]

Baseline and evasion cases must fire the rule, benign cases must not. Relative
paths are resolved against the directory of the cases file. A case must exit with
0 only if it performed and verified the behaviour. Any other exit code makes
the case BROKEN, because its silence says nothing about the rule.

Exit codes: 0 all cases passed, 1 a case failed, 2 the test itself is not valid.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Fibratus,
    [Parameter(Mandatory)][string]$Rule,
    [Parameter(Mandatory)][string]$Macros,
    [Parameter(Mandatory)][string]$Cases,
    [Parameter(Mandatory)][string]$OutDir,
    [int]$AlertTimeout = 20,
    [int]$CaseTimeout = 60,
    [int]$StartTimeout = 120
)

$ErrorActionPreference = 'Stop'
$transport = 'localhost:8482'

function Stop-Test([string]$message) {
    Write-Host "error: $message" -ForegroundColor Red
    exit 2
}

function Resolve-Full([string]$path) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($path)
}

# The sensor holds the log open, so it has to be shared for writing.
function Read-Log([long]$offset) {
    if (-not (Test-Path -LiteralPath $logFile)) { return '' }
    $fs = [IO.File]::Open($logFile, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $null = $fs.Seek($offset, 'Begin')
        (New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)).ReadToEnd()
    } finally { $fs.Dispose() }
}

function Get-LogSize {
    if (Test-Path -LiteralPath $logFile) { (Get-Item -LiteralPath $logFile).Length } else { 0 }
}

function Get-Alerts([long]$offset) {
    @((Read-Log $offset) -split "`r?`n" | Where-Object { $_.Contains("rule fired=[$ruleName]") })
}

function Test-SensorReady {
    try { $vars = Invoke-RestMethod "http://$transport/debug/vars" -TimeoutSec 5 } catch { return $false }
    $health = @($vars.health | Where-Object { $_ })
    $health.Count -gt 0 -and @($health | Where-Object { $_.state -notin 'healthy', 'stopped' }).Count -eq 0
}

# Ctrl+Break lets the sensor close its trace sessions. Ctrl+C doesn't work, because
# child processes can inherit that it is ignored. Another process has to send it,
# since the sender attaches to the console of the sensor and gets the signal too.
function Stop-Sensor($process) {
    if ($process.HasExited) { return }
    $code = @"
`$k = Add-Type -PassThru -Name K -Namespace W -MemberDefinition '
[DllImport("kernel32.dll")] public static extern bool FreeConsole();
[DllImport("kernel32.dll")] public static extern bool AttachConsole(uint pid);
[DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint evt, uint group);'
`$null = `$k::FreeConsole()
if (`$k::AttachConsole($($process.Id))) {
    `$null = `$k::GenerateConsoleCtrlEvent(1, 0)
}
"@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    Start-Process powershell.exe -WindowStyle Hidden -Wait -ArgumentList '-NoProfile', '-EncodedCommand', $encoded
    if (-not $process.WaitForExit(30000)) {
        Write-Warning 'the sensor ignored Ctrl+Break and was killed. Its trace sessions may still be running, see logman query -ets'
        $process.Kill()
    }
}

$Fibratus = Resolve-Full $Fibratus
$Rule = Resolve-Full $Rule
$Macros = Resolve-Full $Macros
$Cases = Resolve-Full $Cases
$OutDir = Resolve-Full $OutDir

foreach ($file in $Fibratus, $Rule, $Cases) {
    if (-not (Test-Path -LiteralPath $file)) { Stop-Test "$file doesn't exist" }
}

$ruleText = [IO.File]::ReadAllText($Rule)
if ($ruleText -notmatch '(?m)^name:\s*(.+?)\s*$') { Stop-Test "$Rule has no name" }
$ruleName = $Matches[1].Trim('"', "'")
if ($ruleText -match '(?m)^action:') {
    Stop-Test 'the rule has an action. Test a copy without it, so nothing is killed or isolated'
}

# assigned first, because 5.1 emits the JSON array as a single object
$parsed = [IO.File]::ReadAllText($Cases) | ConvertFrom-Json
$caseList = @($parsed)
$base = Split-Path -Parent $Cases
foreach ($c in $caseList) {
    if ($c.kind -notin 'baseline', 'evasion', 'benign') { Stop-Test "case $($c.name) has the unknown kind '$($c.kind)'" }
    if (-not [IO.Path]::IsPathRooted($c.exe)) { $c.exe = Join-Path $base $c.exe }
    if (-not (Test-Path -LiteralPath $c.exe)) { Stop-Test "$($c.exe) of case $($c.name) doesn't exist" }
}
if (-not ($caseList | Where-Object kind -eq 'baseline')) { Stop-Test 'at least one baseline case is needed' }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Stop-Test 'the sensor needs an elevated prompt' }
if (Get-Process fibratus -ErrorAction SilentlyContinue) {
    Stop-Test 'Fibratus is already running. Only one instance can run, stop it first'
}

$null = New-Item -ItemType Directory -Force $OutDir
$logDir = Join-Path $OutDir ('sensor-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$null = New-Item -ItemType Directory $logDir
$logFile = Join-Path $logDir 'fibratus.log'

# an empty config keeps the settings of an installed Fibratus out of the test
$config = Join-Path $logDir 'fibratus.yml'
[IO.File]::WriteAllText($config, '{}')

$sensorArgs = @(
    'sensor'
    "--config-file=$config"
    "--rules.rule-paths=$Rule"
    "--rules.macro-paths=$Macros"
    "--logging.path=$logDir"
    "--api.transport=$transport"
    '--alertsenders.systray.enabled=false'
    '--alertsenders.eventlog.enabled=false'
) | ForEach-Object { '"' + $_ + '"' }

Write-Host "Starting the sensor with the rule '$ruleName'"
$sensor = Start-Process $Fibratus -ArgumentList $sensorArgs -WindowStyle Hidden -PassThru `
    -RedirectStandardError (Join-Path $logDir 'stderr.txt') -RedirectStandardOutput (Join-Path $logDir 'stdout.txt')
$null = $sensor.Handle

$results = @()
$crashed = $false
try {
    $deadline = (Get-Date).AddSeconds($StartTimeout)
    while (-not (Test-SensorReady)) {
        if ($sensor.HasExited) { throw "the sensor quit during startup, see $logDir" }
        if ((Get-Date) -ge $deadline) { throw "the sensor wasn't healthy after $StartTimeout seconds, see $logDir" }
        Start-Sleep -Seconds 1
    }

    foreach ($c in $caseList) {
        Write-Host "Running $($c.kind) case '$($c.name)'"
        $offset = Get-LogSize
        $stdout = Join-Path $logDir "$($c.name).out.txt"
        $start = @{
            FilePath = $c.exe; WorkingDirectory = $base; NoNewWindow = $true; PassThru = $true
            RedirectStandardOutput = $stdout; RedirectStandardError = Join-Path $logDir "$($c.name).err.txt"
        }
        if ($c.args) { $start.ArgumentList = $c.args }
        $exitCode = $null
        $casePid = $null
        try {
            $p = Start-Process @start
            $null = $p.Handle
            $casePid = $p.Id
            if ($p.WaitForExit($CaseTimeout * 1000)) { $exitCode = $p.ExitCode } else { $p.Kill() }
        } catch { Write-Warning "case '$($c.name)' didn't start: $_" }

        # Silence is only proven once the whole timeout passed.
        $wait = (Get-Date).AddSeconds($AlertTimeout)
        do {
            Start-Sleep -Seconds 1
            $alerts = Get-Alerts $offset
            # an alert belongs to the case if its process, or an ancestor, is the test binary
            $own = @($alerts | Where-Object { $casePid -and $_ -match "[:(]\s*$casePid\b" })
        } while ($own.Count -eq 0 -and (Get-Date) -lt $wait)

        # late events of this case must not count for the next one
        Start-Sleep -Seconds 3
        if ($sensor.HasExited) { throw "the sensor quit during the case '$($c.name)', see $logDir" }

        $fired = $own.Count -gt 0
        $verdict = if ($exitCode -ne 0) { 'BROKEN' }
            elseif (-not $fired -and $alerts.Count -gt 0) { 'UNATTRIBUTED' }
            elseif ($fired -eq ($c.kind -ne 'benign')) { 'PASS' }
            else { 'FAIL' }
        $results += [pscustomobject]@{
            name = $c.name; kind = $c.kind; verdict = $verdict; fired = $fired
            exitCode = $exitCode; pid = $casePid; alerts = @($alerts)
        }
    }
} catch {
    $crashed = $true
    Write-Host "error: $_" -ForegroundColor Red
} finally {
    Stop-Sensor $sensor
}

ConvertTo-Json -InputObject @($results) -Depth 4 | Out-File (Join-Path $OutDir 'results.json') -Encoding utf8
$results | Format-Table name, kind, verdict, fired, exitCode, pid -AutoSize | Out-String | Write-Host
Write-Host "Results: $(Join-Path $OutDir 'results.json')"
Write-Host "Sensor log: $logFile"

$baselineOk = @($results | Where-Object { $_.kind -eq 'baseline' -and $_.verdict -eq 'PASS' }).Count -gt 0
if ($crashed) { exit 2 }
if (-not $baselineOk) {
    Write-Host 'No baseline case fired the rule, so the other results prove nothing.' -ForegroundColor Yellow
    exit 2
}
if ($results | Where-Object { $_.verdict -in 'BROKEN', 'UNATTRIBUTED' }) { exit 2 }
if ($results | Where-Object { $_.verdict -eq 'FAIL' }) { exit 1 }
exit 0
