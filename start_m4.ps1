param(
    [switch]$Start,
    [switch]$WithTelegram,
    [switch]$WithWorkers
)
$ErrorActionPreference = 'Stop'
$m4Root = [IO.Path]::GetFullPath($PSScriptRoot)
$m4Python = Join-Path $m4Root '.venv\Scripts\python.exe'
$m4Backend = Join-Path $m4Root 'backend'
if (-not (Test-Path -LiteralPath $m4Python)) { throw 'Project virtual environment not found.' }
Push-Location -LiteralPath $m4Backend
try {
    $m4Json = & $m4Python -B -m ops.machine4 --root $m4Root
    if ($LASTEXITCODE -ne 0) { throw 'Read-only preflight failed.' }
    $m4Status = $m4Json | ConvertFrom-Json
} finally { Pop-Location }
if (-not $Start) { $m4Status | ConvertTo-Json -Depth 6; return }
if (-not $m4Status.backend_configured -or -not $m4Status.database_readable) { throw 'Backend configuration/database is not ready. No services started.' }
if ($m4Status.ai_mode -ne 'shadow' -or $m4Status.policy_mode -ne 'shadow') { throw 'Only shadow operation is supported.' }
if (-not $m4Status.runtime.complete) { throw 'Cannot rule out existing Python services. No services started.' }
$m4Identity = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($m4Root)).Replace('/','_').Replace('+','_')
$m4Mutex = [Threading.Mutex]::new($false, ('Local\MiniSocM4-' + $m4Identity))
$m4Locked = $false
try {
    $m4Locked = $m4Mutex.WaitOne(0)
    if (-not $m4Locked) { throw 'Another launcher is active.' }
    # Recheck after taking the mutex to avoid two launchers starting the same service.
    Push-Location -LiteralPath $m4Backend
    try { $m4Status = (& $m4Python -B -m ops.machine4 --root $m4Root) | ConvertFrom-Json } finally { Pop-Location }
    if (-not $m4Status.runtime.complete) { throw 'Process inspection incomplete.' }
    $m4Logs = Join-Path $m4Backend 'logs'
    [IO.Directory]::CreateDirectory($m4Logs) | Out-Null
    $m4Stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-ffff')
    $m4Events = Join-Path $m4Root 'tmp\m4-start-events.jsonl'
    [IO.Directory]::CreateDirectory((Split-Path $m4Events)) | Out-Null
    function Start-M4Component([string]$role, [string]$executable, [string]$arguments, [string]$directory) {
        if (@($m4Status.runtime.processes | Where-Object { $_.role -eq $role }).Count -gt 0) {
            Write-Output "$role already running; skipped."
            return
        }
        if (Test-Path -LiteralPath $m4Events) {
            foreach ($entry in Get-Content -LiteralPath $m4Events) {
                $known = $entry | ConvertFrom-Json
                if ($known.role -eq $role) {
                    $running = Get-Process -Id $known.pid -ErrorAction SilentlyContinue
                    if ($running -and $running.StartTime.ToUniversalTime().Ticks.ToString() -eq $known.start_ticks) {
                        Write-Output "$role launcher process already alive; skipped."
                        return
                    }
                }
            }
        }
        $child = Start-Process -FilePath $executable -ArgumentList $arguments -WorkingDirectory $directory -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $m4Logs "$role-$m4Stamp.stdout.log") `
            -RedirectStandardError (Join-Path $m4Logs "$role-$m4Stamp.stderr.log")
        @{ role=$role; pid=$child.Id; start_ticks=$child.StartTime.ToUniversalTime().Ticks.ToString(); started_at=[DateTime]::UtcNow.ToString('o') } | ConvertTo-Json -Compress | Add-Content -LiteralPath $m4Events -Encoding UTF8
        Write-Output "$role started; PID $($child.Id). No migration performed."
    }
    $m4Ports = @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | ForEach-Object { $_.Port })
    if ($m4Ports -notcontains 5000) {
        Start-M4Component 'backend' $m4Python '-B -m flask --app app run --host 127.0.0.1 --port 5000' $m4Backend
    } else { Write-Output 'Port 5000 in use; Backend launch skipped (verify /api/ready manually).' }
    $m4Ready = $false
    for ($attempt=0; $attempt -lt 20; $attempt++) {
        try {
            $probe = Invoke-RestMethod -Uri 'http://127.0.0.1:5000/api/ready' -Method Get -TimeoutSec 1
            if ($probe.status -eq 'ready') { $m4Ready = $true; break }
        } catch { }
        Start-Sleep -Milliseconds 250
    }
    if (-not $m4Ready) { throw 'Backend readiness not confirmed. Dependent services not started; existing processes left untouched.' }
    if ($m4Ports -notcontains 5173) {
        $m4Npm = (Get-Command npm.cmd -ErrorAction Stop).Source
        Start-M4Component 'frontend' $env:ComSpec ('/d /s /c ""' + $m4Npm + '" run dev -- --strictPort"') $m4Root
    } else { Write-Output 'Port 5173 in use; Frontend launch skipped.' }
    if ($WithTelegram) {
        if ($m4Status.telegram_configured) {
            Start-M4Component 'telegram' $m4Python '-B bot_poll.py' $m4Backend
            if ($m4Status.workers_ready) {
                Start-M4Component 'telegram-delivery' $m4Python '-B -m ops.run_component telegram' $m4Backend
            } else { Write-Output 'Telegram delivery worker skipped because worker migrations are missing.' }
        } else { Write-Output 'Telegram config missing; skipped.' }
    }
    if ($WithWorkers) {
        if (-not $m4Status.workers_ready) { Write-Output 'Migrations 1-5 absent; workers skipped.' }
        else {
            foreach ($role in @('ai','policy')) { Start-M4Component $role $m4Python "-B -m ops.run_component $role" $m4Backend }
            if ($m4Status.gmail_enabled -and $m4Status.gmail_mode -in @('mock','dry_run')) {
                Start-M4Component 'notification' $m4Python '-B -m ops.run_component notification' $m4Backend
            } else { Write-Output 'Gmail disabled or live SMTP configured; notification worker not started automatically.' }
        }
    }
} finally {
    if ($m4Locked) { $m4Mutex.ReleaseMutex() }
    $m4Mutex.Dispose()
}
