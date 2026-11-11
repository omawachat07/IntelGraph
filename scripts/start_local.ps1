# IntelGraph - Local Launch Script (PowerShell)
# Starts IntelGraph Threat Intelligence Workbench on http://localhost:8501

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$ProjectDir = Split-Path -Parent $ScriptDir
Set-Location $ProjectDir

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  IntelGraph - Threat Intelligence Workbench Launcher       " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# Locate Python executable (.venv preferred)
$PythonPath = Join-Path $ProjectDir ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonPath)) {
    $PythonPath = "python"
}

# Check port 8501 status
$TargetPort = 8501
$ExistingConnection = Get-NetTCPConnection -LocalPort $TargetPort -State Listen -ErrorAction SilentlyContinue

if ($ExistingConnection) {
    $PidUsingPort = $ExistingConnection.OwningProcess
    $Proc = Get-CimInstance Win32_Process -Filter "ProcessId = $PidUsingPort" -ErrorAction SilentlyContinue
    $ProcName = if ($Proc) { $Proc.Name } else { "Unknown" }
    $ProcCmd = if ($Proc) { $Proc.CommandLine } else { "" }

    if ($ProcCmd -like "*IntelGraph*" -or $ProcCmd -like "*app\main.py*") {
        Write-Host "[INFO] IntelGraph is already running on port $TargetPort (PID: $PidUsingPort)." -ForegroundColor Green
        Write-Host "       URL: http://localhost:$TargetPort" -ForegroundColor Green
        exit 0
    } else {
        Write-Host "[ERROR] Port $TargetPort is currently in use by another process: $ProcName (PID: $PidUsingPort)." -ForegroundColor Red
        Write-Host "        Please stop this process or start IntelGraph on an alternate port:" -ForegroundColor Yellow
        Write-Host "        $PythonPath run.py dashboard --port 8502" -ForegroundColor Yellow
        exit 1
    }
}

Write-Host "[INFO] Starting IntelGraph on http://localhost:$TargetPort..." -ForegroundColor Green
Start-Process -FilePath $PythonPath -ArgumentList "run.py", "dashboard", "--port", "$TargetPort" -WorkingDirectory $ProjectDir

# Wait for server to bind
$MaxAttempts = 30
$Attempt = 0
$Started = $false

while ($Attempt -lt $MaxAttempts) {
    Start-Sleep -Seconds 1
    $Conn = Get-NetTCPConnection -LocalPort $TargetPort -State Listen -ErrorAction SilentlyContinue
    if ($Conn) {
        $Started = $true
        break
    }
    $Attempt++
}

if ($Started) {
    Write-Host "[SUCCESS] IntelGraph is active and listening on http://localhost:$TargetPort" -ForegroundColor Green
    Write-Host "          Open your browser to http://localhost:$TargetPort to access the workbench." -ForegroundColor Cyan
} else {
    Write-Host "[WARNING] IntelGraph process was initiated, but port $TargetPort has not yet responded." -ForegroundColor Yellow
    Write-Host "          Check logs or verify with: Get-NetTCPConnection -LocalPort $TargetPort" -ForegroundColor Yellow
}
