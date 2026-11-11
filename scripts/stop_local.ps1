# IntelGraph - Local Graceful Shutdown Script (PowerShell)
# Terminates running IntelGraph server processes without touching unrelated services.

$ErrorActionPreference = "SilentlyContinue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$ProjectDir = Split-Path -Parent $ScriptDir
Set-Location $ProjectDir

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  IntelGraph - Stopping Local Server                        " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

$TargetPort = 8501
$TerminatedCount = 0

# Check port 8501
$Connections = Get-NetTCPConnection -LocalPort $TargetPort -ErrorAction SilentlyContinue

foreach ($Conn in $Connections) {
    $PidUsingPort = $Conn.OwningProcess
    if ($PidUsingPort -and $PidUsingPort -gt 0) {
        $Proc = Get-CimInstance Win32_Process -Filter "ProcessId = $PidUsingPort" -ErrorAction SilentlyContinue
        if ($Proc) {
            $CmdLine = $Proc.CommandLine
            # Strictly verify this belongs to IntelGraph
            if ($CmdLine -like "*IntelGraph*" -or $CmdLine -like "*app\main.py*" -or $CmdLine -like "*run.py*") {
                Write-Host "[INFO] Stopping IntelGraph server process (PID: $PidUsingPort)..." -ForegroundColor Yellow
                Stop-Process -Id $PidUsingPort -Force -ErrorAction SilentlyContinue
                $TerminatedCount++
            } else {
                Write-Host "[GUARD] PID $PidUsingPort on port $TargetPort does not appear to be IntelGraph ($($Proc.Name)). Leaving intact." -ForegroundColor Yellow
            }
        }
    }
}

# Also check any lingering streamlit child processes specifically running IntelGraph
$IntelProcs = Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -like "*IntelGraph*" -and ($_.CommandLine -like "*streamlit*" -or $_.CommandLine -like "*main.py*")
}

foreach ($P in $IntelProcs) {
    Write-Host "[INFO] Stopping IntelGraph background worker (PID: $($P.ProcessId))..." -ForegroundColor Yellow
    Stop-Process -Id $P.ProcessId -Force -ErrorAction SilentlyContinue
    $TerminatedCount++
}

if ($TerminatedCount -gt 0) {
    Write-Host "[SUCCESS] IntelGraph server stopped ($TerminatedCount process(es) terminated)." -ForegroundColor Green
} else {
    Write-Host "[INFO] No running IntelGraph instances found on port $TargetPort." -ForegroundColor Cyan
}
