# SLOTH Forex Trader — Public Link Launcher (Port 8794 + Cloudflare Tunnel)
$ErrorActionPreference = "SilentlyContinue"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

# 1. Start SLOTH Forex Trader server on port 8794 if not already listening
$listening = Get-NetTCPConnection -LocalPort 8794 -State Listen -ErrorAction SilentlyContinue
if (-not $listening) {
    Write-Host "Starting SLOTH Forex Trader on http://127.0.0.1:8794 ..." -ForegroundColor Cyan
    Start-Process -FilePath "python" -ArgumentList "`"$Root\server.py`"" -WindowStyle Minimized
    Start-Sleep -Seconds 2
} else {
    Write-Host "SLOTH Forex Trader is already running on port 8794." -ForegroundColor Green
}

# 2. Find cloudflared.exe
$cf = (Get-Command cloudflared -ErrorAction SilentlyContinue).Source
if (-not $cf) {
    foreach ($cand in @("C:\Program Files (x86)\cloudflared\cloudflared.exe", "C:\Program Files\cloudflared\cloudflared.exe")) {
        if (Test-Path $cand) { $cf = $cand; break }
    }
}
if (-not $cf) {
    Write-Host "cloudflared not found! Install via: winget install Cloudflare.cloudflared" -ForegroundColor Red
    exit 1
}

Write-Host "Starting Cloudflare Tunnel for http://127.0.0.1:8794 ..." -ForegroundColor Cyan
Write-Host "Copy the https://xxxx.trycloudflare.com link below and send it to your friends!" -ForegroundColor Yellow
& $cf tunnel --protocol http2 --url http://127.0.0.1:8794
