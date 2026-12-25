# Records the packets of devices that reach httpprobe on this Windows machine
# itself, not through Docker, whose relay hides their TCP. Run it elevated:
#
#   capture-native.ps1 -Out <dir> -EdgeAddress <address>
#
# It opens the walk's ports (httpprobe/device.html, /lab/again) to the local
# subnet for that one program, starts pktmon on those ports and on -EdgeAddress
# port 443, and leaves <dir>\ready. Once <dir>\stop appears, or after an hour,
# it stops, leaves <dir>\native.pcapng, and removes its rule and filters.
# <dir>\httpprobe.exe is the probe, which runs unelevated, started once ready.
param(
  [Parameter(Mandatory)][string]$Out,
  [Parameter(Mandatory)][string]$EdgeAddress
)
$ErrorActionPreference = 'Stop'
$ports = 8470, 8471, 8477, 8478, 8482, 8488, 8490
$rule = 'wiredin-capture'
$etl = Join-Path $Out 'native.etl'
$ready = Join-Path $Out 'ready'
$stop = Join-Path $Out 'stop'

function Invoke-Pktmon {
  & pktmon @args | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "pktmon $args failed" }
}

$recording = $false
$filtered = $false
$failed = $false
try {
  if ((pktmon filter list | Out-String) -match '(?m)^\s*1\s') {
    throw 'pktmon has filters of someone else''s; not touching them'
  }
  Remove-Item $ready, $stop -ErrorAction SilentlyContinue
  Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Inbound -Action Allow -Protocol TCP `
    -LocalPort $ports -RemoteAddress LocalSubnet -Program (Join-Path $Out 'httpprobe.exe') | Out-Null
  $filtered = $true
  foreach ($p in $ports) { Invoke-Pktmon filter add "wiredin-$p" -t TCP -p $p }
  Invoke-Pktmon filter add wiredin-edge -i $EdgeAddress -t TCP -p 443
  Invoke-Pktmon start --capture --comp nics --pkt-size 0 --file-name $etl
  $recording = $true
  New-Item -ItemType File $ready | Out-Null
  Write-Host "`nRecording. Leave this window open; it closes itself when the capture is done." -ForegroundColor Green
  $end = (Get-Date).AddHours(1)
  while (-not (Test-Path $stop) -and (Get-Date) -lt $end) { Start-Sleep 2 }
} catch {
  $failed = $true
  Write-Host $_ -ForegroundColor Red
} finally {
  if ($recording) {
    & pktmon stop | Out-Host
    & pktmon etl2pcap $etl --out (Join-Path $Out 'native.pcapng') | Out-Host
  }
  if ($filtered) { & pktmon filter remove | Out-Host }
  Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Remove-Item $ready -ErrorAction SilentlyContinue
}
if ($failed) { Read-Host 'It failed; press Enter to close' }
