param(
  [int]$Hot = 1000,
  [int]$Mode = 0,
  [int]$Payload = 4096,
  [string]$Target = '0x0',
  [string]$Value = '0',
  [int]$Users = 2,
  [string]$Destructor = '0x0',
  [int]$Attempts = 1,
  [int]$Base = 380000,
  [int]$Delay = 80,
  [int]$SleepUs = 1000000,
  [int]$Diag = 0,
  [int]$SpyV = 0,
  [int]$SpyCpu = 1,
  [int]$SpyOoo = 0,
  [int]$ExtraV = 0,
  [int]$SpinHold = 0,
  [int]$Hop = 0,
  [int]$RpHot = 0,
  [int]$Sf = 0,
  [string]$Bin = 'uar_exp',
  [int]$TimeoutSec = 60,
  [string]$Tag = 'run'
)
$ErrorActionPreference = 'Continue'
$A = 'C:\Android\adb.exe'
$dev = $env:ANDROID_SERIAL
if (-not $dev) { throw 'Set ANDROID_SERIAL to the Quest 3 serial' }

# 34-position argument vector (see uar_exp.c main()).
$argv = @(
  $Attempts, $Base, $Delay, 0, $Hot, $Mode, $Payload, $Diag, $SleepUs,
  $Target, $Value, $Users, 0, 0, 0, 0, $Sf, 0, 4, 2, 3,
  0, 0, 0, 0, 0, 0, 0, 0, $SpyV, $SpyCpu, $SpyOoo, $ExtraV, $Destructor, $SpinHold, $Hop, $RpHot
)
if ($argv.Count -ne 37) { throw "argv count $($argv.Count) != 37" }
$argstr = ($argv | ForEach-Object { "$_" }) -join ' '

$st = (& $A -s $dev get-state 2>&1 | Out-String)
if ($st -notmatch 'device') { Write-Host 'DEVICE_ABSENT'; exit 2 }

$l0raw = (& $A -s $dev shell 'wc -l < /data/local/tmp/exp_stage.log' 2>&1 | Out-String).Trim()
$l0 = 0
[void][int]::TryParse($l0raw, [ref]$l0)
$up0raw = (& $A -s $dev shell 'cat /proc/uptime' 2>&1 | Out-String)
if ($up0raw -notmatch '^\s*([0-9.]+)') { Write-Host 'NO_UPTIME'; exit 3 }
$u0 = [double]$Matches[1]
$f0 = (& $A -s $dev shell 'cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq' 2>&1 | Out-String).Trim()
Write-Host ("LAUNCH tag={0} hot={1} mode={2} target={3} value={4} users={5} dtor={6} attempts={7} spin={8} l0={9} uptime0={10} freq0={11}" -f $Tag,$Hot,$Mode,$Target,$Value,$Users,$Destructor,$Attempts,$SpinHold,$l0,$u0,$f0)

$cmd = "cd /data/local/tmp; nohup ./$Bin $argstr >/data/local/tmp/exp_${Tag}.log 2>&1 & echo PID=`$!"
& $A -s $dev shell $cmd | Out-Null

$outcome = 'TIMEOUT'
$finalU = $u0
$iters = [int]($TimeoutSec * 2)
for ($i = 0; $i -lt $iters; $i++) {
  Start-Sleep -Milliseconds 500
  $poll = (& $A -s $dev shell "cat /proc/uptime; tail -n 40 /data/local/tmp/exp_${Tag}.log 2>/dev/null" 2>&1 | Out-String)
  if ($poll -notmatch '^\s*([0-9.]+)') { $outcome = 'ADB_LOST'; break }
  $u = [double]$Matches[1]; $finalU = $u
  if ($u -lt ($u0 - 1)) { $outcome = 'REBOOT'; break }
  if ($poll -match 'SURVIVED') { $outcome = 'SURVIVED'; break }
  if ($poll -match 'TRIGGER returned') { $outcome = 'TRIGGERED'; continue }
  if ($poll -match 'GATE none') { $outcome = 'MISS'; break }
  if ($poll -match 'TRIGGER victim') { continue }
}
Write-Host ("OUTCOME {0} uptime={1}" -f $outcome, $finalU)

Write-Host '--- new stage ---'
& $A -s $dev shell "sed -n '$($l0+1),`$p' /data/local/tmp/exp_stage.log 2>/dev/null" 2>&1
Write-Host '--- stdout tail ---'
& $A -s $dev shell "tail -n 30 /data/local/tmp/exp_${Tag}.log 2>/dev/null" 2>&1
Write-Host '--- health ---'
& $A -s $dev shell 'cat /proc/uptime; id; getenforce; cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null; cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq' 2>&1
exit 0
