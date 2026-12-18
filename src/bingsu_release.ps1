param(
  [Parameter(Mandatory = $true)][int]$HolderPid,
  [string]$Marker = '/data/local/tmp/bingsu_go2',
  [string]$HolderLog = '/data/local/tmp/bingsu_hold2.log',
  [string]$SessionLog = '/data/local/tmp/session.log',
  [int]$WaitSeconds = 600,
  [switch]$Force
)
$ErrorActionPreference = 'Continue'
$A = 'C:\Android\adb.exe'
$dev = $env:ANDROID_SERIAL
if (-not $dev) { throw 'Set ANDROID_SERIAL to the Quest 3 serial' }

function Get-Ids {
  $raw = (& $A -s $dev shell "cat /proc/$HolderPid/status" 2>&1 | Out-String)
  if ($raw -notmatch 'Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)') { return $null }
  $u = @($Matches[1], $Matches[2], $Matches[3], $Matches[4] | ForEach-Object { [int]$_ })
  if ($raw -notmatch 'Gid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)') { return $null }
  $g = @($Matches[1], $Matches[2], $Matches[3], $Matches[4] | ForEach-Object { [int]$_ })
  return [pscustomobject]@{ U = $u; G = $g }
}

function Get-Caps {
  $raw = (& $A -s $dev shell "cat /proc/$HolderPid/status" 2>&1 | Out-String)
  $caps = @{}
  foreach ($n in 'CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb') {
    if ($raw -match "(?m)^$n`:\s+([0-9a-fA-F]+)") {
      $caps[$n] = [Convert]::ToUInt64($Matches[1], 16)
    } else {
      return $null
    }
  }
  return $caps
}

function Get-Securebits {
  $raw = (& $A -s $dev shell "tail -n 120 $HolderLog" 2>&1 | Out-String)
  $ms = [regex]::Matches($raw, 'SECUREBITS=(\d+)')
  if ($ms.Count -eq 0) { return -1 }
  return [int]$ms[$ms.Count - 1].Groups[1].Value
}

$ids = Get-Ids
$caps = Get-Caps
$sb = Get-Securebits
if ($null -eq $ids -or $null -eq $caps) {
  Write-Host 'HOLDER_UNREADABLE_ABORT'
  exit 2
}
Write-Host "PRE uid=$($ids.U -join '/') gid=$($ids.G -join '/') securebits=$sb"
Write-Host ("CAPS Inh=0x{0:x} Prm=0x{1:x} Eff=0x{2:x} Bnd=0x{3:x} Amb=0x{4:x}" -f `
  $caps['CapInh'], $caps['CapPrm'], $caps['CapEff'], $caps['CapBnd'], $caps['CapAmb'])
if (-not $Force) {
  if (($ids.U -join ',') -ne '0,0,0,0' -or ($ids.G -join ',') -ne '0,0,0,0') {
    Write-Host 'NOT_RELEASING ids-not-zero'
    exit 3
  }
  if ($sb -ne 0) { Write-Host 'NOT_RELEASING securebits-not-zero'; exit 4 }
  if ([uint64]$caps['CapBnd'] -ne [uint64]4294967295) { Write-Host 'NOT_RELEASING cap_bset-not-full'; exit 5 }
}

$markerExists = ((& $A -s $dev shell "test -e $Marker; echo rc=`$?" 2>&1 | Out-String).Trim() -match 'rc=0')
if ($markerExists) { (& $A -s $dev shell "rm -f $Marker" 2>&1 | Out-Null) }
(& $A -s $dev shell "touch $Marker" 2>&1 | Out-Null)
Write-Host "RELEASED marker=$Marker"

$deadline = (Get-Date).AddSeconds($WaitSeconds)
$rootOk = $false
$payloadDone = $false
while ((Get-Date) -lt $deadline) {
  $h = (& $A -s $dev shell "cat $HolderLog" 2>&1 | Out-String)
  if ($h -match 'BINGSU_ROOT_OK') { $rootOk = $true }
  if ($h -match 'BINGSU_PAYLOAD_DONE') { $payloadDone = $true; break }
  if ($h -match 'BINGSU_TIMEOUT|BINGSU_LEAK_FAIL|BINGSU_ROOT_PARTIAL after-setid') { break }
  Start-Sleep -Seconds 5
}

$h = (& $A -s $dev shell "cat $HolderLog" 2>&1 | Out-String)
$s = (& $A -s $dev shell "cat $SessionLog" 2>&1 | Out-String)
Write-Host '--- holder log tail ---'
($h -split "`r?`n" | Select-Object -Last 40) | ForEach-Object { Write-Host $_ }
Write-Host '--- session key lines ---'
($s -split "`r?`n" | Where-Object {
    $_ -match 'session |^uid=|^capeff=|^enforce=|daemon_|magisk_|payload_rc|sl_magisk|submount_rc|app_uid_su|init_su_rc|root_backend|zygote_su_rc|tmp_su|CAPS_LIMITED|WARNING|FAIL|not_root|Error|error'
  } | Select-Object -Last 120) | ForEach-Object { Write-Host $_ }
Write-Host '--- live checks ---'
(& $A -s $dev shell 'id; echo ---; pidof magiskd; echo ---; ls -l /system/bin/su /system/bin/magisk 2>&1; echo ---; timeout -k 2 10 /system/bin/su -c id 2>&1; echo su_rc=$?; echo ---; getenforce' 2>&1 | Out-String -Width 240) | Write-Host
if (-not $rootOk) { Write-Host 'ROOT_OK_MARKER_MISSING'; exit 6 }
if (-not $payloadDone) { Write-Host 'PAYLOAD_DONE_MARKER_MISSING'; exit 7 }
Write-Host 'RELEASE_FLOW_DONE'
