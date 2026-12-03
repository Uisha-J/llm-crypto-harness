<#
.SYNOPSIS
  Run a whole stage (S0 pilot / S1 / S2 / S3 / S4) with shuffling, checkpointing, retry and gates.

.EXAMPLE
  .\scripts\run_all.ps1 -Stage S0 -NoFirewall
  .\scripts\run_all.ps1 -Stage S1
  .\scripts\run_all.ps1 -Stage S2 -Blocks E1,E4
  .\scripts\run_all.ps1 -Stage S1 -Simulate -MaxRuns 10     # checkpoint test without Docker

.DESCRIPTION
  matrix.py enumerates the stage; runs already present in the csv (same
  harness, model, alg, target, seed - any block/stage) are skipped; the rest
  are shuffled inside each block (seeded) and executed with run_one.ps1.
  A run that exits 2 (container/session failure) is retried once; the csv row
  written by collect.py (status failed/timeout/error) is what remains.
  Gates (scripts/gates.py, logged to results/gates.log):
    G5 before every block, G6 before every run, G1 after the E1-AES cells,
    G3 before E2, G2 after E1 (S2).  freeze.py --check before every run in
    S1 and later (freeze.json is created at the first S1 run).
  -Simulate replaces the Docker run with a synthetic csv row (1 s) so the
  checkpoint/restart logic can be exercised.
#>
param(
    [ValidateSet("S0", "S1", "S2", "S3", "S4")] [string]$Stage = "S1",
    [string[]]$Blocks,
    [string]$Csv = "",
    [int]$MaxRuns = 0,
    [int]$ShuffleSeed = 20261112,
    [int]$TimeoutSec = 1200,
    [switch]$NoFirewall,
    [switch]$Simulate,
    [switch]$DryRun,
    [switch]$NoGates
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not $Csv) { $Csv = Join-Path $Root "results\results.csv" }
$Results = Split-Path -Parent $Csv
New-Item -ItemType Directory -Force $Results | Out-Null
$GatesLog = Join-Path $Results "gates.log"
$UsageLog = Join-Path $Results "usage.jsonl"
$RunLog = Join-Path $Results "run_all.log"
$Python = "python"
$ModelId = @{ haiku = "claude-haiku-5-5"; sonnet = "claude-sonnet-5-5"; opus = "claude-opus-5-5" }

function Log($msg) {
    $line = "{0} {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $msg
    Write-Host $line
    Add-Content -Path $RunLog -Value $line -Encoding utf8
}

function Get-DoneKeys {
    $keys = @{}
    if (Test-Path $Csv) {
        foreach ($r in (Import-Csv $Csv)) {
            $m = "unknown"
            foreach ($k in @("haiku", "sonnet", "opus")) { if ($r.model -match $k) { $m = $k } }
            $keys["$($r.harness)|$m|$($r.alg)|$($r.target)|$($r.seed)"] = $r.status
        }
    }
    return $keys
}

function Invoke-Gate($gate, $extra) {
    if ($NoGates) { return $null }
    $args = @("-I", (Join-Path $Root "scripts\gates.py"), $gate, "--csv", $Csv, "--log", $GatesLog) + $extra
    $out = & $Python @args 2>&1 | Select-Object -Last 1
    Log "[$gate] $out"
    try { return ($out | ConvertFrom-Json) } catch { return $null }
}

function Get-Usage {
    $out = & $Python -I (Join-Path $Root "scripts\usage.py") status --log $UsageLog 2>&1 | Select-Object -Last 1
    try { return ($out | ConvertFrom-Json) } catch { return $null }
}

function Wait-ForReset($reason) {
    $u = Get-Usage
    $now = [int][double]::Parse((Get-Date -UFormat %s))
    $wait = 1800
    if ($u -and $u.resets_at) { $wait = [math]::Max(60, [math]::Min(6 * 3600, [int]$u.resets_at - $now + 60)) }
    Log "PAUSE ($reason): sleeping $wait s"
    Start-Sleep -Seconds $wait
}

function Shuffle($list, $seed) {
    $rnd = New-Object System.Random($seed)
    $arr = @($list)
    for ($i = $arr.Count - 1; $i -gt 0; $i--) {
        $j = $rnd.Next($i + 1)
        $t = $arr[$i]; $arr[$i] = $arr[$j]; $arr[$j] = $t
    }
    return $arr
}

function Invoke-Run($r, $attempt) {
    if ($Simulate) {
        Start-Sleep -Seconds 1
        $code = @"
import csv, os, sys, datetime
sys.path.insert(0, r'$($Root -replace "'", "''")\eval')
from common import CSV_COLUMNS, csv_val
row = {k: '' for k in CSV_COLUMNS}
row.update(dict(stage='$Stage', block='$($r.block)', harness='$($r.harness)', model='$($ModelId[$r.model])', alg='$($r.alg)',
                target='$($r.target)', seed='$($r.seed)', status='ok', kat_pass='1', started_at=datetime.datetime.utcnow().isoformat()+'Z'))
p = r'$($Csv -replace "'", "''")'
new = not os.path.exists(p)
with open(p, 'a', encoding='utf-8', newline='') as f:
    w = csv.DictWriter(f, fieldnames=CSV_COLUMNS, lineterminator='\n')
    if new: w.writeheader()
    w.writerow(row)
"@
        & $Python -I -c $code | Out-Host
        return $LASTEXITCODE
    }
    $p = @{ Stage = $Stage; Block = $r.block; Harness = $r.harness; Model = $r.model; Alg = $r.alg
            Target = $r.target; Seed = [int]$r.seed; Csv = $Csv; TimeoutSec = $TimeoutSec; Force = $true }
    if ($NoFirewall) { $p.NoFirewall = $true }
    & (Join-Path $Root "scripts\run_one.ps1") @p | Out-Host
    $code = $LASTEXITCODE
    $work = Join-Path $Root ("runs\{0}\{1}-{2}-{3}-{4}-{5}-{6}-{7}\work" -f $r.block, $Stage, $r.block, $r.harness, $r.model, $r.alg, $r.target, $r.seed)
    if ($env:LLMCH_RUNS_DIR) { $work = Join-Path $env:LLMCH_RUNS_DIR ("{0}\{1}-{2}-{3}-{4}-{5}-{6}-{7}\work" -f $r.block, $Stage, $r.block, $r.harness, $r.model, $r.alg, $r.target, $r.seed) }
    if (Test-Path (Join-Path $work "transcript.jsonl")) {
        & $Python -I (Join-Path $Root "scripts\usage.py") record $work --log $UsageLog | Out-Null
    }
    return $code
}

# ---------------- matrix ----------------
$MatrixArgs = @("-I", (Join-Path $Root "scripts\matrix.py"), "--stage", $Stage)
if ($Blocks) { $MatrixArgs += @("--blocks", ($Blocks -join ",")) }
$Options = @{ n_aria_seed = 5; drop_haiku = $false; n_override = $null; h2_strict = $false }

function Get-Matrix {
    $a = @() + $MatrixArgs
    if ($Options.n_aria_seed -ne 5) { $a += @("--n-aria-seed", $Options.n_aria_seed) }
    if ($Options.drop_haiku) { $a += "--drop-haiku" }
    if ($Options.n_override) { $a += @("--n-override", $Options.n_override) }
    if ($Options.h2_strict) { $a += "--h2-strict" }
    return (& $Python @a | ConvertFrom-Json)
}

# gate state carried over from earlier invocations (restart safety)
$G1Done = $false; $G2Done = $false; $G3Done = $false
if (Test-Path $GatesLog) {
    foreach ($l in Get-Content $GatesLog) {
        try { $g = $l | ConvertFrom-Json } catch { continue }
        if ($g.gate -eq "G1" -and $Stage -eq "S2") { $Options.n_aria_seed = $g.n_aria_seed; $G1Done = $true }
        if ($g.gate -eq "G3" -and $Stage -eq "S2") { $Options.drop_haiku = [bool]$g.drop_haiku; $G3Done = $true }
        if ($g.gate -eq "G2" -and $Stage -eq "S2") { $Options.h2_strict = ($g.action -eq "rerun_H2_strict"); $G2Done = $true }
    }
}

$BlockOrder = @("E1", "E4", "E2", "E3", "E5")
$Total = 0; $Done = 0; $Failed = 0; $Pauses = 0
Log "=== run_all stage=$Stage blocks=$($Blocks -join ',') simulate=$Simulate dryrun=$DryRun ==="

if ($Stage -ne "S0" -and -not $Simulate) {
    if (-not (Test-Path (Join-Path $Results "freeze.json"))) {
        & $Python -I (Join-Path $Root "scripts\freeze.py") --init | Out-Null
        Log "freeze.json created"
    }
}

foreach ($block in $BlockOrder) {
    if ($Blocks -and ($Blocks -notcontains $block)) { continue }

    # G3 before E2, G4 (leak sensor selftest) before E3, G5 before every block (S1+)
    if ($block -eq "E2" -and -not $G3Done -and $Stage -ne "S0") {
        $g = Invoke-Gate "G3" @(); if ($g) { $Options.drop_haiku = [bool]$g.drop_haiku }; $G3Done = $true
    }
    if (($block -eq "E3" -or $block -eq "E5") -and $Stage -ne "S0" -and -not $Simulate -and -not $DryRun) {
        & $Python -I (Join-Path $Root "eval\leak.py") --selftest --log $GatesLog | ForEach-Object { Log "[G4] $_" }
        if ($LASTEXITCODE -ne 0) { Log "STOP: G4 leak sensor selftest failed"; exit 1 }
    }
    if ($Stage -ne "S0" -and -not $Simulate) {
        $u = Get-Usage
        $pending = @((Get-Matrix) | Where-Object { $_.block -eq $block }).Count
        if ($u -and $u.rate_per_run -ne $null -and $u.limit_left -ne $null) {
            $g = Invoke-Gate "G5" @("--runs-left", $pending, "--limit-left", $u.limit_left, "--rate", $u.rate_per_run)
            if ($g -and $g.n_override -and ($block -eq "E2" -or $block -eq "E3" -or $block -eq "E5")) { $Options.n_override = $g.n_override; Log "G5: N reduced to $($g.n_override) for $block" }
        } else { Log "[G5] skipped: no usage samples yet" }
    }

    $runs = @((Get-Matrix) | Where-Object { $_.block -eq $block })
    if ($runs.Count -eq 0) { continue }
    $Total += $runs.Count

    # sub-blocks: E1 by algorithm (aes first, so G1 can fire), others whole
    $groups = @()
    if ($block -eq "E1") { foreach ($a in @("aes", "aria", "seed")) { $groups += , @($runs | Where-Object { $_.alg -eq $a }) } }
    else { $groups += , $runs }

    foreach ($group in $groups) {
        if (-not $group -or $group.Count -eq 0) { continue }
        $order = Shuffle $group ($ShuffleSeed + $Total + $group.Count)
        foreach ($r in $order) {
            $doneKeys = Get-DoneKeys
            $key = "$($r.harness)|$($r.model)|$($r.alg)|$($r.target)|$($r.seed)"
            if ($doneKeys.ContainsKey($key)) { continue }
            if ($MaxRuns -gt 0 -and $Done -ge $MaxRuns) { Log "MaxRuns reached"; exit 0 }
            if ($DryRun) { Log "would run $key"; $Done++; continue }

            # G6 + rate limit before every run
            if (-not $Simulate) {
                $g6 = Invoke-Gate "G6" @()
                $u = Get-Usage
                $nearLimit = ($u -and $u.utilization -ne $null -and ([double]$u.utilization -ge 0.97 -or $u.status -eq "rejected"))
                if (($g6 -and $g6.pause) -or $nearLimit) {
                    $Pauses++
                    if ($Pauses -gt 3) { Set-Content (Join-Path $Results "ALERT.txt") "run_all stopped after 3 pauses at $(Get-Date)"; Log "STOP: 3 pauses - human needed"; exit 1 }
                    Wait-ForReset ($(if ($nearLimit) { "rate limit" } else { "consecutive failures" }))
                }
                if ($Stage -ne "S0") {
                    & $Python -I (Join-Path $Root "scripts\freeze.py") --check | Out-Null
                    if ($LASTEXITCODE -ne 0) { Log "STOP: freeze.json mismatch - environment changed"; exit 1 }
                }
            }

            Log "RUN $Stage $($r.block) $key"
            $code = Invoke-Run $r 1
            if ($code -eq 2) { Log "retry $key"; $code = Invoke-Run $r 2 }
            if ($code -eq 0) { $Done++ } else { $Failed++; $Done++; Log "FAILED $key (exit $code)" }
        }
        # G1 after the E1-AES cells
        if ($block -eq "E1" -and $group[0].alg -eq "aes" -and -not $G1Done -and $Stage -ne "S0") {
            $g = Invoke-Gate "G1" @()
            if ($g -and $Stage -eq "S2") { $Options.n_aria_seed = $g.n_aria_seed }
            $G1Done = $true
            $runs = @((Get-Matrix) | Where-Object { $_.block -eq $block })
            $groups = @(); foreach ($a in @("aria", "seed")) { $groups += , @($runs | Where-Object { $_.alg -eq $a }) }
            foreach ($group2 in $groups) {
                $order = Shuffle $group2 ($ShuffleSeed + 7 + $group2.Count)
                foreach ($r in $order) {
                    $doneKeys = Get-DoneKeys
                    $key = "$($r.harness)|$($r.model)|$($r.alg)|$($r.target)|$($r.seed)"
                    if ($doneKeys.ContainsKey($key)) { continue }
                    if ($MaxRuns -gt 0 -and $Done -ge $MaxRuns) { Log "MaxRuns reached"; exit 0 }
                    if ($DryRun) { Log "would run $key"; $Done++; continue }
                    if (-not $Simulate) {
                        $g6 = Invoke-Gate "G6" @()
                        if ($g6 -and $g6.pause) { $Pauses++; if ($Pauses -gt 3) { Log "STOP: 3 pauses"; exit 1 }; Wait-ForReset "consecutive failures" }
                    }
                    Log "RUN $Stage $($r.block) $key"
                    $code = Invoke-Run $r 1
                    if ($code -eq 2) { Log "retry $key"; $code = Invoke-Run $r 2 }
                    if ($code -eq 0) { $Done++ } else { $Failed++; $Done++; Log "FAILED $key (exit $code)" }
                }
            }
            break
        }
    }

    # G2 after E1 (S2 only: needs N=5 complete)
    if ($block -eq "E1" -and $Stage -eq "S2" -and -not $G2Done) {
        $g = Invoke-Gate "G2" @()
        $G2Done = $true
        if ($g -and $g.action -eq "rerun_H2_strict") {
            $Options.h2_strict = $true
            Log "G2: re-running E1 H2 as H2-strict"
            $extra = @((Get-Matrix) | Where-Object { $_.harness -eq "H2-strict" })
            foreach ($r in (Shuffle $extra ($ShuffleSeed + 99))) {
                $doneKeys = Get-DoneKeys
                $key = "$($r.harness)|$($r.model)|$($r.alg)|$($r.target)|$($r.seed)"
                if ($doneKeys.ContainsKey($key)) { continue }
                Log "RUN $Stage E1 $key"
                $code = Invoke-Run $r 1
                if ($code -eq 2) { $code = Invoke-Run $r 2 }
                if ($code -ne 0) { $Failed++ }
                $Done++
            }
            $g = Invoke-Gate "G2" @()
            if ($g -and $g.action -ne "proceed") { Log "G2 still negative: E2 will be skipped (set -Blocks explicitly to override)"; $Blocks = @("E1", "E4", "E3") }
        }
    }
}
Log "=== finished stage=$Stage done=$Done failed=$Failed total=$Total ==="
exit 0
