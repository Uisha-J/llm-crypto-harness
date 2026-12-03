<#
.SYNOPSIS
  Run one generation session in Docker and grade it.

.EXAMPLE
  .\scripts\run_one.ps1 -Block E1 -Harness H2 -Model sonnet -Alg aria -Seed 3
  .\scripts\run_one.ps1 -Stage S0 -Block E1 -Harness H0 -Model haiku -Alg aes -Seed 0 -NoFirewall

.DESCRIPTION
  1. harness/gen.py assembles <runs>/<Block>/<run_id>/work (what the model sees)
  2. docker run llm-crypto-harness:<tag> run-session.sh ...   (HOME = <run>/home,
     /work = <run>/work, transcript written inside the container)
  3. meta.json is written next to work/ and eval/collect.py appends one csv row
  Exit code: 0 = graded, 2 = docker/session failure (row still written with
  status failed/timeout unless -NoCollect), 3 = setup error.
  The runs root can be moved with $env:LLMCH_RUNS_DIR (default <repo>/runs).
#>
param(
    [string]$Stage = "S0",
    [ValidateSet("E1", "E2", "E3", "E4", "E5")] [string]$Block = "E1",
    [ValidateSet("H0", "H1", "H2", "H2-min", "H2-full", "H2-strict", "H3", "H4", "H4-blind")] [string]$Harness = "H2",
    [ValidateSet("haiku", "sonnet", "opus", "fable")] [string]$Model = "sonnet",
    [ValidateSet("aes", "aria", "seed")] [string]$Alg = "aes",
    [ValidateSet("plain", "avx2", "masked")] [string]$Target = "plain",
    [int]$Seed = 0,
    [int]$TimeoutSec = 1200,
    [string]$ImageTag = "2.1.321",
    [string]$Csv = "",
    [switch]$NoFirewall,
    [switch]$NoCollect,
    [switch]$Force
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$RunsRoot = if ($env:LLMCH_RUNS_DIR) { $env:LLMCH_RUNS_DIR } else { Join-Path $Root "runs" }
if (-not $Csv) { $Csv = Join-Path $Root "results\results.csv" }
$Python = "python"

$ModelId = @{ haiku = "claude-haiku-5-5"; sonnet = "claude-sonnet-5-5"; opus = "claude-opus-5-5"; fable = "claude-fable-5-2" }[$Model]
$MaxTurns = if ($Harness -eq "H0") { 1 } elseif ($Target -in @("avx2", "masked")) { 60 } else { 30 }
# AVX2 / masked runs write more code and iterate on the bench / leak sensor: longer budget
# (decisions 2026-11-12, 2026-11-28)
if ($Target -in @("avx2", "masked") -and -not $PSBoundParameters.ContainsKey("TimeoutSec")) { $TimeoutSec = 1800 }
$Tools = if ($Harness -eq "H0") { "none" } else { "Bash,Read,Write,Edit" }

$RunId = "$Stage-$Block-$Harness-$Model-$Alg-$Target-$Seed"
$RunDir = Join-Path (Join-Path $RunsRoot $Block) $RunId
$Work = Join-Path $RunDir "work"
$Home2 = Join-Path $RunDir "home"

if ((Test-Path (Join-Path $RunDir "result.json")) -and -not $Force) {
    Write-Host "[$RunId] already graded - use -Force to redo"
    exit 0
}
if (Test-Path $RunDir) { Remove-Item -Recurse -Force $RunDir }
New-Item -ItemType Directory -Force $RunDir | Out-Null
New-Item -ItemType Directory -Force $Home2 | Out-Null

# 1. harness directory
& $Python -I (Join-Path $Root "harness\gen.py") $Harness $Alg $Target --out $Work | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "[$RunId] gen.py failed"; exit 3 }

# 2. credentials: CLAUDE_CODE_OAUTH_TOKEN env > ~/.claude/.credentials.json access token > ANTHROPIC_API_KEY
$EnvArgs = @()
$Token = $env:CLAUDE_CODE_OAUTH_TOKEN
if (-not $Token) {
    $CredFile = Join-Path $env:USERPROFILE ".claude\.credentials.json"
    if (Test-Path $CredFile) {
        # The access token lives ~8 h; the host has no `claude` CLI to refresh it.  When it is
        # within 15 min of expiry, let Claude Code inside the image refresh it (one trivial
        # headless call on a COPY of the file, then copy the file back).  Decision 2026-11-12.
        try {
            $cred = Get-Content $CredFile -Raw | ConvertFrom-Json
            $expMs = [double]$cred.claudeAiOauth.expiresAt
            $nowMs = [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())
            if ($cred.claudeAiOauth.refreshToken -and ($expMs - $nowMs) -lt 900000) {
                $tmpHome = Join-Path $env:TEMP ("claude-refresh-" + [guid]::NewGuid().ToString("N"))
                New-Item -ItemType Directory -Force (Join-Path $tmpHome ".claude") | Out-Null
                Copy-Item $CredFile (Join-Path $tmpHome ".claude\.credentials.json") -Force
                Write-Host "[$RunId] OAuth token expires in $([int](($expMs - $nowMs)/60000)) min - refreshing via the image"
                & docker run --rm -v "${tmpHome}:/home/node" -e HOME=/home/node -w /tmp "llm-crypto-harness:$ImageTag" `
                    sh -c "claude -p 'reply with the single word ok' --model claude-haiku-5-5 --max-turns 1 --tools '' > /dev/null 2>&1" | Out-Null
                $newFile = Join-Path $tmpHome ".claude\.credentials.json"
                try {
                    $newExp = [double]((Get-Content $newFile -Raw | ConvertFrom-Json).claudeAiOauth.expiresAt)
                    if ($newExp -gt $expMs) { Copy-Item $newFile $CredFile -Force; Write-Host "[$RunId] token refreshed" }
                    else { Write-Host "[$RunId] token refresh did not produce a newer token" }
                } catch { Write-Host "[$RunId] token refresh failed: $_" }
                Remove-Item $tmpHome -Recurse -Force -ErrorAction SilentlyContinue
            }
        } catch { }
        try { $Token = (Get-Content $CredFile -Raw | ConvertFrom-Json).claudeAiOauth.accessToken } catch { $Token = $null }
    }
}
if ($Token) { $EnvArgs += @("-e", "CLAUDE_CODE_OAUTH_TOKEN=$Token") }
elseif ($env:ANTHROPIC_API_KEY) { $EnvArgs += @("-e", "ANTHROPIC_API_KEY=$($env:ANTHROPIC_API_KEY)") }
else { Write-Host "[$RunId] no credentials (CLAUDE_CODE_OAUTH_TOKEN / .credentials.json / ANTHROPIC_API_KEY)"; exit 3 }

$StartedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$Meta = [ordered]@{
    run_id = $RunId; stage = $Stage; block = $Block; harness = $Harness; model = $Model; model_id = $ModelId
    alg = $Alg; target = $Target; seed = $Seed; started_at = $StartedAt; image = "llm-crypto-harness:$ImageTag"
    max_turns = $MaxTurns; tools = $Tools; firewall = (-not $NoFirewall.IsPresent); timeout_sec = $TimeoutSec
}
[System.IO.File]::WriteAllText((Join-Path $RunDir "meta.json"), ($Meta | ConvertTo-Json), (New-Object System.Text.UTF8Encoding $false))

# 3. docker run (stdout/stderr of run-session.sh -> docker.log; transcript is written inside the container)
$WorkMount = ($Work -replace '\\', '/')
$HomeMount = ($Home2 -replace '\\', '/')
$SessionArgs = @($Alg, $ModelId, $MaxTurns, $Tools, $TimeoutSec)
if ($NoFirewall) { $SessionArgs += "--no-firewall" }
$DockerArgs = @("run", "--rm", "--name", "llmch-$RunId", "--cap-add", "NET_ADMIN",
    "-e", "HOME=/home/node") + $EnvArgs + @(
    "-v", "${WorkMount}:/work", "-v", "${HomeMount}:/home/node", "-w", "/work",
    "llm-crypto-harness:$ImageTag", "/usr/local/bin/run-session.sh") + $SessionArgs
Write-Host "[$RunId] docker run ... ($ModelId, max_turns=$MaxTurns, tools=$Tools, firewall=$(-not $NoFirewall))"
$DockerLog = Join-Path $RunDir "docker.log"
# H4-blind: the sensor runs on the host; eval/leak_server.py answers the container's
# `make leak` requests through work/leak/.queue (decision 2026-11-28, block E5)
$LeakServer = $null
if ($Harness -eq "H4-blind") {
    $LeakServer = Start-Process -FilePath $Python -ArgumentList @("-I", (Join-Path $Root "eval\leak_server.py"), "--work", $Work, "--alg", $Alg, "--log", (Join-Path $RunDir "leak_server.log")) -WindowStyle Hidden -PassThru
    Write-Host "[$RunId] leak_server pid $($LeakServer.Id)"
}
$sw = [System.Diagnostics.Stopwatch]::StartNew()
# stderr of the container (e.g. the snapshot poller losing a race with the model's Write:
# "sha256sum: aria.c: No such file or directory") must not become a terminating error under
# $ErrorActionPreference = "Stop" - that killed run_all once in E5 (2026-11-29 00:36).
$eapSaved = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& docker @DockerArgs 2>&1 | Tee-Object -FilePath $DockerLog | Out-Null
$DockerExit = $LASTEXITCODE
$ErrorActionPreference = $eapSaved
$sw.Stop()
if ($LeakServer) {
    Start-Sleep -Seconds 2
    if (-not $LeakServer.HasExited) { Stop-Process -Id $LeakServer.Id -Force -ErrorAction SilentlyContinue }
}
Write-Host ("[$RunId] container exit={0} after {1:N0}s" -f $DockerExit, $sw.Elapsed.TotalSeconds)

$Status = 0
if ($DockerExit -ne 0) { $Status = 2 }
if (-not (Test-Path (Join-Path $Work "run.json"))) {
    # container never reached run-session.sh's end (docker error, auth, kill): synthesize run.json
    $rj = [ordered]@{ exit_code = $DockerExit; wall_sec = [math]::Round($sw.Elapsed.TotalSeconds, 3); timed_out = $false
        claude_code_version = ""; started_at = $StartedAt; note = "run.json synthesized by run_one.ps1" }
    [System.IO.File]::WriteAllText((Join-Path $Work "run.json"), ($rj | ConvertTo-Json), (New-Object System.Text.UTF8Encoding $false))
    $Status = 2
}

# 4. grade
if (-not $NoCollect) {
    & $Python -I (Join-Path $Root "eval\collect.py") $Work --csv $Csv
    if ($LASTEXITCODE -ne 0) { Write-Host "[$RunId] collect.py failed"; if ($Status -eq 0) { $Status = 2 } }
}
exit $Status
