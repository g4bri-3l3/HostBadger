# HostBadger reporting: the HTML report, the findings CSV, JSON Lines for a SIEM, and the comparison
# with a previous run. One report covers one host or a whole fleet.

function Export-FindingsCsv {
    param($Findings, [string]$Path)
    $rows = @($Findings | Select-Object Severity, Type, Title, Category, Host, Object, Detail, Mitre, Cis, CisBenchmark, Found, Expected, Attacks, Tools)
    if ($rows.Count -eq 0) {
        # Keep the header, so that -CompareTo still works against a clean run.
        'Severity,Type,Title,Category,Host,Object,Detail,Mitre,Cis,CisBenchmark,Found,Expected,Attacks,Tools' | Set-Content -LiteralPath $Path -Encoding UTF8
        return
    }
    $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
}

function Get-FindingKey {
    param($Finding)
    return "$($Finding.Type)|$($Finding.Host)|$($Finding.Object)".ToLower()
}

function Get-FindingId {
    # The same check on the same host and object gets the same id in every run.
    param($Finding)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes((Get-FindingKey $Finding)))
        return (-join ($bytes[0..7] | ForEach-Object { $_.ToString('x2') }))
    }
    finally { $sha.Dispose() }
}

function Get-FindingsComparison {
    param($Findings, [string]$PreviousCsv)
    $prev = @(Import-Csv -LiteralPath $PreviousCsv)
    $prevMap = @{}; foreach ($p in $prev) { $prevMap[(Get-FindingKey $p)] = $p }
    $curMap = @{}; foreach ($c in $Findings) { $curMap[(Get-FindingKey $c)] = $c }
    # A host that is missing from this run isn't "resolved". It just wasn't collected.
    $hostsNow = @{}; foreach ($c in $Findings) { $hostsNow["$($c.Host)".ToLower()] = $true }
    foreach ($h in $script:RunHosts) { $hostsNow["$h".ToLower()] = $true }
    return [PSCustomObject]@{
        New          = @($Findings | Where-Object { -not $prevMap.ContainsKey((Get-FindingKey $_)) })
        Resolved     = @($prev | Where-Object { -not $curMap.ContainsKey((Get-FindingKey $_)) -and $hostsNow.ContainsKey("$($_.Host)".ToLower()) })
        Persisting   = @($Findings | Where-Object { $prevMap.ContainsKey((Get-FindingKey $_)) })
        PreviousPath = $PreviousCsv
    }
}

# Score history (-History): one CSV line per host and snapshot, so the report shows how each host's score
# moved over many runs and not only against the previous one (-CompareTo). A snapshot analyzed again
# replaces its line (same host, same collection time: a new policy or catalog gives a new score for the
# same day); each host keeps its newest $script:HistoryMaxPoints lines. Host names have no commas.
$script:HistoryMaxPoints = 100
$script:HistoryHeader = 'host,collected_utc,score,grade,critical,high,medium,low,findings,not_evaluated,tool_version'

function Read-ScoreHistory {
    # host (upper case) -> list of points, oldest first. $null when the file is not a score history.
    param([string]$Path)
    $byHost = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $byHost }
    $lines = [System.IO.File]::ReadAllLines($Path)
    if ($lines.Count -eq 0) { return $byHost }
    if ($lines[0].TrimStart([char]0xFEFF) -ne $script:HistoryHeader) { return $null }
    for ($i = 1; $i -lt $lines.Count; $i++) {
        $c = $lines[$i].Split(',')
        if ($c.Count -lt 11 -or $c[2] -notmatch '^\d+$') { continue }
        $date = ConvertTo-UtcDate $c[1]
        if (-not $date) { continue }
        $k = $c[0].ToUpper()
        if (-not $byHost.ContainsKey($k)) { $byHost[$k] = New-Object System.Collections.Generic.List[object] }
        $byHost[$k].Add([PSCustomObject]@{ Host = $c[0]; Collected = $date; Score = [int]$c[2]; Grade = $c[3]; Critical = [int]$c[4]; High = [int]$c[5]; Medium = [int]$c[6]; Low = [int]$c[7]; Findings = [int]$c[8]; NotEvaluated = [int]$c[9]; ToolVersion = $c[10] })
    }
    return $byHost
}

function Update-ScoreHistory {
    # Adds this run to the history file and returns host name -> trend: Points (oldest first, this run
    # included), Previous (the newest point collected before this snapshot, or $null) and Change.
    param([string]$Path, $Hosts, [hashtable]$ActiveByHost, [string]$ToolVersion)
    $byHost = Read-ScoreHistory $Path
    if ($null -eq $byHost) { Write-Warning "$Path is not a HostBadger score history (first line: $script:HistoryHeader): left as it is, no score trend."; return $null }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    foreach ($h in $Hosts) {
        $k = "$($h.Name)".ToUpper()
        if (-not $byHost.ContainsKey($k)) { $byHost[$k] = New-Object System.Collections.Generic.List[object] }
        $hf = @(Get-HostItems $ActiveByHost $h.Name)
        $sev = @{}; foreach ($s in 'Critical', 'High', 'Medium', 'Low') { $sev[$s] = @($hf | Where-Object { $_.Severity -eq $s }).Count }
        $when = ([datetime]$h.CollectedUtc).ToUniversalTime()
        $stamp = $when.ToString('yyyy-MM-ddTHH:mm:ss', $inv)
        $kept = @($byHost[$k] | Where-Object { $_.Collected.ToString('yyyy-MM-ddTHH:mm:ss', $inv) -ne $stamp })
        $byHost[$k] = New-Object System.Collections.Generic.List[object]
        foreach ($p in $kept) { $byHost[$k].Add($p) }
        $byHost[$k].Add([PSCustomObject]@{ Host = "$($h.Name)"; Collected = $when; Score = [int]$h.Score.Score; Grade = "$($h.Score.Grade)"; Critical = $sev.Critical; High = $sev.High; Medium = $sev.Medium; Low = $sev.Low; Findings = $hf.Count; NotEvaluated = @($h.NotEvaluated).Count; ToolVersion = $ToolVersion })
    }
    $out = New-Object System.Text.StringBuilder
    [void]$out.AppendLine($script:HistoryHeader)
    $trends = @{}
    foreach ($k in @($byHost.Keys | Sort-Object)) {
        $pts = @($byHost[$k] | Sort-Object Collected | Select-Object -Last $script:HistoryMaxPoints)
        foreach ($p in $pts) {
            $hn = "$($p.Host)".Replace(',', '')
            [void]$out.AppendLine((@($hn, $p.Collected.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv), $p.Score, $p.Grade, $p.Critical, $p.High, $p.Medium, $p.Low, $p.Findings, $p.NotEvaluated, $p.ToolVersion) -join ','))
        }
        $trends[$k] = $pts
    }
    [System.IO.File]::WriteAllText($Path, $out.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    $result = @{}
    foreach ($h in $Hosts) {
        $pts = @($trends["$($h.Name)".ToUpper()])
        $when = ([datetime]$h.CollectedUtc).ToUniversalTime()
        $prev = @($pts | Where-Object { $_.Collected -lt $when.AddSeconds(-1) }) | Select-Object -Last 1
        $result["$($h.Name)"] = [PSCustomObject]@{ Points = $pts; Previous = $prev; Change = $(if ($prev) { [int]$h.Score.Score - $prev.Score } else { $null }) }
    }
    return $result
}

function Get-TrendSvg {
    # A small line of the score over the runs (0 to 100), the last point marked.
    param($Points, [int]$Width = 96, [int]$Height = 24)
    $pts = @($Points)
    if ($pts.Count -lt 2) { return '' }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $xy = for ($i = 0; $i -lt $pts.Count; $i++) {
        $x = 2 + ($Width - 4) * $i / ($pts.Count - 1)
        $y = 2 + ($Height - 4) * (100 - [Math]::Max(0, [Math]::Min(100, $pts[$i].Score))) / 100
        "$($x.ToString('0.#', $inv)),$($y.ToString('0.#', $inv))"
    }
    $last = $xy[$xy.Count - 1].Split(',')
    $label = (@($pts | ForEach-Object { "$($_.Collected.ToString('yyyy-MM-dd')) $($_.Score)" }) -join ', ')
    return "<svg class='trend' viewBox='0 0 $Width $Height' width='$Width' height='$Height' role='img' aria-label='Score over the runs: $(ConvertTo-HtmlSafe $label)'><title>$(ConvertTo-HtmlSafe $label)</title>" +
    "<polyline points='$($xy -join ' ')' fill='none' stroke='#5F5A51' stroke-width='1.5' stroke-linejoin='round'/>" +
    "<circle cx='$($last[0])' cy='$($last[1])' r='2.5' fill='#161513'/></svg>"
}

function Get-TrendText {
    # "+5 since 2026-09-01 (6 runs)" for the hosts table and the console.
    param($Trend)
    if (-not $Trend -or -not $Trend.Previous) { return '' }
    $sign = if ($Trend.Change -gt 0) { '+' } elseif ($Trend.Change -lt 0) { '' } else { '&plusmn;' }
    return "$sign$($Trend.Change) since $($Trend.Previous.Collected.ToString('yyyy-MM-dd')) ($(@($Trend.Points).Count) runs)"
}

# One JSON object per line, for any SIEM. The event_type is finding, resolved, or host_summary (one
# per host, with the score, the counts and the checks not evaluated). SIEM searches depend on these
# fields, so add fields but never rename or remove them.
$script:SeverityScore = @{ Critical = 4; High = 3; Medium = 2; Low = 1 }

function Export-FindingsJsonl {
    param($Findings, $Hosts, [string]$Path, [string]$ToolVersion, $Comparison = $null)
    $sb = New-Object System.Text.StringBuilder
    $byHost = @{}; foreach ($h in $Hosts) { $byHost[$h.Name.ToLower()] = $h }
    $newKeys = @{}
    if ($Comparison) { foreach ($n in @($Comparison.New)) { $newKeys[(Get-FindingKey $n)] = $true } }
    $base = {
        param([string]$EventType, [string]$HostName)
        $h = $byHost["$HostName".ToLower()]
        [ordered]@{
            time         = $(if ($h) { $h.CollectedUtc.ToString('o') } else { $null })
            event_type   = $EventType
            run_id       = $(if ($h) { "$($h.Name)-$($h.CollectedUtc.ToString('yyyyMMddHHmmss'))" } else { $null })
            tool         = 'HostBadger'
            tool_version = $ToolVersion
            host         = $HostName
            host_role    = $(if ($h) { $h.Role } else { $null })
        }
    }
    foreach ($f in $Findings) {
        $o = & $base 'finding' $f.Host
        $o['severity'] = $f.Severity
        $o['severity_score'] = $script:SeverityScore[$f.Severity]
        $o['check'] = $f.Type
        $o['title'] = $f.Title
        $o['category'] = $f.Category
        $o['object'] = $f.Object
        $o['detail'] = $f.Detail
        $o['mitre'] = $f.Mitre
        $o['cis'] = $f.Cis
        $o['cis_benchmark'] = $(if ($f.CisBenchmark) { $f.CisBenchmark } else { $null })
        # The value on the host and the value the framework requires (CIS or STIG), when the check knows them.
        $o['found'] = $(if ($f.Found) { $f.Found } else { $null })
        $o['expected'] = $(if ($f.Expected) { $f.Expected } else { $null })
        $o['fix_available'] = [bool]($script:FixTypes -and $script:FixTypes.ContainsKey($f.Type))
        $o['finding_id'] = Get-FindingId $f
        $o['status'] = $(if (-not $Comparison) { $null } elseif ($newKeys.ContainsKey((Get-FindingKey $f))) { 'new' } else { 'persisting' })
        # What an attacker can do with it (the check's "Attacks it enables").
        $o['attacks'] = $(if ($f.Attacks) { $f.Attacks } else { $null })
        # Offensive tooling publicly associated with the weakness (for defenders to expect and detect).
        $o['tools'] = $(if ($f.Tools) { $f.Tools } else { $null })
        [void]$sb.AppendLine(($o | ConvertTo-Json -Compress -Depth 3))
    }
    if ($Comparison) {
        foreach ($r in @($Comparison.Resolved)) {
            $o = & $base 'resolved' $r.Host
            $o['severity'] = $r.Severity
            $o['severity_score'] = $script:SeverityScore["$($r.Severity)"]
            $o['check'] = $r.Type
            $o['title'] = $r.Title
            $o['object'] = $r.Object
            $o['finding_id'] = Get-FindingId $r
            $o['status'] = 'resolved'
            [void]$sb.AppendLine(($o | ConvertTo-Json -Compress -Depth 3))
        }
    }
    $findingsByHost = Group-ByHost $Findings
    foreach ($h in $Hosts) {
        $o = & $base 'host_summary' $h.Name
        $hf = @(Get-HostItems $findingsByHost $h.Name)
        $o['score'] = $h.Score.Score
        $o['grade'] = $h.Score.Grade
        $o['os'] = $h.Os
        $o['findings'] = $hf.Count
        foreach ($s in 'Critical', 'High', 'Medium', 'Low') { $o[$s.ToLower()] = @($hf | Where-Object { $_.Severity -eq $s }).Count }
        $o['not_evaluated'] = @($h.NotEvaluated).Count
        $o['not_evaluated_checks'] = [string[]]@($h.NotEvaluated | ForEach-Object { $_.Type })
        # The checks the organization's policy (-PolicyFile) turned off on this host.
        $o['policy_disabled_checks'] = [string[]]@($h.PolicyOff | Where-Object { $_ })
        $o['collected_as_system'] = $h.AsSystem
        # With -History: the score of the newest earlier snapshot of this host, the change since, and how
        # many runs the history holds for it.
        if ($h.Trend) {
            $o['score_previous'] = $(if ($h.Trend.Previous) { $h.Trend.Previous.Score } else { $null })
            $o['score_previous_collected'] = $(if ($h.Trend.Previous) { $h.Trend.Previous.Collected.ToString('o') } else { $null })
            $o['score_change'] = $h.Trend.Change
            $o['score_history_points'] = @($h.Trend.Points).Count
        }
        # The EDR agents found among the services, as name:state (empty list if none, null if the services were not collected).
        $o['edr'] = $(if ($h.EdrKnown) { [string[]]@(@($h.Edr) | ForEach-Object { "$($_.Name):$($_.State)" }) } else { $null })
        # Essential Eight maturity level per strategy from what the host shows (null: not visible from a
        # host or not applicable); e8_capped lists the strategies where the next level could not be judged.
        if ($h.E8) {
            $lv = [ordered]@{}; foreach ($k in $h.E8.Keys) { $lv[$k] = $h.E8[$k].Level }
            $o['e8_levels'] = $lv
            $o['e8_capped'] = [string[]]@($h.E8.Keys | Where-Object { $h.E8[$_].Capped })
        }
        # Bloatware and telemetry: found / none / na / unknown, never "none" for what could not be judged.
        if ($h.Privacy) {
            $o['bloatware_state'] = "$($h.Privacy.Bloatware.State)"
            $o['bloatware_count'] = [int]$h.Privacy.Bloatware.Count
            $o['telemetry_state'] = "$($h.Privacy.Telemetry.State)"
            $o['telemetry_level'] = $(if ($null -ne $h.Privacy.Telemetry.Level) { [int]$h.Privacy.Telemetry.Level } else { $null })
        }
        # Recent attacks (data\recent-attacks.json): the vectors a check of this host reports something
        # for, and how many of them could be judged at all on it. Exposed is the condition, not the
        # attack.
        $raHost = @(Get-RecentAttackCoverage -Hosts @($h) -Findings $hf)
        if ($raHost.Count) {
            $o['recent_attacks_exposed'] = [string[]]@($raHost | Where-Object { @($_.Exposed).Count -gt 0 } | ForEach-Object { $_.Name })
            $o['recent_attacks_judged'] = @($raHost | Where-Object { @($_.Unknown).Count -eq 0 }).Count
            $o['recent_attacks_total'] = $raHost.Count
        }
        # Attack paths (data\attack-paths.json): the chains every stage of which has an enabling
        # condition on this host (complete), the ones with some stages open, and how many could be
        # judged here at all. A complete chain is evidence, not proof that anyone walked it.
        $apHost = @(Get-AttackPathStatus -Hosts @($h) -Findings $hf)
        if ($apHost.Count) {
            $o['attack_paths_complete'] = [string[]]@($apHost | Where-Object { @($_.Complete).Count -gt 0 } | ForEach-Object { $_.Id })
            $o['attack_paths_partial'] = @($apHost | Where-Object { @($_.Partial).Count -gt 0 }).Count
            $o['attack_paths_judged'] = @($apHost | Where-Object { @($_.Unjudged).Count -eq 0 }).Count
            $o['attack_paths_total'] = $apHost.Count
            $o['attack_paths_open_stages'] = [int](@($apHost | ForEach-Object { [int]$_.OpenSteps }) | Measure-Object -Sum).Sum
            # Per complete chain, the stage that breaks it for the fewest settings, as "<chain>:<stage>",
            # and the checks to settle for it: what a SIEM search can group the work by.
            $o['attack_paths_break'] = [string[]]@($apHost | Where-Object { $_.Break } | ForEach-Object { "$($_.Id):$($_.Break.StageId)" })
            $o['attack_paths_break_checks'] = [string[]]@(@($apHost | Where-Object { $_.Break } | ForEach-Object { @($_.Break.Checks) }) | Where-Object { $_ } | Select-Object -Unique | Sort-Object)
        }
        # NIS2 / ACN basic measures (Determinazione 379907/2025) a host shows: the requirements with a
        # finding against them, and those none of whose checks could be judged, as "<code>.<point>".
        if ($h.Acn) {
            $acnBy = @($h.Acn | Where-Object { $_.State -ne 'na' } | Group-Object { "$($_.Code).$($_.Point)" })
            $o['acn_unmet'] = [string[]]@($acnBy | Where-Object { @($_.Group | Where-Object { $_.State -eq 'unmet' }).Count } | ForEach-Object { $_.Name })
            $o['acn_not_judged'] = [string[]]@($acnBy | Where-Object { @($_.Group | Where-Object { $_.State -ne 'unknown' }).Count -eq 0 } | ForEach-Object { $_.Name })
        }
        [void]$sb.AppendLine(($o | ConvertTo-Json -Compress -Depth 3))
    }
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
}

function Get-SevPill {
    param([string]$Severity)
    return "<span class=`"sev-pill sev-pill-$($Severity.ToLower())`">$Severity</span>"
}

function Get-MitreLink {
    param([string]$Id)
    if (-not $Id) { return '' }
    return "<a href=`"https://attack.mitre.org/techniques/$($Id -replace '\.', '/')/`" target=`"_blank`" rel=`"noopener`">$Id</a>"
}

$script:BadgerAscii = @'
     _.--""--._
   .'  |    |  '.
  /    |    |    \
 |  (o)|    |(o)  |
 |     |    |     |
  \    '.__.'    /
   '._   \/   _.'
      '--..--'
'@

# Keycap palette: an ink ramp for categories (three warm/cool accents at the end for 12-way
# spread), and the keycap red / coral / amber / tint for severity.
$script:BadgerCategoryRamp = @('#161513', '#2B2925', '#45413A', '#5F5A51', '#78726A', '#8F887C', '#ABA497', '#C6BFB0', '#DDD6C8', '#8A6E4B', '#5E7384', '#9AA39C', '#6B4E71')
$script:BadgerSeverityColors = @('#E2372A', '#EF8A6F', '#F2B632', '#B9B1A1')

function Get-SvgPieChart {
    param([string[]]$Labels, [int[]]$Values, [string[]]$Colors, [int]$Size = 130, [string]$CenterLabel = '')
    $total = ($Values | Measure-Object -Sum).Sum
    if ($total -le 0) { return "<p class='meta'>No data.</p>" }
    $cx = $Size / 2; $cy = $Size / 2
    $strokeWidth = [Math]::Round($Size * 0.13, 1)
    $r = ($Size / 2) - ($strokeWidth / 2) - 1
    $circ = [Math]::Round(2 * [Math]::PI * $r, 2)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $rings = "<circle cx='$cx' cy='$cy' r='$($r.ToString($inv))' fill='none' stroke='#E7E3D8' stroke-width='$($strokeWidth.ToString($inv))' />"
    $legend = ''; $cum = 0
    for ($i = 0; $i -lt $Labels.Count; $i++) {
        $v = $Values[$i]
        if ($v -le 0) { continue }
        $seg = [Math]::Round(($v / $total) * $circ, 2)
        $off = [Math]::Round(-1 * $cum, 2)
        $rings += "<circle cx='$cx' cy='$cy' r='$($r.ToString($inv))' fill='none' stroke='$($Colors[$i % $Colors.Count])' stroke-width='$($strokeWidth.ToString($inv))' stroke-dasharray='$($seg.ToString($inv)) $($circ.ToString($inv))' stroke-dashoffset='$($off.ToString($inv))'><title>$(ConvertTo-HtmlSafe $Labels[$i]): $v</title></circle>"
        $cum += $seg
        $pct = [Math]::Round(($v / $total) * 100, 1).ToString($inv)
        $legend += "<div class='pie-legend-item'><span class='pie-legend-swatch' style='background:$($Colors[$i % $Colors.Count])'></span>$(ConvertTo-HtmlSafe $Labels[$i]) ($v, $pct%)</div>"
    }
    $svg = "<svg viewBox='0 0 $Size $Size' width='$Size' height='$Size' role='img'><g transform='rotate(-90 $cx $cy)'>$rings</g><text x='$cx' y='$($cy - 2)' text-anchor='middle' font-size='20' font-weight='600' fill='#23211C'>$total</text><text x='$cx' y='$($cy + 14)' text-anchor='middle' font-size='9' fill='#5F5A4F'>$CenterLabel</text></svg>"
    return "<div class='pie-chart-wrap'>$svg<div class='pie-legend'>$legend</div></div>"
}

function Get-ComplianceStats {
    # STIG: rules judged on the hosts against the STIG findings. CIS: the CIS-based checks that apply to
    # a host (its role, and evaluated) against the ones that fired. A check can cover several CIS rules,
    # so this counts checks, not benchmark rules.
    param($Hosts, $Findings)
    $stigEval = 0; foreach ($hostItem in @($Hosts)) { $stigEval += [int]$hostItem.StigEvaluated }
    $stigFail = [Math]::Min($stigEval, @($Findings | Where-Object { $_.Category -eq 'DISA STIG' }).Count)
    $typesByHost = @{}
    foreach ($f in @($Findings)) { if (-not $typesByHost.ContainsKey("$($f.Host)")) { $typesByHost["$($f.Host)"] = @{} }; $typesByHost["$($f.Host)"]["$($f.Type)"] = $true }
    $cisApplicable = 0; $cisFail = 0
    foreach ($hostItem in @($Hosts)) {
        $ne = @{}; foreach ($n in @($hostItem.NotEvaluated | Where-Object { $_ })) { $ne["$($n.Type)"] = $true }
        foreach ($t in @($hostItem.PolicyOff | Where-Object { $_ })) { $ne["$t"] = $true }
        $fired = $typesByHost["$($hostItem.Name)"]
        foreach ($t in $script:CheckCatalog.Keys) {
            $m = $script:CheckCatalog[$t]
            if (-not ($m.Cis -or $m.CisServer)) { continue }
            if ("$($hostItem.Role)" -ne 'unknown' -and $m.Roles -notcontains "$($hostItem.Role)") { continue }
            if ($ne.ContainsKey($t)) { continue }
            $cisApplicable++
            if ($fired -and $fired.ContainsKey($t)) { $cisFail++ }
        }
    }
    return [PSCustomObject]@{ StigEvaluated = $stigEval; StigFailed = $stigFail; CisApplicable = $cisApplicable; CisFailed = $cisFail }
}

function ConvertTo-ReportSummaryJson {
    # What the report shows besides the findings, as JSON for the window's Results tab (read from the
    # HTML, so an earlier report keeps it): per host the score, the coverage, EDR, Essential Eight and
    # ACN, then the exceptions, the comparison with an earlier run, the fix scripts and the AI summary.
    param($Hosts, $Split, $Comparison, $Compliance, [string]$ToolVersion, $AiResult, $Remediation, [int]$HiddenCis, [int]$HiddenStig)
    $active = @($Split.Active)
    $hostList = New-Object System.Collections.Generic.List[object]
    $activeByHost = Group-ByHost $active
    foreach ($hostItem in @($Hosts)) {
        $mine = @(Get-HostItems $activeByHost $hostItem.Name)
        $sev = [ordered]@{}; foreach ($s in 'Critical', 'High', 'Medium', 'Low') { $sev[$s] = @($mine | Where-Object { $_.Severity -eq $s }).Count }
        $e8 = New-Object System.Collections.Generic.List[object]
        if ($hostItem.E8) {
            foreach ($k in @($hostItem.E8.Keys)) {
                $v = $hostItem.E8[$k]
                if ($null -eq $v) { continue }
                $e8.Add([ordered]@{ strategy = "$($script:E8Strategies[$k].Label)"; level = [int]$v.Level; capped = [bool]$v.Capped; notApplicable = [bool]$v.NotApplicable; note = "$($script:E8Strategies[$k].Note)" })
            }
        }
        $acn = $null
        if ($hostItem.Acn) {
            $rows = @($hostItem.Acn | Where-Object { $_.State -ne 'na' })
            $acn = [ordered]@{ met = @($rows | Where-Object { $_.State -eq 'met' }).Count; unmet = @($rows | Where-Object { $_.State -eq 'unmet' }).Count; unknown = @($rows | Where-Object { $_.State -eq 'unknown' }).Count }
        }
        # DISA STIG by product, as in the dashboard: rules judged and how many of them failed.
        $stig = @(foreach ($t in @($script:StigTypeLabel.Keys)) {
                $ev = if ($hostItem.StigByType) { [int]$hostItem.StigByType[$t] } else { 0 }
                if ($ev -le 0) { continue }
                [ordered]@{ product = "$(Get-StigTypeLabel $t)"; evaluated = $ev; failed = [Math]::Min($ev, @($mine | Where-Object { $_.Type -eq $t }).Count) }
            })
        $collected = if ($hostItem.CollectedUtc) { ([datetime]$hostItem.CollectedUtc).ToString('yyyy-MM-dd HH:mm') + ' UTC' } else { '' }
        $hostList.Add([ordered]@{
                name = "$($hostItem.Name)"; role = "$($hostItem.Role)"; os = "$($hostItem.Os)"; collected = $collected
                collectedAs = $(if ($hostItem.AsSystem) { 'SYSTEM' } elseif ($hostItem.AsAdmin) { 'administrator' } else { 'standard user' })
                score = $(if ($hostItem.Score) { [int]$hostItem.Score.Score } else { $null }); grade = $(if ($hostItem.Score) { "$($hostItem.Score.Grade)" } else { '' })
                checksTriggered = $(if ($hostItem.Score) { [int]$hostItem.Score.ChecksTriggered } else { 0 })
                findings = $mine.Count; severity = $sev
                notEvaluated = @(@($hostItem.NotEvaluated | Where-Object { $_ }) | ForEach-Object { [ordered]@{ title = "$($_.Title)"; reason = "$($_.Reason)" } })
                edr = @(@($hostItem.Edr | Where-Object { $_ }) | ForEach-Object { [ordered]@{ name = "$($_.Name)"; state = "$($_.State)" } })
                edrKnown = [bool]$hostItem.EdrKnown
                softwareCount = @($hostItem.Software).Count
                stigEvaluated = [int]$hostItem.StigEvaluated; stig = $stig
                updatesSource = "$($hostItem.UpdatesSource)"
                e8 = $e8.ToArray(); acn = $acn
                privacy = $(if ($hostItem.Privacy) {
                        [ordered]@{
                            bloatware = [ordered]@{ state = "$($hostItem.Privacy.Bloatware.State)"; count = [int]$hostItem.Privacy.Bloatware.Count; items = [string[]]@($hostItem.Privacy.Bloatware.Items) }
                            telemetry = [ordered]@{ state = "$($hostItem.Privacy.Telemetry.State)"; level = $(if ($null -ne $hostItem.Privacy.Telemetry.Level) { [int]$hostItem.Privacy.Telemetry.Level } else { $null }); text = "$($hostItem.Privacy.Telemetry.Text)"; service = "$($hostItem.Privacy.Telemetry.Service)" }
                        }
                    } else { $null })
                recentAttacks = $(
                    $raH = @(Get-RecentAttackCoverage -Hosts @($hostItem) -Findings $mine)
                    [ordered]@{
                        exposed = [string[]]@($raH | Where-Object { @($_.Exposed).Count -gt 0 } | ForEach-Object { $_.Name })
                        judged  = @($raH | Where-Object { @($_.Unknown).Count -eq 0 }).Count
                        total   = $raH.Count
                    })
                attackPaths = $(
                    $apH = @(Get-AttackPathStatus -Hosts @($hostItem) -Findings $mine)
                    [ordered]@{
                        complete = [string[]]@($apH | Where-Object { @($_.Complete).Count -gt 0 } | ForEach-Object { $_.Name })
                        partial  = @($apH | Where-Object { @($_.Partial).Count -gt 0 }).Count
                        judged   = @($apH | Where-Object { @($_.Unjudged).Count -eq 0 }).Count
                        total    = $apH.Count
                        # The complete chains stage by stage, with the checks that opened each stage:
                        # what -AiReport reads back to build the same prompt as the analysis. Ids, not
                        # titles: a chain named "Domain controller taken from the network" would have
                        # the word Domain replaced by a token before the prompt is sent.
                        chains   = @(@($apH | Where-Object { @($_.Complete).Count -gt 0 }) | ForEach-Object {
                                $br = $_.Break
                                [ordered]@{
                                    id          = "$($_.Id)"
                                    stages      = @(@($_.Steps | Where-Object { $_.State -eq 'open' }) | ForEach-Object { [ordered]@{ stage = "$($_.StageId)"; checks = [string[]]@($_.HitChecks) } })
                                    # The stage that breaks the chain for the fewest settings, and what it
                                    # costs: the prompt of -AiReport says the same as the analysis' own.
                                    'break'     = $(if ($br) { "$($br.StageId)" } else { '' })
                                    breakChecks = [string[]]@(if ($br) { @($br.Checks) })
                                    breakFixes  = $(if ($br) { [int]$br.FixCount } else { 0 })
                                }
                            })
                    })
                trend = $(if ($hostItem.Trend) { @(@($hostItem.Trend.Points) | ForEach-Object { [ordered]@{ collected = $_.Collected.ToString('yyyy-MM-dd HH:mm') + ' UTC'; score = [int]$_.Score; grade = "$($_.Grade)" } }) } else { @() })
                scoreChange = $(if ($hostItem.Trend -and $hostItem.Trend.Previous) { [int]$hostItem.Trend.Change } else { $null })
                scorePreviousCollected = $(if ($hostItem.Trend -and $hostItem.Trend.Previous) { $hostItem.Trend.Previous.Collected.ToString('yyyy-MM-dd HH:mm') + ' UTC' } else { '' })
            })
    }
    $sum = [ordered]@{
        format = 1; toolVersion = $ToolVersion
        hosts = $hostList.ToArray()
        compliance = [ordered]@{ stigEvaluated = [int]$Compliance.StigEvaluated; stigFailed = [int]$Compliance.StigFailed; cisApplicable = [int]$Compliance.CisApplicable; cisFailed = [int]$Compliance.CisFailed }
        hidden = [ordered]@{ cis = $HiddenCis; stig = $HiddenStig }
        exceptions = [ordered]@{
            accepted = @(@($Split.Accepted | Where-Object { $_ }) | ForEach-Object { [ordered]@{ type = "$($_.Finding.Type)"; title = "$($_.Finding.Title)"; host = "$($_.Finding.Host)"; object = "$($_.Finding.Object)"; reason = "$($_.Exception.reason)"; owner = "$($_.Exception.owner)"; expires = "$($_.Exception.expires)" } })
            expired = @(@($Split.Expired | Where-Object { $_ }) | ForEach-Object { [ordered]@{ type = "$($_.type)"; host = "$($_.host)"; object = "$($_.object)"; expires = "$($_.expires)" } })
        }
        comparison = $null; remediation = @(); ai = $null
    }
    if ($Comparison) {
        $sum.comparison = [ordered]@{
            previous = "$(if ($Comparison.PreviousPath) { Split-Path -Leaf $Comparison.PreviousPath })"
            new = @($Comparison.New).Count; persisting = @($Comparison.Persisting).Count
            resolved = @(@($Comparison.Resolved | Where-Object { $_ }) | ForEach-Object { [ordered]@{ severity = "$($_.Severity)"; title = "$($_.Title)"; host = "$($_.Host)"; object = "$($_.Object)"; type = "$($_.Type)" } })
            # The new findings the AI prompt lists (its first 30), for an AI step on this report later.
            newItems = @(@($Comparison.New | Where-Object { $_ } | Select-Object -First 30) | ForEach-Object { [ordered]@{ severity = "$($_.Severity)"; type = "$($_.Type)"; host = "$($_.Host)"; object = "$($_.Object)" } })
        }
    }
    if ($Remediation) { $sum.remediation = @(@($Remediation | Where-Object { $_ }) | ForEach-Object { [ordered]@{ host = "$($_.Host)"; file = "$($_.File)"; actions = [int]$_.Actions; fixable = [int]$_.Fixable; notFixable = [int]$_.NotFixable } }) }
    if ($AiResult) { $sum.ai = Get-ReportAiSummary $AiResult }
    return (ConvertTo-ReportJsonText $sum)
}

function Get-ReportAiSummary {
    # The "ai" key of the report's summary, the last key of it (Add-AiSectionToReportHtml relies on that).
    param($AiResult)
    return [ordered]@{
        model = "$($AiResult.Model)"; summary = "$($AiResult.ExecutiveSummary)"
        quickWins = @(@($AiResult.QuickWins | Where-Object { $_ }) | ForEach-Object { "$_" })
        plan = @(@($AiResult.RemediationPlan | Where-Object { $_ }) | ForEach-Object { [ordered]@{ title = "$($_.Title)"; effort = "$($_.Effort)"; rationale = "$($_.Rationale)" } })
    }
}

function ConvertTo-ReportJsonText {
    # "</" would close the script element early; "<\/" is the same string in JSON.
    # Windows PowerShell 5.1 writes an empty array inside a hashtable as {} (nothing here is an empty object).
    param($Value)
    return ((ConvertTo-Json -InputObject $Value -Depth 8 -Compress) -replace '</', '<\/' -replace '":\{\}', '":[]')
}

$script:ReportSummaryMark = '<script type="application/json" id="hostbadger-summary">'

function Import-ReportForAi {
    # What the AI prompt needs, read back from a report on disk (its summary block and its CSV): nothing
    # is analyzed, no catalog is read. Throws with the reason when the report cannot serve.
    param([string]$Path)
    $csv = $Path -replace '(?i)\.html?$', '.csv'
    if ($csv -eq $Path -or -not (Test-Path -LiteralPath $csv)) { throw "its findings file is missing ($csv)." }
    $html = [System.IO.File]::ReadAllText($Path)
    $i = $html.LastIndexOf($script:ReportSummaryMark)
    $end = if ($i -ge 0) { $html.IndexOf('</script>', $i) } else { -1 }
    if ($end -lt 0) { throw 'it has no summary of its hosts (written by an earlier HostBadger, or a page of one host only). Analyze the snapshot again.' }
    $start = $i + $script:ReportSummaryMark.Length
    $summary = $html.Substring($start, $end - $start) | ConvertFrom-Json
    if (@($summary.hosts).Count -eq 0) { throw 'it lists no host.' }
    # The summary names a check by its title; reports of 2.3 and earlier have no type in the comparison.
    $byTitle = @{}; foreach ($t in @($script:CheckCatalog.Keys)) { $byTitle["$($script:CheckCatalog[$t].Title)"] = $t }
    $hostList = New-Object System.Collections.Generic.List[object]
    foreach ($x in @($summary.hosts)) {
        $ne = @(foreach ($n in @($x.notEvaluated | Where-Object { $_ })) {
                if ($byTitle.ContainsKey("$($n.title)")) { [PSCustomObject]@{ Host = "$($x.name)"; Type = $byTitle["$($n.title)"]; Title = "$($n.title)"; Reason = "$($n.reason)" } }
            })
        # The attack paths complete on this host, as the analysis computed them: the AI prompt says the
        # same thing here as it does after an analysis (the regression compares the two).
        $chains = @(@($x.attackPaths.chains | Where-Object { $_ }) | ForEach-Object {
                # A report written before the break was computed has no "break" here: the chain then
                # reaches the prompt without it, as that analysis' own prompt did.
                $brk = if ("$($_.break)") { [PSCustomObject]@{ StageId = "$($_.break)"; Checks = [string[]]@($_.breakChecks | Where-Object { $_ }); FixCount = [int]$_.breakFixes } } else { $null }
                [PSCustomObject]@{
                    Id     = "$($_.id)"
                    Stages = @(@($_.stages | Where-Object { $_ }) | ForEach-Object { [PSCustomObject]@{ Stage = "$($_.stage)"; Checks = [string[]]@($_.checks) } })
                    Break  = $brk
                }
            })
        $hostList.Add([PSCustomObject]@{ Name = "$($x.name)"; Role = "$($x.role)"; Os = "$($x.os)"; Collected = "$($x.collected)"; Score = [PSCustomObject]@{ Score = [int]$x.score; Grade = "$($x.grade)" }; NotEvaluated = $ne; AiChains = $chains })
    }
    $comparison = $null
    if ($summary.comparison) {
        $c = $summary.comparison
        $comparison = [PSCustomObject]@{
            New        = @(@($c.newItems | Where-Object { $_ }) | ForEach-Object { [PSCustomObject]@{ Severity = "$($_.severity)"; Type = "$($_.type)"; Host = "$($_.host)"; Object = "$($_.object)" } })
            Resolved   = @(@($c.resolved | Where-Object { $_ }) | ForEach-Object { [PSCustomObject]@{ Severity = "$($_.severity)"; Type = $(if ($_.type) { "$($_.type)" } else { "$($byTitle["$($_.title)"])" }); Host = "$($_.host)"; Object = "$($_.object)" } })
            Persisting = New-Object 'object[]' ([int]$c.persisting)
        }
    }
    return [PSCustomObject]@{ Findings = @(Import-Csv -LiteralPath $csv -Encoding UTF8); Hosts = $hostList; Comparison = $comparison }
}

function Add-AiSectionToReportHtml {
    # The AI section put into a report already written, as the analysis would have rendered it: the section
    # above the hosts, the line under the title, the summary block. An earlier AI section is replaced.
    param([string]$Html, $AiResult)
    $hostsAt = $Html.IndexOf('<details open><summary><h2>Hosts</h2>')
    if ($hostsAt -lt 0) { throw 'the hosts section of the report was not found.' }
    $old = $Html.IndexOf("<div class='ai-section'>")
    $cut = if ($old -ge 0 -and $old -lt $hostsAt) { $old } else { $hostsAt }
    $out = $Html.Substring(0, $cut) + (ConvertTo-AiSectionHtml $AiResult) + $Html.Substring($hostsAt)
    $aiMeta = " &middot; AI $(ConvertTo-HtmlSafe "$($AiResult.Model)")"
    if ($AiResult.ElapsedText) { $aiMeta += " $(ConvertTo-HtmlSafe "$($AiResult.ElapsedText)")" }
    $m = [regex]::Match($out, '<div class="meta">([^<]* &middot; analysis (?:(?! &middot; )[^<])*)(?: &middot; AI [^<]*)?</div>')
    if ($m.Success) { $out = $out.Substring(0, $m.Index) + '<div class="meta">' + $m.Groups[1].Value + $aiMeta + '</div>' + $out.Substring($m.Index + $m.Length) }
    # In the JSON text a quote inside a value is escaped, so this can only be the key itself.
    $key = ',"ai":'
    $at = $out.IndexOf($key, $out.LastIndexOf($script:ReportSummaryMark))
    $end = $out.IndexOf('</script>', $at)
    return $out.Substring(0, $at + $key.Length) + (ConvertTo-ReportJsonText (Get-ReportAiSummary $AiResult)) + '}' + $out.Substring($end)
}

function Get-RingSvg {
    # A score ring: the share of the circle that is done, the big number and a small label under it.
    # GoodAt / MidAt: where the ring turns green and amber (the score ring follows the grades).
    param([double]$Percent, [string]$Big, [string]$Small = '', [int]$Size = 120, [double]$GoodAt = 80, [double]$MidAt = 50)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $pct = [Math]::Max(0, [Math]::Min(100, $Percent))
    $color = if ($pct -ge $GoodAt) { '#6E8B5F' } elseif ($pct -ge $MidAt) { '#F2B632' } else { '#E2372A' }
    $sw = [Math]::Round($Size * 0.11, 1); $r = ($Size / 2) - ($sw / 2) - 2; $c = $Size / 2
    $circ = 2 * [Math]::PI * $r; $dash = $circ * $pct / 100
    # At 0% the round line cap would still draw a dot, which reads as a sliver of progress: draw the
    # empty ring alone.
    $arc = if ($pct -gt 0) { "<circle cx='$c' cy='$c' r='$($r.ToString($inv))' fill='none' stroke='$color' stroke-width='$($sw.ToString($inv))' stroke-linecap='round' stroke-dasharray='$($dash.ToString('0.##', $inv)) $($circ.ToString('0.##', $inv))' transform='rotate(-90 $c $c)'/>" } else { '' }
    return "<svg class='ring' viewBox='0 0 $Size $Size' width='$Size' height='$Size' role='img' aria-label='$(ConvertTo-HtmlSafe "$Big $Small".Trim())'>" +
    "<circle cx='$c' cy='$c' r='$($r.ToString($inv))' fill='none' stroke='#E7E3D8' stroke-width='$($sw.ToString($inv))'/>" +
    $arc +
    "<text x='$c' y='$($c + 2)' text-anchor='middle' font-size='$([int]($Size * 0.24))' font-weight='800' fill='#161513' font-family='Bahnschrift, Segoe UI, sans-serif'>$(ConvertTo-HtmlSafe $Big)</text>" +
    "<text x='$c' y='$($c + [int]($Size * 0.19))' text-anchor='middle' font-size='$([int]($Size * 0.09))' fill='#5F5A51' font-family='Cascadia Mono, Consolas, monospace'>$(ConvertTo-HtmlSafe $Small)</text></svg>"
}

function Get-ChainSvg {
    # The chain of one attack path: a box per stage, an arrow between them, filled by the state of that
    # stage (open: a check of it reports the condition; clean: every judged check of it is clean;
    # not judged: nothing could be said). Stages that do not apply to these hosts are left out. The
    # stage the analysis judged cheapest to close (IsBreak) is outlined: closing it breaks the chain.
    # Static markup: colours come from the stylesheet, so the chain follows the rest of the report.
    param($Steps, [int]$BoxW = 60, [int]$BoxH = 28, [int]$Gap = 13)
    $live = @(@($Steps) | Where-Object { $_ -and $_.State -ne 'na' })
    if ($live.Count -eq 0) { return '' }
    $width = ($live.Count * $BoxW) + (($live.Count - 1) * $Gap)
    $label = (@($live | ForEach-Object { "$($_.Stage): $(switch ($_.State) { 'open' { 'condition present' } 'unknown' { 'not judged' } default { 'nothing found' } })$(if ($_.IsBreak) { ', cheapest stage to close' })" }) -join '; ')
    $parts = New-Object System.Collections.Generic.List[string]
    $x = 0
    foreach ($s in $live) {
        $cls = switch ($s.State) { 'open' { 'open' } 'unknown' { 'unk' } default { 'ok' } }
        if ($s.IsBreak) { $cls += ' chain-break' }
        $what = switch ($s.State) { 'open' { 'condition present' } 'unknown' { 'not judged' } default { 'nothing found' } }
        if ($s.IsBreak) { $what += ', cheapest stage to close' }
        $parts.Add("<g class='chain-$cls'><title>$(ConvertTo-HtmlSafe "$($s.Stage): $what")</title>" +
            "<rect x='$x' y='2' width='$BoxW' height='$BoxH' rx='9' ry='9'/>" +
            "<text x='$($x + [int]($BoxW / 2))' y='$([int]($BoxH / 2) + 6)' text-anchor='middle'>$(ConvertTo-HtmlSafe $(if ($s.Short) { $s.Short } else { $s.Stage }))</text></g>")
        if ($x + $BoxW -lt $width) {
            $ax = $x + $BoxW
            $mid = [int]($BoxH / 2) + 2
            $parts.Add("<g class='chain-arrow'><line x1='$($ax + 2)' y1='$mid' x2='$($ax + $Gap - 6)' y2='$mid'/>" +
                "<polygon points='$($ax + $Gap - 7),$($mid - 3) $($ax + $Gap - 1),$mid $($ax + $Gap - 7),$($mid + 3)'/></g>")
        }
        $x += $BoxW + $Gap
    }
    return "<svg class='chain' viewBox='0 0 $width $($BoxH + 4)' width='$width' height='$($BoxH + 4)' role='img' aria-label='$(ConvertTo-HtmlSafe $label)'>$($parts.ToArray() -join '')</svg>"
}

function Get-DashBar {
    # A bar for a share done, coloured like the rings.
    param([double]$Percent)
    $cls = if ($Percent -ge 80) { '' } elseif ($Percent -ge 50) { ' class=''mid''' } else { ' class=''low''' }
    return "<span$cls style='width:$([int][Math]::Max(1, $Percent))%'></span>"
}

function Get-DashboardHtml {
    # One dashboard for a set of hosts (the fleet, or one host): the score, DISA STIG compliance by
    # product, CIS-based compliance, the Essential Eight strategies, the categories and the top risks.
    # $All: every active finding of these hosts (compliance counts hidden ones too); $Shown: what the
    # report lists.
    param($Hosts, $All, $Shown, [string]$Title)
    $H = { param($t) ConvertTo-HtmlSafe "$t" }
    $sb = New-Object System.Text.StringBuilder
    $w = { param($t) [void]$sb.AppendLine($t) }
    $hostsArr = @($Hosts)
    $scores = @($hostsArr | ForEach-Object { [int]$_.Score.Score })
    $avg = if ($scores.Count) { [int][Math]::Round(($scores | Measure-Object -Average).Average) } else { 0 }
    $grade = if ($hostsArr.Count -eq 1) { "$($hostsArr[0].Score.Grade)" } else { '' }
    $sev = @('Critical', 'High', 'Medium', 'Low'); $cnt = @{}; foreach ($s in $sev) { $cnt[$s] = @($Shown | Where-Object { $_.Severity -eq $s }).Count }
    $fixable = @($All | Where-Object { $script:FixTypes -and $script:FixTypes.ContainsKey("$($_.Type)") }).Count
    $comp = Get-ComplianceStats -Hosts $hostsArr -Findings $All
    $fired = @{}; foreach ($f in @($All)) { $fired["$($f.Host)|$($f.Type)"] = $true }
    # The verdict follows the grades (Get-HostScore): A-B good, C-D partial, E-F weak.
    $verdict = if ($avg -ge 70) { 'Good protection' } elseif ($avg -ge 40) { 'Partial protection' } else { 'Weak protection' }

    # Score panel.
    & $w "<div class='dash-hero'>$(Get-RingSvg -Percent $avg -Big "$avg" -Small '/ 100' -Size 150 -GoodAt 70 -MidAt 40)<div class='dash-hero-text'>"
    & $w "<div class='dash-kicker'>$(& $H $Title)</div><div class='dash-big'>Hardening score$(if ($grade) { " &middot; grade $(& $H $grade)" })</div>"
    & $w "<div class='dash-verdict v$([int]($avg -ge 70) + [int]($avg -ge 40))'>$verdict</div>"
    & $w "<div class='dash-sevs'>$(($sev | ForEach-Object { "<span class='sev-pill sev-pill-$($_.ToLower())'>$($cnt[$_]) $_</span>" }) -join ' ')</div>"
    & $w "<div class='meta'>Exposure checks only: the DISA STIG rules have their own panel below.</div>"
    & $w "<div class='meta'>$(@($Shown).Count) finding(s) on $($hostsArr.Count) host(s) &middot; $fixable with a reversible fix script &middot; <a href='#' onclick=""hbTab('details'); return false;"">open the details</a></div>"
    & $w '</div></div>'

    & $w "<div class='dash-grid'>"
    # DISA STIG by product.
    $stigTypes = @($script:StigTypeLabel.Keys | Where-Object { $t = $_; ($hostsArr | ForEach-Object { [int]$_.StigByType[$t] } | Measure-Object -Sum).Sum -gt 0 })
    if ($comp.StigEvaluated -gt 0) {
        $okS = $comp.StigEvaluated - $comp.StigFailed; $pS = 100 * $okS / $comp.StigEvaluated
        & $w "<div class='dash-panel'><div class='dash-panel-head'>$(Get-RingSvg -Percent $pS -Big "$([int][Math]::Round($pS))%" -Small 'compliant')<div><div class='dash-panel-title'>DISA STIG</div><div class='meta'>$okS of $($comp.StigEvaluated) registry rules met; $($comp.StigEvaluated - $okS) not met, one finding each (the DISA STIG count in the summary by framework)</div></div></div><table class='dash-table'>"
        foreach ($t in $stigTypes) {
            $ev = ($hostsArr | ForEach-Object { [int]$_.StigByType[$t] } | Measure-Object -Sum).Sum
            $bad = [Math]::Min($ev, @($All | Where-Object { $_.Type -eq $t }).Count)
            & $w "<tr><td>$(& $H (Get-StigTypeLabel $t))</td><td class='num'>$($ev - $bad)/$ev</td><td class='bar'>$(Get-DashBar (100 * ($ev - $bad) / [Math]::Max(1, $ev)))</td></tr>"
        }
        & $w '</table></div>'
    }
    else { & $w "<div class='dash-panel'><div class='dash-panel-title'>DISA STIG</div><p class='meta'>Not judged (no STIG rules on these hosts, or -SkipStig).</p></div>" }
    # CIS.
    if ($comp.CisApplicable -gt 0) {
        $okC = $comp.CisApplicable - $comp.CisFailed; $pC = 100 * $okC / $comp.CisApplicable
        # Each benchmark with how many findings quote it. A check that follows a rule only the Windows
        # Server benchmarks have (mDNS, 18.6.4.1) quotes Server 2022 on a workstation too: say so.
        $roleOf = @{}; foreach ($hx in $hostsArr) { $roleOf["$($hx.Name)"] = "$($hx.Role)" }
        $benches = @($All | Where-Object { $_.CisBenchmark } | Group-Object CisBenchmark | Sort-Object Count -Descending | ForEach-Object { "$("$($_.Name)" -replace '^CIS Microsoft ', '' -replace ' Benchmark', '') ($($_.Count))" })
        $srvOnWks = @($All | Where-Object { "$($_.CisBenchmark)" -match 'Windows Server' -and $roleOf["$($_.Host)"] -eq 'workstation' } | ForEach-Object { $_.Type } | Select-Object -Unique)
        if ($srvOnWks.Count) { $benches += "on workstations, $($srvOnWks -join ', ') follow$(if ($srvOnWks.Count -eq 1) { 's' }) a rule that only the Windows Server benchmarks have, so the Server rule number is quoted" }
        & $w "<div class='dash-panel'><div class='dash-panel-head'>$(Get-RingSvg -Percent $pC -Big "$([int][Math]::Round($pC))%" -Small 'clean')<div><div class='dash-panel-title'>CIS benchmarks</div><div class='meta'>$okC of $($comp.CisApplicable) CIS-based checks clean</div></div></div>"
        if ($benches.Count) { & $w "<p class='meta'>Rules quoted from (findings): $(& $H ($benches -join '; '))</p>" }
        # The CIS-based checks that fired, with the rules they quote.
        $cisBad = @($All | Where-Object { $_.Cis } | Group-Object Type | ForEach-Object {
                $ws = ($_.Group | Sort-Object { - $script:SeverityRank[$_.Severity] } | Select-Object -First 1).Severity
                [PSCustomObject]@{ Type = $_.Name; Worst = $ws; Rank = $script:SeverityRank[$ws]; Count = $_.Count; Hosts = @($_.Group | ForEach-Object { $_.Host } | Select-Object -Unique).Count; Rules = @($_.Group | ForEach-Object { "$($_.Cis)" -split ',\s*' } | Where-Object { $_ } | Sort-Object -Unique) }
            } | Sort-Object @{ Expression = 'Rank'; Descending = $true }, @{ Expression = 'Count'; Descending = $true })
        if ($cisBad.Count) {
            $li = @($cisBad | ForEach-Object { "<li>$(Get-SevPill $_.Worst) $(& $H $script:CheckCatalog[$_.Type].Title) <span class='meta'>CIS $(& $H (@($_.Rules | Select-Object -First 4) -join ', '))$(if ($_.Rules.Count -gt 4) { ' ...' }) &middot; $($_.Count) finding(s) on $($_.Hosts) host(s)</span></li>" })
            & $w "<details class='dash-more'><summary>Checks not clean ($($cisBad.Count))</summary><ul class='dash-list'>$($li -join '')</ul></details>"
        }
        & $w '</div>'
    }
    # Essential Eight: the maturity level each strategy reaches from the requirements a host shows
    # (Get-E8Maturity, per host); for several hosts, the lowest. Each strategy opens on the
    # requirements not met and not judged, in the ASD wording, with the checks behind them.
    $e8Rows = @(); $e8Met = 0; $e8Judged = 0; $overall = $null; $overallCapped = $false
    foreach ($k in $script:E8Strategies.Keys) {
        $st = $script:E8Strategies[$k]
        $per = @($hostsArr | Where-Object { $_.E8 } | ForEach-Object { $_.E8[$k] } | Where-Object { $_ })
        $levels = @($per | Where-Object { $null -ne $_.Level })
        $label = & $H $st.Label
        if ($levels.Count -eq 0) {
            $why = if (@($per | Where-Object { $_.NotApplicable }).Count -gt 0 -and $k -eq 'macros') { 'not applicable (no Microsoft Office)' } elseif ($st.Note) { $st.Note } else { 'not applicable' }
            $e8Rows += "<tr><td>$label</td><td class='num' colspan='2'>$(& $H $why)</td></tr>"
            continue
        }
        $minL = ($levels | ForEach-Object { [int]$_.Level } | Measure-Object -Minimum).Minimum
        $capped = @($levels | Where-Object { [int]$_.Level -eq $minL -and $_.Capped }).Count -gt 0
        if ($null -eq $overall -or $minL -lt $overall) { $overall = $minL; $overallCapped = $capped } elseif ($minL -eq $overall -and $capped) { $overallCapped = $true }
        # Requirements across the hosts: how many hosts miss each one, or could not be judged.
        $byReq = [ordered]@{}
        foreach ($p in $per) {
            foreach ($rq in @($p.Requirements | Where-Object { $_.State -ne 'na' })) {
                if (-not $byReq.Contains($rq.Req)) { $byReq[$rq.Req] = [PSCustomObject]@{ Row = $rq; Unmet = 0; Unknown = 0; Met = 0 } }
                $e8Judged++
                switch ($rq.State) { 'unmet' { $byReq[$rq.Req].Unmet++ } 'unknown' { $byReq[$rq.Req].Unknown++ } default { $byReq[$rq.Req].Met++; $e8Met++ } }
            }
        }
        $items = @()
        foreach ($b in @($byReq.Values | Sort-Object { $_.Row.Level })) {
            if ($b.Unmet -eq 0 -and $b.Unknown -eq 0) { continue }
            $titles = (@($b.Row.Checks | Where-Object { $script:CheckCatalog.Contains($_) } | ForEach-Object { $script:CheckCatalog[$_].Title }) -join '; ')
            $state = if ($b.Unmet) { "not met on $($b.Unmet) host(s)" } else { "not judged on $($b.Unknown) host(s)" }
            $items += "<li><span class='e8-ml'>ML$($b.Row.Level)</span> $(& $H $b.Row.Req) <span class='meta'>$state &middot; $(& $H $titles)$(if ($b.Row.Note) { " &middot; $(& $H $b.Row.Note)" })</span></li>"
        }
        $metCount = @($byReq.Values | Where-Object { $_.Unmet -eq 0 -and $_.Unknown -eq 0 }).Count
        if ($metCount) { $items += "<li class='meta'>$metCount requirement(s) met on every host.</li>" }
        $label = "<details class='dash-more'><summary>$label <span class='meta'>($($byReq.Count) requirement(s) judged)</span></summary><ul class='dash-list'>$($items -join '')</ul></details>"
        $mlText = "ML$minL$(if ($capped) { '+?' })"
        $e8Rows += "<tr><td>$label</td><td class='num' title='$(if ($capped) { 'a requirement of the next level could not be judged' } else { 'maturity level from what a host shows' })'>$mlText</td><td class='bar'>$(Get-DashBar (100 * $minL / 3))</td></tr>"
    }
    if ($e8Judged -gt 0) {
        $pE = 100 * $e8Met / $e8Judged
        & $w "<div class='dash-panel'><div class='dash-panel-head'>$(Get-RingSvg -Percent $pE -Big "ML$overall" -Small 'from a host')<div><div class='dash-panel-title'>ACSC Essential Eight</div><div class='meta'>Maturity levels from the requirements a host shows (ASD model, $($script:E8ModelVersion)): $e8Met of $e8Judged met$(if ($hostsArr.Count -gt 1) { ', lowest host per strategy' }). Multi-factor authentication, backups, central logging and scanning cadence need evidence a host does not hold, so this is an upper bound, not an assessment.$(if ($overallCapped) { ' ML<n>+? means a requirement of the next level could not be judged.' })</div></div></div><table class='dash-table'>$($e8Rows -join '')</table></div>"
    }
    # Recent attacks: for each vector of data\recent-attacks.json, whether a check that looks for what
    # it needs reports something. Exposed means the condition is there, not that the attack happened;
    # covered means every judged check of that vector is clean on that host, nothing more.
    $raCov = @(Get-RecentAttackCoverage -Hosts $hostsArr -Findings $All)
    if ($raCov.Count) {
        $raExposed = @($raCov | Where-Object { @($_.Exposed).Count -gt 0 })
        $raBlind = @($raCov | Where-Object { @($_.Exposed).Count -eq 0 -and @($_.Covered).Count -eq 0 })
        $raOk = @($raCov | Where-Object { @($_.Exposed).Count -eq 0 -and @($_.Covered).Count -gt 0 })
        $raRows = @()
        # Worst first: most hosts exposed, then the ones nothing could be judged on, then the clean ones.
        foreach ($v in @(@($raExposed | Sort-Object { - @($_.Exposed).Count }) + @($raBlind) + @($raOk))) {
            $state = if (@($v.Exposed).Count) { "exposed on $(@($v.Exposed).Count) host(s)" } elseif (@($v.Covered).Count -eq 0) { 'not judged' } else { 'nothing found' }
            # The bar is the share of the hosts this vector was not found on.
            $pct = 100 * (@($v.Covered).Count / [Math]::Max(1, (@($v.Exposed).Count + @($v.Unknown).Count + @($v.Covered).Count)))
            $items = @()
            $items += "<li class='meta'>Needs on the host: $(& $H $v.Needs)</li>"
            if (@($v.HitChecks).Count) { $items += "<li>Reported here: $(& $H ((@($v.HitChecks) | ForEach-Object { if ($script:CheckCatalog.Contains($_)) { $script:CheckCatalog[$_].Title } else { $_ } }) -join '; '))</li>" }
            if (@($v.Exposed).Count) { $items += "<li class='meta'>Hosts: $(& $H ((@($v.Exposed) | Sort-Object) -join ', '))</li>" }
            if (@($v.BlindChecks).Count) { $items += "<li class='meta'>Not judged: $(& $H ((@($v.BlindChecks) | ForEach-Object { if ($script:CheckCatalog.Contains($_)) { $script:CheckCatalog[$_].Title } else { $_ } }) -join '; '))</li>" }
            # Context: conditions that make this vector easier or worse. They are not what it needs, so
            # they never put a host in the exposed column on their own.
            if (@($v.RelatedHit).Count) { $items += "<li class='meta'>Would make it worse, but is not what it needs: $(& $H ((@($v.RelatedHit) | ForEach-Object { if ($script:CheckCatalog.Contains($_)) { $script:CheckCatalog[$_].Title } else { $_ } }) -join '; '))$(if ($hostsArr.Count -gt 1 -and @($v.RelatedHosts).Count) { " &middot; on $(@($v.RelatedHosts) -join ', ')" })</li>" }
            $items += "<li class='meta'>Checks that look for it: $(& $H (@($v.Checks) -join ', '))$(if (@($v.Related).Count) { " &middot; context: $(& $H (@($v.Related) -join ', '))" })</li>"
            $label = "<details class='dash-more'><summary>$(& $H $v.Name) <span class='meta'>($(& $H $v.Years))</span></summary><ul class='dash-list'>$($items -join '')</ul></details>"
            $raRows += "<tr><td>$label</td><td class='num'>$(& $H $state)</td><td class='bar'>$(Get-DashBar $pct)</td></tr>"
        }
        $raJudged = @($raCov | Where-Object { @($_.Exposed).Count -gt 0 -or @($_.Covered).Count -gt 0 }).Count
        $pR = if ($raJudged) { 100 * $raOk.Count / $raJudged } else { 0 }
        # Folded: the ring, the title and one line of state. The vectors and the wording open on click,
        # so the dashboard stays short enough to scan.
        $raHead = "$($raExposed.Count) exposed, $($raOk.Count) nothing found$(if ($raBlind.Count) { ", $($raBlind.Count) not judged" })"
        & $w "<div class='dash-panel'><details class='dash-fold'><summary><div class='dash-panel-head'>$(Get-RingSvg -Percent $pR -Big "$($raOk.Count)/$raJudged")<div><div class='dash-panel-title'>Protection against recent attacks</div><div class='meta'>$raHead</div></div></div></summary><div class='meta'>The vectors most reported between 2022 and 2026 ($($raCov.Count) of them, from <code>data\recent-attacks.json</code>) against the checks that look for the condition each one needs. <b>Exposed</b> means that condition is on the host, not that the attack happened; only the checks that look for the condition itself decide, and one that merely makes the vector worse is listed as context. <b>Nothing found</b> is not a guarantee: a snapshot shows configuration, not behaviour.</div><table class='dash-table'>$($raRows -join '')</table></details></div>"
    }
    # Bloatware and telemetry per host (Get-PrivacyStatus): information, next to the findings of the same
    # two checks. A host a check could not judge says so instead of looking clean.
    $prHosts = @($hostsArr | Where-Object { $_.Privacy })
    if ($prHosts.Count) {
        $prRows = @()
        $prBloat = 0; $prTel = 0
        foreach ($ph in $prHosts) {
            $b = $ph.Privacy.Bloatware; $t = $ph.Privacy.Telemetry
            if ($b.State -eq 'found') { $prBloat++ }
            if ($t.State -eq 'active') { $prTel++ }
            $bText = switch ($b.State) { 'found' { "$($b.Count) app(s) or trial(s)" } 'none' { 'none found' } 'na' { 'not applicable (domain controller)' } default { 'not judged' } }
            $tText = switch ($t.State) { 'active' { 'active' } 'limited' { 'required data only' } 'off' { 'off (service disabled)' } default { 'not judged' } }
            $bDetail = if ($b.State -eq 'found') { "<div class='meta'>$(& $H (@($b.Items) -join '; '))</div>" } else { '' }
            $tDetail = if ($t.Text) { "<div class='meta'>$(& $H $t.Text); service $(& $H $t.Service)</div>" } else { '' }
            $prRows += "<tr><td>$(& $H $ph.Name)</td><td>$(& $H $bText)$bDetail</td><td>$(& $H $tText)$tDetail</td></tr>"
        }
        $prHead = "bloatware on $prBloat of $($prHosts.Count) host(s), telemetry active on $prTel"
        & $w "<div class='dash-panel'><details class='dash-fold'><summary><div class='dash-panel-head'><div><div class='dash-panel-title'>Bloatware and telemetry</div><div class='meta'>$prHead</div></div></div></summary><div class='meta'>Preinstalled apps and trials found on the host, and whether Windows diagnostic data is sent beyond the required level (policy AllowTelemetry and the DiagTrack service). Information about the host, not a vulnerability: the same two checks (<code>bloatware_installed</code>, <code>telemetry_active</code>) report them as Low findings. <b>Not judged</b> means the check could not run or was turned off, not that the host is clean.</div><div class='table-wrap'><table><tr><th>Host</th><th>Bloatware</th><th>Telemetry</th></tr>$($prRows -join '')</table></div></details></div>"
    }
    # NIS2 in Italy: the ACN basic measures a host shows (Get-AcnStatus, per host). A requirement tied to
    # several rows (one per group of checks) counts once: not met when one row is not met on a host.
    $acnPer = @($hostsArr | Where-Object { $_.Acn } | ForEach-Object { $h0 = $_; @($_.Acn) | ForEach-Object { [PSCustomObject]@{ Host = $h0.Name; Row = $_ } } })
    if ($acnPer.Count) {
        $acnItems = @(); $acnMet = 0; $acnBad = 0; $acnUnknown = 0
        foreach ($g in @($acnPer | Where-Object { $_.Row.State -ne 'na' } | Group-Object { "$($_.Row.Code).$($_.Row.Point)" })) {
            $first = $g.Group[0].Row
            $unmetHosts = @($g.Group | Where-Object { $_.Row.State -eq 'unmet' } | ForEach-Object { $_.Host } | Select-Object -Unique)
            $judgedHosts = @($g.Group | Where-Object { $_.Row.State -ne 'unknown' } | ForEach-Object { $_.Host } | Select-Object -Unique)
            $allHosts = @($g.Group | ForEach-Object { $_.Host } | Select-Object -Unique)
            $unknownHosts = @($allHosts | Where-Object { $judgedHosts -notcontains $_ })
            if ($unmetHosts.Count) { $acnBad++ } elseif ($unknownHosts.Count) { $acnUnknown++ } else { $acnMet++; continue }
            $rows = @($g.Group | ForEach-Object { $_.Row } | Group-Object { $_.Note } | ForEach-Object { $_.Group[0] })
            $titles = (@($rows | ForEach-Object { $_.Checks } | Select-Object -Unique | Where-Object { $script:CheckCatalog.Contains($_) } | ForEach-Object { $script:CheckCatalog[$_].Title }) -join '; ')
            $state = if ($unmetHosts.Count) { "not met on $($unmetHosts.Count) host(s)" } else { "not judged on $($unknownHosts.Count) host(s)" }
            $notes = (@($rows | ForEach-Object { $_.Note } | Where-Object { $_ }) -join '; ')
            $acnItems += "<li><span class='e8-ml'>$(& $H $first.Code) p.$($first.Point)</span>$(if ($first.Essential) { " <span class='meta'>(Allegato 2 only)</span>" }) <span lang='it'>$(& $H $first.Req)</span> <span class='meta'>$state &middot; $(& $H $titles)$(if ($notes) { " &middot; $(& $H $notes)" })</span></li>"
        }
        $acnJudged = $acnMet + $acnBad + $acnUnknown
        if ($acnJudged -gt 0) {
            if ($acnMet) { $acnItems += "<li class='meta'>$acnMet requirement(s) with no contrary evidence on any host.</li>" }
            $pA = 100 * $acnMet / $acnJudged
            & $w "<div class='dash-panel'><div class='dash-panel-head'>$(Get-RingSvg -Percent $pA -Big "$acnMet/$acnJudged" -Small 'from a host')<div><div class='dash-panel-title'>NIS2: ACN basic measures</div><div class='meta'>The requirements of the ACN basic security measures (Determinazione 379907/2025, D.Lgs. 138/2024; Allegato 1 soggetti importanti, Allegato 2 soggetti essenziali) that a host shows, in ACN's wording: $acnMet of $acnJudged without contrary evidence$(if ($acnBad) { ", $acnBad not met" })$(if ($acnUnknown) { ", $acnUnknown not judged" }). Governance, plans, inventories, backups, multi-factor authentication, training and incident handling need evidence a host does not hold: this is evidence for an assessment, not a compliance verdict.</div></div></div><details class='dash-more'$(if ($acnBad) { ' open' })><summary>Requirements not met or not judged ($($acnBad + $acnUnknown))</summary><ul class='dash-list'>$($acnItems -join '')</ul></details></div>"
        }
    }
    # Attack paths (data\attack-paths.json): the chains whose stages each have an enabling condition on
    # the same host. A panel in the same grid as the others (the dashboard would be too long to scroll
    # otherwise): one row per chain, drawn with the stages that have a condition filled in, worst first.
    $apCov = @(Get-AttackPathStatus -Hosts $hostsArr -Findings $All)
    if ($apCov.Count) {
        $apDone = @($apCov | Where-Object { @($_.Complete).Count -gt 0 })
        $apJudged = @($apCov | Where-Object { (@($_.Complete).Count + @($_.Partial).Count + @($_.Blocked).Count) -gt 0 })
        $apRows = @()
        # Worst first: chains complete somewhere, then the ones with the most stages open.
        foreach ($p in @($apCov | Sort-Object @{ Expression = { @($_.Complete).Count }; Descending = $true }, @{ Expression = { $_.OpenSteps }; Descending = $true }, @{ Expression = { @($_.Partial).Count }; Descending = $true }, @{ Expression = { $_.Name } })) {
            $nComplete = @($p.Complete).Count
            # What the drawn chain says, with the stages nothing could be judged about named: a chain
            # with a grey stage is never reported as clean.
            $blindText = if ([int]$p.BlindSteps -gt 0) { ", $($p.BlindSteps) not judged" } else { '' }
            $state = if ($nComplete) { "complete on $nComplete host(s)" }
            elseif (@($p.Partial).Count) { "$($p.OpenSteps) of $($p.TotalSteps) stages open$blindText" }
            elseif (@($p.Blocked).Count) { "nothing found$blindText" }
            else { 'not judged' }
            $items = @()
            $items += "<li class='meta'>$(& $H $p.Why)</li>"
            if ($hostsArr.Count -gt 1) { $items += "<li class='meta'>Chain drawn for $(& $H $p.DrawnHost), the worst of these hosts for it: a chain is only ever drawn for one host, because the stages of several hosts put together would show a chain none of them has.</li>" }
            foreach ($s in @($p.Steps | Where-Object { $_.State -ne 'na' })) {
                $head = switch ($s.State) { 'open' { 'condition present' } 'unknown' { 'not judged' } default { 'nothing found' } }
                $onOpen = if ($hostsArr.Count -gt 1 -and @($s.OpenHosts).Count) { " on $(@($s.OpenHosts) -join ', ')" } else { '' }
                $onBlind = if ($hostsArr.Count -gt 1 -and @($s.BlindHosts).Count) { " on $(@($s.BlindHosts) -join ', ')" } else { '' }
                $li = "<li><b>$(& $H $s.Stage)</b> &middot; $head$(if ($s.IsBreak) { " &middot; <b>close this one first</b>" }) <span class='meta'>&middot; needs: $(& $H $s.Needs)</span>"
                if (@($s.HitChecks).Count) { $li += "<br><span class='meta'>Reported$(& $H $onOpen): $(& $H ((@($s.HitChecks) | ForEach-Object { if ($script:CheckCatalog.Contains($_)) { $script:CheckCatalog[$_].Title } else { $_ } }) -join '; '))</span>" }
                if (@($s.BlindChecks).Count) { $li += "<br><span class='meta'>Not judged$(& $H $onBlind): $(& $H ((@($s.BlindChecks) | ForEach-Object { if ($script:CheckCatalog.Contains($_)) { $script:CheckCatalog[$_].Title } else { $_ } }) -join '; '))</span>" }
                $li += "<br><span class='meta'>Checks that look for it: $(& $H (@($s.Checks) -join ', '))</span></li>"
                $items += $li
            }
            # Where to cut it: a chain holds only while every stage of it stays open, so the one stage
            # that is cheapest to close is enough. The cost is named, and so is the rest of the chain:
            # the panel suggests where to start, it does not say the other stages do not matter.
            if ($p.Break) {
                $brTitles = (@($p.Break.Checks) | ForEach-Object { if ($script:CheckCatalog.Contains($_)) { $script:CheckCatalog[$_].Title } else { $_ } }) -join '; '
                $brCost = if ([bool]$p.Break.Scripted) { "$(@($p.Break.Checks).Count) setting(s), each with a fix script in this report" }
                elseif ([int]$p.Break.FixCount -gt 0) { "$(@($p.Break.Checks).Count) setting(s), $($p.Break.FixCount) of them with a fix script in this report" }
                else { "$(@($p.Break.Checks).Count) setting(s), none of them with a fix script" }
                $items += "<li><b>Break it at: $(& $H $p.Break.Stage)$(if ($hostsArr.Count -gt 1) { " on $(& $H $p.DrawnHost)" })</b> <span class='meta'>&middot; $(& $H $brCost) &middot; $(& $H $brTitles)</span></li>"
            }
            if ($nComplete) { $items += "<li class='meta'>Every stage has a condition on: $(& $H ((@($p.Complete)) -join ', '))</li>" }
            if (@($p.Partial).Count) { $items += "<li class='meta'>Some stages open on: $(& $H ((@($p.Partial)) -join ', '))</li>" }
            if (@($p.Unjudged).Count) { $items += "<li class='meta'>Nothing could be judged on: $(& $H ((@($p.Unjudged)) -join ', '))</li>" }
            # One column: the chain, then the name with what it says. In a panel beside the others
            # there is no room for a state column without squeezing the chain.
            $label = "<details class='dash-more'><summary>$(& $H $p.Name) <span class='meta'>&middot; $(& $H $state)</span></summary><ul class='dash-list'>$($items -join '')</ul></details>"
            $apRows += "<tr><td class='chain-cell'><div class='chain-wrap'>$(Get-ChainSvg -Steps $p.Steps)</div>$label</td></tr>"
        }
        # Green when no chain is complete anywhere: that is the state worth keeping.
        $pP = if ($apJudged.Count) { 100 * ($apJudged.Count - $apDone.Count) / $apJudged.Count } else { 0 }
        # Folded like the recent-attacks panel: ring, title, one line, and the chains on click.
        $apOpen = @($apCov | Where-Object { @($_.Complete).Count -eq 0 -and @($_.Partial).Count -gt 0 }).Count
        $apHead = "$($apDone.Count) complete, $apOpen partly open, $(@($apCov).Count - $apDone.Count - $apOpen) with nothing found or not judged"
        & $w "<div class='dash-panel dash-paths'><details class='dash-fold'><summary><div class='dash-panel-head'>$(Get-RingSvg -Percent $pP -Big "$($apDone.Count)/$($apJudged.Count)" -Small 'complete')<div><div class='dash-panel-title'>Attack paths</div><div class='meta'>$apHead</div></div></div></summary><div class='meta'>The chains of <code>data\attack-paths.json</code> ($($apCov.Count) of them) stage by stage, drawn for one host$(if ($hostsArr.Count -gt 1) { ', the worst of these for each chain' }): a stage is filled when a check of it reports the condition it needs, <b>grey when nothing about it could be judged</b> (never clean), plain when every judged check of it is clean. <b>Complete</b> means every stage has a condition on that one host: evidence worth acting on, not proof that anyone walked the chain. A complete chain is outlined at the stage that is <b>cheapest to close</b>: the chain holds only while every stage stays open, so closing that one stage breaks it. The other open stages of it take at least as many settings, or settings this report has no script for; closing one earlier in the chain stops an attacker sooner.</div><table class='dash-table'>$($apRows -join '')</table></details></div>"
    }
    & $w '</div>'

    # Categories.
    & $w "<h3 class='dash-h'>Hardening categories</h3><div class='dash-cats'>"
    foreach ($cat in @($script:CheckCatalog.Values | ForEach-Object { $_.Category } | Select-Object -Unique | Sort-Object)) {
        $fs = @($Shown | Where-Object { $_.Category -eq $cat })
        $worst = if ($fs.Count) { ($fs | Sort-Object { - $script:SeverityRank[$_.Severity] } | Select-Object -First 1).Severity } else { '' }
        $checks = @($fs | ForEach-Object { $_.Type } | Select-Object -Unique).Count
        & $w "<div class='dash-cat$(if (-not $fs.Count) { ' clean' })'><div class='dash-cat-name'>$(& $H $cat)</div><div class='dash-cat-num'>$($fs.Count)</div><div class='meta'>$(if ($fs.Count) { "$checks check(s) &middot; worst $(Get-SevPill $worst)" } else { 'clean' })</div></div>"
    }
    & $w '</div>'

    # Top risks: the checks with the worst severity, then the most hosts.
    $top = @($Shown | Group-Object Type | ForEach-Object {
            $w0 = ($_.Group | Sort-Object { - $script:SeverityRank[$_.Severity] } | Select-Object -First 1).Severity
            [PSCustomObject]@{ Type = $_.Name; Worst = $w0; Rank = $script:SeverityRank[$w0]; Hosts = @($_.Group | ForEach-Object { $_.Host } | Select-Object -Unique).Count; Count = $_.Count }
        } | Sort-Object @{ Expression = 'Rank'; Descending = $true }, @{ Expression = 'Hosts'; Descending = $true }, @{ Expression = 'Count'; Descending = $true } | Select-Object -First 6)
    if ($top.Count) {
        & $w "<h3 class='dash-h'>Top risks</h3><div class='dash-risks'>"
        foreach ($t in $top) {
            $m = $script:CheckCatalog[$t.Type]
            & $w "<div class='dash-risk'><div>$(Get-SevPill $t.Worst) <span class='check-title'>$(& $H $m.Title)</span></div><div class='dash-risk-attack'>$(& $H $m.Attacks)</div><div class='meta'>$($t.Count) finding(s) on $($t.Hosts) host(s)$(if ($script:FixTypes -and $script:FixTypes.ContainsKey($t.Type)) { ' &middot; fix script available' })</div></div>"
        }
        & $w '</div>'
    }
    return $sb.ToString()
}

function ConvertTo-ReportHtml {
    param($Hosts, $Split, $Comparison, [hashtable]$Config, [string]$ToolVersion, [string]$ElapsedText, $AiResult = $null, $Remediation = $null, [switch]$HideCis, [switch]$HideStig, [switch]$KevLoaded)
    $H = { param($t) ConvertTo-HtmlSafe "$t" }
    # Compliance is computed on everything; hiding only changes what the report lists.
    $compliance = Get-ComplianceStats -Hosts $Hosts -Findings @($Split.Active)
    $findings = @($Split.Active)
    $hiddenCis = 0; $hiddenStig = 0
    $hideTypes = @()
    if ($HideCis) {
        $hiddenCis = @($findings | Where-Object { $_.Cis }).Count
        $findings = @($findings | Where-Object { -not $_.Cis })
        $hideTypes += @($script:CheckCatalog.Keys | Where-Object { $script:CheckCatalog[$_].Cis -or $script:CheckCatalog[$_].CisServer })
    }
    if ($HideStig) {
        $hiddenStig = @($findings | Where-Object { $_.Category -eq 'DISA STIG' }).Count
        $findings = @($findings | Where-Object { $_.Category -ne 'DISA STIG' })
        $hideTypes += @($script:CheckCatalog.Keys | Where-Object { $_ -like 'stig_*' })
    }
    if ($hideTypes.Count -gt 0) {
        $Hosts = @($Hosts | ForEach-Object {
                $copy = New-Object PSObject
                foreach ($p in $_.PSObject.Properties) { Add-Member -InputObject $copy -NotePropertyName $p.Name -NotePropertyValue $p.Value }
                $copy.NotEvaluated = @($_.NotEvaluated | Where-Object { $_ -and $hideTypes -notcontains $_.Type })
                $copy
            })
    }
    $sb = New-Object System.Text.StringBuilder
    $w = { param($t) [void]$sb.AppendLine($t) }
    $sevOrder = @('Critical', 'High', 'Medium', 'Low')
    $counts = @{}; foreach ($s in $sevOrder) { $counts[$s] = @($findings | Where-Object { $_.Severity -eq $s }).Count }
    $single = @($Hosts).Count -eq 1
    # Not $h: PowerShell names are case-insensitive, and $H is the encoder.
    $hostRoles = @{}; foreach ($hostItem in $Hosts) { $hostRoles["$($hostItem.Name)"] = "$($hostItem.Role)" }
    $titleTarget = if ($single) { $Hosts[0].Name } else { "$(@($Hosts).Count) hosts" }

    & $w '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
    & $w "<title>HostBadger report - $(& $H $titleTarget)</title>"
    & $w @'
<style>
  /* "Keycap" theme: paper, ink, hard shadows. Self-contained: system font stacks, no web fonts. */
  :root {
    --paper: #F3EFE6; --surface: #FFFDF8; --tint: #E8E2D4; --ink: #161513; --muted: #5F5A51;
    --red: #E2372A; --red-soft: #FBD9D2; --coral: #EF8A6F; --amber: #F2B632; --amber-soft: #FBE7B5; --green: #84CC5F;
    --line: 3px solid var(--ink);
    --shadow: 7px 7px 0 var(--ink); --shadow-sm: 4px 4px 0 var(--ink); --shadow-xs: 3px 3px 0 var(--ink);
    --display: "Bahnschrift", "Segoe UI Variable Display", "Segoe UI", system-ui, sans-serif;
    --body: "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, Helvetica, Arial, sans-serif;
    --mono: "Cascadia Mono", "Cascadia Code", Consolas, ui-monospace, monospace;
    /* Semantic aliases used by the report code and the charts. */
    --critical: var(--red); --slate: var(--ink); --accent: var(--muted);
    --required: #3F6B3A;
  }
  body {
    max-width: 1240px; margin: 0 auto; padding: 28px 24px 64px; color: var(--ink); line-height: 1.5;
    font-family: var(--body); font-size: 15px; -webkit-font-smoothing: antialiased;
    background: var(--paper) radial-gradient(circle, rgba(22, 21, 19, .10) 1.1px, transparent 1.5px) 0 0 / 18px 18px;
  }
  @media (max-width: 700px) { body { padding: 16px 16px 40px; } .badger-logo { font-size: 7px; } }
  :focus-visible { outline: 3px solid var(--ink); outline-offset: 3px; }

  h1 {
    font-family: var(--display); font-weight: 800; letter-spacing: -0.04em; line-height: .95; font-size: clamp(1.7rem, 3.4vw, 2.6rem);
    border: var(--line); border-radius: 22px; background: var(--surface); box-shadow: var(--shadow); padding: 20px 24px; margin: 0 0 28px;
  }
  h1.title { display: flex; align-items: center; gap: 22px; }
  .badger-logo {
    font-family: var(--mono); font-size: 10px; line-height: 1.05; font-weight: 700; margin: 0; flex-shrink: 0;
    color: var(--surface); background: var(--ink); border-radius: 14px; padding: 10px 12px; box-shadow: 4px 4px 0 var(--red);
  }
  h2 { margin: 0; font-family: var(--display); font-weight: 750; letter-spacing: -0.03em; font-size: clamp(1.3rem, 2.2vw, 1.8rem); color: var(--ink); }
  h3 { font-family: var(--display); letter-spacing: -0.02em; }
  .meta { font-family: var(--mono); font-size: 12px; line-height: 1.55; letter-spacing: .01em; color: var(--muted); }
  h1 + .meta { text-transform: uppercase; letter-spacing: .06em; font-size: 11.5px; }
  code { background: var(--tint); border: 1.5px solid var(--ink); border-radius: 6px; padding: 0 5px; font-family: var(--mono); font-size: 0.92em; }

  /* Score cards: keys with a hard shadow. */
  .cards { display: flex; flex-wrap: wrap; gap: 18px; margin: 26px 0 30px; clear: both; }
  .card {
    border: var(--line); border-radius: 18px; background: var(--surface); box-shadow: var(--shadow-sm);
    padding: 14px 20px 16px; min-width: 140px; transition: transform .12s ease, box-shadow .12s ease;
  }
  .card:hover { transform: translate(-2px, -2px); box-shadow: 6px 6px 0 var(--ink); }
  .card .num, .grade { font-family: var(--display); font-weight: 800; font-size: 2.4rem; letter-spacing: -0.04em; line-height: 1; color: var(--ink); }
  .card .lbl { font-family: var(--mono); font-size: 11px; letter-spacing: .1em; text-transform: uppercase; color: var(--muted); margin-top: 6px; }
  .card.critical { background: var(--red); } .card.critical .num, .card.critical .lbl { color: var(--surface); }
  .card.high { background: var(--red-soft); } .card.medium { background: var(--amber); } .card.low { background: var(--tint); }

  /* Severity pills as small keycaps. */
  .sev-pill {
    display: inline-block; white-space: nowrap; font-family: var(--mono); font-size: 10.5px; font-weight: 600; letter-spacing: .08em; text-transform: uppercase;
    border: 2px solid var(--ink); border-radius: 8px; padding: 3px 9px; box-shadow: 2px 2px 0 var(--ink); color: var(--ink);
  }
  .sev-pill-critical { background: var(--red); color: var(--surface); }
  .sev-pill-high { background: var(--red-soft); }
  .sev-pill-medium { background: var(--amber); }
  .sev-pill-low { background: var(--tint); }

  /* Sections and checks: bento panels. */
  details { margin-top: 34px; }
  details > summary { cursor: pointer; list-style: none; border-bottom: var(--line); padding-bottom: 10px; }
  details > summary::-webkit-details-marker { display: none; }
  details > summary h2 { display: inline-block; }
  details > summary::before { content: '\25b6'; display: inline-block; margin-right: 8px; font-size: 14px; color: var(--red); transition: transform .15s ease; }
  details[open] > summary::before { transform: rotate(90deg); }
  details.check {
    margin: 12px 0; border: var(--line); border-radius: 16px; background: var(--surface); box-shadow: var(--shadow-xs);
    transition: box-shadow .12s ease, transform .12s ease;
  }
  details.check:hover { transform: translate(-1px, -1px); box-shadow: var(--shadow-sm); }
  details.check[open] { box-shadow: var(--shadow); }
  details.check > summary { border-bottom: none; padding: 12px 16px; display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  details.check[open] > summary { border-bottom: var(--line); }
  details.check > summary::before { margin-right: 0; }
  details.check .body { padding: 12px 18px 16px; }
  .check-title { font-family: var(--display); font-weight: 700; font-size: 1.02rem; letter-spacing: -0.01em; }
  .check-id { font-family: var(--mono); font-size: 11px; letter-spacing: .06em; color: var(--muted); }
  .count { margin-left: auto; font-family: var(--mono); font-size: 11px; letter-spacing: .06em; background: var(--tint); border: 2px solid var(--ink); border-radius: 99px; padding: 1px 10px; }
  .kv { font-size: 13px; margin: 6px 0; }
  .kv b { font-family: var(--mono); font-size: 11px; letter-spacing: .08em; text-transform: uppercase; color: var(--ink); }
  .kv.attacks { border-left: 3px solid var(--red); padding-left: 8px; }
  .kv.attacks b { color: var(--red); }
  .kv.tools { border-left: 3px solid var(--amber); padding-left: 8px; }
  .kv.tools b { color: var(--amber); }

  /* Tables: ink header, mono labels, framed panel. */
  .table-wrap { border: var(--line); border-radius: 16px; background: var(--surface); box-shadow: var(--shadow-sm); overflow-x: auto; margin: 14px 0; }
  table { border-collapse: collapse; width: 100%; font-size: 12.5px; }
  th, td { padding: 8px 12px; text-align: left; vertical-align: top; border-top: 1.5px solid var(--tint); }
  th { background: var(--ink); color: var(--paper); font-family: var(--mono); font-size: 10.5px; font-weight: 500; letter-spacing: .1em; text-transform: uppercase; padding: 10px 12px; border-top: none; }
  tr.data-row:nth-child(even) td { background: #FAF6EE; }
  tr.data-row:hover td { background: var(--amber-soft); }
  td.found, td.required { font-family: var(--mono); font-size: 12px; white-space: pre-wrap; word-break: break-word; max-width: 220px; }
  td.found { color: var(--red); }
  td.required { color: var(--required); font-weight: 600; }
  tr.filter-row td { background: var(--tint); padding: 5px 6px; }
  tr.filter-row input { width: 100%; box-sizing: border-box; font-family: var(--mono); font-size: 11px; padding: 4px 7px; border: 2px solid var(--ink); border-radius: 8px; background: var(--surface); }
  tr.filter-row input:focus { outline: 3px solid var(--red); outline-offset: 1px; }
  .filter-status { font-family: var(--mono); font-size: 11px; color: var(--muted); margin: 6px 0 0 2px; }
  .compare-new { color: var(--red); font-weight: bold; }
  .compare-resolved { color: var(--muted); font-weight: bold; }

  /* Callouts. */
  blockquote { background: var(--surface); border: var(--line); border-left-width: 10px; border-radius: 14px; box-shadow: var(--shadow-xs); margin: 14px 0; padding: 12px 16px; }
  .warn { background: var(--red-soft); border-left-color: var(--red); }

  /* Charts: each one a bento panel. */
  .chart-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 22px; margin: 18px 0; grid-auto-flow: dense; }
  .chart-row > div { border: var(--line); border-radius: 16px; background: var(--surface); box-shadow: var(--shadow-sm); padding: 14px 18px; min-width: 0; }
  .chart-row > div.chart-wide { grid-column: span 2; }
  .chart-wide .pie-legend { columns: 2; column-gap: 28px; }
  .pie-chart-wrap { display: flex; align-items: center; gap: 16px; }
  .pie-chart-wrap svg { flex-shrink: 0; }
  .pie-chart-title { font-family: var(--mono); font-size: 11px; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); margin-bottom: 8px; }
  .pie-legend { font-size: 12px; min-width: 0; }
  .pie-legend-item { display: flex; align-items: center; gap: 6px; margin: 3px 0; white-space: nowrap; }
  .pie-legend-swatch { display: inline-block; width: 10px; height: 10px; border: 1.5px solid var(--ink); border-radius: 3px; flex-shrink: 0; }

  /* AI section. */
  .ai-section { background: var(--surface); border: var(--line); border-radius: 18px; box-shadow: var(--shadow); padding: 6px 24px 20px; margin-top: 18px; }
  .ai-badge { display: inline-block; font-family: var(--mono); font-size: 11px; font-weight: 600; letter-spacing: .08em; text-transform: uppercase; color: var(--ink); background: var(--green); border: 2px solid var(--ink); border-radius: 8px; box-shadow: 2px 2px 0 var(--ink); padding: 2px 10px; margin: 12px 0 8px; }
  .ai-section h3 { color: var(--ink); margin: 16px 0 6px; }
  .ai-section ol li { margin: 6px 0; }
  .ai-script { background: var(--ink); color: #ECE7DC; border: var(--line); border-radius: 12px; padding: 10px 12px; font-family: var(--mono); font-size: 12px; white-space: pre-wrap; overflow-x: auto; margin: 6px 0; }
  .ai-triage td { vertical-align: top; }

  /* Remediation fix scripts. */
  details.fix { margin: 12px 0 4px; border: 3px dashed var(--ink); border-radius: 14px; padding: 8px 14px 12px; background: var(--surface); }
  details.fix > summary { font-family: var(--display); font-weight: 700; color: var(--ink); border-bottom: none; padding-bottom: 0; }
  details.fix > summary::before { display: none; }
  .fix-box { position: relative; margin: 8px 0; }
  .fix-code { background: var(--ink); color: #ECE7DC; border: var(--line); border-radius: 12px; padding: 10px 12px; font-family: var(--mono); font-size: 12px; white-space: pre; overflow-x: auto; margin: 0; }
  .fix-box .copy { position: absolute; top: 8px; right: 8px; font-family: var(--mono); font-size: 10.5px; letter-spacing: .06em; text-transform: uppercase; padding: 3px 9px; border: 2px solid var(--surface); border-radius: 8px; background: var(--red); color: var(--surface); cursor: pointer; }

  /* Tabs and dashboard. */
  .tabs { display: flex; gap: 12px; margin: 22px 0 6px; flex-wrap: wrap; align-items: center; }
  .tab-btn { font-family: var(--mono); font-size: 12px; letter-spacing: .1em; text-transform: uppercase; border: var(--line); border-radius: 12px; background: var(--surface); box-shadow: var(--shadow-xs); padding: 8px 16px; cursor: pointer; color: var(--ink); }
  .tab-btn.active { background: var(--ink); color: var(--paper); box-shadow: 3px 3px 0 var(--red); }
  .tabs select { font-family: var(--mono); font-size: 12px; border: var(--line); border-radius: 12px; background: var(--surface); padding: 7px 10px; margin-left: auto; }
  .dash-hero { display: flex; align-items: center; gap: 26px; flex-wrap: wrap; border: var(--line); border-radius: 22px; background: var(--surface); box-shadow: var(--shadow); padding: 20px 26px; margin: 18px 0 24px; }
  .dash-hero-text { flex: 1; min-width: 240px; }
  .dash-kicker { font-family: var(--mono); font-size: 11px; letter-spacing: .12em; text-transform: uppercase; color: var(--muted); }
  .dash-big { font-family: var(--display); font-weight: 800; font-size: 1.9rem; letter-spacing: -0.03em; }
  .dash-verdict { font-family: var(--mono); font-size: 12px; letter-spacing: .08em; text-transform: uppercase; display: inline-block; border: 2px solid var(--ink); border-radius: 8px; padding: 2px 10px; margin: 6px 0 10px; background: var(--red); color: var(--surface); }
  .dash-verdict.v1 { background: var(--amber); color: var(--ink); } .dash-verdict.v2 { background: #6E8B5F; color: var(--surface); }
  .dash-sevs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
  .dash-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(330px, 1fr)); gap: 22px; }
  .dash-panel { border: var(--line); border-radius: 18px; background: var(--surface); box-shadow: var(--shadow-sm); padding: 16px 18px; min-width: 0; }
  .dash-panel-head { display: flex; align-items: center; gap: 16px; margin-bottom: 8px; }
  svg.ring { flex-shrink: 0; }
  .dash-table td.bar span.mid { background: var(--amber); } .dash-table td.bar span.low { background: var(--red); }
  .dash-panel-title { font-family: var(--display); font-weight: 800; font-size: 1.25rem; letter-spacing: -0.02em; }
  .dash-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  /* A panel that folds: the head is the summary, the rest opens on click. */
  details.dash-fold > summary { display: flex; align-items: center; gap: 6px; border-bottom: none; padding-bottom: 0; }
  details.dash-fold > summary .dash-panel-head { margin-bottom: 0; flex: 1; min-width: 0; }
  details.dash-fold[open] > summary .dash-panel-head { margin-bottom: 8px; }
  details.dash-fold > summary::before { font-size: 12px; margin-right: 2px; }
  details.dash-more { margin-top: 0; }
  details.dash-more > summary { border-bottom: none; padding-bottom: 0; }
  details.dash-more > summary::before { font-size: 10px; margin-right: 6px; }
  .dash-list { margin: 6px 0 4px 16px; padding: 0; font-size: 12px; }
  .dash-list li { margin: 3px 0; }
  .e8-ml { display: inline-block; font-family: var(--mono, monospace); font-size: 10px; font-weight: 700; border: 1.5px solid var(--ink); border-radius: 4px; padding: 0 4px; background: var(--amber); color: var(--ink); }
  .dash-table td { border-top: 1.5px solid var(--tint); padding: 5px 4px; }
  .dash-table td.num { font-family: var(--mono); white-space: nowrap; text-align: right; width: 1%; }
  .dash-table td.bar { width: 34%; }
  .dash-table td.bar span { display: block; height: 9px; border: 1.5px solid var(--ink); border-radius: 6px; background: #6E8B5F; min-width: 2px; }
  /* Attack paths: one chain per row, a box per stage. Filled = the condition for that stage is on a
     host, dashed grey = nothing about it could be judged, plain = every judged check of it is clean. */
  .dash-table td.chain-cell { padding: 9px 0; }
  .chain-wrap { margin-bottom: 5px; }
  svg.chain { display: block; max-width: 100%; height: auto; }
  svg.chain rect { fill: var(--surface); stroke: var(--ink); stroke-width: 2; }
  svg.chain text { font-family: var(--mono); font-size: 9.5px; fill: var(--ink); }
  svg.chain .chain-open rect { fill: var(--red-soft); }
  svg.chain .chain-open text { font-weight: 700; }
  svg.chain .chain-ok rect { fill: #DCE9CE; }
  svg.chain .chain-unk rect { fill: var(--tint); stroke-dasharray: 4 3; }
  svg.chain .chain-unk text { fill: var(--muted); }
  svg.chain .chain-break rect { stroke-width: 4; stroke: var(--required); }
  svg.chain .chain-break text { fill: var(--required); font-weight: 700; }
  svg.chain .chain-arrow line { stroke: var(--ink); stroke-width: 2; }
  svg.chain .chain-arrow polygon { fill: var(--ink); }
  .dash-h { margin: 30px 0 12px; font-size: 1.3rem; }
  .dash-cats { display: grid; grid-template-columns: repeat(auto-fill, minmax(190px, 1fr)); gap: 14px; }
  .dash-cat { border: var(--line); border-radius: 14px; background: var(--surface); box-shadow: var(--shadow-xs); padding: 10px 14px; }
  .dash-cat.clean { background: var(--tint); box-shadow: none; }
  .dash-cat-name { font-family: var(--mono); font-size: 11px; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); }
  .dash-cat-num { font-family: var(--display); font-weight: 800; font-size: 1.9rem; line-height: 1.1; }
  .dash-risks { display: grid; grid-template-columns: repeat(auto-fit, minmax(330px, 1fr)); gap: 14px; }
  .dash-risk { border: var(--line); border-left-width: 9px; border-left-color: var(--red); border-radius: 14px; background: var(--surface); box-shadow: var(--shadow-xs); padding: 10px 14px; }
  .dash-risk-attack { font-size: 13px; margin: 6px 0; }

  @media print {
    body { background: #fff; max-width: none; }
    [data-tab], .dash-scope { display: block !important; }
    .tabs { display: none; }
    h1, .card, details.check, .table-wrap, .chart-row > div, blockquote, .ai-section { box-shadow: none; }
    .card:hover, details.check:hover { transform: none; }
  }
</style>
<script>
function copyFix(btn) {
  var text = btn.parentNode.querySelector('pre').innerText;
  var done = function () { btn.textContent = 'Copied'; setTimeout(function () { btn.textContent = 'Copy'; }, 1500); };
  if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, function () {}); return; }
  var ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); done(); } catch (e) {} document.body.removeChild(ta);
}
function hbTab(name) {
  Array.prototype.forEach.call(document.querySelectorAll('[data-tab]'), function (e) { e.hidden = e.getAttribute('data-tab') !== name; });
  Array.prototype.forEach.call(document.querySelectorAll('.tab-btn'), function (b) { b.classList.toggle('active', b.getAttribute('data-for') === name); });
  var sel = document.getElementById('dash-host'); if (sel) { sel.style.display = name === 'dashboard' ? '' : 'none'; }
}
function hbScope(sel) {
  Array.prototype.forEach.call(document.querySelectorAll('.dash-scope'), function (d) { d.hidden = d.id !== sel.value; });
}
function filterBadgerTable(input) {
  var table = input.closest('table');
  var filters = Array.prototype.map.call(table.querySelectorAll('tr.filter-row input'), function (i) { return i.value.toLowerCase(); });
  var rows = table.querySelectorAll('tr.data-row'); var shown = 0;
  rows.forEach(function (row) {
    var cells = row.children; var ok = true;
    for (var i = 0; i < filters.length; i++) { if (filters[i] && (!cells[i] || cells[i].textContent.toLowerCase().indexOf(filters[i]) === -1)) { ok = false; break; } }
    row.style.display = ok ? '' : 'none'; if (ok) shown++;
  });
  var status = table.parentNode.parentNode.querySelector('.filter-status');
  if (status) status.textContent = shown + ' of ' + rows.length + ' rows shown';
}
</script>
</head><body>
'@
    & $w "<h1 class=`"title`"><pre class='badger-logo' role='img' aria-label='HostBadger badger'>$(& $H $script:BadgerAscii)</pre><span>HostBadger: Windows Host Hardening Report</span></h1>"
    $newest = ($Hosts | Sort-Object CollectedUtc -Descending | Select-Object -First 1).CollectedUtc
    $oldest = ($Hosts | Sort-Object CollectedUtc | Select-Object -First 1).CollectedUtc
    $when = if ($newest -eq $oldest) { "snapshot $($newest.ToString('yyyy-MM-dd HH:mm')) UTC" } else { "snapshots $($oldest.ToString('yyyy-MM-dd')) to $($newest.ToString('yyyy-MM-dd')) UTC" }
    $aiMeta = ''
    if ($AiResult) {
        $aiMeta = " &middot; AI $(& $H $AiResult.Model)"
        if ($AiResult.ElapsedText) { $aiMeta += " $(& $H $AiResult.ElapsedText)" }
    }
    & $w "<div class=`"meta`">$(& $H $titleTarget) &middot; $when &middot; HostBadger v$ToolVersion &middot; analysis $ElapsedText$aiMeta</div>"
    if (@($Hosts | Where-Object { $_.Synthetic }).Count -gt 0) { & $w '<blockquote>Synthetic snapshots generated for testing and demonstration. No real host data.</blockquote>' }

    if ($hiddenCis -gt 0 -or $hiddenStig -gt 0 -or $HideCis -or $HideStig) {
        $what = @(); if ($HideCis) { $what += "$hiddenCis CIS-based" }; if ($HideStig) { $what += "$hiddenStig DISA STIG" }
        & $w "<blockquote>Hidden from this report: $($what -join ' and ') finding(s) (the compliance charts below still count them; the CSV and JSON Lines keep them).</blockquote>"
    }

    # ---------------- Dashboard tab (the fleet, and one view per host with a selector) ----------------
    $tabSel = ''
    if (-not $single) {
        $opts = @("<option value='dash-fleet'>Fleet ($(@($Hosts).Count) hosts)</option>") + @($Hosts | Sort-Object { $_.Score.Score } | ForEach-Object { $i = [array]::IndexOf(@($Hosts), $_); "<option value='dash-host-$i'>$(& $H $_.Name) ($($_.Score.Grade) &middot; $($_.Score.Score))</option>" })
        $tabSel = "<select id='dash-host' onchange='hbScope(this)' aria-label='Dashboard scope'>$($opts -join '')</select>"
    }
    & $w "<nav class='tabs'><button class='tab-btn active' data-for='dashboard' onclick=""hbTab('dashboard')"">Dashboard</button><button class='tab-btn' data-for='details' onclick=""hbTab('details')"">Details</button>$tabSel</nav>"
    & $w '<div data-tab="dashboard">'
    if ($single) { & $w "<div class='dash-scope' id='dash-fleet'>$(Get-DashboardHtml -Hosts $Hosts -All @($Split.Active) -Shown $findings -Title $Hosts[0].Name)</div>" }
    else {
        & $w "<div class='dash-scope' id='dash-fleet'>$(Get-DashboardHtml -Hosts $Hosts -All @($Split.Active) -Shown $findings -Title "Fleet of $(@($Hosts).Count) hosts")</div>"
        $actByHost = @{}; foreach ($f in @($Split.Active)) { $k = "$($f.Host)"; if (-not $actByHost.ContainsKey($k)) { $actByHost[$k] = New-Object System.Collections.Generic.List[object] }; $actByHost[$k].Add($f) }
        $shownByHost = @{}; foreach ($f in @($findings)) { $k = "$($f.Host)"; if (-not $shownByHost.ContainsKey($k)) { $shownByHost[$k] = New-Object System.Collections.Generic.List[object] }; $shownByHost[$k].Add($f) }
        $i = 0
        foreach ($hx in @($Hosts)) {
            $hAll = if ($actByHost.ContainsKey($hx.Name)) { $actByHost[$hx.Name].ToArray() } else { @() }
            $hShown = if ($shownByHost.ContainsKey($hx.Name)) { $shownByHost[$hx.Name].ToArray() } else { @() }
            & $w "<div class='dash-scope' id='dash-host-$i' hidden>$(Get-DashboardHtml -Hosts @($hx) -All $hAll -Shown $hShown -Title "$($hx.Name) ($($hx.Role))")</div>"
            $i++
        }
    }
    & $w '</div>'
    & $w '<div data-tab="details" hidden>'

    # ---------------- Cards ----------------
    & $w '<div class="cards">'
    if ($single) { & $w "<div class=`"card`"><div class=`"grade`">$($Hosts[0].Score.Grade) &middot; $($Hosts[0].Score.Score)/100</div><div class=`"lbl`">Hardening score ($($Hosts[0].Score.ChecksTriggered) checks triggered)</div></div>" }
    else {
        $avg = [int][Math]::Round((@($Hosts | ForEach-Object { $_.Score.Score }) | Measure-Object -Average).Average)
        & $w "<div class=`"card`"><div class=`"num`">$(@($Hosts).Count)</div><div class=`"lbl`">Hosts</div></div>"
        & $w "<div class=`"card`"><div class=`"grade`">$avg/100</div><div class=`"lbl`">Average hardening score</div></div>"
        $worstHost = $Hosts | Sort-Object { $_.Score.Score } | Select-Object -First 1
        & $w "<div class=`"card`"><div class=`"grade`">$($worstHost.Score.Grade) &middot; $($worstHost.Score.Score)</div><div class=`"lbl`">Weakest: $(& $H $worstHost.Name)</div></div>"
    }
    foreach ($s in $sevOrder) { & $w "<div class=`"card $($s.ToLower())`"><div class=`"num`">$($counts[$s])</div><div class=`"lbl`">$s findings</div></div>" }
    & $w '</div>'
    & $w '<div class="meta">Score per host = 100 &times; e<sup>&minus;penalty/100</sup>, where penalty sums a weight per triggered check at its worst severity (Critical 20, High 8, Medium 3, Low 1, the Low ones 10 at most); any Critical caps it at 35, any High at 65. It measures exposure: DISA STIG rules and the Brave policy gaps are compliance, shown on their own, and a KEV name match already judged by version (CVE data) is not counted twice.</div>'

    # ---------------- Compliance ----------------
    $compCharts = @()
    $comp = @('Compliant', 'Not compliant'); $compColors = @('#6E8B5F', '#E2372A')
    if ($compliance.StigEvaluated -gt 0) {
        $okS = $compliance.StigEvaluated - $compliance.StigFailed
        $compCharts += "<div><div class='pie-chart-title'>DISA STIG compliance: $([int][Math]::Round(100 * $okS / $compliance.StigEvaluated))% of $($compliance.StigEvaluated) rules judged</div>$(Get-SvgPieChart -Labels $comp -Values @($okS, $compliance.StigFailed) -Colors $compColors -CenterLabel 'rules')</div>"
    }
    if ($compliance.CisApplicable -gt 0) {
        $okC = $compliance.CisApplicable - $compliance.CisFailed
        $compCharts += "<div><div class='pie-chart-title'>CIS-based compliance: $([int][Math]::Round(100 * $okC / $compliance.CisApplicable))% of $($compliance.CisApplicable) checks</div>$(Get-SvgPieChart -Labels $comp -Values @($okC, $compliance.CisFailed) -Colors $compColors -CenterLabel 'checks')</div>"
    }

    $sevVals = @($sevOrder | ForEach-Object { $counts[$_] })
    $cats = @($script:CheckCatalog.Values | ForEach-Object { $_.Category } | Select-Object -Unique)
    $catVals = @($cats | ForEach-Object { $c = $_; @($findings | Where-Object { $_.Category -eq $c }).Count })
    $sevChart = "<div><div class='pie-chart-title'>Findings by severity</div>$(Get-SvgPieChart -Labels $sevOrder -Values $sevVals -Colors $script:BadgerSeverityColors -CenterLabel 'findings')</div>"
    $catChart = "<div class='chart-wide'><div class='pie-chart-title'>Findings by category</div>$(Get-SvgPieChart -Labels $cats -Values $catVals -Colors $script:BadgerCategoryRamp -CenterLabel 'findings')</div>"
    $gradeChart = ''
    if (-not $single) {
        $grades = @('A', 'B', 'C', 'D', 'E', 'F')
        $gVals = @($grades | ForEach-Object { $g = $_; @($Hosts | Where-Object { $_.Score.Grade -eq $g }).Count })
        $gradeChart = "<div><div class='pie-chart-title'>Hosts by grade</div>$(Get-SvgPieChart -Labels $grades -Values $gVals -Colors @('#2B2823', '#4B463D', '#7C7465', '#F2B632', '#EF8A6F', '#E2372A') -CenterLabel 'hosts')</div>"
    }

    # ---------------- Software and updates charts ----------------
    $allSoftware = @(foreach ($hostItem in $Hosts) { foreach ($sw in @($hostItem.Software)) { if ($sw) { [PSCustomObject]@{ Host = $hostItem.Name; Name = "$($sw.name)"; Version = "$($sw.version)"; Publisher = "$($sw.publisher)" } } } })
    $swCharts = @()
    if ($allSoftware.Count -gt 0) {
        # Publishers written differently ("Google LLC", "Google Inc.") count as one.
        $pubKey = { param($p) $k = ("$p".ToLower() -replace '[^a-z0-9]+', ' ').Trim() -replace '\b(inc|llc|ltd|corp|corporation|co|gmbh|sa|ag|limited|incorporated)\b', ''; ($k -replace '\s+', ' ').Trim() }
        $byPub = $allSoftware | Group-Object { $k = & $pubKey $_.Publisher; if ($k) { $k } else { '(unknown)' } } | Sort-Object Count -Descending
        $top = @($byPub | Select-Object -First 7)
        $pubLabels = @($top | ForEach-Object { $first = ($_.Group | Select-Object -First 1).Publisher; if ($_.Name -eq '(unknown)') { 'Unknown publisher' } elseif ($first.Length -gt 26) { $first.Substring(0, 26) } else { $first } })
        $pubVals = @($top | ForEach-Object { $_.Count })
        $rest = $allSoftware.Count - ($pubVals | Measure-Object -Sum).Sum
        if ($rest -gt 0) { $pubLabels += 'Other publishers'; $pubVals += $rest }
        $swCharts += "<div><div class='pie-chart-title'>Installed software by publisher ($($allSoftware.Count) installs)</div>$(Get-SvgPieChart -Labels $pubLabels -Values $pubVals -Colors $script:BadgerCategoryRamp -CenterLabel 'programs')</div>"
        if ($KevLoaded) {
            $kevCount = [Math]::Min($allSoftware.Count, @($Split.Active | Where-Object { $_.Type -eq 'kev_software_match' }).Count)
            $swCharts += "<div><div class='pie-chart-title'>Software and the CISA KEV catalog (by name)</div>$(Get-SvgPieChart -Labels @('Matches a KEV product', 'No match') -Values @($kevCount, ($allSoftware.Count - $kevCount)) -Colors @('#E2372A', '#6E8B5F') -CenterLabel 'programs')</div>"
        }
    }
    if (@($Hosts | Where-Object { $_.UpdatesSearched }).Count -gt 0) {
        $upd = @($Split.Active | Where-Object { $_.Type -eq 'updates_pending' })
        $searched = @($Hosts | Where-Object { $_.UpdatesSearched }).Count
        if ($upd.Count -eq 0) { $swCharts += "<div><div class='pie-chart-title'>Missing Windows updates: none found ($searched host(s) searched)</div>$(Get-SvgPieChart -Labels @('Up to date') -Values @($searched) -Colors @('#6E8B5F') -CenterLabel 'hosts')</div>" }
        else { $swCharts += "<div><div class='pie-chart-title'>Missing Windows updates by severity ($searched host(s) searched)</div>$(Get-SvgPieChart -Labels @('High', 'Medium', 'Low') -Values @(@($upd | Where-Object { $_.Severity -eq 'High' }).Count, @($upd | Where-Object { $_.Severity -eq 'Medium' }).Count, @($upd | Where-Object { $_.Severity -eq 'Low' }).Count) -Colors @('#EF8A6F', '#F2B632', '#B9B1A1') -CenterLabel 'updates')</div>" }
    }
    # ---------------- Local accounts: administrators versus standard users ----------------
    # Domain controllers have no local accounts, and a host whose Administrators group could not be
    # read is left out rather than counted as standard users.
    $acctChart = $null
    $mixes = @($Hosts | Where-Object { $_.AccountMix } | ForEach-Object { $_.AccountMix })
    if ($mixes.Count -gt 0) {
        $aAdm = ($mixes | Measure-Object -Property Admin -Sum).Sum
        $aStd = ($mixes | Measure-Object -Property Standard -Sum).Sum
        $aDis = ($mixes | Measure-Object -Property Disabled -Sum).Sum
        $acctChart = "<div><div class='pie-chart-title'>Local accounts: administrators vs standard users ($($mixes.Count) host(s))</div>$(Get-SvgPieChart -Labels @('Administrators (enabled)', 'Standard users (enabled)', 'Disabled') -Values @($aAdm, $aStd, $aDis) -Colors @('#EF8A6F', '#6E8B5F', '#B9B1A1') -CenterLabel 'accounts')</div>"
    }
    # One grid for all of them, the short legends first and the long category legend near the end.
    $allCharts = @($compCharts) + @($sevChart) + @($acctChart) + @($swCharts) + @($catChart) + @($gradeChart) | Where-Object { $_ }
    & $w "<div class='chart-row'>$($allCharts -join '')</div>"


    # ---------------- Coverage ----------------
    $allNe = @($Hosts | ForEach-Object { $_.NotEvaluated } | Where-Object { $_ })
    if ($allNe.Count -gt 0) {
        & $w '<blockquote class="warn"><b>Incomplete coverage.</b> Some data could not be collected; the checks below were <b>not evaluated</b> on the hosts listed (zero findings there does not mean compliant).<ul>'
        foreach ($g in ($allNe | Group-Object Type | Sort-Object Name)) {
            $hostsTxt = (@($g.Group | ForEach-Object { $_.Host } | Select-Object -Unique) -join ', ')
            $reasons = (@($g.Group | ForEach-Object { $_.Reason } | Select-Object -Unique) -join ' / ')
            & $w "<li><code>$($g.Name)</code> $(& $H $script:CheckCatalog[$g.Name].Title) &middot; $(@($g.Group).Count) host(s): $(& $H $hostsTxt). $(& $H $reasons)</li>"
        }
        & $w '</ul></blockquote>'
    }
    # Checks the organization's policy turned off (-PolicyFile): not run, not scored, and said so.
    $policyOffTypes = @($Hosts | ForEach-Object { $_.PolicyOff } | Where-Object { $_ } | Select-Object -Unique)
    if ($Config -and $Config.DisabledChecks -and $policyOffTypes.Count -gt 0) {
        & $w "<blockquote><b>Turned off by the policy &ldquo;$(& $H $Config.PolicyName)&rdquo;.</b> These checks were not run and do not count in the score:<ul>"
        foreach ($t in @($Config.DisabledChecks.Keys | Where-Object { $policyOffTypes -contains $_ })) {
            $why = "$($Config.DisabledChecks[$t])"
            & $w "<li><code>$t</code> $(& $H $script:CheckCatalog[$t].Title)$(if ($why) { " &middot; $(& $H $why)" })</li>"
        }
        & $w '</ul></blockquote>'
    }

    # ---------------- AI section (optional, written by AI.ps1) ----------------
    if ($AiResult) { & $w (ConvertTo-AiSectionHtml $AiResult) }

    # ---------------- Hosts ----------------
    # The score over the runs (-History), when at least one host has an earlier score.
    $withTrend = [bool](@($Hosts | Where-Object { $_.Trend -and $_.Trend.Previous }).Count)
    $findingsByHost = Group-ByHost $findings
    & $w "<details open><summary><h2>Hosts</h2></summary><div class=`"table-wrap`"><table><tr><th>Host</th><th>Role</th><th>Operating system</th><th>Collected (UTC)</th><th>As</th><th>Score</th>$(if ($withTrend) { '<th>Trend</th>' })<th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Not evaluated</th><th>EDR</th></tr>"
    # Not $h: PowerShell names are case-insensitive, and $H is the encoder.
    foreach ($hst in ($Hosts | Sort-Object { $_.Score.Score }, Name)) {
        $hf = @(Get-HostItems $findingsByHost $hst.Name)
        $as = if ($hst.AsSystem) { 'SYSTEM' } elseif ($hst.AsAdmin) { 'admin' } else { '<span style="color:var(--critical)">standard user</span>' }
        $row = "<tr class=`"data-row`"><td><b>$(& $H $hst.Name)</b></td><td>$(& $H $hst.Role)</td><td>$(& $H $hst.Os)</td><td>$($hst.CollectedUtc.ToString('yyyy-MM-dd HH:mm'))</td><td>$as</td><td>$($hst.Score.Grade) &middot; $($hst.Score.Score)</td>"
        if ($withTrend) {
            $tc = if ($hst.Trend -and $hst.Trend.Previous) { $col = if ($hst.Trend.Change -lt 0) { 'var(--critical)' } elseif ($hst.Trend.Change -gt 0) { 'var(--required)' } else { 'var(--muted)' }; "$(Get-TrendSvg $hst.Trend.Points)<br><span class=`"meta`" style=`"color:$col`">$(Get-TrendText $hst.Trend)</span>" } else { '<span class="meta">first run</span>' }
            $row += "<td>$tc</td>"
        }
        foreach ($s in $sevOrder) { $row += "<td>$(@($hf | Where-Object { $_.Severity -eq $s }).Count)</td>" }
        # What EDR the host runs: the agents found among its services, or "none found"; "unknown" without a service list.
        $edrText = if (-not $hst.EdrKnown) { '<span class="meta">unknown</span>' }
        elseif (@($hst.Edr).Count -eq 0) { '<span class="meta">none found</span>' }
        else { (@($hst.Edr | ForEach-Object { $c = if ($_.State -eq 'running') { '' } else { ' <span style="color:var(--critical)">(stopped)</span>' }; "$(& $H $_.Name)$c" }) -join '<br>') }
        $row += "<td>$(@($hst.NotEvaluated).Count)</td><td>$edrText</td></tr>"
        & $w $row
    }
    & $w '</table></div></details>'

    # ---------------- Remediation scripts ----------------
    if ($Remediation) {
        & $w '<details open><summary><h2>Remediation scripts</h2></summary>'
        & $w '<p class="meta">One script per host for the findings that have a safe, standard fix: a single setting, set to the value the benchmark expects. Each script only previews unless run with <code>-Apply</code>, saves the previous values in a rollback file (<code>-Restore &lt;file&gt; -Apply</code> puts them back), and refuses to run on another computer. HostBadger never runs them. Findings that need a decision (banner text, allowed administrators, password policy, services, BitLocker, Credential Guard, LAPS, user rights) have no script: follow the remediation text of the check.</p>'
        & $w '<div class="table-wrap"><table><tr><th>Host</th><th>Script</th><th>Settings</th><th>Findings with a script</th><th>Findings without</th></tr>'
        foreach ($ri in @($Remediation | Sort-Object Host)) {
            $fileTxt = if ($ri.File) { "<code>$(& $H $ri.File)</code>" } else { '<span class="meta">none</span>' }
            & $w "<tr class=`"data-row`"><td><b>$(& $H $ri.Host)</b></td><td>$fileTxt</td><td>$($ri.Actions)</td><td>$($ri.Fixable)</td><td>$($ri.NotFixable)</td></tr>"
        }
        & $w '</table></div></details>'
    }

    # ---------------- Category summary (DISA STIG is a framework: its row is in the summary by framework)
    & $w '<details open><summary><h2>Summary by category</h2></summary><div class="table-wrap"><table><tr><th>Category</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Checks triggered</th><th>Hosts affected</th></tr>'
    foreach ($c in @($cats | Where-Object { $_ -ne 'DISA STIG' })) {
        $cf = @($findings | Where-Object { $_.Category -eq $c })
        $row = "<tr class=`"data-row`"><td>$(& $H $c)</td>"
        foreach ($s in $sevOrder) { $row += "<td>$(@($cf | Where-Object { $_.Severity -eq $s }).Count)</td>" }
        $row += "<td>$(@($cf | ForEach-Object { $_.Type } | Select-Object -Unique).Count)</td><td>$(@($cf | ForEach-Object { $_.Host } | Select-Object -Unique).Count)</td></tr>"
        & $w $row
    }
    & $w '</table></div></details>'

    # ---------------- Summary by framework: CIS, DISA STIG and the Essential Eight strategies cut across
    # the categories, so a finding can count in more than one row.
    $e8TypeSet = @{}; foreach ($k in $script:E8Strategies.Keys) { foreach ($t in @($script:E8Strategies[$k].Checks)) { $e8TypeSet[$t] = $true } }
    $fwRows = New-Object System.Collections.Generic.List[object]
    $fwRows.Add(@('CIS benchmarks', @($findings | Where-Object { $_.Cis }), $(if ($HideCis) { "$hiddenCis hidden (-HideCis)" } else { '' })))
    $fwRows.Add(@('DISA STIG', @($findings | Where-Object { $_.Category -eq 'DISA STIG' }), $(if ($HideStig) { "$hiddenStig hidden (-HideStig)" } else { '' })))
    $fwRows.Add(@('ACSC Essential Eight (checks tied to its requirements)', @($findings | Where-Object { $e8TypeSet.ContainsKey("$($_.Type)") }), ''))
    # NIS2 / ACN only when asked for (-Nis2Acn: the hosts then carry their ACN status).
    $acnOn = @($Hosts | Where-Object { $_.Acn }).Count -gt 0
    if ($acnOn) {
        $acnTypeSet = @{}; foreach ($r in $script:AcnRequirements) { foreach ($t in @($r.Checks)) { $acnTypeSet[$t] = $true } }
        $fwRows.Add(@('NIS2: ACN basic measures (checks tied to its requirements)', @($findings | Where-Object { $acnTypeSet.ContainsKey("$($_.Type)") }), ''))
    }
    foreach ($k in $script:E8Strategies.Keys) {
        $st = $script:E8Strategies[$k]; $set = @($st.Checks)
        $fwRows.Add(@("&nbsp;&nbsp;&nbsp;E8: $(& $H $st.Label)", @($findings | Where-Object { $set -contains "$($_.Type)" }), $(if ($st.Note) { $st.Note } else { '' })))
    }
    $fwIntro = if ($acnOn) { 'CIS, DISA STIG, the ACSC Essential Eight and the NIS2 ACN basic measures cut across the categories: a finding can count in more than one row. The Essential Eight and ACN rows are the HostBadger checks that judge one of their requirements; the maturity levels and the requirements not met are in the dashboard.' } else { 'CIS, DISA STIG and the ACSC Essential Eight cut across the categories: a finding can count in more than one row. The Essential Eight rows are the HostBadger checks that judge a requirement of each strategy; the maturity levels are in the dashboard.' }
    & $w ('<details open><summary><h2>Summary by framework</h2></summary><p class="meta">' + $fwIntro + '</p><div class="table-wrap"><table><tr><th>Framework</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Checks triggered</th><th>Hosts affected</th></tr>')
    foreach ($fr in $fwRows) {
        $ff = @($fr[1]); $name = if ($fr[0] -like '&nbsp;*') { $fr[0] } else { & $H $fr[0] }
        $row = "<tr class=`"data-row`"><td>$name$(if ($fr[2]) { " <span class='meta'>($(& $H $fr[2]))</span>" })</td>"
        foreach ($s in $sevOrder) { $row += "<td>$(@($ff | Where-Object { $_.Severity -eq $s }).Count)</td>" }
        $row += "<td>$(@($ff | ForEach-Object { $_.Type } | Select-Object -Unique).Count)</td><td>$(@($ff | ForEach-Object { $_.Host } | Select-Object -Unique).Count)</td></tr>"
        & $w $row
    }
    & $w '</table></div></details>'

    # ---------------- Findings by check ----------------
    & $w '<details open><summary><h2>Findings by check</h2></summary>'
    if ($findings.Count -eq 0) { & $w '<p>No findings.</p>' }
    $typeRows = @($findings | Group-Object Type | ForEach-Object {
            $worst = ($_.Group | Sort-Object { - $script:SeverityRank[$_.Severity] } | Select-Object -First 1).Severity
            [PSCustomObject]@{ Type = $_.Name; Worst = $worst; Items = $_.Group; Rank = $script:SeverityRank[$worst] }
        } | Sort-Object @{ Expression = 'Rank'; Descending = $true }, @{ Expression = { $_.Items.Count }; Descending = $true })
    foreach ($t in $typeRows) {
        $meta = $script:CheckCatalog[$t.Type]
        $nHosts = @($t.Items | ForEach-Object { $_.Host } | Select-Object -Unique).Count
        & $w "<details class=`"check`"><summary>$(Get-SevPill $t.Worst)<span class=`"check-title`">$(& $H $meta.Title)</span><span class=`"check-id`">$($t.Type) &middot; $(& $H $meta.Category)</span><span class=`"count`">$(@($t.Items).Count) finding(s) on $nHosts host(s)</span></summary><div class=`"body`">"
        & $w "<div class=`"kv`"><b>Why it matters.</b> $(& $H $meta.Description)</div>"
        if ($meta.Attacks) { & $w "<div class=`"kv attacks`"><b>Attacks it enables.</b> $(& $H $meta.Attacks)</div>" }
        if ($meta.Tools) { & $w "<div class=`"kv tools`"><b>Tools attackers use.</b> $(& $H $meta.Tools)</div>" }
        & $w "<div class=`"kv`"><b>Remediation.</b> $(& $H $meta.Remediation)</div>"
        if ($meta.Mitre) { & $w "<div class=`"kv`"><b>MITRE ATT&amp;CK.</b> $(Get-MitreLink $meta.Mitre)</div>" }
        # The chains of data\attack-paths.json this check is a stage of (the Attack paths panel).
        $apOf = @((Get-AttackPathNamesByCheck)[$t.Type] | Where-Object { $_ })
        if ($apOf.Count) { & $w "<div class=`"kv`"><b>Attack paths it is a stage of.</b> $(& $H ($apOf -join ' | '))</div>" }
        $e8Of = @($script:E8Requirements | Where-Object { @($_.Checks) -contains $t.Type } | ForEach-Object { "$($script:E8Strategies[$_.S].Label), ML$($_.L): $($_.Req)" } | Select-Object -Unique)
        if ($e8Of.Count) { & $w "<div class=`"kv`"><b>ACSC Essential Eight.</b> $(& $H ($e8Of -join ' | '))</div>" }
        $acnOf = @($script:AcnRequirements | Where-Object { $acnOn -and @($_.Checks) -contains $t.Type } | ForEach-Object { "$($_.Code) p.$($_.P)$(if ($_.E) { ' (Allegato 2 only)' })" } | Select-Object -Unique)
        if ($acnOf.Count) { & $w "<div class=`"kv`"><b>NIS2, ACN basic measures.</b> $(& $H ($acnOf -join ', '))</div>" }
        if ($meta.Cis -or $meta.CisServer) {
            if ($meta.Cis) { & $w "<div class=`"kv`"><b>CIS Windows 11 Enterprise v3.0.0.</b> rule $(& $H $meta.Cis)</div>" }
            # Servers quote their own benchmark (data\cis-map.json): list the rules their findings name.
            foreach ($g in @($t.Items | Where-Object { $_.CisBenchmark -and $_.CisBenchmark -notmatch 'Windows 11' } | Group-Object CisBenchmark)) {
                $rules = @($g.Group | ForEach-Object { "$($_.Cis)" } | Where-Object { $_ } | Sort-Object -Unique)
                & $w "<div class=`"kv`"><b>$(& $H ($g.Name -replace '^CIS Microsoft ', 'CIS ' -replace ' Benchmark', '')).</b> rule $(& $H ($rules -join '; '))</div>"
            }
        }
        # Found / Required: the value on the host next to the value the framework asks for, when known.
        $fe = @($t.Items | Where-Object { $_.Found -or $_.Expected }).Count -gt 0
        & $w "<div class=`"table-wrap`"><table><tr><th>Severity</th><th>Host</th><th>Object</th>$(if ($fe) { '<th>Found</th><th>Required</th>' })<th>Detail</th></tr>"
        foreach ($f in ($t.Items | Sort-Object { - $script:SeverityRank[$_.Severity] }, Host, Object)) {
            $feCells = if ($fe) { "<td class=`"found`">$(& $H $f.Found)</td><td class=`"required`">$(& $H $f.Expected)</td>" } else { '' }
            & $w "<tr class=`"data-row`"><td>$(Get-SevPill $f.Severity)</td><td><b>$(& $H $f.Host)</b></td><td>$(& $H $f.Object)</td>$feCells<td>$(& $H $f.Detail)</td></tr>"
        }
        & $w '</table></div>'
        # The fix, when there is a safe, standard one: plain PowerShell right under the findings it
        # fixes.
        if ($script:FixTypes -and $script:FixTypes.ContainsKey($t.Type)) {
            $blocks = @(Get-CheckFixBlocks -Type $t.Type -Findings $t.Items -HostRoles $hostRoles -Config $Config)
            if ($blocks.Count -gt 0) {
                $withScript = $blocks[0].WithScript
                & $w "<details class=`"fix`" open><summary>Fix script <span class=`"meta`">$withScript of $(@($t.Items).Count) finding(s) &middot; read it, run it elevated in Windows PowerShell 5.1; it changes nothing until <code>`$Apply = `$true</code></span></summary>"
                foreach ($b in $blocks) {
                    $forHosts = if ($blocks.Count -gt 1 -or @($b.Hosts).Count -lt $nHosts) { "<div class=`"meta`">For: $(& $H ($b.Hosts -join ', '))</div>" } else { '' }
                    & $w "$forHosts<div class=`"fix-box`"><button type=`"button`" class=`"copy`" onclick=`"copyFix(this)`">Copy</button><pre class=`"fix-code`">$(& $H $b.Code)</pre></div>"
                }
                $missing = @($t.Items).Count - $withScript
                if ($missing -gt 0) { & $w "<div class=`"meta`">$missing finding(s) of this check have no script: follow the remediation text above.</div>" }
                & $w '<div class="meta">Group Policy or Intune can set a value back: fix it there if the host is managed. Test on a pilot host first.</div></details>'
            }
        }
        & $w '</div></details>'
    }
    & $w '</details>'

    # ---------------- Comparison ----------------
    if ($Comparison) {
        & $w "<details open><summary><h2>Comparison with previous run</h2></summary><p class=`"meta`">Baseline: $(& $H $Comparison.PreviousPath). Matched by (check, host, object); hosts missing from this run are not counted as resolved.</p>"
        & $w "<div class=`"cards`"><div class=`"card`"><div class=`"num compare-new`">$(@($Comparison.New).Count)</div><div class=`"lbl`">New</div></div><div class=`"card`"><div class=`"num compare-resolved`">$(@($Comparison.Resolved).Count)</div><div class=`"lbl`">Resolved</div></div><div class=`"card`"><div class=`"num`">$(@($Comparison.Persisting).Count)</div><div class=`"lbl`">Still present</div></div></div>"
        & $w '<div class="table-wrap"><table><tr><th>Status</th><th>Severity</th><th>Check</th><th>Host</th><th>Object</th><th>Detail</th></tr>'
        foreach ($f in $Comparison.New) { & $w "<tr class=`"data-row`"><td class=`"compare-new`">NEW</td><td>$(Get-SevPill $f.Severity)</td><td>$($f.Type)</td><td>$(& $H $f.Host)</td><td>$(& $H $f.Object)</td><td>$(& $H $f.Detail)</td></tr>" }
        foreach ($f in $Comparison.Resolved) { & $w "<tr class=`"data-row`"><td class=`"compare-resolved`">RESOLVED</td><td>$(Get-SevPill $f.Severity)</td><td>$($f.Type)</td><td>$(& $H $f.Host)</td><td>$(& $H $f.Object)</td><td>$(& $H $f.Detail)</td></tr>" }
        & $w '</table></div></details>'
    }

    # ---------------- Accepted risks ----------------
    if (@($Split.Accepted).Count -gt 0 -or @($Split.Expired).Count -gt 0) {
        & $w '<details><summary><h2>Accepted risks (exceptions)</h2></summary>'
        if (@($Split.Expired).Count -gt 0) {
            & $w '<blockquote class="warn"><b>Expired exceptions ignored</b> (their findings are back in the report):<ul>'
            foreach ($e in $Split.Expired) { & $w "<li><code>$(& $H $e.type)</code> / $(& $H $e.host) / $(& $H $e.object): expired $(& $H $e.expires). $(& $H $e.reason)</li>" }
            & $w '</ul></blockquote>'
        }
        & $w '<div class="table-wrap"><table><tr><th>Severity</th><th>Check</th><th>Host</th><th>Object</th><th>Reason</th><th>Owner</th><th>Expires</th></tr>'
        foreach ($a in $Split.Accepted) {
            & $w "<tr class=`"data-row`"><td>$(Get-SevPill $a.Finding.Severity)</td><td>$($a.Finding.Type)</td><td>$(& $H $a.Finding.Host)</td><td>$(& $H $a.Finding.Object)</td><td>$(& $H $a.Exception.reason)</td><td>$(& $H $a.Exception.owner)</td><td>$(& $H $a.Exception.expires)</td></tr>"
        }
        & $w '</table></div></details>'
    }

    # ---------------- Installed software (filterable) ----------------
    if ($allSoftware.Count -gt 0) {
        $kevNames = @{}
        foreach ($kf in @($Split.Active | Where-Object { $_.Type -eq 'kev_software_match' })) {
            $mm = [regex]::Match("$($kf.Detail)", '^Installed as (.+) \((?:version [^)]*|no version recorded)\)\.')
            if ($mm.Success) { $kevNames["$($kf.Host)|$($mm.Groups[1].Value)".ToLower()] = $true }
        }
        $rows = @($allSoftware | Group-Object { "$($_.Name)|$($_.Version)|$($_.Publisher)".ToLower() } | Sort-Object { $_.Group[0].Name })
        $shown = @($rows | Select-Object -First 3000)
        & $w "<details><summary><h2>Installed software</h2></summary><p class=`"meta`">What Programs and Features lists on $(@($Hosts).Count) host(s): $($allSoftware.Count) installs, $($rows.Count) distinct. Per-user installs are not listed.$(if ($KevLoaded) { ' The last column marks programs that match a product in the CISA KEV catalog by name only (no version ranges: verify against the vendor advisory).' })</p><div class=`"table-wrap`"><table>"
        & $w '<tr><th>Program</th><th>Version</th><th>Publisher</th><th>Hosts</th><th>KEV</th></tr>'
        & $w ('<tr class="filter-row">' + ((1..5 | ForEach-Object { '<td><input type="text" placeholder="filter" oninput="filterBadgerTable(this)"></td>' }) -join '') + '</tr>')
        foreach ($g in $shown) {
            $first = $g.Group[0]
            $hostNames = @($g.Group | ForEach-Object { $_.Host } | Select-Object -Unique)
            $isKev = @($hostNames | Where-Object { $kevNames.ContainsKey("$_|$($first.Name)".ToLower()) }).Count -gt 0
            $hostsCell = if ($single) { '' } else { "$($hostNames.Count)" }
            & $w "<tr class=`"data-row`"><td>$(& $H $first.Name)</td><td>$(& $H $first.Version)</td><td>$(& $H $first.Publisher)</td><td>$hostsCell</td><td>$(if ($isKev) { 'match' } else { '' })</td></tr>"
        }
        & $w "</table></div><div class=`"filter-status`">$($shown.Count) rows$(if ($rows.Count -gt $shown.Count) { " (first 3000 of $($rows.Count))" })</div></details>"
    }

    # ---------------- All findings (filterable) ----------------
    & $w '<details><summary><h2>All findings</h2></summary><div class="table-wrap"><table>'
    & $w '<tr><th>Severity</th><th>Check</th><th>Category</th><th>Host</th><th>Object</th><th>Detail</th><th>MITRE</th></tr>'
    & $w ('<tr class="filter-row">' + ((1..7 | ForEach-Object { '<td><input type="text" placeholder="filter" oninput="filterBadgerTable(this)"></td>' }) -join '') + '</tr>')
    foreach ($f in ($findings | Sort-Object { - $script:SeverityRank[$_.Severity] }, Host, Type, Object)) {
        & $w "<tr class=`"data-row`"><td>$(Get-SevPill $f.Severity)</td><td>$($f.Type)</td><td>$(& $H $f.Category)</td><td>$(& $H $f.Host)</td><td>$(& $H $f.Object)</td><td>$(& $H $f.Detail)</td><td>$(Get-MitreLink $f.Mitre)</td></tr>"
    }
    & $w "</table></div><div class=`"filter-status`">$($findings.Count) rows</div></details>"

    & $w "<p class=`"meta`" style=`"margin-top:32px`">Thresholds: updates $($Config.MaxPatchAgeDays) days, Defender signatures $($Config.MaxSignatureAgeDays) days, cached logons $($Config.MaxCachedLogonsWorkstation) (workstations) / $($Config.MaxCachedLogonsServer) (servers), Security log $($Config.MinSecurityLogKB) KB, support warning $($Config.SupportWarningDays) days.</p>"
    & $w '</div>'
    & $w '<p class="meta">Generated by HostBadger from read-only snapshots. The report contains host configuration details: handle as confidential.</p>'
    # The figures above as data, for the Results tab of the window (a JSON block: the browser never runs it).
    $summary = ConvertTo-ReportSummaryJson -Hosts $Hosts -Split $Split -Comparison $Comparison -Compliance $compliance -ToolVersion $ToolVersion -AiResult $AiResult -Remediation $Remediation -HiddenCis $hiddenCis -HiddenStig $hiddenStig
    & $w "<script type=`"application/json`" id=`"hostbadger-summary`">$summary</script>"
    & $w '</body></html>'
    return $sb.ToString()
}
