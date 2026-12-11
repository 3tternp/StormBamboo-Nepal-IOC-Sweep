<#
.SYNOPSIS
  Read-only IOC sweep for the StormBamboo Nepal-Tibet flood spear-phishing campaign (Volexity, 10 Dec 2026).

.DESCRIPTION
  Vairav Technology Security advisory VTS-SA-2026-1211-STORMBAMBOO.

  HOST MODE (default, Windows, run as Administrator):
    - lure file names and Volexity SHA-256 hashes in user Downloads/Desktop/Documents/Temp/AppData and ProgramData
    - C:\ProgramData\OWSLYLMRFL folder, log_P.de marker, side-loading pairs (0.exe + mpclient.dll / libcef.dll / DuiLib.dll)
    - every user's Run keys for "MgsRegRoot" or values pointing into C:\ProgramData\OWSLYLMRFL
    - scheduled task "Check User Clip Server" (name taken from Volexity's HEADACHE YARA rule; Vairav assessment)
    - DNS client cache and hosts file for StormBamboo domains; live TCP connections to StormBamboo IPs
  LOG MODE (-LogPath, any OS with PowerShell 7):
    - searches mail-gateway, proxy, DNS and firewall exports (text/CSV/JSON, plain or .gz) for domains,
      IPs, URL paths, hashes, lure names, "/?dsfds=" and the "Chrome/1337.0.0.0" user-agent string.

  The script is read-only: it changes nothing, sends no network traffic and needs no internet access.

.PARAMETER LogPath      Files or folders of exported logs to search (switches to log mode).
.PARAMETER OutDir       Write findings.csv and summary.json here.
.PARAMETER ScanRoot     Override the folders scanned for files in host mode (also usable on Linux/macOS).
.PARAMETER MaxFileMB    Skip hashing files larger than this (default 100).
.PARAMETER NoHash       Do not hash files (faster; name checks only).
.PARAMETER ExtraSha256  Additional SHA-256 values to look for (your own IOCs).

.NOTES
  Exit codes: 0 nothing found, 2 low-confidence matches only, 3 strong indicator found (treat as an incident), 4 error.
  IOCs: Volexity threat-intel repository, 2026/2026-12-10 StormBamboo (iocs.csv) and blog text.
  Version 1.0.0 (11 Dec 2026). License: MIT.
#>
[CmdletBinding()]
param(
    [string[]]$LogPath,
    [string]$OutDir,
    [string[]]$ScanRoot,
    [int]$MaxFileMB = 100,
    [switch]$NoHash,
    [string[]]$ExtraSha256
)

$ErrorActionPreference = 'Stop'
$Version = '1.0.0'

# ---------------------------------------------------------------- indicators (Volexity)
$Sha256 = @(
    '07e876715bcebf8ccde685bb168c40defdb6d8a3eaed901f86efb2524e3b7af7',
    '0ef8e353ce7d31a3d285f3fe47ea2de0536010dae817680cccc66568b0dd636d',
    '1636a3062f77878a78413f8fc1ef98c2bb8a07ddd5175ddb3dd046dd6537fd84',
    '1c0e99762a1f05e328183f73278b215ccea1834d5e62be11941a392373550930',
    '1d6a37e1ef35da9cb16f13139396e5e254fc3672e4c2ed82a5d8da38ebd1aa15',
    '20ecd4eaeb3be0ab2ee8f62a8e08f2fe7eea4fffddb9cb6094906ebcee79a2ea',
    '241a3cf41b3e8510990a9337b631556e203db4f443810037c5051bcd36e4fe40',
    '27611befd15e5199bcc5e0dbc44a8015c2da849b489a7658c212eeb64b3ec104',
    '2c0cfe2f4f1e7539b4700e1205411ec084cbc574f9e4710ecd4733fbf0f8a7dc',
    '2de6314cfcee03adadda4ccf2dbda18b8770e679019a84018dcb3daaa726df7e',
    '380b87f8d7e457734b55b2d855355eb720b143e5ae489d64fa40ee15a177a47f',
    '3abd4c168fcbcf53bb12eb5e9a44a4a5daa778caec6d582d074047e1c2509342',
    '42053281f773fcb3e3e5d1c3a1a1463403d5f02e6e2ed02659845b7dee76ca9f',
    '54198678b98c2094e74159d7456dd74d12ab4244e1d9376d8f4d864f6237cd79',
    '5add737bf1ccfb3c2c44b866fdf00804edf831d3ba6e95e1e0d75993d597d897',
    '5c6d47c2df81a4a76b8dbefd6463affd138e5e9401e162b6304d7e1772a42c2d',
    '621a97b089a517650fbcf3e0b21ea557772f3456735b61746beb79307b1d9995',
    '73717d367cc611fc65c86a58c36db11f1f8a8e3e47d32ab7ee1a93ec52deb09c',
    '7c0f47ba44685b6e2e11844726ca4587f2e19e5e658b858ed3ea1434bb68b92e',
    '7e097d848add51031d75a66ea1ce70e213e1d57fefdd3a9bfcfacbc4c6e8b2ad',
    '840fa581c4f38d5428f5c43fb2fbcc33a7c7b42bfdae8a4497ce2657051c0985',
    '8d6e11a67e154dbb6cb726879856094b150b01e8eb55bf5bd8bdd3a2b01ed703',
    '90596a3808c6c933f778a8e6d0af4324246f613376c8fb5072b68ef3983e6175',
    '93037a97e5d256ddbb1fae95ce01f40e99e12ac35d69c803884886d3c5c87b77',
    'a9cb7c8e61a63fb06fa34981d3b95bf97adacbdf8e0350b2eea99406907d09c1',
    'b9bb0ea054bb4a0ad891e640bbadeeb7f13bf721fc670ccdedc7a1e70aceb092',
    'c6c58005c9c4652a56de670c1239c919e58c759e26245ba86a044a5e9f5f911f',
    'd1616108289cdee7aa306f2eec5c3d443a277d793abd16776c539f9aaeb08d8b',
    'ea6fa1c3f7568cb29a844740edeeafbed2c8d5cd156ec7028f2ecb02ea84d40f',
    'ea8eb3af368d307f6ec0a73d39f833f4f1c72ec9daf65a704e91c18517e98334',
    'ee6a3331c6b8f3f955def71a6c7c97bf86ddf4ce3e75a63ea4e9cd6e20701024',
    'f670e9e4ef417cbdb87c262c7952548833768761202143538e14f43288e21257'
)
$IPs = @(
    '103.96.130.2',
    '103.96.131.150',
    '114.64.255.138',
    '13.215.177.53',
    '172.245.118.81',
    '38.180.190.94',
    '92.38.178.53'
)
$Domains = @(
    'blog.tibetanmonasteries.com',
    'cdn.cloudshare.sbs',
    'chromehearts.live',
    'cloudshare.sbs',
    'dorje-shugden.com',
    'file.tibetanmonasteries.com',
    'lantern.it.com',
    'mail.cloudshare.sbs',
    'my-privostore.xyz',
    'ngawang-gaden.blog',
    'niccenter.net',
    'prosperousera.com',
    'tibet-library.shop',
    'tibetanbuddhismindia.org',
    'tibethumanrights.com',
    'www.ngawang-gaden.blog'
)
# URL host+path fragments (scheme removed). Several hosts are compromised legitimate sites: match the path, not the host.
$UrlFragments = @(
    '172.245.118.81:8000/8443.exe',
    'agaeapts.gov.in/Downloads/Sponsorship%20Details.zip',
    'blog.tibetanmonasteries.com/?_=21763',
    'cdn.cloudshare.sbs/?dsfds=15559',
    'cdn.cloudshare.sbs/cdn/adjust_static_windows.js',
    'cdn.jazenetworks.com/Application%20Form.zip',
    'cdn.jazenetworks.com/Billing%20Information.zip',
    'doca.gov.in/Reimbursement%20Plan.zip',
    'doca.gov.in/file/Itinerary.tar',
    'doca.gov.in/file/Itinerary.zip',
    'doca.gov.in/img/Application%20Form.zip',
    'hr.aiimsraipur.edu.in/Information%20on%20the%20deceased.tar.gz',
    'hr.aiimsraipur.edu.in/img/Application%20Form.zip',
    'it.dalailama.com/assets/pictures/2009/2009-Travels/2009_Italy/Application-Form.zip',
    'it.dalailama.com/cpresources/application%20form.zip',
    'nird.gov.in/SMS/PDF/Application%20Form.zip',
    'nird.gov.in/file/Application%20Form.zip',
    'oorja.bsnl.in/tmp/Billing%20Information.zip',
    'vizagcitypolice.gov.in/file/Case%20Details.zip',
    'www.aiimsraipur.edu.in/upload/AIIMS_Raipur.zip'
)
$LureNamesStrong = @('Information on the deceased', 'POWERFUL_EDDY', '個人簡歷-徐懿慶')
$LureNamesWeak   = @('Application Form.zip', 'Application-Form.zip', 'Billing Information.zip', 'Case Details.zip',
                     'Sponsorship Details.zip', 'Reimbursement Plan.zip', 'AIIMS_Raipur.zip', 'Itinerary.zip', 'Itinerary.tar',
                     'Dilemma.rar', 'video.zip')
$TrafficPatterns = @('/?dsfds=', '?_=21763', 'Chrome/1337.0.0.0', 'adjust_static_windows.js')
$SubjectPatterns = @('Humanitarian Assistance Request')
$TaskName  = 'Check User Clip Server'
$RunValue  = 'MgsRegRoot'
$DropDir   = 'OWSLYLMRFL'

$ExtraSha256 = @($ExtraSha256 | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLowerInvariant() })
$ShaSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($h in @($Sha256) + $ExtraSha256) { [void]$ShaSet.Add($h) }

$Findings = [System.Collections.Generic.List[object]]::new()
function Add-Finding([string]$Severity, [string]$Check, [string]$Indicator, [string]$Location, [string]$Detail) {
    $Findings.Add([pscustomobject]@{ Severity = $Severity; Check = $Check; Indicator = $Indicator; Location = $Location; Detail = $Detail })
}

$IsWin = ($PSVersionTable.PSEdition -eq 'Desktop') -or $IsWindows

# Domain regex: the domain or any subdomain, bounded so that e.g. "notcloudshare.sbs" does not match.
$DomRegex = [regex]::new('(?<![A-Za-z0-9-])(?:[A-Za-z0-9-]+\.)*(' + (($Domains | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![A-Za-z0-9-]|\.[A-Za-z0-9])', 'IgnoreCase')
$IpRegex  = [regex]::new('(?<![0-9.])(' + (($IPs | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![0-9])')
$ShaRegex = [regex]::new('(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])')

function Test-Line([string]$line, [string]$where) {
    $hit = $false
    $decoded = $line
    try { $decoded = [System.Uri]::UnescapeDataString($line) } catch { }
    foreach ($m in $DomRegex.Matches($line)) { Add-Finding 'High' 'Log: domain' $m.Groups[1].Value $where $m.Value; $hit = $true }
    foreach ($m in $IpRegex.Matches($line))  { Add-Finding 'High' 'Log: IP address' $m.Groups[1].Value $where ''; $hit = $true }
    foreach ($m in $ShaRegex.Matches($line)) { if ($ShaSet.Contains($m.Value)) { Add-Finding 'High' 'Log: file hash' $m.Value.ToLowerInvariant() $where ''; $hit = $true } }
    foreach ($u in $UrlFragments) {
        $ud = [System.Uri]::UnescapeDataString($u)
        if ($line.IndexOf($u, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $decoded.IndexOf($ud, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            Add-Finding 'High' 'Log: URL' $u $where ''; $hit = $true
        }
    }
    foreach ($p in $TrafficPatterns) { if ($line.IndexOf($p, [StringComparison]::OrdinalIgnoreCase) -ge 0) { Add-Finding 'High' 'Log: HEADACHE/SLIVER traffic pattern' $p $where ''; $hit = $true } }
    foreach ($n in $LureNamesStrong) {
        if ($decoded.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) { Add-Finding 'High' 'Log: lure name' $n $where ''; $hit = $true }
    }
    foreach ($s in $SubjectPatterns) { if ($line.IndexOf($s, [StringComparison]::OrdinalIgnoreCase) -ge 0) { Add-Finding 'Low' 'Log: lure subject' $s $where 'Review the message; subject alone is not proof'; $hit = $true } }
    foreach ($n in $LureNamesWeak) {
        if ($decoded.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) { Add-Finding 'Low' 'Log: common lure archive name' $n $where 'Generic name; check sender and link'; $hit = $true }
    }
    return $hit
}

function Get-LogLines([string]$file) {
    if ($file -match '\.gz$') {
        $fs = [System.IO.File]::OpenRead($file)
        try {
            $gz = [System.IO.Compression.GZipStream]::new($fs, [System.IO.Compression.CompressionMode]::Decompress)
            $sr = [System.IO.StreamReader]::new($gz)
            while ($null -ne ($l = $sr.ReadLine())) { $l }
            $sr.Dispose()
        } finally { $fs.Dispose() }
    } else {
        foreach ($l in [System.IO.File]::ReadLines($file)) { $l }
    }
}

function Invoke-LogMode {
    $files = foreach ($p in $LogPath) {
        if (Test-Path -LiteralPath $p -PathType Container) { Get-ChildItem -LiteralPath $p -File -Recurse | ForEach-Object FullName }
        elseif (Test-Path -LiteralPath $p -PathType Leaf) { (Resolve-Path -LiteralPath $p).Path }
        else { Write-Warning "Not found: $p" }
    }
    $n = 0
    foreach ($f in $files) {
        $i = 0
        try {
            Get-LogLines $f | ForEach-Object { $i++; if ($_) { [void](Test-Line $_ "${f}:$i") } }
            $n++
        } catch { Write-Warning "Could not read ${f}: $($_.Exception.Message)" }
    }
    Write-Host "Searched $n log file(s)."
}

function Get-ScanRoots {
    if ($ScanRoot) { return $ScanRoot }
    $roots = @()
    if ($IsWin) {
        $profiles = Get-ChildItem -LiteralPath "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue
        foreach ($u in $profiles) {
            foreach ($s in 'Downloads', 'Desktop', 'Documents', 'AppData\Local\Temp', 'AppData\Roaming', 'AppData\Local') {
                $p = Join-Path $u.FullName $s; if (Test-Path -LiteralPath $p) { $roots += $p }
            }
        }
        $roots += "$env:ProgramData", "$env:windir\Temp"
    }
    return $roots
}

function Invoke-FileChecks {
    $maxBytes = [int64]$MaxFileMB * 1MB
    $hashExt = '\.(exe|dll|zip|rar|gz|tgz|tar|7z|docx?|lnk|bin|js|scr)$'
    foreach ($root in (Get-ScanRoots)) {
        Write-Host "Scanning $root"
        $items = Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue
        foreach ($f in $items) {
            $name = $f.Name
            foreach ($n in $LureNamesStrong) { if ($name.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) { Add-Finding 'High' 'File: lure name' $n $f.FullName '' } }
            foreach ($n in $LureNamesWeak)   { if ($name -ieq $n) { Add-Finding 'Low' 'File: common lure archive name' $n $f.FullName 'Generic name; check where it came from' } }
            if ($name -ieq 'log_P.de') { Add-Finding 'High' 'File: VSHELL marker' 'log_P.de' $f.FullName '' }
            if ($f.FullName -match [regex]::Escape($DropDir)) { Add-Finding 'High' 'File: Lantern VSHELL folder' $DropDir $f.FullName '' }
            if ($name -ieq '0.exe') {
                foreach ($d in 'mpclient.dll', 'libcef.dll', 'DuiLib.dll') {
                    if (Test-Path -LiteralPath (Join-Path $f.DirectoryName $d)) { Add-Finding 'High' 'File: side-loading pair' "0.exe + $d" $f.DirectoryName '' }
                }
            }
            if ($name -ieq 'lantern-installer.exe' -and (Test-Path -LiteralPath (Join-Path $f.DirectoryName 'DuiLib.dll'))) {
                Add-Finding 'High' 'File: side-loading pair' 'lantern-installer.exe + DuiLib.dll' $f.DirectoryName ''
            }
            if (-not $NoHash -and $f.Length -le $maxBytes -and ($name -match $hashExt -or $ExtraSha256.Count -gt 0)) {
                try {
                    $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
                    if ($ShaSet.Contains($h)) { Add-Finding 'High' 'File: SHA-256 match' $h.ToLowerInvariant() $f.FullName '' }
                } catch { }
            }
        }
    }
}

function Invoke-WindowsChecks {
    # Run keys for every loaded user hive and HKLM
    $keys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
    if (-not (Get-PSDrive -Name HKU -ErrorAction SilentlyContinue)) { [void](New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS -Scope Script) }
    foreach ($sid in (Get-ChildItem HKU:\ -ErrorAction SilentlyContinue)) { $keys += "HKU:\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run" }
    foreach ($k in $keys) {
        $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -like 'PS*') { continue }
            if ($p.Name -ieq $RunValue -or "$($p.Value)" -match $DropDir) { Add-Finding 'High' 'Registry: Run value' $p.Name $k "$($p.Value)" }
        }
    }
    # Scheduled task
    try {
        $t = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -ieq $TaskName }
        foreach ($x in $t) { Add-Finding 'High' 'Scheduled task' $TaskName $x.TaskPath (($x.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ') }
    } catch { Write-Warning "Scheduled task check failed: $($_.Exception.Message)" }
    # DNS cache
    try {
        foreach ($e in (Get-DnsClientCache -ErrorAction SilentlyContinue)) {
            if ($DomRegex.IsMatch("$($e.Entry)")) { Add-Finding 'High' 'DNS client cache' $e.Entry 'DnsClientCache' "$($e.Data)" }
            if ($IpRegex.IsMatch("$($e.Data)")) { Add-Finding 'High' 'DNS client cache (IP)' $e.Data 'DnsClientCache' $e.Entry }
        }
    } catch { }
    # hosts file
    $hosts = "$env:windir\System32\drivers\etc\hosts"
    if (Test-Path -LiteralPath $hosts) { $i = 0; foreach ($l in [IO.File]::ReadLines($hosts)) { $i++; if ($l -notmatch '^\s*#' -and $DomRegex.IsMatch($l)) { Add-Finding 'Low' 'hosts file entry' $l "${hosts}:$i" 'Could be a sinkhole entry added by IT' } } }
    # TCP connections
    try {
        foreach ($c in (Get-NetTCPConnection -ErrorAction SilentlyContinue)) {
            if ($IPs -contains $c.RemoteAddress) {
                $proc = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).Path
                Add-Finding 'High' 'Live TCP connection' "$($c.RemoteAddress):$($c.RemotePort)" "PID $($c.OwningProcess)" "$proc"
            }
        }
    } catch { }
}

# ---------------------------------------------------------------- main
try {
    Write-Host "StormBamboo-Sweep $Version (Vairav VTS-SA-2026-1211-STORMBAMBOO) - read-only"
    if ($LogPath) {
        Invoke-LogMode
    } else {
        if (-not $IsWin -and -not $ScanRoot) { throw 'Host mode needs Windows, or use -ScanRoot on other systems, or -LogPath for log mode.' }
        if ($IsWin -and -not $ScanRoot) {
            $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            if (-not $admin) { Write-Warning 'Not running as Administrator: other users'' folders and hives may be skipped.' }
        }
        Invoke-FileChecks
        if ($IsWin -and -not $ScanRoot) { Invoke-WindowsChecks }
    }

    $high = @($Findings | Where-Object Severity -eq 'High').Count
    $low  = @($Findings | Where-Object Severity -eq 'Low').Count
    $exit = if ($high) { 3 } elseif ($low) { 2 } else { 0 }
    $verdict = @{ 0 = 'No StormBamboo indicators found.'; 2 = 'Low-confidence matches only: review them.'; 3 = 'STRONG INDICATORS FOUND: treat as an incident and contact your SOC.' }[$exit]

    if ($Findings.Count) { $Findings | Sort-Object Severity, Check | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host }
    Write-Host "High: $high  Low: $low  ->  $verdict"
    if ($OutDir) {
        [void](New-Item -ItemType Directory -Force -Path $OutDir)
        $Findings | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'findings.csv')
        [pscustomobject]@{ tool = 'StormBamboo-Sweep'; version = $Version; advisory = 'VTS-SA-2026-1211-STORMBAMBOO'
            mode = $(if ($LogPath) { 'log' } else { 'host' }); computer = [Environment]::MachineName; time_utc = (Get-Date).ToUniversalTime().ToString('o')
            high = $high; low = $low; exit_code = $exit; verdict = $verdict } |
            ConvertTo-Json | Set-Content -Encoding UTF8 -Path (Join-Path $OutDir 'summary.json')
        Write-Host "Reports written to $OutDir"
    }
    exit $exit
} catch {
    Write-Error $_.Exception.Message -ErrorAction Continue
    exit 4
}
