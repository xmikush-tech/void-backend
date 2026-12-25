<#
.SYNOPSIS
  Pubblica una nuova release del client Void (auto-update VoidEFI).

.DESCRIPTION
  1. cifra l'exe in formato vcrypt (client.bin)
  2. POST /api/admin/releases            (bozza + changelog + min_stage)
  3. PUT  /api/admin/releases/<v>/blob   (blob cifrato)
  4. POST /api/admin/releases/<v>/publish (set current + annuncio Discord)

  I client prendono la nuova versione al prossimo inject: nessun re-download
  della USB, nessun update manuale.

.EXAMPLE
  $env:VOID_ADMIN_KEY = '<ADMIN_PASSWORD del backend>'
  .\tools\publish-release.ps1 -Version 1.2.0 -Exe .\void_client.exe -Changelog "- Fix ESP`n- Migliorie UI"

.EXAMPLE
  .\tools\publish-release.ps1 -List
  .\tools\publish-release.ps1 -Version 1.2.0 -MetaOnly -Changelog "- Changelog corretto"
#>
param(
  [string]$Version,
  [string]$Exe,
  [string]$Changelog,
  [string]$ChangelogFile,
  [string]$MinStage = '1.0.0',
  [string]$Api = 'https://void-backend-production-ec7c.up.railway.app',
  [string]$AdminKey = $env:VOID_ADMIN_KEY,
  [string]$EncryptTool = 'D:\void_uefi\build\encrypt_tool.exe',
  [switch]$NoAnnounce,
  [switch]$MetaOnly,
  [switch]$List
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if (-not $AdminKey) { throw "Serve -AdminKey oppure la variabile d'ambiente VOID_ADMIN_KEY (ADMIN_PASSWORD del backend)." }
$Api = $Api.TrimEnd('/')
$headers = @{ 'x-admin-key' = $AdminKey }

function JsonBytes($obj) {
  $bytes = [Text.Encoding]::UTF8.GetBytes(($obj | ConvertTo-Json -Compress -Depth 6))
  return ,$bytes
}

if ($List) {
  $res = Invoke-RestMethod -Uri "$Api/api/admin/releases" -Headers $headers -TimeoutSec 20
  $rels = @($res.releases)
  if ($rels.Count -eq 0) { Write-Host 'Nessuna release.'; exit 0 }
  foreach ($r in $rels) {
    $cur = ''
    if ($r.is_current) { $cur = '  *CURRENT*' }
    $ready = 'no-blob'
    if ($r.ready) { $ready = 'ready' }
    Write-Host ("{0,-10} {1,-8} min_stage={2} size={3} published={4}{5}" -f $r.version, $ready, $r.min_stage, $r.size, $r.published_at, $cur)
    if ($r.changelog) { Write-Host ("           " + ($r.changelog -replace "`r?`n", ' | ')) }
  }
  exit 0
}

if (-not $Version) { throw 'Specifica -Version (es. 1.2.0).' }
if ($Version -notmatch '^[0-9A-Za-z][0-9A-Za-z._-]{0,39}$' -or $Version.Contains('..')) { throw "Versione non valida: $Version" }
if ($MinStage -notmatch '^[0-9A-Za-z][0-9A-Za-z._-]{0,39}$' -or $MinStage.Contains('..')) { throw "MinStage non valido: $MinStage" }

if ($ChangelogFile) {
  if (-not (Test-Path $ChangelogFile)) { throw "File changelog non trovato: $ChangelogFile" }
  $Changelog = Get-Content $ChangelogFile -Raw -Encoding UTF8
}
if ($null -eq $Changelog) { $Changelog = '' }
$Changelog = ($Changelog -replace "`r`n", "`n").Trim()

if ($MetaOnly) {
  $body = JsonBytes @{ changelog = $Changelog; min_stage = $MinStage }
  $res = Invoke-RestMethod -Uri "$Api/api/admin/releases/$([uri]::EscapeDataString($Version))" -Method Patch -Body $body -ContentType 'application/json; charset=utf-8' -Headers $headers -TimeoutSec 20
  Write-Host "[+] Metadati aggiornati per v$Version (changelog/min_stage)."
  exit 0
}

if (-not $Exe) { throw 'Specifica -Exe (percorso del client .exe non cifrato).' }
if (-not (Test-Path $Exe)) { throw "Exe non trovato: $Exe" }
if (-not (Test-Path $EncryptTool)) { throw "encrypt_tool.exe non trovato: $EncryptTool (passa -EncryptTool)" }

try {
  $relResp = Invoke-RestMethod -Uri "$Api/api/admin/releases" -Headers $headers -TimeoutSec 20
  $existing = @($relResp.releases)
} catch {
  throw "Backend non raggiungibile ($Api): $($_.Exception.Message)"
}
$found = $existing | Where-Object { $_.version -eq $Version } | Select-Object -First 1
if ($found) {
  if ($found.is_current) { throw "La versione $Version e' gia' pubblicata e attuale. Usa una nuova versione." }
  throw "La versione $Version esiste gia'. Usa una nuova versione oppure -MetaOnly per aggiornare changelog/min_stage."
}

# ── 1. bozza ──
$draftBody = JsonBytes @{ version = $Version; changelog = $Changelog; min_stage = $MinStage }
try {
  Invoke-RestMethod -Uri "$Api/api/admin/releases" -Method Post -Body $draftBody -ContentType 'application/json; charset=utf-8' -Headers $headers -TimeoutSec 20 | Out-Null
} catch {
  $resp = $_.Exception.Response
  if ($resp -and [int]$resp.StatusCode -eq 409) { throw "La versione $Version esiste gia' sul server." }
  throw
}
Write-Host "[1/3] Bozza creata: v$Version (min_stage $MinStage)"

# ── 2. cifratura + upload ──
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("void_release_" + $Version + "_" + [guid]::NewGuid().ToString('N').Substring(0, 8) + ".bin")
try {
  Write-Host "[2/3] Cifratura $Exe ..."
  & $EncryptTool $Exe $tmp | Out-Null
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tmp)) { throw 'Cifratura fallita (encrypt_tool).' }
  $bytes = [IO.File]::ReadAllBytes($tmp)
  if ($bytes.Length -lt 32 -or [BitConverter]::ToUInt32($bytes, 0) -ne 0x56584350) { throw 'Il blob cifrato non ha header vcrypt valido.' }
  $sha = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower()
  $size = $bytes.Length
  Write-Host ("       blob {0} bytes  sha256 {1}" -f $size, $sha)
  $up = Invoke-RestMethod -Uri "$Api/api/admin/releases/$([uri]::EscapeDataString($Version))/blob" -Method Put -InFile $tmp -ContentType 'application/octet-stream' -Headers $headers -TimeoutSec 120
  if ($up.release.sha256 -ne $sha -or $up.release.size -ne $size) { throw 'Upload verificato dal server con hash/size diversi.' }
  Write-Host '[2/3] Blob caricato e verificato (sha256 ok)'
} finally {
  Remove-Item $tmp -Force -ErrorAction SilentlyContinue
}

# ── 3. pubblicazione + annuncio ──
$pubBody = JsonBytes @{ announce = (-not $NoAnnounce) }
$pub = Invoke-RestMethod -Uri "$Api/api/admin/releases/$([uri]::EscapeDataString($Version))/publish" -Method Post -Body $pubBody -ContentType 'application/json; charset=utf-8' -Headers $headers -TimeoutSec 40
Write-Host "[3/3] Pubblicata v$($pub.release.version) (current=$($pub.release.is_current), published_at=$($pub.release.published_at))"
if ($pub.announced) {
  Write-Host '[+] Annuncio Discord inviato.'
} elseif ($NoAnnounce) {
  Write-Host '[i] Annuncio Discord saltato (-NoAnnounce).'
} else {
  Write-Host "[!] Annuncio Discord NON inviato: $($pub.announce_error)"
}

# ── verifica manifest pubblico ──
try {
  $m = Invoke-RestMethod -Uri "$Api/api/manifest" -TimeoutSec 15
  Write-Host "[+] Manifest pubblico: v$($m.version) (min_stage $($m.min_stage))"
  if ($m.changelog) {
    $flat = $m.changelog -replace "`r?`n", ' | '
    if ($flat.Length -gt 200) { $flat = $flat.Substring(0, 200) + '...' }
    Write-Host "    changelog: $flat"
  }
} catch {
  Write-Host "[!] Verifica /api/manifest fallita: $($_.Exception.Message)"
}
Write-Host 'Fatto. I client prendono la nuova versione al prossimo inject (No update required, just reinject).'
