# VoidEFI — Auto-update client (stage + release backend)

## Panoramica

La catena USB resta la stessa, con una sola eccezione in questo aggiornamento:

- `BOOTX64.EFI`, `payload.bin`, `vxdrv.sys`, driver/processi nascosti: **invariati**
- `trigger.bin`: aggiornato in questo giro (kpayload attende l'uscita dello stage sull'handle del processo e pulisce subito `C:\Windows\Temp\void_client.exe`)
- `E:\EFI\Void\client.bin`: da questa versione non contiene più il client vero, ma `void_stage.exe` v1.0.1 cifrato in formato vcrypt (stesso formato del vecchio `client.bin`)

Al prossimo inject (FiveM):

1. kpayload avvia `C:\Windows\Temp\void_client.exe` (lo stage) nel contesto della sessione di FiveM.
2. Lo stage legge il token dispositivo da `C:\ProgramData\Void\device.dat` (DPAPI + HWID). Se manca (primo inject), mostra il dialog `Void - Attivazione`: chiede la license key una sola volta, salva `device.dat` e prosegue nello stesso inject. `Annulla` termina con exit 2.
3. Chiama `GET /api/loader/manifest` e confronta la versione.
4. Se serve, scarica `GET /api/loader/client/<version>`, verifica SHA-256, salva la cache e la decifra in memoria.
5. Scrive il client reale in `%TEMP%\void_run_<rand>.exe`, lo avvia, aspetta l'uscita, poi lo azzera e lo elimina.
6. Lo stage termina e kpayload azzera/elimina `C:\Windows\Temp\void_client.exe`.

Pubblicando una nuova release dal backend, tutti i client prendono la nuova versione al prossimo inject:
**nessun re-download della USB, nessun update manuale** (`No update required - just reinject`).

---

## Stato deploy (25/12/2026)

- Backend live: `https://void-backend-production-ec7c.up.railway.app` — repo `xmikush-tech/void-backend` `main` (stage v1.0.1 + fix cleanup kpayload)
- Railway: progetto `steadfast-alignment`, ambiente `production`, servizio `void-backend`, volume `void-backend-volume` montato su `/data`
- Variabili applicate: `DEVICE_TOKEN_TTL=365d`, `RELEASES_DIR=/data/releases`; `JWT_SECRET` e `ADMIN_PASSWORD` ruotati (nuova admin key in `C:\Users\mik\Documents\void_admin_key.txt`, non nel repo)
- Release corrente: `1.0.0` (pubblicata il 25/12/2026, `min_stage=1.0.1` dal 25/12/2026, blob 4.692.504 byte, sha256 `82f880517813b6b6c77e7b51fe57513a30b36d357b3cf3bdbc62550f02389c72`; blob/client invariati, cambia solo `min_stage`)
- Annuncio Discord: inviato manualmente il 25/12/2026; `DISCORD_ANNOUNCE_WEBHOOK` su Railway non risulta ancora configurato (`POST /api/admin/releases/1.0.0/announce` → `webhook not configured`). Per l'invio automatico impostare `DISCORD_ANNOUNCE_WEBHOOK` e (opzionale) `DISCORD_ANNOUNCE_ROLE_ID`
- USB `E:`: **aggiornata** il 25/12/2026 — `E:\EFI\Void\client.bin` = `client_stage.bin` v1.0.1 (sha256 `c776d83b…6566`, 349.720 byte), `trigger.bin` aggiornato (sha256 `97d6fd48…98d5`, 23.064 byte); `payload.bin`/file nascosti/`BOOTX64.EFI` invariati; backup in `C:\VoidBackup\client_old.bin` (vecchio client) e `C:\VoidBackup\trigger_prev.bin` (trigger precedente); rollout verificato con `Write-VolumeCache`
- Da fare sul PC di test: riavvio con la USB aggiornata e inject reale con FiveM; al primo inject inserire la license key nel dialog (una sola volta), poi verificare cleanup e log (sezione 6)

---

## 1. File da portare nel repo `void-backend`

Sono in `backend\` in questo pacchetto:

| File | Cosa contiene |
|---|---|
| `db.js` | tabella `releases` + prepared statement |
| `server.js` | endpoint manifest/client/device-token + admin releases + annuncio Discord |
| `env.example` | nuove variabili d'ambiente |
| `stage\*` | sorgenti di `void_stage.exe` e `void_activate.exe` + `build_stage.bat` |
| `tools\publish-release.ps1` | script di pubblicazione (cifra, carica, pubblica, annuncia) |
| `AUTOUPDATE.md` | questo documento |

Per questo aggiornamento sono cambiati solo stage (`stage\*` + `client_stage.bin`) e `trigger.bin` (kpayload). `BOOTX64.EFI`, `payload.bin`, driver e processi nascosti restano invariati.

Build locale (opzionale, solo se tocchi `stage\`):

```bat
backend\stage\build_stage.bat
```

Genera `build\void_stage.exe` (GUI, `/MT`, v1.0.1) e `build\void_activate.exe` (console, `/MT`); entrambi compilano con `/utf-8` per i messaggi accentati.
Per cifrare lo stage nel formato USB:

```powershell
D:\void_uefi\build\encrypt_tool.exe backend\build\void_stage.exe dist\client_stage.bin
```

---

## 2. Railway — variabili d'ambiente e deploy

Variabili già esistenti (da confermare):

- `ADMIN_PASSWORD` → è anche la chiave admin (`x-admin-key`) usata da `publish-release.ps1`
- `JWT_SECRET` → firma i token loader e i device token
- volume persistente su `/data` (il DB usa già `DB_DIR=/data` su Railway)
- `RAILWAY_ENVIRONMENT` è impostata da Railway: `DB_DIR` diventa `/data`, quindi i blob finiscono in `/data/releases` (persistono ai redeploy)

Nuove variabili (vedi `env.example`):

| Variabile | Default | Note |
|---|---|---|
| `DISCORD_ANNOUNCE_WEBHOOK` | vuota | webhook del canale annunci; fallback: `DISCORD_WEBHOOK_URL` |
| `DISCORD_ANNOUNCE_ROLE_ID` | vuota | opzionale, ruolo da pingare (es. ruolo Clienti) |
| `DEVICE_TOKEN_TTL` | `365d` | durata del device token |
| `RELEASES_DIR` | `<DB_DIR>/releases` | impostala solo se vuoi una cartella diversa (es. `/data/releases`) |

> Consiglio: imposta `RELEASES_DIR=/data/releases` esplicitamente e verifica che il volume Railway sia montato su `/data`, così i blob non si perdono a ogni deploy.

**Prima del rollout**: ruota `JWT_SECRET` e `ADMIN_PASSWORD` (i repo sono stati pubblici) e poi **non cambiare più `JWT_SECRET`** senza avvisare i clienti: cambiarlo invalida tutti i device token già attivati (bisogna rifare `void_activate.exe`). I token emanati prima della rotazione non valgono dopo.

Passi:

1. Copia i file di `backend\` nel repo `void-backend` (via git o GitHub web UI) e fai commit/push.
2. Su Railway imposta le variabili e lascia partire il deploy.
3. Verifica:
   - `GET /api/health` → `online`
   - `GET /api/manifest` → `404 {"error":"No release published"}` finché non pubblichi la prima release

> Il webhook Discord è opzionale per il funzionamento: se manca o fallisce, la release viene pubblicata lo stesso e lo script stampa `[!] Annuncio Discord NON inviato: ...`.

---

## 3. Pubblicare una release

```powershell
$env:VOID_ADMIN_KEY = '<ADMIN_PASSWORD del backend>'

powershell -ExecutionPolicy Bypass -File .\tools\publish-release.ps1 `
  -Version 1.0.0 `
  -Exe 'C:\percorso\void_client.exe' `
  -Changelog "- Fix vari`n- Migliorie UI"
```

Lo script:

1. crea la bozza (`POST /api/admin/releases`)
2. cifra l'exe con `encrypt_tool.exe`, verifica l'header vcrypt e carica il blob (`PUT /api/admin/releases/<v>/blob`)
3. pubblica (`POST /api/admin/releases/<v>/publish`) e invia l'annuncio Discord
4. stampa il manifest pubblico risultante

Opzioni utili:

| Opzione | Effetto |
|---|---|
| `-List` | elenco release con `*CURRENT*` |
| `-ChangelogFile <file>` | changelog da file UTF-8 (utile per testi lunghi/accentati) |
| `-MinStage 1.0.1` | versione minima dello stage richiesta (default script `1.0.0`; per le release attuali usare `1.0.1`) |
| `-NoAnnounce` | pubblica senza annuncio Discord |
| `-MetaOnly` | aggiorna solo changelog/`min_stage` di una release esistente (nessun nuovo blob) |
| `-EncryptTool <path>` | percorso alternativo di `encrypt_tool.exe` (default `D:\void_uefi\build\encrypt_tool.exe`) |
| `-Api <url>` | backend alternativo (default produzione Railway) |

Note:

- `version` e `min_stage` accettano `[0-9A-Za-z._-]`, max 40 caratteri, senza `..`.
- Una versione già esistente non si sovrascrive: per cambiare client serve una nuova versione; per correggere il changelog si usa `-MetaOnly`.
- Per reinviare l'annuncio Discord di una release già pubblicata: `POST /api/admin/releases/<version>/announce` con header `x-admin-key`.
- `min_stage` va alzato solo se una futura release richiede davvero uno stage nuovo: gli stage più vecchi si fermano con exit code 5 e messaggio "scarica di nuovo il pacchetto USB aggiornato". La release `1.0.0` attuale richiede già `1.0.1`.

La release `1.0.0` attuale è già pubblicata con il client reale (blob invariato); il solo `min_stage` è stato portato a `1.0.1` via `-MetaOnly` per rifiutare lo stage `1.0.0`.

---

## 4. Attivazione clienti (dialog nel primo inject + `void_activate.exe`)

Una volta sola per cliente/PC.

- Primo inject (token assente): `void_stage.exe` mostra il dialog nativo `Void - Attivazione` (topmost), chiede la license key, la salva in `C:\ProgramData\Void\device.dat` e continua lo stesso inject. Gli inject successivi non mostrano più nulla.
- Errori nel dialog (chiave non valida, HWID già attivato, licenza scaduta, rete) restano inline con possibilità di riprovare; `Annulla` termina con exit 2 senza salvare nulla.
- `--no-ui` (solo test) sopprime il dialog: senza token lo stage esce con exit 2.

`dist\void_activate.exe` (console, `/MT`) resta disponibile per attivazione preventiva, username/password, stato e HWID:

```text
void_activate.exe                                   modalità interattiva (license key oppure username/password)
void_activate.exe --license VOID-XXXX-XXXX-XXXX-XXXX
void_activate.exe --user <USERNAME> --password <PASSWORD>
void_activate.exe --status
void_activate.exe --hwid
void_activate.exe --api <url>                       backend alternativo (default produzione Railway)
```

- Salva il device token in `C:\ProgramData\Void\device.dat`, cifrato con DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`) e entropia legata all'HWID.
- HWID = MAC del primo adapter da `GetAdaptersInfo` (es. `00-1E-64-73-61-EB`), identico al vecchio loader.
- Se il salvataggio fallisce (permessi), il dialog segnala l'errore; in alternativa esegui `void_activate.exe` come amministratore.
- Se il cliente cambia PC/scheda di rete: reset HWID lato supporto/pannello, poi deve riattivare dal dialog al prossimo inject oppure rieseguire `void_activate.exe` (il vecchio device token riceve `403 HWID mismatch` e lo stage **non** usa la cache).
- `--status` mostra HWID, stato token e ultima versione client disponibile.
- File locali: `C:\ProgramData\Void\device.dat`, `cache\state.txt`, `cache\client_<version>.bin`, `stage.log` (UTF-8, rotazione a 512 KB in `stage.log.old`).

---

## 5. Rollout USB (fatto il 25/12/2026; procedura di riferimento)

Rollout del 25/12/2026 completato: `E:\EFI\Void\client.bin` = `dist\client_stage.bin` v1.0.1 e `E:\EFI\Void\trigger.bin` = `D:\void_uefi\build\trigger.bin` (fix cleanup kpayload). Procedura eseguita:

```powershell
New-Item -ItemType Directory -Force C:\VoidBackup | Out-Null
Copy-Item E:\EFI\Void\client.bin C:\VoidBackup\client_old.bin -Force
Copy-Item E:\EFI\Void\trigger.bin C:\VoidBackup\trigger_prev.bin -Force

Copy-Item .\dist\client_stage.bin E:\EFI\Void\client.bin -Force
Copy-Item D:\void_uefi\build\trigger.bin E:\EFI\Void\trigger.bin -Force
Write-VolumeCache -DriveLetter E

Get-FileHash E:\EFI\Void\client.bin,E:\EFI\Void\trigger.bin -Algorithm SHA256
Get-ChildItem E:\EFI\Void -Force | Select-Object Name, Length, Attributes
```

Hash attesi (rollout attuale):

| File | Dimensione | SHA-256 |
|---|---:|---|
| `client.bin` (= `client_stage.bin` v1.0.1) | 349.720 | `C776D83B9E9D226DDD4D13B6F8E3E4A353B2DF72613CCCC899E8466F9E496566` |
| `payload.bin` (invariato) | 34.840 | `DF5F85A57F33CBF2528044CA60B541BA6930517C2801F19272747F6F56252092` |
| `trigger.bin` (aggiornato, fix cleanup kpayload) | 23.064 | `97D6FD485CAC261A5CF831F67CEFE21410480205249BA7DA0D07096A329798D5` |
| `DeviceMgr_UE5u.sys` (nascosto, invariato) | 21.504 | `C1A27DD7B0B6D371B12FAB4675538835F88EFAA0A6B1F4F84A1979B01ECE5546` |
| `SearchIdx_B5Nu.exe` (nascosto, invariato) | 1.164.800 | `0FDE14A1C5FC0F68BB9D16C284B7BFFE9F0227B79371E224522F21FF59508623` |
| `E:\EFI\BOOT\BOOTX64.EFI` (invariato) | 894.464 | `E6C891AF68C76F1145ECB7F63469BA1A85DDA8F08C42D4AE51432A4563B39DB5` |

Regole:

- **Mai** copiare `D:\void_uefi\build\client.bin` o `payload.bin` sulla USB: sono output vecchi. Per lo stage l'unica fonte è `dist\client_stage.bin`; per `trigger.bin` l'unica fonte è `D:\void_uefi\build\trigger.bin`.
- Dopo ogni scrittura sulla USB: `Write-VolumeCache -DriveLetter E`.
- I file nascosti si vedono solo con `-Force`; non toccarli.
- Le release client successive **non** cambiano `client.bin` sulla USB: cambia solo il manifest sul backend. `client.bin` si aggiorna solo se in futuro cambia lo stage (nuova `client_stage.bin` + `min_stage`).
- Rollback completo: ricopia `C:\VoidBackup\client_old.bin` in `E:\EFI\Void\client.bin` e `C:\VoidBackup\trigger_prev.bin` in `E:\EFI\Void\trigger.bin`, poi `Write-VolumeCache -DriveLetter E`. Il vecchio client continua a funzionare come prima (senza auto-update).

---

## 6. Test reale (dopo il rollout USB del 25/12/2026)

1. avvia il PC con la USB aggiornata, entra in FiveM: al primo inject deve comparire il dialog `Void - Attivazione`.
2. inserisci la license key reale e premi `Attiva`: il dialog si chiude, `C:\ProgramData\Void\device.dat` viene salvato e il client reale parte nello stesso inject.
3. controlla `C:\ProgramData\Void\stage.log`:
   - `token load failed: missing`
   - `showing activation dialog`
   - `activate ok: user=... via=license`
   - `activation dialog completed: user=...`
   - `manifest attempt 1: HTTP 200`
   - `manifest: version=...`
   - `cache hit for ...` oppure `download attempt 1: HTTP 200 (...)` + `cached release ...`
   - `client started pid=... path=...\void_run_....exe`
   - `temp client wiped and deleted`
   - `client exited (code ...); release ... finished`
4. verifica che `C:\Windows\Temp\void_client.exe` e `%TEMP%\void_run_*.exe` non restino su disco (il kpayload aggiornato attende l'handle del processo e li elimina subito).
5. riavvia FiveM senza toccare la USB: il dialog non deve più comparire, il token viene caricato e il client parte da cache/download.
6. pubblica una release di prova (es. `1.0.1`, con `-MinStage 1.0.1`), riavvia FiveM senza toccare la USB: al prossimo inject deve partire la nuova versione (`manifest: version=1.0.1`), con hash di `E:\EFI\Void\client.bin` invariato.

Caso particolare: se il PC è offline e non c'è cache, lo stage mostra errore di connessione (exit 4) se il token c'è; se manca anche il token, il dialog di attivazione segnala errore di rete inline e permette di riprovare. Se c'è una cache valida, parte l'ultima release valida.

---

## 7. Riferimenti rapidi

Endpoint:

| Metodo | Endpoint | Auth | Uso |
|---|---|---|---|
| `GET` | `/api/manifest` | pubblica | `{version, changelog, min_stage, published_at}` della release corrente |
| `GET` | `/api/loader/manifest` | Bearer device/loader + `X-Void-Hwid` | manifest completo per lo stage |
| `GET` | `/api/loader/client/:version` | Bearer device/loader + `X-Void-Hwid` | blob cifrato (sha256 in `X-Content-SHA256`) |
| `POST` | `/api/loader/device-token` | Bearer sessione loader | emette device token HWID-bound |
| `GET` | `/api/admin/releases` | `x-admin-key` | elenco release |
| `POST` | `/api/admin/releases` | `x-admin-key` | crea bozza |
| `PUT` | `/api/admin/releases/:version/blob` | `x-admin-key` | carica blob vcrypt |
| `POST` | `/api/admin/releases/:version/publish` | `x-admin-key` | pubblica + annuncio Discord |
| `PATCH` | `/api/admin/releases/:version` | `x-admin-key` | aggiorna changelog/`min_stage` |
| `POST` | `/api/admin/releases/:version/announce` | `x-admin-key` | reinvia annuncio Discord |
| `DELETE` | `/api/admin/releases/:version` | `x-admin-key` | elimina release non corrente |

Exit code `void_stage.exe`:

| Code | Significato |
|---:|---|
| 0 | ok (client avviato e terminato) |
| 1 | configurazione/API base non valida |
| 2 | token mancante/non decifrabile o attivazione annullata → rieseguire l'inject e attivare dal dialog (o `void_activate.exe`) |
| 3 | auth negata (401/403): licenza/HWID/token non validi — **nessun fallback alla cache** |
| 4 | manifest/network/404 e nessuna cache valida |
| 5 | `min_stage` troppo alto → serve nuovo pacchetto USB |
| 6 | download fallito e nessuna cache valida |
| 7 | blob non valido (vcrypt/checksum/PE) |
| 8 | avvio del client reale fallito |

Fallback cache: consentito solo per errore di rete, HTTP 5xx/404, manifest non valido o download corrotto; la cache viene comunque verificata (dimensione + SHA-256 + header vcrypt) prima di essere usata.

Flag di test dello stage: `--api <url>`, `--no-ui` (sopprime il dialog di attivazione e il MessageBox); env `VOID_API_URL`.
