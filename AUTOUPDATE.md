# VoidEFI — Auto-update client (stage + release backend)

## Panoramica

La catena USB resta la stessa; in questo aggiornamento cambiano lo stage (`client.bin` v1.0.4) e il client (release 1.1.1):

- `BOOTX64.EFI`, `payload.bin`, `vxdrv.sys`, driver/processi nascosti: **invariati**
- `trigger.bin`: invariato in questo giro (contiene già il fix kpayload del 25/12/2026: attende l'uscita dello stage sull'handle del processo e pulisce subito `C:\Windows\Temp\void_client.exe`)
- `E:\EFI\Void\client.bin`: `void_stage.exe` v1.0.4 cifrato in formato vcrypt (stesso formato del vecchio `client.bin`); dialog di attivazione v2 (GUI in inglese, tema scuro/gloss con logo Void, campo license key, errori inline tra cui `Wrong key` con link cliccabile `Contact on Discord`, nessun wordmark/tagline, nessun footer Discord) e profilo account passato al client tramite ambiente (`VOID_PROFILE`, opzione 2: nessuna cache locale, il client non legge la USB né chiama l'API quando il profilo arriva dallo stage)

Al prossimo inject (FiveM):

1. kpayload avvia `C:\Windows\Temp\void_client.exe` (lo stage v1.0.4) nel contesto della sessione di FiveM.
2. Lo stage cerca la USB Void: unità rimovibile con etichetta `PUBLIC` e marker `EFI\Void\trigger.bin`, `EFI\Void\payload.bin`, `EFI\Void\client.bin`. La USB di backup `F:` (`EFI_USB`) viene ignorata.
3. Carica il token dispositivo da `<USB>:\EFI\Void\devices\<HWID>\device.dat` (DPAPI `LOCAL_MACHINE` + entropia HWID, stesso formato v1 dei token già emessi).
   - Se il token sulla USB manca o non è valido e su PC esiste un vecchio `C:\ProgramData\Void\device.dat` valido per l'HWID corrente, lo migra sulla USB e lo usa.
   - Rimuove sempre `C:\ProgramData\Void` (file azzerati e cancellati, cartelle rimosse; se qualcosa è bloccato, pianifica la cancellazione al riavvio). La cartella non viene mai più creata.
   - Se la USB non c'è: exit 9 con messaggio `Chiavetta USB Void non trovata.`
   - Se il token per l'HWID corrente manca: dialog `Void - Activation` v2 (in inglese: finestra scura/gloss senza bordo con angoli arrotondati e logo Void, campo license key con placeholder `VOID-XXXX-XXXX-XXXX-XXXX` e bordo chiaro quando attivo, errori inline con icona tra cui `Wrong key` e link `Contact on Discord`, pulsanti `Activate`/`Cancel`, X di chiusura; Tab sposta il focus, Invio conferma); la license key viene salvata **solo sulla USB** in `EFI\Void\devices\<HWID>\device.dat` e il client prosegue nello stesso inject. `Cancel` termina con exit 2.
4. Chiama `GET /api/loader/manifest`. **Nessuna cache locale e nessun fallback offline**: ogni inject scarica e verifica il blob dal server. Il manifest include anche il profilo account (`username`, `discord_username`, `plan`, `expires_at`, `days_left`; `null` per lifetime).
5. Scarica `GET /api/loader/client/<version>`, verifica SHA-256 e decifra vcrypt in memoria.
6. Scrive il client reale in `%TEMP%\void_run_<rand>.exe`, imposta `VOID_PROFILE` (JSON compatto del profilo) nell'ambiente ereditato dal solo processo figlio, lo avvia, azzera subito la variabile, aspetta l'uscita, poi azzera ed elimina il file.
7. Il client (release 1.1.1) legge `VOID_PROFILE` all'avvio e lo cancella dal proprio ambiente: il widget account in basso a sinistra nel menu (logo Void, nome Discord, giorni rimanenti; `Lifetime` in accento, rosso se ≤3 giorni, nomi lunghi troncati con `...`, nascosto se il profilo non è disponibile) funziona **senza leggere la USB e senza chiamare l'API**. Con stage più vecchi (1.0.2/1.0.3) o manifest senza profilo, il client usa il fallback: legge il proprio device token dalla USB e chiama una volta `GET /api/loader/me` in background. Nessuna cache locale del profilo.
8. Lo stage termina e kpayload azzera/elimina `C:\Windows\Temp\void_client.exe`.

Su PC non viene creato nulla in modo persistente: niente `C:\ProgramData\Void`, niente cache (nemmeno del profilo account), niente log su disco (in produzione il log va solo a `OutputDebugStringA`). Restano solo i file temporanei transitori (`C:\Windows\Temp\void_client.exe` e `%TEMP%\void_run_<rand>.exe`), rimossi a fine inject.

Pubblicando una nuova release dal backend, tutti i client prendono la nuova versione al prossimo inject:
**nessun re-download della USB, nessun update manuale** (`No update required - just reinject`).

---

## Stato deploy (25/12/2026)

- Backend live: `https://void-backend-production-ec7c.up.railway.app` — repo `xmikush-tech/void-backend` `main` (`46009c0`: aggiunto `GET /api/loader/me` per il widget account, profilo account in `/api/loader/manifest` — `username`, `discord_username`, `plan`, `expires_at`, `days_left` — e `device_token`/`days_left` in `/api/loader/device-token`; stage v1.0.4 con dialog v2 e `VOID_PROFILE`; fix cleanup kpayload; endpoint admin releases; `min_stage` resta 1.0.2)
- Railway: progetto `steadfast-alignment`, ambiente `production`, servizio `void-backend`, volume `void-backend-volume` montato su `/data`
- Variabili applicate: `DEVICE_TOKEN_TTL=365d`, `RELEASES_DIR=/data/releases`; `JWT_SECRET` e `ADMIN_PASSWORD` ruotati. Nota: il file `C:\Users\mik\Documents\void_admin_key.txt` non è presente e la chiave admin attuale è debole (usata per i deploy del 25/12/2026): da ruotare al più presto con `POST /api/admin/change-key` o aggiornando `ADMIN_PASSWORD` su Railway.
- Release corrente: `1.1.1` (pubblicata il 25/12/2026 18:25Z, `min_stage=1.0.2`, blob 4.726.808 byte, sha256 `5d41f2b50f64433d85391dd8c7b9aa0fd5d470043db436c2a00936760866206c`) — profilo account passato dallo stage v1.0.4 via `VOID_PROFILE` (fallback USB per stage più vecchi). Release precedenti: `1.1.0` del 25/12/2026 18:10Z (stesso `min_stage=1.0.2`, blob 4.725.784 byte, sha256 `f1fedebe697791e20e6c5f90a2825759faf589fcad85ba2bce2c973891bdabff`; widget account via lettura USB + `/api/loader/me`), `1.0.0` del 25/12/2026 (blob 4.692.504 byte, sha256 `82f880517813b6b6c77e7b51fe57513a30b36d357b3cf3bdbc62550f02389c72`).
- Annuncio Discord: non inviato per `1.1.0`/`1.1.1` (`-NoAnnounce`; `DISCORD_ANNOUNCE_WEBHOOK` su Railway non configurato). Per l'invio automatico impostare `DISCORD_ANNOUNCE_WEBHOOK` e (opzionale) `DISCORD_ANNOUNCE_ROLE_ID`.
- Dashboard admin: `https://voidcheat.xyz/dashboard` aggiornata il 25/12/2026 (repo `xmikush-tech/void-site`, commit `c22ea95`):
  - gate admin verificato lato server su `GET /api/admin/users` (nessuna password hardcoded); la chiave viene salvata in `sessionStorage` solo dopo HTTP 200
  - colonna `HWID` nella tabella utenti (anche nelle card mobile), ricerca per HWID, refresh automatico ogni 5 secondi mentre la sessione admin è sbloccata e ricarica dei dati a ogni riapertura della tab
  - su 401/403 la sessione admin si richiude e cancella la chiave; il logout pulisce tutto
  - l'HWID viene associato dal backend già quando il cliente inserisce la license key (`POST /api/loader/auth`), quindi compare nella dashboard al refresh successivo senza altri passaggi
- USB `E:`: **aggiornata** il 25/12/2026 19:26 — `E:\EFI\Void\client.bin` = `client_stage.bin` v1.0.4 (dialog v2 + profilo via `VOID_PROFILE`; sha256 `be767e48…0270`, 493.080 byte); `trigger.bin` invariato (sha256 `97d6fd48…98d5`, 23.064 byte); `payload.bin`, file nascosti (`DeviceMgr_UE5u.sys`, `SearchIdx_B5Nu.exe`) e `BOOTX64.EFI` invariati; `devices\00-1E-64-73-61-EB\device.dat` intatto (510 byte, sha256 `78b6e312…f116676`). Backup: `C:\VoidBackup\client_stage_1.0.3.bin` (stage precedente), `client_stage_1.0.2.bin`, `client_stage_1.0.1.bin`, `client_old.bin`, `trigger_prev.bin`. Rollout verificato con `Write-VolumeCache`. Con `min_stage=1.0.2` gli stage 1.0.2/1.0.3 già in giro continuano a funzionare (widget via fallback USB); lo stage v1.0.4 passa il profilo via ambiente e il widget funziona anche se la USB non è più leggibile dal client.
- Da fare sul PC di test: riavvio con la USB aggiornata e inject reale con FiveM. Con lo stage v1.0.4 il vecchio `C:\ProgramData\Void` viene ripulito al primo inject; se c'era un `device.dat` legacy valido per l'HWID corrente viene prima migrato sulla USB e il dialog non compare. Verificare: dialog v2 (solo se token mancante), USB, assenza di `C:\ProgramData\Void`, dashboard con HWID, pulizia dei temp e widget account in basso a sinistra nel menu (logo + nome Discord + giorni rimanenti; `Lifetime` per i lifetime; rosso se ≤3 giorni; nessuna lettura USB/API da parte del client con stage 1.0.4). Sul nuovo PC: reset HWID dal pannello CEO prima di attivare, poi il dialog v2 chiede la license key al primo inject.

---

## 1. File da portare nel repo `void-backend`

Sono in `backend\` in questo pacchetto:

| File | Cosa contiene |
|---|---|
| `db.js` | tabella `releases` + prepared statement |
| `server.js` | endpoint manifest/client/device-token + admin releases + annuncio Discord |
| `env.example` | nuove variabili d'ambiente |
| `stage\*` | sorgenti di `void_stage.exe` v1.0.4 (dialog v2 in inglese con logo Void incorporato in `void_logo.h`; parsing profilo dal manifest e passaggio via `VOID_PROFILE`) e `void_activate.exe` + `build_stage.bat` |
| `tools\publish-release.ps1` | script di pubblicazione (cifra, carica, pubblica, annuncia) |
| `AUTOUPDATE.md` | questo documento |

Per questo aggiornamento sono cambiati `stage\void_stage.cpp`, `stage\vs_stage.h` (profilo opzionale nel manifest + `build_profile_json`), `stage\vs_common.h` (`kStageVersion = 1.0.4`, `kProfileEnvVar = VOID_PROFILE`), `dist\*` e questo documento; lato backend (già deployato, commit `46009c0`) `GET /api/loader/me`, i campi profilo in `/api/loader/manifest` e `device_token`/`days_left` in `/api/loader/device-token`. Lato client (release 1.1.1) `src\core\account.hpp`, `src\gui\framework\widgets\helpers.cpp`, `src\main.cpp`. `BOOTX64.EFI`, `payload.bin`, `trigger.bin`, driver e processi nascosti restano invariati. `min_stage` resta `1.0.2`: gli stage 1.0.2/1.0.3 continuano a funzionare con il fallback USB.

Build locale (opzionale, solo se tocchi `stage\`):

```bat
backend\stage\build_stage.bat
```

Genera `build\void_stage.exe` (GUI, `/MT`, v1.0.4) e `build\void_activate.exe` (console, `/MT`); entrambi compilano con `/utf-8` per i messaggi accentati. Il dialog v2 usa GDI + `msimg32` (`AlphaBlend`) e il logo incorporato in `stage\void_logo.h` (nessuna risorsa esterna, nessuna dipendenza runtime aggiuntiva); la UI scala con il DPI di sistema (per-monitor v2).
Per cifrare lo stage nel formato USB:

```powershell
D:\void_uefi\build\encrypt_tool.exe backend\build\void_stage.exe dist\client_stage.bin
```

---

## 2. Railway — variabili d'ambiente e deploy

Variabili già esistenti (da confermare):

- `ADMIN_PASSWORD` → è anche la chiave admin (`x-admin-key`) usata da `publish-release.ps1` e dal gate della dashboard. Può essere cambiata a runtime con `POST /api/admin/change-key` (`{ "new_key": "..." }`): l'hash scrypt viene salvato nella tabella `settings` e da quel momento ha precedenza sulla variabile d'ambiente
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

**Sicurezza**: i repo sono stati pubblici, quindi token/segreti condivisi in passato vanno revocati o rigenerati (token Railway, webhook Discord, `INTERNAL_SECRET`, `DISCORD_CLIENT_SECRET`). Non cambiare `JWT_SECRET` senza avvisare i clienti: cambiarlo invalida tutti i device token già attivati (bisogna rifare `void_activate.exe`).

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
| `-MinStage 1.0.2` | versione minima dello stage richiesta (default script `1.0.0`; per le release attuali usare `1.0.2`) |
| `-NoAnnounce` | pubblica senza annuncio Discord |
| `-MetaOnly` | aggiorna solo changelog/`min_stage` di una release esistente (nessun nuovo blob) |
| `-EncryptTool <path>` | percorso alternativo di `encrypt_tool.exe` (default `D:\void_uefi\build\encrypt_tool.exe`) |
| `-Api <url>` | backend alternativo (default produzione Railway) |

Note:

- `version` e `min_stage` accettano `[0-9A-Za-z._-]`, max 40 caratteri, senza `..`.
- Una versione già esistente non si sovrascrive: per cambiare client serve una nuova versione; per correggere il changelog si usa `-MetaOnly`.
- Per reinviare l'annuncio Discord di una release già pubblicata: `POST /api/admin/releases/<version>/announce` con header `x-admin-key`.
- `min_stage` va alzato solo se una futura release richiede davvero uno stage nuovo: gli stage più vecchi si fermano con exit code 5 e messaggio "scarica di nuovo il pacchetto USB aggiornato". Le release attuali (`1.1.0`, `1.1.1`) richiedono `min_stage=1.0.2`.

Storico release del 25/12/2026:

- `1.0.0` — prima release con auto-update; `min_stage` portato a `1.0.2` via `-MetaOnly` per rifiutare gli stage fino a `1.0.1` (incluso il vecchio stage che scriveva in `C:\ProgramData\Void`). Blob invariato (4.692.504 byte, sha256 `82f880517813b6b6c77e7b51fe57513a30b36d357b3cf3bdbc62550f02389c72`).
- `1.1.0` — nuovo widget account in basso a sinistra nel menu (logo Void, nome Discord, giorni rimanenti; `Lifetime` in accento, rosso se ≤3 giorni, nomi lunghi con `...`, nascosto se il profilo non è disponibile); il client leggeva il device token dalla USB e chiamava `GET /api/loader/me`. `min_stage=1.0.2`, blob 4.725.784 byte, sha256 `f1fedebe697791e20e6c5f90a2825759faf589fcad85ba2bce2c973891bdabff`, pubblicata con `-NoAnnounce`.
- `1.1.1` (corrente) — il profilo account arriva dallo stage v1.0.4 via `VOID_PROFILE` (nessuna lettura USB/API da parte del client); fallback USB + `/api/loader/me` per stage 1.0.2/1.0.3 o manifest senza profilo. `min_stage=1.0.2`, blob 4.726.808 byte, sha256 `5d41f2b50f64433d85391dd8c7b9aa0fd5d470043db436c2a00936760866206c`, pubblicata con `-NoAnnounce`.

---

## 4. Attivazione clienti (dialog nel primo inject + `void_activate.exe`)

Una volta per cliente/PC. Il token vive **solo sulla USB Void**:

```text
<USB>:\EFI\Void\devices\<HWID>\device.dat
```

Una cartella per ogni HWID: sulla stessa USB possono coesistere più clienti/PC diversi, ognuno con il proprio `device.dat`.

- Primo inject (token assente per l'HWID corrente): `void_stage.exe` mostra il dialog `Void - Activation` (topmost, v2: finestra scura/gloss senza bordo con angoli arrotondati e logo Void senza wordmark/tagline, campo license key con placeholder `VOID-XXXX-XXXX-XXXX-XXXX` e bordo chiaro quando attivo, stato/errori inline con icona — `Wrong key` con link cliccabile `Contact on Discord` — pulsanti `Activate`/`Cancel` con stati hover/focus, X di chiusura; nessun footer Discord; Tab/Invio/Esc funzionanti), chiede la license key, salva il token sulla USB e continua lo stesso inject. Nessun file viene scritto in `C:\ProgramData\Void`.
- Gli inject successivi con la stessa USB e lo stesso HWID non mostrano più nulla.
- Se si usa la stessa USB su un PC con HWID diverso, il token di quell'HWID non esiste ancora: lo stage mostra il dialog e crea una nuova cartella `devices\<NUOVO-HWID>`; i token degli altri HWID restano intatti.
- Errori nel dialog (chiave non valida, HWID già attivato, licenza scaduta, rete, USB assente, USB non scrivibile) restano inline con possibilità di riprovare; `Annulla` termina con exit 2 senza salvare nulla.
- Senza USB Void: exit 9 con messaggio `Chiavetta USB Void non trovata.` (anche con `--no-ui`). Non viene usata nessun'altra unità, nemmeno la USB di backup `F:` (`EFI_USB`).
- `--no-ui` (solo test) sopprime il dialog: senza token per l'HWID corrente esce con exit 2 (o 9 se manca la USB).
- Migrazione legacy: se sulla USB non c'è un token valido per l'HWID corrente ma esiste `C:\ProgramData\Void\device.dat` (scritto dallo stage <= 1.0.1) valido per lo stesso HWID, lo stage lo copia in `EFI\Void\devices\<HWID>\device.dat` sulla USB e lo usa. In ogni caso `C:\ProgramData\Void` (inclusi cache e log legacy) viene azzerata e rimossa; se la rimozione è bloccata viene pianificata al riavvio.

`dist\void_activate.exe` (console, `/MT`, v1.0.4) resta disponibile per attivazione preventiva, username/password, stato e HWID:

```text
void_activate.exe                                   modalità interattiva (license key oppure username/password)
void_activate.exe --license VOID-XXXX-XXXX-XXXX-XXXX
void_activate.exe --user <USERNAME> --password <PASSWORD>
void_activate.exe --status
void_activate.exe --hwid
void_activate.exe --api <url>                       backend alternativo (default produzione Railway)
```

- Salva il device token sulla USB in `EFI\Void\devices\<HWID>\device.dat`, cifrato con DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`) ed entropia legata all'HWID (stesso formato v1: i token già esistenti restano validi).
- HWID = MAC del primo adapter da `GetAdaptersInfo` (es. `00-1E-64-73-61-EB`), identico al vecchio loader.
- All'avvio `void_activate.exe` tenta anche di rimuovere `C:\ProgramData\Void`; se il processo non è elevato può restare e verrà rimosso dallo stage (SYSTEM) al prossimo inject.
- Se il salvataggio fallisce, il tool/dialog segnala l'errore USB (non trovata, cartella, scrittura, DPAPI). Controllare che la USB non sia bloccata in scrittura e riprovare.
- Se il cliente cambia PC/scheda di rete: reset HWID lato supporto/pannello, poi riattivare dal dialog al prossimo inject oppure rieseguire `void_activate.exe`. Il nuovo HWID avrà il suo file sulla USB; il vecchio device token riceve `403 HWID mismatch` e lo stage **non** usa alcuna cache.
- `--status` mostra HWID, stato del token sulla USB e ultima versione client disponibile.
- File: solo `<USB>:\EFI\Void\devices\<HWID>\device.dat`. Su PC nessun file persistente; log di produzione solo `OutputDebugStringA` (le build di test possono usare un log su file solo tramite define compile-time).

---

## 5. Rollout USB (fatto il 25/12/2026; procedura di riferimento)

Rollout del 25/12/2026 (v1.0.4) completato: `E:\EFI\Void\client.bin` = `dist\client_stage.bin` v1.0.4 (dialog v2 in inglese + profilo account via `VOID_PROFILE`); `trigger.bin`, `payload.bin`, file nascosti e `BOOTX64.EFI` restano quelli del rollout precedente (stage v1.0.3). Procedura eseguita:

```powershell
New-Item -ItemType Directory -Force C:\VoidBackup | Out-Null
Copy-Item E:\EFI\Void\client.bin C:\VoidBackup\client_stage_1.0.3.bin -Force

Copy-Item .\dist\client_stage.bin E:\EFI\Void\client.bin -Force
Write-VolumeCache -DriveLetter E

Get-FileHash E:\EFI\Void\client.bin,E:\EFI\Void\trigger.bin -Algorithm SHA256
Get-ChildItem E:\EFI\Void -Force | Select-Object Name, Length, Attributes
```

Hash attesi (rollout attuale):

| File | Dimensione | SHA-256 |
|---|---:|---|
| `client.bin` (= `client_stage.bin` v1.0.4) | 493.080 | `BE767E48A7A8F08C4893F6C73E475BB9FCBA63DC77A143284F516302BF3E0270` |
| `payload.bin` (invariato) | 34.840 | `DF5F85A57F33CBF2528044CA60B541BA6930517C2801F19272747F6F56252092` |
| `trigger.bin` (fix cleanup kpayload) | 23.064 | `97D6FD485CAC261A5CF831F67CEFE21410480205249BA7DA0D07096A329798D5` |
| `DeviceMgr_UE5u.sys` (nascosto, invariato) | 21.504 | `C1A27DD7B0B6D371B12FAB4675538835F88EFAA0A6B1F4F84A1979B01ECE5546` |
| `SearchIdx_B5Nu.exe` (nascosto, invariato) | 1.164.800 | `0FDE14A1C5FC0F68BB9D16C284B7BFFE9F0227B79371E224522F21FF59508623` |
| `E:\EFI\BOOT\BOOTX64.EFI` (invariato) | 894.464 | `E6C891AF68C76F1145ECB7F63469BA1A85DDA8F08C42D4AE51432A4563B39DB5` |

Regole:

- **Mai** copiare `D:\void_uefi\build\client.bin` o `payload.bin` sulla USB: sono output vecchi. Per lo stage l'unica fonte è `dist\client_stage.bin`; per `trigger.bin` l'unica fonte è `D:\void_uefi\build\trigger.bin`.
- Dopo ogni scrittura sulla USB: `Write-VolumeCache -DriveLetter E`.
- I file nascosti si vedono solo con `-Force`; non toccarli. La USB di backup `F:` (`EFI_USB`) non va toccata.
- Le release client successive **non** cambiano `client.bin` sulla USB: cambia solo il manifest sul backend. `client.bin` si aggiorna solo se in futuro cambia lo stage (nuova `client_stage.bin` + `min_stage`).
- Rollback dello stage v1.0.4: ricopia `C:\VoidBackup\client_stage_1.0.3.bin` in `E:\EFI\Void\client.bin` e `Write-VolumeCache -DriveLetter E` (nessun cambio backend: `min_stage` è già `1.0.2` e accetta lo stage 1.0.3 con il dialog precedente; il client 1.1.1 usa automaticamente il fallback USB + `/api/loader/me`). Rollback a stage 1.0.2: `C:\VoidBackup\client_stage_1.0.2.bin` (stesse condizioni). Rollback a stage <= 1.0.1: ricopia `C:\VoidBackup\client_stage_1.0.1.bin` e riporta `min_stage` a `1.0.1` con `publish-release.ps1 -Version 1.0.0 -MetaOnly -MinStage 1.0.1 -ChangelogFile ...`, poi `Write-VolumeCache -DriveLetter E`. Rollback completo al vecchio client senza auto-update: `C:\VoidBackup\client_old.bin` in `E:\EFI\Void\client.bin` e `C:\VoidBackup\trigger_prev.bin` in `E:\EFI\Void\trigger.bin`, poi `Write-VolumeCache -DriveLetter E`.

---

## 6. Test reale (dopo il rollout USB del 25/12/2026)

1. avvia il PC con la USB aggiornata, entra in FiveM. Al primo inject con lo stage v1.0.4:
   - se esiste un `C:\ProgramData\Void\device.dat` legacy valido per l'HWID corrente, lo stage lo migra in `E:\EFI\Void\devices\<HWID>\device.dat`, rimuove `C:\ProgramData\Void` e parte senza dialog;
   - altrimenti compare il dialog `Void - Activation` v2 (se manca la USB compare invece l'errore `Chiavetta USB Void non trovata.`, exit 9).
2. inserisci la license key reale e premi `Activate`: il dialog si chiude, il token viene salvato in `E:\EFI\Void\devices\<HWID>\device.dat`, il client reale parte nello stesso inject. L'HWID è già associato lato backend e compare nella dashboard admin entro il refresh automatico (5 s).
3. verifica su disco:
   - `E:\EFI\Void\devices\<HWID>\device.dat` esiste (una cartella per HWID);
   - `C:\ProgramData\Void` non esiste più (se era bloccata, controlla dopo un riavvio);
   - `C:\Windows\Temp\void_client.exe` e `%TEMP%\void_run_*.exe` non restano su disco;
   - nessun altro file creato su PC (niente cache, nemmeno del profilo account; niente log).
4. log: in produzione non c'è `stage.log`; usa DebugView/DebugView++ per vedere `OutputDebugStringA`. Attesi, tra gli altri:
   - `stage v1.0.4 start`
   - `usb found: E:\` (oppure `usb not found`)
   - `usb token load failed: missing` / `legacy token migrated to USB` / `token ok: user=... saved_hwid=...`
   - `legacy data dir removed`
   - `manifest: version=1.1.1 size=... sha=... min_stage=1.0.2 profile=1` (`profile=0` con manifest di backend più vecchi senza campi profilo)
   - `download attempt 1: HTTP 200 (...)` (sempre, nessuna cache)
   - `client started pid=... path=...\void_run_....exe profile_env=1` (`profile_env=0` senza profilo)
   - `temp client wiped and deleted`
   - `client exited (code ...); release ... finished`
5. menu: apri il menu (Insert) e verifica il widget account in basso a sinistra: logo Void, nome Discord e giorni rimanenti (`Lifetime` in accento per i piani lifetime; testo rosso se mancano ≤3 giorni; nomi lunghi troncati con `...`; widget nascosto se il profilo non è disponibile). Con lo stage v1.0.4 il profilo arriva da `VOID_PROFILE` e il client non legge la USB né chiama `/api/loader/me`: se rimuovi la USB dopo l'inject e riapri il menu, il widget resta visibile. Con stage 1.0.3 o più vecchi il client usa il fallback (lettura della USB + `GET /api/loader/me` in background) e il widget compare appena la risposta arriva.
6. riavvia FiveM senza toccare la USB: il dialog non deve più comparire, il token viene caricato da `devices\<HWID>\device.dat` e il client viene scaricato di nuovo dal server; il widget account deve ricomparire.
7. pubblica una release di prova (es. `1.1.2`, con `-MinStage 1.0.2`), riavvia FiveM senza toccare la USB: al prossimo inject deve partire la nuova versione (`manifest: version=1.1.2`), con hash di `E:\EFI\Void\client.bin` invariato.
8. dashboard: apri `https://voidcheat.xyz/dashboard`, entra come admin Discord e sblocca il pannello con la password admin reale (non più `mik`). Verifica che la riga dell'utente mostri l'HWID completo, che la ricerca per HWID funzioni e che l'elenco si aggiorni da solo ogni 5 s; ricaricando la pagina la sessione admin deve riprendere e caricare i dati, mentre con una chiave errata/scaduta il pannello deve richiudersi.

Caso particolare: se il PC è offline, lo stage non ha cache e mostra errore di connessione (exit 4) se il token c'è; se manca anche il token, il dialog di attivazione segnala errore di rete inline e permette di riprovare.

---

## 7. Riferimenti rapidi

Endpoint:

| Metodo | Endpoint | Auth | Uso |
|---|---|---|---|
| `GET` | `/api/manifest` | pubblica | `{version, changelog, min_stage, published_at}` della release corrente |
| `GET` | `/api/loader/manifest` | Bearer device/loader + `X-Void-Hwid` | manifest completo per lo stage; include anche il profilo account (`username`, `discord_username`, `plan`, `expires_at`, `days_left`; opzionali, `null` per lifetime) |
| `GET` | `/api/loader/me` | Bearer device/loader + `X-Void-Hwid` | profilo account per il widget del client (fallback USB quando lo stage non passa `VOID_PROFILE`) |
| `GET` | `/api/loader/client/:version` | Bearer device/loader + `X-Void-Hwid` | blob cifrato (sha256 in `X-Content-SHA256`) |
| `POST` | `/api/loader/auth` | pubblica | login loader (license key o username/password); associa l'HWID all'utente |
| `POST` | `/api/loader/device-token` | Bearer sessione loader | emette device token HWID-bound (`device_token`, `username`, `plan`, `days_left`) |
| `GET` | `/api/admin/users` | `x-admin-key` | elenco utenti con `hwid` (usato anche dal gate dashboard) |
| `POST` | `/api/admin/change-key` | `x-admin-key` | cambia la chiave admin/CEO (hash scrypt in `settings`, override di `ADMIN_PASSWORD`) |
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
| 2 | token mancante/non decifrabile sulla USB o attivazione annullata → rieseguire l'inject e attivare dal dialog (o `void_activate.exe`) |
| 3 | auth negata (401/403): licenza/HWID/token non validi — **nessun fallback alla cache** |
| 4 | manifest/network/404 (nessuna cache locale) |
| 5 | `min_stage` troppo alto → serve nuovo pacchetto USB |
| 6 | download fallito (nessuna cache locale) |
| 7 | blob non valido (vcrypt/checksum/PE) |
| 8 | avvio del client reale fallito |
| 9 | USB Void non trovata (unità rimovibile `PUBLIC` con i marker `EFI\Void`) |

Cache e log: nessuna cache locale (nemmeno del profilo account); ogni inject scarica e verifica il blob dal server (offline con token → exit 4). In produzione nessun file di log: solo `OutputDebugStringA`. Le build di test possono attivare override compile-time (`VOID_LEGACY_DATA_DIR`, `VOID_TEST_USB_ROOT`, `VOID_TEST_LOG_FILE`, `VOID_ALLOW_TEST_HWID_ENV`), non presenti nella build di produzione.

Flag di test dello stage: `--api <url>`, `--no-ui` (sopprime il dialog di attivazione e il MessageBox); env `VOID_API_URL`. Variabili interne: `VOID_PROFILE` (JSON del profilo passato dallo stage v1.0.4 al processo client e azzerata subito dopo `CreateProcessW`; il client la legge all'avvio e la cancella dal proprio ambiente), `VOID_API_URL` (override endpoint per test, letta anche dal client per il fallback `/api/loader/me`).
