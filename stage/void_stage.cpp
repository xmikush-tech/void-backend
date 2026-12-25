// ============================================================================
//  void_stage.cpp — Void client auto-update stage (GUI, /MT)
//
//  kpayload drops this binary as C:\Windows\Temp\void_client.exe and launches
//  it when FiveM starts. The stage:
//    1. loads the DPAPI-protected device token from C:\ProgramData\Void
//    2. GET /api/loader/manifest (Bearer token + X-Void-Hwid)
//         - 401/403 => hard fail, NEVER falls back to cache
//         - network / 5xx / 404 => falls back to the last valid cached blob
//    3. reuses the cached blob if it matches the manifest, else downloads
//       /api/loader/client/<version>, verifies size + SHA-256, saves cache
//    4. decrypts vcrypt in memory, checks checksum + x64 PE header
//    5. writes %TEMP%\void_run_<rand>.exe, launches it, waits for exit,
//       zero-wipes and permanently deletes it
//    6. wipes buffers and exits; kpayload then wipes/deletes the stage file
//
//  Test flags: --api <url>  --no-ui
// ============================================================================
#include "vs_stage.h"

#pragma comment(linker, "/SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup")

static bool g_no_ui = false;

static int stage_fail(int code, const std::wstring& body) {
    log_line("FATAL[%d]: %s", code, sanitize_log_text(to_utf8(body).c_str()).c_str());
    if (!g_no_ui) {
        MessageBoxW(nullptr, body.c_str(), L"Void",
                    MB_OK | MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND);
    }
    return code;
}

// ── Temp client: write, launch, wait, zero-wipe, delete ─────────────────────

static bool write_temp_client(const uint8_t* data, size_t size, std::wstring& out_path, DWORD& out_err) {
    wchar_t tmp[MAX_PATH + 2]{};
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    std::wstring dir;
    if (n > 0 && n < MAX_PATH) dir = tmp;
    else if (path_exists(L"C:\\Windows\\Temp")) dir = L"C:\\Windows\\Temp\\";
    else if (ensure_dir_tree(kDataDir)) dir = std::wstring(kDataDir) + L"\\";
    else { out_err = ERROR_PATH_NOT_FOUND; return false; }
    if (!dir.empty() && dir.back() != L'\\' && dir.back() != L'/') dir.push_back(L'\\');

    uint64_t rnd = 0;
    if (BCryptGenRandom(nullptr, (PUCHAR)&rnd, (ULONG)sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        rnd = ((uint64_t)GetTickCount64() << 32) ^ (uint64_t)GetCurrentProcessId() ^ 0x9E3779B97F4A7C15ULL;
    }
    for (int attempt = 0; attempt < 16; attempt++) {
        wchar_t name[64];
        swprintf(name, 64, L"void_run_%08lx%08lx.exe",
                 (unsigned long)(uint32_t)(rnd >> 32), (unsigned long)(uint32_t)rnd);
        rnd = rnd * 6364136223846793005ULL + 1442695040888963407ULL;
        std::wstring path = dir + name;
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            out_err = GetLastError();
            if (out_err == ERROR_FILE_EXISTS || out_err == ERROR_ALREADY_EXISTS) continue;
            return false;
        }
        bool ok = true;
        size_t off = 0;
        while (off < size) {
            DWORD want = (DWORD)std::min<size_t>(size - off, 1u << 20);
            DWORD wr = 0;
            if (!WriteFile(h, data + off, want, &wr, nullptr) || wr != want) {
                ok = false;
                out_err = GetLastError();
                break;
            }
            off += wr;
        }
        if (ok && !FlushFileBuffers(h)) { ok = false; out_err = GetLastError(); }
        CloseHandle(h);
        if (!ok) { DeleteFileW(path.c_str()); return false; }
        out_path = path;
        return true;
    }
    return false;
}

static void wipe_and_delete_file(const std::wstring& path) {
    static const uint8_t zeros[0x10000] = {};
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    for (int tries = 0; tries < 40; tries++) {
        if (!path_exists(path)) return;
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER li{};
            if (GetFileSizeEx(h, &li) && li.QuadPart > 0) {
                LONGLONG remaining = li.QuadPart;
                while (remaining > 0) {
                    DWORD chunk = (DWORD)std::min<LONGLONG>(remaining, (LONGLONG)sizeof(zeros));
                    DWORD wr = 0;
                    if (!WriteFile(h, zeros, chunk, &wr, nullptr) || wr == 0) break;
                    remaining -= wr;
                }
                FlushFileBuffers(h);
            }
            FILE_DISPOSITION_INFO disp{};
            disp.DeleteFile = TRUE;
            SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp));
            CloseHandle(h);
            if (!path_exists(path)) return;
        }
        Sleep(250);
    }
    if (path_exists(path)) MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
}

static bool run_plain_client(const uint8_t* data, size_t size, int& out_exit, DWORD& out_err) {
    out_err = 0;
    out_exit = -1;
    std::wstring path;
    if (!write_temp_client(data, size, path, out_err)) {
        log_line("temp client write failed: %lu", (unsigned long)out_err);
        return false;
    }
    std::wstring cmd = L"\"" + path + L"\"";
    std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back(L'\0');
    std::wstring work_dir = parent_dir(path);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(path.c_str(), cmd_buf.data(), nullptr, nullptr, FALSE, 0,
                             nullptr, work_dir.c_str(), &si, &pi);
    if (!ok) {
        out_err = GetLastError();
        log_line("CreateProcessW(%s) failed: %lu", to_utf8(path).c_str(), (unsigned long)out_err);
        wipe_and_delete_file(path);
        return false;
    }
    log_line("client started pid=%lu path=%s", (unsigned long)pi.dwProcessId, to_utf8(path).c_str());
    CloseHandle(pi.hThread);
    DWORD wr = WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    if (wr == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code)) out_exit = (int)code;
    CloseHandle(pi.hProcess);
    wipe_and_delete_file(path);
    if (path_exists(path)) log_line("WARN: temp client still exists: %s", to_utf8(path).c_str());
    else log_line("temp client wiped and deleted");
    return true;
}

static int decrypt_and_run(std::vector<uint8_t>& blob, const std::string& version) {
    log_line("decrypting release %s (%zu bytes)", version.c_str(), blob.size());
    uint8_t* plain = nullptr;
    uint32_t plain_size = 0;
    std::string verr;
    bool dec_ok = vcrypt_decrypt_blob(blob, plain, plain_size, verr);
    if (!dec_ok) {
        log_line("decrypt failed: %s", verr.c_str());
        secure_zero(blob.data(), blob.size());
        blob.clear();
        return stage_fail(7, L"Il client scaricato non è valido.\nRiprova tra qualche minuto.");
    }
    int exit_code = -1;
    DWORD launch_err = 0;
    bool launched = run_plain_client(plain, plain_size, exit_code, launch_err);
    secure_zero(blob.data(), blob.size());
    blob.clear();
    if (!launched) {
        wchar_t codebuf[64];
        swprintf(codebuf, 64, L"%lu", (unsigned long)launch_err);
        return stage_fail(8, std::wstring(L"Impossibile avviare il client Void (errore ") + codebuf +
                                L").\nRiprova o contatta il supporto.");
    }
    log_line("client exited (code %d); release %s finished", exit_code, version.c_str());
    return 0;
}

// ── Stage main flow ─────────────────────────────────────────────────────────

static int run_stage(int argc, wchar_t** argv) {
    std::wstring api_arg;
    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--api") == 0 && i + 1 < argc) api_arg = argv[++i];
        else if (wcscmp(argv[i], L"--no-ui") == 0) g_no_ui = true;
    }
    rotate_log_if_needed();
    log_line("===== stage v%s start (pid %lu) =====", to_utf8(kStageVersion).c_str(),
             (unsigned long)GetCurrentProcessId());

    std::wstring api_base = api_arg;
    if (api_base.empty()) {
        wchar_t env[1024]{};
        DWORD n = GetEnvironmentVariableW(L"VOID_API_URL", env, _countof(env));
        if (n > 0 && n < _countof(env)) api_base.assign(env, n);
    }
    if (api_base.empty()) api_base = kDefaultApiBase;

    ApiUrl api;
    if (!parse_api_base(api_base, api)) {
        log_line("invalid api base: %s", to_utf8(api_base).c_str());
        return stage_fail(1, L"Configurazione server Void non valida.");
    }
    log_line("api=%s", to_utf8(api_base).c_str());

    std::string hwid = get_hwid();
    log_line("hwid=%s", hwid.c_str());

    DeviceToken dt;
    std::string terr;
    if (!load_token(dt, terr)) {
        log_line("token load failed: %s", terr.c_str());
        if (terr == "missing") {
            return stage_fail(2, L"Void non è attivato su questo PC.\n\nEsegui void_activate.exe con la tua license key, poi avvia FiveM.");
        }
        return stage_fail(2, L"Token di attivazione non valido su questo PC.\n\nEsegui di nuovo void_activate.exe.");
    }
    log_line("token ok: user=%s saved_hwid=%s", dt.username.c_str(), dt.hwid.c_str());

    // ── 1. manifest ──
    Manifest mf;
    bool have_manifest = false;
    bool auth_denied = false, other_fatal = false, manifest_404 = false;
    std::string detail, fail_reason = "network";

    for (int attempt = 1; attempt <= 3 && !have_manifest; attempt++) {
        HttpResult r = http_request(api, L"GET", "/api/loader/manifest",
                                    auth_headers(dt.token, hwid, true), nullptr, 0,
                                    1024 * 1024, 8000);
        if (!r.ok) {
            log_line("manifest attempt %d: %s", attempt, r.error.c_str());
            fail_reason = "network";
            if (attempt < 3) Sleep(400 * attempt);
            continue;
        }
        log_line("manifest attempt %d: HTTP %lu", attempt, (unsigned long)r.status);
        if (r.status == 200) {
            std::string perr;
            if (parse_manifest_json(r.body, mf, perr)) { have_manifest = true; break; }
            log_line("manifest invalid: %s", perr.c_str());
            fail_reason = "bad_manifest";
            break;
        }
        if (r.status == 401 || r.status == 403) {
            std::vector<JsonField> f = json_parse_object(r.body);
            json_field_string(f, "error", detail);
            auth_denied = true;
            log_line("manifest auth denied HTTP %lu: %s", (unsigned long)r.status, detail.c_str());
            break;
        }
        if (r.status == 404) {
            manifest_404 = true;
            fail_reason = "manifest_404";
            log_line("manifest 404: no release published");
            break;
        }
        if (r.status >= 500) {
            fail_reason = "http_5xx";
            if (attempt < 3) Sleep(600 * attempt);
            continue;
        }
        std::vector<JsonField> f = json_parse_object(r.body);
        json_field_string(f, "error", detail);
        other_fatal = true;
        log_line("manifest unexpected HTTP %lu: %s", (unsigned long)r.status, detail.c_str());
        break;
    }

    if (auth_denied) {
        std::wstring msg = L"Licenza non valida, scaduta o HWID non autorizzato.\n\nRiattiva con void_activate.exe o contatta il supporto.";
        if (!detail.empty()) msg += L"\n\nDettaglio: " + to_wide(detail);
        return stage_fail(3, msg);
    }
    if (other_fatal) {
        return stage_fail(4, L"Errore del server Void durante il controllo aggiornamenti.\nRiprova tra qualche minuto.");
    }

    if (!have_manifest) {
        log_line("no manifest (%s), trying cached release", fail_reason.c_str());
        std::vector<uint8_t> blob;
        CacheState cs;
        if (cache_load_any(blob, cs)) {
            log_line("using cached release %s (fallback: %s)", cs.version.c_str(), fail_reason.c_str());
            return decrypt_and_run(blob, cs.version);
        }
        log_line("no valid cache available");
        if (manifest_404) {
            return stage_fail(4, L"Nessuna versione del client Void è disponibile al momento.\nRiprova più tardi.");
        }
        return stage_fail(4, L"Impossibile contattare il server Void.\nControlla la connessione e riprova tra qualche minuto.");
    }

    log_line("manifest: version=%s size=%llu sha=%s min_stage=%s", mf.version.c_str(),
             (unsigned long long)mf.size, mf.sha256.c_str(), mf.min_stage.c_str());

    if (compare_versions(to_utf8(kStageVersion), mf.min_stage) < 0) {
        log_line("stage too old: need %s", mf.min_stage.c_str());
        return stage_fail(5, L"Il client Void richiede una versione più recente del loader.\n"
                             L"Scarica di nuovo il pacchetto USB aggiornato e riprova.\n\n(stage " +
                             std::wstring(kStageVersion) + L", richiesto " + to_wide(mf.min_stage) + L")");
    }

    std::vector<uint8_t> blob;
    if (cache_load_matching(mf, blob)) {
        log_line("cache hit for %s", mf.version.c_str());
        return decrypt_and_run(blob, mf.version);
    }

    // ── 2. download ──
    std::string dl_path = "/api/loader/client/" + mf.version;
    bool got = false, dl_auth = false, dl_other_fatal = false;
    std::string dl_reason = "network";
    detail.clear();

    for (int attempt = 1; attempt <= 3 && !got; attempt++) {
        HttpResult r = http_request(api, L"GET", dl_path, auth_headers(dt.token, hwid, false),
                                    nullptr, 0, (size_t)mf.size + 1024, 15000);
        if (!r.ok) {
            log_line("download attempt %d: %s", attempt, r.error.c_str());
            dl_reason = "network";
            if (attempt < 3) Sleep(500 * attempt);
            continue;
        }
        log_line("download attempt %d: HTTP %lu (%zu bytes)", attempt, (unsigned long)r.status, r.body.size());
        if (r.status == 200) {
            if ((uint64_t)r.body.size() != mf.size) {
                log_line("download size mismatch: got %zu want %llu", r.body.size(), (unsigned long long)mf.size);
                dl_reason = "size";
                continue;
            }
            std::string h = sha256_hex(r.body.data(), r.body.size());
            if (h != mf.sha256) {
                log_line("download sha mismatch: got %s want %s", h.c_str(), mf.sha256.c_str());
                dl_reason = "sha";
                continue;
            }
            blob.assign(r.body.begin(), r.body.end());
            got = true;
            break;
        }
        if (r.status == 401 || r.status == 403) {
            std::vector<JsonField> f = json_parse_object(r.body);
            json_field_string(f, "error", detail);
            dl_auth = true;
            log_line("download auth denied HTTP %lu: %s", (unsigned long)r.status, detail.c_str());
            break;
        }
        if (r.status == 404) {
            dl_reason = "download_404";
            log_line("download 404");
            break;
        }
        if (r.status >= 500) {
            dl_reason = "http_5xx";
            if (attempt < 3) Sleep(600 * attempt);
            continue;
        }
        std::vector<JsonField> f = json_parse_object(r.body);
        json_field_string(f, "error", detail);
        dl_other_fatal = true;
        log_line("download unexpected HTTP %lu: %s", (unsigned long)r.status, detail.c_str());
        break;
    }

    if (dl_auth) {
        std::wstring msg = L"Licenza non valida, scaduta o HWID non autorizzato.\n\nRiattiva con void_activate.exe o contatta il supporto.";
        if (!detail.empty()) msg += L"\n\nDettaglio: " + to_wide(detail);
        return stage_fail(3, msg);
    }
    if (dl_other_fatal) {
        return stage_fail(6, L"Errore del server Void durante il download del client.\nRiprova tra qualche minuto.");
    }
    if (!got) {
        log_line("download failed (%s), trying cached release", dl_reason.c_str());
        CacheState cs;
        if (cache_load_any(blob, cs)) {
            log_line("using cached release %s (fallback: download %s)", cs.version.c_str(), dl_reason.c_str());
            return decrypt_and_run(blob, cs.version);
        }
        return stage_fail(6, L"Impossibile scaricare il client Void.\nControlla la connessione e riprova tra qualche minuto.");
    }

    if (cache_save(mf, blob)) log_line("cached release %s", mf.version.c_str());
    else log_line("WARN: failed to save cache for %s", mf.version.c_str());

    return decrypt_and_run(blob, mf.version);
}

int main() {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int rc = run_stage(argv ? argc : 0, argv);
    if (argv) LocalFree(argv);
    return rc;
}
