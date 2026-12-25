// ============================================================================
//  void_stage.cpp — Void client auto-update stage (GUI, /MT)
//
//  kpayload drops this binary as C:\Windows\Temp\void_client.exe and launches
//  it when FiveM starts. The stage:
//    1. finds the Void USB (label PUBLIC + EFI\Void markers) and loads the
//       DPAPI-protected device token from EFI\Void\devices\<HWID>\device.dat
//       (first run: native activation dialog, token saved on the USB only).
//       Legacy C:\ProgramData\Void is removed (best effort) and never recreated.
//    2. GET /api/loader/manifest (Bearer token + X-Void-Hwid); no local cache
//    3. downloads /api/loader/client/<version>, verifies size + SHA-256
//    4. decrypts vcrypt in memory, checks checksum + x64 PE header
//    5. writes %TEMP%\void_run_<rand>.exe, launches it, waits for exit,
//       zero-wipes and permanently deletes it
//    6. wipes buffers and exits; kpayload then wipes/deletes the stage file
//
//  Test flags: --api <url>  --no-ui
// ============================================================================
#include "vs_stage.h"
#include <process.h>
#include <new>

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

// ── First-run activation dialog (license key -> device.dat) ─────────────────

static const wchar_t* const kActClass = L"VoidStageActivation";
static const UINT WM_APP_ACT_DONE = WM_APP + 101;

enum {
    IDC_ACT_EDIT = 2001,
    IDC_ACT_OK = 2002,
    IDC_ACT_CANCEL = 2003,
    IDC_ACT_STATUS = 2004,
};

struct ActivationJob {
    ApiUrl api;
    std::string hwid;
    std::wstring license;
    ActivationResult result;
    HWND hwnd = nullptr;
};

struct ActivationUi {
    HWND hwnd = nullptr;
    HWND hEdit = nullptr;
    HWND hOk = nullptr;
    HWND hCancel = nullptr;
    HWND hStatus = nullptr;
    HFONT hFont = nullptr;
    HFONT hTitleFont = nullptr;
    const ApiUrl* api = nullptr;
    const std::string* hwid = nullptr;
    bool busy = false;
    bool activated = false;
    bool cancelled = false;
    bool status_error = false;
    bool window_destroyed = false;
    HANDLE hThread = nullptr;
    ActivationJob* job = nullptr;
    ActivationResult result;
};

struct StagePromptResult {
    bool activated = false;
    bool cancelled = false;
    bool ui_error = false;
    DeviceToken dt;
    std::string plan;
};

static std::wstring format_activation_error(const ActivationResult& ar) {
    if (ar.stage == "input") return L"Inserisci la tua license key.";
    if (ar.stage == "save") {
        if (ar.error == "usb") return L"Chiavetta USB Void non trovata.\nInseriscila e riprova.";
        return L"Impossibile salvare l'attivazione sulla chiavetta USB.\nControlla che non sia bloccata in scrittura e riprova.";
    }
    if (ar.network) return L"Impossibile contattare il server Void.\nControlla la connessione e riprova.";
    std::string e = to_lower_ascii(ar.error);
    if (e.find("invalid license") != std::string::npos)
        return L"License key non valida.\nControlla di averla inserita correttamente.";
    if (e.find("hwid mismatch") != std::string::npos)
        return L"Questa license key è già attivata su un altro PC.\nContatta il supporto per il reset HWID.";
    if (e.find("expired") != std::string::npos)
        return L"La licenza è scaduta.\nRinnova per continuare a usare Void.";
    if (e.find("no active license") != std::string::npos)
        return L"Nessuna licenza attiva su questo account.";
    if (e.find("account") != std::string::npos)
        return L"Account non attivo o sospeso.\nContatta il supporto.";
    wchar_t buf[160];
    if (ar.http_status > 0) {
        swprintf(buf, 160, L"Attivazione non riuscita (HTTP %d).\nRiprova tra qualche minuto o contatta il supporto.",
                 ar.http_status);
    } else {
        swprintf(buf, 160, L"Attivazione non riuscita.\nRiprova tra qualche minuto o contatta il supporto.");
    }
    return buf;
}

static HFONT make_ui_font(int num, int den, LONG weight) {
    NONCLIENTMETRICSW ncm{};
    ncm.cbSize = sizeof(ncm);
    LOGFONTW lf{};
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0)) {
        lf = ncm.lfMessageFont;
    } else {
        lf.lfHeight = -12;
        lf.lfWeight = FW_NORMAL;
        lf.lfCharSet = DEFAULT_CHARSET;
        wcscpy_s(lf.lfFaceName, L"Segoe UI");
    }
    if (num != den && lf.lfHeight != 0) lf.lfHeight = (lf.lfHeight * num) / den;
    if (weight) lf.lfWeight = weight;
    return CreateFontIndirectW(&lf);
}

static void ui_set_status(ActivationUi* ui, const std::wstring& text, bool is_error) {
    if (!ui || !ui->hStatus) return;
    ui->status_error = is_error;
    SetWindowTextW(ui->hStatus, text.c_str());
    InvalidateRect(ui->hStatus, nullptr, TRUE);
}

static void ui_update_ok(ActivationUi* ui) {
    if (!ui || !ui->hOk || !ui->hEdit) return;
    BOOL enable = (!ui->busy && GetWindowTextLengthW(ui->hEdit) > 0) ? TRUE : FALSE;
    EnableWindow(ui->hOk, enable);
}

static unsigned __stdcall activation_worker(void* param) {
    ActivationJob* job = (ActivationJob*)param;
    std::string lic = to_utf8(job->license);
    ActivationResult res = activate_with_license(job->api, job->hwid, lic);
    wipe_string(lic);
    job->result = std::move(res);
    PostMessageW(job->hwnd, WM_APP_ACT_DONE, 0, 0);
    return 0;
}

static void ui_free_job(ActivationJob* job) {
    if (!job) return;
    wipe_wstring(job->license);
    wipe_string(job->result.error);
    wipe_string(job->result.plan);
    wipe_string(job->result.dt.token);
    wipe_string(job->result.dt.hwid);
    wipe_string(job->result.dt.username);
    delete job;
}

static ActivationJob* ui_join_job(ActivationUi* ui) {
    if (ui->hThread) {
        WaitForSingleObject(ui->hThread, INFINITE);
        CloseHandle(ui->hThread);
        ui->hThread = nullptr;
    }
    ActivationJob* job = ui->job;
    ui->job = nullptr;
    return job;
}

static void ui_start_activation(ActivationUi* ui) {
    if (!ui || ui->busy || !ui->hwnd || !ui->hEdit) return;
    int len = GetWindowTextLengthW(ui->hEdit);
    std::wstring raw;
    if (len > 0) {
        raw.resize((size_t)len + 1);
        int got = GetWindowTextW(ui->hEdit, &raw[0], len + 1);
        raw.resize(got > 0 ? (size_t)got : 0);
    }
    std::wstring lic = trim_ws_w(raw);
    wipe_wstring(raw);
    if (lic.empty()) {
        ui_set_status(ui, L"Inserisci la tua license key.", true);
        SetFocus(ui->hEdit);
        return;
    }

    ActivationJob* job = new (std::nothrow) ActivationJob();
    if (!job) {
        wipe_wstring(lic);
        ui_set_status(ui, L"Memoria insufficiente. Riprova.", true);
        return;
    }
    if (ui->api) job->api = *ui->api;
    if (ui->hwid) job->hwid = *ui->hwid;
    job->hwnd = ui->hwnd;
    job->license = std::move(lic);

    unsigned tid = 0;
    ui->job = job;
    ui->hThread = (HANDLE)_beginthreadex(nullptr, 0, activation_worker, job, 0, &tid);
    if (!ui->hThread) {
        ui->job = nullptr;
        ui_free_job(job);
        ui_set_status(ui, L"Impossibile avviare l'attivazione. Riprova.", true);
        return;
    }

    ui->busy = true;
    ui_set_status(ui, L"Attivazione in corso...", false);
    EnableWindow(ui->hEdit, FALSE);
    EnableWindow(ui->hOk, FALSE);
    EnableWindow(ui->hCancel, FALSE);
}

static void ui_cancel(ActivationUi* ui) {
    if (!ui || ui->busy) return;
    ui->cancelled = true;
    if (ui->hwnd) DestroyWindow(ui->hwnd);
}

static void ui_finish_activation(ActivationUi* ui) {
    ActivationJob* job = ui_join_job(ui);
    if (job) {
        ui->result = std::move(job->result);
        ui_free_job(job);
    }
    ui->busy = false;
    if (ui->result.ok) {
        ui->activated = true;
        if (ui->hEdit) SetWindowTextW(ui->hEdit, L"");
        DestroyWindow(ui->hwnd);
        return;
    }
    log_line("activation failed: stage=%s status=%d network=%d err=%s", ui->result.stage.c_str(),
             ui->result.http_status, ui->result.network ? 1 : 0,
             sanitize_log_text(ui->result.error.c_str()).c_str());
    ui_set_status(ui, format_activation_error(ui->result), true);
    EnableWindow(ui->hEdit, TRUE);
    EnableWindow(ui->hCancel, TRUE);
    ui_update_ok(ui);
    SetFocus(ui->hEdit);
    SendMessageW(ui->hEdit, EM_SETSEL, 0, -1);
}

static LRESULT CALLBACK act_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    ActivationUi* ui = (ActivationUi*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);

    switch (msg) {
    case WM_NCCREATE: {
        CREATESTRUCTW* cs = (CREATESTRUCTW*)lp;
        ui = (ActivationUi*)cs->lpCreateParams;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)ui);
        if (ui) ui->hwnd = hwnd;
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    case WM_CREATE: {
        if (!ui) return -1;
        HINSTANCE hi = ((CREATESTRUCTW*)lp)->hInstance;
        auto mk = [&](DWORD exStyle, const wchar_t* cls, const wchar_t* text, DWORD style,
                      int x, int y, int w, int h, int id, HFONT font) -> HWND {
            HWND c = CreateWindowExW(exStyle, cls, text, style, x, y, w, h, hwnd,
                                     (HMENU)(INT_PTR)id, hi, nullptr);
            if (c && font) SendMessageW(c, WM_SETFONT, (WPARAM)font, FALSE);
            return c;
        };
        HWND hTitle = mk(0, L"STATIC", L"Attiva Void su questo PC",
                         WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                         22, 18, 456, 28, 0, ui->hTitleFont);
        HWND hBody = mk(0, L"STATIC",
                        L"Inserisci la tua license key. Verrà salvata sulla chiavetta\nVoid e non ti verrà più chiesta.",
                        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                        22, 52, 456, 46, 0, ui->hFont);
        HWND hLabel = mk(0, L"STATIC", L"License key",
                         WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                         22, 104, 456, 18, 0, ui->hFont);
        ui->hEdit = mk(WS_EX_CLIENTEDGE, L"EDIT", L"",
                       WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                       22, 123, 456, 26, IDC_ACT_EDIT, ui->hFont);
        ui->hStatus = mk(0, L"STATIC", L"",
                         WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                         22, 156, 456, 46, IDC_ACT_STATUS, ui->hFont);
        ui->hOk = mk(0, L"BUTTON", L"Attiva",
                     WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                     258, 216, 110, 30, IDC_ACT_OK, ui->hFont);
        ui->hCancel = mk(0, L"BUTTON", L"Annulla",
                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                         378, 216, 100, 30, IDC_ACT_CANCEL, ui->hFont);
        if (!hTitle || !hBody || !hLabel || !ui->hEdit || !ui->hStatus || !ui->hOk || !ui->hCancel)
            return -1;
        SendMessageW(ui->hEdit, EM_SETLIMITTEXT, 512, 0);
        ui_update_ok(ui);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wp;
        if (ui) {
            SetBkMode(hdc, TRANSPARENT);
            if ((HWND)lp == ui->hStatus)
                SetTextColor(hdc, ui->status_error ? RGB(185, 28, 28) : RGB(60, 70, 85));
            else
                SetTextColor(hdc, GetSysColor(COLOR_WINDOWTEXT));
        }
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    }
    case WM_COMMAND: {
        if (!ui) break;
        int id = LOWORD(wp);
        int code = HIWORD(wp);
        if (id == IDC_ACT_EDIT && code == EN_CHANGE) {
            ui_update_ok(ui);
            return 0;
        }
        if (id == IDC_ACT_OK || id == IDOK) {
            ui_start_activation(ui);
            return 0;
        }
        if (id == IDC_ACT_CANCEL || id == IDCANCEL) {
            ui_cancel(ui);
            return 0;
        }
        break;
    }
    case WM_CLOSE:
        if (!ui || ui->busy) return 0;
        ui_cancel(ui);
        return 0;
    case WM_APP_ACT_DONE:
        if (ui && !ui->window_destroyed) ui_finish_activation(ui);
        return 0;
    case WM_DESTROY:
        if (ui) {
            ui->window_destroyed = true;
            ActivationJob* job = ui_join_job(ui);
            ui_free_job(job);
            if (ui->hEdit) SetWindowTextW(ui->hEdit, L"");
        }
        PostQuitMessage(0);
        return 0;
    case WM_NCDESTROY:
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        break;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static StagePromptResult prompt_license_activation(const ApiUrl& api, const std::string& hwid) {
    StagePromptResult out;
    HINSTANCE hi = GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = act_wndproc;
    wc.hInstance = hi;
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = kActClass;
    ATOM atom = RegisterClassExW(&wc);
    if (!atom && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        out.ui_error = true;
        return out;
    }

    ActivationUi ui;
    ui.api = &api;
    ui.hwid = &hwid;
    ui.hFont = make_ui_font(1, 1, 0);
    ui.hTitleFont = make_ui_font(3, 2, FW_SEMIBOLD);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    DWORD exStyle = WS_EX_TOPMOST | WS_EX_APPWINDOW;
    RECT rc{0, 0, 500, 268};
    AdjustWindowRectEx(&rc, style, FALSE, exStyle);
    int ww = rc.right - rc.left, wh = rc.bottom - rc.top;
    RECT wa{};
    if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0)) {
        wa.left = 0;
        wa.top = 0;
        wa.right = GetSystemMetrics(SM_CXSCREEN);
        wa.bottom = GetSystemMetrics(SM_CYSCREEN);
    }
    int x = wa.left + ((wa.right - wa.left) - ww) / 2;
    int y = wa.top + ((wa.bottom - wa.top) - wh) / 2;

    HWND hwnd = CreateWindowExW(exStyle, kActClass, L"Void - Attivazione", style, x, y, ww, wh,
                                nullptr, nullptr, hi, &ui);
    if (!hwnd) {
        out.ui_error = true;
    } else {
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);
        SetForegroundWindow(hwnd);
        BringWindowToTop(hwnd);
        SetFocus(ui.hEdit);

        MSG msg;
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            if (msg.message == WM_KEYDOWN && IsChild(hwnd, msg.hwnd)) {
                if (msg.wParam == VK_RETURN) {
                    if (msg.hwnd == ui.hCancel) ui_cancel(&ui);
                    else ui_start_activation(&ui);
                    continue;
                }
                if (msg.wParam == VK_ESCAPE) {
                    ui_cancel(&ui);
                    continue;
                }
            }
            if (!IsDialogMessageW(hwnd, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        ActivationJob* job = ui_join_job(&ui);
        ui_free_job(job);
        if (ui.activated) {
            out.activated = true;
            out.dt = std::move(ui.result.dt);
            out.plan = std::move(ui.result.plan);
        } else if (!ui.cancelled) {
            out.cancelled = true;
        }
        wipe_string(ui.result.error);
        wipe_string(ui.result.plan);
        wipe_string(ui.result.dt.token);
        wipe_string(ui.result.dt.hwid);
        wipe_string(ui.result.dt.username);
        if (IsWindow(hwnd)) DestroyWindow(hwnd);
    }

    if (ui.hFont) DeleteObject(ui.hFont);
    if (ui.hTitleFont) DeleteObject(ui.hTitleFont);
    if (atom) UnregisterClassW(kActClass, hi);
    return out;
}

// ── Temp client: write, launch, wait, zero-wipe, delete ─────────────────────

static bool write_temp_client(const uint8_t* data, size_t size, std::wstring& out_path, DWORD& out_err) {
    wchar_t tmp[MAX_PATH + 2]{};
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    std::wstring dir;
    if (n > 0 && n < MAX_PATH) dir = tmp;
    else if (path_exists(L"C:\\Windows\\Temp")) dir = L"C:\\Windows\\Temp\\";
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

    std::wstring usb_root = find_void_usb();
    DeviceToken dt;
    bool have_token = false;
    if (!usb_root.empty()) {
        log_line("usb found: %s", to_utf8(usb_root).c_str());
        std::string terr;
        if (load_token(dt, terr)) {
            have_token = true;
        } else {
            log_line("usb token load failed: %s", terr.c_str());
            DeviceToken ldt;
            std::string lerr;
            if (load_token_from_path(join_path(kLegacyDataDir, L"device.dat"), ldt, lerr)) {
                if (ldt.hwid == hwid) {
                    std::string serr;
                    if (save_token_to_usb(usb_root, ldt, serr)) {
                        dt = ldt;
                        have_token = true;
                        log_line("legacy token migrated to USB");
                    } else {
                        log_line("legacy token migration failed: %s", serr.c_str());
                    }
                } else {
                    log_line("legacy token ignored: hwid mismatch");
                }
                wipe_string(ldt.token);
                wipe_string(ldt.hwid);
                wipe_string(ldt.username);
            } else if (lerr != "missing") {
                log_line("legacy token not usable: %s", lerr.c_str());
            }
        }
    } else {
        log_line("usb not found");
    }

    cleanup_legacy_data_dir();

    if (usb_root.empty()) {
        return stage_fail(9, L"Chiavetta USB Void non trovata.\nInserisci la chiavetta Void e riprova.");
    }
    if (!have_token) {
        if (!g_no_ui) {
            log_line("showing activation dialog");
            StagePromptResult pr = prompt_license_activation(api, hwid);
            if (pr.activated) {
                dt = std::move(pr.dt);
                log_line("activation dialog completed: user=%s plan=%s", dt.username.c_str(),
                         pr.plan.c_str());
                wipe_string(pr.plan);
                wipe_string(pr.dt.token);
            } else {
                if (pr.ui_error) {
                    log_line("activation dialog failed to open");
                    return stage_fail(2, L"Void non è attivato su questo PC.\n\nEsegui void_activate.exe con la tua license key, poi avvia FiveM.");
                }
                log_line("activation cancelled by user");
                return 2;
            }
        } else {
            return stage_fail(2, L"Void non è attivato su questo PC.\n\nEsegui void_activate.exe con la tua license key, poi avvia FiveM.");
        }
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
        log_line("no manifest (%s)", fail_reason.c_str());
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

    // ── 2. download ──
    std::vector<uint8_t> blob;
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
        log_line("download failed (%s)", dl_reason.c_str());
        return stage_fail(6, L"Impossibile scaricare il client Void.\nControlla la connessione e riprova tra qualche minuto.");
    }

    return decrypt_and_run(blob, mf.version);
}

int main() {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int rc = run_stage(argv ? argc : 0, argv);
    if (argv) LocalFree(argv);
    return rc;
}
