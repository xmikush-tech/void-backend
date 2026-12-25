// ============================================================================
//  void_activate.cpp — Void Activation Tool (console, /MT)
//
//  Customer runs this once (license key or username/password). It logs in via
//  /api/loader/auth, trades the session token for a 365d HWID-bound device
//  token via /api/loader/device-token and stores it DPAPI-protected on the
//  Void USB at EFI\Void\devices\<HWID>\device.dat where void_stage.exe picks
//  it up. Nothing is stored on the PC (legacy C:\ProgramData\Void is removed).
//
//  Usage:
//    void_activate.exe --license <LICENSE_KEY> [--api <url>]
//    void_activate.exe --user <USER> --password <PASS> [--api <url>]
//    void_activate.exe --status [--api <url>]
//    void_activate.exe --hwid
//    void_activate.exe                       (interactive)
// ============================================================================
#include "vs_stage.h"

#pragma comment(linker, "/SUBSYSTEM:CONSOLE")

static bool read_console_line(const std::wstring& prompt, std::wstring& out, bool hidden) {
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD in_mode = 0, out_mode = 0;
    bool have_in = GetConsoleMode(hIn, &in_mode) != FALSE;
    bool have_out = GetConsoleMode(hOut, &out_mode) != FALSE;
    if (have_out) {
        DWORD wr = 0;
        WriteConsoleW(hOut, prompt.c_str(), (DWORD)prompt.size(), &wr, nullptr);
    } else {
        con_out("%s", to_utf8(prompt).c_str());
    }
    if (hidden && have_in) SetConsoleMode(hIn, in_mode & ~ENABLE_ECHO_INPUT);
    wchar_t buf[1024];
    DWORD rd = 0;
    BOOL ok = ReadConsoleW(hIn, buf, (DWORD)(_countof(buf) - 1), &rd, nullptr);
    if (hidden && have_in) {
        SetConsoleMode(hIn, in_mode);
        if (have_out) {
            DWORD wr = 0;
            WriteConsoleW(hOut, L"\r\n", 2, &wr, nullptr);
        }
    }
    if (!ok) {
        std::string line;
        if (!std::getline(std::cin, line)) return false;
        out = trim_ws_w(to_wide(line));
        return true;
    }
    while (rd > 0 && (buf[rd - 1] == L'\r' || buf[rd - 1] == L'\n')) rd--;
    out.assign(buf, rd);
    return true;
}

static void print_activation_error(const char* what, const ActivationResult& ar) {
    if (ar.network) {
        con_err("[!] %s: errore di rete (%s)\n", what, ar.error.c_str());
        return;
    }
    con_err("[!] %s: HTTP %d - %s\n", what, ar.http_status, ar.error.c_str());
    if (ar.http_status == 403) {
        con_err("    Se hai cambiato PC o scheda di rete, chiedi il reset HWID al supporto.\n");
    }
}

static void print_latest_release(const ApiUrl& api, const DeviceToken& dt, const std::string& hwid) {
    HttpResult r = http_request(api, L"GET", "/api/loader/manifest",
                                auth_headers(dt.token, hwid, true), nullptr, 0,
                                1024 * 1024, 8000);
    if (!r.ok) {
        con_out("Server: non raggiungibile ora (%s).\n", r.error.c_str());
        return;
    }
    if (r.status == 404) {
        con_out("Release: nessun client pubblicato al momento.\n");
        return;
    }
    if (r.status != 200) {
        std::string e = api_error_field(r);
        con_out("Release: verifica fallita (HTTP %lu - %s).\n", (unsigned long)r.status, e.c_str());
        return;
    }
    Manifest mf;
    std::string perr;
    if (parse_manifest_json(r.body, mf, perr)) {
        con_out("Ultima versione client: %s (%llu KB) - verrà usata al prossimo avvio di FiveM.\n",
                mf.version.c_str(), (unsigned long long)(mf.size / 1024));
    } else {
        con_out("Release: risposta non valida dal server (%s).\n", perr.c_str());
    }
}

static int activate_flow(const ApiUrl& api, const std::string& hwid, const std::string& auth_body, const std::string& label) {
    con_out("[*] Accesso come %s...\n", label.c_str());
    ActivationResult ar = activate_with_auth_body(api, hwid, auth_body, label.c_str());
    if (!ar.ok) {
        if (ar.stage == "login") print_activation_error("login", ar);
        else if (ar.stage == "device") print_activation_error("device-token", ar);
        else if (ar.stage == "save") {
            if (ar.error == "usb") {
                con_err("[!] Chiavetta USB Void non trovata.\n");
                con_err("    Inserisci la chiavetta Void (etichetta PUBLIC) e riprova.\n");
            } else {
                con_err("[!] Impossibile salvare il token sulla chiavetta USB (%s).\n", ar.error.c_str());
                con_err("    Controlla che la chiavetta non sia bloccata in scrittura e riprova.\n");
            }
        } else {
            con_err("[!] %s\n", ar.error.c_str());
        }
        return 1;
    }

    con_out("[OK] Attivazione completata.\n");
    con_out("     Utente: %s%s%s\n", ar.dt.username.c_str(), ar.plan.empty() ? "" : "  |  Piano: ", ar.plan.c_str());
    con_out("     HWID:   %s\n", hwid.c_str());
    con_out("     Token salvato sulla chiavetta USB: %s\n", to_utf8(usb_token_rel_path(hwid)).c_str());
    print_latest_release(api, ar.dt, hwid);
    con_out("\nOra avvia FiveM: il client Void si avvia e si aggiorna da solo.\n");
    wipe_string(ar.dt.token);
    return 0;
}

static int status_flow(const ApiUrl& api, const std::string& hwid) {
    con_out("Void activation status\n");
    con_out("HWID: %s\n", hwid.c_str());
    DeviceToken dt;
    std::string terr;
    if (!load_token(dt, terr)) {
        if (terr == "missing") con_out("Token: non attivato (device.dat non trovato sulla chiavetta USB)\n");
        else if (terr == "usb") con_out("Token: chiavetta USB Void non trovata\n");
        else con_out("Token: non valido (%s) - riattiva con void_activate.exe\n", terr.c_str());
        return 0;
    }
    con_out("Token: salvato (utente: %s)%s\n", dt.username.c_str(),
            dt.hwid == hwid ? "" : "  [HWID diverso da quello attuale]");
    print_latest_release(api, dt, hwid);
    return 0;
}

static void print_usage() {
    con_out("Void Activation Tool\n");
    con_out("Uso:\n");
    con_out("  void_activate.exe --license <LICENSE_KEY> [--api <url>]\n");
    con_out("  void_activate.exe --user <USERNAME> --password <PASSWORD> [--api <url>]\n");
    con_out("  void_activate.exe --status [--api <url>]\n");
    con_out("  void_activate.exe --hwid\n");
    con_out("Senza argomenti parte in modalità interattiva.\n");
}

static int run_activate(int argc, wchar_t** argv) {
    std::wstring api_arg, w_license, w_user, w_pass;
    bool opt_hwid = false, opt_status = false, opt_help = false;
    bool has_user = false, has_license = false, has_pass = false;

    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"--api" && i + 1 < argc) api_arg = argv[++i];
        else if ((a == L"--license" || a == L"-l") && i + 1 < argc) { w_license = argv[++i]; has_license = true; }
        else if ((a == L"--user" || a == L"-u") && i + 1 < argc) { w_user = argv[++i]; has_user = true; }
        else if ((a == L"--password" || a == L"--pass" || a == L"-p") && i + 1 < argc) { w_pass = argv[++i]; has_pass = true; }
        else if (a == L"--hwid") opt_hwid = true;
        else if (a == L"--status") opt_status = true;
        else if (a == L"--help" || a == L"-h" || a == L"/?") opt_help = true;
        else {
            con_err("[!] Argomento non riconosciuto: %s\n", to_utf8(a).c_str());
            print_usage();
            return 2;
        }
    }
    if (opt_help) { print_usage(); return 0; }

    std::string hwid = get_hwid();
    if (opt_hwid) {
        con_out("%s\n", hwid.c_str());
        return 0;
    }

    std::wstring api_base = api_arg;
    if (api_base.empty()) {
        wchar_t env[1024]{};
        DWORD n = GetEnvironmentVariableW(L"VOID_API_URL", env, _countof(env));
        if (n > 0 && n < _countof(env)) api_base.assign(env, n);
    }
    if (api_base.empty()) api_base = kDefaultApiBase;
    ApiUrl api;
    if (!parse_api_base(api_base, api)) {
        con_err("[!] URL API non valido: %s\n", to_utf8(api_base).c_str());
        return 2;
    }

    cleanup_legacy_data_dir();
    if (opt_status) return status_flow(api, hwid);

    if (!has_license && !has_user) {
        con_out("Void Activation\n");
        con_out("HWID: %s\n\n", hwid.c_str());
        std::wstring line;
        if (!read_console_line(L"License key (lascia vuoto per username/password): ", line, false)) {
            con_err("[!] Input non disponibile.\n");
            return 2;
        }
        line = trim_ws_w(line);
        if (!line.empty()) {
            w_license = line;
            has_license = true;
        } else {
            if (!read_console_line(L"Username: ", w_user, false)) return 2;
            if (!read_console_line(L"Password: ", w_pass, true)) return 2;
            has_user = true;
            has_pass = true;
        }
    }

    if (has_license) {
        std::string lic = to_utf8(trim_ws_w(w_license));
        if (lic.empty()) { con_err("[!] License key vuota.\n"); return 2; }
        std::string body = std::string("{\"license_key\":\"") + json_escape(lic) +
                           "\",\"hwid\":\"" + json_escape(hwid) + "\"}";
        wipe_string(lic);
        int rc = activate_flow(api, hwid, body, "license key");
        wipe_string(body);
        return rc;
    }

    std::wstring user = trim_ws_w(w_user);
    if (user.empty()) { con_err("[!] Username mancante.\n"); return 2; }
    if (!has_pass) {
        if (!read_console_line(L"Password: ", w_pass, true)) {
            con_err("[!] Password mancante.\n");
            return 2;
        }
    }
    std::string u = to_utf8(user);
    std::string p = to_utf8(w_pass);
    if (p.empty()) { con_err("[!] Password mancante.\n"); return 2; }
    std::string body = std::string("{\"username\":\"") + json_escape(u) +
                       "\",\"password\":\"" + json_escape(p) +
                       "\",\"hwid\":\"" + json_escape(hwid) + "\"}";
    wipe_string(p);
    wipe_wstring(w_pass);
    int rc = activate_flow(api, hwid, body, u);
    wipe_string(body);
    return rc;
}

int main() {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int rc = run_activate(argv ? argc : 0, argv);
    if (argv) LocalFree(argv);
    return rc;
}
