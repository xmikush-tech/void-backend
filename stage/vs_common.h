// ============================================================================
//  vs_common.h — shared helpers for void_stage.exe / void_activate.exe
//  Paths, file I/O, USB token store (per HWID), HWID, minimal JSON, logging.
// ============================================================================
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <iphlpapi.h>
#include <shellapi.h>

#include <string>
#include <vector>
#include <algorithm>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <iostream>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

static const wchar_t* const kStageVersion   = L"1.0.4";
static const wchar_t* const kDefaultApiBase = L"https://void-backend-production-ec7c.up.railway.app";
// Account profile JSON handed to the client through the inherited environment.
static const wchar_t* const kProfileEnvVar  = L"VOID_PROFILE";
#ifndef VOID_LEGACY_DATA_DIR
#define VOID_LEGACY_DATA_DIR L"C:\\ProgramData\\Void"
#endif
static const wchar_t* const kLegacyDataDir  = VOID_LEGACY_DATA_DIR;
static const wchar_t* const kUsbVolumeLabel = L"PUBLIC";
static const size_t kMaxPayloadBytes        = 128u * 1024u * 1024u;
static const size_t kMaxHttpBodyBytes       = 140u * 1024u * 1024u;

// ── UTF-8 <-> UTF-16 ────────────────────────────────────────────────────────

static std::string to_utf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::wstring to_wide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

// ── Paths / files ───────────────────────────────────────────────────────────

static bool is_path_sep(wchar_t c) {
    return c == L'\\' || c == L'/';
}

static std::wstring parent_dir(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) return std::wstring();
    if (pos == 2 && path.size() >= 3 && path[1] == L':') return path.substr(0, 3);
    if (pos == 0) return path.substr(0, 1);
    return path.substr(0, pos);
}

static std::wstring join_path(const std::wstring& base, const std::wstring& rel) {
    if (base.empty()) return rel;
    if (rel.empty()) return base;
    std::wstring out = base;
    if (!is_path_sep(out.back())) out.push_back(L'\\');
    size_t i = 0;
    while (i < rel.size() && is_path_sep(rel[i])) i++;
    out.append(rel, i, std::wstring::npos);
    return out;
}

static bool path_exists(const std::wstring& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

static bool ensure_dir_tree(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES) return (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    std::wstring parent = parent_dir(path);
    if (!parent.empty() && parent != path) {
        if (!ensure_dir_tree(parent)) return false;
    }
    if (CreateDirectoryW(path.c_str(), nullptr)) return true;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

static bool read_file_bytes(const std::wstring& path, std::vector<uint8_t>& out, size_t max_size) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER li{};
    if (!GetFileSizeEx(h, &li) || li.QuadPart < 0 || (uint64_t)li.QuadPart > (uint64_t)max_size) {
        CloseHandle(h);
        return false;
    }
    out.resize((size_t)li.QuadPart);
    size_t off = 0;
    while (off < out.size()) {
        DWORD want = (DWORD)std::min<size_t>(out.size() - off, 1u << 20);
        DWORD got = 0;
        if (!ReadFile(h, &out[off], want, &got, nullptr) || got == 0) {
            CloseHandle(h);
            out.clear();
            return false;
        }
        off += got;
    }
    CloseHandle(h);
    return true;
}

static bool write_file_atomic(const std::wstring& path, const void* data, size_t size) {
    std::wstring tmp = path + L".tmp" + std::to_wstring(GetCurrentProcessId());
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const uint8_t* p = (const uint8_t*)data;
    size_t off = 0;
    bool ok = true;
    while (off < size) {
        DWORD want = (DWORD)std::min<size_t>(size - off, 1u << 20);
        DWORD wr = 0;
        if (!WriteFile(h, p + off, want, &wr, nullptr) || wr != want) { ok = false; break; }
        off += wr;
    }
    if (ok) FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok) { DeleteFileW(tmp.c_str()); return false; }
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

static void secure_zero(void* ptr, size_t len) {
    volatile uint8_t* p = (volatile uint8_t*)ptr;
    while (len--) *p++ = 0;
}

// ── Hex ─────────────────────────────────────────────────────────────────────

static std::string hex_encode(const uint8_t* data, size_t len) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    s.resize(len * 2);
    for (size_t i = 0; i < len; i++) {
        s[i * 2] = digits[(data[i] >> 4) & 0xF];
        s[i * 2 + 1] = digits[data[i] & 0xF];
    }
    return s;
}

static bool is_hex_sha256(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

static std::string to_lower_ascii(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return s;
}

// ── SHA-256 (BCrypt) ────────────────────────────────────────────────────────

static bool sha256_bytes(const void* data, size_t len, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    DWORD obj_len = 0, cb = 0, hash_len = 0;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    do {
        if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb, 0) != 0) break;
        if (BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PUCHAR)&hash_len, sizeof(hash_len), &cb, 0) != 0) break;
        if (hash_len != 32) break;
        std::vector<uint8_t> obj(obj_len);
        if (BCryptCreateHash(hAlg, &hHash, obj.data(), obj_len, nullptr, 0, 0) != 0) break;
        const uint8_t* p = (const uint8_t*)data;
        size_t off = 0;
        ok = true;
        while (off < len) {
            ULONG chunk = (ULONG)std::min<size_t>(len - off, 1u << 30);
            if (BCryptHashData(hHash, (PUCHAR)(p + off), chunk, 0) != 0) { ok = false; break; }
            off += chunk;
        }
        if (ok && BCryptFinishHash(hHash, out, 32, 0) != 0) ok = false;
    } while (false);
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

static std::string sha256_hex(const void* data, size_t len) {
    uint8_t d[32];
    if (!sha256_bytes(data, len, d)) return std::string();
    return hex_encode(d, 32);
}

// ── HWID: first adapter MAC, same as void-bot loader main_loader.cpp ────────

static std::string get_hwid() {
#ifdef VOID_ALLOW_TEST_HWID_ENV
    wchar_t test_hwid[64]{};
    DWORD tn = GetEnvironmentVariableW(L"VOID_TEST_HWID", test_hwid, (DWORD)_countof(test_hwid));
    if (tn > 0 && tn < _countof(test_hwid)) return to_utf8(std::wstring(test_hwid, tn));
#endif
    std::vector<uint8_t> buf(16 * sizeof(IP_ADAPTER_INFO));
    ULONG sz = (ULONG)buf.size();
    DWORD rc = GetAdaptersInfo((PIP_ADAPTER_INFO)buf.data(), &sz);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buf.assign(sz, 0);
        sz = (ULONG)buf.size();
        rc = GetAdaptersInfo((PIP_ADAPTER_INFO)buf.data(), &sz);
    }
    if (rc != NO_ERROR || sz < sizeof(IP_ADAPTER_INFO)) return "UNKNOWN";
    PIP_ADAPTER_INFO ai = (PIP_ADAPTER_INFO)buf.data();
    const BYTE* a = ai->Address;
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%02X-%02X-%02X-%02X-%02X-%02X", a[0], a[1], a[2], a[3], a[4], a[5]);
    return tmp;
}

// ── Logging ─────────────────────────────────────────────────────────────────

static std::string sanitize_log_text(const char* s) {
    std::string r;
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        r.push_back((c == '\r' || c == '\n' || c == '\t') ? ' ' : (char)c);
    }
    return r;
}

static void log_line(const char* fmt, ...) {
    char msg[1800];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    char ts[32];
    SYSTEMTIME st;
    GetSystemTime(&st);
    snprintf(ts, sizeof(ts), "%04u-%02u-%02u %02u:%02u:%02u",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::string line = std::string("[") + ts + "Z] " + msg + "\r\n";
#ifdef VOID_TEST_LOG_FILE
    std::wstring lp = VOID_TEST_LOG_FILE;
    ensure_dir_tree(parent_dir(lp));
    HANDLE h = CreateFileW(lp.c_str(), FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(h, line.data(), (DWORD)line.size(), &wr, nullptr);
        CloseHandle(h);
    }
#else
    OutputDebugStringA(line.c_str());
#endif
}

#ifdef VOID_ACTIVATE_TOOL
static void con_out(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fflush(stdout);
}
static void con_err(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fflush(stderr);
}
#else
static void con_out(const char*, ...) {}
static void con_err(const char*, ...) {}
#endif

// ── Minimal JSON (flat objects only) ────────────────────────────────────────

static void json_skip_ws(const std::string& s, size_t& i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
}

static bool json_parse_string(const std::string& s, size_t& i, std::string& out) {
    if (i >= s.size() || s[i] != '"') return false;
    i++;
    out.clear();
    while (i < s.size()) {
        unsigned char c = (unsigned char)s[i++];
        if (c == '"') return true;
        if (c != '\\') { out.push_back((char)c); continue; }
        if (i >= s.size()) return false;
        char e = s[i++];
        switch (e) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
            if (i + 4 > s.size()) return false;
            unsigned cp = 0;
            for (int k = 0; k < 4; k++) {
                char h = s[i++];
                cp <<= 4;
                if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                else return false;
            }
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 <= s.size() && s[i] == '\\' && s[i + 1] == 'u') {
                unsigned lo = 0;
                bool ok = true;
                for (int k = 0; k < 4; k++) {
                    char h = s[i + 2 + k];
                    lo <<= 4;
                    if (h >= '0' && h <= '9') lo |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') lo |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') lo |= (unsigned)(h - 'A' + 10);
                    else { ok = false; break; }
                }
                if (ok && lo >= 0xDC00 && lo <= 0xDFFF) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    i += 6;
                }
            }
            if (cp < 0x80) out.push_back((char)cp);
            else if (cp < 0x800) {
                out.push_back((char)(0xC0 | (cp >> 6)));
                out.push_back((char)(0x80 | (cp & 0x3F)));
            } else if (cp < 0x10000) {
                out.push_back((char)(0xE0 | (cp >> 12)));
                out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back((char)(0x80 | (cp & 0x3F)));
            } else {
                out.push_back((char)(0xF0 | (cp >> 18)));
                out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
                out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back((char)(0x80 | (cp & 0x3F)));
            }
            break;
        }
        default:
            return false;
        }
    }
    return false;
}

struct JsonField {
    std::string key;
    std::string value;
    bool is_string = false;
};

static std::vector<JsonField> json_parse_object(const std::string& s) {
    std::vector<JsonField> out;
    size_t i = 0;
    json_skip_ws(s, i);
    if (i >= s.size() || s[i] != '{') return out;
    i++;
    while (true) {
        json_skip_ws(s, i);
        if (i < s.size() && s[i] == '}') break;
        std::string key;
        if (!json_parse_string(s, i, key)) return std::vector<JsonField>();
        json_skip_ws(s, i);
        if (i >= s.size() || s[i] != ':') return std::vector<JsonField>();
        i++;
        json_skip_ws(s, i);
        JsonField f;
        f.key = key;
        if (i < s.size() && s[i] == '"') {
            if (!json_parse_string(s, i, f.value)) return std::vector<JsonField>();
            f.is_string = true;
        } else {
            size_t start = i;
            while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ' ' &&
                   s[i] != '\r' && s[i] != '\n' && s[i] != '\t') i++;
            f.value = s.substr(start, i - start);
        }
        out.push_back(f);
        json_skip_ws(s, i);
        if (i < s.size() && s[i] == ',') { i++; continue; }
        break;
    }
    return out;
}

static bool json_field_string(const std::vector<JsonField>& fields, const std::string& key, std::string& out) {
    for (const auto& f : fields) {
        if (f.key == key && f.is_string) { out = f.value; return true; }
    }
    return false;
}

static bool json_field_u64(const std::vector<JsonField>& fields, const std::string& key, uint64_t& out) {
    for (const auto& f : fields) {
        if (f.key != key || f.is_string || f.value.empty()) continue;
        uint64_t v = 0;
        for (char c : f.value) {
            if (c < '0' || c > '9') return false;
            v = v * 10 + (uint64_t)(c - '0');
            if (v > (1ULL << 40)) return false;
        }
        out = v;
        return true;
    }
    return false;
}

static std::string json_escape(const std::string& s) {
    std::string r;
    r.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '"': r += "\\\""; break;
        case '\\': r += "\\\\"; break;
        case '\b': r += "\\b"; break;
        case '\f': r += "\\f"; break;
        case '\n': r += "\\n"; break;
        case '\r': r += "\\r"; break;
        case '\t': r += "\\t"; break;
        default:
            if (c < 0x20) {
                char b[8];
                snprintf(b, sizeof(b), "\\u%04x", (unsigned)c);
                r += b;
            } else {
                r.push_back((char)c);
            }
        }
    }
    return r;
}

// ── Legacy cleanup: remove C:\ProgramData\Void left by stage <= 1.0.1 ───────

static bool shred_and_delete_file_once(const std::wstring& path) {
    static const uint8_t zeros[0x10000] = {};
    if (!path_exists(path)) return true;
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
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
    }
    if (!path_exists(path)) return true;
    if (DeleteFileW(path.c_str())) return true;
    MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    return !path_exists(path);
}

static void wipe_and_delete_tree(const std::wstring& dir) {
    DWORD attr = GetFileAttributesW(dir.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return;
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        shred_and_delete_file_once(dir);
        return;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileW(join_path(dir, L"*").c_str(), &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            std::wstring full = join_path(dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) wipe_and_delete_tree(full);
            else shred_and_delete_file_once(full);
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_NORMAL);
    if (!RemoveDirectoryW(dir.c_str()) && path_exists(dir)) {
        MoveFileExW(dir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
}

static bool cleanup_legacy_data_dir() {
    if (!path_exists(kLegacyDataDir)) return false;
    log_line("legacy data dir found: removing");
    wipe_and_delete_tree(kLegacyDataDir);
    bool gone = !path_exists(kLegacyDataDir);
    log_line("legacy data dir %s", gone ? "removed" : "cleanup pending");
    return gone;
}

// ── Void USB discovery + per-HWID device token store ────────────────────────
//  Token path: <USB>:\EFI\Void\devices\<HWID>\device.dat
//  Only the PUBLIC removable USB with the VoidEFI markers is used (never F:).

static bool volume_has_label(const std::wstring& root, const wchar_t* want) {
    wchar_t label[MAX_PATH + 1]{};
    if (!GetVolumeInformationW(root.c_str(), label, (DWORD)_countof(label), nullptr, nullptr, nullptr, nullptr, 0))
        return false;
    return _wcsicmp(label, want) == 0;
}

static bool usb_has_void_markers(const std::wstring& root) {
    return path_exists(join_path(root, L"EFI\\Void\\trigger.bin")) &&
           path_exists(join_path(root, L"EFI\\Void\\payload.bin")) &&
           path_exists(join_path(root, L"EFI\\Void\\client.bin"));
}

static std::wstring find_void_usb() {
#ifdef VOID_TEST_USB_ROOT
    std::wstring r = VOID_TEST_USB_ROOT;
    DWORD attr = GetFileAttributesW(r.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) return std::wstring();
    return r;
#else
    wchar_t drives[512]{};
    DWORD n = GetLogicalDriveStringsW((DWORD)_countof(drives) - 1, drives);
    if (n == 0 || n >= _countof(drives)) return std::wstring();
    for (const wchar_t* p = drives; *p; p += wcslen(p) + 1) {
        std::wstring root(p);
        if (GetDriveTypeW(root.c_str()) != DRIVE_REMOVABLE) continue;
        if (!volume_has_label(root, kUsbVolumeLabel)) continue;
        if (!usb_has_void_markers(root)) continue;
        return root;
    }
    return std::wstring();
#endif
}

static std::wstring sanitize_hwid_component(const std::string& hwid) {
    std::string r;
    for (char c : hwid) {
        bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-' || c == '_';
        r.push_back(ok ? c : '_');
    }
    if (r.empty()) r = "UNKNOWN";
    if (r.size() > 64) r.resize(64);
    return to_wide(r);
}

static std::wstring usb_token_rel_path(const std::string& hwid) {
    return std::wstring(L"EFI\\Void\\devices\\") + sanitize_hwid_component(hwid) + L"\\device.dat";
}

static std::wstring usb_token_path(const std::wstring& usb_root, const std::string& hwid) {
    return join_path(usb_root, usb_token_rel_path(hwid));
}

// ── Device token store: DPAPI LocalMachine + HWID entropy ───────────────────

struct DeviceToken {
    std::string token;
    std::string hwid;
    std::string username;
};

static std::vector<uint8_t> token_entropy_bytes(const std::string& hwid) {
    std::wstring e = L"VoidEFI|device-token|v1|" + to_wide(hwid);
    std::vector<uint8_t> out(e.size() * sizeof(wchar_t));
    memcpy(out.data(), e.data(), out.size());
    return out;
}

static bool dpapi_protect(const void* data, size_t len, const std::string& hwid, std::vector<uint8_t>& out) {
    std::vector<uint8_t> ent = token_entropy_bytes(hwid);
    DATA_BLOB in_blob{ (DWORD)len, (BYTE*)const_cast<void*>(data) };
    DATA_BLOB ent_blob{ (DWORD)ent.size(), ent.data() };
    DATA_BLOB out_blob{};
    if (!CryptProtectData(&in_blob, L"VoidEFI device token", &ent_blob, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return false;
    }
    out.assign(out_blob.pbData, out_blob.pbData + out_blob.cbData);
    SecureZeroMemory(out_blob.pbData, out_blob.cbData);
    LocalFree(out_blob.pbData);
    return true;
}

static bool dpapi_unprotect(const uint8_t* data, size_t len, const std::string& hwid, std::vector<uint8_t>& out) {
    std::vector<uint8_t> ent = token_entropy_bytes(hwid);
    DATA_BLOB in_blob{ (DWORD)len, (BYTE*)const_cast<uint8_t*>(data) };
    DATA_BLOB ent_blob{ (DWORD)ent.size(), ent.data() };
    DATA_BLOB out_blob{};
    if (!CryptUnprotectData(&in_blob, nullptr, &ent_blob, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return false;
    }
    out.assign(out_blob.pbData, out_blob.pbData + out_blob.cbData);
    SecureZeroMemory(out_blob.pbData, out_blob.cbData);
    LocalFree(out_blob.pbData);
    return true;
}

static std::string sanitize_line(std::string s) {
    for (char& c : s) if (c == '\r' || c == '\n') c = ' ';
    return s;
}

static bool save_token_to_usb(const std::wstring& usb_root, const DeviceToken& dt, std::string& err) {
    std::string payload = "v1\n" + sanitize_line(dt.token) + "\n" + sanitize_line(dt.hwid) + "\n" + sanitize_line(dt.username) + "\n";
    std::vector<uint8_t> blob;
    if (!dpapi_protect(payload.data(), payload.size(), dt.hwid, blob)) {
        secure_zero(&payload[0], payload.size());
        err = "dpapi";
        return false;
    }
    secure_zero(&payload[0], payload.size());
    std::wstring path = usb_token_path(usb_root, dt.hwid);
    if (!ensure_dir_tree(parent_dir(path))) { err = "cartella"; return false; }
    if (!write_file_atomic(path, blob.data(), blob.size())) { err = "scrittura"; return false; }
    return true;
}

static bool save_token(const DeviceToken& dt, std::string& err) {
    std::wstring usb_root = find_void_usb();
    if (usb_root.empty()) { err = "usb"; return false; }
    if (!save_token_to_usb(usb_root, dt, err)) return false;
    cleanup_legacy_data_dir();
    return true;
}

static bool load_token_from_path(const std::wstring& path, DeviceToken& out, std::string& err) {
    if (!path_exists(path)) { err = "missing"; return false; }
    std::vector<uint8_t> raw;
    if (!read_file_bytes(path, raw, 64 * 1024) || raw.empty()) { err = "lettura"; return false; }
    std::string hwid = get_hwid();
    std::vector<uint8_t> plain;
    bool unprot = dpapi_unprotect(raw.data(), raw.size(), hwid, plain);
    if (!raw.empty()) secure_zero(raw.data(), raw.size());
    raw.clear();
    if (!unprot) { err = "dpapi"; return false; }
    std::string s((const char*)plain.data(), plain.size());
    secure_zero(plain.data(), plain.size());
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= s.size()) {
        size_t nl = s.find('\n', pos);
        std::string line = s.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(line);
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    if (!s.empty()) secure_zero(&s[0], s.size());
    if (lines.size() < 4 || lines[0] != "v1" || lines[1].empty()) { err = "formato"; return false; }
    out.token = lines[1];
    out.hwid = lines[2];
    out.username = lines[3];
    return true;
}

static bool load_token(DeviceToken& out, std::string& err) {
    std::wstring usb_root = find_void_usb();
    if (usb_root.empty()) { err = "usb"; return false; }
    return load_token_from_path(usb_token_path(usb_root, get_hwid()), out, err);
}
