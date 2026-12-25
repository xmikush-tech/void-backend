// ============================================================================
//  vs_stage.h — manifest parsing + local release cache for void_stage.exe
// ============================================================================
#pragma once
#include "vs_common.h"
#include "vs_crypto.h"
#include "vs_http.h"

struct Manifest {
    std::string version;
    std::string sha256;
    std::string min_stage;
    uint64_t size = 0;
};

static bool valid_version_str(const std::string& v) {
    if (v.empty() || v.size() > 40) return false;
    unsigned char c0 = (unsigned char)v[0];
    if (!((c0 >= '0' && c0 <= '9') || (c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z'))) return false;
    for (char c : v) {
        bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    if (v.find("..") != std::string::npos) return false;
    return true;
}

static bool parse_manifest_json(const std::string& body, Manifest& m, std::string& err) {
    std::vector<JsonField> f = json_parse_object(body);
    if (f.empty()) { err = "json parse failed"; return false; }
    std::string version, sha, min_stage;
    uint64_t size = 0;
    if (!json_field_string(f, "version", version) || !valid_version_str(version)) { err = "bad version"; return false; }
    if (!json_field_string(f, "client_sha256", sha) || !is_hex_sha256(sha)) { err = "bad client_sha256"; return false; }
    if (!json_field_u64(f, "client_size", size) || size < 32 || size > (uint64_t)kMaxPayloadBytes) { err = "bad client_size"; return false; }
    if (!json_field_string(f, "min_stage", min_stage) || min_stage.empty()) min_stage = "1.0.0";
    if (!valid_version_str(min_stage)) { err = "bad min_stage"; return false; }
    m.version = version;
    m.sha256 = to_lower_ascii(sha);
    m.size = size;
    m.min_stage = min_stage;
    return true;
}

// Dotted numeric compare (up to 4 components, non-digits after a number ignored).
static uint64_t version_component(const std::string& v, size_t& pos) {
    uint64_t n = 0;
    while (pos < v.size() && v[pos] >= '0' && v[pos] <= '9') {
        if (n < 100000000ULL) n = n * 10 + (uint64_t)(v[pos] - '0');
        pos++;
    }
    while (pos < v.size() && v[pos] != '.') pos++;
    if (pos < v.size() && v[pos] == '.') pos++;
    return n;
}

static int compare_versions(const std::string& a, const std::string& b) {
    size_t pa = 0, pb = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t ca = version_component(a, pa);
        uint64_t cb = version_component(b, pb);
        if (ca < cb) return -1;
        if (ca > cb) return 1;
        if (pa >= a.size() && pb >= b.size()) break;
    }
    return 0;
}

// ── Cache: C:\ProgramData\Void\cache\{state.txt, client_<version>.bin} ──────

struct CacheState {
    std::string version;
    std::string sha256;
    uint64_t size = 0;
};

static bool cache_read_state(CacheState& s) {
    std::vector<uint8_t> raw;
    if (!read_file_bytes(kCacheStateFile, raw, 4096) || raw.empty()) return false;
    std::string txt((const char*)raw.data(), raw.size());
    CacheState out;
    size_t pos = 0;
    while (pos < txt.size()) {
        size_t nl = txt.find('\n', pos);
        std::string line = txt.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t eq = line.find('=');
        if (eq != std::string::npos) {
            std::string k = line.substr(0, eq);
            std::string v = line.substr(eq + 1);
            if (k == "version") out.version = v;
            else if (k == "sha256") out.sha256 = v;
            else if (k == "size") {
                uint64_t n = 0;
                bool ok = !v.empty();
                for (char c : v) {
                    if (c < '0' || c > '9') { ok = false; break; }
                    n = n * 10 + (uint64_t)(c - '0');
                }
                if (ok) out.size = n;
            }
        }
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    if (!valid_version_str(out.version) || !is_hex_sha256(out.sha256) ||
        out.size < 32 || out.size > (uint64_t)kMaxPayloadBytes) return false;
    out.sha256 = to_lower_ascii(out.sha256);
    s = out;
    return true;
}

static std::wstring cache_blob_path(const std::string& version) {
    return std::wstring(kCacheDir) + L"\\client_" + to_wide(version) + L".bin";
}

static bool cache_read_blob(const CacheState& cs, std::vector<uint8_t>& blob) {
    std::vector<uint8_t> data;
    if (!read_file_bytes(cache_blob_path(cs.version), data, kMaxPayloadBytes + 64)) return false;
    if ((uint64_t)data.size() != cs.size) return false;
    if (!vcrypt_header_sane(data.data(), data.size())) return false;
    if (sha256_hex(data.data(), data.size()) != cs.sha256) return false;
    blob.swap(data);
    return true;
}

// Loads any valid cached release (fallback path).
static bool cache_load_any(std::vector<uint8_t>& blob, CacheState& cs) {
    if (!cache_read_state(cs)) return false;
    return cache_read_blob(cs, blob);
}

// Loads the cached release only if it matches the manifest exactly.
static bool cache_load_matching(const Manifest& m, std::vector<uint8_t>& blob) {
    CacheState cs;
    if (!cache_read_state(cs)) return false;
    if (cs.version != m.version || cs.sha256 != m.sha256 || cs.size != m.size) return false;
    return cache_read_blob(cs, blob);
}

static void cache_prune(const std::string& keep_version) {
    std::wstring pattern = std::wstring(kCacheDir) + L"\\client_*.bin*";
    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileW(pattern.c_str(), &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    std::wstring keep = L"client_" + to_wide(keep_version) + L".bin";
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (keep == fd.cFileName) continue;
        std::wstring full = std::wstring(kCacheDir) + L"\\" + fd.cFileName;
        DeleteFileW(full.c_str());
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
}

static bool cache_save(const Manifest& m, const std::vector<uint8_t>& blob) {
    if (!ensure_dir_tree(kCacheDir)) return false;
    if (!write_file_atomic(cache_blob_path(m.version), blob.data(), blob.size())) return false;
    char st[256];
    snprintf(st, sizeof(st), "version=%s\r\nsha256=%s\r\nsize=%llu\r\n",
             m.version.c_str(), m.sha256.c_str(), (unsigned long long)m.size);
    if (!write_file_atomic(kCacheStateFile, st, strlen(st))) return false;
    cache_prune(m.version);
    return true;
}
