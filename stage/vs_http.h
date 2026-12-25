// ============================================================================
//  vs_http.h — tiny WinHTTP client for the Void backend
//  No redirects (auth header never leaves the API host), bounded bodies.
// ============================================================================
#pragma once
#include "vs_common.h"

struct ApiUrl {
    std::wstring host;
    INTERNET_PORT port = 0;
    bool https = false;
    std::wstring base_path;
};

static bool parse_api_base(const std::wstring& base, ApiUrl& out) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[1024]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = (DWORD)_countof(host);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = (DWORD)_countof(path);
    if (!WinHttpCrackUrl(base.c_str(), (DWORD)base.size(), 0, &uc)) return false;
    if (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS) return false;
    if (uc.dwHostNameLength == 0 || uc.dwExtraInfoLength != 0) return false;
    out.host.assign(host, uc.dwHostNameLength);
    out.port = uc.nPort;
    out.https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    out.base_path.assign(path, uc.dwUrlPathLength);
    while (!out.base_path.empty() && out.base_path.back() == L'/') out.base_path.pop_back();
    return true;
}

static std::string winhttp_error_text(const char* stage, DWORD code) {
    char buf[160];
    snprintf(buf, sizeof(buf), "%s failed (winhttp %lu)", stage, (unsigned long)code);
    return buf;
}

struct HttpResult {
    bool ok = false;
    DWORD status = 0;
    std::string body;
    std::string error;
};

static HttpResult http_request(const ApiUrl& api, const std::wstring& method, const std::string& rel_path,
                               const std::string& headers, const void* body, size_t body_len,
                               size_t max_resp, DWORD timeout_ms) {
    HttpResult r;
    std::wstring full_path = api.base_path + to_wide(rel_path);

    HINTERNET hSession = WinHttpOpen(L"VoidStage/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        hSession = WinHttpOpen(L"VoidStage/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                               WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    }
    if (!hSession) {
        r.error = winhttp_error_text("WinHttpOpen", GetLastError());
        return r;
    }
    WinHttpSetTimeouts(hSession, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

    HINTERNET hConnect = WinHttpConnect(hSession, api.host.c_str(), api.port, 0);
    if (!hConnect) {
        DWORD e = GetLastError();
        WinHttpCloseHandle(hSession);
        r.error = winhttp_error_text("WinHttpConnect", e);
        return r;
    }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, method.c_str(), full_path.c_str(), nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            api.https ? WINHTTP_FLAG_SECURE : 0);
    if (!hRequest) {
        DWORD e = GetLastError();
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        r.error = winhttp_error_text("WinHttpOpenRequest", e);
        return r;
    }

    DWORD redir = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir));

    std::wstring wh = to_wide(headers);
    LPCWSTR hdr_ptr = wh.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : wh.c_str();
    DWORD hdr_len = wh.empty() ? 0 : (DWORD)-1;

    BOOL sent = WinHttpSendRequest(hRequest, hdr_ptr, hdr_len,
                                   body_len ? const_cast<void*>(body) : WINHTTP_NO_REQUEST_DATA,
                                   (DWORD)body_len, (DWORD)body_len, 0);
    if (!sent) {
        DWORD e = GetLastError();
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        r.error = winhttp_error_text("WinHttpSendRequest", e);
        return r;
    }
    if (!WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD e = GetLastError();
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        r.error = winhttp_error_text("WinHttpReceiveResponse", e);
        return r;
    }

    DWORD status = 0, slen = sizeof(status);
    if (!WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &slen, WINHTTP_NO_HEADER_INDEX)) {
        DWORD e = GetLastError();
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        r.error = winhttp_error_text("WinHttpQueryHeaders", e);
        return r;
    }
    r.status = status;

    bool read_ok = true;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail)) {
            read_ok = false;
            r.error = winhttp_error_text("WinHttpQueryDataAvailable", GetLastError());
            break;
        }
        if (avail == 0) break;
        if (r.body.size() + (size_t)avail > max_resp) {
            read_ok = false;
            r.error = "response too large";
            break;
        }
        DWORD want = std::min<DWORD>(avail, 1u << 20);
        size_t old = r.body.size();
        r.body.resize(old + want);
        DWORD got = 0;
        if (!WinHttpReadData(hRequest, &r.body[old], want, &got) || got == 0) {
            read_ok = false;
            r.error = winhttp_error_text("WinHttpReadData", GetLastError());
            break;
        }
        r.body.resize(old + got);
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    r.ok = read_ok;
    if (!read_ok) r.body.clear();
    return r;
}

static std::string auth_headers(const std::string& token, const std::string& hwid, bool accept_json) {
    std::string h = "Authorization: Bearer " + token + "\r\nX-Void-Hwid: " + hwid + "\r\n";
    h += accept_json ? "Accept: application/json\r\n" : "Accept: */*\r\n";
    return h;
}
