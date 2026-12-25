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
#include <windowsx.h>
#include <cmath>
#include "void_logo.h"
#pragma comment(lib, "msimg32.lib")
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
//  Borderless glossy-black dialog, painted per pixel (anti-aliased shapes and
//  soft specular reflections) with the embedded Void mark.

static const wchar_t* const kActClass = L"VoidStageActivation";
static const wchar_t* const kBtnClass = L"VoidStageButton";
static const UINT WM_APP_ACT_DONE = WM_APP + 101;
static const wchar_t* const kDiscordUrl = L"https://discord.gg/5AYV9Pvxjc";

enum {
    IDC_ACT_EDIT = 2001,
    IDC_ACT_OK = 2002,
    IDC_ACT_CANCEL = 2003,
};

enum { BTN_KIND_PRIMARY = 1, BTN_KIND_SECONDARY = 2 };
enum { HIT_NONE = 0, HIT_CLOSE, HIT_STATUS_LINK };

// Logical layout (96-dpi units, scaled at runtime).
static const int kActW = 800;
static const int kActH = 480;
static const int kActMargin = 44;
static const int kBtnPad = 6; // transparent focus-ring margin around the visual button
static const int kBtnY = 404;
static const int kBtnH = 36;
static const int kBtnOkW = 116;
static const int kBtnCancelW = 88;
static const int kBtnGap = 12;
static const int kFieldY = 226;
static const int kFieldW = 400;
static const int kFieldH = 40;
static const int kStatusY = 278;

static const COLORREF kTextCol      = RGB(244, 244, 248);
static const COLORREF kTextDim      = RGB(158, 158, 172);
static const COLORREF kTextLabel    = RGB(128, 128, 144);
static const COLORREF kFieldBg      = RGB(11, 11, 14);
static const COLORREF kFieldText    = RGB(238, 238, 244);
static const COLORREF kFieldLineTop = RGB(60, 60, 72);
static const COLORREF kFieldLineBot = RGB(34, 34, 42);
static const COLORREF kFieldFocus   = RGB(232, 232, 240);
static const COLORREF kErrCol       = RGB(255, 98, 104);
static const COLORREF kLinkCol      = RGB(196, 196, 210);
static const COLORREF kPlaceholder  = RGB(74, 74, 88);

struct ActivationJob {
    ApiUrl api;
    std::string hwid;
    std::wstring license;
    ActivationResult result;
    HWND hwnd = nullptr;
};

struct BtnData {
    int kind = BTN_KIND_SECONDARY;
    int dpi = 96;
    HFONT font = nullptr;
    bool hover = false;
    bool pressed = false;
    bool focused = false;
};

struct ActivationStatus {
    std::wstring title;
    std::wstring detail;
    bool error = false;
    bool link = false;
};

struct ActivationUi {
    HWND hwnd = nullptr;
    HWND hEdit = nullptr;
    HWND hOk = nullptr;
    HWND hCancel = nullptr;
    int dpi = 96;
    HFONT hLabel = nullptr;
    HFONT hEditFont = nullptr;
    HFONT hBtn = nullptr;
    HFONT hStatus = nullptr;
    HFONT hStatusText = nullptr;
    HBRUSH hFieldBrush = nullptr;
    HICON hIconBig = nullptr;
    HICON hIconSmall = nullptr;
    WNDPROC edit_orig = nullptr;
    const ApiUrl* api = nullptr;
    const std::string* hwid = nullptr;
    std::wstring status_title;
    std::wstring status_detail;
    RECT close_rc{};
    RECT status_link_rc{};
    int field_x = 0, field_y = 0, field_w = 0, field_h = 0;
    int hover_hit = HIT_NONE;
    int pressed_hit = HIT_NONE;
    bool busy = false;
    bool activated = false;
    bool cancelled = false;
    bool status_error = false;
    bool status_link = false;
    bool window_destroyed = false;
    bool edit_focused = false;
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

static ActivationStatus format_activation_error(const ActivationResult& ar) {
    ActivationStatus st;
    st.error = true;
    if (ar.stage == "input") {
        st.title = L"License key required";
        st.detail = L"Enter your key to continue.";
        return st;
    }
    if (ar.stage == "save") {
        if (ar.error == "usb") {
            st.title = L"USB not found";
            st.detail = L"Reconnect the Void USB and try again.";
        } else {
            st.title = L"Couldn't save activation";
            st.detail = L"Check that the Void USB is writable and try again.";
        }
        return st;
    }
    if (ar.network) {
        st.title = L"Connection error";
        st.detail = L"Check your connection and try again.";
        return st;
    }
    std::string e = to_lower_ascii(ar.error);
    if (e.find("invalid license") != std::string::npos ||
        e.find("license key") != std::string::npos ||
        e.find("license_key") != std::string::npos) {
        st.title = L"Wrong key";
        st.detail = L"Contact on Discord";
        st.link = true;
        return st;
    }
    if (e.find("hwid mismatch") != std::string::npos) {
        st.title = L"Key already in use";
        st.detail = L"Contact on Discord";
        st.link = true;
        return st;
    }
    if (e.find("expired") != std::string::npos) {
        st.title = L"License expired";
        st.detail = L"Contact on Discord";
        st.link = true;
        return st;
    }
    if (e.find("no active license") != std::string::npos) {
        st.title = L"No active license";
        st.detail = L"Contact on Discord";
        st.link = true;
        return st;
    }
    if (e.find("account") != std::string::npos) {
        st.title = L"Account unavailable";
        st.detail = L"Contact on Discord";
        st.link = true;
        return st;
    }
    st.title = L"Activation failed";
    st.detail = L"Contact on Discord";
    st.link = true;
    return st;
}

static HFONT make_px_font(int px, LONG weight) {
    if (px < 1) px = 1;
    return CreateFontW(-px, 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                       OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                       DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
}

// ── Anti-aliased canvas helpers (32-bpp DIB, row-major, BGRA) ───────────────

static inline float clamp01f(float v) { return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v); }

static inline void blend_px(uint8_t* p, float r, float g, float b, float a) {
    if (a <= 0.0f) return;
    if (a > 1.0f) a = 1.0f;
    p[0] = (uint8_t)((float)p[0] + (b - (float)p[0]) * a + 0.5f);
    p[1] = (uint8_t)((float)p[1] + (g - (float)p[1]) * a + 0.5f);
    p[2] = (uint8_t)((float)p[2] + (r - (float)p[2]) * a + 0.5f);
    p[3] = 0;
}

static inline float sdf_rr(float px, float py, float x, float y, float w, float h, float r) {
    float hx = w * 0.5f, hy = h * 0.5f;
    if (r > hx) r = hx;
    if (r > hy) r = hy;
    if (r < 0.0f) r = 0.0f;
    float qx = fabsf(px - (x + hx)) - (hx - r);
    float qy = fabsf(py - (y + hy)) - (hy - r);
    float ax = qx > 0.0f ? qx : 0.0f;
    float ay = qy > 0.0f ? qy : 0.0f;
    float m = qx > qy ? qx : qy;
    if (m > 0.0f) m = 0.0f;
    return sqrtf(ax * ax + ay * ay) + m - r;
}

// Filled rounded rectangle with a vertical gradient and alpha, 1-px box AA.
static void fill_rr_aa(uint8_t* px, int W, int H, float x, float y, float w, float h, float r,
                       COLORREF cTop, COLORREF cBot, float alpha) {
    if (w <= 0.0f || h <= 0.0f || alpha <= 0.0f) return;
    float ht = 0.5f + 1.0f;
    int x0 = (int)floorf(x - ht), y0 = (int)floorf(y - ht);
    int x1 = (int)ceilf(x + w + ht) + 1, y1 = (int)ceilf(y + h + ht) + 1;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > W) x1 = W;
    if (y1 > H) y1 = H;
    float tr = (float)GetRValue(cTop), tg = (float)GetGValue(cTop), tb = (float)GetBValue(cTop);
    float br = (float)GetRValue(cBot), bg = (float)GetGValue(cBot), bb = (float)GetBValue(cBot);
    for (int iy = y0; iy < y1; iy++) {
        float fy = (float)iy + 0.5f;
        float t = clamp01f((fy - y) / h);
        float cr = tr + (br - tr) * t, cg = tg + (bg - tg) * t, cb = tb + (bb - tb) * t;
        uint8_t* row = px + (size_t)iy * W * 4;
        for (int ix = x0; ix < x1; ix++) {
            float cov = clamp01f(0.5f - sdf_rr((float)ix + 0.5f, fy, x, y, w, h, r));
            if (cov > 0.0f) blend_px(row + (size_t)ix * 4, cr, cg, cb, cov * alpha);
        }
    }
}

// Rounded-rectangle outline centered on the given rect, 1-px AA.
static void stroke_rr_aa(uint8_t* px, int W, int H, float x, float y, float w, float h, float r,
                         float thick, COLORREF cTop, COLORREF cBot, float aTop, float aBot) {
    if (thick <= 0.0f || w <= 0.0f || h <= 0.0f) return;
    float ht = thick * 0.5f;
    int x0 = (int)floorf(x - ht - 0.5f) - 1, y0 = (int)floorf(y - ht - 0.5f) - 1;
    int x1 = (int)ceilf(x + w + ht + 0.5f) + 1, y1 = (int)ceilf(y + h + ht + 0.5f) + 1;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > W) x1 = W;
    if (y1 > H) y1 = H;
    float tr = (float)GetRValue(cTop), tg = (float)GetGValue(cTop), tb = (float)GetBValue(cTop);
    float br = (float)GetRValue(cBot), bg = (float)GetGValue(cBot), bb = (float)GetBValue(cBot);
    for (int iy = y0; iy < y1; iy++) {
        float fy = (float)iy + 0.5f;
        float t = clamp01f((fy - y) / h);
        float cr = tr + (br - tr) * t, cg = tg + (bg - tg) * t, cb = tb + (bb - tb) * t;
        float aa = aTop + (aBot - aTop) * t;
        if (aa <= 0.0f) continue;
        uint8_t* row = px + (size_t)iy * W * 4;
        for (int ix = x0; ix < x1; ix++) {
            float d = sdf_rr((float)ix + 0.5f, fy, x, y, w, h, r);
            float cov = clamp01f(0.5f - (fabsf(d) - ht));
            if (cov > 0.0f) blend_px(row + (size_t)ix * 4, cr, cg, cb, cov * aa);
        }
    }
}

// Soft outer halo around a rounded rectangle (quadratic falloff).
static void glow_rr_aa(uint8_t* px, int W, int H, float x, float y, float w, float h, float r,
                       float spread, COLORREF c, float maxAlpha) {
    if (spread <= 0.0f || maxAlpha <= 0.0f) return;
    int x0 = (int)floorf(x - spread - 1.0f), y0 = (int)floorf(y - spread - 1.0f);
    int x1 = (int)ceilf(x + w + spread + 1.0f), y1 = (int)ceilf(y + h + spread + 1.0f);
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > W) x1 = W;
    if (y1 > H) y1 = H;
    float cr = (float)GetRValue(c), cg = (float)GetGValue(c), cb = (float)GetBValue(c);
    for (int iy = y0; iy < y1; iy++) {
        float fy = (float)iy + 0.5f;
        uint8_t* row = px + (size_t)iy * W * 4;
        for (int ix = x0; ix < x1; ix++) {
            float d = sdf_rr((float)ix + 0.5f, fy, x, y, w, h, r);
            if (d >= spread) continue;
            float t = clamp01f(1.0f - d / spread);
            t *= t;
            blend_px(row + (size_t)ix * 4, cr, cg, cb, t * maxAlpha);
        }
    }
}

static void fill_circle_aa(uint8_t* px, int W, int H, float cx, float cy, float rad,
                           COLORREF cTop, COLORREF cBot, float alpha) {
    if (rad <= 0.0f || alpha <= 0.0f) return;
    int x0 = (int)floorf(cx - rad) - 1, y0 = (int)floorf(cy - rad) - 1;
    int x1 = (int)ceilf(cx + rad) + 1, y1 = (int)ceilf(cy + rad) + 1;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > W) x1 = W;
    if (y1 > H) y1 = H;
    float tr = (float)GetRValue(cTop), tg = (float)GetGValue(cTop), tb = (float)GetBValue(cTop);
    float br = (float)GetRValue(cBot), bg = (float)GetGValue(cBot), bb = (float)GetBValue(cBot);
    for (int iy = y0; iy < y1; iy++) {
        float fy = (float)iy + 0.5f;
        float t = clamp01f((fy - (cy - rad)) / (2.0f * rad));
        float cr = tr + (br - tr) * t, cg = tg + (bg - tg) * t, cb = tb + (bb - tb) * t;
        uint8_t* row = px + (size_t)iy * W * 4;
        for (int ix = x0; ix < x1; ix++) {
            float dx = (float)ix + 0.5f - cx, dy = fy - cy;
            float d = sqrtf(dx * dx + dy * dy) - rad;
            float cov = clamp01f(0.5f - d);
            if (cov > 0.0f) blend_px(row + (size_t)ix * 4, cr, cg, cb, cov * alpha);
        }
    }
}

// Capsule line with 1-px AA.
static void line_aa(uint8_t* px, int W, int H, float x0, float y0, float x1, float y1,
                    float thick, COLORREF c, float alpha) {
    float dx = x1 - x0, dy = y1 - y0;
    float len2 = dx * dx + dy * dy;
    if (len2 < 1e-4f) return;
    float ht = thick * 0.5f;
    int bx0 = (int)floorf(fminf(x0, x1) - ht - 0.5f) - 1, by0 = (int)floorf(fminf(y0, y1) - ht - 0.5f) - 1;
    int bx1 = (int)ceilf(fmaxf(x0, x1) + ht + 0.5f) + 1, by1 = (int)ceilf(fmaxf(y0, y1) + ht + 0.5f) + 1;
    if (bx0 < 0) bx0 = 0;
    if (by0 < 0) by0 = 0;
    if (bx1 > W) bx1 = W;
    if (by1 > H) by1 = H;
    float cr = (float)GetRValue(c), cg = (float)GetGValue(c), cb = (float)GetBValue(c);
    for (int iy = by0; iy < by1; iy++) {
        float fy = (float)iy + 0.5f;
        uint8_t* row = px + (size_t)iy * W * 4;
        for (int ix = bx0; ix < bx1; ix++) {
            float fx = (float)ix + 0.5f;
            float t = ((fx - x0) * dx + (fy - y0) * dy) / len2;
            if (t < 0.0f) t = 0.0f;
            else if (t > 1.0f) t = 1.0f;
            float qx = x0 + dx * t - fx, qy = y0 + dy * t - fy;
            float d = sqrtf(qx * qx + qy * qy) - ht;
            float cov = clamp01f(0.5f - d);
            if (cov > 0.0f) blend_px(row + (size_t)ix * 4, cr, cg, cb, cov * alpha);
        }
    }
}

// 1-px horizontal hairline with alpha ramping from a0 (left) to a1 (right).
static void hline_grad_aa(uint8_t* px, int W, int H, float x0, float x1, float y,
                          float r, float g, float b, float a0, float a1) {
    if (x1 <= x0) return;
    int bx0 = (int)floorf(x0), bx1 = (int)ceilf(x1);
    int iy = (int)floorf(y);
    if (bx0 < 0) bx0 = 0;
    if (bx1 > W) bx1 = W;
    if (iy < 0 || iy >= H) return;
    uint8_t* row = px + (size_t)iy * W * 4;
    for (int ix = bx0; ix < bx1; ix++) {
        float fx = (float)ix + 0.5f;
        float t = clamp01f((fx - x0) / (x1 - x0));
        float a = a0 + (a1 - a0) * t;
        float cov = clamp01f(0.5f - fabsf((float)iy + 0.5f - (y + 0.5f))); // 1-px crisp row
        if (cov <= 0.0f) continue;
        float edge = clamp01f(0.5f - fmaxf(x0 - fx, fx - x1)); // fade the caps
        blend_px(row + (size_t)ix * 4, r, g, b, a * edge);
    }
}

// Lacquered black background: deep base gradient, overhead light pool, two
// diagonal gloss streaks and a soft vignette. Deterministic per pixel so child
// controls can repaint the exact same colours under their rounded corners.
static void bg_pixel(int x, int y, int W, int H, float& outR, float& outG, float& outB) {
    float fx = (float)x + 0.5f, fy = (float)y + 0.5f;
    float u = W > 1 ? fx / (float)W : 0.0f;
    float v = H > 1 ? fy / (float)H : 0.0f;

    // base: warm-black top fading into deep black
    float tv = v * v * (3.0f - 2.0f * v);
    float r = 12.0f + (4.0f - 12.0f) * tv;
    float g = 12.0f + (4.0f - 12.0f) * tv;
    float b = 16.0f + (6.0f - 16.0f) * tv;

    // soft overhead light pool (top-left)
    {
        float dx = (fx - W * 0.30f) / (W * 0.62f);
        float dy = (fy + H * 0.18f) / (H * 0.72f);
        float q = dx * dx + dy * dy;
        if (q < 1.0f) {
            float wgt = 1.0f - q;
            wgt = wgt * wgt * (3.0f - 2.0f * wgt);
            float add = wgt * 28.0f;
            r += add * 0.93f;
            g += add * 0.96f;
            b += add * 1.09f;
        }
    }
    // diagonal lacquer streaks (thin sweep + broad soft sheen)
    {
        float s = fx * 0.40f + fy;
        float fade = 1.0f - v;
        if (fade < 0.0f) fade = 0.0f;
        fade *= fade;
        float d1 = (s - W * 0.34f) / 88.0f;
        float d2 = (s - W * 0.34f - 150.0f) / 20.0f;
        float band = expf(-d1 * d1) * 8.5f + expf(-d2 * d2) * 5.0f;
        float add = band * fade;
        r += add * 0.91f;
        g += add * 0.95f;
        b += add * 1.11f;
    }
    // gentle vignette toward the edges
    {
        float nx = u * 2.0f - 1.0f, ny = v * 2.0f - 1.0f;
        float vig = 1.0f - 0.15f * (nx * nx * 0.55f + ny * ny * 0.35f);
        r *= vig;
        g *= vig;
        b *= vig;
    }
    // soft inward falloff at the window edges: blends the silhouette without
    // any hard rim line or dither grain along the sides
    {
        float ex = fx < (float)W - fx ? fx : (float)W - fx;
        float ey = fy < (float)H - fy ? fy : (float)H - fy;
        float e = ex < ey ? ex : ey;
        float edge = clamp01f(e / 22.0f);
        float f = 0.78f + 0.22f * (edge * edge * (3.0f - 2.0f * edge));
        r *= f;
        g *= f;
        b *= f;
    }
    outR = r;
    outG = g;
    outB = b;
}

static inline void bg_pixel_u8(int x, int y, int W, int H, uint8_t& r, uint8_t& g, uint8_t& b) {
    float fr, fg, fb;
    bg_pixel(x, y, W, H, fr, fg, fb);
    if (fr < 0.0f) fr = 0.0f;
    if (fr > 255.0f) fr = 255.0f;
    if (fg < 0.0f) fg = 0.0f;
    if (fg > 255.0f) fg = 255.0f;
    if (fb < 0.0f) fb = 0.0f;
    if (fb > 255.0f) fb = 255.0f;
    r = (uint8_t)(fr + 0.5f);
    g = (uint8_t)(fg + 0.5f);
    b = (uint8_t)(fb + 0.5f);
}

static void paint_gloss_bg(uint8_t* px, int W, int H) {
    for (int y = 0; y < H; y++) {
        uint8_t* row = px + (size_t)y * W * 4;
        for (int x = 0; x < W; x++) {
            uint8_t r8, g8, b8;
            bg_pixel_u8(x, y, W, H, r8, g8, b8);
            row[(size_t)x * 4 + 0] = b8;
            row[(size_t)x * 4 + 1] = g8;
            row[(size_t)x * 4 + 2] = r8;
            row[(size_t)x * 4 + 3] = 0;
        }
    }
}

// ── Text helpers ────────────────────────────────────────────────────────────

static void draw_text_line(HDC dc, HFONT font, COLORREF color, int x, int y, const wchar_t* text) {
    HGDIOBJ of = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    TextOutW(dc, x, y, text, (int)wcslen(text));
    SelectObject(dc, of);
}

static int draw_tracked_text(HDC dc, HFONT font, COLORREF color, int x, int y, const wchar_t* text, float extra) {
    HGDIOBJ of = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    float cx = (float)x;
    for (const wchar_t* p = text; *p; p++) {
        TextOutW(dc, (int)floorf(cx + 0.5f), y, p, 1);
        SIZE sz{};
        GetTextExtentPoint32W(dc, p, 1, &sz);
        cx += (float)sz.cx + extra;
    }
    SelectObject(dc, of);
    return (int)floorf(cx - (float)x + 0.5f);
}

static void measure_text(HDC dc, HFONT font, const wchar_t* text, SIZE* sz) {
    sz->cx = 0;
    sz->cy = 0;
    if (!text || !*text) return;
    HGDIOBJ of = SelectObject(dc, font);
    GetTextExtentPoint32W(dc, text, (int)wcslen(text), sz);
    SelectObject(dc, of);
}

// White-on-transparent brand mark: area-averaged from the embedded coverage map
// so it stays crisp at any DPI, then alpha-blended through a 32-bpp DIB.
static void draw_logo_alpha(HDC dc, int x, int y, int dw, int dh) {
    if (dw <= 0 || dh <= 0) return;
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = dw;
    bi.bmiHeader.biHeight = -dh;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bmp || !bits) {
        if (bmp) DeleteObject(bmp);
        return;
    }
    uint8_t* dst = (uint8_t*)bits;
    for (int py = 0; py < dh; py++) {
        int sy0 = (int)((int64_t)py * kVoidLogoH / dh);
        int sy1 = (int)((int64_t)(py + 1) * kVoidLogoH / dh);
        if (sy1 <= sy0) sy1 = sy0 + 1;
        if (sy1 > kVoidLogoH) sy1 = kVoidLogoH;
        if (sy0 >= kVoidLogoH) sy0 = kVoidLogoH - 1;
        for (int px = 0; px < dw; px++) {
            int sx0 = (int)((int64_t)px * kVoidLogoW / dw);
            int sx1 = (int)((int64_t)(px + 1) * kVoidLogoW / dw);
            if (sx1 <= sx0) sx1 = sx0 + 1;
            if (sx1 > kVoidLogoW) sx1 = kVoidLogoW;
            if (sx0 >= kVoidLogoW) sx0 = kVoidLogoW - 1;
            uint32_t sum = 0, cnt = 0;
            for (int yy = sy0; yy < sy1; yy++) {
                const uint8_t* row = kVoidLogoAlpha + (size_t)yy * kVoidLogoW;
                for (int xx = sx0; xx < sx1; xx++) { sum += row[xx]; cnt++; }
            }
            uint32_t a = cnt ? (sum + cnt / 2) / cnt : 0;
            uint8_t* p = dst + ((size_t)py * dw + px) * 4;
            p[0] = (uint8_t)a;
            p[1] = (uint8_t)a;
            p[2] = (uint8_t)a;
            p[3] = (uint8_t)a;
        }
    }
    HDC mem = CreateCompatibleDC(dc);
    if (mem) {
        HGDIOBJ old = SelectObject(mem, bmp);
        BLENDFUNCTION bf{ AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
        AlphaBlend(dc, x, y, dw, dh, mem, 0, 0, dw, dh, bf);
        SelectObject(mem, old);
        DeleteDC(mem);
    }
    DeleteObject(bmp);
}

static bool rounded_rect_inside(float px, float py, float w, float h, float r) {
    float cx = w * 0.5f, cy = h * 0.5f;
    float qx = fabsf(px - cx) - (cx - r);
    float qy = fabsf(py - cy) - (cy - r);
    float ax = qx > 0 ? qx : 0, ay = qy > 0 ? qy : 0;
    float outside = sqrtf(ax * ax + ay * ay);
    float inside = qx > qy ? qx : qy;
    if (inside > 0) inside = 0;
    return outside + inside - r <= 0;
}

// App icon: rounded black tile with the white brand mark (visible on light and
// dark taskbars alike).
static HICON make_logo_icon(int size) {
    if (size < 8) return nullptr;
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = size;
    bi.bmiHeader.biHeight = -size;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HDC sdc = GetDC(nullptr);
    if (!sdc) return nullptr;
    HBITMAP color = CreateDIBSection(sdc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, sdc);
    if (!color || !bits) {
        if (color) DeleteObject(color);
        return nullptr;
    }
    uint8_t* dst = (uint8_t*)bits;
    float rad = size * 0.22f;
    float m = size * 0.18f;
    float lw = size - 2 * m;
    float lh = lw * (float)kVoidLogoH / (float)kVoidLogoW;
    if (lh > size - 2 * m) { lh = size - 2 * m; lw = lh * (float)kVoidLogoW / (float)kVoidLogoH; }
    float lx = (size - lw) * 0.5f, ly = (size - lh) * 0.5f;
    for (int y = 0; y < size; y++) {
        for (int x = 0; x < size; x++) {
            int cov = 0;
            for (int sy = 0; sy < 4; sy++) {
                for (int sx = 0; sx < 4; sx++) {
                    float fx = x + (sx + 0.5f) / 4.0f, fy = y + (sy + 0.5f) / 4.0f;
                    if (rounded_rect_inside(fx, fy, (float)size, (float)size, rad)) cov++;
                }
            }
            float covf = cov / 16.0f;
            float u0 = (x - lx) / lw * kVoidLogoW, u1 = (x + 1 - lx) / lw * kVoidLogoW;
            float v0 = (y - ly) / lh * kVoidLogoH, v1 = (y + 1 - ly) / lh * kVoidLogoH;
            int ix0 = (int)floorf(u0), ix1 = (int)ceilf(u1);
            int iy0 = (int)floorf(v0), iy1 = (int)ceilf(v1);
            float asum = 0;
            int an = 0;
            for (int yy = iy0; yy < iy1; yy++) {
                if (yy < 0 || yy >= kVoidLogoH) continue;
                for (int xx = ix0; xx < ix1; xx++) {
                    if (xx < 0 || xx >= kVoidLogoW) continue;
                    asum += kVoidLogoAlpha[(size_t)yy * kVoidLogoW + xx];
                    an++;
                }
            }
            float la = an ? (asum / an) / 255.0f : 0.0f;
            float r = 10.0f * (1.0f - la) + 255.0f * la;
            float g = 10.0f * (1.0f - la) + 255.0f * la;
            float b = 12.0f * (1.0f - la) + 255.0f * la;
            uint8_t* p = dst + ((size_t)y * size + x) * 4;
            p[0] = (uint8_t)(b * covf + 0.5f);
            p[1] = (uint8_t)(g * covf + 0.5f);
            p[2] = (uint8_t)(r * covf + 0.5f);
            p[3] = (uint8_t)(255.0f * covf + 0.5f);
        }
    }
    int mask_stride = ((size + 15) / 16) * 2;
    std::vector<uint8_t> zeros((size_t)mask_stride * size, 0);
    HBITMAP mask = CreateBitmap(size, size, 1, 1, zeros.data());
    ICONINFO ii{};
    ii.fIcon = TRUE;
    ii.hbmColor = color;
    ii.hbmMask = mask;
    HICON icon = CreateIconIndirect(&ii);
    DeleteObject(color);
    if (mask) DeleteObject(mask);
    return icon;
}

// ── Custom-drawn rounded button ─────────────────────────────────────────────

static int btn_pad(const BtnData* bd) { return MulDiv(kBtnPad, bd ? bd->dpi : 96, 96); }

static RECT btn_visual_rect(HWND hwnd, const BtnData* bd) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int p = btn_pad(bd);
    RECT vr{ p, p, rc.right - p, rc.bottom - p };
    return vr;
}

static void paint_button(HWND hwnd, const BtnData* bd) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int W = rc.right, H = rc.bottom;
    if (W <= 0 || H <= 0) { EndPaint(hwnd, &ps); return; }
    int dpi = bd ? bd->dpi : 96;
    float scale = (float)dpi / 96.0f;
    int p = btn_pad(bd);

    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = W;
    bi.bmiHeader.biHeight = -H;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = mem ? CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0) : nullptr;
    if (!mem || !bmp || !bits) {
        HBRUSH b = CreateSolidBrush(RGB(6, 6, 8));
        FillRect(dc, &rc, b);
        DeleteObject(b);
        if (bmp) DeleteObject(bmp);
        if (mem) DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return;
    }
    HGDIOBJ oldbmp = SelectObject(mem, bmp);
    uint8_t* px = (uint8_t*)bits;

    // Corners show the parent's glossy background, so reproduce it per pixel.
    int off_x = 0, off_y = 0, parent_w = 1, parent_h = 1;
    HWND parent = GetParent(hwnd);
    if (parent) {
        RECT prc{};
        GetClientRect(parent, &prc);
        parent_w = prc.right > 0 ? prc.right : 1;
        parent_h = prc.bottom > 0 ? prc.bottom : 1;
        POINT org{ 0, 0 };
        MapWindowPoints(hwnd, parent, &org, 1);
        off_x = org.x;
        off_y = org.y;
    }
    for (int y = 0; y < H; y++) {
        uint8_t* row = px + (size_t)y * W * 4;
        for (int x = 0; x < W; x++) {
            uint8_t r8, g8, b8;
            bg_pixel_u8(off_x + x, off_y + y, parent_w, parent_h, r8, g8, b8);
            row[(size_t)x * 4 + 0] = b8;
            row[(size_t)x * 4 + 1] = g8;
            row[(size_t)x * 4 + 2] = r8;
            row[(size_t)x * 4 + 3] = 0;
        }
    }

    float vx = (float)p, vy = (float)p, vw = (float)(W - 2 * p), vh = (float)(H - 2 * p);
    float radius = 9.0f * scale;
    bool enabled = IsWindowEnabled(hwnd) != FALSE;
    bool primary = bd && bd->kind == BTN_KIND_PRIMARY;
    bool hover = bd && bd->hover && enabled;
    bool pressed = bd && bd->pressed && enabled;
    COLORREF fg;
    if (primary) {
        if (!enabled) {
            fill_rr_aa(px, W, H, vx, vy, vw, vh, radius, RGB(28, 28, 34), RGB(21, 21, 27), 1.0f);
            stroke_rr_aa(px, W, H, vx + 0.5f, vy + 0.5f, vw - 1.0f, vh - 1.0f, radius - 0.5f, 1.0f,
                         RGB(54, 54, 64), RGB(34, 34, 42), 0.85f, 0.85f);
            fg = RGB(94, 94, 108);
        } else {
            COLORREF ct, cb;
            if (pressed) { ct = RGB(206, 206, 216); cb = RGB(186, 186, 198); }
            else if (hover) { ct = RGB(255, 255, 255); cb = RGB(234, 234, 241); }
            else { ct = RGB(248, 248, 251); cb = RGB(214, 214, 223); }
            fill_rr_aa(px, W, H, vx, vy, vw, vh, radius, ct, cb, 1.0f);
            stroke_rr_aa(px, W, H, vx + 0.5f, vy + 0.5f, vw - 1.0f, vh - 1.0f, radius - 0.5f, 1.0f,
                         RGB(255, 255, 255), RGB(160, 160, 172), pressed ? 0.25f : 0.55f,
                         pressed ? 0.20f : 0.35f);
            fg = RGB(9, 9, 12);
        }
    } else {
        if (enabled && (hover || pressed)) {
            fill_rr_aa(px, W, H, vx, vy, vw, vh, radius, RGB(255, 255, 255), RGB(255, 255, 255),
                       pressed ? 0.09f : 0.055f);
        }
        fg = !enabled ? RGB(72, 72, 86)
                      : (pressed ? RGB(238, 238, 244) : (hover ? RGB(248, 248, 252) : RGB(182, 182, 196)));
    }
    if (enabled && bd && bd->focused) {
        float g = 4.0f * scale;
        stroke_rr_aa(px, W, H, vx - g, vy - g, vw + 2.0f * g, vh + 2.0f * g, radius + g, 1.0f * scale,
                     RGB(255, 255, 255), RGB(255, 255, 255), 0.50f, 0.50f);
    }

    wchar_t label[64]{};
    GetWindowTextW(hwnd, label, 64);
    HFONT font = (bd && bd->font) ? bd->font : (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    HGDIOBJ of = SelectObject(mem, font);
    SetBkMode(mem, TRANSPARENT);
    SetTextColor(mem, fg);
    RECT tr{ p, p, W - p, H - p };
    DrawTextW(mem, label, -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(mem, of);

    BitBlt(dc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
    SelectObject(mem, oldbmp);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

static LRESULT CALLBACK btn_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    BtnData* bd = (BtnData*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    switch (msg) {
    case WM_NCCREATE: {
        bd = new (std::nothrow) BtnData();
        if (!bd) return FALSE;
        bd->kind = (int)(INT_PTR)((CREATESTRUCTW*)lp)->lpCreateParams;
        UINT dpi = GetDpiForWindow(hwnd);
        bd->dpi = dpi >= 96 ? (int)dpi : 96;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)bd);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    case WM_NCDESTROY:
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete bd;
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_GETDLGCODE:
        return DLGC_BUTTON | DLGC_WANTCHARS;
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT && IsWindowEnabled(hwnd)) {
            SetCursor(LoadCursorW(nullptr, IDC_HAND));
            return TRUE;
        }
        break;
    case WM_SETFONT:
        if (bd) bd->font = (HFONT)wp;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_SETTEXT: {
        LRESULT r = DefWindowProcW(hwnd, msg, wp, lp);
        InvalidateRect(hwnd, nullptr, FALSE);
        return r;
    }
    case WM_ENABLE:
        if (bd) { bd->hover = false; bd->pressed = false; }
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_SETFOCUS:
        if (bd) { bd->focused = true; InvalidateRect(hwnd, nullptr, FALSE); }
        return 0;
    case WM_KILLFOCUS:
        if (bd) { bd->focused = false; bd->pressed = false; InvalidateRect(hwnd, nullptr, FALSE); }
        return 0;
    case WM_MOUSEMOVE: {
        if (!bd || !IsWindowEnabled(hwnd)) break;
        POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        RECT vr = btn_visual_rect(hwnd, bd);
        bool over = PtInRect(&vr, pt) != 0;
        if (over != bd->hover) { bd->hover = over; InvalidateRect(hwnd, nullptr, FALSE); }
        if (over || bd->pressed) {
            TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
        }
        return 0;
    }
    case WM_MOUSELEAVE:
        if (bd && bd->hover) { bd->hover = false; InvalidateRect(hwnd, nullptr, FALSE); }
        return 0;
    case WM_LBUTTONDOWN: {
        if (!bd || !IsWindowEnabled(hwnd)) return 0;
        POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        RECT vr = btn_visual_rect(hwnd, bd);
        if (PtInRect(&vr, pt)) {
            bd->pressed = true;
            SetCapture(hwnd);
            SetFocus(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        if (!bd) return 0;
        bool was = bd->pressed;
        if (!was) return 0;
        bd->pressed = false;
        if (GetCapture() == hwnd) ReleaseCapture();
        InvalidateRect(hwnd, nullptr, FALSE);
        POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        RECT vr = btn_visual_rect(hwnd, bd);
        if (IsWindowEnabled(hwnd) && PtInRect(&vr, pt)) {
            SendMessageW(GetParent(hwnd), WM_COMMAND,
                         MAKEWPARAM(GetDlgCtrlID(hwnd), BN_CLICKED), (LPARAM)hwnd);
        }
        return 0;
    }
    case WM_CAPTURECHANGED:
        if (bd && bd->pressed) { bd->pressed = false; InvalidateRect(hwnd, nullptr, FALSE); }
        return 0;
    case WM_KEYDOWN:
        if (bd && IsWindowEnabled(hwnd) && wp == VK_SPACE) {
            if (!bd->pressed) { bd->pressed = true; InvalidateRect(hwnd, nullptr, FALSE); }
            return 0;
        }
        break;
    case WM_KEYUP:
        if (bd && wp == VK_SPACE) {
            if (bd->pressed) {
                bd->pressed = false;
                InvalidateRect(hwnd, nullptr, FALSE);
                if (IsWindowEnabled(hwnd)) {
                    SendMessageW(GetParent(hwnd), WM_COMMAND,
                                 MAKEWPARAM(GetDlgCtrlID(hwnd), BN_CLICKED), (LPARAM)hwnd);
                }
            }
            return 0;
        }
        break;
    case WM_PAINT:
        paint_button(hwnd, bd);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// ── License key field (borderless EDIT with placeholder) ────────────────────

static LRESULT CALLBACK act_edit_subproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    ActivationUi* ui = (ActivationUi*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    WNDPROC orig = ui ? ui->edit_orig : nullptr;
    if (msg == WM_NCDESTROY) {
        LRESULT r = orig ? CallWindowProcW(orig, hwnd, msg, wp, lp) : DefWindowProcW(hwnd, msg, wp, lp);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return r;
    }
    if (!orig) return DefWindowProcW(hwnd, msg, wp, lp);
    LRESULT r = CallWindowProcW(orig, hwnd, msg, wp, lp);
    if (msg == WM_PAINT && GetWindowTextLengthW(hwnd) == 0) {
        HDC dc = GetDC(hwnd);
        if (dc) {
            HFONT f = (HFONT)SendMessageW(hwnd, WM_GETFONT, 0, 0);
            HGDIOBJ of = f ? SelectObject(dc, f) : nullptr;
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, kPlaceholder);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            rc.left += 1;
            DrawTextW(dc, L"VOID-XXXX-XXXX-XXXX-XXXX", -1, &rc,
                      DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            if (of) SelectObject(dc, of);
            ReleaseDC(hwnd, dc);
        }
    }
    if (msg == WM_SETFOCUS || msg == WM_KILLFOCUS || msg == WM_ENABLE)
        InvalidateRect(hwnd, nullptr, TRUE);
    return r;
}

// ── Dialog state ────────────────────────────────────────────────────────────

static void ui_set_status(ActivationUi* ui, const ActivationStatus& st) {
    if (!ui) return;
    ui->status_error = st.error;
    ui->status_title = st.title;
    ui->status_detail = st.detail;
    ui->status_link = st.link && !st.detail.empty();
    SetRectEmpty(&ui->status_link_rc);
    ui->hover_hit = HIT_NONE;
    if (ui->status_link && ui->hwnd) {
        HDC dc = GetDC(ui->hwnd);
        if (dc) {
            auto S = [ui](int v) { return MulDiv(v, ui->dpi, 96); };
            SIZE ts{}, ds{};
            if (ui->hStatus) measure_text(dc, ui->hStatus, ui->status_title.c_str(), &ts);
            if (ui->hStatusText) measure_text(dc, ui->hStatusText, ui->status_detail.c_str(), &ds);
            int lx = S(kActMargin + 16) + ts.cx + S(10);
            ui->status_link_rc.left = lx - S(3);
            ui->status_link_rc.top = S(kStatusY - 4);
            ui->status_link_rc.right = lx + ds.cx + S(3);
            ui->status_link_rc.bottom = S(kStatusY + 20);
            ReleaseDC(ui->hwnd, dc);
        }
    }
    if (ui->hwnd) InvalidateRect(ui->hwnd, nullptr, FALSE);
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
        ActivationStatus st;
        st.error = true;
        st.title = L"License key required";
        st.detail = L"Enter your key to continue.";
        ui_set_status(ui, st);
        SetFocus(ui->hEdit);
        return;
    }

    ActivationJob* job = new (std::nothrow) ActivationJob();
    if (!job) {
        wipe_wstring(lic);
        ActivationStatus st;
        st.error = true;
        st.title = L"Out of memory";
        st.detail = L"Close and try again.";
        ui_set_status(ui, st);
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
        ActivationStatus st;
        st.error = true;
        st.title = L"Activation failed";
        st.detail = L"Try again.";
        ui_set_status(ui, st);
        return;
    }

    ui->busy = true;
    ui->hover_hit = HIT_NONE;
    ui->pressed_hit = HIT_NONE;
    SetWindowTextW(ui->hOk, L"Activating...");
    ActivationStatus st;
    st.error = false;
    st.title = L"Activating license...";
    ui_set_status(ui, st);
    EnableWindow(ui->hEdit, FALSE);
    EnableWindow(ui->hOk, FALSE);
    EnableWindow(ui->hCancel, FALSE);
    InvalidateRect(ui->hwnd, nullptr, FALSE);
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
    SetWindowTextW(ui->hOk, L"Activate");
    ui_set_status(ui, format_activation_error(ui->result));
    EnableWindow(ui->hEdit, TRUE);
    EnableWindow(ui->hCancel, TRUE);
    ui_update_ok(ui);
    InvalidateRect(ui->hwnd, nullptr, FALSE);
    SetFocus(ui->hEdit);
    SendMessageW(ui->hEdit, EM_SETSEL, 0, -1);
}

static int ui_hit_test(ActivationUi* ui, POINT pt) {
    if (!ui || ui->busy) return HIT_NONE;
    if (PtInRect(&ui->close_rc, pt)) return HIT_CLOSE;
    if (ui->status_link && !IsRectEmpty(&ui->status_link_rc) && PtInRect(&ui->status_link_rc, pt))
        return HIT_STATUS_LINK;
    return HIT_NONE;
}

// ── Main dialog painting ────────────────────────────────────────────────────

static void paint_activation(ActivationUi* ui) {
    HWND hwnd = ui->hwnd;
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int W = rc.right, H = rc.bottom;
    if (W <= 0 || H <= 0) { EndPaint(hwnd, &ps); return; }
    auto S = [ui](int v) { return MulDiv(v, ui->dpi, 96); };
    float scale = (float)ui->dpi / 96.0f;

    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = W;
    bi.bmiHeader.biHeight = -H;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = mem ? CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0) : nullptr;
    if (!mem || !bmp || !bits) {
        HBRUSH b = CreateSolidBrush(RGB(6, 6, 8));
        FillRect(dc, &rc, b);
        DeleteObject(b);
        if (bmp) DeleteObject(bmp);
        if (mem) DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return;
    }
    HGDIOBJ oldbmp = SelectObject(mem, bmp);
    uint8_t* px = (uint8_t*)bits;

    // Text measurements (needed before drawing the AA shapes)
    SIZE titleSz{}, detailSz{};
    if (!ui->status_title.empty() && ui->hStatus)
        measure_text(mem, ui->hStatus, ui->status_title.c_str(), &titleSz);
    if (!ui->status_detail.empty() && ui->hStatusText)
        measure_text(mem, ui->hStatusText, ui->status_detail.c_str(), &detailSz);

    // 1. Glossy black background (soft edge falloff, no rim stroke)
    paint_gloss_bg(px, W, H);

    // 2. Header hairline
    hline_grad_aa(px, W, H, (float)S(kActMargin), (float)(W - S(kActMargin)), (float)S(88),
                  255.0f, 255.0f, 255.0f, 0.085f, 0.0f);

    // 3. License key field
    int fx = ui->field_x, fy = ui->field_y, fw = ui->field_w, fh = ui->field_h;
    bool focus = ui->edit_focused && !ui->busy;
    float fr = 9.0f * scale;
    if (focus) glow_rr_aa(px, W, H, (float)fx, (float)fy, (float)fw, (float)fh, fr, 9.0f * scale,
                          RGB(214, 214, 232), 0.11f);
    fill_rr_aa(px, W, H, (float)fx, (float)fy, (float)fw, (float)fh, fr, kFieldBg, kFieldBg, 1.0f);
    stroke_rr_aa(px, W, H, (float)fx + 0.5f, (float)fy + 0.5f, (float)fw - 1.0f, (float)fh - 1.0f,
                 fr - 0.5f, focus ? 1.25f : 1.0f, focus ? kFieldFocus : kFieldLineTop,
                 focus ? kFieldFocus : kFieldLineBot, 0.95f, 0.95f);

    // 5. Close button hover disc + X
    {
        int ccx = (ui->close_rc.left + ui->close_rc.right) / 2;
        int ccy = (ui->close_rc.top + ui->close_rc.bottom) / 2;
        bool chov = (ui->hover_hit == HIT_CLOSE) && !ui->busy;
        if (chov) {
            float a = (ui->pressed_hit == HIT_CLOSE) ? 0.10f : 0.06f;
            fill_circle_aa(px, W, H, (float)ccx, (float)ccy, 15.0f * scale,
                           RGB(255, 255, 255), RGB(255, 255, 255), a);
        }
        COLORREF xc = ui->busy ? RGB(70, 70, 84) : (chov ? kTextCol : RGB(138, 138, 154));
        float dd = 4.5f * scale;
        line_aa(px, W, H, (float)ccx - dd, (float)ccy - dd, (float)ccx + dd, (float)ccy + dd,
                1.5f * scale, xc, 1.0f);
        line_aa(px, W, H, (float)ccx + dd, (float)ccy - dd, (float)ccx - dd, (float)ccy + dd,
                1.5f * scale, xc, 1.0f);
    }

    // 6. Status dot + link underline
    int rowY = S(kStatusY);
    int titleX = S(kActMargin + 16);
    int linkX = titleX + titleSz.cx + S(10);
    bool statusShown = !ui->status_title.empty();
    bool linkHov = ui->status_link && (ui->hover_hit == HIT_STATUS_LINK);
    if (statusShown && ui->status_error) {
        fill_circle_aa(px, W, H, (float)S(kActMargin + 6), (float)(rowY + S(8)), 2.5f * scale,
                       RGB(255, 118, 122), RGB(226, 66, 74), 1.0f);
        if (ui->status_link && linkHov && detailSz.cx > 0) {
            float uy = (float)(rowY + detailSz.cy) - 2.0f * scale;
            line_aa(px, W, H, (float)linkX, uy, (float)(linkX + detailSz.cx), uy, 1.0f * scale,
                    kTextCol, 0.95f);
        }
    }

    // ── GDI text / logo layer ───────────────────────────────────────────────
    draw_logo_alpha(mem, S(kActMargin), S(30), S(36), S(34));

    draw_tracked_text(mem, ui->hLabel, kTextLabel, S(kActMargin + 2), S(203), L"LICENSE KEY", 1.5f * scale);

    if (statusShown) {
        if (ui->status_error) {
            draw_text_line(mem, ui->hStatus, kErrCol, titleX, rowY, ui->status_title.c_str());
            if (!ui->status_detail.empty()) {
                COLORREF lc = ui->status_link ? (linkHov ? kTextCol : kLinkCol) : kTextDim;
                draw_text_line(mem, ui->hStatusText, lc, linkX, rowY, ui->status_detail.c_str());
            }
        } else {
            draw_text_line(mem, ui->hStatusText, kTextDim, S(kActMargin), rowY, ui->status_title.c_str());
        }
    }

    BitBlt(dc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
    SelectObject(mem, oldbmp);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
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
        auto S = [ui](int v) { return MulDiv(v, ui->dpi, 96); };
        int W = S(kActW);
        ui->field_x = S(kActMargin);
        ui->field_y = S(kFieldY);
        ui->field_w = S(kFieldW);
        ui->field_h = S(kFieldH);
        ui->close_rc.left = W - S(kActMargin + 30);
        ui->close_rc.top = S(31);
        ui->close_rc.right = W - S(kActMargin);
        ui->close_rc.bottom = S(61);

        int editH = S(20);
        int editX = ui->field_x + S(14);
        int editY = ui->field_y + (ui->field_h - editH) / 2;
        int editW = ui->field_w - S(28);
        ui->hEdit = CreateWindowExW(0, L"EDIT", L"",
                                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_LEFT | ES_AUTOHSCROLL,
                                    editX, editY, editW, editH, hwnd,
                                    (HMENU)(INT_PTR)IDC_ACT_EDIT, hi, nullptr);
        if (!ui->hEdit) return -1;
        SendMessageW(ui->hEdit, WM_SETFONT, (WPARAM)ui->hEditFont, FALSE);
        SendMessageW(ui->hEdit, EM_SETLIMITTEXT, 512, 0);
        SendMessageW(ui->hEdit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, 0);
        ui->edit_orig = (WNDPROC)SetWindowLongPtrW(ui->hEdit, GWLP_WNDPROC, (LONG_PTR)act_edit_subproc);
        SetWindowLongPtrW(ui->hEdit, GWLP_USERDATA, (LONG_PTR)ui);

        auto mkbtn = [&](int id, const wchar_t* text, int kind, int lx, int ly, int lw, int lh) -> HWND {
            int pad = S(kBtnPad);
            HWND b = CreateWindowExW(0, kBtnClass, text, WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                     S(lx) - pad, S(ly) - pad, S(lw) + pad * 2, S(lh) + pad * 2,
                                     hwnd, (HMENU)(INT_PTR)id, hi, (LPVOID)(INT_PTR)kind);
            if (b) SendMessageW(b, WM_SETFONT, (WPARAM)ui->hBtn, FALSE);
            return b;
        };
        int okX = kActW - kActMargin - kBtnOkW;
        int cancelX = okX - kBtnGap - kBtnCancelW;
        ui->hCancel = mkbtn(IDC_ACT_CANCEL, L"Cancel", BTN_KIND_SECONDARY, cancelX, kBtnY, kBtnCancelW, kBtnH);
        ui->hOk = mkbtn(IDC_ACT_OK, L"Activate", BTN_KIND_PRIMARY, okX, kBtnY, kBtnOkW, kBtnH);
        if (!ui->hOk || !ui->hCancel) return -1;
        if (ui->hIconBig) SendMessageW(hwnd, WM_SETICON, ICON_BIG, (LPARAM)ui->hIconBig);
        if (ui->hIconSmall) SendMessageW(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)ui->hIconSmall);
        ui_update_ok(ui);
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        if (ui) paint_activation(ui);
        return 0;
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wp;
        if (ui && (HWND)lp == ui->hEdit) {
            SetBkMode(hdc, OPAQUE);
            SetBkColor(hdc, kFieldBg);
            SetTextColor(hdc, ui->busy ? RGB(118, 118, 132) : kFieldText);
            return (LRESULT)ui->hFieldBrush;
        }
        break;
    }
    case WM_NCHITTEST: {
        POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        ScreenToClient(hwnd, &pt);
        if (ui && PtInRect(&ui->close_rc, pt)) return HTCLIENT;
        int drag_h = MulDiv(96, ui ? ui->dpi : 96, 96);
        if (pt.y < drag_h) return HTCAPTION;
        return HTCLIENT;
    }
    case WM_NCLBUTTONDBLCLK:
        return 0;
    case WM_SETCURSOR:
        if (ui && (HWND)wp == hwnd && LOWORD(lp) == HTCLIENT) {
            POINT pt{};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (ui_hit_test(ui, pt) != HIT_NONE) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
        }
        break;
    case WM_MOUSEMOVE: {
        if (!ui) break;
        POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        int hit = ui_hit_test(ui, pt);
        if (hit != ui->hover_hit) {
            ui->hover_hit = hit;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        if (hit != HIT_NONE || ui->pressed_hit != HIT_NONE) {
            TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
        }
        return 0;
    }
    case WM_MOUSELEAVE:
        if (ui && ui->hover_hit != HIT_NONE) {
            ui->hover_hit = HIT_NONE;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_LBUTTONDOWN: {
        if (!ui) return 0;
        POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        int hit = ui_hit_test(ui, pt);
        if (hit != HIT_NONE) {
            ui->pressed_hit = hit;
            ui->hover_hit = hit;
            SetCapture(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        if (!ui || ui->pressed_hit == HIT_NONE) return 0;
        int was = ui->pressed_hit;
        ui->pressed_hit = HIT_NONE;
        if (GetCapture() == hwnd) ReleaseCapture();
        POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        int hit = ui_hit_test(ui, pt);
        ui->hover_hit = hit;
        InvalidateRect(hwnd, nullptr, FALSE);
        if (hit == was) {
            if (was == HIT_CLOSE) {
                ui_cancel(ui);
            } else if (was == HIT_STATUS_LINK) {
                ShellExecuteW(nullptr, L"open", kDiscordUrl, nullptr, nullptr, SW_SHOWNORMAL);
            }
        }
        return 0;
    }
    case WM_CAPTURECHANGED:
        if (ui && ui->pressed_hit != HIT_NONE) {
            ui->pressed_hit = HIT_NONE;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_COMMAND: {
        if (!ui) break;
        int id = LOWORD(wp);
        int code = HIWORD(wp);
        if (id == IDC_ACT_EDIT) {
            if (code == EN_CHANGE) {
                ui_update_ok(ui);
                return 0;
            }
            if (code == EN_SETFOCUS || code == EN_KILLFOCUS) {
                ui->edit_focused = (code == EN_SETFOCUS);
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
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

static void enable_dpi_awareness() {
    typedef BOOL (WINAPI *SetDpiAwarenessFn)(DPI_AWARENESS_CONTEXT);
    HMODULE u = GetModuleHandleW(L"user32.dll");
    auto fn = u ? (SetDpiAwarenessFn)GetProcAddress(u, "SetProcessDpiAwarenessContext") : nullptr;
    if (fn && fn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) return;
    SetProcessDPIAware();
}

static bool os_is_win11() {
    typedef struct { ULONG size; ULONG major; ULONG minor; ULONG build; ULONG platform; WCHAR csd[128]; } OsVer;
    typedef LONG (WINAPI *RtlGetVersionFn)(OsVer*);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto fn = nt ? (RtlGetVersionFn)GetProcAddress(nt, "RtlGetVersion") : nullptr;
    OsVer vi{};
    vi.size = sizeof(vi);
    if (fn && fn(&vi) == 0) return vi.major >= 10 && vi.build >= 22000;
    return false;
}

static void apply_window_corners(HWND hwnd, int w, int h, int radius) {
    if (os_is_win11()) {
        typedef HRESULT (WINAPI *DwmSetWindowAttributeFn)(HWND, DWORD, LPCVOID, DWORD);
        HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
        if (dwm) {
            auto fn = (DwmSetWindowAttributeFn)GetProcAddress(dwm, "DwmSetWindowAttribute");
            DWORD pref = 2; // DWMWCP_ROUND
            if (fn) fn(hwnd, 33 /* DWMWA_WINDOW_CORNER_PREFERENCE */, &pref, sizeof(pref));
            FreeLibrary(dwm);
        }
        return;
    }
    HRGN rgn = CreateRoundRectRgn(0, 0, w + 1, h + 1, radius * 2, radius * 2);
    if (rgn) SetWindowRgn(hwnd, rgn, TRUE);
}

static StagePromptResult prompt_license_activation(const ApiUrl& api, const std::string& hwid) {
    StagePromptResult out;
    enable_dpi_awareness();
    HINSTANCE hi = GetModuleHandleW(nullptr);
    ActivationUi ui;
    ui.api = &api;
    ui.hwid = &hwid;
    UINT sysdpi = GetDpiForSystem();
    ui.dpi = sysdpi >= 96 ? (int)sysdpi : 96;
    auto S = [&ui](int v) { return MulDiv(v, ui.dpi, 96); };

    ui.hLabel = make_px_font(S(9), FW_SEMIBOLD);
    ui.hEditFont = make_px_font(S(13), FW_NORMAL);
    ui.hBtn = make_px_font(S(13), FW_SEMIBOLD);
    ui.hStatus = make_px_font(S(12), FW_SEMIBOLD);
    ui.hStatusText = make_px_font(S(12), FW_NORMAL);
    ui.hFieldBrush = CreateSolidBrush(kFieldBg);
    ui.hIconBig = make_logo_icon(S(48));
    ui.hIconSmall = make_logo_icon(S(16));

    auto cleanup = [&]() {
        HFONT fonts[] = { ui.hLabel, ui.hEditFont, ui.hBtn,
                          ui.hStatus, ui.hStatusText };
        for (HFONT f : fonts) if (f) DeleteObject(f);
        if (ui.hFieldBrush) DeleteObject(ui.hFieldBrush);
        if (ui.hIconBig) DestroyIcon(ui.hIconBig);
        if (ui.hIconSmall) DestroyIcon(ui.hIconSmall);
    };
    if (!ui.hLabel || !ui.hEditFont || !ui.hBtn ||
        !ui.hStatus || !ui.hStatusText || !ui.hFieldBrush) {
        cleanup();
        out.ui_error = true;
        return out;
    }

    WNDCLASSEXW wb{};
    wb.cbSize = sizeof(wb);
    wb.lpfnWndProc = btn_wndproc;
    wb.hInstance = hi;
    wb.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wb.lpszClassName = kBtnClass;
    if (!RegisterClassExW(&wb) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        cleanup();
        out.ui_error = true;
        return out;
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW | CS_DROPSHADOW;
    wc.lpfnWndProc = act_wndproc;
    wc.hInstance = hi;
    wc.hIcon = ui.hIconBig;
    wc.hIconSm = ui.hIconSmall;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = kActClass;
    ATOM atom = RegisterClassExW(&wc);
    if (!atom && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        UnregisterClassW(kBtnClass, hi);
        cleanup();
        out.ui_error = true;
        return out;
    }

    int W = S(kActW), H = S(kActH);
    DWORD style = WS_POPUP | WS_SYSMENU | WS_CLIPCHILDREN;
    DWORD exStyle = WS_EX_TOPMOST | WS_EX_APPWINDOW;
    RECT wa{};
    if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0)) {
        wa.left = 0;
        wa.top = 0;
        wa.right = GetSystemMetrics(SM_CXSCREEN);
        wa.bottom = GetSystemMetrics(SM_CYSCREEN);
    }
    int x = wa.left + ((wa.right - wa.left) - W) / 2;
    int y = wa.top + ((wa.bottom - wa.top) - H) / 2;

    HWND hwnd = CreateWindowExW(exStyle, kActClass, L"Void - Activation", style, x, y, W, H,
                                nullptr, nullptr, hi, &ui);
    if (!hwnd) {
        out.ui_error = true;
    } else {
        apply_window_corners(hwnd, W, H, S(10));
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

    if (atom) UnregisterClassW(kActClass, hi);
    UnregisterClassW(kBtnClass, hi);
    cleanup();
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

static bool run_plain_client(const uint8_t* data, size_t size, const std::string& profile_json,
                             int& out_exit, DWORD& out_err) {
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
    // Hand the account profile to the client through the inherited environment
    // so the menu widget never needs to read the USB or call the API itself.
    const bool pass_profile = !profile_json.empty();
    bool env_ok = true;
    if (pass_profile) {
        if (!SetEnvironmentVariableW(kProfileEnvVar, to_wide(profile_json).c_str())) {
            env_ok = false;
            log_line("profile env set failed: %lu", (unsigned long)GetLastError());
        }
    }
    BOOL ok = CreateProcessW(path.c_str(), cmd_buf.data(), nullptr, nullptr, FALSE, 0,
                             nullptr, work_dir.c_str(), &si, &pi);
    DWORD create_err = ok ? 0 : GetLastError();
    if (pass_profile) SetEnvironmentVariableW(kProfileEnvVar, nullptr);
    if (!ok) {
        out_err = create_err;
        log_line("CreateProcessW(%s) failed: %lu", to_utf8(path).c_str(), (unsigned long)out_err);
        wipe_and_delete_file(path);
        return false;
    }
    log_line("client started pid=%lu path=%s profile_env=%d", (unsigned long)pi.dwProcessId,
             to_utf8(path).c_str(), (pass_profile && env_ok) ? 1 : 0);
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

static int decrypt_and_run(std::vector<uint8_t>& blob, const std::string& version,
                           const std::string& profile_json) {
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
    bool launched = run_plain_client(plain, plain_size, profile_json, exit_code, launch_err);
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

    log_line("manifest: version=%s size=%llu sha=%s min_stage=%s profile=%d", mf.version.c_str(),
             (unsigned long long)mf.size, mf.sha256.c_str(), mf.min_stage.c_str(),
             mf.profile_json.empty() ? 0 : 1);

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

    return decrypt_and_run(blob, mf.version, mf.profile_json);
}

int main() {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int rc = run_stage(argv ? argc : 0, argv);
    if (argv) LocalFree(argv);
    return rc;
}
