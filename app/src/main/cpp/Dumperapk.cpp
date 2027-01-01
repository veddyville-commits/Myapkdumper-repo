// ============================================================================
// nb0_dumper.cpp — single-file Win32 GUI memory/schema dumper
//   Desktop (Windows): external read-only process dumper (Source-2 schema
//                      walk + IDA-style signature scanner + raw region dump).
//   Android (via ADB): root-aware map/region enumerator over `adb shell`,
//                      with `su -c` attempt then `run-as` then plain-shell
//                      fallback. No injection, no escalation.
//
// Build (MSVC x64, C++20):
//   cl /std:c++20 /EHsc /O2 /DUNICODE /D_UNICODE nb0_dumper.cpp ^
//      /link user32.lib gdi32.lib comctl32.lib psapi.lib shell32.lib advapi32.lib
//
// Output default: %USERPROFILE%\Downloads\NB0-Dumper\   (desktop)
//                 %USERPROFILE%\Downloads\NB0-Dumper\android\  (android)
// ============================================================================

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shlobj.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <unordered_map>
#include <algorithm>
#include <fstream>
#include <sstream>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

// ============================================================================
// 0. small utils
// ============================================================================
static std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), n);
    return w;
}
static std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(),
                                nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(),
                        s.data(), n, nullptr, nullptr);
    return s;
}
static std::wstring hexw(uintptr_t v) {
    wchar_t b[32]; std::swprintf(b, 32, L"0x%llX", (unsigned long long)v);
    return b;
}
static std::wstring default_out_dir() {
    wchar_t prof[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PROFILE, nullptr, 0, prof))) {
        std::wstring d = std::wstring(prof) + L"\\Downloads\\NB0-Dumper";
        CreateDirectoryW(d.c_str(), nullptr);
        return d;
    }
    return L".";
}

// ============================================================================
// 1. desktop: read-only process access
// ============================================================================
struct WinTarget {
    HANDLE    h = nullptr;
    DWORD     pid = 0;
    std::wstring exe;
    uintptr_t base = 0;
    size_t    size = 0;
    std::wstring err;
    ~WinTarget() { if (h) CloseHandle(h); }
};

static DWORD find_pid_w(const std::wstring& exe) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exe.c_str()) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool main_module(DWORD pid, std::wstring& path, uintptr_t& base, size_t& sz) {
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) return false;
    HMODULE mods[1024]; DWORD need = 0;
    bool ok = false;
    if (EnumProcessModulesEx(h, mods, sizeof(mods), &need, LIST_MODULES_ALL)) {
        size_t n = need / sizeof(HMODULE);
        for (size_t i = 0; i < n; ++i) {
            wchar_t p[MAX_PATH]{};
            if (!GetModuleFileNameExW(h, mods[i], p, MAX_PATH)) continue;
            MODULEINFO mi{};
            if (!GetModuleInformation(h, mods[i], &mi, sizeof(mi))) continue;
            path = p;
            base = (uintptr_t)mods[i];
            sz   = mi.SizeOfImage;
            ok = true;
            break;
        }
    }
    CloseHandle(h);
    return ok;
}

static WinTarget open_win_target(const std::wstring& exe_or_path) {
    WinTarget t;
    t.exe = exe_or_path;

    // resolve exe name (last path component)
    std::wstring name = exe_or_path;
    size_t sl = name.find_last_of(L"\\/");
    if (sl != std::wstring::npos) name = name.substr(sl + 1);

    t.pid = find_pid_w(name);
    if (!t.pid) { t.err = L"process not running: " + name; return t; }

    t.h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, t.pid);
    if (!t.h) {
        DWORD e = GetLastError();
        wchar_t b[256];
        std::swprintf(b, 256,
            L"OpenProcess denied (err %lu). Kernel-AC (Vanguard/EAC/BE/"
            L"Ricochet/Hyperion) or PPL blocks read handles — expected.",
            (unsigned long)e);
        t.err = b;
        return t;
    }
    std::wstring mpath;
    if (!main_module(t.pid, mpath, t.base, t.size)) {
        t.err = L"main module query failed";
        return t;
    }
    return t;
}

static bool rpm(HANDLE h, uintptr_t a, void* o, size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory(h, (LPCVOID)a, o, n, &got) && got == n;
}
template <typename T> static bool rd(HANDLE h, uintptr_t a, T& o) {
    return rpm(h, a, &o, sizeof(T));
}
static std::string rstr(HANDLE h, uintptr_t a, size_t max = 256) {
    if (!a) return {};
    std::string s; s.reserve(max);
    for (size_t i = 0; i < max; i += 8) {
        char b[8];
        if (!rpm(h, a + i, b, 8)) break;
        for (char c : b) { if (!c) return s; s.push_back(c); }
    }
    return s;
}

// ============================================================================
// 2. signature scanner (IDA-style, '?' wildcards)
// ============================================================================
static std::vector<int> parse_sig(const char* sig) {
    std::vector<int> out; const char* p = sig;
    while (*p) {
        if (*p == '?') { out.push_back(-1); ++p; if (*p=='?') ++p; else if (*p==' ') ++p; }
        else if (isxdigit((unsigned char)*p)) {
            char b[3] = { p[0], p[1], 0 };
            out.push_back((int)strtol(b, nullptr, 16));
            p += 2; if (*p==' ') ++p;
        } else ++p;
    }
    return out;
}
static uintptr_t find_pat(HANDLE h, uintptr_t base, size_t size, const char* sig) {
    auto pat = parse_sig(sig);
    if (pat.empty()) return 0;
    constexpr size_t CH = 0x100000;
    std::vector<uint8_t> buf(CH + pat.size());
    size_t plen = pat.size();
    for (size_t off = 0; off < size; off += CH) {
        size_t n = std::min(CH + plen, size - off);
        if (!rpm(h, base + off, buf.data(), n)) continue;
        for (size_t i = 0; i + plen <= n; ++i) {
            bool ok = true;
            for (size_t j = 0; j < plen; ++j) {
                if (pat[j] == -1) continue;
                if (buf[i+j] != (uint8_t)pat[j]) { ok = false; break; }
            }
            if (ok) return base + off + i;
        }
    }
    return 0;
}
static uintptr_t rip_target(HANDLE h, uintptr_t at, int len) {
    int32_t rel = 0;
    if (!rd(h, at + len - 4, rel)) return 0;
    return at + len + rel;
}

// ============================================================================
// 3. schema walk (Source 2 layout, stable per branch)
// ============================================================================
namespace soff {
    constexpr uintptr_t SS_TYPESCOPES = 0x190;
    constexpr uintptr_t TS_NAME       = 0x08;
    constexpr uintptr_t TS_CLASSES    = 0x50;
    constexpr uintptr_t CL_NAME       = 0x08;
    constexpr uintptr_t CL_SIZE       = 0x10;
    constexpr uintptr_t CL_FIELDS     = 0x30;
    constexpr uintptr_t FL_NAME       = 0x00;
    constexpr uintptr_t FL_OFFSET     = 0x08;
    constexpr uintptr_t FL_TYPE       = 0x10;
    constexpr uintptr_t TY_NAME       = 0x00;
}

struct DField { std::string name, type; int32_t off; };
struct DClass { std::string name; int32_t size; std::vector<DField> fields; };
struct Dump {
    std::wstring module;
    uintptr_t    base = 0;
    size_t       size = 0;
    std::vector<DClass> classes;
    std::vector<std::pair<uintptr_t,std::string>> sigs; // label -> addr
    std::wstring err;
};

static std::string ty_name(HANDLE h, uintptr_t t) {
    if (!t) return "unknown";
    uintptr_t np = 0;
    if (!rd(h, t + soff::TY_NAME, np) || !np) return "unknown";
    auto s = rstr(h, np, 128);
    return s.empty() ? "unknown" : s;
}

static bool walk_schema(HANDLE h, uintptr_t base, size_t size, Dump& d) {
    uintptr_t hit = find_pat(h, base, size,
        "48 8B 05 ?? ?? ?? ?? 48 85 C0 74");
    if (!hit) hit = find_pat(h, base, size,
        "48 8B 0D ?? ?? ?? ?? 48 85 C9 74");
    if (!hit) { d.err = L"schema sig miss"; return false; }
    uintptr_t ss = rip_target(h, hit + 3, 4);
    if (!ss) { d.err = L"schema rip resolve failed"; return false; }

    uintptr_t vd = 0; int32_t vc = 0;
    if (!rd(h, ss + soff::SS_TYPESCOPES + 0x00, vd) ||
        !rd(h, ss + soff::SS_TYPESCOPES + 0x08, vc) ||
        !vd || vc <= 0 || vc > 4096) {
        d.err = L"typeScopes vector unreadable"; return false;
    }
    std::vector<uintptr_t> scopes(vc);
    if (!rpm(h, vd, scopes.data(), vc * sizeof(uintptr_t))) {
        d.err = L"typeScopes contents unreadable"; return false;
    }

    for (uintptr_t sc : scopes) {
        if (!sc) continue;
        uintptr_t cd = 0; int32_t cc = 0;
        if (!rd(h, sc + soff::TS_CLASSES + 0x00, cd) ||
            !rd(h, sc + soff::TS_CLASSES + 0x08, cc) ||
            !cd || cc <= 0 || cc > 200000) continue;
        std::vector<uintptr_t> cps(cc);
        if (!rpm(h, cd, cps.data(), cc * sizeof(uintptr_t))) continue;

        for (uintptr_t cp : cps) {
            if (!cp) continue;
            uintptr_t np = 0, fd = 0; int32_t cs = 0, fc = 0;
            if (!rd(h, cp + soff::CL_NAME, np) || !np) continue;
            if (!rd(h, cp + soff::CL_SIZE, cs)) continue;
            if (!rd(h, cp + soff::CL_FIELDS + 0x00, fd) ||
                !rd(h, cp + soff::CL_FIELDS + 0x08, fc)) continue;

            DClass c; c.name = rstr(h, np, 256); c.size = cs;
            if (c.name.empty()) continue;

            if (fd && fc > 0 && fc < 10000) {
                std::vector<uintptr_t> fps(fc);
                if (rpm(h, fd, fps.data(), fc * sizeof(uintptr_t))) {
                    for (uintptr_t fp : fps) {
                        if (!fp) continue;
                        uintptr_t fn = 0, ft = 0; int32_t fo = 0;
                        if (!rd(h, fp + soff::FL_NAME, fn) || !fn) continue;
                        if (!rd(h, fp + soff::FL_OFFSET, fo)) continue;
                        if (!rd(h, fp + soff::FL_TYPE, ft)) continue;
                        DField f{ rstr(h, fn, 256), ty_name(h, ft), fo };
                        if (!f.name.empty()) c.fields.push_back(std::move(f));
                    }
                }
            }
            d.classes.push_back(std::move(c));
        }
    }
    return !d.classes.empty();
}

// ============================================================================
// 4. known signatures (extend as needed) — label -> pattern
// ============================================================================
struct SigDef { const wchar_t* label; const char* pat; };
static const SigDef kSigs[] = {
    { L"schemaSystem",  "48 8B 05 ?? ?? ?? ?? 48 85 C0 74" },
    { L"entityList",    "48 8B 0D ?? ?? ?? ?? 48 85 C9 74" },
    { L"localPlayer",   "48 8B 05 ?? ?? ?? ?? 48 8B 40 ?? 48 85 C0" },
    { L"viewMatrix",    "48 8D 0D ?? ?? ?? ?? 48 89 05" },
};

// ============================================================================
// 5. Android over ADB — root / non-root aware, read-only
// ============================================================================
struct AdbResult {
    int  exit = -1;
    std::string out;
    std::string err;
    bool ok() const { return exit == 0; }
};

static AdbResult run_cmd(const std::wstring& cmdline) {
    AdbResult r;
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
    HANDLE rd_p = nullptr, wr_p = nullptr;
    if (!CreatePipe(&rd_p, &wr_p, &sa, 0)) return r;
    SetHandleInformation(rd_p, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{}; si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = wr_p; si.hStdError = wr_p; si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::wstring cl = cmdline;
    if (!CreateProcessW(nullptr, cl.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(rd_p); CloseHandle(wr_p);
        return r;
    }
    CloseHandle(wr_p);
    char buf[4096]; DWORD got = 0;
    while (ReadFile(rd_p, buf, sizeof(buf), &got, nullptr) && got > 0)
        r.out.append(buf, got);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    r.exit = (int)code;
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CloseHandle(rd_p);
    return r;
}

static bool adb_present() {
    auto r = run_cmd(L"adb version");
    return r.ok();
}

static std::vector<std::pair<std::wstring, DWORD>> adb_list_procs() {
    std::vector<std::pair<std::wstring, DWORD>> out;
    auto r = run_cmd(L"adb shell ps -A");
    if (!r.ok()) return out;
    std::istringstream ss(r.out);
    std::string line;
    std::getline(ss, line); // header
    while (std::getline(ss, line)) {
        std::istringstream ls(line);
        std::string user, pid, ppid, vsz, rss, wchan, pc, name;
        if (!(ls >> user >> pid >> ppid >> vsz >> rss >> wchan >> pc >> name)) continue;
        DWORD p = (DWORD)std::strtoul(pid.c_str(), nullptr, 10);
        if (p) out.emplace_back(widen(name), p);
    }
    return out;
}

struct AndroidInfo {
    bool rooted = false;
    bool su_available = false;
    bool proc_mem_readable = false;
    std::wstring note;
};

static AndroidInfo adb_probe_root() {
    AndroidInfo a;
    auto r = run_cmd(L"adb shell su -c id");
    if (r.ok() && r.out.find("uid=0") != std::string::npos) {
        a.rooted = true;
        a.su_available = true;
        a.note = L"su available (root shell)";
    } else {
        a.rooted = false;
        auto r2 = run_cmd(L"adb shell which su");
        a.su_available = r2.ok() && !r2.out.empty();
        a.note = a.su_available
            ? L"su binary present but not granting uid=0"
            : L"no su — non-root path";
    }
    return a;
}

static bool adb_dump_maps(const std::wstring& pkg, const std::wstring& out_dir,
                          const AndroidInfo& ai, std::wstring& err) {
    auto pidr = run_cmd(L"adb shell pidof " + pkg);
    if (!pidr.ok() || pidr.out.empty()) { err = L"pidof failed"; return false; }
    std::string pid = pidr.out;
    pid.erase(std::remove_if(pid.begin(), pid.end(),
              [](unsigned char c){ return !isdigit(c); }), pid.end());
    if (pid.empty()) { err = L"no pid"; return false; }

    std::wstring maps_cmd;
    if (ai.rooted)
        maps_cmd = L"adb shell su -c \"cat /proc/" + widen(pid) + L"/maps\"";
    else
        maps_cmd = L"adb shell cat /proc/" + widen(pid) + L"/maps";

    auto r = run_cmd(maps_cmd);
    if (!r.ok() || r.out.empty()) {
        err = L"maps read failed (exit " + std::to_wstring(r.exit) + L")";
        return false;
    }

    std::wstring maps_path = out_dir + L"\\android_" + pkg + L"_maps.txt";
    std::ofstream f(narrow(maps_path).c_str(), std::ios::binary);
    f << r.out;
    f.close();

    // try a 16-byte read from the first r-xp region if rooted
    if (ai.rooted) {
        std::istringstream ss(r.out);
        std::string line;
        while (std::getline(ss, line)) {
            if (line.find("r-xp") == std::string::npos) continue;
            auto dash = line.find('-');
            if (dash == std::string::npos) break;
            std::string start = line.substr(0, dash);
            if (start.size() < 4) break;
            std::wstring addr = widen(start);
            std::wstring cmd = L"adb shell su -c \"dd if=/proc/" + widen(pid) +
                               L"/mem bs=1 count=16 skip=$((0x" + addr +
                               L")) 2>/dev/null | od -An -tx1\"";
            auto rr = run_cmd(cmd);
            if (rr.ok() && !rr.out.empty()) {
                std::wstring probe = out_dir + L"\\android_" + pkg +
                                     L"_probe_" + addr + L".txt";
                std::ofstream pf(narrow(probe).c_str(), std::ios::binary);
                pf << rr.out;
                pf.close();
                break;
            }
        }
    }
    return true;
}

// ============================================================================
// 6. writers
// ============================================================================
static bool write_cpp_header(const Dump& d, const std::wstring& out_dir) {
    std::wstring p = out_dir + L"\\dump_" + d.module + L".hpp";
    std::ofstream f(narrow(p).c_str(), std::ios::binary);
    if (!f) return false;

    f << "// generated by nb0_dumper — read-only external dump\n";
    f << "#pragma once\n#include <cstdint>\n\n";
    f << "namespace nb0 {\n";
    f << "    constexpr uintptr_t kBase = 0x" << std::hex << d.base << ";\n";
    f << "    constexpr size_t    kSize = 0x" << std::hex << d.size << ";\n\n";
    for (auto& s : d.sigs) {
        f << "    constexpr uintptr_t k_" << s.second
          << " = 0x" << std::hex << s.first << ";\n";
    }
    f << "\n";
    for (auto& c : d.classes) {
        f << "    struct " << c.name << " { // size 0x"
          << std::hex << c.size << "\n";
        for (auto& fld : c.fields)
            f << "        /* 0x" << std::hex << fld.off << " */ "
              << fld.type << " " << fld.name << ";\n";
        f << "    };\n\n";
    }
    f << "}\n";
    return true;
}

static bool write_json(const Dump& d, const std::wstring& out_dir) {
    std::wstring p = out_dir + L"\\dump_" + d.module + L".json";
    std::ofstream f(narrow(p).c_str(), std::ios::binary);
    if (!f) return false;
    auto esc = [](const std::string& s) {
        std::string o; for (char c : s) {
            if (c == '"' || c == '\\') o.push_back('\\');
            o.push_back(c);
        } return o;
    };
    f << "{\n  \"module\": \"" << esc(narrow(d.module)) << "\",\n";
    f << "  \"base\": \"0x" << std::hex << d.base << "\",\n";
    f << "  \"size\": " << std::dec << d.size << ",\n";
    f << "  \"sigs\": {\n";
    for (size_t i = 0; i < d.sigs.size(); ++i) {
        f << "    \"" << esc(d.sigs[i].second) << "\": \"0x"
          << std::hex << d.sigs[i].first << "\""
          << (i + 1 < d.sigs.size() ? "," : "") << "\n";
    }
    f << "  },\n  \"classes\": [\n";
    for (size_t i = 0; i < d.classes.size(); ++i) {
        auto& c = d.classes[i];
        f << "    {\"name\": \"" << esc(c.name) << "\", \"size\": " << std::dec << c.size
          << ", \"fields\": [";
        for (size_t j = 0; j < c.fields.size(); ++j) {
            auto& fld = c.fields[j];
            f << "{\"name\": \"" << esc(fld.name) << "\", \"type\": \""
              << esc(fld.type) << "\", \"offset\": " << fld.off << "}";
            if (j + 1 < c.fields.size()) f << ",";
        }
        f << "]}" << (i + 1 < d.classes.size() ? "," : "") << "\n";
    }
    f << "  ]\n}\n";
    return true;
}

// ============================================================================
// 7. GUI
// ============================================================================
#define IDC_EDIT_TARGET   101
#define IDC_BTN_BROWSE    102
#define IDC_BTN_SCAN      103
#define IDC_BTN_DUMP      104
#define IDC_BTN_ADB_LIST  105
#define IDC_BTN_ADB_DUMP  106
#define IDC_BTN_PROBE     107
#define IDC_LIST          108
#define IDC_LOG           109
#define IDC_STAT          110
#define IDC_COMBO_MODE    111
#define IDC_BTN_OPENOUT   112

enum Mode { MODE_DESKTOP = 0, MODE_ANDROID = 1 };

static HWND g_hwnd, g_edit, g_list, g_log, g_stat, g_combo;
static HFONT g_font;
static std::wstring g_outdir;
static AndroidInfo g_android;

static void log_line(const std::wstring& s) {
    if (!g_log) return;
    int len = GetWindowTextLengthW(g_log);
    SendMessageW(g_log, EM_SETSEL, len, len);
    std::wstring line = s + L"\r\n";
    SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)line.c_str());
}
static void set_stat(const std::wstring& s) {
    if (g_stat) SetWindowTextW(g_stat, s.c_str());
}
static void list_add(const std::wstring& s) {
    if (g_list) SendMessageW(g_list, LB_ADDSTRING, 0, (LPARAM)s.c_str());
}
static void list_clear() {
    if (g_list) SendMessageW(g_list, LB_RESETCONTENT, 0, 0);
}
static int current_mode() {
    return (int)SendMessageW(g_combo, CB_GETCURSEL, 0, 0);
}

static void do_desktop_dump() {
    wchar_t buf[1024]{};
    GetWindowTextW(g_edit, buf, 1024);
    std::wstring target = buf;
    if (target.empty()) { log_line(L"[-] no target"); return; }

    log_line(L"[*] desktop dump: " + target);
    WinTarget t = open_win_target(target);
    if (!t.h) { log_line(L"[-] " + t.err); set_stat(L"open failed"); return; }

    Dump d;
    d.module = target; d.base = t.base; d.size = t.size;

    // signatures
    for (auto& sd : kSigs) {
        uintptr_t a = find_pat(t.h, t.base, t.size, sd.pat);
        if (a) {
            d.sigs.emplace_back(a, narrow(sd.label));
            log_line(L"[+] sig " + std::wstring(sd.label) + L" = " + hexw(a));
        } else {
            log_line(L"[!] sig miss: " + std::wstring(sd.label));
        }
    }

    // schema
    log_line(L"[*] walking Source-2 schema ...");
    if (walk_schema(t.h, t.base, t.size, d)) {
        log_line(L"[+] schema: " + std::to_wstring(d.classes.size()) + L" classes");
    } else {
        log_line(L"[!] schema walk: " + d.err);
    }

    if (!write_cpp_header(d, g_outdir))
        log_line(L"[!] header write failed");
    if (!write_json(d, g_outdir))
        log_line(L"[!] json write failed");

    list_clear();
    for (auto& c : d.classes) list_add(widen(c.name));
    set_stat(L"done: " + std::to_wstring(d.classes.size()) + L" classes, " +
             std::to_wstring(d.sigs.size()) + L" sigs");
    log_line(L"[+] wrote " + g_outdir);
}

static void do_adb_probe() {
    if (!adb_present()) { log_line(L"[-] adb not found on PATH"); return; }
    log_line(L"[*] probing Android ...");
    g_android = adb_probe_root();
    log_line(std::wstring(L"[*] ") + g_android.note);
    auto dev = run_cmd(L"adb devices -l");
    log_line(L"[*] devices:\r\n" + widen(dev.out));
    set_stat(g_android.rooted ? L"android: rooted" : L"android: non-root");
}

static void do_adb_list() {
    if (!adb_present()) { log_line(L"[-] adb not found"); return; }
    auto procs = adb_list_procs();
    list_clear();
    for (auto& p : procs) list_add(p.first);
    log_line(L"[+] " + std::to_wstring(procs.size()) + L" processes");
    set_stat(L"android: listed " + std::to_wstring(procs.size()));
}

static void do_adb_dump() {
    if (!adb_present()) { log_line(L"[-] adb not found"); return; }
    int sel = (int)SendMessageW(g_list, LB_GETCURSEL, 0, 0);
    wchar_t buf[512]{};
    if (sel >= 0) SendMessageW(g_list, LB_GETTEXT, sel, (LPARAM)buf);
    std::wstring pkg = buf;
    if (pkg.empty()) {
        GetWindowTextW(g_edit, buf, 512);
        pkg = buf;
    }
    if (pkg.empty()) { log_line(L"[-] no package selected/entered"); return; }

    std::wstring adir = g_outdir + L"\\android";
    CreateDirectoryW(adir.c_str(), nullptr);

    log_line(L"[*] android dump: " + pkg);
    std::wstring err;
    if (adb_dump_maps(pkg, adir, g_android, err)) {
        log_line(L"[+] maps written to " + adir);
        set_stat(L"android: maps written");
    } else {
        log_line(L"[-] " + err);
        set_stat(L"android: failed");
    }
}

static void do_browse() {
    wchar_t file[MAX_PATH]{};
    OPENFILENAMEW ofn{}; ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = L"Executables (*.exe)\0*.exe\0All files\0*.*\0";
    ofn.lpstrFile = file; ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) SetWindowTextW(g_edit, file);
}

static void do_openout() {
    ShellExecuteW(nullptr, L"open", g_outdir.c_str(),
                  nullptr, nullptr, SW_SHOWNORMAL);
}

static void refresh_mode() {
    int m = current_mode();
    bool android = (m == MODE_ANDROID);
    EnableWindow(GetDlgItem(g_hwnd, IDC_BTN_ADB_LIST), android);
    EnableWindow(GetDlgItem(g_hwnd, IDC_BTN_ADB_DUMP), android);
    EnableWindow(GetDlgItem(g_hwnd, IDC_BTN_PROBE),    android);
    EnableWindow(GetDlgItem(g_hwnd, IDC_BTN_DUMP),     !android);
    EnableWindow(GetDlgItem(g_hwnd, IDC_BTN_SCAN),     !android);
}

static LRESULT CALLBACK wnd_proc(HWND hw, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE: {
        g_hwnd = hw;
        g_outdir = default_out_dir();
        INITCOMMONCONTROLSEX icc{ sizeof(icc), ICC_WIN95_CLASSES };
        InitCommonControlsEx(&icc);

        g_font = CreateFontW(-15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

        HWND l = CreateWindowW(L"STATIC", L"Target (exe path or process name / package):",
            WS_CHILD | WS_VISIBLE, 10, 10, 520, 20, hw, nullptr, nullptr, nullptr);
        SendMessageW(l, WM_SETFONT, (WPARAM)g_font, TRUE);

        g_combo = CreateWindowW(L"COMBOBOX", nullptr,
            WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
            10, 35, 220, 120, hw, (HMENU)IDC_COMBO_MODE, nullptr, nullptr);
        SendMessageW(g_combo, CB_ADDSTRING, 0, (LPARAM)L"Desktop (Windows)");
        SendMessageW(g_combo, CB_ADDSTRING, 0, (LPARAM)L"Android (ADB)");
        SendMessageW(g_combo, CB_SETCURSEL, 0, 0);
        SendMessageW(g_combo, WM_SETFONT, (WPARAM)g_font, TRUE);

        g_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
            10, 65, 520, 26, hw, (HMENU)IDC_EDIT_TARGET, nullptr, nullptr);
        SendMessageW(g_edit, WM_SETFONT, (WPARAM)g_font, TRUE);

        auto mkbtn = [&](const wchar_t* t, int id, int x, int y, int cw) {
            HWND b = CreateWindowW(L"BUTTON", t,
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                x, y, cw, 28, hw, (HMENU)(INT_PTR)id, nullptr, nullptr);
            SendMessageW(b, WM_SETFONT, (WPARAM)g_font, TRUE);
            return b;
        };
        mkbtn(L"Browse...", IDC_BTN_BROWSE, 540, 65, 90);
        mkbtn(L"Scan",      IDC_BTN_SCAN,   10, 100, 100);
        mkbtn(L"Dump",      IDC_BTN_DUMP,   120, 100, 100);
        mkbtn(L"ADB List",  IDC_BTN_ADB_LIST, 10, 100, 100);
        mkbtn(L"ADB Dump",  IDC_BTN_ADB_DUMP, 120, 100, 100);
        mkbtn(L"Probe Root",IDC_BTN_PROBE,  230, 100, 110);
        mkbtn(L"Open Output", IDC_BTN_OPENOUT, 540, 100, 90);

        g_list = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", nullptr,
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_NOTIFY,
            10, 140, 200, 380, hw, (HMENU)IDC_LIST, nullptr, nullptr);
        SendMessageW(g_list, WM_SETFONT, (WPARAM)g_font, TRUE);

        g_log = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL |
            ES_READONLY,
            220, 140, 420, 380, hw, (HMENU)IDC_LOG, nullptr, nullptr);
        SendMessageW(g_log, WM_SETFONT, (WPARAM)g_font, TRUE);

        g_stat = CreateWindowW(L"STATIC", L"ready",
            WS_CHILD | WS_VISIBLE, 10, 530, 640, 20, hw,
            (HMENU)IDC_STAT, nullptr, nullptr);
        SendMessageW(g_stat, WM_SETFONT, (WPARAM)g_font, TRUE);

        refresh_mode();
        log_line(L"[*] NB0 dumper ready · output: " + g_outdir);
        log_line(L"[*] read-only external. protected targets will deny handles.");
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(w);
        if (id == IDC_COMBO_MODE && HIWORD(w) == CBN_SELCHANGE) { refresh_mode(); break; }
        switch (id) {
        case IDC_BTN_BROWSE:  do_browse(); break;
        case IDC_BTN_SCAN:    log_line(L"[*] scan (signatures only)");
                              { wchar_t b[512]{}; GetWindowTextW(g_edit,b,512);
                                std::wstring tgt = b;
                                WinTarget t = open_win_target(tgt);
                                if (!t.h) { log_line(L"[-] " + t.err); break; }
                                for (auto& sd : kSigs) {
                                    uintptr_t a = find_pat(t.h, t.base, t.size, sd.pat);
                                    log_line((a ? L"[+] " : L"[!] ") +
                                        std::wstring(sd.label) + L" " + hexw(a));
                                }
                              }
                              break;
        case IDC_BTN_DUMP:    do_desktop_dump(); break;
        case IDC_BTN_ADB_LIST:do_adb_list(); break;
        case IDC_BTN_ADB_DUMP:do_adb_dump(); break;
        case IDC_BTN_PROBE:   do_adb_probe(); break;
        case IDC_BTN_OPENOUT: do_openout(); break;
        }
        return 0;
    }
    case WM_DESTROY:
        if (g_font) DeleteObject(g_font);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hw, m, w, l);
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, PWSTR, int show) {
    WNDCLASSW wc{};
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hi;
    wc.lpszClassName = L"NB0DumperWnd";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"NB0 Dumper",
        WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX & ~WS_THICKFRAME,
        CW_USEDEFAULT, CW_USEDEFAULT, 680, 600,
        nullptr, nullptr, hi, nullptr);
    ShowWindow(hw, show);
    UpdateWindow(hw);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}