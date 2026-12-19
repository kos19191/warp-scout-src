/* wilyscout-installer — интерактивный установщик WilyScout на роутер OpenWrt.
 *
 * Что делает: спрашивает IP роутера, подключается по SSH (встроенный
 * клиент Windows), определяет версию/таргет OpenWrt, САМ скачивает нужный
 * пакет из релиза GitHub (curl.exe в Windows 10/11), заливает его
 * (base64 по stdin, без scp) и ставит через apk/opkg, ставит
 * luci-lua-runtime, сбрасывает кеш LuCI, включает службу.
 * Папка с файлами — только запасной путь, если качать не удалось.
 * Все подсказки — по-русски.
 *
 * Пароль root вводится дважды (проба и установка) — прямо в консоли.
 * Сборка (Linux/CI): python3 -m ziglang cc -target x86_64-windows-gnu \
 *     -O2 -o wilyscout-installer.exe installer.c
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_FILES 64
#define LINE_MAX_ 4096

static char g_ip[80] = "192.168.1.1";
static char g_ssh[MAX_PATH] = "";
static wchar_t g_wdir[MAX_PATH] = L"";
static wchar_t g_files[MAX_FILES][MAX_PATH];
static int g_nfiles = 0;

/* ------------------------------------------------------------ утилиты */

static void set_color(WORD c)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    if (h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode))
        SetConsoleTextAttribute(h, c);
}
static void green(void) { set_color(FOREGROUND_GREEN | FOREGROUND_INTENSITY); }
static void red(void)   { set_color(FOREGROUND_RED | FOREGROUND_INTENSITY); }
static void yellow(void){ set_color(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY); }
static void reset(void) { set_color(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE); }

static void wait_key(void)
{
    printf("\nНажмите любую клавишу...");
    fflush(stdout);
    int c = getchar();
    (void)c;
}

static void die(const char *msg)
{
    red();
    printf("\nОШИБКА: %s\n", msg);
    reset();
    wait_key();
    exit(1);
}

static void trim(char *s)
{
    size_t l = strlen(s);
    while (l && (s[l - 1] == '\n' || s[l - 1] == '\r' || s[l - 1] == ' ' ||
                 s[l - 1] == '\t'))
        s[--l] = 0;
    size_t i = 0;
    while (s[i] == ' ' || s[i] == '\t') i++;
    if (i) memmove(s, s + i, l - i + 1);
    /* снять кавычки, если путь вставлен в них */
    l = strlen(s);
    if (l >= 2 && ((s[0] == '"' && s[l - 1] == '"') ||
                   (s[0] == '\'' && s[l - 1] == '\''))) {
        memmove(s, s + 1, l - 2);
        s[l - 2] = 0;
    }
}

static int valid_host(const char *s)
{
    if (!s || !*s || strlen(s) > 79) return 0;
    for (; *s; s++) {
        char c = *s;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-'))
            return 0;
    }
    return 1;
}

static void to_wide(const char *utf8, wchar_t *out, size_t cap)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, out, (int)cap);
    if (n <= 0) out[0] = 0;
}

static void to_utf8(const wchar_t *w, char *out, size_t cap)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, NULL, NULL);
    if (n <= 0) out[0] = 0;
}

/* ------------------------------------------------------------ список файлов */

static int is_pkg_name(const wchar_t *name)
{
    /* только безопасные символы — имя попадёт в shell-скрипт */
    const wchar_t *p = name;
    for (; *p; p++) {
        wchar_t c = *p;
        int ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                 (c >= L'0' && c <= L'9') || c == L'.' || c == L'-' ||
                 c == L'_';
        if (!ok) return 0;
    }
    return 1;
}

static void scan_files(void)
{
    wchar_t pat[MAX_PATH];
    swprintf(pat, MAX_PATH, L"%s\\wilyscout-*", g_wdir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        wchar_t *dot = wcsrchr(fd.cFileName, L'.');
        if (!dot) continue;
        if (_wcsicmp(dot, L".apk") && _wcsicmp(dot, L".ipk")) continue;
        if (!is_pkg_name(fd.cFileName)) continue;
        if (g_nfiles < MAX_FILES)
            swprintf(g_files[g_nfiles++], MAX_PATH, L"%s", fd.cFileName);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static int ends_with_ci(const char *s, const char *suf)
{
    size_t ls = strlen(s), lf = strlen(suf);
    if (ls < lf) return 0;
    const char *p = s + ls - lf;
    for (; *suf; suf++, p++)
        if (tolower((unsigned char)*p) != tolower((unsigned char)*suf)) return 0;
    return 1;
}

static int starts_with(const char *s, const char *pre)
{
    return strncmp(s, pre, strlen(pre)) == 0;
}

/* Имя файла для устройства: серия+таргет+расширение. Возвращает индекс в
 * g_files или -1. prefer_series — "25.12" либо NULL. */
static int pick_file(const char *tgt_dash, const char *ext,
                     const char *prefer_series)
{
    char suffix[128];
    snprintf(suffix, sizeof suffix, "-%s%s", tgt_dash, ext);
    int fallback = -1;
    for (int i = 0; i < g_nfiles; i++) {
        char n[260];
        to_utf8(g_files[i], n, sizeof n);
        if (!ends_with_ci(n, suffix)) continue;
        if (prefer_series) {
            char ser[32];
            snprintf(ser, sizeof ser, "wilyscout-%s-", prefer_series);
            if (starts_with(n, ser)) return i;
        }
        if (fallback < 0) fallback = i;
    }
    return fallback;
}

/* ------------------------------------------------------------ base64 */

static const char B64T[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *b64_encode(const unsigned char *in, size_t n, size_t *out_len)
{
    size_t cap = ((n + 2) / 3) * 4 + (n / 48) + 16;
    char *o = malloc(cap);
    if (!o) return NULL;
    size_t p = 0, col = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = in[i] << 16;
        if (i + 1 < n) v |= in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        o[p++] = B64T[(v >> 18) & 63];
        o[p++] = B64T[(v >> 12) & 63];
        o[p++] = (i + 1 < n) ? B64T[(v >> 6) & 63] : '=';
        o[p++] = (i + 2 < n) ? B64T[v & 63] : '=';
        col += 4;
        if (col >= 64) { o[p++] = '\n'; col = 0; }
    }
    if (col) o[p++] = '\n';
    o[p] = 0;
    *out_len = p;
    return o;
}

/* ------------------------------------------------------------ чтение файла */

static unsigned char *read_file_w(const wchar_t *path, size_t *out_len)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 50 * 1024 * 1024) {
        CloseHandle(h);
        return NULL;
    }
    unsigned char *buf = malloc((size_t)sz.QuadPart);
    if (!buf) { CloseHandle(h); return NULL; }
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)sz.QuadPart, &got, NULL);
    CloseHandle(h);
    if (!ok) { free(buf); return NULL; }
    *out_len = got;
    return buf;
}

/* ------------------------------------------------------------ ssh */

static int find_ssh(void)
{
    char found[MAX_PATH];
    if (SearchPathA(NULL, "ssh.exe", NULL, MAX_PATH, found, NULL)) {
        snprintf(g_ssh, sizeof g_ssh, "%s", found);
        return 1;
    }
    char sr[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("SystemRoot", sr, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        snprintf(found, sizeof found, "%s\\System32\\OpenSSH\\ssh.exe", sr);
        if (GetFileAttributesA(found) != INVALID_FILE_ATTRIBUTES) {
            snprintf(g_ssh, sizeof g_ssh, "%s", found);
            return 1;
        }
        snprintf(found, sizeof found, "%s\\System32\\ssh.exe", sr);
        if (GetFileAttributesA(found) != INVALID_FILE_ATTRIBUTES) {
            snprintf(g_ssh, sizeof g_ssh, "%s", found);
            return 1;
        }
    }
    return 0;
}

/* stdout_mode: 1 = пайп (в out_capture, до 64 КБ), 0 = наследуется (консоль).
 * stdin_data: текст скрипта для remote sh (NULL = наследовать консоль).
 * Возвращает 0 если процесс завершился (exit_code заполнен), -1 по таймауту. */
static int run_ssh(const char *stdin_data, size_t stdin_len,
                   int stdout_to_pipe, char *out_capture, size_t cap_len,
                   DWORD timeout_ms, DWORD *exit_code)
{
    SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE };
    HANDLE pin_r = INVALID_HANDLE_VALUE, pin_w = INVALID_HANDLE_VALUE;
    HANDLE pr = INVALID_HANDLE_VALUE, pw = INVALID_HANDLE_VALUE;
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);

    if (stdin_data) {
        if (!CreatePipe(&pin_r, &pin_w, &sa, 0)) return -2;
        SetHandleInformation(pin_w, HANDLE_FLAG_INHERIT, 0);
        hIn = pin_r;
    }
    if (stdout_to_pipe) {
        if (!CreatePipe(&pr, &pw, &sa, 0)) return -2;
        SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);
        hOut = pw;
    }

    char cmd[640];
    snprintf(cmd, sizeof cmd,
             "\"%s\" -o StrictHostKeyChecking=accept-new "
             "-o ConnectTimeout=15 root@%s sh",
             g_ssh, g_ip);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = hIn;
    si.hStdOutput = hOut;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        if (pin_r != INVALID_HANDLE_VALUE) { CloseHandle(pin_r); CloseHandle(pin_w); }
        if (pr != INVALID_HANDLE_VALUE) { CloseHandle(pr); CloseHandle(pw); }
        return -2;
    }
    if (pin_r != INVALID_HANDLE_VALUE) CloseHandle(pin_r);
    if (pw != INVALID_HANDLE_VALUE) CloseHandle(pw); /* родительский конец out */

    int rc = 0;
    if (stdin_data) {
        const char *p = stdin_data;
        size_t left = stdin_len;
        while (left) {
            DWORD wrote = 0;
            if (!WriteFile(pin_w, p, (DWORD)(left > 1 << 20 ? 1 << 20 : left),
                           &wrote, NULL)) {
                break;
            }
            p += wrote;
            left -= wrote;
        }
        CloseHandle(pin_w);
        pin_w = INVALID_HANDLE_VALUE;
    }

    if (stdout_to_pipe) {
        size_t got = 0;
        for (;;) {
            char tmp[4096];
            DWORD n = 0;
            if (!ReadFile(pr, tmp, sizeof tmp, &n, NULL) || n == 0) break;
            if (out_capture && got + n < cap_len) {
                memcpy(out_capture + got, tmp, n);
                got += n;
                out_capture[got] = 0;
            }
        }
        CloseHandle(pr);
        pr = INVALID_HANDLE_VALUE;
    }

    if (WaitForSingleObject(pi.hProcess, timeout_ms) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        WaitForSingleObject(pi.hProcess, 5000);
        rc = -1;
    }
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    if (exit_code) *exit_code = code;
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return rc;
}

/* Запуск сторонней команды (curl) с наследуемой консолью. */
static int run_cmd(const char *cmd, DWORD timeout_ms, DWORD *exit_code)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    char buf[2048];
    snprintf(buf, sizeof buf, "%s", cmd);
    if (!CreateProcessA(NULL, buf, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return -2;
    int rc = 0;
    if (WaitForSingleObject(pi.hProcess, timeout_ms) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        WaitForSingleObject(pi.hProcess, 5000);
        rc = -1;
    }
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    if (exit_code) *exit_code = code;
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return rc;
}

/* Скачивает пакет из релиза openwrt-preview в %TEMP% (curl.exe есть
 * в Windows 10/11). ext — с точкой: ".apk" / ".ipk". 0 = успех. */
static int download_pkg(const char *series, const char *tgt_dash,
                        const char *ext, char *out_path, size_t pathcap,
                        char *out_name, size_t namecap)
{
    char curl[MAX_PATH];
    if (!SearchPathA(NULL, "curl.exe", NULL, MAX_PATH, curl, NULL))
        return -1;
    char tmp[MAX_PATH];
    if (!GetTempPathA(MAX_PATH, tmp)) return -1;

    snprintf(out_name, namecap, "wilyscout-%s-%s%s", series, tgt_dash, ext);
    snprintf(out_path, pathcap, "%s%s", tmp, out_name);

    char url[600];
    snprintf(url, sizeof url,
             "https://github.com/kos19191/warp-scout-src/releases/"
             "download/openwrt-preview/%s", out_name);

    char cmd[MAX_PATH + 900];
    snprintf(cmd, sizeof cmd,
             "\"%s\" -fsSL --connect-timeout 15 -m 600 -o \"%s\" \"%s\"",
             curl, out_path, url);

    printf("Качаю %s с GitHub ...\n", out_name);
    DWORD code = 1;
    if (run_cmd(cmd, 660000, &code) != 0 || code != 0) {
        DeleteFileA(out_path);
        return -1;
    }
    HANDLE h = CreateFileA(out_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    LARGE_INTEGER sz;
    BOOL ok = GetFileSizeEx(h, &sz);
    CloseHandle(h);
    if (!ok || sz.QuadPart <= 0) {
        DeleteFileA(out_path);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------ логика */

static const char PROBE_SCRIPT[] =
    ". /etc/openwrt_release 2>/dev/null\n"
    "echo WS_RELEASE=${DISTRIB_RELEASE:-unknown}\n"
    "echo WS_TARGET=${DISTRIB_TARGET:-unknown}\n"
    "if command -v apk >/dev/null 2>&1; then echo WS_PM=apk; "
    "elif command -v opkg >/dev/null 2>&1; then echo WS_PM=opkg; "
    "else echo WS_PM=none; fi\n"
    "if command -v wilyscoutd >/dev/null 2>&1; then echo WS_HAVE=1; "
    "else echo WS_HAVE=0; fi\n"
    "echo WS_DONE=1\n";

static int field(const char *buf, const char *key, char *out, size_t cap)
{
    size_t klen = strlen(key);
    const char *p = buf;
    while (p && *p) {
        const char *e = strchr(p, '\n');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if (len > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            size_t vlen = len - klen - 1;
            if (vlen >= cap) vlen = cap - 1;
            memcpy(out, p + klen + 1, vlen);
            out[vlen] = 0;
            return 1;
        }
        p = e ? e + 1 : NULL;
    }
    return 0;
}

int main(void)
{
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    green();
    printf("=== Установщик WilyScout для OpenWrt ===\n");
    reset();
    printf("Подключусь к роутеру, определю версию, сам скачаю пакет\n");
    printf("из релиза GitHub и установлю. Пароль root понадобится дважды.\n\n");

    /* --- ssh --- */
    if (!find_ssh())
        die("OpenSSH-клиент не найден. Установите: Параметры → Приложения → "
            "Дополнительные компоненты → «Клиент OpenSSH».");

    /* --- шаг 1: IP --- */
    printf("\nШаг 1/4. IP роутера [Enter — %s]:\n> ", g_ip);
    char ip[80] = "";
    if (fgets(ip, sizeof ip, stdin)) {
        trim(ip);
        if (ip[0]) {
            if (!valid_host(ip)) die("некорректный адрес (допустимы буквы, цифры, . и -)");
            snprintf(g_ip, sizeof g_ip, "%s", ip);
        }
    }

    /* --- шаг 2: проба --- */
    printf("\nШаг 2/4. Проверяю роутер %s ...\n", g_ip);
    printf("(сейчас консоль спросит пароль root — введите его)\n");
    yellow();
    printf("-> ");
    reset();
    fflush(stdout);

    char probe_out[8192] = "";
    DWORD code = 0;
    int prc = run_ssh(PROBE_SCRIPT, strlen(PROBE_SCRIPT), 1,
                      probe_out, sizeof probe_out, 120000, &code);
    if (prc == -1) die("таймаут подключения: проверьте IP и сеть");
    if (prc != 0) die("не удалось запустить ssh");
    if (code == 255 || code != 0) {
        red();
        printf("SSH не подключился (код %lu).\n", (unsigned long)code);
        reset();
        printf("Проверьте: IP верный? пароль root верный? SSH-доступ включён?\n");
        wait_key();
        return 1;
    }

    char rel[64] = "unknown", tgt[64] = "unknown", pm[16] = "none", have[8] = "0";
    field(probe_out, "WS_RELEASE", rel, sizeof rel);
    field(probe_out, "WS_TARGET", tgt, sizeof tgt);
    field(probe_out, "WS_PM", pm, sizeof pm);
    field(probe_out, "WS_HAVE", have, sizeof have);
    if (strcmp(tgt, "unknown") == 0 || strcmp(pm, "none") == 0)
        die("не похоже на OpenWrt (нет /etc/openwrt_release или apk/opkg)");

    printf("Обнаружено: OpenWrt %s, таргет %s, менеджер %s, wilyscoutd: %s\n",
           rel, tgt, pm, have[0] == '1' ? "уже установлен" : "не установлен");

    if (strcmp(pm, "opkg") == 0 && strncmp(rel, "24.10", 5) != 0) {
        red();
        printf("У вас OpenWrt %s (opkg), а сборки есть только под 24.10 и 25.12.\n", rel);
        reset();
        printf("Обновите прошивку до 25.12 (apk) — или напишите мне модель,\n");
        printf("добавлю вашу версию в CI.\n");
        wait_key();
        return 1;
    }

    char tgt_dash[80];
    size_t td = 0;
    for (size_t i = 0; tgt[i] && td + 1 < sizeof tgt_dash; i++)
        tgt_dash[td++] = (tgt[i] == '/') ? '-' : tgt[i];
    tgt_dash[td] = 0;

    const char *ext = (strcmp(pm, "apk") == 0) ? ".apk" : ".ipk";
    const char *series = (strcmp(pm, "apk") == 0) ? "25.12" : "24.10";

    /* --- шаг 3: пакет — сам из релиза, папка только запасной путь --- */
    printf("\nШаг 3/4. Добываю пакет wilyscout-%s-%s%s ...\n",
           series, tgt_dash, ext);
    wchar_t full[MAX_PATH];
    char name[260] = "";
    char dl_path[MAX_PATH] = "";
    char dl_name[260] = "";

    if (download_pkg(series, tgt_dash, ext, dl_path, sizeof dl_path,
                     dl_name, sizeof dl_name) == 0) {
        green();
        printf("Скачано из релиза: %s\n", dl_name);
        reset();
        to_wide(dl_path, full, MAX_PATH);
        snprintf(name, sizeof name, "%s", dl_name);
    } else {
        yellow();
        printf("Сам не скачал (нужны curl.exe и доступ к github.com).\n");
        reset();
        printf("Укажите папку с файлами с релиза:\n");
        char defdir[MAX_PATH] = "";
        char up[MAX_PATH];
        if (GetEnvironmentVariableA("USERPROFILE", up, MAX_PATH) > 0) {
            snprintf(defdir, sizeof defdir, "%s\\Downloads", up);
            if (GetFileAttributesA(defdir) == INVALID_FILE_ATTRIBUTES)
                defdir[0] = 0;
        }
        printf("Папка с файлами wilyscout (Enter — %s):\n> ",
               defdir[0] ? defdir : "текущая");
        char dir[1024] = "";
        if (!fgets(dir, sizeof dir, stdin)) die("нет ввода");
        trim(dir);
        if (!dir[0]) {
            if (defdir[0]) snprintf(dir, sizeof dir, "%s", defdir);
            else {
                GetCurrentDirectoryA(sizeof dir, dir);
            }
        }
        to_wide(dir, g_wdir, MAX_PATH);
        if (GetFileAttributesW(g_wdir) == INVALID_FILE_ATTRIBUTES ||
            !(GetFileAttributesW(g_wdir) & FILE_ATTRIBUTE_DIRECTORY))
            die("папка не найдена");

        scan_files();
        if (!g_nfiles) {
            red();
            printf("В папке нет файлов wilyscout-*.apk / wilyscout-*.ipk.\n");
            printf("Скачайте их с GitHub: ");
            reset();
            printf("https://github.com/kos19191/warp-scout-src/releases/tag/openwrt-preview\n");
            printf("и укажите эту папку — либо дайте установщику доступ к интернет,\n");
            printf("чтобы он скачал пакет сам.\n");
            wait_key();
            return 1;
        }
        printf("Найдено файлов: %d\n", g_nfiles);
        for (int i = 0; i < g_nfiles && i < 12; i++) {
            char n[260];
            to_utf8(g_files[i], n, sizeof n);
            printf("  - %s\n", n);
        }

        int idx = pick_file(tgt_dash, ext, series);
        if (idx < 0) idx = pick_file(tgt_dash, ext, NULL);
        if (idx < 0) {
            red();
            printf("Не нашёл файл для таргета %s (%s).\n", tgt_dash, ext);
            reset();
            printf("Ожидалось имя вида: wilyscout-%s-%s%s\n",
                   series, tgt_dash, ext);
            printf("Напишите мне таргет «%s» — я соберу его в CI.\n", tgt);
            wait_key();
            return 1;
        }
        {
            char n[260];
            to_utf8(g_files[idx], n, sizeof n);
            printf("Подходит файл: %s\n", n);
        }
        swprintf(full, MAX_PATH, L"%s\\%s", g_wdir, g_files[idx]);
        to_utf8(g_files[idx], name, sizeof name);
    }

    /* --- шаг 4: установка --- */
    size_t flen = 0;
    unsigned char *fdata = read_file_w(full, &flen);
    if (!fdata) die("не удалось прочитать файл пакета");
    size_t b64len = 0;
    char *b64 = b64_encode(fdata, flen, &b64len);
    free(fdata);
    if (!b64) die("не хватило памяти");

    size_t script_cap = b64len + 4096;
    char *script = malloc(script_cap);
    if (!script) die("память");
    snprintf(script, script_cap,
             "set -e\n"
             "N='%s'\n"
             "base64 -d > \"/tmp/$N\" <<'WSB64EOF'\n"
             "%s"
             "WSB64EOF\n"
             "if [ '%s' = apk ]; then\n"
             "  apk add --allow-untrusted \"/tmp/$N\"\n"
             "else\n"
             "  opkg update\n"
             "  opkg install --force-reinstall \"/tmp/$N\"\n"
             "fi\n"
             /* пункт меню LuCI требует luci-lua-runtime — обязательно;
              * при неудаче exit6 (никаких ручных команд после установщика) */
             "if command -v apk >/dev/null 2>&1; then\n"
             "  apk add luci-lua-runtime >/dev/null 2>&1 || { echo WS_RUNTIME=0; exit 6; }\n"
             "else\n"
             "  (opkg update >/dev/null 2>&1 && opkg install luci-lua-runtime >/dev/null 2>&1) || { echo WS_RUNTIME=0; exit 6; }\n"
             "fi\n",
             /* LuCI: сброс кеша меню + перезапуск веб-сервера */
             "rm -f /tmp/luci-indexcache* 2>/dev/null || true\n"
             "rm -rf /tmp/luci-modulecache 2>/dev/null || true\n"
             "if [ -x /etc/init.d/uhttpd ]; then /etc/init.d/uhttpd restart >/dev/null 2>&1 || true; fi\n"
             /* настройки под сценарий «всё через LuCI» */
             "if [ -f /etc/config/wilyscout ]; then\n"
             "  uci -q set wilyscout.main.panel_bind='127.0.0.1'\n"
             "  uci -q set wilyscout.main.dry_run='0'\n"
             "  uci -q commit wilyscout\n"
             "fi\n"
             "/etc/init.d/wilyscout enable\n"
             "/etc/init.d/wilyscout stop >/dev/null 2>&1 || true\n"
             "/etc/init.d/wilyscout start\n"
             "sleep 1\n"
             "if ! command -v wilyscoutd >/dev/null 2>&1; then\n"
             "  echo WS_FAIL=1\n"
             "  exit 4\n"
             "fi\n"
             /* маркеры свежего пакета: контроллер + view + шаблонный рантайм */
             "if grep -q os.getenv /usr/lib/lua/luci/controller/wilyscout.lua 2>/dev/null && "
             "test -f /usr/lib/lua/luci/view/wilyscout/index.htm && "
             "test -f /usr/lib/lua/luci/template.lua; then\n"
             "  echo WS_OK=1\n"
             "else\n"
             "  echo WS_STALE=1\n"
             "  exit 5\n"
             "fi\n",
             name, b64, pm);
    free(b64);

    printf("\nШаг 4/4. Устанавливаю %s ...\n", name);
    printf("(снова спросит пароль root)\n");
    yellow();
    printf("-> ");
    reset();
    fflush(stdout);

    DWORD icode = 0;
    int irc = run_ssh(script, strlen(script), 0, NULL, 0, 600000, &icode);
    free(script);
    if (irc == -1) die("установка не уложилась в 10 минут");
    if (icode == 255) {
        red();
        printf("SSH-сессия оборвалась (код 255) — пароль или сеть.\n");
        reset();
        wait_key();
        return 1;
    }
    if (icode == 5) {
        red();
        printf("На роутере осталась старая копия пакета — обновление не применилось.\n");
        reset();
        printf("Удалите её и запустите установщик ещё раз (он скачает свежий файл):\n");
        if (strcmp(pm, "apk") == 0)
            printf("  ssh root@%s \"apk del wilyscout\"\n", g_ip);
        else
            printf("  ssh root@%s \"opkg remove wilyscout\"\n", g_ip);
        wait_key();
        return 1;
    }
    if (icode == 6) {
        red();
        printf("Роутер не смог поставить luci-lua-runtime — без него пункт\n");
        printf("меню LuCI не появится. Проверьте интернет роутера\n");
        printf("(Software → Update lists) и запустите установщик ещё раз.\n");
        reset();
        wait_key();
        return 1;
    }
    if (icode != 0) {
        red();
        printf("Установка завершилась с ошибкой (код %lu).\n", (unsigned long)icode);
        reset();
        printf("Что проверить:\n");
        printf("  - есть ли у роутера доступ в интернет (apk/opkg качает\n");
        printf("    зависимости: kmod-wireguard, curl, wireguard-tools);\n");
        printf("  - журнал: logread -e wilyscoutd\n");
        printf("Пришлите мне текст ошибки выше — разберёмся.\n");
        wait_key();
        return 1;
    }

    green();
    printf("\n*** ГОТОВО: WilyScout установлен и служба запущена! ***\n");
    reset();
    printf("\nДальше:\n");
    printf("  1. Откройте LuCI:        http://%s/  ->  \xd0\xa1\xd0\xb5\xd1\x80\xd0\xb2\xd0\xb8\xd1\x81\xd1\x8b -> WilyScout\n", g_ip);
    printf("  2. Нажмите «Подключить» — подбор точек и туннель.\n");
    printf("  3. По умолчанию трафик не трогается, пока вы сами не\n");
    printf("     подключите. Автозапуск — в Настройках панели.\n");
    printf("\nУстановлено автоматически: пакет, luci-lua-runtime (меню),\n");
    printf("сброс кеша LuCI, панель закрыта на 127.0.0.1 (вход через LuCI).\n");
    printf("Если пункта «WilyScout» нет — откройте Software и доустановите\n");
    printf("luci-lua-runtime, затем обновите страницу.\n");
    printf("\nЕсли панель не открывается: ssh root@%s, затем logread -e wilyscoutd\n",
           g_ip);
    wait_key();
    return 0;
}
