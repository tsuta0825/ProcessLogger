// 動作確認用 DLL: Export 関数と内部 (非公開) 関数を持つ
#include <windows.h>
#include <string.h>
#include <stdexcept>

#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

static NOINLINE int internal_square(int x) { return x * x; }

static NOINLINE int internal_fib(int n) { return n < 2 ? n : internal_fib(n - 1) + internal_fib(n - 2); }

static NOINLINE size_t internal_len(const char* s) { return strlen(s); }

extern "C" __declspec(dllexport) int Add(int a, int b) { return internal_square(a) + b; }

extern "C" __declspec(dllexport) int Fib(int n) { return internal_fib(n); }

extern "C" __declspec(dllexport) size_t Greet(const char* name, const wchar_t* wname)
{
    OutputDebugStringA("Greet called");
    return internal_len(name) + wcslen(wname);
}

// ---- スタック渡しの引数 (第 5 引数以降) ----
static NOINLINE long long internal_many(long long a, long long b, long long c, long long d,
                                        long long e, long long f, long long g, long long h)
{
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8;
}

extern "C" __declspec(dllexport) long long ManyArgs(long long base)
{
    return internal_many(base, base + 1, base + 2, base + 3, base + 4, base + 5, base + 6, base + 7);
}

// ---- 浮動小数点 (XMM レジスタ) ----
static NOINLINE double internal_fmul(double a, double b) { return a * b + 0.5; }

extern "C" __declspec(dllexport) double FMul(double a, double b) { return internal_fmul(a, b); }

// ---- C++ 例外が内部関数を突き抜ける ----
static NOINLINE int internal_thrower(int n)
{
    if (n > 0) throw std::runtime_error("boom");
    return 7;
}

static NOINLINE int internal_middle(int n) { return internal_thrower(n) + 1; }

extern "C" __declspec(dllexport) int ThrowCatch(int n)
{
    try {
        return internal_middle(n);
    } catch (const std::exception&) {
        return -1;
    }
}

// ---- SEH (アクセス違反) が内部関数を突き抜ける ----
#ifdef _MSC_VER
static NOINLINE int internal_av(volatile int* p) { return *p + 1; }

static NOINLINE int internal_av_outer(volatile int* p) { return internal_av(p) * 2; }

extern "C" __declspec(dllexport) int SehTest(int bad)
{
    int x = 5;
    __try {
        return internal_av_outer(bad ? nullptr : &x);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -2;
    }
}
#endif

// ---- 指定したマイクロ秒だけ空回りする (処理時間の精度確認) ----
extern "C" __declspec(dllexport) void SpinUs(int us)
{
    LARGE_INTEGER f, s, n;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&s);
    long long end = s.QuadPart + f.QuadPart * us / 1000000;
    do QueryPerformanceCounter(&n); while (n.QuadPart < end);
}

BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID) { return TRUE; }
