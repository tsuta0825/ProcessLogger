// プローブ方式の確認用 exe
//   testbench.exe check            : 引数・戻り値・例外の確認 (結果を表示)
//   testbench.exe bench <N>        : Add を N 回呼んで 1 回あたりの時間を表示
//   testbench.exe spin             : SpinUs(100)x50, SpinUs(1000)x10
//   testbench.exe loop <秒> [間隔ms] : 2 スレッドで Fib(8) を呼び続ける (あとから接続する確認用)
//   testbench.exe threads <T> <N>  : T スレッドで Add を N 回ずつ
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int(__cdecl* AddFn)(int, int);
typedef int(__cdecl* FibFn)(int);
typedef long long(__cdecl* ManyFn)(long long);
typedef double(__cdecl* FMulFn)(double, double);
typedef int(__cdecl* IntFn)(int);
typedef void(__cdecl* SpinFn)(int);

static HMODULE g_lib;
static AddFn pAdd;
static FibFn pFib;
static volatile long g_stop;
static int g_interval;
static int g_n;
static volatile long long g_calls;

static double NowSec()
{
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / f.QuadPart;
}

static DWORD WINAPI LoopThread(LPVOID)
{
    while (!g_stop) {
        pFib(8);
        InterlockedIncrement64(&g_calls);
        if (g_interval) Sleep(g_interval);
    }
    return 0;
}

static DWORD WINAPI AddThread(LPVOID)
{
    int s = 0;
    for (int i = 0; i < g_n; i++) s += pAdd(i & 7, 1);
    return (DWORD)s;
}

int main(int argc, char** argv)
{
    const char* mode = argc > 1 ? argv[1] : "check";
    g_lib = LoadLibraryA("testlib.dll");
    if (!g_lib) { printf("LoadLibrary failed %lu\n", GetLastError()); return 1; }
    pAdd = (AddFn)GetProcAddress(g_lib, "Add");
    pFib = (FibFn)GetProcAddress(g_lib, "Fib");

    if (!strcmp(mode, "check")) {
        freopen("testbench_check.txt", "w", stdout);   // 新コンソールだと出力が見えないのでファイルへ
        auto many = (ManyFn)GetProcAddress(g_lib, "ManyArgs");
        auto fmul = (FMulFn)GetProcAddress(g_lib, "FMul");
        auto thr = (IntFn)GetProcAddress(g_lib, "ThrowCatch");
        auto seh = (IntFn)GetProcAddress(g_lib, "SehTest");
        printf("Add(3,4)=%d\n", pAdd(3, 4));
        printf("Fib(10)=%d\n", pFib(10));
        printf("ManyArgs(10)=%lld\n", many(10));
        printf("FMul(1.5,4)=%.3f\n", fmul(1.5, 4.0));
        printf("ThrowCatch(0)=%d\n", thr(0));
        printf("ThrowCatch(1)=%d\n", thr(1));
        if (seh) {
            printf("SehTest(0)=%d\n", seh(0));
            printf("SehTest(1)=%d\n", seh(1));
        }
        printf("Add(5,1)=%d\n", pAdd(5, 1));
    } else if (!strcmp(mode, "bench")) {
        freopen("testbench_check.txt", "w", stdout);
        int n = argc > 2 ? atoi(argv[2]) : 1000000;
        int s = 0;
        double t0 = NowSec();
        for (int i = 0; i < n; i++) s += pAdd(i & 7, 1);
        double t1 = NowSec();
        printf("bench n=%d total=%.3fms per_call=%.1fns sum=%d\n", n, (t1 - t0) * 1e3, (t1 - t0) * 1e9 / n, s);
    } else if (!strcmp(mode, "spin")) {
        auto spin = (SpinFn)GetProcAddress(g_lib, "SpinUs");
        for (int i = 0; i < 50; i++) spin(100);
        for (int i = 0; i < 10; i++) spin(1000);
        printf("spin done\n");
    } else if (!strcmp(mode, "loop")) {
        int sec = argc > 2 ? atoi(argv[2]) : 5;
        g_interval = argc > 3 ? atoi(argv[3]) : 1;
        HANDLE th[2];
        for (int i = 0; i < 2; i++) th[i] = CreateThread(nullptr, 0, LoopThread, nullptr, 0, nullptr);
        Sleep(sec * 1000);
        g_stop = 1;
        WaitForMultipleObjects(2, th, TRUE, INFINITE);
        printf("loop calls=%lld\n", g_calls);
    } else if (!strcmp(mode, "threads")) {
        int t = argc > 2 ? atoi(argv[2]) : 4;
        g_n = argc > 3 ? atoi(argv[3]) : 100000;
        HANDLE th[64];
        if (t > 64) t = 64;
        double t0 = NowSec();
        for (int i = 0; i < t; i++) th[i] = CreateThread(nullptr, 0, AddThread, nullptr, 0, nullptr);
        WaitForMultipleObjects(t, th, TRUE, INFINITE);
        double t1 = NowSec();
        printf("threads t=%d n=%d total=%.3fms\n", t, g_n, (t1 - t0) * 1e3);
    }
    fflush(stdout);
    return 0;
}
