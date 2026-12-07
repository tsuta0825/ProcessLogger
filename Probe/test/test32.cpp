// x86 プローブ (PLProbe32.dll) の自己注入テスト。
// 同一プロセス内に共有メモリを用意し、testlib.dll を読み込んで PLProbe32 を注入し、
// 各関数を呼んで「戻り値が壊れない (= レジスタ/スタック/浮動小数 透過)」「例外で落ちない」
// 「記録(CALL/RET/UNWIND)が取れる」ことを確認する。
//   usage: test32 <PLProbe32.dll path> <testlib.dll path>
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include "../shm.h"

#pragma comment(lib, "dbghelp.lib")

typedef DWORD (WINAPI *ProbeStartFn)(LPVOID);

// 実際の GUI と同じく、別スレッドで共有メモリを連続ドレインする消費者。
static PlHeader* g_h; static PlRecord* g_ring; static long g_mask;
static volatile long g_stopDrain;
static long g_calls, g_rets, g_unwinds; static long g_maxDepth;
static DWORD WINAPI Drainer(LPVOID)
{
    long readIdx = 0;
    for (;;) {
        long w = (long)g_h->writeIdx;
        while (readIdx < w) {
            PlRecord* r = &g_ring[readIdx & g_mask];
            for (int s = 0; r->seq != (uint64_t)readIdx + 1 && s < 2000000; s++) {}
            if (r->kind == PL_REC_CALL) g_calls++;
            else if (r->kind == PL_REC_RET) g_rets++; else g_unwinds++;
            if (r->depth > (uint32_t)g_maxDepth) g_maxDepth = r->depth;
            readIdx++;
            g_h->readIdx = readIdx;            // 消費者が読み進めた印 (バックプレッシャ解除)
        }
        g_h->heartbeat = GetTickCount64();     // 生存印 (ウォッチドッグ対策)
        if (g_stopDrain && readIdx >= (long)g_h->writeIdx) break;
        Sleep(1);
    }
    return 0;
}

static const char* kFuncs[] = {
    // exports
    "Add", "Fib", "FMul", "ManyArgs", "ThrowCatch", "SehTest", "SpinUs", "Greet",
    // internal (static) — PDB から解決
    "internal_square", "internal_fib", "internal_many", "internal_fmul",
    "internal_thrower", "internal_middle", "internal_av", "internal_av_outer", "internal_len",
};
static const int kN = (int)(sizeof(kFuncs) / sizeof(kFuncs[0]));

int main(int argc, char** argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) { printf("usage: test32 <probe32.dll> <testlib.dll>\n"); return 2; }
    const char* probePath = argv[1];
    const char* libPath = argv[2];

    // 1) testlib を先に読み込む (ProbeStart の「既に読み込み済み」経路で同期フック)
    HMODULE lib = LoadLibraryA(libPath);
    if (!lib) { printf("LoadLibrary(testlib) failed %lu\n", GetLastError()); return 3; }
    uintptr_t libBase = (uintptr_t)lib;

    // 2) PDB からRVA を解決
    HANDLE proc = GetCurrentProcess();
    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES);
    SymInitialize(proc, NULL, FALSE);
    DWORD64 modBase = SymLoadModuleEx(proc, NULL, libPath, NULL, (DWORD64)libBase, 0, NULL, 0);
    (void)modBase;

    uint32_t rvas[kN]; int rvaOf[kN];
    for (int i = 0; i < kN; i++) {
        char buf[sizeof(SYMBOL_INFO) + 256];
        SYMBOL_INFO* si = (SYMBOL_INFO*)buf;
        si->SizeOfStruct = sizeof(SYMBOL_INFO); si->MaxNameLen = 256;
        if (SymFromName(proc, kFuncs[i], si) && si->Address) {
            rvas[i] = (uint32_t)((uintptr_t)si->Address - libBase);
        } else {
            rvas[i] = 0; // 解決できず
        }
        rvaOf[i] = (int)rvas[i];
        printf("  %-18s rva=0x%X\n", kFuncs[i], rvas[i]);
    }

    // 3) 共有メモリを用意
    const uint32_t HEADER = 2048;
    uint32_t funcBytes = (uint32_t)((kN * 8 + 63) & ~63);
    uint32_t ringOff = HEADER + funcBytes;
    uint64_t capacity = 1u << 16;
    uint64_t total = (uint64_t)ringOff + capacity * sizeof(PlRecord);

    char mapName[64];
    sprintf_s(mapName, "Local\\ProcessLoggerProbe_%u", GetCurrentProcessId());
    printf("total=%llu\n", total);
    HANDLE map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                    (DWORD)(total >> 32), (DWORD)(total & 0xFFFFFFFF), mapName);
    if (!map) { printf("CreateFileMapping failed %lu\n", GetLastError()); return 4; }
    uint8_t* base = (uint8_t*)MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (!base) { printf("MapViewOfFile failed %lu\n", GetLastError()); return 4; }
    printf("map ok base=%p\n", base);
    PlHeader* h = (PlHeader*)base;
    h->magic = PL_SHM_MAGIC; h->version = PL_SHM_VERSION;
    h->headerSize = ringOff; h->recordSize = sizeof(PlRecord); h->capacity = capacity;
    h->funcCount = kN; h->funcOffset = HEADER;
    wcscpy_s(h->dllName, 260, L"testlib.dll");
    PlFunc* funcs = (PlFunc*)(base + HEADER);
    for (int i = 0; i < kN; i++) { funcs[i].rva = rvas[i]; funcs[i].status = 0; }
    h->consumerState = PL_CONSUMER_ACTIVE;
    h->heartbeat = GetTickCount64();

    // 4) プローブを注入
    printf("header filled; loading probe...\n");
    HMODULE pm = LoadLibraryA(probePath);
    if (!pm) { printf("LoadLibrary(probe) failed %lu\n", GetLastError()); return 5; }
    ProbeStartFn start = (ProbeStartFn)GetProcAddress(pm, "ProbeStart");
    if (!start) { printf("ProbeStart not found\n"); return 5; }
    printf("calling ProbeStart...\n");
    printf("libBase=%p probeBase=%p\n", (void*)libBase, (void*)pm);
    DWORD rc = start(map);
    printf("ProbeStart rc=%lu\n", rc);

    // HOOKED になるまで待つ
    for (int i = 0; i < 200 && h->probeState != PL_PROBE_HOOKED; i++) { h->heartbeat = GetTickCount64(); Sleep(10); }
    wprintf(L"probeState=%u hooked=%u failed=%u msg=%s\n", h->probeState, h->hookedCount, h->failedCount, h->message);

    // 5) 関数を呼ぶ (戻り値が正しいか = 透過性/非破壊の確認)
    typedef int (*AddFn)(int,int); typedef int (*FibFn)(int);
    typedef double (*FMulFn)(double,double); typedef long long (*ManyFn)(long long);
    typedef int (*TcFn)(int); typedef int (*SehFn)(int); typedef void (*SpinFn)(int);
    AddFn Add = (AddFn)GetProcAddress(lib, "Add");
    FibFn Fib = (FibFn)GetProcAddress(lib, "Fib");
    FMulFn FMul = (FMulFn)GetProcAddress(lib, "FMul");
    ManyFn ManyArgs = (ManyFn)GetProcAddress(lib, "ManyArgs");
    TcFn ThrowCatch = (TcFn)GetProcAddress(lib, "ThrowCatch");
    SehFn SehTest = (SehFn)GetProcAddress(lib, "SehTest");
    SpinFn SpinUs = (SpinFn)GetProcAddress(lib, "SpinUs");

    // 消費者スレッドを起動 (実運用の GUI と同じく連続ドレイン)
    g_h = h; g_ring = (PlRecord*)(base + ringOff); g_mask = (long)(capacity - 1);
    HANDLE drainTh = CreateThread(NULL, 0, Drainer, NULL, 0, NULL);

    int ok = 0, bad = 0;
    #define CHECK(expr, want) do { printf("  calling %s ...\n", #expr); auto _v = (expr); if (_v == (want)) { ok++; printf("    OK %s = %lld\n", #expr, (long long)_v); } else { bad++; printf("  NG %s = %lld (want %lld)\n", #expr, (long long)_v, (long long)(want)); } } while(0)
    __try {
    CHECK(Add(3, 4), 13);                 // internal_square(3)=9 +4
    CHECK(Fib(10), 55);
    CHECK(ManyArgs(1), 1+2*2+3*3+4*4+5*5+6*6+7*7+8*8); // internal_many(1..8)
    CHECK(ThrowCatch(1), -1);             // C++ 例外が内部関数を突き抜け、catch
    CHECK(ThrowCatch(0), 8);              // 例外なし: internal_middle(0)=internal_thrower(0)+1=7+1=8
    CHECK(SehTest(1), -2);                // アクセス違反 SEH
    CHECK(SehTest(0), 12);               // 正常: internal_av_outer(&5)= (5+1)*2=12
    printf("  calling FMul ...\n");
    double fm = FMul(2.0, 3.0);           // internal_fmul(2,3)=2*3+0.5=6.5
    if (fm == 6.5) { ok++; printf("    OK FMul=%f\n", fm); } else { bad++; printf("  NG FMul(2,3)=%f (want 6.5)\n", fm); }
    printf("  calling SpinUs ...\n");
    SpinUs(100);

    // 多めに Fib を回して再帰/件数/バックプレッシャを確認 (消費者が連続ドレイン)
    printf("  looping Fib(8) x20000 ...\n");
    volatile long long acc = 0;
    for (int i = 0; i < 20000; i++) acc += Fib(8);
    (void)acc;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("  *** EXCEPTION 0x%08lX during calls ***\n", GetExceptionCode());
        bad += 1000;
    }

    // 6) 消費者を止めて集計
    Sleep(50);
    g_stopDrain = 1;
    WaitForSingleObject(drainTh, 5000);
    CloseHandle(drainTh);
    printf("CALL=%ld RET=%ld UNWIND=%ld maxDepth=%ld dropped=%lld  (CALL == RET+UNWIND ? %s)\n",
           g_calls, g_rets, g_unwinds, g_maxDepth, (long long)h->dropped,
           (g_calls == g_rets + g_unwinds) ? "yes" : "NO");
    printf("RESULT: ok=%d bad=%d\n", ok, bad);

    // 7) 切り離し
    h->consumerState = PL_CONSUMER_STOP;
    for (int i = 0; i < 300 && h->probeState != PL_PROBE_DETACHED; i++) { h->heartbeat = GetTickCount64(); Sleep(10); }
    printf("final probeState=%u\n", h->probeState);
    return bad == 0 ? 0 : 1;
}
