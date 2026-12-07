// ProcessLogger プローブ DLL (x64)
//
// 対象プロセスに読み込まれ、ProcessLogger が作った共有メモリ
//   Local\ProcessLoggerProbe_<pid>
// から「対象 DLL の名前」と「フックする関数の RVA」を受け取り、
// MinHook で各関数の先頭を中継コード (stub.asm) へのジャンプに書き換える。
// 呼び出し・戻り・例外での巻き戻しを共有メモリのリングバッファへ書く。
//
// 使い方: LoadLibraryW でこの DLL を読み込ませたあと、
//         エクスポート関数 ProbeStart をリモートスレッドで呼ぶ。
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <unordered_map>
#include "shm.h"
#include "MinHook.h"

#if defined(_M_IX86)
// x86 では __stdcall の dllexport 名が装飾される (_ProbeStart@4)。注入側は "ProbeStart" で
// 探すため、装飾なしの名前でエクスポートし直す。(スレッド入口なので __stdcall は維持する。)
#pragma comment(linker, "/EXPORT:ProbeStart=_ProbeStart@4")
#endif

// ---------------------------------------------------------------- 関数ごとの情報
struct FuncCtx {
    void* trampoline;        // +0 元の関数 (stub.asm が [r10] を call する)
    volatile uint32_t id;    // 関数テーブルの添字
    volatile uint32_t gen;   // どの記録セッションのものか
    void* target;
    void* stub;
};

extern "C" void ProbeEnter();     // stub.asm の入口 (per-func スタブが jmp してくる)
#ifndef _M_X64
extern "C" void ProbeReturn();    // x86: 末尾呼び出しの検出に戻り先スロットの値と比較する
#endif

// ローダーロック (MinHook の実行をローダーと直列化し、デッドロックを防ぐ)
typedef LONG(NTAPI* PL_LdrLock)(ULONG flags, ULONG* disp, ULONG_PTR* cookie);
typedef LONG(NTAPI* PL_LdrUnlock)(ULONG flags, ULONG_PTR cookie);
static PL_LdrLock g_LdrLock;
static PL_LdrUnlock g_LdrUnlock;

struct LoaderLockGuard {
    ULONG_PTR cookie = 0; bool held = false;
    LoaderLockGuard() {
        if (g_LdrLock) { ULONG disp = 0; if (g_LdrLock(0, &disp, &cookie) == 0) held = true; }
    }
    ~LoaderLockGuard() { if (held && g_LdrUnlock) g_LdrUnlock(0, cookie); }
};

// ---------------------------------------------------------------- 状態
static PlHeader* volatile g_hdr;
static PlFunc* g_funcs;
static PlRecord* g_ring;
static uint64_t g_mask;
static volatile uint32_t g_gen = 1;
static bool g_useTsc;
static SRWLOCK g_lock = SRWLOCK_INIT;
static HANDLE g_map;
static void* g_notifyCookie;
static bool g_mhInit;
static uint8_t* g_hookedBase;
static uint32_t g_hookedSize;
static std::unordered_map<void*, FuncCtx*>* g_ctxByTarget;
static bool g_skipEh;   // PL_SKIP_EH: 例外処理を持つ関数をフックしない保険モード
static void* g_veh;     // 一次例外ハンドラのハンドル

// スレッドごとのシャドウスタック。例外や longjmp で巻き戻された関数の「戻り」は
// ProbeOnExit が呼ばれないので、次の入口/戻りのときに frameRsp を比べて検出する。
struct ShadowFrame { FuncCtx* ctx; uintptr_t frameRsp; uintptr_t realRet; uint64_t tick; uint32_t depth; };
static constexpr int SHADOW_MAX = 4096;
static __declspec(thread) ShadowFrame t_stack[SHADOW_MAX];
static __declspec(thread) int t_sp;         // 次に積む位置 (= 現在の深さ)

// ローダーロック下では MinHook を呼べない (スレッド凍結でデッドロックする) ため、
// DLL 通知コールバックは要求を記録するだけにし、実際のフックは ControlThread で行う。
static volatile uint8_t* g_pendingLoadBase;
static volatile uint32_t g_pendingLoadSize;
static volatile uint8_t* g_pendingUnloadBase;
static volatile long g_pendingLoad;
static volatile long g_pendingUnload;
static HANDLE g_hookReq;    // 通知 → ControlThread
static HANDLE g_hookDone;   // ControlThread → 通知

static inline uint64_t Now()
{
    if (g_useTsc) return __rdtsc();
    LARGE_INTEGER q;
    QueryPerformanceCounter(&q);
    return (uint64_t)q.QuadPart;
}

#ifdef _M_X64
static inline uint32_t CurrentTid() { return __readgsdword(0x48); }   // TEB.ClientId.UniqueThread (x64)
#else
static inline uint32_t CurrentTid() { return __readfsdword(0x24); }   // TEB.ClientId.UniqueThread (x86)
#endif

static void SetMessage(const wchar_t* fmt, ...)
{
    PlHeader* h = g_hdr;
    if (!h) return;
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(h->message, _countof(h->message), _TRUNCATE, fmt, ap);
    va_end(ap);
}

// ---------------------------------------------------------------- リングバッファ
static inline PlRecord* Reserve(PlHeader* h, int64_t& idx)
{
    if (h->consumerState != PL_CONSUMER_ACTIVE) return nullptr;
    idx = InterlockedIncrement64((volatile LONGLONG*)&h->writeIdx) - 1;
    if ((uint64_t)(idx - h->readIdx) >= h->capacity) {
        // 満杯: 記録側が読み進めるまで待つ (記録の取りこぼしを避ける)
        for (int spin = 0; (uint64_t)(idx - h->readIdx) >= h->capacity; ++spin) {
            if (h->consumerState != PL_CONSUMER_ACTIVE) { InterlockedIncrement64((volatile LONGLONG*)&h->dropped); return nullptr; }
            if (spin < 64) _mm_pause(); else SwitchToThread();
        }
    }
    return &g_ring[idx & g_mask];
}

static inline void Commit(PlRecord* r, int64_t idx)
{
    _ReadWriteBarrier();
    r->seq = (uint64_t)idx + 1;   // x64 では通常のストアが順序どおりに見える
}

// ---------------------------------------------------------------- 記録の発行
static inline void EmitCall(PlHeader* h, FuncCtx* ctx, uint32_t depth, uint64_t t, const uint64_t* regs, uint64_t caller)
{
    int64_t idx;
    if (PlRecord* r = Reserve(h, idx)) {
        r->time = t; r->tid = CurrentTid(); r->func = ctx->id;
        r->kind = PL_REC_CALL; r->depth = (uint16_t)depth;
        r->a[0] = regs[0]; r->a[1] = regs[1]; r->a[2] = regs[2]; r->a[3] = regs[3];
        r->caller = caller;
        Commit(r, idx);
    }
}

static inline void EmitExit(PlHeader* h, const ShadowFrame& f, uint64_t t, uint16_t kind, uint64_t rax)
{
    if (f.ctx->gen != g_gen) return;
    int64_t idx;
    if (PlRecord* r = Reserve(h, idx)) {
        r->time = t; r->tid = CurrentTid(); r->func = f.ctx->id;
        r->kind = kind; r->depth = (uint16_t)f.depth;
        r->a[0] = rax; r->a[1] = (kind == PL_REC_UNWIND) ? 0 : (t - f.tick); r->a[2] = 0; r->a[3] = 0;
        r->caller = 0;
        Commit(r, idx);
    }
}

// frameRsp より深い (= アドレスが小さい) 位置に残っているフレームは、例外などで戻りを
// 記録できなかったもの。巻き戻しとして発行してからスタックから取り除く。
static inline void UnwindAbandoned(PlHeader* h, uint64_t curFrameRsp, uint64_t t)
{
    while (t_sp > 0 && t_stack[t_sp - 1].frameRsp < curFrameRsp) {
        EmitExit(h, t_stack[t_sp - 1], t, PL_REC_UNWIND, 0);
        t_sp--;
    }
}

#ifdef _M_X64
// ProbeReturn の言語ハンドラ。非フレーム方式では対象関数の戻り先スロットを ProbeReturn に
// 差し替えているため、対象関数の中 (や、その下位) から例外が投げられて巻き戻ると、OS の
// 巻き戻しは本来の戻り先の代わりに ProbeReturn のアドレスにたどり着く。ここで控えておいた
// 本当の戻り先 (realRet) を使って、巻き戻しを本来の呼び出し元へ橋渡しする。
// これをしないと catch が見つからず対象プロセスが落ちる。
extern "C" EXCEPTION_DISPOSITION ProbeReturnHandler(
    PEXCEPTION_RECORD rec, void* establisherFrame, PCONTEXT ctx, PDISPATCHER_CONTEXT disp)
{
    // ProbeReturn 入口 (オフセット 0) では未だプロローグ未実行なので、
    // establisherFrame = この時点の Rsp = frameId + 8。
    uint64_t frameId = (uint64_t)establisherFrame - 8;

    // この frameId に対応するシャドウ要素を探す (通常は最上位付近)
    int i = t_sp - 1;
    while (i >= 0 && t_stack[i].frameRsp != frameId) i--;
    if (i < 0) return ExceptionContinueSearch;   // 不明: 既定動作に任せる (通常起きない)

    uint64_t realRet = t_stack[i].realRet;
    // 探索パスでは CollidedUnwind は無効 (STATUS_INVALID_DISPOSITION になる)。探索での
    // 橋渡しは VEH (ProbeVeh) が戻り先をアンスワップして済ませるので、ここは素通りさせる。
    if (!(rec->ExceptionFlags & EXCEPTION_UNWIND)) return ExceptionContinueSearch;

    // 実際に巻き戻す局面 (longjmp など VEH を通らない経路の保険)。この frame と、それより
    // 深い未回収 frame を巻き戻しとして発行して降ろし、本当の戻り先から続行させる。
    uint64_t t = Now();
    PlHeader* h = g_hdr;
    while (t_sp > i) {
        if (h) EmitExit(h, t_stack[t_sp - 1], t, PL_REC_UNWIND, 0);
        t_sp--;
    }
    ULONG64 imgBase = 0;
    PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(realRet, &imgBase, disp->HistoryTable);
    ctx->Rip = realRet;
    disp->ControlPc = realRet;
    disp->ImageBase = imgBase;
    disp->FunctionEntry = rf;
    return ExceptionCollidedUnwind;
}

// 一次 (first-chance) 例外ハンドラ。フレーム単位の巻き戻しが始まる前に動く。
// 非フレーム方式では保留中フレームの戻り先スロットが ProbeReturn を指しているため、
// そのままだと OS の巻き戻しが本当の戻り先を見失い catch を探せない。ここで保留中
// フレームの戻り先を本物に戻す(アンスワップ)ことで、巻き戻しは元のレイアウトどおりに
// 進み、対象アプリの例外処理が正しく動く。巻き戻された/生き残ったフレームの区別は、
// あとで次の入口/戻りのときに RSP を照合して UNWIND として回収する。
static LONG CALLBACK ProbeVeh(PEXCEPTION_POINTERS)
{
    for (int i = 0; i < t_sp; i++)
        *(uint64_t*)t_stack[i].frameRsp = t_stack[i].realRet;
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif // _M_X64

// ---------------------------------------------------------------- stub.asm から呼ばれる
// 入口。記録し、シャドウスタックへ積む。戻り先を差し替えてよいとき 1 を返す。
// (シャドウ満杯などで積めないときは 0 を返し、スタブは差し替えずに素通りさせる。
//  こうすれば ProbeReturn は必ず対応するシャドウ要素を持ち、本当の戻り先を復元できる。)
#ifdef _M_X64
extern "C" uint64_t ProbeOnEnter(FuncCtx* ctx, const uint64_t* regs, uint64_t frameId)
{
    uint64_t t = Now();
    if (t_sp >= SHADOW_MAX) return 0;   // 積めない: 戻り先を差し替えない (素通り)

    PlHeader* h = g_hdr;
    bool active = h && ctx->gen == g_gen;
    if (active) UnwindAbandoned(h, frameId, t);

    uint32_t depth = (uint32_t)t_sp + 1;
    uint64_t realRet = *(uint64_t*)frameId;             // 差し替え前なので本当の戻り先
    t_stack[t_sp++] = ShadowFrame{ ctx, frameId, realRet, t, depth };

    if (active) EmitCall(h, ctx, depth, t, regs, realRet);
    uint64_t start = Now();   // 処理時間はここから測る (記録処理の時間を含めない)
    t_stack[t_sp - 1].tick = start;
    return 1;
}

// 正常な戻り。シャドウを 1 つ降ろし、記録し、本当の戻り先を返す。
extern "C" uint64_t ProbeOnExit(uint64_t frameId, uint64_t rax)
{
    uint64_t t = Now();
    PlHeader* h = g_hdr;
    // この戻りより深い (アドレスが小さい) 未回収フレームを先に巻き戻しとして片付ける
    if (h) UnwindAbandoned(h, frameId, t);
    if (t_sp > 0 && t_stack[t_sp - 1].frameRsp == frameId) {
        ShadowFrame f = t_stack[--t_sp];
        if (h) EmitExit(h, f, t, PL_REC_RET, rax);
        return f.realRet;
    }
    // ここに来るのは想定外 (シャドウ不整合)。クラッシュを避けるため、スロットから
    // 本当の戻り先を読めない以上、最後に積んだものがあればそれを返す。
    if (t_sp > 0) { ShadowFrame f = t_stack[--t_sp]; if (h) EmitExit(h, f, t, PL_REC_RET, rax); return f.realRet; }
    return 0;
}
#else // x86

// 入口 (x86)。frameId = 戻り先スロットのアドレス (= 到達時 esp)。
extern "C" unsigned ProbeOnEnter(FuncCtx* ctx, const uint32_t* regs, uint32_t frameId)
{
    uint64_t t = Now();
    if (t_sp >= SHADOW_MAX) return 0;   // 積めない: 戻り先を差し替えない (素通り)

    PlHeader* h = g_hdr;
    bool active = h && ctx->gen == g_gen;
    if (active) UnwindAbandoned(h, frameId, t);

    uintptr_t realRet = *(uintptr_t*)(uintptr_t)frameId;   // 差し替え前なので本当の戻り先

    // 末尾呼び出し (tail call) 対策:
    //   /O2 の `return f(x);` は `jmp f` にされ、呼び出し元と戻り先スロットを共有する。
    //   呼び出し元がフック済みだと、このスロットは既に ProbeReturn に差し替わっている。
    //   二重スワップ/二重シャドウ (= 同じ frameId の重複) を作ると戻りが壊れて落ちるため、
    //   その場合は CALL だけ記録し、スワップもシャドウ追加もしない (素通り)。
    if (realRet == (uintptr_t)&ProbeReturn) {
        if (active) {
            uintptr_t trueRet = realRet;
            for (int i = t_sp - 1; i >= 0; --i)
                if (t_stack[i].frameRsp == (uintptr_t)frameId) { trueRet = t_stack[i].realRet; break; }
            uint64_t regs64[4] = { regs[0], regs[1], regs[2], regs[3] };
            EmitCall(h, ctx, (uint32_t)t_sp + 1, t, regs64, trueRet);
        }
        return 0;   // 既に ProbeReturn。スワップしない
    }

    uint32_t depth = (uint32_t)t_sp + 1;
    t_stack[t_sp++] = ShadowFrame{ ctx, (uintptr_t)frameId, realRet, t, depth };

    if (active) {
        uint64_t regs64[4] = { regs[0], regs[1], regs[2], regs[3] };
        EmitCall(h, ctx, depth, t, regs64, realRet);
    }
    uint64_t start = Now();
    t_stack[t_sp - 1].tick = start;
    return 1;
}

// 正常な戻り (x86)。espAfter = 戻り直後の esp。ret N の N がわからなくても、espAfter より
// 下 (frameRsp < espAfter) のフレーム群がこの戻りに属する。そのうち最も浅い (frameRsp 最大)
// ものが戻り対象フレーム、それより深いものは例外などで取り残された巻き戻し。
extern "C" unsigned ProbeOnExit(uint32_t espAfter, uint32_t retlo)
{
    uint64_t t = Now();
    PlHeader* h = g_hdr;

    int reti = -1;
    for (int i = t_sp - 1; i >= 0 && t_stack[i].frameRsp < espAfter; --i) reti = i;
    if (reti < 0) {
        // 想定外 (対応フレームなし)。クラッシュ回避のため最後に積んだものを返す。
        if (t_sp > 0) { ShadowFrame f = t_stack[--t_sp]; if (h) EmitExit(h, f, t, PL_REC_RET, retlo); return (unsigned)f.realRet; }
        return 0;
    }
    for (int i = t_sp - 1; i > reti; --i)        // reti より深い = 取り残し
        if (h) EmitExit(h, t_stack[i], t, PL_REC_UNWIND, 0);
    ShadowFrame f = t_stack[reti];
    if (h) EmitExit(h, f, t, PL_REC_RET, retlo);
    t_sp = reti;
    return (unsigned)f.realRet;
}
#endif

#ifdef _M_X64
// 関数の .xdata に言語ハンドラ (C++ 例外 / SEH) があるか。ある関数をインライン
// フックすると、例外が自分のスタブフレームを通るときに例外処理やスタッククッキーが
// 壊れて対象プロセスが落ちるので、そういう関数はフックしない。
static bool HasLanguageHandler(void* addr)
{
    ULONG64 imageBase = 0;
    PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)addr, &imageBase, nullptr);
    for (int guard = 0; rf && guard < 8; ++guard) {
        uint8_t* ui = (uint8_t*)(imageBase + rf->UnwindData);
        uint8_t flags = ui[0] >> 3;           // 上位 5 ビットが Flags
        if (flags & 0x3) return true;          // UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER
        if (flags & 0x4) {                     // UNW_FLAG_CHAININFO: 連鎖先を見る
            uint8_t codes = ui[2];
            PRUNTIME_FUNCTION chain = (PRUNTIME_FUNCTION)(ui + 4 + ((codes + 1) & ~1) * 2);
            rf = chain;
        } else break;
    }
    return false;
}
#endif // _M_X64

// ---------------------------------------------------------------- フック
static void* MakeStub(uint8_t* p, FuncCtx* ctx)
{
#ifdef _M_X64
    // mov r10, imm64 ; jmp qword ptr [rip+0] ; dq ProbeEnter
    p[0] = 0x49; p[1] = 0xBA; *(uint64_t*)(p + 2) = (uint64_t)ctx;
    p[10] = 0xFF; p[11] = 0x25; *(uint32_t*)(p + 12) = 0;
    *(uint64_t*)(p + 16) = (uint64_t)&ProbeEnter;
#else
    // mov eax, ctx ; jmp dword ptr [p+11] ; dd ProbeEnter   (ctx を eax で受け渡す)
    p[0] = 0xB8; *(uint32_t*)(p + 1) = (uint32_t)(uintptr_t)ctx;
    p[5] = 0xFF; p[6] = 0x25; *(uint32_t*)(p + 7) = (uint32_t)(uintptr_t)(p + 11);
    *(uint32_t*)(p + 11) = (uint32_t)(uintptr_t)&ProbeEnter;
#endif
    return p;
}

// g_lock を持った状態で呼ぶ
static void HookModuleLocked(uint8_t* base, uint32_t size)
{
    PlHeader* h = g_hdr;
    if (!h || h->consumerState != PL_CONSUMER_ACTIVE) return;
    if (g_hookedBase == base) return;
    g_hookedBase = base;
    g_hookedSize = size;
    h->dllBase = (uint64_t)base;

    uint32_t n = h->funcCount;
    size_t stubBytes = (size_t)n * 32;
    // MinHook は detour (stub) が実行可能であることを要求するので、最初から実行可能で確保する
    uint8_t* stubs = stubBytes ? (uint8_t*)VirtualAlloc(nullptr, stubBytes, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) : nullptr;
    uint32_t used = 0, hooked = 0, failed = 0, skippedEh = 0;
    MH_STATUS firstErr = MH_OK;

    // ローダーロックを確保してから MinHook を動かす。これにより
    //  (1) 対象 DLL の読み込みが完全に終わるまで待つ
    //  (2) MinHook がスレッドを凍結してもローダーと競合しない
    LoaderLockGuard llg;

    for (uint32_t i = 0; i < n; i++) {
        PlFunc& f = g_funcs[i];
        if (f.rva == 0 || f.rva >= size) { f.status = PL_FN_FAILED; failed++; continue; }
        void* target = base + f.rva;
        // 非フレーム方式 + ProbeReturnHandler により、例外が通っても安全に巻き戻せるので
        // 既定では除外しない。PL_SKIP_EH=1 のときだけ、例外処理を持つ関数をフックしない
        // (保守的な保険モード)。
#ifdef _M_X64
        if (g_skipEh && HasLanguageHandler(target)) { f.status = PL_FN_SKIP_EH; skippedEh++; continue; }
#endif
        FuncCtx* ctx;
        auto it = g_ctxByTarget->find(target);
        if (it != g_ctxByTarget->end()) {
            ctx = it->second;
        } else {
            if (!stubs) { f.status = PL_FN_FAILED; failed++; continue; }
            ctx = new FuncCtx{};
            ctx->target = target;
            ctx->stub = MakeStub(stubs + (size_t)used * 32, ctx);
            used++;
            MH_STATUS st = MH_CreateHook(target, ctx->stub, &ctx->trampoline);
            if (st != MH_OK) {
                if (firstErr == MH_OK) firstErr = st;
                f.status = PL_FN_FAILED; failed++;
                continue;   // ctx と stub は捨てる (わずかなので解放しない)
            }
            (*g_ctxByTarget)[target] = ctx;
        }
        ctx->id = i;
        ctx->gen = g_gen;
        MH_QueueEnableHook(target);
        f.status = PL_FN_HOOKED;
        hooked++;
    }
    if (stubs) {
        DWORD old;
        VirtualProtect(stubs, stubBytes, PAGE_EXECUTE_READ, &old);   // 書き込み済みなので読み取り専用に
        FlushInstructionCache(GetCurrentProcess(), stubs, stubBytes);
    }
    MH_STATUS ap = MH_ApplyQueued();

    h->hookedCount = hooked;
    h->failedCount = failed;
    if (ap != MH_OK) {
        SetMessage(L"フックの有効化に失敗: %S", MH_StatusToString(ap));
        h->probeState = PL_PROBE_ERROR;
        return;
    }
    if (failed)
        SetMessage(L"%u 関数をフック (%u 失敗: %S など, %u は例外処理のため除外)", hooked, failed, MH_StatusToString(firstErr), skippedEh);
    else if (skippedEh)
        SetMessage(L"%u 関数をフック (%u は例外処理のため除外)", hooked, skippedEh);
    else
        SetMessage(L"%u 関数をフック", hooked);
    h->probeState = PL_PROBE_HOOKED;
}

static void UnhookModuleLocked(uint8_t* base)
{
    if (g_hookedBase != base) return;
    // DLL が解放される: フックを外して捨てる (FuncCtx は解放しない: 実行中のスレッド対策)
    for (auto it = g_ctxByTarget->begin(); it != g_ctxByTarget->end();) {
        uint8_t* t = (uint8_t*)it->first;
        if (t >= base && t < base + g_hookedSize) {
            it->second->gen = 0;
            MH_RemoveHook(t);
            it = g_ctxByTarget->erase(it);
        } else ++it;
    }
    g_hookedBase = nullptr;
    if (PlHeader* h = g_hdr) {
        h->dllBase = 0;
        if (h->probeState == PL_PROBE_HOOKED) h->probeState = PL_PROBE_STARTED;
        SetMessage(L"対象 DLL が解放されました");
    }
}

// ---------------------------------------------------------------- DLL 読み込みの通知
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } PL_USTR;
typedef struct { ULONG Flags; const PL_USTR* FullDllName; const PL_USTR* BaseDllName; PVOID DllBase; ULONG SizeOfImage; } PL_LDR_DATA;
typedef VOID(CALLBACK* PL_LDR_CB)(ULONG reason, const PL_LDR_DATA* data, PVOID ctx);
typedef LONG(NTAPI* PL_LdrRegister)(ULONG flags, PL_LDR_CB cb, PVOID ctx, PVOID* cookie);

static bool NameMatches(const PL_USTR* name)
{
    PlHeader* h = g_hdr;
    if (!h || !name || !name->Buffer) return false;
    size_t len = wcsnlen(h->dllName, 260);
    return name->Length / 2 == len && _wcsnicmp(name->Buffer, h->dllName, len) == 0;
}

// ローダーロックを持った状態で呼ばれる。ここでは MinHook を呼ばず、要求を記録するだけ。
static VOID CALLBACK OnDllNotification(ULONG reason, const PL_LDR_DATA* d, PVOID)
{
    if (!NameMatches(d->BaseDllName)) return;
    if (reason == 1) {
        // 読み込み: この場 (ローダーロックを持つスレッド) で同期的にフックする。
        // LoadLibrary が呼び出し元へ戻る前にフックが掛かるので、アプリが関数を呼ぶより先に間に合う。
        // MinHook はこのスレッド上で動くため、ローダーロックが必要でも再帰取得で満たされ、
        // 他スレッド (ControlThread 等) を凍結してもデッドロックしない。
        AcquireSRWLockExclusive(&g_lock);
        HookModuleLocked((uint8_t*)d->DllBase, d->SizeOfImage);
        ReleaseSRWLockExclusive(&g_lock);
    } else if (reason == 2) {
        g_pendingUnloadBase = (uint8_t*)d->DllBase;
        _InterlockedExchange(&g_pendingUnload, 1);   // 解放は後回しでよい
    }
}

// ControlThread から、ローダーロックの外で呼ぶ
static void ProcessPending()
{
    if (_InterlockedExchange(&g_pendingLoad, 0)) {
        uint8_t* base = (uint8_t*)g_pendingLoadBase;
        uint32_t size = g_pendingLoadSize;
        AcquireSRWLockExclusive(&g_lock);
        HookModuleLocked(base, size);
        ReleaseSRWLockExclusive(&g_lock);
    }
    if (_InterlockedExchange(&g_pendingUnload, 0)) {
        AcquireSRWLockExclusive(&g_lock);
        UnhookModuleLocked((uint8_t*)g_pendingUnloadBase);
        ReleaseSRWLockExclusive(&g_lock);
    }
}

// ---------------------------------------------------------------- 時刻
static bool HasInvariantTsc()
{
    int r[4];
    __cpuid(r, 0x80000000);
    if ((unsigned)r[0] < 0x80000007) return false;
    __cpuid(r, 0x80000007);
    return (r[3] & (1 << 8)) != 0;
}

static void Calibrate(PlHeader* h)
{
    if (!g_useTsc) return;
    LARGE_INTEGER q;
    uint64_t a = __rdtsc();
    QueryPerformanceCounter(&q);
    uint64_t b = __rdtsc();
    uint64_t tsc = a + (b - a) / 2;
    double sec = (double)((uint64_t)q.QuadPart - h->qpc0) / (double)h->qpcFreq;
    if (sec > 0.005) h->tickFreq = (uint64_t)((double)(tsc - h->tick0) / sec);
}

// ---------------------------------------------------------------- 監視スレッド
static void DetachLocked(const wchar_t* why)
{
    PlHeader* h = g_hdr;
    if (!h) return;
    MH_QueueDisableHook(MH_ALL_HOOKS);
    MH_ApplyQueued();
    _InterlockedIncrement((volatile LONG*)&g_gen);   // 実行中の関数が戻っても記録しない
    g_hookedBase = nullptr;
    h->dllBase = 0;
    h->probeState = PL_PROBE_DETACHED;
    SetMessage(L"%s", why);
}

static DWORD WINAPI ControlThread(LPVOID)
{
    PlHeader* h = g_hdr;
    for (int n = 0;; n++) {
        if (WaitForSingleObject(g_hookReq, 50) == WAIT_OBJECT_0) {
            ProcessPending();
            SetEvent(g_hookDone);
        } else {
            ProcessPending();   // 解放の後始末や取りこぼし分
        }
        if (n < 100 || n % 20 == 0) Calibrate(h);   // 最初の 5 秒はこまめに、その後は 1 秒ごと
        bool stop = h->consumerState != PL_CONSUMER_ACTIVE;
        bool lost = GetTickCount64() - h->heartbeat > 5000;
        if (stop || lost) {
            AcquireSRWLockExclusive(&g_lock);
            DetachLocked(stop ? L"切り離しました" : L"ProcessLogger の応答がないため切り離しました");
            ReleaseSRWLockExclusive(&g_lock);
            Calibrate(h);
            break;
        }
    }
    // 書き込み途中のスレッドがいなくなるまで待ってから共有メモリを手放す
    Sleep(2000);
    AcquireSRWLockExclusive(&g_lock);
    g_hdr = nullptr;
    UnmapViewOfFile(h);
    CloseHandle(g_map);
    g_map = nullptr;
    ReleaseSRWLockExclusive(&g_lock);
    return 0;
}

// ---------------------------------------------------------------- 開始
// 戻り値: 0 = 成功。失敗時は共有メモリの message に理由が入る (開けた場合)
// arg には ProcessLogger が複製した共有メモリのハンドルが入る (名前空間に依存しないため)。
// 互換のため、arg が 0 のときは名前で開く。
extern "C" __declspec(dllexport) DWORD WINAPI ProbeStart(LPVOID arg)
{
    AcquireSRWLockExclusive(&g_lock);
    if (g_hdr) { ReleaseSRWLockExclusive(&g_lock); return 2; }   // 前回の記録がまだ終わっていない

    HANDLE map;
    if (arg) {
        map = (HANDLE)arg;
    } else {
        wchar_t name[64];
        swprintf_s(name, PL_SHM_NAME_FMT, GetCurrentProcessId());
        map = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
    }
    if (!map) { ReleaseSRWLockExclusive(&g_lock); return 3; }
    PlHeader* h = (PlHeader*)MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (!h) { CloseHandle(map); ReleaseSRWLockExclusive(&g_lock); return 4; }
    if (h->magic != PL_SHM_MAGIC || h->version != PL_SHM_VERSION || h->recordSize != sizeof(PlRecord)
        || h->capacity == 0 || (h->capacity & (h->capacity - 1)) != 0) {
        UnmapViewOfFile(h); CloseHandle(map); ReleaseSRWLockExclusive(&g_lock); return 5;
    }
    g_map = map;
    g_funcs = (PlFunc*)((uint8_t*)h + h->funcOffset);
    g_ring = (PlRecord*)((uint8_t*)h + h->headerSize);
    g_mask = h->capacity - 1;

    // 時刻の基準
    g_useTsc = HasInvariantTsc();
    LARGE_INTEGER f, q;
    QueryPerformanceFrequency(&f);
    h->qpcFreq = (uint64_t)f.QuadPart;
    uint64_t a = __rdtsc();
    QueryPerformanceCounter(&q);
    uint64_t b = __rdtsc();
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    h->qpc0 = (uint64_t)q.QuadPart;
    h->fileTime0 = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    h->useTsc = g_useTsc ? 1 : 0;
    if (g_useTsc) {
        h->tick0 = a + (b - a) / 2;
        Sleep(20);
        Calibrate(h);
    } else {
        h->tick0 = h->qpc0;
        h->tickFreq = h->qpcFreq;
    }

    g_hdr = h;   // ここから記録が有効になる

    if (!g_mhInit) {
        MH_STATUS st = MH_Initialize();
        if (st != MH_OK) {
            SetMessage(L"MinHook の初期化に失敗: %S", MH_StatusToString(st));
            h->probeState = PL_PROBE_ERROR;
            ReleaseSRWLockExclusive(&g_lock);
            return 6;
        }
        g_mhInit = true;
        g_ctxByTarget = new std::unordered_map<void*, FuncCtx*>();
    }
    h->probeState = PL_PROBE_STARTED;
    SetMessage(L"対象 DLL の読み込みを待っています");
    ReleaseSRWLockExclusive(&g_lock);

    bool skipNotify = GetEnvironmentVariableW(L"PL_SKIP_NOTIFY", nullptr, 0) > 0;
    bool skipControl = GetEnvironmentVariableW(L"PL_SKIP_CONTROL", nullptr, 0) > 0;
#ifdef _M_X64
    g_skipEh = GetEnvironmentVariableW(L"PL_SKIP_EH", nullptr, 0) > 0;   // 保険モード (既定 off, x64 のみ)
#endif

    if (!g_LdrLock) {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        g_LdrLock = (PL_LdrLock)GetProcAddress(nt, "LdrLockLoaderLock");
        g_LdrUnlock = (PL_LdrUnlock)GetProcAddress(nt, "LdrUnlockLoaderLock");
    }
    if (!g_hookReq) g_hookReq = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!g_hookDone) g_hookDone = CreateEventW(nullptr, FALSE, FALSE, nullptr);

#ifdef _M_X64
    // 例外巻き戻しで対象が落ちないよう、戻り先アドレスをアンスワップする一次ハンドラを登録。
    // 先頭 (first) に登録し、他のどのハンドラより先に動かす。
    // (x86 は SEH が FS チェーン方式で戻りアドレス差し替えの影響を受けないため不要。)
    if (!g_veh) g_veh = AddVectoredExceptionHandler(1, ProbeVeh);
#endif

    if (!skipControl) {
        HANDLE th = CreateThread(nullptr, 0, ControlThread, nullptr, 0, nullptr);
        if (th) CloseHandle(th);
    }

    if (!g_notifyCookie && !skipNotify) {
        auto reg = (PL_LdrRegister)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrRegisterDllNotification");
        if (reg) reg(0, OnDllNotification, nullptr, &g_notifyCookie);
    }

    // すでに読み込まれている場合は要求を立てて ControlThread に処理させる
    if (HMODULE m = GetModuleHandleW(h->dllName)) {
        auto nt = (PIMAGE_NT_HEADERS)((uint8_t*)m + ((PIMAGE_DOS_HEADER)m)->e_lfanew);
        g_pendingLoadSize = nt->OptionalHeader.SizeOfImage;
        g_pendingLoadBase = (uint8_t*)m;
        _InterlockedExchange(&g_pendingLoad, 1);
        SetEvent(g_hookReq);
    }

    return 0;
}

BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID) { return TRUE; }
