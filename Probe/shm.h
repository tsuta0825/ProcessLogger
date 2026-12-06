// ProcessLogger と プローブ DLL が共有するメモリのレイアウト。
// C# 側 (ProbeShm.cs) と必ず同じにすること。
#pragma once
#include <stdint.h>

#define PL_SHM_MAGIC   0x42504C50u  // "PLPB"
#define PL_SHM_VERSION 1u
#define PL_SHM_NAME_FMT L"Local\\ProcessLoggerProbe_%u"   // %u = 対象プロセス ID

// レコードの種類
#define PL_REC_CALL   1
#define PL_REC_RET    2
#define PL_REC_UNWIND 3   // 例外 / longjmp で関数を抜けた

// probeState
#define PL_PROBE_NONE      0
#define PL_PROBE_STARTED   1   // 初期化済み、DLL の読み込み待ち
#define PL_PROBE_HOOKED    2   // 対象 DLL をフック中
#define PL_PROBE_DETACHED  3   // フックを外した
#define PL_PROBE_ERROR     4

// consumerState
#define PL_CONSUMER_ACTIVE 1
#define PL_CONSUMER_STOP   2   // フックを外してほしい

// 関数テーブルの status
#define PL_FN_PENDING 0
#define PL_FN_HOOKED  1
#define PL_FN_FAILED  2
#define PL_FN_SKIP_EH 3   // 例外処理 (C++/SEH) を持つためフックせず (フックすると対象が落ちる)

#pragma pack(push, 8)
typedef struct PlRecord {        // 80 バイト
    volatile uint64_t seq;         // 0
    uint64_t time;                 // 8
    uint32_t tid;                  // 16
    uint32_t func;                 // 20
    uint16_t kind;                 // 24
    uint16_t depth;                // 26
    uint32_t reserved;             // 28
    uint64_t a[4];                 // 32 CALL: RCX,RDX,R8,R9  RET/UNWIND: a[0]=RAX, a[1]=経過 tick
    uint64_t caller;               // 64 CALL: 戻り先アドレス
    uint64_t reserved2;            // 72
} PlRecord;
#pragma pack(pop)

typedef struct PlFunc {            // 8 バイト
    uint32_t rva;
    volatile uint32_t status;
} PlFunc;

#pragma pack(push, 8)
typedef struct PlHeader {
    // ---- ProcessLogger が書く ----
    uint32_t magic;                // 0
    uint32_t version;              // 4
    uint32_t headerSize;           // 8   リングバッファの開始位置
    uint32_t recordSize;           // 12
    uint64_t capacity;             // 16  レコード数 (2 のべき乗)
    uint32_t flags;                // 24  未使用
    uint32_t funcCount;            // 28
    uint32_t funcOffset;           // 32  PlFunc 配列の位置
    uint32_t reserved0;            // 36
    wchar_t  dllName[260];         // 40  対象 DLL のファイル名
    uint8_t  pad0[576 - 40 - 520];
    // ---- プローブが書く ----
    volatile uint32_t probeState;  // 576
    volatile uint32_t hookedCount; // 580
    volatile uint32_t failedCount; // 584
    uint32_t useTsc;               // 588 1 = rdtsc, 0 = QPC
    volatile uint64_t tickFreq;    // 592 1 秒あたりの tick (校正で更新される)
    uint64_t tick0;                // 600 基準時刻の tick
    uint64_t qpc0;                 // 608
    uint64_t fileTime0;            // 616 基準時刻 (UTC FILETIME)
    uint64_t qpcFreq;              // 624
    volatile uint64_t dllBase;     // 632
    wchar_t  message[256];         // 640 状態メッセージ (512 バイト)
    // ---- ProcessLogger が書く ----
    volatile uint32_t consumerState; // 1152
    uint32_t reserved1;              // 1156
    volatile uint64_t heartbeat;     // 1160 GetTickCount64 (記録側が生きている印)
    uint8_t  pad1[1216 - 1168];
    volatile int64_t writeIdx;       // 1216 (キャッシュラインを分ける)
    uint8_t  pad2[56];
    volatile int64_t readIdx;        // 1280
    uint8_t  pad3[56];
    volatile int64_t dropped;        // 1344
    uint8_t  pad4[2048 - 1352];
} PlHeader;
#pragma pack(pop)

#ifdef __cplusplus
static_assert(sizeof(PlRecord) == 80, "record");
static_assert(sizeof(PlHeader) == 2048, "header");
static_assert(offsetof(PlHeader, probeState) == 576, "probeState");
static_assert(offsetof(PlHeader, message) == 640, "message");
static_assert(offsetof(PlHeader, consumerState) == 1152, "consumerState");
static_assert(offsetof(PlHeader, writeIdx) == 1216, "writeIdx");
static_assert(offsetof(PlHeader, readIdx) == 1280, "readIdx");
static_assert(offsetof(PlHeader, dropped) == 1344, "dropped");
#endif
