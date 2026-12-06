using System.Runtime.InteropServices;

namespace ProbeTest;

// shm.h と同じレイアウト。オフセットを直接扱う。
static class Shm
{
    public const uint MAGIC = 0x42504C50u;
    public const uint VERSION = 1u;
    public const int HEADER_SIZE = 2048;
    public const int RECORD_SIZE = 80;

    // レコード種類
    public const ushort REC_CALL = 1, REC_RET = 2, REC_UNWIND = 3;

    // probeState
    public const uint PROBE_NONE = 0, PROBE_STARTED = 1, PROBE_HOOKED = 2, PROBE_DETACHED = 3, PROBE_ERROR = 4;
    // consumerState
    public const uint CONSUMER_ACTIVE = 1, CONSUMER_STOP = 2;
    // func status
    public const uint FN_PENDING = 0, FN_HOOKED = 1, FN_FAILED = 2;

    // ---- PlHeader offsets ----
    public const int H_magic = 0, H_version = 4, H_headerSize = 8, H_recordSize = 12, H_capacity = 16,
        H_flags = 24, H_funcCount = 28, H_funcOffset = 32, H_dllName = 40,
        H_probeState = 576, H_hookedCount = 580, H_failedCount = 584, H_useTsc = 588,
        H_tickFreq = 592, H_tick0 = 600, H_qpc0 = 608, H_fileTime0 = 616, H_qpcFreq = 624,
        H_dllBase = 632, H_message = 640, H_consumerState = 1152, H_heartbeat = 1160,
        H_writeIdx = 1216, H_readIdx = 1280, H_dropped = 1344;

    // ---- PlRecord offsets ----
    public const int R_seq = 0, R_time = 8, R_tid = 16, R_func = 20, R_kind = 24, R_depth = 26,
        R_a0 = 32, R_a1 = 40, R_a2 = 48, R_a3 = 56, R_caller = 64;
}

[StructLayout(LayoutKind.Sequential)]
struct Rec
{
    public ulong Seq, Time;
    public uint Tid, Func;
    public ushort Kind, Depth;
    public ulong A0, A1, A2, A3, Caller;
}
