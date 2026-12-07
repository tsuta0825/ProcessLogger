using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace ProcessLogger;

/// <summary>プローブ関連の実行ファイル一式のパス。</summary>
internal sealed class ProbeBinaries
{
    public string Probe64 = "";   // PLProbe64.dll (x64 対象に自前注入)
    public string Probe32 = "";   // PLProbe32.dll (x86 対象にブローカー経由で注入)
    public string Broker32 = "";  // PLInject32.exe (x86 注入ブローカー)
}

/// <summary>
/// 1 プロセス分のインラインフック計測コア。すでに開いたプロセスハンドルを受け取り、
/// 共有メモリを用意してプローブ DLL (PLProbe64.dll) を注入し、プローブが書き込む
/// リングバッファを読み出して LogEntry にする。起動方法 (自分で起動 / 実行中にアタッチ)
/// には依存しない。ProbeTracer と WatchTracer が共用する。
/// </summary>
internal sealed unsafe class ProbeSession
{
    private readonly TraceOptions _opt;
    private readonly ConcurrentQueue<LogEntry> _out;
    private readonly Func<long> _nextSeq;
    private readonly string _dllName;
    private readonly string[] _funcNames;
    private readonly ProbeBinaries _probes;
    private readonly IntPtr _hProcess;
    private readonly int _pid;

    private IntPtr _mapHandle;
    private byte* _base;
    private byte* _ring;
    private ulong _cap, _mask;
    private int _recSize;
    private int _ringOffset;

    private volatile int _stopRequest;   // 0=なし, 1=切り離し, 2=強制終了

    /// <summary>フックできた関数の数 (終了時に確定)。</summary>
    public uint Hooked { get; private set; }
    /// <summary>取りこぼし件数 (終了時に確定)。</summary>
    public long Dropped { get; private set; }
    /// <summary>切り離しで終わったか (true) / 対象終了で終わったか (false)。</summary>
    public bool Detached { get; private set; }
    public int Pid => _pid;

    public ProbeSession(TraceOptions opt, ConcurrentQueue<LogEntry> output, Func<long> nextSeq,
        IntPtr hProcess, int pid, ProbeBinaries probes, string dllName, string[] funcNames)
    {
        _opt = opt;
        _out = output;
        _nextSeq = nextSeq;
        _hProcess = hProcess;
        _pid = pid;
        _probes = probes;
        _dllName = dllName;
        _funcNames = funcNames;
    }

    public void RequestDetach() => _stopRequest = 1;
    public void RequestKill() => _stopRequest = 2;

    /// <summary>
    /// 計測を実行し、終了メッセージを返す。resumeThread が非 0 なら注入成功後にそのスレッドを
    /// 再開する (中断起動した場合に使う)。例外は投げず、失敗はメッセージで返す。
    /// </summary>
    public string Run(IntPtr resumeThread)
    {
        try { return RunCore(resumeThread); }
        catch (Exception ex) { Log(LogKind.Error, "エラー: " + ex.Message); return "エラー: " + ex.Message; }
        finally { Cleanup(); }
    }

    private string RunCore(IntPtr resumeThread)
    {
        // ---- 共有メモリのレイアウトを決める ----
        _recSize = Shm.RECORD_SIZE;
        int funcCount = _opt.Functions.Count;
        int funcBytes = (funcCount * 8 + 63) & ~63;
        _ringOffset = Shm.HEADER_SIZE + funcBytes;
        _cap = NextPow2((ulong)Math.Max(1024, _opt.ProbeRingCapacity));
        _mask = _cap - 1;
        nint total = _ringOffset + (nint)_cap * _recSize;

        // ---- 共有メモリを作成し、ヘッダと関数 RVA を書き込む ----
        string mapName = $"Local\\ProcessLoggerProbe_{_pid}";
        _mapHandle = CreateFileMappingW((IntPtr)(-1), 0, PAGE_READWRITE, (uint)(total >> 32), (uint)(total & 0xFFFFFFFF), mapName);
        if (_mapHandle == 0) return $"共有メモリ作成に失敗 (エラー {Marshal.GetLastWin32Error()})";
        _base = MapViewOfFile(_mapHandle, FILE_MAP_ALL, 0, 0, 0);
        if (_base == null) return "共有メモリのマップに失敗しました";
        _ring = _base + _ringOffset;

        HWrite(Shm.H_magic, Shm.MAGIC);
        HWrite(Shm.H_version, Shm.VERSION);
        HWrite(Shm.H_headerSize, (uint)_ringOffset);
        HWrite(Shm.H_recordSize, (uint)_recSize);
        HWrite(Shm.H_capacity, _cap);
        HWrite(Shm.H_funcCount, (uint)funcCount);
        HWrite(Shm.H_funcOffset, (uint)Shm.HEADER_SIZE);
        fixed (char* p = _dllName) Buffer.MemoryCopy(p, _base + Shm.H_dllName, 260 * 2, (_dllName.Length + 1) * 2);
        for (int i = 0; i < funcCount; i++) *(uint*)(_base + Shm.HEADER_SIZE + i * 8) = _opt.Functions[i].Rva;
        HWrite(Shm.H_consumerState, Shm.CONSUMER_ACTIVE);
        HWrite(Shm.H_heartbeat, (ulong)Environment.TickCount64);

        // ---- 注入 (対象のビット数で分岐) ----
        bool targetX64 = Is64Bit(_hProcess);
        string? err;
        if (targetX64)
        {
            if (!File.Exists(_probes.Probe64)) return $"プローブ DLL が見つかりません: {_probes.Probe64}";
            err = InjectAndStart(_hProcess, _probes.Probe64);          // x64: 自前で注入
        }
        else
        {
            if (!File.Exists(_probes.Probe32)) return $"32bit プローブが見つかりません: {_probes.Probe32}";
            if (!File.Exists(_probes.Broker32)) return $"32bit 注入ブローカーが見つかりません: {_probes.Broker32}";
            err = InjectViaBroker(_probes.Broker32, _probes.Probe32);  // x86: ブローカー経由で注入
        }
        if (err != null) return err;
        if (resumeThread != 0) ResumeThread(resumeThread);
        Log(LogKind.Info, $"プローブを注入しました (pid={_pid}, {(targetX64 ? "x64" : "x86")})");

        // ---- 記録を読む ----
        long readIdx = 0;
        bool detaching = false, hookReported = false;
        long lastHb = Environment.TickCount64;
        while (true)
        {
            readIdx = DrainTo(readIdx);

            long now = Environment.TickCount64;
            if (now - lastHb >= 250) { HWrite(Shm.H_heartbeat, (ulong)now); lastHb = now; }

            if (!hookReported && HRead<uint>(Shm.H_probeState) == Shm.PROBE_HOOKED)
            {
                hookReported = true;
                string m = Marshal.PtrToStringUni((IntPtr)(_base + Shm.H_message)) ?? "";
                Log(LogKind.Info, $"フック完了 (pid={_pid}): {m}");
            }

            if (_stopRequest == 2) { Native.TerminateProcess(_hProcess, 1); }
            if (_stopRequest == 1 && !detaching) { HWrite(Shm.H_consumerState, Shm.CONSUMER_STOP); detaching = true; }

            uint wait = WaitForSingleObject(_hProcess, 20);
            if (wait == 0) { readIdx = DrainTo(readIdx); break; }      // 対象が終了した
            if (detaching && HRead<uint>(Shm.H_probeState) == Shm.PROBE_DETACHED)
            { readIdx = DrainTo(readIdx); Detached = true; break; }    // 切り離し完了 (対象は継続)
        }

        Hooked = HRead<uint>(Shm.H_hookedCount);
        Dropped = HRead<long>(Shm.H_dropped);
        string msg = Marshal.PtrToStringUni((IntPtr)(_base + Shm.H_message)) ?? "";
        string head = Detached ? "切り離しました" : "対象プロセスが終了しました";
        string drop = Dropped > 0 ? $" / 取りこぼし {Dropped:N0}" : "";
        return $"{head} (pid={_pid} / フック {Hooked:N0} 関数{drop}) {msg}";
    }

    // ======================================================================
    // リングバッファの読み出し → LogEntry
    private long DrainTo(long readIdx)
    {
        ulong tick0 = HRead<ulong>(Shm.H_tick0);
        ulong freq = HRead<ulong>(Shm.H_tickFreq); if (freq == 0) freq = 1;
        ulong fileTime0 = HRead<ulong>(Shm.H_fileTime0);

        long w = Volatile.Read(ref *(long*)(_base + Shm.H_writeIdx));
        for (; readIdx < w; readIdx++)
        {
            byte* r = _ring + (nint)(((ulong)readIdx & _mask) * (ulong)_recSize);
            ulong seq = Volatile.Read(ref *(ulong*)(r + Shm.R_seq));
            int spin = 0;
            while (seq != (ulong)readIdx + 1)
            {
                if (++spin > 2_000_000) return readIdx;   // 書き手が止まった: 次回に回す
                seq = Volatile.Read(ref *(ulong*)(r + Shm.R_seq));
            }

            ulong time = *(ulong*)(r + Shm.R_time);
            uint tid = *(uint*)(r + Shm.R_tid);
            uint func = *(uint*)(r + Shm.R_func);
            ushort kind = *(ushort*)(r + Shm.R_kind);
            ushort depth = *(ushort*)(r + Shm.R_depth);
            ulong a0 = *(ulong*)(r + Shm.R_a0), a1 = *(ulong*)(r + Shm.R_a1);
            ulong a2 = *(ulong*)(r + Shm.R_a2), a3 = *(ulong*)(r + Shm.R_a3);
            ulong caller = *(ulong*)(r + Shm.R_caller);

            double timeMs = (double)(time - tick0) / freq * 1000.0;
            var e = new LogEntry
            {
                Seq = _nextSeq(),
                Pid = _pid,
                TimeMs = timeMs < 0 ? 0 : timeMs,
                Wall = ToWall(fileTime0, time, tick0, freq),
                Tid = (int)tid,
                Depth = depth,
                Function = FuncName(func),
            };
            if (kind == Shm.REC_CALL)
            {
                e.Kind = LogKind.Call;
                e.Args = FormatArgs(a0, a1, a2, a3);
                e.Caller = ResolveCaller(caller);
            }
            else // REC_RET / REC_UNWIND
            {
                e.Kind = LogKind.Return;
                if (kind == Shm.REC_UNWIND) { e.Ret = "(例外巻き戻し)"; e.DurationMs = -1; }
                else { e.Ret = FormatVal((long)a0); e.DurationMs = _opt.TraceReturns ? (double)a1 / freq * 1000.0 : -1; }
            }
            _out.Enqueue(e);
            Volatile.Write(ref *(long*)(_base + Shm.H_readIdx), readIdx + 1);
        }
        return readIdx;
    }

    private static DateTime ToWall(ulong fileTime0, ulong time, ulong tick0, ulong freq)
    {
        double sec = (double)((long)(time - tick0)) / freq;
        long ft = (long)fileTime0 + (long)(sec * 1e7);
        try { return DateTime.FromFileTimeUtc(ft).ToLocalTime(); }
        catch { return DateTime.Now; }
    }

    private string FuncName(uint i) => i < _funcNames.Length ? _funcNames[i] : $"#{i}";

    private static string FormatVal(long v) =>
        v is >= -1_000_000 and <= 1_000_000_000 ? v.ToString() : $"0x{(ulong)v:X}";

    private static string FormatArgs(ulong a0, ulong a1, ulong a2, ulong a3) =>
        $"{FormatVal((long)a0)}, {FormatVal((long)a1)}, {FormatVal((long)a2)}, {FormatVal((long)a3)}";

    /// <summary>戻り先アドレスを、対象 DLL 内なら「dll+0xRVA」に、それ以外は 16 進で表す。</summary>
    private string ResolveCaller(ulong caller)
    {
        if (caller == 0) return "";
        ulong dllBase = HRead<ulong>(Shm.H_dllBase);
        if (dllBase != 0 && caller >= dllBase)
        {
            ulong rva = caller - dllBase;
            if (rva < 0x10000000) return $"{_dllName}+0x{rva:X}";
        }
        return $"0x{caller:X}";
    }

    // ======================================================================
    // 注入
    private string? InjectAndStart(IntPtr hProc, string probePath)
    {
        byte[] wpath = Encoding.Unicode.GetBytes(probePath + "\0");
        IntPtr remoteStr = VirtualAllocEx(hProc, 0, wpath.Length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (remoteStr == 0) return "VirtualAllocEx に失敗しました";
        fixed (byte* p = wpath)
            if (!Native.WriteProcessMemory(hProc, (ulong)remoteStr, p, wpath.Length, out _)) return "プロセスメモリ書き込みに失敗";
        IntPtr loadLib = GetProcAddress(GetModuleHandleW("kernel32.dll"), "LoadLibraryW");
        IntPtr th = CreateRemoteThread(hProc, 0, 0, loadLib, remoteStr, 0, out _);
        if (th == 0) return "LoadLibraryW のリモート実行に失敗";
        WaitForSingleObject(th, INFINITE);
        Native.CloseHandle(th);
        VirtualFreeEx(hProc, remoteStr, 0, MEM_RELEASE);

        ulong probeBase = FindRemoteModule(hProc, Path.GetFileName(probePath));
        if (probeBase == 0) return "注入したプローブが見つかりません";

        IntPtr local = GetModuleHandleW(probePath);
        if (local == 0) local = LoadLibraryW(probePath);
        if (local == 0) return "プローブをローカルで開けません";
        IntPtr startLocal = GetProcAddress(local, "ProbeStart");
        if (startLocal == 0) return "ProbeStart が見つかりません";
        ulong rva = (ulong)startLocal - (ulong)local;
        IntPtr remoteStart = (IntPtr)(probeBase + rva);

        if (!DuplicateHandle(GetCurrentProcess(), _mapHandle, hProc, out IntPtr remoteMap, FILE_MAP_ALL, false, 0))
            return $"共有メモリのハンドル複製に失敗 (エラー {Marshal.GetLastWin32Error()})";

        IntPtr th2 = CreateRemoteThread(hProc, 0, 0, remoteStart, remoteMap, 0, out _);
        if (th2 == 0) return "ProbeStart のリモート実行に失敗";
        WaitForSingleObject(th2, INFINITE);
        GetExitCodeThread(th2, out uint rc);
        Native.CloseHandle(th2);
        return rc == 0 ? null : $"ProbeStart が失敗しました (rc={rc})";
    }

    // x86 対象: 同一ビット数の注入ブローカー (PLInject32.exe) に代行させる。
    // 共有メモリは名前付き (Local\ProcessLoggerProbe_<pid>) なので、ブローカーは ProbeStart(0) を
    // 呼ぶだけでよく、プローブ側が自分の pid で名前から開く (ハンドル複製は不要)。
    private string? InjectViaBroker(string brokerExe, string probe32)
    {
        try
        {
            var psi = new ProcessStartInfo(brokerExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Path.GetDirectoryName(brokerExe) ?? "",
            };
            psi.ArgumentList.Add(_pid.ToString());
            psi.ArgumentList.Add(probe32);
            using var p = Process.Start(psi);
            if (p == null) return "注入ブローカーを起動できませんでした";
            if (!p.WaitForExit(15000)) { try { p.Kill(); } catch { } return "32bit 注入がタイムアウトしました"; }
            return p.ExitCode == 0 ? null : $"32bit 注入に失敗しました (ブローカー終了コード {p.ExitCode})";
        }
        catch (Exception ex) { return "32bit 注入の起動に失敗: " + ex.Message; }
    }

    private static ulong FindRemoteModule(IntPtr hProc, string name)
    {
        int pid = GetProcessId(hProc);
        for (int tries = 0; tries < 100; tries++)
        {
            ulong b = ModuleBase(pid, name);
            if (b != 0) return b;
            Thread.Sleep(20);
        }
        return 0;
    }

    private void Cleanup()
    {
        if (_base != null) { UnmapViewOfFile(_base); _base = null; }
        if (_mapHandle != 0) { Native.CloseHandle(_mapHandle); _mapHandle = 0; }
    }

    // ======================================================================
    private T HRead<T>(int off) where T : unmanaged => *(T*)(_base + off);
    private void HWrite<T>(int off, T v) where T : unmanaged => *(T*)(_base + off) = v;
    private static ulong NextPow2(ulong v) { ulong p = 1; while (p < v) p <<= 1; return p; }

    private void Log(LogKind kind, string message) =>
        _out.Enqueue(new LogEntry { Seq = _nextSeq(), Pid = _pid, Kind = kind, Function = message, Wall = DateTime.Now });

    // ======================================================================
    // プロセス探索用のヘルパー (WatchTracer から使う)

    /// <summary>指定モジュールが対象プロセスに読み込まれていればそのベースアドレスを返す (なければ 0)。</summary>
    public static ulong ModuleBase(int pid, string moduleName)
    {
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap == (IntPtr)(-1) || snap == 0) return 0;
        try
        {
            var e = new MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<MODULEENTRY32W>() };
            if (Module32FirstW(snap, ref e))
                do
                {
                    if (string.Equals(e.szModule, moduleName, StringComparison.OrdinalIgnoreCase))
                        return (ulong)e.modBaseAddr;
                } while (Module32NextW(snap, ref e));
        }
        finally { Native.CloseHandle(snap); }
        return 0;
    }

    /// <summary>実行中のプロセスのうち、exe ファイル名が一致するものの PID を列挙する。</summary>
    public static List<int> FindProcessesByExeName(string exeName)
    {
        var result = new List<int>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == (IntPtr)(-1) || snap == 0) return result;
        try
        {
            var e = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (Process32FirstW(snap, ref e))
                do
                {
                    if (string.Equals(e.szExeFile, exeName, StringComparison.OrdinalIgnoreCase))
                        result.Add((int)e.th32ProcessID);
                } while (Process32NextW(snap, ref e));
        }
        finally { Native.CloseHandle(snap); }
        return result;
    }

    /// <summary>プロセスを注入に必要な権限で開く (失敗時 0)。</summary>
    public static IntPtr Open(int pid) => OpenProcess(PROCESS_ALL_ACCESS, false, pid);

    /// <summary>対象プロセスが 64bit か (WOW64 でなく、かつ 64bit OS)。32bit は未対応。</summary>
    public static bool Is64Bit(IntPtr hProcess)
    {
        if (!IsWow64Process(hProcess, out bool wow64)) return true; // 判定不能なら通す
        return !wow64;
    }

    // ======================================================================
    // P/Invoke (注入・探索まわり。Native.cs にないものだけここで宣言する)
    private const uint MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000, MEM_RELEASE = 0x8000;
    private const uint PAGE_READWRITE = 4;
    private const uint INFINITE = 0xFFFFFFFF;
    private const uint FILE_MAP_ALL = 0xF001F;
    private const uint TH32CS_SNAPPROCESS = 0x2, TH32CS_SNAPMODULE = 0x8, TH32CS_SNAPMODULE32 = 0x10;
    private const uint PROCESS_ALL_ACCESS = 0x1FFFFF;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MODULEENTRY32W
    {
        public uint dwSize, th32ModuleID, th32ProcessID, GlblcntUsage, ProccntUsage;
        public IntPtr modBaseAddr; public uint modBaseSize; public IntPtr hModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExePath;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize, cntUsage, th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID, cntThreads, th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr, nint size, uint type, uint prot);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool VirtualFreeEx(IntPtr h, IntPtr addr, nint size, uint type);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr sa, nint stack, IntPtr start, IntPtr arg, uint flags, out int tid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeThread(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern IntPtr GetModuleHandleW(string? name);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi, ExactSpelling = true)] private static extern IntPtr GetProcAddress(IntPtr h, string name);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern IntPtr LoadLibraryW(string path);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern IntPtr CreateFileMappingW(IntPtr hFile, IntPtr sa, uint prot, uint hi, uint lo, string name);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern byte* MapViewOfFile(IntPtr h, uint access, uint hi, uint lo, nint bytes);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool UnmapViewOfFile(byte* addr);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateToolhelp32Snapshot(uint flags, int pid);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool Module32FirstW(IntPtr snap, ref MODULEENTRY32W e);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool Module32NextW(IntPtr snap, ref MODULEENTRY32W e);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool Process32FirstW(IntPtr snap, ref PROCESSENTRY32W e);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool Process32NextW(IntPtr snap, ref PROCESSENTRY32W e);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool DuplicateHandle(IntPtr srcProc, IntPtr srcH, IntPtr dstProc, out IntPtr dstH, uint access, bool inherit, uint opts);
    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)] private static extern int GetProcessId(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool IsWow64Process(IntPtr h, out bool wow64);
}

/// <summary>shm.h と同じ共有メモリのレイアウト (オフセット直接)。</summary>
internal static class Shm
{
    public const uint MAGIC = 0x42504C50u;
    public const uint VERSION = 1u;
    public const int HEADER_SIZE = 2048;
    public const int RECORD_SIZE = 80;

    public const ushort REC_CALL = 1, REC_RET = 2, REC_UNWIND = 3;
    public const uint PROBE_NONE = 0, PROBE_STARTED = 1, PROBE_HOOKED = 2, PROBE_DETACHED = 3, PROBE_ERROR = 4;
    public const uint CONSUMER_ACTIVE = 1, CONSUMER_STOP = 2;

    // PlHeader offsets
    public const int H_magic = 0, H_version = 4, H_headerSize = 8, H_recordSize = 12, H_capacity = 16,
        H_funcCount = 28, H_funcOffset = 32, H_dllName = 40,
        H_probeState = 576, H_hookedCount = 580, H_failedCount = 584, H_useTsc = 588,
        H_tickFreq = 592, H_tick0 = 600, H_qpc0 = 608, H_fileTime0 = 616, H_qpcFreq = 624,
        H_dllBase = 632, H_message = 640, H_consumerState = 1152, H_heartbeat = 1160,
        H_writeIdx = 1216, H_readIdx = 1280, H_dropped = 1344;

    // PlRecord offsets
    public const int R_seq = 0, R_time = 8, R_tid = 16, R_func = 20, R_kind = 24, R_depth = 26,
        R_a0 = 32, R_a1 = 40, R_a2 = 48, R_a3 = 56, R_caller = 64;
}
