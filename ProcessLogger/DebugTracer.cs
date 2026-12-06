using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using static ProcessLogger.Native;

namespace ProcessLogger;

public enum LogKind { Call, Return, Info, DebugString, Error }

public sealed class LogEntry
{
    public long Seq;
    /// <summary>記録元プロセスの PID (待ち受けで複数プロセスを計測するとき用。0=未設定)。</summary>
    public int Pid;
    public double TimeMs;
    public DateTime Wall;
    /// <summary>RET の行のみ: 呼ばれてから戻るまでの時間 (ms)。それ以外は -1。</summary>
    public double DurationMs = -1;
    public int Tid;
    public int Depth;
    public LogKind Kind;
    public string Function = "";
    public string Args = "";
    public string Ret = "";
    public string Caller = "";
}

public sealed class TraceOptions
{
    public string ExePath = "";
    public string Arguments = "";
    public string WorkingDirectory = "";
    public string DllPath = "";
    public List<FunctionInfo> Functions = new();
    public bool TraceReturns = true;
    /// <summary>1 関数あたりの最大記録回数 (0 = 無制限)。超えた関数はブレークポイントを外して高速化する。</summary>
    public int MaxHitsPerFunction = 0;
    public bool PeekStrings = true;

    // ---- 記録方式 ----
    public TraceMethod Method = TraceMethod.Debugger;
    /// <summary>プローブ方式の注入タイミング。false=中断起動して注入 (推奨), true=起動後に注入。</summary>
    public bool ProbeInjectAfterStart = false;
    /// <summary>待ち受けモード (プローブ方式のみ)。自分で起動せず、ExePath のファイル名の
    /// プロセスに対象 DLL がロードされたら自動アタッチする。出現するたび繰り返す。</summary>
    public bool WatchMode = false;
    /// <summary>待ち受けのポーリング間隔 (ミリ秒)。</summary>
    public int WatchPollMs = 200;
    /// <summary>プローブ方式のリングバッファ容量 (レコード数, 2 の冪)。</summary>
    public int ProbeRingCapacity = 1 << 20;
    /// <summary>プローブ DLL (PLProbe64.dll) のパス。空なら既定の場所を探す。</summary>
    public string ProbeDllPath = "";
}

/// <summary>記録方式。</summary>
public enum TraceMethod
{
    /// <summary>デバッガ方式 (INT3 ブレークポイント)。全関数対応・やや低速。</summary>
    Debugger,
    /// <summary>インラインフック方式 (プローブ DLL 注入)。高速・例外安全。</summary>
    Probe,
}

/// <summary>
/// デバッガとして exe を起動し、対象 DLL の関数先頭に INT3 を置いて呼び出しを記録する。
/// Win32 デバッグ API の制約により、すべての処理は専用スレッド 1 本で行う。
/// </summary>
public sealed unsafe class DebugTracer : ITracer
{
    private sealed class Breakpoint
    {
        public ulong Addr;
        public byte Orig;
        public bool Written;          // 現在 0xCC が書き込まれているか
        public int Stepping;          // この位置をシングルステップ中のスレッド数
        public FunctionInfo? Func;    // 関数の入口なら非 null
        public bool FuncEnabled;
        public long Hits;
        public int RetRef;            // この位置を戻り先として待っているフレーム数
        public bool Armed => FuncEnabled || RetRef > 0;
    }

    private sealed class Frame
    {
        public FunctionInfo Func = null!;
        public ulong EntryRsp;
        public ulong RetAddr;
        public TimeSpan EntryTime;
    }

    private sealed class ThreadState
    {
        public IntPtr Handle;
        public ulong? SteppingAddr;
        public readonly List<Frame> Stack = new();
    }

    private sealed record Module(ulong Base, uint Size, string Name);

    private readonly TraceOptions _opt;
    private readonly ConcurrentQueue<LogEntry> _out;
    private readonly Dictionary<ulong, Breakpoint> _bps = new();
    private readonly Dictionary<int, ThreadState> _threads = new();
    private readonly List<Module> _modules = new();
    private readonly Stopwatch _clock = new();
    private DateTime _startWall;
    private IntPtr _hProcess;
    private int _pid;
    private ulong _dllBase;
    private uint _dllSize;
    private bool _seenSystemBp;
    private long _seq;
    private volatile int _stopRequest; // 0 = なし, 1 = デタッチ, 2 = 強制終了
    private Thread? _thread;
    private readonly string _dllFileName;
    private readonly byte* _ctx;

    public event Action<string>? Finished;
    public bool IsRunning => _thread?.IsAlive == true;
    public long TotalCalls { get; private set; }

    public DebugTracer(TraceOptions opt, ConcurrentQueue<LogEntry> output)
    {
        _opt = opt;
        _out = output;
        _dllFileName = Path.GetFileName(opt.DllPath);
        // CONTEXT は 16 バイト境界が必要
        _ctx = (byte*)(((nint)System.Runtime.InteropServices.NativeMemory.AllocZeroed(CONTEXT_SIZE + 16) + 15) & ~(nint)15);
    }

    public void Start()
    {
        _thread = new Thread(Run) { IsBackground = true, Name = "DebugLoop" };
        _thread.Start();
    }

    /// <summary>ブレークポイントを外して切り離す (対象アプリはそのまま動き続ける)。</summary>
    public void Detach() => _stopRequest = 1;
    /// <summary>対象プロセスを終了させる。</summary>
    public void Kill() => _stopRequest = 2;

    // ======================================================================
    private void Run()
    {
        string result;
        try { result = Loop(); }
        catch (Exception ex) { result = "エラー: " + ex.Message; Log(LogKind.Error, 0, result); }
        Finished?.Invoke(result);
    }

    private string Loop()
    {
        var si = new STARTUPINFO { cb = sizeof(STARTUPINFO) };
        var cmd = new StringBuilder($"\"{_opt.ExePath}\" {_opt.Arguments}");
        string cwd = string.IsNullOrWhiteSpace(_opt.WorkingDirectory) ? Path.GetDirectoryName(_opt.ExePath)! : _opt.WorkingDirectory;
        if (!CreateProcessW(_opt.ExePath, cmd, 0, 0, false, DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE, 0, cwd, ref si, out var pi))
            throw new System.ComponentModel.Win32Exception();
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess); // CREATE_PROCESS_DEBUG_EVENT で受け取るハンドルを使う
        _pid = pi.dwProcessId;
        _startWall = DateTime.Now;
        _clock.Start();
        Log(LogKind.Info, 0, $"プロセス起動: PID={_pid} {_opt.ExePath}");

        byte* ev = stackalloc byte[DEBUG_EVENT_SIZE];
        bool killing = false;
        Stopwatch? detachClock = null;
        while (true)
        {
            if (_stopRequest == 2 && !killing && _hProcess != 0)
            {
                killing = true;
                TerminateProcess(_hProcess, 1);
                Log(LogKind.Info, 0, "プロセスを強制終了しました");
            }
            if (_stopRequest == 1 && detachClock == null && _hProcess != 0)
            {
                // まず全ブレークポイントを外す。すでに発生済みのイベントを処理し終えてから切り離す。
                detachClock = Stopwatch.StartNew();
                DisarmAll();
            }

            if (!WaitForDebugEvent(ev, 100))
            {
                if (detachClock != null)
                {
                    bool stepping = _threads.Values.Any(t => t.SteppingAddr != null);
                    if (!stepping || detachClock.ElapsedMilliseconds > 3000)
                    {
                        ClearTrapFlags();
                        DebugActiveProcessStop(_pid);
                        Log(LogKind.Info, 0, "切り離しました (対象アプリは動作を続けます)");
                        return $"切り離しました / 記録した呼び出し: {TotalCalls:N0}";
                    }
                }
                continue;
            }

            uint code = *(uint*)(ev + DE_Code);
            int tid = *(int*)(ev + DE_Tid);
            uint status = DBG_CONTINUE;
            try { status = Handle(ev, code, tid); }
            catch (Exception ex) { Log(LogKind.Error, tid, "内部エラー: " + ex.Message); }

            ContinueDebugEvent(_pid, tid, code == EXIT_PROCESS_DEBUG_EVENT ? DBG_CONTINUE : status);
            if (code == EXIT_PROCESS_DEBUG_EVENT)
                return $"プロセスが終了しました (終了コード {*(uint*)(ev + DE_Union)}) / 記録した呼び出し: {TotalCalls:N0}";
        }
    }

    private uint Handle(byte* ev, uint code, int tid)
    {
        byte* u = ev + DE_Union;
        switch (code)
        {
            case CREATE_PROCESS_DEBUG_EVENT:
            {
                IntPtr hFile = *(IntPtr*)u;
                _hProcess = *(IntPtr*)(u + 8);
                _threads[tid] = new ThreadState { Handle = *(IntPtr*)(u + 16) };
                ulong b = *(ulong*)(u + 24);
                AddModule(b, hFile, _opt.ExePath);
                if (hFile != 0) CloseHandle(hFile);
                return DBG_CONTINUE;
            }
            case CREATE_THREAD_DEBUG_EVENT:
                _threads[tid] = new ThreadState { Handle = *(IntPtr*)u };
                return DBG_CONTINUE;

            case EXIT_THREAD_DEBUG_EVENT:
                if (_threads.Remove(tid, out var ts))
                    foreach (var f in ts.Stack) DecRef(f.RetAddr);
                return DBG_CONTINUE;

            case LOAD_DLL_DEBUG_EVENT:
            {
                IntPtr hFile = *(IntPtr*)u;
                ulong b = *(ulong*)(u + 8);
                string path = AddModule(b, hFile, null);
                if (hFile != 0) CloseHandle(hFile);
                if (_dllBase == 0 && _stopRequest == 0 && string.Equals(Path.GetFileName(path), _dllFileName, StringComparison.OrdinalIgnoreCase))
                {
                    _dllBase = b;
                    _dllSize = _modules[^1].Size;
                    int n = InstallBreakpoints(b);
                    Log(LogKind.Info, tid, $"対象 DLL をロード: {path} @ 0x{b:X} — {n} 個の関数にブレークポイントを設定");
                }
                return DBG_CONTINUE;
            }
            case UNLOAD_DLL_DEBUG_EVENT:
            {
                ulong b = *(ulong*)u;
                _modules.RemoveAll(m => m.Base == b);
                if (b == _dllBase && _dllBase != 0)
                {
                    // メモリが解放されたので、DLL 内のブレークポイント情報を破棄する
                    var end = _dllBase + _dllSize;
                    foreach (var k in _bps.Keys.Where(a => a >= _dllBase && a < end).ToList()) _bps.Remove(k);
                    _dllBase = 0;
                    Log(LogKind.Info, tid, "対象 DLL がアンロードされました");
                }
                return DBG_CONTINUE;
            }
            case OUTPUT_DEBUG_STRING_EVENT:
            {
                ulong p = *(ulong*)u;
                bool unicode = *(ushort*)(u + 8) != 0;
                int len = *(ushort*)(u + 10);
                var buf = new byte[Math.Min(len * (unicode ? 2 : 1), 8192)];
                fixed (byte* bp = buf) ReadProcessMemory(_hProcess, p, bp, buf.Length, out _);
                string s = unicode ? Encoding.Unicode.GetString(buf)
                    : TryDecode(buf, StrictUtf8) ?? TryDecode(buf, StrictSjis) ?? Encoding.Latin1.GetString(buf);
                Log(LogKind.DebugString, tid, s.TrimEnd('\0', '\r', '\n'));
                return DBG_CONTINUE;
            }
            case EXCEPTION_DEBUG_EVENT:
                return OnException(u, tid);
        }
        return DBG_CONTINUE;
    }

    private uint OnException(byte* u, int tid)
    {
        uint exCode = *(uint*)u;
        ulong addr = *(ulong*)(u + 16);
        bool firstChance = *(uint*)(u + 152) != 0;

        if (exCode == EXCEPTION_BREAKPOINT)
        {
            if (_bps.TryGetValue(addr, out var bp)) { OnBreakpoint(tid, bp); return DBG_CONTINUE; }
            if (!_seenSystemBp) { _seenSystemBp = true; return DBG_CONTINUE; } // ローダーの初期ブレークポイント
            return DBG_EXCEPTION_NOT_HANDLED;
        }
        if (exCode == EXCEPTION_SINGLE_STEP && _threads.TryGetValue(tid, out var ts) && ts.SteppingAddr is ulong sa)
        {
            ts.SteppingAddr = null;
            if (_bps.TryGetValue(sa, out var bp))
            {
                bp.Stepping--;
                if (bp.Stepping == 0 && bp.Armed && !bp.Written) WriteCC(bp);
            }
            return DBG_CONTINUE;
        }
        if (!firstChance)
            Log(LogKind.Error, tid, $"未処理の例外 0x{exCode:X8} @ {FormatAddr(addr)} (アプリがクラッシュします)");
        return DBG_EXCEPTION_NOT_HANDLED;
    }

    private void OnBreakpoint(int tid, Breakpoint bp)
    {
        if (!_threads.TryGetValue(tid, out var ts)) return;
        *(uint*)(_ctx + CTX_ContextFlags) = CONTEXT_CONTROL | CONTEXT_INTEGER;
        if (!GetThreadContext(ts.Handle, _ctx)) return;
        ulong rsp = *(ulong*)(_ctx + CTX_Rsp);

        // ---- 戻り (関数から戻ってきた) ----
        if (bp.RetRef > 0)
        {
            var st = ts.Stack;
            // 例外などで巻き戻されたフレームを捨てる
            while (st.Count > 0 && st[^1].EntryRsp + 8 < rsp) { DecRef(st[^1].RetAddr); st.RemoveAt(st.Count - 1); }
            // 末尾呼び出しで同じフレームを共有している場合があるので while
            while (st.Count > 0 && st[^1].EntryRsp + 8 == rsp && st[^1].RetAddr == bp.Addr)
            {
                var f = st[^1];
                st.RemoveAt(st.Count - 1);
                ulong rax = *(ulong*)(_ctx + CTX_Rax);
                Emit(new LogEntry
                {
                    Kind = LogKind.Return, Tid = tid, Depth = st.Count, Function = f.Func.Name, Ret = $"0x{rax:X}",
                    DurationMs = (_clock.Elapsed - f.EntryTime).TotalMilliseconds,
                });
                DecRef(f.RetAddr);
            }
        }

        // ---- 呼び出し (関数の入口) ----
        if (bp.Func != null && bp.FuncEnabled)
        {
            bp.Hits++;
            TotalCalls++;
            ulong retAddr = ReadU64(rsp);
            ulong a0 = *(ulong*)(_ctx + CTX_Rcx), a1 = *(ulong*)(_ctx + CTX_Rdx), a2 = *(ulong*)(_ctx + CTX_R8), a3 = *(ulong*)(_ctx + CTX_R9);
            var entryTime = _clock.Elapsed; // 引数の読み取りより前に時刻を取る
            Emit(new LogEntry
            {
                Kind = LogKind.Call, Tid = tid, Depth = ts.Stack.Count, Function = bp.Func.Name,
                Args = $"{FormatArg(a0)}, {FormatArg(a1)}, {FormatArg(a2)}, {FormatArg(a3)}",
                Caller = FormatAddr(retAddr),
            }, entryTime);
            if (_opt.TraceReturns && retAddr != 0 && AddRef(retAddr))
                ts.Stack.Add(new Frame { Func = bp.Func, EntryRsp = rsp, RetAddr = retAddr, EntryTime = entryTime });
            if (_opt.MaxHitsPerFunction > 0 && bp.Hits >= _opt.MaxHitsPerFunction)
            {
                bp.FuncEnabled = false;
                Log(LogKind.Info, tid, $"{bp.Func.Name} は {bp.Hits} 回に達したため、以降は記録しません");
            }
        }

        // ---- 元の命令を実行させる ----
        *(ulong*)(_ctx + CTX_Rip) = bp.Addr;
        if (bp.Armed)
        {
            // 元のバイトに戻して 1 命令だけ実行し、シングルステップ例外で 0xCC を書き戻す
            if (bp.Written) RestoreOrig(bp);
            bp.Stepping++;
            ts.SteppingAddr = bp.Addr;
            *(uint*)(_ctx + CTX_EFlags) |= 0x100; // TF
        }
        else if (bp.Written && bp.Stepping == 0)
        {
            RestoreOrig(bp); // もう不要なので外したまま
        }
        *(uint*)(_ctx + CTX_ContextFlags) = CONTEXT_CONTROL | CONTEXT_INTEGER;
        SetThreadContext(ts.Handle, _ctx);
    }

    // ======================================================================
    private int InstallBreakpoints(ulong b)
    {
        int n = 0;
        foreach (var f in _opt.Functions)
        {
            if (!f.Enabled) continue;
            ulong a = b + f.Rva;
            var bp = GetOrCreate(a);
            if (bp == null) continue;
            bp.Func = f;
            bp.FuncEnabled = true;
            if (!bp.Written && bp.Stepping == 0) WriteCC(bp);
            n++;
        }
        return n;
    }

    private Breakpoint? GetOrCreate(ulong addr)
    {
        if (_bps.TryGetValue(addr, out var bp)) return bp;
        byte orig;
        if (!ReadProcessMemory(_hProcess, addr, &orig, 1, out _)) return null;
        bp = new Breakpoint { Addr = addr, Orig = orig };
        _bps[addr] = bp;
        return bp;
    }

    private bool AddRef(ulong retAddr)
    {
        var bp = GetOrCreate(retAddr);
        if (bp == null) return false;
        bp.RetRef++;
        if (!bp.Written && bp.Stepping == 0) WriteCC(bp);
        return true;
    }

    private void DecRef(ulong retAddr)
    {
        if (!_bps.TryGetValue(retAddr, out var bp)) return;
        if (bp.RetRef > 0) bp.RetRef--;
        if (!bp.Armed && bp.Written && bp.Stepping == 0) RestoreOrig(bp);
    }

    private void WriteCC(Breakpoint bp)
    {
        byte cc = 0xCC;
        if (WriteProcessMemory(_hProcess, bp.Addr, &cc, 1, out _))
        {
            bp.Written = true;
            FlushInstructionCache(_hProcess, bp.Addr, 1);
        }
    }

    private void RestoreOrig(Breakpoint bp)
    {
        byte o = bp.Orig;
        WriteProcessMemory(_hProcess, bp.Addr, &o, 1, out _);
        FlushInstructionCache(_hProcess, bp.Addr, 1);
        bp.Written = false;
    }

    private void DisarmAll()
    {
        foreach (var bp in _bps.Values)
        {
            bp.FuncEnabled = false;
            bp.RetRef = 0;
            if (bp.Written) RestoreOrig(bp);
        }
        foreach (var ts in _threads.Values) ts.Stack.Clear();
    }

    /// <summary>シングルステップ中のスレッドの TF を落とす (切り離し後に例外でクラッシュしないように)。</summary>
    private void ClearTrapFlags()
    {
        foreach (var ts in _threads.Values.Where(t => t.SteppingAddr != null))
        {
            *(uint*)(_ctx + CTX_ContextFlags) = CONTEXT_CONTROL;
            if (GetThreadContext(ts.Handle, _ctx))
            {
                *(uint*)(_ctx + CTX_EFlags) &= ~0x100u;
                SetThreadContext(ts.Handle, _ctx);
            }
            ts.SteppingAddr = null;
        }
    }

    // ======================================================================
    private string AddModule(ulong b, IntPtr hFile, string? fallback)
    {
        string path = fallback ?? "";
        if (hFile != 0)
        {
            var sb = new StringBuilder(1024);
            if (GetFinalPathNameByHandleW(hFile, sb, (uint)sb.Capacity, 0) > 0)
                path = sb.ToString().Replace(@"\\?\", "");
        }
        uint size = 0;
        byte* hdr = stackalloc byte[0x400];
        if (ReadProcessMemory(_hProcess, b, hdr, 0x400, out _))
        {
            int pe = *(int*)(hdr + 0x3C);
            if (pe > 0 && pe < 0x300) size = *(uint*)(hdr + pe + 24 + 56);
        }
        _modules.Add(new Module(b, size, Path.GetFileName(path)));
        return path;
    }

    private string FormatAddr(ulong a)
    {
        foreach (var m in _modules)
            if (a >= m.Base && a < m.Base + m.Size)
                return $"{m.Name}+0x{a - m.Base:X}";
        return $"0x{a:X}";
    }

    private ulong ReadU64(ulong addr)
    {
        ulong v = 0;
        ReadProcessMemory(_hProcess, addr, (byte*)&v, 8, out _);
        return v;
    }

    /// <summary>引数を 16 進で表示。ポインタが文字列を指していそうなら中身も添える。</summary>
    private string FormatArg(ulong v)
    {
        string hex = $"0x{v:X}";
        if (!_opt.PeekStrings || v < 0x10000 || v > 0x7FFF_FFFF_FFFF) return hex;
        byte* buf = stackalloc byte[256];
        if (!ReadProcessMemory(_hProcess, v, buf, 256, out nint read) || read < 8) return hex;
        int n = (int)read;

        // UTF-16
        int c = 0;
        while (c + 1 < n)
        {
            char ch = (char)(buf[c] | (buf[c + 1] << 8));
            if (ch == 0) break;
            if (!IsPrintableWide(ch)) { c = -1; break; }
            c += 2;
        }
        if (c >= 6 && c + 1 < n)
            return $"{hex} L\"{Escape(new string((char*)buf, 0, c / 2))}\"";

        // ANSI / UTF-8 / Shift_JIS
        c = 0;
        while (c < n && buf[c] != 0)
        {
            byte x = buf[c];
            if (x < 0x20 && x != '\t' && x != '\r' && x != '\n') { c = -1; break; }
            c++;
        }
        if (c >= 3 && c < n)
        {
            var span = new ReadOnlySpan<byte>(buf, c);
            string? s = TryDecode(span, StrictUtf8) ?? TryDecode(span, StrictSjis);
            if (s != null && s.All(IsPrintableWide)) return $"{hex} \"{Escape(s)}\"";
        }
        return hex;
    }

    private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);
    private static readonly Encoding StrictSjis = CreateSjis();

    private static Encoding CreateSjis()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        return Encoding.GetEncoding(932, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
    }

    private static string? TryDecode(ReadOnlySpan<byte> b, Encoding enc)
    {
        try { return enc.GetString(b); } catch { return null; }
    }

    /// <summary>\u6587\u5B57\u5217\u3068\u307F\u306A\u3059\u6587\u5B57: ASCII / Latin-1 / \u304B\u306A\u30FB\u8A18\u53F7 / CJK \u7D71\u5408\u6F22\u5B57 / \u5168\u89D2\u3002</summary>
    private static bool IsPrintableWide(char ch) =>
        ch is >= ' ' and <= '~' or '\t' or '\r' or '\n' or >= '\u00A0' and <= '\u00FF'
            or >= '\u3000' and <= '\u30FF' or >= '\u4E00' and <= '\u9FFF' or >= '\uFF01' and <= '\uFF9F';

    private static string Escape(string s)
    {
        s = s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "\\r").Replace("\n", "\\n").Replace("\t", "\\t");
        return s.Length > 120 ? s[..120] + "…" : s;
    }

    private void Log(LogKind kind, int tid, string msg) => Emit(new LogEntry { Kind = kind, Tid = tid, Function = msg });

    private void Emit(LogEntry e, TimeSpan? at = null)
    {
        var t = at ?? _clock.Elapsed;
        e.Seq = ++_seq;
        e.TimeMs = t.TotalMilliseconds;
        e.Wall = _startWall + t; // DateTime.Now は精度が粗いので、開始時刻 + 経過時間で求める
        _out.Enqueue(e);
    }
}
