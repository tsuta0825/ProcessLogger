using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using ProcessLogger;

namespace ProbeTest;

/// <summary>
/// 第1段階のテスト用コンシューマ。
///   ProbeTest &lt;probe.dll&gt; &lt;testlib.dll&gt; &lt;exe&gt; [--cap N] [--only name,name] [--attach] [-- exeargs...]
/// 対象 exe を中断状態で起動し、共有メモリを用意し、プローブ DLL を注入して記録を読む。
/// </summary>
static unsafe class Program
{
    const uint CREATE_SUSPENDED = 0x4;
    const uint MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000, MEM_RELEASE = 0x8000;
    const uint PAGE_READWRITE = 4;
    const uint PROCESS_ALL = 0x1FFFFF;
    const uint INFINITE = 0xFFFFFFFF;
    const uint TH32CS_SNAPMODULE = 0x8, TH32CS_SNAPMODULE32 = 0x10;

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr, nint size, uint type, uint prot);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool VirtualFreeEx(IntPtr h, IntPtr addr, nint size, uint type);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr sa, nint stack, IntPtr start, IntPtr arg, uint flags, out int tid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint ResumeThread(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetExitCodeThread(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern IntPtr GetModuleHandleW(string? name);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi, ExactSpelling = true)]
    static extern IntPtr GetProcAddress(IntPtr h, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateFileMappingW(IntPtr hFile, IntPtr sa, uint prot, uint hi, uint lo, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern byte* MapViewOfFile(IntPtr h, uint access, uint hi, uint lo, nint bytes);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateToolhelp32Snapshot(uint flags, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DuplicateHandle(IntPtr srcProc, IntPtr srcH, IntPtr dstProc, out IntPtr dstH, uint access, bool inherit, uint opts);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct MODULEENTRY32W
    {
        public uint dwSize, th32ModuleID, th32ProcessID, GlblcntUsage, ProccntUsage;
        public IntPtr modBaseAddr; public uint modBaseSize; public IntPtr hModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExePath;
    }
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool Module32FirstW(IntPtr snap, ref MODULEENTRY32W e);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool Module32NextW(IntPtr snap, ref MODULEENTRY32W e);

    static byte* _base;
    static ulong _cap, _mask;
    static int _recSize;
    static byte* _ring;

    static T HRead<T>(int off) where T : unmanaged => *(T*)(_base + off);
    static void HWrite<T>(int off, T v) where T : unmanaged => *(T*)(_base + off) = v;

    const uint THREAD_GET = 0x0008 | 0x0002 | 0x0040; // SUSPEND_RESUME|GET_CONTEXT|QUERY_INFORMATION
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenThread(uint access, bool inherit, int tid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint SuspendThread(IntPtr h);
    const uint TH32CS_SNAPTHREAD = 0x4;
    [StructLayout(LayoutKind.Sequential)]
    struct THREADENTRY32 { public uint dwSize, cntUsage, th32ThreadID, th32OwnerProcessID; public int tpBasePri, tpDeltaPri; public uint dwFlags; }
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool Thread32First(IntPtr s, ref THREADENTRY32 e);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool Thread32Next(IntPtr s, ref THREADENTRY32 e);

    static IntPtr hProcGlobal;
    static int Inspect(int pid)
    {
        hProcGlobal = OpenProcess(PROCESS_ALL, false, pid);
        // モジュール一覧
        var mods = new List<(ulong Base, ulong Size, string Name)>();
        IntPtr ms = CreateToolhelp32Snapshot(0x8 | 0x10, pid);
        if (ms != (IntPtr)(-1) && ms != 0)
        {
            var e = new MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<MODULEENTRY32W>() };
            if (Module32FirstW(ms, ref e)) do mods.Add(((ulong)e.modBaseAddr, e.modBaseSize, e.szModule)); while (Module32NextW(ms, ref e));
            Native.CloseHandle(ms);
        }
        string Where(ulong a) { foreach (var m in mods) if (a >= m.Base && a < m.Base + m.Size) return $"{m.Name}+0x{a - m.Base:X}"; return $"0x{a:X}"; }

        IntPtr ts = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        var te = new THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<THREADENTRY32>() };
        byte* ctx = (byte*)NativeMemory.AlignedAlloc(1232, 16);
        if (Thread32First(ts, ref te))
            do
            {
                if (te.th32OwnerProcessID != pid) continue;
                IntPtr ht = OpenThread(THREAD_GET, false, (int)te.th32ThreadID);
                if (ht == 0) { Console.WriteLine($"  T{te.th32ThreadID}: open失敗"); continue; }
                uint sc = SuspendThread(ht);
                *(uint*)(ctx + 0x30) = 0x00100000 | 0x1 | 0x2;
                bool ok = Native.GetThreadContext(ht, ctx);
                ulong rip = *(ulong*)(ctx + 0xF8), rsp = *(ulong*)(ctx + 0x98);
                // スタックを粗く歩いて、モジュール内に入る戻り先を列挙する
                var frames = new List<string>();
                byte* sbuf = stackalloc byte[8192];
                bool rok = Native.ReadProcessMemory(hProcGlobal, rsp, sbuf, 8192, out nint got);
                int rerr = Marshal.GetLastWin32Error();
                if (got > 0)
                {
                    ulong last = 0;
                    for (int k = 0; k + 8 <= (int)got && frames.Count < 16; k += 8)
                    {
                        ulong v = *(ulong*)(sbuf + k);
                        foreach (var m in mods)
                            if (v >= m.Base && v < m.Base + m.Size && v != last)
                            {
                                frames.Add(Where(v)); last = v; break;
                            }
                    }
                }
                ResumeThread(ht);
                Native.CloseHandle(ht);
                Console.WriteLine($"  T{te.th32ThreadID}: suspendCount={sc} RIP={Where(rip)} RSP=0x{rsp:X} read={rok}/{got} err={rerr}");
                foreach (var fr in frames) Console.WriteLine($"        {fr}");
            } while (Thread32Next(ts, ref te));
        Native.CloseHandle(ts);
        return 0;
    }

    static int Sym(string module, string[] offsets)
    {
        IntPtr h = GetCurrentProcess();
        Native.SymSetOptions(Native.SYMOPT_UNDNAME | Native.SYMOPT_DEFERRED_LOADS);
        string sp = $"{Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)}\\Temp\\symcache;srv*{Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)}\\Temp\\symcache*https://msdl.microsoft.com/download/symbols";
        Native.SymInitializeW(h, sp, false);
        IntPtr mod = GetModuleHandleW(module);
        var pathSb = new StringBuilder(260);
        GetModuleFileNameW(mod, pathSb, 260);
        ulong baseAddr = Native.SymLoadModuleExW(h, 0, pathSb.ToString(), null, (ulong)mod, 0, 0, 0);
        Console.WriteLine($"[d] load base=0x{baseAddr:X} path={pathSb} err={Marshal.GetLastWin32Error()}");
        byte* si = stackalloc byte[88 + 1024];
        foreach (var o in offsets)
        {
            ulong off = ulong.Parse(o.Replace("0x", ""), System.Globalization.NumberStyles.HexNumber);
            ulong addr = (ulong)mod + off;
            *(uint*)(si) = 88; *(uint*)(si + 80) = 1000;
            if (Native.SymFromAddrW(h, addr, out ulong disp, si))
            {
                string name = Marshal.PtrToStringUni((IntPtr)(si + 84))!;
                Console.WriteLine($"  {module}+0x{off:X} = {name}+0x{disp:X}");
            }
            else
            {
                var near = NearestExport(pathSb.ToString(), (uint)off);
                Console.WriteLine($"  {module}+0x{off:X} ≈ {near}");
            }
        }
        return 0;
    }

    static string NearestExport(string path, uint rva)
    {
        try
        {
            var a = PeAnalyzer.Analyze(path);
            var best = a.Functions.Where(f => f.Rva <= rva).OrderByDescending(f => f.Rva).FirstOrDefault();
            var bestExp = a.Functions.Where(f => f.IsExport && f.Rva <= rva).OrderByDescending(f => f.Rva).FirstOrDefault();
            string s = best == null ? "?" : $"{best.Name}+0x{rva - best.Rva:X}";
            if (bestExp != null) s += $"   [export {bestExp.Name}+0x{rva - bestExp.Rva:X}]";
            return s;
        }
        catch (Exception e) { return $"?({e.Message})"; }
    }
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ProcessIdToSessionId(uint pid, out uint sid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern uint GetModuleFileNameW(IntPtr h, StringBuilder sb, uint n);

    static int Main(string[] argv)
    {
        if (argv.Length >= 2 && argv[0] == "--inspect") return Inspect(int.Parse(argv[1]));
        if (argv.Length >= 3 && argv[0] == "--sym") return Sym(argv[1], argv[2..]);
        var rest = new List<string>();
        string? probe = null, dll = null, exe = null, only = null;
        ulong cap = 1u << 16;
        bool attach = false, noinject = false, debugger = false;
        bool suspend = false;  // 既定の起動方式 (下で設定)
        for (int i = 0; i < argv.Length; i++)
        {
            switch (argv[i])
            {
                case "--cap": cap = ulong.Parse(argv[++i]); break;
                case "--only": only = argv[++i]; break;
                case "--attach": attach = true; break;
                case "--debugger": debugger = true; break;
                case "--noinject": noinject = true; break;
                case "--": rest.AddRange(argv[(i + 1)..]); i = argv.Length; break;
                default:
                    if (probe == null) probe = argv[i];
                    else if (dll == null) dll = argv[i];
                    else if (exe == null) exe = argv[i];
                    else rest.Add(argv[i]);
                    break;
            }
        }
        if (probe == null || dll == null || exe == null)
        {
            Console.Error.WriteLine("usage: ProbeTest <probe.dll> <testlib.dll> <exe> [--cap N] [--only a,b] [--attach] [-- exeargs...]");
            return 2;
        }
        probe = Path.GetFullPath(probe); dll = Path.GetFullPath(dll); exe = Path.GetFullPath(exe);
        if ((cap & (cap - 1)) != 0) { Console.Error.WriteLine("cap must be power of two"); return 2; }
        suspend = !attach && !debugger;   // 既定は中断起動方式

        var analysis = PeAnalyzer.Analyze(dll);
        var funcs = analysis.Functions;
        if (only != null)
        {
            var set = only.Split(',').ToHashSet(StringComparer.OrdinalIgnoreCase);
            funcs = funcs.Where(f => set.Contains(f.Name)).ToList();
        }
        Console.WriteLine($"[i] {analysis.SymbolStatus}");
        Console.WriteLine($"[i] 対象関数 {funcs.Count} / 全 {analysis.Functions.Count}");

        // ---- 共有メモリ ----
        _recSize = Shm.RECORD_SIZE;
        int funcOffset = Shm.HEADER_SIZE;
        int funcBytes = funcs.Count * 8;
        funcBytes = (funcBytes + 63) & ~63;
        int ringOffset = funcOffset + funcBytes;
        nint total = ringOffset + (nint)cap * _recSize;

        // 起動する。attach 指定時はデバッガを使わず、途中から注入する。
        var si = new Native.STARTUPINFO { cb = Marshal.SizeOf<Native.STARTUPINFO>() };
        var cmd = new StringBuilder($"\"{exe}\" {string.Join(' ', rest)}");
        uint flags = Native.CREATE_NEW_CONSOLE
            | (attach ? 0u : suspend ? CREATE_SUSPENDED : Native.DEBUG_ONLY_THIS_PROCESS);
        if (!Native.CreateProcessW(exe, cmd, 0, 0, false, flags, 0, Path.GetDirectoryName(exe), ref si, out var pi))
        {
            Console.Error.WriteLine($"CreateProcess 失敗 {Marshal.GetLastWin32Error()}"); return 3;
        }
        int pid = pi.dwProcessId;
        ProcessIdToSessionId((uint)pid, out uint tses);
        ProcessIdToSessionId((uint)Environment.ProcessId, out uint mses);
        Console.WriteLine($"[d] consumer session={mses} target session={tses}");
        if (debugger) Native.DebugSetProcessKillOnExit(false);
        string mapName = $"Local\\ProcessLoggerProbe_{pid}";
        Console.WriteLine($"[d] pid={pid} mapName={mapName}");
        IntPtr map = CreateFileMappingW((IntPtr)(-1), 0, PAGE_READWRITE, (uint)(total >> 32), (uint)(total & 0xFFFFFFFF), mapName);
        if (map == 0) { Console.Error.WriteLine($"CreateFileMapping 失敗 {Marshal.GetLastWin32Error()}"); return 3; }
        Console.WriteLine($"[d] CreateFileMapping err={Marshal.GetLastWin32Error()} (183=既存)");
        _shmHandle = map;
        _base = MapViewOfFile(map, 0xF001F, 0, 0, 0);
        if (_base == null) { Console.Error.WriteLine("MapViewOfFile 失敗"); return 3; }
        _cap = cap; _mask = cap - 1; _ring = _base + ringOffset;

        HWrite(Shm.H_magic, Shm.MAGIC);
        HWrite(Shm.H_version, Shm.VERSION);
        HWrite(Shm.H_headerSize, (uint)ringOffset);
        HWrite(Shm.H_recordSize, (uint)_recSize);
        HWrite(Shm.H_capacity, cap);
        HWrite(Shm.H_funcCount, (uint)funcs.Count);
        HWrite(Shm.H_funcOffset, (uint)funcOffset);
        string dllName = Path.GetFileName(dll);
        fixed (char* p = dllName) Buffer.MemoryCopy(p, _base + Shm.H_dllName, 260 * 2, (dllName.Length + 1) * 2);
        for (int i = 0; i < funcs.Count; i++) *(uint*)(_base + funcOffset + i * 8) = funcs[i].Rva;
        HWrite(Shm.H_consumerState, Shm.CONSUMER_ACTIVE);
        HWrite(Shm.H_heartbeat, (ulong)Environment.TickCount64);

        IntPtr hProc = pi.hProcess;

        if (attach)
        {
            // 動いているプロセスに途中から注入する
            Thread.Sleep(600);
            if (!InjectAndStart(hProc, probe)) { Native.TerminateProcess(hProc, 1); return 4; }
            Console.WriteLine("[i] 稼働中プロセスへプローブ注入完了。");
            goto readLoop;
        }

        if (suspend)
        {
            // 中断状態で起動 → 注入 → 再開。対象 DLL の読み込み前にフックを仕掛けられる。
            if (!InjectAndStart(hProc, probe)) { Native.TerminateProcess(hProc, 1); return 4; }
            Console.WriteLine("[i] 中断状態でプローブ注入完了。再開します。");
            ResumeThread(pi.hThread);
            goto readLoop;
        }

        // ---- デバッグイベントを回し、最初のブレークポイントで注入してデタッチ ----
        byte* ev = stackalloc byte[Native.DEBUG_EVENT_SIZE];
        bool injected = false, firstBp = true;
        while (!injected)
        {
            if (!Native.WaitForDebugEvent(ev, 10000)) { Console.Error.WriteLine("WaitForDebugEvent タイムアウト"); Native.TerminateProcess(hProc, 1); return 4; }
            uint code = *(uint*)(ev + Native.DE_Code);
            int etid = *(int*)(ev + Native.DE_Tid);
            uint status = Native.DBG_CONTINUE;
            if (code == Native.EXCEPTION_DEBUG_EVENT)
            {
                uint exCode = *(uint*)(ev + Native.DE_Union);
                if (exCode == Native.EXCEPTION_BREAKPOINT && firstBp)
                {
                    firstBp = false;
                    // ローダーは初期化済み。だが BeingDebugged=TRUE の状態で DLL を注入すると
                    // 並列ローダーが壊れ、以後の LoadLibrary が LdrpDrainWorkQueue でデッドロックする。
                    // そこで「メインスレッドを止める → デタッチ (BeingDebugged を解除) → 注入 → 再開」の順にする。
                    SuspendThread(pi.hThread);
                    Native.ContinueDebugEvent(pid, etid, Native.DBG_CONTINUE);
                    Native.DebugActiveProcessStop(pid);
                    if (!noinject && !InjectAndStart(hProc, probe)) { Native.TerminateProcess(hProc, 1); return 4; }
                    Console.WriteLine(noinject ? "[i] 注入なし。再開します。" : "[i] プローブ注入完了。再開します。");
                    ResumeThread(pi.hThread);
                    injected = true;
                    break;
                }
                else status = Native.DBG_EXCEPTION_NOT_HANDLED;
            }
            else if (code == Native.EXIT_PROCESS_DEBUG_EVENT)
            {
                Console.Error.WriteLine("注入前に対象が終了しました"); return 4;
            }
            Native.ContinueDebugEvent(pid, etid, status);
        }

        readLoop:
        // ---- 記録を読む ----
        var recs = new List<Rec>();
        var funcNames = funcs.Select(f => f.Name).ToArray();
        long readIdx = 0;
        var sw = Stopwatch.StartNew();
        bool procExited = false;
        var hb = new System.Threading.Timer(_ => HWrite(Shm.H_heartbeat, (ulong)Environment.TickCount64), null, 0, 500);
        while (true)
        {
            readIdx = DrainTo(recs, readIdx);
            uint wait = WaitForSingleObject(hProc, 20);
            if (wait == 0) { procExited = true; readIdx = DrainTo(recs, readIdx); break; }
            if (sw.Elapsed.TotalSeconds > 120) { Console.Error.WriteLine("タイムアウト"); break; }
        }
        hb.Dispose();

        GetExitCodeProcess(hProc, out uint exitCode);
        Console.WriteLine($"[d] 対象終了コード=0x{exitCode:X8}");
        uint probeState = HRead<uint>(Shm.H_probeState);
        long dropped = HRead<long>(Shm.H_dropped);
        long wrote = HRead<long>(Shm.H_writeIdx);
        string msg = Marshal.PtrToStringUni((IntPtr)(_base + Shm.H_message)) ?? "";
        Console.WriteLine($"[i] probeState={probeState} hooked={HRead<uint>(Shm.H_hookedCount)} failed={HRead<uint>(Shm.H_failedCount)} msg={msg}");
        Console.WriteLine($"[i] 書込レコード {wrest(wrote)} 取得 {recs.Count} 取りこぼし {dropped} useTsc={HRead<uint>(Shm.H_useTsc)}");

        Report(recs, funcNames);
        return 0;
    }

    static string wrest(long v) => v.ToString();

    static long DrainTo(List<Rec> outList, long readIdx)
    {
        long w = Volatile.Read(ref *(long*)(_base + Shm.H_writeIdx));
        for (; readIdx < w; readIdx++)
        {
            byte* r = _ring + (nint)(((ulong)readIdx & _mask) * (ulong)_recSize);
            ulong seq = Volatile.Read(ref *(ulong*)(r + Shm.R_seq));
            // seq が書き込み完了を示すまで待つ (満杯時の上書きに注意しつつ)
            int spin = 0;
            while (seq != (ulong)readIdx + 1)
            {
                if (++spin > 2_000_000) return readIdx; // 書き手が止まった: 次回に回す
                seq = Volatile.Read(ref *(ulong*)(r + Shm.R_seq));
            }
            outList.Add(new Rec
            {
                Seq = seq,
                Time = *(ulong*)(r + Shm.R_time),
                Tid = *(uint*)(r + Shm.R_tid),
                Func = *(uint*)(r + Shm.R_func),
                Kind = *(ushort*)(r + Shm.R_kind),
                Depth = *(ushort*)(r + Shm.R_depth),
                A0 = *(ulong*)(r + Shm.R_a0),
                A1 = *(ulong*)(r + Shm.R_a1),
                A2 = *(ulong*)(r + Shm.R_a2),
                A3 = *(ulong*)(r + Shm.R_a3),
                Caller = *(ulong*)(r + Shm.R_caller),
            });
            Volatile.Write(ref *(long*)(_base + Shm.H_readIdx), readIdx + 1);
        }
        return readIdx;
    }

    static IntPtr _shmHandle;
    static bool InjectAndStart(IntPtr hProc, string probePath)
    {
        // LoadLibraryW でプローブを読み込ませる
        byte[] wpath = Encoding.Unicode.GetBytes(probePath + "\0");
        IntPtr remoteStr = VirtualAllocEx(hProc, 0, wpath.Length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (remoteStr == 0) { Console.Error.WriteLine("VirtualAllocEx 失敗"); return false; }
        fixed (byte* p = wpath)
            if (!Native.WriteProcessMemory(hProc, (ulong)remoteStr, p, wpath.Length, out _)) { Console.Error.WriteLine("Write 失敗"); return false; }
        IntPtr loadLib = GetProcAddress(GetModuleHandleW("kernel32.dll"), "LoadLibraryW");
        IntPtr th = CreateRemoteThread(hProc, 0, 0, loadLib, remoteStr, 0, out _);
        if (th == 0) { Console.Error.WriteLine("CreateRemoteThread(LoadLibrary) 失敗"); return false; }
        WaitForSingleObject(th, INFINITE);
        GetExitCodeThread(th, out uint llrc);
        Native.CloseHandle(th);
        VirtualFreeEx(hProc, remoteStr, 0, MEM_RELEASE);
        Console.WriteLine($"[d] LoadLibraryW rc(下位32bit)=0x{llrc:X}");

        // プローブの遠隔ベースを探す
        ulong probeBase = FindRemoteModule(hProc, Path.GetFileName(probePath));
        if (probeBase == 0) { Console.Error.WriteLine("注入したプローブが見つかりません"); return false; }

        // ProbeStart の RVA を自プロセスで求める
        IntPtr local = GetModuleHandleW(probePath);
        bool loadedHere = local == 0;
        if (loadedHere) local = LoadLibraryW(probePath);
        if (local == 0) { Console.Error.WriteLine("プローブをローカルで開けません"); return false; }
        IntPtr startLocal = GetProcAddress(local, "ProbeStart");
        if (startLocal == 0) { Console.Error.WriteLine("ProbeStart が見つかりません"); return false; }
        ulong rva = (ulong)startLocal - (ulong)local;
        IntPtr remoteStart = (IntPtr)(probeBase + rva);

        // 共有メモリのハンドルを対象プロセスに複製し、それを ProbeStart に渡す
        // (名前つきオブジェクトの名前空間はサンドボックスやセッションで食い違うことがあるため)
        const uint FILE_MAP_ALL = 0xF001F;
        if (!DuplicateHandle(GetCurrentProcess(), _shmHandle, hProc, out IntPtr remoteMap, FILE_MAP_ALL, false, 0))
        {
            Console.Error.WriteLine($"DuplicateHandle 失敗 {Marshal.GetLastWin32Error()}"); return false;
        }

        IntPtr th2 = CreateRemoteThread(hProc, 0, 0, remoteStart, remoteMap, 0, out _);
        if (th2 == 0) { Console.Error.WriteLine("CreateRemoteThread(ProbeStart) 失敗"); return false; }
        WaitForSingleObject(th2, INFINITE);
        GetExitCodeThread(th2, out uint rc);
        Native.CloseHandle(th2);
        if (rc != 0) { Console.Error.WriteLine($"ProbeStart が失敗 rc={rc}"); return false; }
        return true;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr LoadLibraryW(string path);

    static ulong FindRemoteModule(IntPtr hProc, string name)
    {
        int pid = 0;
        // プロセス ID を取得するために GetProcessId を使う
        pid = GetProcessId(hProc);
        for (int tries = 0; tries < 50; tries++)
        {
            IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if (snap != (IntPtr)(-1) && snap != 0)
            {
                var e = new MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<MODULEENTRY32W>() };
                if (Module32FirstW(snap, ref e))
                {
                    do
                    {
                        if (string.Equals(e.szModule, name, StringComparison.OrdinalIgnoreCase))
                        {
                            Native.CloseHandle(snap);
                            return (ulong)e.modBaseAddr;
                        }
                    } while (Module32NextW(snap, ref e));
                }
                Native.CloseHandle(snap);
            }
            else if (tries == 0) Console.WriteLine($"[d] snapshot 失敗 err={Marshal.GetLastWin32Error()} pid={pid}");
            Thread.Sleep(20);
        }
        return 0;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern int GetProcessId(IntPtr h);

    // ---- 結果の検証・表示 ----
    static void Report(List<Rec> recs, string[] names)
    {
        string Name(uint i) => i < names.Length ? names[i] : $"#{i}";
        ulong tick0 = HRead<ulong>(Shm.H_tick0);
        ulong freq = HRead<ulong>(Shm.H_tickFreq);
        double ToMs(ulong ticks) => freq == 0 ? 0 : (double)ticks / freq * 1000.0;

        int calls = recs.Count(r => r.Kind == Shm.REC_CALL);
        int rets = recs.Count(r => r.Kind == Shm.REC_RET);
        int unwinds = recs.Count(r => r.Kind == Shm.REC_UNWIND);
        Console.WriteLine($"[i] CALL={calls} RET={rets} UNWIND={unwinds}");

        // 関数ごとの回数
        var byFunc = recs.Where(r => r.Kind == Shm.REC_CALL).GroupBy(r => r.Func)
            .OrderByDescending(g => g.Count());
        foreach (var g in byFunc)
            Console.WriteLine($"    {Name(g.Key),-24} {g.Count()}");

        // ThrowCatch / SehTest 周辺を表示
        int from = recs.FindIndex(r => Name(r.Func) == "ThrowCatch");
        if (from < 0) from = 0;
        Console.WriteLine($"[i] ThrowCatch 付近 (index {from}):");
        foreach (var r in recs.Skip(from).Take(30))
        {
            string k = r.Kind switch { Shm.REC_CALL => "CALL", Shm.REC_RET => "RET ", Shm.REC_UNWIND => "UNW ", _ => "?" };
            if (r.Kind == Shm.REC_CALL)
                Console.WriteLine($"    #{r.Seq,-5} T{r.Tid} d{r.Depth} {k} {Name(r.Func),-20} ret@0x{r.Caller:X}");
            else
                Console.WriteLine($"    #{r.Seq,-5} T{r.Tid} d{r.Depth} {k} {Name(r.Func),-20} rax={(long)r.A0} dur={ToMs(r.A1):F4}");
        }

        // 最初の 40 件を表示
        Console.WriteLine("[i] 先頭イベント:");
        foreach (var r in recs.Take(5))
        {
            string k = r.Kind switch { Shm.REC_CALL => "CALL", Shm.REC_RET => "RET ", Shm.REC_UNWIND => "UNW ", _ => "?" };
            if (r.Kind == Shm.REC_CALL)
                Console.WriteLine($"    #{r.Seq,-5} T{r.Tid} d{r.Depth} {k} {Name(r.Func),-20} a=({(long)r.A0},{(long)r.A1},{(long)r.A2},{(long)r.A3}) ret@0x{r.Caller:X}");
            else
                Console.WriteLine($"    #{r.Seq,-5} T{r.Tid} d{r.Depth} {k} {Name(r.Func),-20} rax={(long)r.A0} dur={ToMs(r.A1):F4}ms");
        }

        // SpinUs の処理時間 (精度確認)
        var spin = recs.Where(r => r.Kind == Shm.REC_RET && Name(r.Func) == "SpinUs").Select(r => ToMs(r.A1)).ToList();
        if (spin.Count > 0)
            Console.WriteLine($"[i] SpinUs 処理時間: 件数={spin.Count} 最小={spin.Min():F4} 平均={spin.Average():F4} 最大={spin.Max():F4} ms");
    }
}
