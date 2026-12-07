using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;

namespace ProcessLogger;

/// <summary>
/// インラインフック方式の記録 (自分で起動する版)。対象 exe を起動し、ProbeSession に
/// プロセスハンドルを渡して共有メモリ作成・プローブ注入・ドレインを行わせる。
/// すべての処理は専用スレッド 1 本で行う。
/// </summary>
public sealed unsafe class ProbeTracer : ITracer
{
    private readonly TraceOptions _opt;
    private readonly ConcurrentQueue<LogEntry> _out;
    private readonly string _dllName;
    private readonly string[] _funcNames;

    private long _seq;
    private ProbeSession? _session;
    private IntPtr _hProcess;
    private Thread? _thread;

    public event Action<string>? Finished;
    public bool IsRunning => _thread?.IsAlive == true;

    public ProbeTracer(TraceOptions opt, ConcurrentQueue<LogEntry> output)
    {
        _opt = opt;
        _out = output;
        _dllName = Path.GetFileName(opt.DllPath);
        _funcNames = opt.Functions.Select(f => f.Name).ToArray();
    }

    public void Start()
    {
        _thread = new Thread(Run) { IsBackground = true, Name = "ProbeLoop" };
        _thread.Start();
    }

    public void Detach() => _session?.RequestDetach();
    public void Kill() { _session?.RequestKill(); if (_hProcess != 0) Native.TerminateProcess(_hProcess, 1); }

    private void Run()
    {
        string result;
        try { result = Loop(); }
        catch (Exception ex) { result = "エラー: " + ex.Message; Log(LogKind.Error, result); }
        finally { if (_hProcess != 0) { Native.CloseHandle(_hProcess); _hProcess = 0; } }
        Finished?.Invoke(result);
    }

    private string Loop()
    {
        var probes = ProbePath.Resolve(_opt);

        // ---- 対象を起動 ----
        bool suspend = !_opt.ProbeInjectAfterStart;
        var si = new Native.STARTUPINFO { cb = Marshal.SizeOf<Native.STARTUPINFO>() };
        var cmd = new StringBuilder($"\"{_opt.ExePath}\" {_opt.Arguments}");
        uint flags = Native.CREATE_NEW_CONSOLE | (suspend ? CREATE_SUSPENDED : 0u);
        string cwd = string.IsNullOrWhiteSpace(_opt.WorkingDirectory)
            ? Path.GetDirectoryName(_opt.ExePath)! : _opt.WorkingDirectory;
        if (!Native.CreateProcessW(_opt.ExePath, cmd, 0, 0, false, flags, 0, cwd, ref si, out var pi))
            return $"プロセスの起動に失敗しました (エラー {Marshal.GetLastWin32Error()})";
        _hProcess = pi.hProcess;
        int pid = pi.dwProcessId;

        if (!suspend) Thread.Sleep(300);   // 起動後注入: ローダー初期化を待つ

        _session = new ProbeSession(_opt, _out, () => Interlocked.Increment(ref _seq),
            _hProcess, pid, probes, _dllName, _funcNames);
        // 中断起動のときは注入成功後に本スレッドを再開する
        string result = _session.Run(suspend ? pi.hThread : 0);
        Native.CloseHandle(pi.hThread);
        return result;
    }

    private void Log(LogKind kind, string message) =>
        _out.Enqueue(new LogEntry { Seq = Interlocked.Increment(ref _seq), Kind = kind, Function = message, Wall = DateTime.Now });

    private const uint CREATE_SUSPENDED = 0x4;
}

/// <summary>プローブ関連ファイル (PLProbe64.dll / PLProbe32.dll / PLInject32.exe) のパス解決。</summary>
internal static class ProbePath
{
    public static ProbeBinaries Resolve(TraceOptions opt)
    {
        var b = new ProbeBinaries
        {
            Probe64 = !string.IsNullOrWhiteSpace(opt.ProbeDllPath) ? opt.ProbeDllPath : Find("PLProbe64.dll"),
            Probe32 = Find("PLProbe32.dll"),
            Broker32 = Find("PLInject32.exe"),
        };
        return b;
    }

    private static string Find(string name)
    {
        string baseDir = AppContext.BaseDirectory;
        string[] candidates =
        {
            Path.Combine(baseDir, name),
            Path.Combine(baseDir, "..", "..", "..", "..", "Probe", "bin", name),
        };
        foreach (var c in candidates)
            if (File.Exists(c)) return Path.GetFullPath(c);
        return Path.Combine(baseDir, name);
    }
}
