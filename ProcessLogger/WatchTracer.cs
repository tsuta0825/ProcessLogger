using System.Collections.Concurrent;

namespace ProcessLogger;

/// <summary>
/// インラインフック方式の記録 (待ち受け版)。自分では起動せず、指定した exe ファイル名の
/// プロセスが現れ、その中に対象 DLL がロードされたら OpenProcess してプローブを注入する。
/// 「出現するたび待ち受け続ける」ため、複数プロセスへ同時にアタッチし、ログは 1 つの
/// 出力キューに合流させる。制御は専用スレッド 1 本が持ち、各アタッチはその子スレッド。
/// </summary>
public sealed unsafe class WatchTracer : ITracer
{
    private readonly TraceOptions _opt;
    private readonly ConcurrentQueue<LogEntry> _out;
    private readonly string _exeName;
    private readonly string _dllName;
    private readonly string[] _funcNames;

    private long _seq;
    private volatile int _mode;          // 0=監視中, 1=切り離し要求, 2=強制終了要求
    private Thread? _controller;

    private readonly object _lock = new();
    private readonly HashSet<int> _handled = new();            // すでにアタッチ/判定済みの PID
    private readonly Dictionary<int, ProbeSession> _sessions = new();
    private readonly List<Thread> _workers = new();
    private int _attachedTotal;
    private long _hookedTotal, _droppedTotal;

    public event Action<string>? Finished;
    public bool IsRunning => _controller?.IsAlive == true;

    public WatchTracer(TraceOptions opt, ConcurrentQueue<LogEntry> output)
    {
        _opt = opt;
        _out = output;
        _exeName = Path.GetFileName(opt.ExePath);
        _dllName = Path.GetFileName(opt.DllPath);
        _funcNames = opt.Functions.Select(f => f.Name).ToArray();
    }

    public void Start()
    {
        _controller = new Thread(Run) { IsBackground = true, Name = "WatchLoop" };
        _controller.Start();
    }

    public void Detach() { if (_mode == 0) _mode = 1; }
    public void Kill() { _mode = 2; lock (_lock) foreach (var s in _sessions.Values) s.RequestKill(); }

    private void Run()
    {
        string result;
        try { result = Loop(); }
        catch (Exception ex) { result = "エラー: " + ex.Message; Log(LogKind.Error, result); }
        Finished?.Invoke(result);
    }

    private string Loop()
    {
        string probe = ProbePath.Resolve(_opt);
        if (!File.Exists(probe))
            return $"プローブ DLL が見つかりません: {probe}";
        if (string.IsNullOrWhiteSpace(_exeName))
            return "対象 exe のファイル名が指定されていません";

        Log(LogKind.Info, $"待ち受け開始: {_exeName} に {_dllName} がロードされたら自動アタッチします");

        int poll = Math.Max(30, _opt.WatchPollMs);
        while (_mode == 0)
        {
            ScanOnce(probe);
            // 停止要求に素早く反応できるよう、ポーリング間隔は細かく分けて待つ
            for (int waited = 0; waited < poll && _mode == 0; waited += 30)
                Thread.Sleep(Math.Min(30, poll - waited));
        }

        // ---- 停止処理: 全セッションに要求を出し、終わるまで待つ ----
        int m = _mode;
        List<Thread> workers;
        lock (_lock)
        {
            foreach (var s in _sessions.Values) { if (m == 2) s.RequestKill(); else s.RequestDetach(); }
            workers = _workers.ToList();
        }
        foreach (var t in workers) t.Join();

        string head = m == 2 ? "待ち受けを終了しました (全プロセス強制終了)" : "待ち受けを終了しました";
        string drop = _droppedTotal > 0 ? $" / 取りこぼし合計 {_droppedTotal:N0}" : "";
        return $"{head} (アタッチ {_attachedTotal} プロセス / フック合計 {_hookedTotal:N0} 関数{drop})";
    }

    /// <summary>1 回ぶんの走査: 新規プロセスを探してアタッチし、消えた PID を掃除する。</summary>
    private void ScanOnce(string probe)
    {
        foreach (int pid in ProbeSession.FindProcessesByExeName(_exeName))
        {
            lock (_lock) { if (_handled.Contains(pid)) continue; }
            // 対象 DLL がまだロードされていなければ、次回に回す (まだ handled にしない)
            if (ProbeSession.ModuleBase(pid, _dllName) == 0) continue;
            Attach(pid, probe);
        }

        // 消えた PID を handled から外す (PID 再利用で新しいプロセスを拾えるように)
        lock (_lock)
        {
            if (_handled.Count == 0) return;
            var alive = new HashSet<int>(ProbeSession.FindProcessesByExeName(_exeName));
            _handled.RemoveWhere(p => !alive.Contains(p) && !_sessions.ContainsKey(p));
        }
    }

    private void Attach(int pid, string probe)
    {
        lock (_lock) { if (!_handled.Add(pid)) return; }  // 二重アタッチ防止

        IntPtr h = ProbeSession.Open(pid);
        if (h == 0)
        {
            Log(LogKind.Error, $"プロセスを開けません (pid={pid})。権限が足りない可能性があります");
            return;
        }
        if (!ProbeSession.Is64Bit(h))
        {
            Log(LogKind.Info, $"32bit プロセスのためスキップ (pid={pid})");
            Native.CloseHandle(h);
            return;
        }

        var session = new ProbeSession(_opt, _out, () => Interlocked.Increment(ref _seq),
            h, pid, probe, _dllName, _funcNames);

        var worker = new Thread(() =>
        {
            try
            {
                Interlocked.Increment(ref _attachedTotal);
                Log(LogKind.Info, $"アタッチしました (pid={pid})");
                session.Run(0);
                Interlocked.Add(ref _hookedTotal, session.Hooked);
                Interlocked.Add(ref _droppedTotal, session.Dropped);
            }
            finally
            {
                Native.CloseHandle(h);
                lock (_lock) { _sessions.Remove(pid); }
            }
        })
        { IsBackground = true, Name = $"ProbeSession_{pid}" };

        lock (_lock) { _sessions[pid] = session; _workers.Add(worker); }
        worker.Start();
    }

    private void Log(LogKind kind, string message) =>
        _out.Enqueue(new LogEntry { Seq = Interlocked.Increment(ref _seq), Kind = kind, Function = message, Wall = DateTime.Now });
}
