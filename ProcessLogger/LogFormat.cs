using System.Text;

namespace ProcessLogger;

/// <summary>ログ 1 行の書式 (画面・TSV 共通)。</summary>
public static class LogFormat
{
    public const string TsvHeader = "seq\tpid\twall_time\ttime_ms\ttid\tkind\tdepth\tfunction\targs\tret\tduration_ms\tcaller";

    public static string KindText(LogKind k) => k switch
    {
        LogKind.Call => "CALL", LogKind.Return => "RET", LogKind.Info => "INFO", LogKind.DebugString => "ODS", _ => "ERR",
    };

    public static string Wall(DateTime t) => t.ToString("yyyy-MM-dd HH:mm:ss.ffffff");
    public static string WallShort(DateTime t) => t.ToString("HH:mm:ss.ffffff");
    public static string Duration(double ms) => ms < 0 ? "" : ms.ToString("F3");

    public static string ToTsv(LogEntry e)
    {
        static string C(string s) => s.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');
        return $"{e.Seq}\t{e.Pid}\t{Wall(e.Wall)}\t{e.TimeMs:F3}\t{e.Tid}\t{KindText(e.Kind)}\t{e.Depth}\t{C(e.Function)}\t{C(e.Args)}\t{C(e.Ret)}\t{Duration(e.DurationMs)}\t{C(e.Caller)}";
    }
}

/// <summary>関数 1 つ分の集計。</summary>
public sealed class FuncStat
{
    public string Name = "";
    public long Count;
    public DateTime FirstWall, LastWall;
    public double FirstMs, LastMs;
    public long DurCount;
    public double DurSum, DurMax;

    /// <summary>最初から最後の呼び出しまでの平均回数/秒 (2 回以上呼ばれたときのみ)。</summary>
    public double? PerSecond => Count >= 2 && LastMs > FirstMs ? (Count - 1) / ((LastMs - FirstMs) / 1000.0) : null;
    public double? DurAvg => DurCount > 0 ? DurSum / DurCount : null;
}

/// <summary>関数ごとの呼び出し回数・時刻・処理時間の集計。</summary>
public sealed class CallStats
{
    private readonly Dictionary<string, FuncStat> _map = new();
    public IReadOnlyCollection<FuncStat> All => _map.Values;
    /// <summary>前回 TakeChanged を呼んでから更新された関数。</summary>
    private readonly HashSet<FuncStat> _changed = new();

    public void Clear() { _map.Clear(); _changed.Clear(); }

    public void Add(LogEntry e)
    {
        if (e.Kind is not (LogKind.Call or LogKind.Return)) return;
        if (!_map.TryGetValue(e.Function, out var s))
            _map[e.Function] = s = new FuncStat { Name = e.Function };
        if (e.Kind == LogKind.Call)
        {
            if (s.Count == 0) { s.FirstWall = e.Wall; s.FirstMs = e.TimeMs; }
            s.Count++;
            s.LastWall = e.Wall;
            s.LastMs = e.TimeMs;
        }
        else if (e.DurationMs >= 0)
        {
            s.DurCount++;
            s.DurSum += e.DurationMs;
            if (e.DurationMs > s.DurMax) s.DurMax = e.DurationMs;
        }
        _changed.Add(s);
    }

    public List<FuncStat> TakeChanged()
    {
        var l = _changed.ToList();
        _changed.Clear();
        return l;
    }

    public void WriteTsv(string path)
    {
        using var w = new StreamWriter(path, false, new UTF8Encoding(true));
        w.WriteLine("function\tcount\tfirst_call\tlast_call\tcalls_per_sec\tduration_avg_ms\tduration_max_ms\tduration_samples");
        foreach (var s in _map.Values.OrderByDescending(s => s.Count))
            w.WriteLine($"{s.Name}\t{s.Count}\t{(s.Count > 0 ? LogFormat.Wall(s.FirstWall) : "")}\t{(s.Count > 0 ? LogFormat.Wall(s.LastWall) : "")}\t" +
                        $"{s.PerSecond?.ToString("F2")}\t{s.DurAvg?.ToString("F3")}\t{(s.DurCount > 0 ? s.DurMax.ToString("F3") : "")}\t{s.DurCount}");
    }
}
