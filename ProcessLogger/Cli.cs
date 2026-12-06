using System.Collections.Concurrent;
using System.Text;

namespace ProcessLogger;

/// <summary>GUI を出さずに 1 回トレースして TSV と集計を書き出す (動作確認・自動化用)。</summary>
internal static class Cli
{
    public static int Run(string exe, string dll, string? output, int detachAfterMs = 0)
    {
        output ??= Path.Combine(AppContext.BaseDirectory, "logs", $"{Path.GetFileNameWithoutExtension(dll)}_{DateTime.Now:yyyyMMdd_HHmmss}.tsv");
        output = Path.GetFullPath(output);
        Directory.CreateDirectory(Path.GetDirectoryName(output)!);
        var analysis = PeAnalyzer.Analyze(dll);
        var q = new ConcurrentQueue<LogEntry>();
        var tracer = new DebugTracer(new TraceOptions { ExePath = exe, DllPath = dll, Functions = analysis.Functions }, q);
        var done = new ManualResetEventSlim();
        string result = "";
        tracer.Finished += m => { result = m; done.Set(); };
        tracer.Start();
        if (detachAfterMs > 0 && !done.Wait(detachAfterMs)) tracer.Detach();
        if (!done.Wait(TimeSpan.FromSeconds(60))) { tracer.Kill(); done.Wait(TimeSpan.FromSeconds(5)); }

        var stats = new CallStats();
        using (var w = new StreamWriter(output, false, new UTF8Encoding(true)))
        {
            w.WriteLine($"# {analysis.Functions.Count} functions / {analysis.SymbolStatus}");
            foreach (var f in analysis.Functions) w.WriteLine($"# func 0x{f.Rva:X} {f.Name} ({f.NameSource}, {f.Source})");
            w.WriteLine(LogFormat.TsvHeader);
            while (q.TryDequeue(out var e)) { w.WriteLine(LogFormat.ToTsv(e)); stats.Add(e); }
            w.WriteLine($"# {result}");
        }
        stats.WriteTsv(SummaryPath(output));
        return 0;
    }

    public static string SummaryPath(string logPath) =>
        Path.Combine(Path.GetDirectoryName(logPath)!, Path.GetFileNameWithoutExtension(logPath) + "_summary.tsv");
}
