using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;

namespace ProcessLogger;

public sealed class MainForm : Form
{
    private const int MaxDisplayRows = 2_000_000;

    // ---- 設定欄 ----
    private readonly TextBox _exe = new() { Dock = DockStyle.Fill };
    private readonly TextBox _args = new() { Dock = DockStyle.Fill };
    private readonly TextBox _dll = new() { Dock = DockStyle.Fill };
    private readonly TextBox _logDir = new() { Dock = DockStyle.Fill };
    private readonly CheckBox _traceReturns = new() { Text = "戻り値・処理時間を記録", Checked = true, AutoSize = true };
    private readonly CheckBox _peekStrings = new() { Text = "文字列の引数を表示", Checked = true, AutoSize = true };
    private readonly NumericUpDown _maxHits = new() { Minimum = 0, Maximum = 100_000_000, Value = 0, Width = 90 };
    private readonly ComboBox _method = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 300 };
    private readonly CheckBox _injectAfter = new() { Text = "起動後に注入 (中断起動しない)", AutoSize = true };
    private readonly CheckBox _watch = new() { Text = "起動を待ち受けて自動アタッチ (複数可)", AutoSize = true };
    private readonly Button _start = new() { Text = "▶ 開始", AutoSize = true };
    private readonly Button _detach = new() { Text = "切り離し", AutoSize = true, Enabled = false };
    private readonly Button _kill = new() { Text = "強制終了", AutoSize = true, Enabled = false };
    private readonly Button _clear = new() { Text = "ログ表示クリア", AutoSize = true };
    private readonly Button _openLog = new() { Text = "ログを開く", AutoSize = true, Enabled = false };
    private readonly Button _openSummary = new() { Text = "集計を開く", AutoSize = true, Enabled = false };

    // ---- 関数一覧 ----
    private readonly TextBox _funcFilter = new() { Dock = DockStyle.Fill, PlaceholderText = "関数名で絞り込み" };
    private readonly ListView _funcList = new()
    {
        Dock = DockStyle.Fill, View = View.Details, CheckBoxes = true, FullRowSelect = true, HideSelection = false,
    };
    private readonly Label _funcInfo = new() { Dock = DockStyle.Fill, AutoSize = false, TextAlign = ContentAlignment.MiddleLeft };

    // ---- ログ表示 ----
    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill };
    private readonly TabPage _logTab = new("ログ");
    private readonly TabPage _statTab = new("集計");
    private readonly TextBox _logFilter = new() { Width = 280, PlaceholderText = "関数名で絞り込み (表示のみ)" };
    private readonly CheckBox _exactMatch = new() { Text = "完全一致", AutoSize = true };
    private readonly ListView _logView = new()
    {
        Dock = DockStyle.Fill, View = View.Details, VirtualMode = true, FullRowSelect = true,
        Font = new Font("Consolas", 9f),
    };
    private readonly CheckBox _autoScroll = new() { Text = "自動スクロール", Checked = true, AutoSize = true };

    // ---- 集計 ----
    private readonly ListView _statView = new()
    {
        Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, Font = new Font("Consolas", 9f),
    };
    private readonly Dictionary<FuncStat, ListViewItem> _statItems = new();
    private readonly StatComparer _statSorter = new();

    private readonly ToolStripStatusLabel _status = new() { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
    private readonly ToolStripStatusLabel _counter = new();

    private readonly List<LogEntry> _rows = new();   // メモリ上の全ログ (表示上限まで)
    private List<LogEntry> _view = new();             // 絞り込み後に表示している行
    private readonly CallStats _stats = new();
    private readonly ConcurrentQueue<LogEntry> _queue = new();
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 100 };
    private int _tick;
    private DllAnalysis? _analysis;
    private ITracer? _tracer;
    private StreamWriter? _writer;
    private string? _logPath;
    private bool _suppressCheck;
    private Settings _settings = new();

    private static readonly string SettingsPath =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ProcessLogger", "settings.json");

    public MainForm()
    {
        Text = "ProcessLogger — DLL 関数呼び出しロガー (x64)";
        Width = 1500; Height = 900;
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Yu Gothic UI", 9f);

        Controls.Add(BuildMain());
        Controls.Add(BuildSettings());
        var ss = new StatusStrip();
        ss.Items.Add(_status);
        ss.Items.Add(_counter);
        Controls.Add(ss);

        _start.Click += (_, _) => StartTrace();
        _detach.Click += (_, _) => { _tracer?.Detach(); _status.Text = "切り離し中…"; };
        _kill.Click += (_, _) => _tracer?.Kill();
        _clear.Click += (_, _) => { _rows.Clear(); _view.Clear(); _logView.VirtualListSize = 0; UpdateCounter(); };
        _openLog.Click += (_, _) => { if (_logPath != null) OpenFile(_logPath); };
        _openSummary.Click += (_, _) => { if (_logPath != null) OpenFile(Cli.SummaryPath(_logPath)); };
        _funcFilter.TextChanged += (_, _) => RefreshFuncList();
        _funcList.ItemChecked += (_, e) => { if (!_suppressCheck && e.Item.Tag is FunctionInfo f) { f.Enabled = e.Item.Checked; UpdateFuncInfo(); } };
        _logView.RetrieveVirtualItem += (_, e) => e.Item = MakeLogItem(_view[e.ItemIndex]);
        _logFilter.TextChanged += (_, _) => ApplyLogFilter();
        _exactMatch.CheckedChanged += (_, _) => ApplyLogFilter();
        _statView.ColumnClick += (_, e) => { _statSorter.SetColumn(e.Column); _statView.Sort(); };
        _statView.DoubleClick += (_, _) =>
        {
            if (_statView.SelectedItems.Count == 0) return;
            var s = (FuncStat)_statView.SelectedItems[0].Tag!;
            _exactMatch.Checked = true;
            _logFilter.Text = s.Name;
            _tabs.SelectedTab = _logTab;
        };
        _timer.Tick += (_, _) => Drain();
        _timer.Start();

        LoadSettings();
        FormClosing += OnClosing;
        Shown += (_, _) => { if (File.Exists(_dll.Text)) Analyze(); };
    }

    // ======================================================================
    // 画面の組み立て
    private Control BuildSettings()
    {
        var t = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 4, Padding = new Padding(8, 8, 8, 4) };
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        void Row(string label, Control box, params Control[] buttons)
        {
            int r = t.RowCount++;
            t.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 7, 3, 3) }, 0, r);
            t.Controls.Add(box, 1, r);
            for (int i = 0; i < buttons.Length; i++) t.Controls.Add(buttons[i], 2 + i, r);
        }

        var exeBrowse = new Button { Text = "参照…", AutoSize = true };
        exeBrowse.Click += (_, _) => Browse(_exe, "実行ファイル (*.exe)|*.exe|すべて (*.*)|*.*");
        var dllBrowse = new Button { Text = "参照…", AutoSize = true };
        dllBrowse.Click += (_, _) => { if (Browse(_dll, "DLL (*.dll)|*.dll|すべて (*.*)|*.*")) Analyze(); };
        var analyze = new Button { Text = "解析", AutoSize = true };
        analyze.Click += (_, _) => Analyze();
        var logBrowse = new Button { Text = "参照…", AutoSize = true };
        logBrowse.Click += (_, _) =>
        {
            using var d = new FolderBrowserDialog { SelectedPath = _logDir.Text };
            if (d.ShowDialog(this) == DialogResult.OK) _logDir.Text = d.SelectedPath;
        };

        Row("実行ファイル (exe)", _exe, exeBrowse);
        Row("起動引数", _args);
        Row("対象 DLL", _dll, dllBrowse, analyze);
        Row("ログ保存フォルダ", _logDir, logBrowse);

        _method.Items.AddRange(new object[] { "デバッガ方式 (全関数・やや低速)", "インラインフック方式 (高速・例外安全・推奨)" });
        if (_method.SelectedIndex < 0) _method.SelectedIndex = 0;
        _method.SelectedIndexChanged += (_, _) => UpdateMethodUi();

        var methodRow = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = false };
        methodRow.Controls.Add(new Label { Text = "記録方式:", AutoSize = true, Margin = new Padding(3, 7, 3, 3) });
        methodRow.Controls.Add(_method);
        _injectAfter.Margin = new Padding(16, 6, 3, 3);
        methodRow.Controls.Add(_injectAfter);
        _watch.Margin = new Padding(16, 6, 3, 3);
        methodRow.Controls.Add(_watch);
        _watch.CheckedChanged += (_, _) => UpdateMethodUi();
        int r1 = t.RowCount++;
        t.Controls.Add(methodRow, 0, r1);
        t.SetColumnSpan(methodRow, 4);

        var opts = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = false };
        opts.Controls.Add(_traceReturns);
        opts.Controls.Add(_peekStrings);
        opts.Controls.Add(new Label { Text = "1 関数あたりの最大記録回数 (0 = 無制限):", AutoSize = true, Margin = new Padding(16, 6, 3, 3) });
        opts.Controls.Add(_maxHits);
        int r2 = t.RowCount++;
        t.Controls.Add(opts, 0, r2);
        t.SetColumnSpan(opts, 4);

        var btns = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = false };
        btns.Controls.AddRange(new Control[] { _start, _detach, _kill, _clear, _openLog, _openSummary });
        int r3 = t.RowCount++;
        t.Controls.Add(btns, 0, r3);
        t.SetColumnSpan(btns, 4);
        return t;
    }

    private Control BuildMain()
    {
        var split = new SplitContainer { Dock = DockStyle.Fill, SplitterDistance = 420, FixedPanel = FixedPanel.Panel1 };

        // 左: 関数一覧
        _funcList.Columns.Add("関数", 260);
        _funcList.Columns.Add("RVA", 80);
        _funcList.Columns.Add("名前の出典", 70);
        var left = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        left.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        left.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        left.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        left.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
        var fb = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = false };
        var all = new Button { Text = "表示中を全選択", AutoSize = true };
        var none = new Button { Text = "表示中を全解除", AutoSize = true };
        var exportsOnly = new Button { Text = "Export のみ", AutoSize = true };
        all.Click += (_, _) => SetVisibleChecked(true);
        none.Click += (_, _) => SetVisibleChecked(false);
        exportsOnly.Click += (_, _) =>
        {
            if (_analysis == null) return;
            foreach (var f in _analysis.Functions) f.Enabled = f.IsExport;
            RefreshFuncList();
        };
        fb.Controls.AddRange(new Control[] { all, none, exportsOnly });
        left.Controls.Add(_funcFilter, 0, 0);
        left.Controls.Add(fb, 0, 1);
        left.Controls.Add(_funcList, 0, 2);
        left.Controls.Add(_funcInfo, 0, 3);
        split.Panel1.Controls.Add(left);

        // 右: タブ (ログ / 集計)
        string[] logCols = { "#", "時計", "経過(ms)", "TID", "種類", "関数 / メッセージ", "引数 (RCX, RDX, R8, R9)", "戻り値 (RAX)", "処理時間(ms)", "呼び出し元", "PID" };
        int[] logWidths = { 70, 115, 90, 60, 50, 300, 360, 120, 95, 200, 70 };
        for (int i = 0; i < logCols.Length; i++)
            _logView.Columns.Add(logCols[i], logWidths[i], i is 2 or 3 or 8 or 10 ? HorizontalAlignment.Right : HorizontalAlignment.Left);
        _logView.ContextMenuStrip = BuildColumnMenu();

        var filterBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false, Padding = new Padding(2) };
        var clearFilter = new Button { Text = "×", Width = 28, Height = 25 };
        clearFilter.Click += (_, _) => { _logFilter.Text = ""; _exactMatch.Checked = false; };
        _exactMatch.Margin = new Padding(6, 6, 3, 3);
        _autoScroll.Margin = new Padding(16, 6, 3, 3);
        filterBar.Controls.AddRange(new Control[]
        {
            new Label { Text = "関数で絞り込み:", AutoSize = true, Margin = new Padding(3, 7, 3, 3) },
            _logFilter, clearFilter, _exactMatch, _autoScroll,
            new Label { Text = "(列の表示切り替えは右クリック)", AutoSize = true, ForeColor = Color.Gray, Margin = new Padding(16, 7, 3, 3) },
        });
        _logTab.Controls.Add(_logView);
        _logTab.Controls.Add(filterBar);

        _statView.Columns.Add("関数", 320);
        _statView.Columns.Add("回数", 90, HorizontalAlignment.Right);
        _statView.Columns.Add("最初の呼び出し", 120);
        _statView.Columns.Add("最後の呼び出し", 120);
        _statView.Columns.Add("回数/秒", 90, HorizontalAlignment.Right);
        _statView.Columns.Add("平均処理時間(ms)", 120, HorizontalAlignment.Right);
        _statView.Columns.Add("最大処理時間(ms)", 120, HorizontalAlignment.Right);
        _statView.ListViewItemSorter = _statSorter;
        var statHint = new Label
        {
            Dock = DockStyle.Top, Height = 24, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Color.Gray,
            Text = "行をダブルクリックすると、その関数でログを絞り込みます。列見出しのクリックで並べ替え。処理時間にはロガー自身の処理で増えた時間 (1 回あたり数十µs) が含まれます。",
        };
        _statTab.Controls.Add(_statView);
        _statTab.Controls.Add(statHint);

        _tabs.TabPages.Add(_logTab);
        _tabs.TabPages.Add(_statTab);
        split.Panel2.Controls.Add(_tabs);
        return split;
    }

    /// <summary>ログ画面の右クリックメニュー: 列ごとの表示/非表示。</summary>
    private ContextMenuStrip BuildColumnMenu()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add(new ToolStripLabel("表示する列") { Font = new Font(Font, FontStyle.Bold) });
        foreach (ColumnHeader col in _logView.Columns)
        {
            var c = col;
            var item = new ToolStripMenuItem(c.Text) { Checked = true, CheckOnClick = true, Tag = c };
            item.CheckedChanged += (_, _) => SetColumnVisible(c, item.Checked);
            menu.Items.Add(item);
        }
        return menu;
    }

    private void SetColumnVisible(ColumnHeader c, bool visible)
    {
        if (visible) { if (c.Width == 0) c.Width = c.Tag is int w && w > 0 ? w : 100; }
        else if (c.Width > 0) { c.Tag = c.Width; c.Width = 0; }
    }

    // ======================================================================
    // DLL 解析と関数一覧
    private void Analyze()
    {
        if (!File.Exists(_dll.Text)) { MessageBox.Show(this, "対象 DLL が見つかりません。", Text); return; }
        try
        {
            Cursor = Cursors.WaitCursor;
            _analysis = PeAnalyzer.Analyze(_dll.Text);
            string sel = ApplySavedSelection(_analysis, out var missing);
            _status.Text = $"解析完了: {_analysis.Functions.Count:N0} 関数 / {_analysis.SymbolStatus} / {sel}";
            RefreshFuncList();
            if (missing.Count > 0)
                MessageBox.Show(this,
                    $"前回選んだ関数のうち {missing.Count} 個が、この DLL に見つかりません:\n\n" +
                    string.Join("\n", missing.Take(20)) + (missing.Count > 20 ? $"\n… ほか {missing.Count - 20} 個" : ""),
                    Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (Exception ex)
        {
            _analysis = null;
            _funcList.Items.Clear();
            MessageBox.Show(this, "DLL の解析に失敗しました:\n" + ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally { Cursor = Cursors.Default; }
    }

    private static string SelectionKey(string dllPath) => Path.GetFileName(dllPath).ToLowerInvariant();

    /// <summary>DLL のファイル名ごとに保存した「選んだ関数名」を適用する。保存がなければ全関数を選ぶ。</summary>
    private string ApplySavedSelection(DllAnalysis a, out List<string> missing)
    {
        missing = new();
        if (!_settings.Selections.TryGetValue(SelectionKey(a.Path), out var saved))
            return "保存された選択なし (全関数を選択)";
        var set = new HashSet<string>(saved, StringComparer.Ordinal);
        foreach (var f in a.Functions) f.Enabled = set.Contains(f.Name);
        var names = new HashSet<string>(a.Functions.Select(f => f.Name), StringComparer.Ordinal);
        missing = saved.Where(n => !names.Contains(n)).ToList();
        return $"保存された選択を適用 ({a.Functions.Count(f => f.Enabled):N0} 関数)";
    }

    /// <summary>今の選択を保存する。全関数を選んでいるときは保存を消す (DLL を作り直して増えた関数も選ばれるように)。</summary>
    private void StoreSelection()
    {
        if (_analysis == null) return;
        string key = SelectionKey(_analysis.Path);
        if (_analysis.Functions.All(f => f.Enabled)) _settings.Selections.Remove(key);
        else _settings.Selections[key] = _analysis.Functions.Where(f => f.Enabled).Select(f => f.Name).Distinct().ToList();
    }

    private void RefreshFuncList()
    {
        _funcList.BeginUpdate();
        _suppressCheck = true;
        _funcList.Items.Clear();
        if (_analysis != null)
        {
            string q = _funcFilter.Text.Trim();
            var items = _analysis.Functions
                .Where(f => q.Length == 0 || f.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || $"{f.Rva:X}".Contains(q, StringComparison.OrdinalIgnoreCase))
                .Select(f => new ListViewItem(new[] { f.Name, $"0x{f.Rva:X}", f.NameSource }) { Tag = f, Checked = f.Enabled })
                .ToArray();
            _funcList.Items.AddRange(items);
        }
        _suppressCheck = false;
        _funcList.EndUpdate();
        UpdateFuncInfo();
    }

    private void SetVisibleChecked(bool on)
    {
        foreach (ListViewItem it in _funcList.Items) ((FunctionInfo)it.Tag!).Enabled = on;
        RefreshFuncList();
    }

    private void UpdateFuncInfo()
    {
        if (_analysis == null) { _funcInfo.Text = "DLL を選んで「解析」を押してください"; return; }
        int on = _analysis.Functions.Count(f => f.Enabled);
        _funcInfo.Text = $"記録対象: {on:N0} / {_analysis.Functions.Count:N0} 関数";
    }

    /// <summary>記録方式に応じて、方式固有のオプションの有効/無効を切り替える。</summary>
    private void UpdateMethodUi()
    {
        bool probe = _method.SelectedIndex == 1;
        _watch.Enabled = probe;
        if (!probe) _watch.Checked = false;
        // 待ち受けモードでは自分で起動しないので「起動後に注入」は無関係
        _injectAfter.Enabled = probe && !_watch.Checked;
        // プローブ方式では文字列の読み取り/最大記録回数は未対応 (レジスタ値をそのまま記録)
        _peekStrings.Enabled = !probe;
        _maxHits.Enabled = !probe;
    }

    // ======================================================================
    // 記録の開始・終了
    private void StartTrace()
    {
        if (_tracer?.IsRunning == true) return;
        bool watch = _method.SelectedIndex == 1 && _watch.Checked;
        if (watch)
        {
            if (string.IsNullOrWhiteSpace(_exe.Text)) { MessageBox.Show(this, "待ち受け対象の exe (ファイル名) を指定してください。", Text); return; }
        }
        else if (!File.Exists(_exe.Text)) { MessageBox.Show(this, "実行ファイルが見つかりません。", Text); return; }
        if (_analysis == null || !string.Equals(Path.GetFullPath(_analysis.Path), Path.GetFullPath(_dll.Text), StringComparison.OrdinalIgnoreCase))
            Analyze();
        if (_analysis == null) return;
        if (!_analysis.Functions.Any(f => f.Enabled)) { MessageBox.Show(this, "記録する関数が 1 つも選ばれていません。", Text); return; }

        string dir = string.IsNullOrWhiteSpace(_logDir.Text) ? Path.Combine(AppContext.BaseDirectory, "logs") : _logDir.Text;
        Directory.CreateDirectory(dir);
        _logPath = Path.Combine(dir, $"{Path.GetFileNameWithoutExtension(_dll.Text)}_{DateTime.Now:yyyyMMdd_HHmmss}.tsv");
        _writer = new StreamWriter(_logPath, false, new UTF8Encoding(true), 1 << 16);
        _writer.WriteLine(LogFormat.TsvHeader);
        _openLog.Enabled = true;
        _openSummary.Enabled = false;

        // 前回の表示と集計をリセット
        _rows.Clear();
        _view.Clear();
        _logView.VirtualListSize = 0;
        _stats.Clear();
        _statItems.Clear();
        _statView.Items.Clear();

        StoreSelection();
        SaveSettings();
        var opt = new TraceOptions
        {
            ExePath = _exe.Text,
            Arguments = _args.Text,
            DllPath = _dll.Text,
            Functions = _analysis.Functions.Where(f => f.Enabled).ToList(),
            TraceReturns = _traceReturns.Checked,
            PeekStrings = _peekStrings.Checked,
            MaxHitsPerFunction = (int)_maxHits.Value,
            Method = _method.SelectedIndex == 1 ? TraceMethod.Probe : TraceMethod.Debugger,
            ProbeInjectAfterStart = _injectAfter.Checked,
            WatchMode = watch,
        };
        _tracer = opt.Method != TraceMethod.Probe ? new DebugTracer(opt, _queue)
            : watch ? new WatchTracer(opt, _queue)
            : new ProbeTracer(opt, _queue);
        _tracer.Finished += msg => BeginInvoke(() => OnFinished(msg));
        _tracer.Start();
        SetRunning(true);
        _status.Text = watch
            ? $"待ち受け中 ({Path.GetFileName(_exe.Text)} に {Path.GetFileName(_dll.Text)} がロードされたら自動アタッチ)… ログ: {_logPath}"
            : $"記録中 ({_method.Text})… ログ: {_logPath}";
    }

    private void OnFinished(string msg)
    {
        FinishLog();
        SetRunning(false);
        _status.Text = $"{msg} / ログ: {_logPath}";
    }

    /// <summary>残りのログを書き出し、集計ファイルを保存してログを閉じる。</summary>
    private void FinishLog()
    {
        Drain();
        if (_writer == null) return;
        _writer.Dispose();
        _writer = null;
        UpdateStatView();
        if (_logPath != null)
        {
            try { _stats.WriteTsv(Cli.SummaryPath(_logPath)); _openSummary.Enabled = true; }
            catch (Exception ex) { MessageBox.Show(this, "集計ファイルを保存できませんでした:\n" + ex.Message, Text); }
        }
    }

    private void SetRunning(bool running)
    {
        _start.Enabled = !running;
        _detach.Enabled = _kill.Enabled = running;
        _exe.ReadOnly = _dll.ReadOnly = _args.ReadOnly = running;
        _funcList.Enabled = !running;
        _method.Enabled = !running;
        _watch.Enabled = !running && _method.SelectedIndex == 1;
        _injectAfter.Enabled = !running && _method.SelectedIndex == 1 && !_watch.Checked;
    }

    // ======================================================================
    // ログの取り出し (UI タイマー)
    private void Drain()
    {
        int added = 0;
        while (_queue.TryDequeue(out var e))
        {
            _writer?.WriteLine(LogFormat.ToTsv(e));
            _stats.Add(e);
            if (_rows.Count < MaxDisplayRows)
            {
                _rows.Add(e);
                if (Matches(e)) { _view.Add(e); added++; }
            }
        }
        if (++_tick % 10 == 0) UpdateStatView(); // 集計は 1 秒ごとに更新
        if (added == 0) return;
        _writer?.Flush();
        _logView.VirtualListSize = _view.Count;
        if (_autoScroll.Checked && _view.Count > 0) _logView.EnsureVisible(_view.Count - 1);
        UpdateCounter();
    }

    private void UpdateCounter()
    {
        string filtered = _view.Count != _rows.Count ? $"{_view.Count:N0} / " : "";
        _counter.Text = $"{filtered}{_rows.Count:N0} 行" + (_rows.Count >= MaxDisplayRows ? " (表示上限。ファイルには全件記録中)" : "");
    }

    private bool Matches(LogEntry e)
    {
        string q = _logFilter.Text.Trim();
        if (q.Length == 0) return true;
        if (e.Kind is not (LogKind.Call or LogKind.Return)) return false;
        return _exactMatch.Checked ? e.Function == q : e.Function.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void ApplyLogFilter()
    {
        _view = _logFilter.Text.Trim().Length == 0 ? new List<LogEntry>(_rows) : _rows.Where(Matches).ToList();
        _logView.VirtualListSize = _view.Count;
        _logView.Invalidate();
        if (_autoScroll.Checked && _view.Count > 0) _logView.EnsureVisible(_view.Count - 1);
        UpdateCounter();
    }

    private void UpdateStatView()
    {
        var changed = _stats.TakeChanged();
        if (changed.Count == 0) return;
        _statView.BeginUpdate();
        foreach (var s in changed)
        {
            string[] cells =
            {
                s.Name, s.Count.ToString("N0"),
                s.Count > 0 ? LogFormat.WallShort(s.FirstWall) : "", s.Count > 0 ? LogFormat.WallShort(s.LastWall) : "",
                s.PerSecond?.ToString("F2") ?? "", s.DurAvg?.ToString("F3") ?? "", s.DurCount > 0 ? s.DurMax.ToString("F3") : "",
            };
            if (_statItems.TryGetValue(s, out var item))
                for (int i = 0; i < cells.Length; i++) item.SubItems[i].Text = cells[i];
            else
                _statView.Items.Add(_statItems[s] = new ListViewItem(cells) { Tag = s });
        }
        _statView.Sort();
        _statView.EndUpdate();
        _statTab.Text = $"集計 ({_statItems.Count} 関数)";
    }

    private static ListViewItem MakeLogItem(LogEntry e)
    {
        string indent = e.Kind is LogKind.Call or LogKind.Return ? new string(' ', Math.Min(e.Depth, 40) * 2) : "";
        string fn = e.Kind switch
        {
            LogKind.Call => indent + "→ " + e.Function,
            LogKind.Return => indent + "← " + e.Function,
            _ => e.Function,
        };
        var it = new ListViewItem(new[]
        {
            e.Seq.ToString(), LogFormat.WallShort(e.Wall), e.TimeMs.ToString("F3"), e.Tid == 0 ? "" : e.Tid.ToString(),
            LogFormat.KindText(e.Kind), fn, e.Args, e.Ret, LogFormat.Duration(e.DurationMs), e.Caller,
            e.Pid == 0 ? "" : e.Pid.ToString(),
        });
        if (e.Kind == LogKind.Return) it.ForeColor = Color.DimGray;
        else if (e.Kind == LogKind.Info) it.ForeColor = Color.DarkBlue;
        else if (e.Kind == LogKind.DebugString) it.ForeColor = Color.DarkGreen;
        else if (e.Kind == LogKind.Error) it.ForeColor = Color.Firebrick;
        return it;
    }

    /// <summary>集計表の並べ替え。初期は回数の多い順。</summary>
    private sealed class StatComparer : System.Collections.IComparer
    {
        private int _col = 1;
        private bool _desc = true;

        public void SetColumn(int col)
        {
            if (col == _col) _desc = !_desc;
            else { _col = col; _desc = col != 0; } // 名前は昇順、数値は降順から
        }

        public int Compare(object? x, object? y)
        {
            var a = (FuncStat)((ListViewItem)x!).Tag!;
            var b = (FuncStat)((ListViewItem)y!).Tag!;
            int r = _col switch
            {
                0 => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase),
                1 => a.Count.CompareTo(b.Count),
                2 => a.FirstMs.CompareTo(b.FirstMs),
                3 => a.LastMs.CompareTo(b.LastMs),
                4 => (a.PerSecond ?? -1).CompareTo(b.PerSecond ?? -1),
                5 => (a.DurAvg ?? -1).CompareTo(b.DurAvg ?? -1),
                _ => (a.DurCount > 0 ? a.DurMax : -1).CompareTo(b.DurCount > 0 ? b.DurMax : -1),
            };
            return _desc ? -r : r;
        }
    }

    // ======================================================================
    private void OnClosing(object? sender, FormClosingEventArgs e)
    {
        if (_tracer?.IsRunning == true)
        {
            var r = MessageBox.Show(this, "記録中です。対象アプリを切り離して終了しますか?\n(「いいえ」で対象アプリも終了します)",
                Text, MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            if (r == DialogResult.Cancel) { e.Cancel = true; return; }
            if (r == DialogResult.Yes) _tracer.Detach(); else _tracer.Kill();
            // デバッグループの終了を少し待つ (切り離し前にこのプロセスが終わると、対象も道連れに終了するため)
            for (int i = 0; i < 50 && _tracer.IsRunning; i++) Thread.Sleep(100);
        }
        FinishLog();
        SaveSettings();
    }

    private bool Browse(TextBox box, string filter)
    {
        using var d = new OpenFileDialog { Filter = filter, FileName = box.Text };
        try { if (File.Exists(box.Text)) d.InitialDirectory = Path.GetDirectoryName(box.Text); } catch { }
        if (d.ShowDialog(this) != DialogResult.OK) return false;
        box.Text = d.FileName;
        return true;
    }

    private static void OpenFile(string path)
    {
        if (File.Exists(path))
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path) { UseShellExecute = true });
    }

    private sealed class Settings
    {
        public string Exe { get; set; } = "";
        public string Args { get; set; } = "";
        public string Dll { get; set; } = "";
        public string LogDir { get; set; } = "";
        public bool TraceReturns { get; set; } = true;
        public bool PeekStrings { get; set; } = true;
        public int MaxHits { get; set; }
        /// <summary>記録方式 (0=デバッガ, 1=インラインフック)。</summary>
        public int Method { get; set; }
        public bool ProbeInjectAfter { get; set; }
        public bool Watch { get; set; }
        /// <summary>DLL ファイル名 (小文字) → 選んだ関数名。</summary>
        public Dictionary<string, List<string>> Selections { get; set; } = new();
        /// <summary>非表示にしたログ列の番号。</summary>
        public List<int> HiddenColumns { get; set; } = new();
    }

    private void LoadSettings()
    {
        try
        {
            if (!File.Exists(SettingsPath)) return;
            _settings = JsonSerializer.Deserialize<Settings>(File.ReadAllText(SettingsPath)) ?? new Settings();
            _exe.Text = _settings.Exe; _args.Text = _settings.Args; _dll.Text = _settings.Dll; _logDir.Text = _settings.LogDir;
            _traceReturns.Checked = _settings.TraceReturns; _peekStrings.Checked = _settings.PeekStrings;
            _maxHits.Value = Math.Clamp(_settings.MaxHits, 0, (int)_maxHits.Maximum);
            _method.SelectedIndex = Math.Clamp(_settings.Method, 0, _method.Items.Count - 1);
            _injectAfter.Checked = _settings.ProbeInjectAfter;
            _watch.Checked = _settings.Watch;
            UpdateMethodUi();
            foreach (var i in _settings.HiddenColumns.Where(i => i >= 0 && i < _logView.Columns.Count))
                foreach (ToolStripItem m in _logView.ContextMenuStrip!.Items)
                    if (m is ToolStripMenuItem mi && mi.Tag == _logView.Columns[i]) mi.Checked = false;
        }
        catch { _settings = new Settings(); /* 設定が壊れていても起動は続ける */ }
    }

    private void SaveSettings()
    {
        try
        {
            StoreSelection();
            _settings.Exe = _exe.Text; _settings.Args = _args.Text; _settings.Dll = _dll.Text; _settings.LogDir = _logDir.Text;
            _settings.TraceReturns = _traceReturns.Checked; _settings.PeekStrings = _peekStrings.Checked;
            _settings.MaxHits = (int)_maxHits.Value;
            _settings.Method = _method.SelectedIndex; _settings.ProbeInjectAfter = _injectAfter.Checked;
            _settings.Watch = _watch.Checked;
            _settings.HiddenColumns = _logView.Columns.Cast<ColumnHeader>().Where(c => c.Width == 0).Select(c => c.Index).ToList();
            Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!);
            File.WriteAllText(SettingsPath, JsonSerializer.Serialize(_settings, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { }
    }
}
