namespace ProcessLogger;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        // テスト / 自動化用: ProcessLogger.exe --cli <exe> <dll> [出力.tsv] [切り離すまでのミリ秒]
        if (args.Length >= 3 && args[0] == "--cli")
        {
            Environment.Exit(Cli.Run(args[1], args[2], args.Length >= 4 ? args[3] : null,
                args.Length >= 5 ? int.Parse(args[4]) : 0));
            return;
        }
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
    }
}
