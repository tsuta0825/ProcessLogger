namespace ProcessLogger;

/// <summary>記録方式 (デバッガ方式 / インラインフック方式) 共通のインターフェース。</summary>
public interface ITracer
{
    /// <summary>記録が終了したときに呼ばれる (引数は結果メッセージ)。UI スレッドではない。</summary>
    event Action<string>? Finished;

    /// <summary>記録スレッドが動作中か。</summary>
    bool IsRunning { get; }

    /// <summary>記録を開始する。</summary>
    void Start();

    /// <summary>対象アプリは動かしたまま、記録だけを切り離す。</summary>
    void Detach();

    /// <summary>対象プロセスを強制終了する。</summary>
    void Kill();
}
