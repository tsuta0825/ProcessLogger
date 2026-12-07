using System.Buffers.Binary;
using System.Text;

namespace ProcessLogger;

public sealed class FunctionInfo
{
    public uint Rva { get; init; }
    public string Name { get; set; } = "";
    /// <summary>関数を見つけた情報源 (pdata / export / coff)。</summary>
    public string Source { get; set; } = "";
    /// <summary>名前の出典 (pdb / export / coff / なし)。</summary>
    public string NameSource { get; set; } = "";
    public bool IsExport { get; set; }
    public bool Enabled { get; set; } = true;
    public override string ToString() => Name;
}

public sealed class DllAnalysis
{
    public string Path { get; init; } = "";
    public ulong ImageBase { get; init; }
    public uint SizeOfImage { get; init; }
    public uint TimeDateStamp { get; init; }
    public List<FunctionInfo> Functions { get; } = new();
    public string SymbolStatus { get; set; } = "";
}

/// <summary>
/// x64 PE ファイルを解析し、DLL 内の関数開始アドレスと名前を集める。
/// 関数の開始位置: .pdata (例外ディレクトリ) + Export + COFF シンボル。
/// 名前: PDB (DbgHelp) > Export > COFF シンボル > sub_RVA。
/// </summary>
public static class PeAnalyzer
{
    private const uint IMAGE_SCN_MEM_EXECUTE = 0x20000000;

    private readonly record struct Section(string Name, uint Va, uint VSize, uint RawPtr, uint RawSize, uint Chars);

    public static DllAnalysis Analyze(string path)
    {
        byte[] d = File.ReadAllBytes(path);
        if (d.Length < 0x40 || U16(d, 0) != 0x5A4D) throw new InvalidDataException("PE ファイルではありません (MZ ヘッダなし)。");
        int pe = (int)U32(d, 0x3C);
        if (U32(d, pe) != 0x00004550) throw new InvalidDataException("PE ファイルではありません (PE シグネチャなし)。");

        int fh = pe + 4;
        ushort machine = U16(d, fh);
        if (machine != 0x8664 && machine != 0x014C)
            throw new InvalidDataException($"対応していない Machine です (0x{machine:X4})。x64 (0x8664) または x86 (0x014C) の DLL を指定してください。");
        int numSections = U16(d, fh + 2);
        uint timeStamp = U32(d, fh + 4);
        uint symTablePtr = U32(d, fh + 8);
        uint numSymbols = U32(d, fh + 12);
        int optSize = U16(d, fh + 16);

        int opt = fh + 20;
        ushort optMagic = U16(d, opt);
        // PE32 (x86) = 0x10B, PE32+ (x64) = 0x20B。両者で ImageBase の幅と
        // データディレクトリの位置が異なる。
        bool pe32Plus = optMagic == 0x20B;
        if (optMagic != 0x20B && optMagic != 0x10B)
            throw new InvalidDataException($"不明なオプショナルヘッダ形式です (Magic=0x{optMagic:X4})。");
        if (pe32Plus != (machine == 0x8664))
            throw new InvalidDataException("Machine とオプショナルヘッダのビット数が一致しません。");

        ulong imageBase = pe32Plus ? U64(d, opt + 24) : U32(d, opt + 28);
        uint sizeOfImage = U32(d, opt + 56);   // SizeOfImage は PE32/PE32+ で同じ位置
        int dirCountOff = pe32Plus ? 108 : 92;  // NumberOfRvaAndSizes
        int dirBaseOff = pe32Plus ? 112 : 96;   // データディレクトリ配列の先頭
        uint numDirs = U32(d, opt + dirCountOff);
        (uint rva, uint size) Dir(int i) => i < numDirs ? (U32(d, opt + dirBaseOff + i * 8), U32(d, opt + dirBaseOff + 4 + i * 8)) : (0, 0);

        var sections = new List<Section>();
        int sh = opt + optSize;
        for (int i = 0; i < numSections; i++, sh += 40)
        {
            string name = Encoding.ASCII.GetString(d, sh, 8).TrimEnd('\0');
            sections.Add(new Section(name, U32(d, sh + 12), U32(d, sh + 8), U32(d, sh + 20), U32(d, sh + 16), U32(d, sh + 36)));
        }

        int RvaToOff(uint rva)
        {
            foreach (var s in sections)
            {
                uint size = Math.Max(s.VSize, s.RawSize);
                if (rva >= s.Va && rva < s.Va + size)
                {
                    uint off = rva - s.Va;
                    return off < s.RawSize ? (int)(s.RawPtr + off) : -1;
                }
            }
            return -1;
        }
        bool IsExec(uint rva) => sections.Any(s => rva >= s.Va && rva < s.Va + Math.Max(s.VSize, s.RawSize) && (s.Chars & IMAGE_SCN_MEM_EXECUTE) != 0);

        var funcs = new SortedDictionary<uint, FunctionInfo>();
        FunctionInfo Get(uint rva, string source)
        {
            if (!funcs.TryGetValue(rva, out var f))
                funcs[rva] = f = new FunctionInfo { Rva = rva, Source = source };
            return f;
        }

        // ---- .pdata (RUNTIME_FUNCTION: Begin, End, UnwindInfo) ----
        var (excRva, excSize) = Dir(3);
        int excOff = excRva != 0 ? RvaToOff(excRva) : -1;
        if (excOff >= 0)
        {
            for (uint i = 0; i + 12 <= excSize; i += 12)
            {
                int e = excOff + (int)i;
                if (e + 12 > d.Length) break;
                uint begin = U32(d, e), unwind = U32(d, e + 8);
                if (begin == 0) continue;
                if ((unwind & 1) != 0) continue; // 他の RUNTIME_FUNCTION への間接参照 = 関数の断片
                int uo = RvaToOff(unwind);
                if (uo >= 0 && ((d[uo] >> 3) & 0x4) != 0) continue; // UNW_FLAG_CHAININFO = 関数の断片
                if (IsExec(begin)) Get(begin, "pdata");
            }
        }

        // ---- Export ----
        var (expRva, expSize) = Dir(0);
        int expOff = expRva != 0 ? RvaToOff(expRva) : -1;
        if (expOff >= 0)
        {
            uint ordBase = U32(d, expOff + 16);
            uint nFuncs = U32(d, expOff + 20), nNames = U32(d, expOff + 24);
            int aFuncs = RvaToOff(U32(d, expOff + 28)), aNames = RvaToOff(U32(d, expOff + 32)), aOrds = RvaToOff(U32(d, expOff + 36));
            var names = new Dictionary<uint, string>();
            if (aNames >= 0 && aOrds >= 0)
                for (int i = 0; i < nNames; i++)
                {
                    int no = RvaToOff(U32(d, aNames + i * 4));
                    ushort ord = U16(d, aOrds + i * 2);
                    if (no >= 0) names.TryAdd(ord, ReadAsciiZ(d, no));
                }
            if (aFuncs >= 0)
                for (uint i = 0; i < nFuncs; i++)
                {
                    uint rva = U32(d, aFuncs + (int)i * 4);
                    if (rva == 0 || (rva >= expRva && rva < expRva + expSize)) continue; // 空 or フォワーダ
                    if (!IsExec(rva)) continue; // データの Export
                    var f = Get(rva, "export");
                    f.IsExport = true;
                    string n = names.TryGetValue(i, out var nm) ? Undecorate(nm) : $"#{i + ordBase}";
                    if (f.NameSource == "") { f.Name = n; f.NameSource = "export"; }
                }
        }

        // ---- COFF シンボルテーブル (MinGW 等でストリップされていない DLL) ----
        if (symTablePtr != 0 && numSymbols != 0 && symTablePtr + numSymbols * 18 <= d.Length)
        {
            int strTab = (int)(symTablePtr + numSymbols * 18);
            for (uint i = 0; i < numSymbols; i++)
            {
                int s = (int)(symTablePtr + i * 18);
                short secNum = (short)U16(d, s + 12);
                ushort type = U16(d, s + 14);
                byte cls = d[s + 16], aux = d[s + 17];
                if (secNum > 0 && secNum <= sections.Count && (type & 0x30) == 0x20 && (cls == 2 || cls == 3))
                {
                    string name = U32(d, s) == 0
                        ? ReadAsciiZ(d, strTab + (int)U32(d, s + 4))
                        : Encoding.ASCII.GetString(d, s, 8).TrimEnd('\0');
                    uint rva = sections[secNum - 1].Va + U32(d, s + 8);
                    if (IsExec(rva))
                    {
                        var f = Get(rva, "coff");
                        if (f.NameSource is "" or "coff-static" && name.Length > 0)
                        { f.Name = name; f.NameSource = cls == 2 ? "coff" : "coff-static"; }
                    }
                }
                i += aux;
            }
        }

        var result = new DllAnalysis { Path = path, ImageBase = imageBase, SizeOfImage = sizeOfImage, TimeDateStamp = timeStamp };
        result.SymbolStatus = ApplyPdb(path, imageBase, sizeOfImage, funcs, IsExec);

        // インクリメンタルリンクの中継コード (ILT+n(名前)) は本物の関数ではないので除く
        foreach (var k in funcs.Where(kv => kv.Value.Name.StartsWith("ILT+", StringComparison.Ordinal)).Select(kv => kv.Key).ToList())
            funcs.Remove(k);

        foreach (var f in funcs.Values)
            if (f.Name == "") { f.Name = $"sub_{f.Rva:X}"; f.NameSource = "-"; }
        result.Functions.AddRange(funcs.Values);
        return result;
    }

    private static readonly object DbgHelpLock = new();

    private sealed class EnumContext
    {
        public readonly List<(uint Rva, string Name)> Found = new();
        public ulong Base;
    }

    [System.Runtime.InteropServices.UnmanagedCallersOnly]
    private static unsafe int OnSymbol(byte* info, uint symbolSize, IntPtr ctx)
    {
        var c = (EnumContext)System.Runtime.InteropServices.GCHandle.FromIntPtr(ctx).Target!;
        uint tag = *(uint*)(info + 72);
        if (tag == Native.SymTagFunction)
        {
            ulong addr = *(ulong*)(info + 56);
            uint len = *(uint*)(info + 76);
            if (addr >= c.Base && addr - c.Base < uint.MaxValue)
                c.Found.Add(((uint)(addr - c.Base), new string((char*)(info + 84), 0, (int)len)));
        }
        return 1; // 列挙を続ける
    }

    /// <summary>
    /// DbgHelp で PDB を探し、見つかれば (1) PDB にある関数を一覧に加え (.pdata に載らない小さな関数を拾うため)、
    /// (2) 関数名を PDB の名前で上書きする。
    /// </summary>
    private static unsafe string ApplyPdb(string path, ulong imageBase, uint size, SortedDictionary<uint, FunctionInfo> funcMap, Func<uint, bool> isExec)
    {
        IEnumerable<FunctionInfo> funcs = funcMap.Values;
        int added = 0;
        lock (DbgHelpLock)
        {
            var h = (IntPtr)0x5A5A1234; // オフライン解析用のダミーハンドル
            string dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path)) ?? ".";
            string? env = Environment.GetEnvironmentVariable("_NT_SYMBOL_PATH");
            string search = string.IsNullOrEmpty(env) ? dir : dir + ";" + env;
            Native.SymSetOptions(Native.SYMOPT_UNDNAME | Native.SYMOPT_FAIL_CRITICAL_ERRORS | Native.SYMOPT_NO_PROMPTS);
            if (!Native.SymInitializeW(h, search, false)) return "DbgHelp の初期化に失敗しました";
            try
            {
                ulong b = Native.SymLoadModuleExW(h, IntPtr.Zero, path, null, imageBase, size, IntPtr.Zero, 0);
                if (b == 0) return "シンボルを読み込めませんでした";
                var mi = new Native.IMAGEHLP_MODULEW64();
                mi.SizeOfStruct = (uint)System.Runtime.InteropServices.Marshal.SizeOf<Native.IMAGEHLP_MODULEW64>();
                if (!Native.SymGetModuleInfoW64(h, b, ref mi)) return "シンボル情報を取得できませんでした";
                if (mi.SymType != Native.SymPdb) return "PDB なし (Export / COFF シンボルの名前を使用)";

                var ctx = new EnumContext { Base = b };
                var gch = System.Runtime.InteropServices.GCHandle.Alloc(ctx);
                try { Native.SymEnumSymbolsW(h, b, "*", &OnSymbol, System.Runtime.InteropServices.GCHandle.ToIntPtr(gch)); }
                finally { gch.Free(); }
                foreach (var (rva, name) in ctx.Found)
                {
                    if (funcMap.ContainsKey(rva) || !isExec(rva)) continue;
                    funcMap[rva] = new FunctionInfo { Rva = rva, Source = "pdb", Name = name, NameSource = "pdb" };
                    added++;
                }
                funcs = funcMap.Values.ToList();

                const int maxName = 1024;
                byte* buf = stackalloc byte[88 + maxName * 2];
                int named = 0;
                foreach (var f in funcs)
                {
                    new Span<byte>(buf, 88).Clear();
                    *(uint*)buf = 88;               // SizeOfStruct
                    *(uint*)(buf + 80) = maxName;   // MaxNameLen
                    if (Native.SymFromAddrW(h, b + f.Rva, out ulong disp, buf) && disp == 0)
                    {
                        uint len = *(uint*)(buf + 76);
                        string n = new string((char*)(buf + 84), 0, (int)Math.Min(len, maxName - 1));
                        if (n.Length > 0) { f.Name = n; f.NameSource = "pdb"; named++; }
                    }
                }
                return $"PDB 読み込み: {mi.LoadedPdbName} ({named} 関数に名前、うち {added} 関数は PDB から追加)";
            }
            finally { Native.SymCleanup(h); }
        }
    }

    private static string Undecorate(string name)
    {
        if (!name.StartsWith('?')) return name;
        var sb = new StringBuilder(1024);
        lock (DbgHelpLock)
            return Native.UnDecorateSymbolNameW(name, sb, (uint)sb.Capacity, 0) > 0 ? sb.ToString() : name;
    }

    private static string ReadAsciiZ(byte[] d, int off)
    {
        if (off < 0 || off >= d.Length) return "";
        int end = off;
        while (end < d.Length && d[end] != 0) end++;
        return Encoding.ASCII.GetString(d, off, end - off);
    }

    private static ushort U16(byte[] d, int o) => BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(o));
    private static uint U32(byte[] d, int o) => BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(o));
    private static ulong U64(byte[] d, int o) => BinaryPrimitives.ReadUInt64LittleEndian(d.AsSpan(o));
}
