using System.Runtime.InteropServices;
using System.Text;

namespace ProcessLogger;

/// <summary>Win32 デバッグ API / DbgHelp の P/Invoke 定義 (x64 専用)。</summary>
internal static unsafe class Native
{
    // ---- Debug event codes ----
    public const uint EXCEPTION_DEBUG_EVENT = 1;
    public const uint CREATE_THREAD_DEBUG_EVENT = 2;
    public const uint CREATE_PROCESS_DEBUG_EVENT = 3;
    public const uint EXIT_THREAD_DEBUG_EVENT = 4;
    public const uint EXIT_PROCESS_DEBUG_EVENT = 5;
    public const uint LOAD_DLL_DEBUG_EVENT = 6;
    public const uint UNLOAD_DLL_DEBUG_EVENT = 7;
    public const uint OUTPUT_DEBUG_STRING_EVENT = 8;

    public const uint DBG_CONTINUE = 0x00010002;
    public const uint DBG_EXCEPTION_NOT_HANDLED = 0x80010001;

    public const uint EXCEPTION_BREAKPOINT = 0x80000003;
    public const uint EXCEPTION_SINGLE_STEP = 0x80000004;

    public const uint DEBUG_ONLY_THIS_PROCESS = 0x00000002;
    public const uint CREATE_NEW_CONSOLE = 0x00000010;
    public const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

    // ---- DEBUG_EVENT (x64) のレイアウト: 先頭 16 バイトがヘッダ、+16 から union ----
    public const int DEBUG_EVENT_SIZE = 176;
    public const int DE_Code = 0, DE_Pid = 4, DE_Tid = 8, DE_Union = 16;

    // ---- CONTEXT (x64) ----
    public const int CONTEXT_SIZE = 1232;
    public const uint CONTEXT_AMD64 = 0x00100000;
    public const uint CONTEXT_CONTROL = CONTEXT_AMD64 | 0x1;
    public const uint CONTEXT_INTEGER = CONTEXT_AMD64 | 0x2;
    public const int CTX_ContextFlags = 0x30, CTX_EFlags = 0x44;
    public const int CTX_Rax = 0x78, CTX_Rcx = 0x80, CTX_Rdx = 0x88, CTX_Rsp = 0x98;
    public const int CTX_R8 = 0xB8, CTX_R9 = 0xC0, CTX_Rip = 0xF8;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO
    {
        public int cb;
        public IntPtr lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool CreateProcessW(string? app, StringBuilder cmdLine, IntPtr pa, IntPtr ta, bool inherit,
        uint flags, IntPtr env, string? cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool WaitForDebugEvent(byte* debugEvent, uint ms);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ContinueDebugEvent(int pid, int tid, uint status);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DebugActiveProcessStop(int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DebugSetProcessKillOnExit(bool kill);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadProcessMemory(IntPtr hProcess, ulong addr, byte* buf, nint size, out nint read);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool WriteProcessMemory(IntPtr hProcess, ulong addr, byte* buf, nint size, out nint written);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool FlushInstructionCache(IntPtr hProcess, ulong addr, nint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetThreadContext(IntPtr hThread, byte* ctx);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetThreadContext(IntPtr hThread, byte* ctx);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool TerminateProcess(IntPtr hProcess, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetFinalPathNameByHandleW(IntPtr hFile, StringBuilder path, uint len, uint flags);

    // ---- DbgHelp ----
    public const uint SYMOPT_UNDNAME = 0x2;
    public const uint SYMOPT_DEFERRED_LOADS = 0x4;
    public const uint SYMOPT_FAIL_CRITICAL_ERRORS = 0x200;
    public const uint SYMOPT_NO_PROMPTS = 0x80000;

    [DllImport("dbghelp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool SymInitializeW(IntPtr hProcess, string? searchPath, bool invade);

    [DllImport("dbghelp.dll", SetLastError = true)]
    public static extern bool SymCleanup(IntPtr hProcess);

    [DllImport("dbghelp.dll")]
    public static extern uint SymSetOptions(uint options);

    [DllImport("dbghelp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern ulong SymLoadModuleExW(IntPtr hProcess, IntPtr hFile, string imageName, string? moduleName,
        ulong baseOfDll, uint dllSize, IntPtr data, uint flags);

    /// <summary>SYMBOL_INFOW を生バッファで扱う。Name は +84 から、MaxNameLen は +80。</summary>
    [DllImport("dbghelp.dll", SetLastError = true)]
    public static extern bool SymFromAddrW(IntPtr hProcess, ulong address, out ulong displacement, byte* symbolInfo);

    /// <summary>SymEnumSymbolsW のコールバック (pSymInfo, SymbolSize, UserContext)。</summary>
    [DllImport("dbghelp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool SymEnumSymbolsW(IntPtr hProcess, ulong baseOfDll, string? mask,
        delegate* unmanaged<byte*, uint, IntPtr, int> callback, IntPtr context);

    public const uint SymTagFunction = 5;

    [DllImport("dbghelp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint UnDecorateSymbolNameW(string name, StringBuilder outName, uint maxLen, uint flags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct IMAGEHLP_MODULEW64
    {
        public uint SizeOfStruct;
        public ulong BaseOfImage;
        public uint ImageSize, TimeDateStamp, CheckSum, NumSyms;
        public int SymType; // SYM_TYPE
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string ModuleName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string ImageName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string LoadedImageName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string LoadedPdbName;
        public uint CVSig;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 780)] public string CVData;
        public uint PdbSig;
        public Guid PdbSig70;
        public uint PdbAge;
        public int PdbUnmatched, DbgUnmatched, LineNumbers, GlobalSymbols, TypeInfo, SourceIndexed, Publics;
        public uint MachineType, Reserved;
    }

    [DllImport("dbghelp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool SymGetModuleInfoW64(IntPtr hProcess, ulong addr, ref IMAGEHLP_MODULEW64 info);

    public const int SymPdb = 3;
}
