// PLInject32.exe — 32bit 注入ブローカー
//
// x64 の ProcessLogger から 32bit (WOW64) プロセスへは CreateRemoteThread が信頼できない
// (kernel32 等の 32bit アドレスを x64 側から正しく求められない) ため、同一ビット数の
// この小さな x86 ヘルパーが注入を代行する。
//   usage: PLInject32.exe <pid> <PLProbe32.dll のフルパス>
// 共有メモリは ProcessLogger が名前付き (Local\ProcessLoggerProbe_<pid>) で作るので、
// ProbeStart には 0 を渡し、プローブ側が自分の pid で名前から開く。
//
// 終了コード: 0=成功 / 2..9=注入の各段階の失敗 / 100+rc=ProbeStart が rc で失敗
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>

static uintptr_t FindModule(DWORD pid, const wchar_t* name)
{
    for (int tries = 0; tries < 200; tries++) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap != INVALID_HANDLE_VALUE) {
            MODULEENTRY32W e; e.dwSize = sizeof(e);
            if (Module32FirstW(snap, &e)) {
                do {
                    if (_wcsicmp(e.szModule, name) == 0) { CloseHandle(snap); return (uintptr_t)e.modBaseAddr; }
                } while (Module32NextW(snap, &e));
            }
            CloseHandle(snap);
        }
        Sleep(20);
    }
    return 0;
}

int wmain(int argc, wchar_t** argv)
{
    if (argc < 3) { wprintf(L"usage: PLInject32 <pid> <probe32.dll>\n"); return 2; }
    DWORD pid = (DWORD)_wtoi(argv[1]);
    const wchar_t* probe = argv[2];

    HANDLE proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!proc) { wprintf(L"OpenProcess failed %lu\n", GetLastError()); return 3; }

    // 1) プローブのパスを書き込み、LoadLibraryW をリモート実行
    SIZE_T blen = (wcslen(probe) + 1) * sizeof(wchar_t);
    void* rpath = VirtualAllocEx(proc, NULL, blen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rpath) { CloseHandle(proc); return 4; }
    WriteProcessMemory(proc, rpath, probe, blen, NULL);
    void* loadlib = (void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    HANDLE th = CreateRemoteThread(proc, NULL, 0, (LPTHREAD_START_ROUTINE)loadlib, rpath, 0, NULL);
    if (!th) { VirtualFreeEx(proc, rpath, 0, MEM_RELEASE); CloseHandle(proc); return 5; }
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFreeEx(proc, rpath, 0, MEM_RELEASE);

    // 2) 注入されたプローブのベースを探す
    const wchar_t* probeName = wcsrchr(probe, L'\\');
    probeName = probeName ? probeName + 1 : probe;
    uintptr_t rbase = FindModule(pid, probeName);
    if (!rbase) { CloseHandle(proc); return 6; }

    // 3) ProbeStart のリモートアドレスを求める (ローカルの RVA を遠隔ベースに足す)
    HMODULE local = LoadLibraryW(probe);
    if (!local) { CloseHandle(proc); return 7; }
    void* startLocal = (void*)GetProcAddress(local, "ProbeStart");
    if (!startLocal) { CloseHandle(proc); return 8; }
    uintptr_t rva = (uintptr_t)startLocal - (uintptr_t)local;
    void* rstart = (void*)(rbase + rva);

    // 4) ProbeStart(0) をリモート実行 (arg=0 → 共有メモリを名前で開く)
    HANDLE th2 = CreateRemoteThread(proc, NULL, 0, (LPTHREAD_START_ROUTINE)rstart, NULL, 0, NULL);
    if (!th2) { CloseHandle(proc); return 9; }
    WaitForSingleObject(th2, INFINITE);
    DWORD rc = 0; GetExitCodeThread(th2, &rc);
    CloseHandle(th2);
    CloseHandle(proc);
    return rc == 0 ? 0 : (int)(100 + rc);
}
