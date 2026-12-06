// 切り離しの動作確認用: 2 スレッドで約 4 秒間 DLL を呼び続け、最後に結果をファイルに書く
#include <windows.h>
#include <stdio.h>

typedef int (*FibFn)(int);
static FibFn g_fib;
static volatile long g_total;

static DWORD WINAPI Worker(LPVOID)
{
    for (int i = 0; i < 400; i++) { InterlockedAdd(&g_total, g_fib(6)); Sleep(10); }
    return 0;
}

int main()
{
    HMODULE h = LoadLibraryA("testlib.dll");
    g_fib = (FibFn)GetProcAddress(h, "Fib");
    HANDLE t[2] = { CreateThread(NULL, 0, Worker, NULL, 0, NULL), CreateThread(NULL, 0, Worker, NULL, 0, NULL) };
    WaitForMultipleObjects(2, t, TRUE, INFINITE);
    FILE* f = fopen("testloop_result.txt", "w");
    fprintf(f, "total=%ld (expected %d)\n", g_total, 2 * 400 * 8);
    fclose(f);
    return 0;
}
