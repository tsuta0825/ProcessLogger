// 動作確認用 exe: testlib.dll を動的に読み込んで関数を呼ぶ (別スレッドからも呼ぶ)
#include <windows.h>
#include <stdio.h>

typedef int (*AddFn)(int, int);
typedef int (*FibFn)(int);
typedef size_t (*GreetFn)(const char*, const wchar_t*);

static FibFn g_fib;

static DWORD WINAPI Worker(LPVOID) { return (DWORD)g_fib(5); }

int main()
{
    HMODULE h = LoadLibraryA("testlib.dll");
    if (!h) { printf("load failed\n"); return 1; }
    AddFn add = (AddFn)GetProcAddress(h, "Add");
    g_fib = (FibFn)GetProcAddress(h, "Fib");
    GreetFn greet = (GreetFn)GetProcAddress(h, "Greet");

    printf("Add(3,4)=%d\n", add(3, 4));
    printf("Fib(4)=%d\n", g_fib(4));
    printf("Greet=%zu\n", greet("hello", L"世界abc"));

    HANDLE t = CreateThread(NULL, 0, Worker, NULL, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    DWORD code; GetExitCodeThread(t, &code);
    printf("thread Fib(5)=%lu\n", code);
    CloseHandle(t);
    FreeLibrary(h);
    return 0;
}
