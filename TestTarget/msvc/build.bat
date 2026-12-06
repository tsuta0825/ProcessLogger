@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d %~dp0
cl /nologo /O1 /Zi /LD /EHsc /utf-8 ..\testlib.cpp /Fe:testlib.dll /link /DEBUG /PDB:testlib.pdb || exit /b 1
cl /nologo /O1 /utf-8 ..\testapp.cpp /Fe:testapp.exe || exit /b 1
cl /nologo /O1 /utf-8 ..\testloop.cpp /Fe:testloop.exe || exit /b 1
cl /nologo /O2 /utf-8 ..\testbench.cpp /Fe:testbench.exe || exit /b 1
