@echo off
rem Build the probe DLL (x86). Output: Probe\bin\PLProbe32.dll
setlocal
set VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars32.bat
if not "%VCVARS32_OVERRIDE%"=="" set VCVARS=%VCVARS32_OVERRIDE%
call "%VCVARS%" >nul || exit /b 1
cd /d %~dp0
if not exist obj\x86 mkdir obj\x86
if not exist bin mkdir bin
ml /nologo /c /Foobj\x86\stub32.obj stub32.asm || exit /b 1
cl /nologo /c /O2 /MT /GS- /EHsc /W3 /utf-8 /Zi /Fdobj\x86\ /Foobj\x86\ /Iminhook\include ^
   probe.cpp minhook\src\hook.c minhook\src\buffer.c minhook\src\trampoline.c minhook\src\hde\hde32.c || exit /b 1
link /nologo /DLL /DEBUG /INCREMENTAL:NO /MACHINE:X86 /OUT:bin\PLProbe32.dll /PDB:bin\PLProbe32.pdb ^
   obj\x86\probe.obj obj\x86\stub32.obj obj\x86\hook.obj obj\x86\buffer.obj obj\x86\trampoline.obj obj\x86\hde32.obj || exit /b 1
rem 32-bit injection broker
cl /nologo /O2 /MT /W3 /utf-8 /Zi /Fdobj\x86\ /Foobj\x86\ /Febin\PLInject32.exe inject32.cpp /link /MACHINE:X86 || exit /b 1
echo OK
