@echo off
rem Build the probe DLL (x64). Output: Probe\bin\PLProbe64.dll
setlocal
set VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat
if not "%VCVARS_OVERRIDE%"=="" set VCVARS=%VCVARS_OVERRIDE%
call "%VCVARS%" >nul || exit /b 1
cd /d %~dp0
if not exist obj mkdir obj
if not exist bin mkdir bin
ml64 /nologo /c /Fo obj\stub.obj stub.asm || exit /b 1
cl /nologo /c /O2 /MT /GS- /EHsc /W3 /utf-8 /Zi /Fdobj\ /Foobj\ /Iminhook\include ^
   probe.cpp minhook\src\hook.c minhook\src\buffer.c minhook\src\trampoline.c minhook\src\hde\hde64.c || exit /b 1
link /nologo /DLL /DEBUG /INCREMENTAL:NO /OUT:bin\PLProbe64.dll /PDB:bin\PLProbe64.pdb ^
   obj\probe.obj obj\stub.obj obj\hook.obj obj\buffer.obj obj\trampoline.obj obj\hde64.obj || exit /b 1
echo OK
