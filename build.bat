@echo off
setlocal
echo ================================================
echo  WinNoCrash v0.1 - build script (MinGW gcc)
echo ================================================

if not exist source goto :err_src

where gcc >nul 2>nul || (echo ERROR: gcc not found in PATH. Install MinGW-w64. & goto :err)
where windres >nul 2>nul || (echo ERROR: windres not found in PATH. & goto :err)

echo [1/4] Compiling hash library (md5, sha1, sha256)...
gcc -O2 -Wall -std=c99 -c source/md5.c    -o source/md5.o    || goto :err
gcc -O2 -Wall -std=c99 -c source/sha1.c   -o source/sha1.o   || goto :err
gcc -O2 -Wall -std=c99 -c source/sha256.c -o source/sha256.o || goto :err

echo [2/4] Compiling winhesh.dll ...
gcc -O2 -Wall -std=c99 -DWINHESH_BUILD -c source/winhesh.c -o source/winhesh.o || goto :err
gcc -shared source/winhesh.o source/md5.o source/sha1.o source/sha256.o -o winhesh.dll -ladvapi32 -Wl,--kill-at || goto :err

echo [3/4] Compiling main program + resources ...
gcc -O2 -Wall -std=c99 -c source/main.c -o source/main.o || goto :err
windres source/resource.rc -o source/resource.o || goto :err

echo [4/4] Linking WinNoCrash.exe ...
gcc source/main.o source/resource.o -o WinNoCrash.exe || goto :err

echo.
echo Build OK.
echo   - winhesh.dll
echo   - WinNoCrash.exe
goto :eof

:err_src
echo ERROR: 'source' directory not found.
exit /b 1
:err
echo BUILD FAILED.
exit /b 1