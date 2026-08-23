# WinNoCrash build - MinGW (gcc + windres)
# Targets:
#   make all     - build winhesh.dll and WinNoCrash.exe
#   make clean   - remove build artifacts
#   make install - copy artifacts to project root

CC    = gcc
WINDRES = windres
CFLAGS  = -O2 -Wall -Wextra -std=c99
DLLCFLAGS = -O2 -Wall -std=c99 -DWINHESH_BUILD

SRC = source/md5.c source/sha1.c source/sha256.c source/winhesh.c
OBJ = $(SRC:.c=.o)
TARGET_DLL = winhesh.dll
TARGET_EXE = WinNoCrash.exe
RES_OBJ    = source/resource.o
MAIN_OBJ   = source/main.o

all: $(TARGET_DLL) $(TARGET_EXE)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

source/winhesh.o: source/winhesh.c source/winhesh.h
	$(CC) $(DLLCFLAGS) -c source/winhesh.c -o $@

$(TARGET_DLL): $(OBJ)
	$(CC) -shared $^ -o $@ -ladvapi32 -Wl,--kill-at

source/resource.o: source/resource.rc logo.ico
	$(WINDRES) source/resource.rc -o $@

source/main.o: source/main.c
	$(CC) $(CFLAGS) -c source/main.c -o $@

$(TARGET_EXE): $(MAIN_OBJ) $(RES_OBJ)
	$(CC) $(MAIN_OBJ) $(RES_OBJ) -o $@

install: all
	copy /Y $(TARGET_DLL) . >nul
	copy /Y $(TARGET_EXE) . >nul

clean:
	-del /Q *.o source\*.o $(TARGET_DLL) $(TARGET_EXE) 2>nul

.PHONY: all clean install