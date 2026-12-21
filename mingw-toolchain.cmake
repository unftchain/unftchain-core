# mingw-toolchain.cmake
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

# Compilador MinGW (instalado en Debian con mingw-w64)
set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++)
set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)

# Linker
set(CMAKE_EXE_LINKER_FLAGS "-static-libgcc -static-libstdc++")

# Strip automático
set(CMAKE_STRIP x86_64-w64-mingw32-strip)
