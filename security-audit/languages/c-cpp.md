# C / C++ (incl. native game/engine code, embedded, daemons)

## Sink grep (memory safety first)
`strcpy|strcat|sprintf|vsprintf|gets|scanf\(.*%s|strncpy|memcpy|memmove|alloca|malloc\(.*\*|realloc|free\(|delete\b|new\s+\w+\[|printf\(\s*[a-z_]+\s*\)|snprintf|system\(|popen|exec[lv]p?e?\(|tmpnam|mktemp|rand\(|srand\(time|atoi|sscanf|strtok|getenv|access\(|chmod|\bgoto\b|reinterpret_cast|const_cast|volatile`
## Bug classes (CWE)
Stack/heap overflow (CWE-120/121/122), OOB read/write (125/787), use-after-free (416), double free (415), integer overflow→alloc size (190/680), format string (134), TOCTOU (367), uninitialised memory (908), type confusion (843), signed/unsigned mixups, off-by-one in loops/`strncpy` termination, missing length validation on network/file parsers, race conditions & signal-handler reentrancy, command injection via `system`, insecure temp files, `memcmp` for secrets (timing).
## Review method
1. Identify **parsers & protocol handlers** (network, file formats, IPC, mods/plugins) → highest risk; follow lengths from the wire to allocations/copies.
2. Check every arithmetic on sizes (`n * size`, `a + b`) for overflow before allocation; prefer `calloc`, checked math (`__builtin_*_overflow`, `<safe>` libs, `std::span`, `std::vector`, `std::string_view`).
3. Ownership/lifetime: RAII/smart pointers; no raw owning pointers; iterator invalidation.
4. Build hardening verification: `-fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now -fcf-protection`, `-Wall -Wextra -Wformat=2 -Wconversion`, CFI/ShadowStack where available; `checksec --file=bin`.
## Tools
`clang-tidy (bugprone-*, cert-*, clang-analyzer-*)` · `cppcheck --enable=all` · `scan-build` · **ASan/UBSan/TSan/MSan** test runs · `valgrind` · fuzzing (`libFuzzer`/`AFL++`/`honggfuzz`) with sanitizers · `CodeQL (cpp)` · `semgrep --config p/c` · `flawfinder` · `coverity` (OSS scan).
