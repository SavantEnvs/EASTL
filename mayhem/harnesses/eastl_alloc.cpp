// EASTL's default allocator (eastl::allocator) calls these two operator new[] overloads; the
// application must define them (EASTL's own test suite does the same in EASTLTest).
// They forward to the global operator new[] because EASTL frees with operator delete[].
#include <stddef.h>
#include <new>
void* operator new[](size_t size, const char*, int, unsigned, const char*, int) { return ::operator new[](size); }
void* operator new[](size_t size, size_t, size_t, const char*, int, unsigned, const char*, int) { return ::operator new[](size); }
