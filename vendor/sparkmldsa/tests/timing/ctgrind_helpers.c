#include <stddef.h>

#if defined(__has_include) && __has_include(<valgrind/memcheck.h>)
#include <valgrind/memcheck.h>
#define HAVE_VALGRIND 1
#elif defined(CTGRIND_REQUIRE_VALGRIND)
#error "valgrind/memcheck.h is required for ctgrind builds"
#else
#define HAVE_VALGRIND 0
#endif

void ctgrind_make_undefined(void *addr, size_t size)
{
#if HAVE_VALGRIND
    VALGRIND_MAKE_MEM_UNDEFINED(addr, size);
#else
    (void)addr;
    (void)size;
#endif
}

void ctgrind_make_defined(void *addr, size_t size)
{
#if HAVE_VALGRIND
    VALGRIND_MAKE_MEM_DEFINED(addr, size);
#else
    (void)addr;
    (void)size;
#endif
}

void ctgrind_use(const void *addr, size_t size)
{
    asm volatile("" :: "r"(addr), "r"(size) : "memory");
}
