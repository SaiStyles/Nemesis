/* Zero-dependency live SanitizerCoverage runtime for C/C++ (and Rust via cc/build.rs)
 * targets running under Nemesis KVM.
 *
 * Build C/C++ targets:
 *   clang -c -O2 nemesis_cov_rt.c -o nemesis_cov_rt.o
 *   clang -fsanitize-coverage=trace-pc-guard your_app.c nemesis_cov_rt.o
 *
 * Writes AFL-style directed edge hit counts directly into mmap'd $NEMESIS_COV_SHM
 * (/run/nemesis/cov.shm) so coverage survives sudden SIGKILL power cuts and OOM kills
 * at native KVM speed (~1-3% overhead).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define NEMESIS_COV_MAP_SIZE 65536

#if defined(__cplusplus)
#define NEMESIS_STATIC_TLS static thread_local
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define NEMESIS_STATIC_TLS static _Thread_local
#else
#define NEMESIS_STATIC_TLS __extension__ static __thread
#endif

#if defined(__clang__) && defined(__has_attribute)
#if __has_attribute(no_sanitize)
#define NEMESIS_NO_SANCOV __attribute__((no_sanitize("coverage")))
#else
#define NEMESIS_NO_SANCOV
#endif
#else
#define NEMESIS_NO_SANCOV
#endif

static uint8_t *nemesis_cov_map = NULL;
static uint32_t nemesis_guard_counter = 1;
NEMESIS_STATIC_TLS uint32_t nemesis_prev_loc = 0;

NEMESIS_NO_SANCOV
static uint8_t *nemesis_cov_ensure_mapped(void) {
    uint8_t *cur = __atomic_load_n(&nemesis_cov_map, __ATOMIC_ACQUIRE);
    if (cur != NULL) {
        return cur;
    }
    const char *path = getenv("NEMESIS_COV_SHM");
    if (!path || !path[0]) {
        return NULL;
    }
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)NEMESIS_COV_MAP_SIZE) {
        close(fd);
        return NULL;
    }
    void *p = mmap(NULL, NEMESIS_COV_MAP_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) {
        return NULL;
    }
    uint8_t *expected = NULL;
    uint8_t *mapped = (uint8_t *)p;
    if (__atomic_compare_exchange_n(
            &nemesis_cov_map, &expected, mapped, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return mapped;
    }
    munmap(p, NEMESIS_COV_MAP_SIZE);
    return expected;
}

#ifdef __cplusplus
extern "C" {
#endif

NEMESIS_NO_SANCOV
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    if (start == stop || *start) {
        return;
    }
    (void)nemesis_cov_ensure_mapped();
    for (uint32_t *x = start; x < stop; x++) {
        uint32_t id = __atomic_fetch_add(&nemesis_guard_counter, 1u, __ATOMIC_RELAXED);
        if (id == 0u) {
            id = __atomic_fetch_add(&nemesis_guard_counter, 1u, __ATOMIC_RELAXED);
        }
        *x = id;
    }
}

NEMESIS_NO_SANCOV
void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
    uint32_t id = *guard;
    if (id == 0u) {
        return;
    }
    uint8_t *map = __atomic_load_n(&nemesis_cov_map, __ATOMIC_ACQUIRE);
    if (map == NULL) {
        return;
    }
    /* AFL-style directed edge hash: `(prev >> 1) ^ cur` with multiplicative dispersion. */
    uint32_t cur = ((id * 2654435761u) >> 16) & (NEMESIS_COV_MAP_SIZE - 1u);
    uint32_t idx = (nemesis_prev_loc ^ cur) & (NEMESIS_COV_MAP_SIZE - 1u);
    nemesis_prev_loc = cur >> 1;
    uint8_t *slot = &map[idx];
    uint8_t v = __atomic_load_n(slot, __ATOMIC_RELAXED);
    if (v != 255u) {
        __atomic_store_n(slot, (uint8_t)(v + 1u), __ATOMIC_RELAXED);
    }
}

#ifdef __cplusplus
}
#endif
