/* Zero-dependency live SanitizerCoverage runtime for C/C++ targets under Nemesis KVM.
 * Build with: clang -fsanitize-coverage=trace-pc-guard nemesis_cov_rt.c your_app.c
 * Writes edge hit counts directly into mmap'd $NEMESIS_COV_SHM (/run/nemesis/cov.shm)
 * so coverage survives sudden SIGKILL power cuts and OOM kills at native KVM speed!
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define NEMESIS_COV_MAP_SIZE 65536

static uint8_t *nemesis_cov_map = NULL;
static uint32_t nemesis_guard_counter = 1;

__attribute__((constructor))
static void nemesis_cov_init(void) {
    const char *path = getenv("NEMESIS_COV_SHM");
    if (!path || !path[0]) return;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return;
    void *p = mmap(NULL, NEMESIS_COV_MAP_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p != MAP_FAILED) {
        nemesis_cov_map = (uint8_t *)p;
    }
}

void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    if (start == stop || *start) return;
    for (uint32_t *x = start; x < stop; x++) {
        *x = nemesis_guard_counter++;
    }
}

void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
    if (!nemesis_cov_map || !*guard) return;
    uint32_t idx = (*guard) & (NEMESIS_COV_MAP_SIZE - 1);
    uint8_t *slot = &nemesis_cov_map[idx];
    uint8_t v = __atomic_load_n(slot, __ATOMIC_RELAXED);
    if (v != 255) {
        __atomic_store_n(slot, (uint8_t)(v + 1), __ATOMIC_RELAXED);
    }
}
