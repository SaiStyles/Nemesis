/* Zero-dependency single-header Antithesis-style Property Assertions SDK for C/C++.
 * No-op in production when NEMESIS_ASSERTIONS_FILE is unset.
 */
#ifndef NEMESIS_ASSERT_H
#define NEMESIS_ASSERT_H

#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static inline void nemesis__json_escape(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t out = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p && out + 1 < dst_cap; ++p) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = (char)c;
        } else if (c == '\n') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = 'n';
        } else if (c == '\r') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = 'r';
        } else if (c == '\t') {
            if (out + 2 >= dst_cap) break;
            dst[out++] = '\\';
            dst[out++] = 't';
        } else if (c < 0x20) {
            if (out + 6 >= dst_cap) break;
            int w = snprintf(dst + out, dst_cap - out, "\\u%04x", (unsigned int)c);
            if (w <= 0) break;
            out += (size_t)w;
        } else {
            dst[out++] = (char)c;
        }
    }
    dst[out] = '\0';
}

static inline void nemesis__emit_line(const char *line) {
    const char *path = getenv("NEMESIS_ASSERTIONS_FILE");
    if (!path || !path[0]) return;
    size_t len = strlen(line);
    if (len == 0 || len > 3800) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    if (fd < 0) return;
    (void)write(fd, line, len);
    close(fd);
}

static inline void nemesis_always(const char *id, int cond, const char *loc) {
    char eid[256], eloc[256], buf[1024];
    nemesis__json_escape(id, eid, sizeof(eid));
    nemesis__json_escape(loc, eloc, sizeof(eloc));
    int n = snprintf(buf, sizeof(buf),
        "{\"v\":1,\"id\":\"%s\",\"kind\":\"always\",\"cond\":%s,\"loc\":\"%s\"}\n",
        eid, cond ? "true" : "false", eloc);
    if (n > 0 && (size_t)n < sizeof(buf)) nemesis__emit_line(buf);
}

static inline void nemesis_always_or_unreachable(const char *id, int cond, const char *loc) {
    char eid[256], eloc[256], buf[1024];
    nemesis__json_escape(id, eid, sizeof(eid));
    nemesis__json_escape(loc, eloc, sizeof(eloc));
    int n = snprintf(buf, sizeof(buf),
        "{\"v\":1,\"id\":\"%s\",\"kind\":\"always_or_unreachable\",\"cond\":%s,\"loc\":\"%s\"}\n",
        eid, cond ? "true" : "false", eloc);
    if (n > 0 && (size_t)n < sizeof(buf)) nemesis__emit_line(buf);
}

static inline void nemesis_sometimes(const char *id, int cond, double guidance, const char *loc) {
    char eid[256], eloc[256], buf[1024];
    nemesis__json_escape(id, eid, sizeof(eid));
    nemesis__json_escape(loc, eloc, sizeof(eloc));
    double g = (isfinite(guidance) && guidance >= 0.0) ? guidance : 0.0;
    int n = snprintf(buf, sizeof(buf),
        "{\"v\":1,\"id\":\"%s\",\"kind\":\"sometimes\",\"cond\":%s,\"guidance\":%.6f,\"loc\":\"%s\"}\n",
        eid, cond ? "true" : "false", g, eloc);
    if (n > 0 && (size_t)n < sizeof(buf)) nemesis__emit_line(buf);
}

static inline void nemesis_reachable(const char *id, const char *loc) {
    char eid[256], eloc[256], buf[1024];
    nemesis__json_escape(id, eid, sizeof(eid));
    nemesis__json_escape(loc, eloc, sizeof(eloc));
    int n = snprintf(buf, sizeof(buf),
        "{\"v\":1,\"id\":\"%s\",\"kind\":\"reachable\",\"loc\":\"%s\"}\n",
        eid, eloc);
    if (n > 0 && (size_t)n < sizeof(buf)) nemesis__emit_line(buf);
}

static inline void nemesis_unreachable(const char *id, const char *loc) {
    char eid[256], eloc[256], buf[1024];
    nemesis__json_escape(id, eid, sizeof(eid));
    nemesis__json_escape(loc, eloc, sizeof(eloc));
    int n = snprintf(buf, sizeof(buf),
        "{\"v\":1,\"id\":\"%s\",\"kind\":\"unreachable\",\"loc\":\"%s\"}\n",
        eid, eloc);
    if (n > 0 && (size_t)n < sizeof(buf)) nemesis__emit_line(buf);
}

#endif /* NEMESIS_ASSERT_H */
