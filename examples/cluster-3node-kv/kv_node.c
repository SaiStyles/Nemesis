/* Zero-dependency 3-node HTTP KV cluster demonstrating Nemesis `[[cluster.nodes]]` + `[workload.fuzz]`.
 *
 * Build with `-DFIXED_MODE=0` (`kv_buggy`):
 *   - Serves follower GETs locally (stale reads under partition/crash),
 *   - Writes without majority quorum during partitions (split-brain divergence),
 *   - Skips `fsync()` on writes (loses acknowledged writes on power cut / ignores EIO).
 *
 * Build with `-DFIXED_MODE=1` (`kv_fixed`):
 *   - Routes all client reads/writes through leader node 1 (10.77.0.1) with majority quorum,
 *   - Enforces RFC-1321 MD5 `If-Match` CAS preconditions (`412 Precondition Failed` on mismatch),
 *   - Calls `fsync(fd)` + `fsync(dir)` and checks every error return value.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef FIXED_MODE
#define FIXED_MODE 0
#endif

#define MAX_VAL_LEN 4095
#define REQ_BUF_CAP (MAX_VAL_LEN + 2048)
#define RESP_BUF_CAP (MAX_VAL_LEN + 1024)

typedef struct {
    uint32_t s[4];
    uint64_t len;
    uint8_t buf[64];
} md5_ctx;

static const uint32_t MD5_K[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
};
static const uint32_t MD5_R[64] = {
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
    5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
    6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
};

static void md5_block(md5_ctx *c, const uint8_t b[64]) {
    uint32_t M[16];
    for (int i = 0; i < 16; i++) {
        M[i] = (uint32_t)b[i * 4]
             | ((uint32_t)b[i * 4 + 1] << 8)
             | ((uint32_t)b[i * 4 + 2] << 16)
             | ((uint32_t)b[i * 4 + 3] << 24);
    }
    uint32_t a = c->s[0], bb = c->s[1], cc = c->s[2], d = c->s[3];
    for (int i = 0; i < 64; i++) {
        uint32_t f, g;
        if (i < 16)      { f = (bb & cc) | ((~bb) & d); g = (uint32_t)i; }
        else if (i < 32) { f = (d & bb) | ((~d) & cc);  g = (uint32_t)((5 * i + 1) & 15); }
        else if (i < 48) { f = bb ^ cc ^ d;             g = (uint32_t)((3 * i + 5) & 15); }
        else             { f = cc ^ (bb | (~d));        g = (uint32_t)((7 * i) & 15); }
        uint32_t t = d;
        d = cc;
        cc = bb;
        uint32_t x = a + f + MD5_K[i] + M[g];
        bb = bb + ((x << MD5_R[i]) | (x >> (32 - MD5_R[i])));
        a = t;
    }
    c->s[0] += a; c->s[1] += bb; c->s[2] += cc; c->s[3] += d;
}

static void md5_hex(const char *data, size_t n, char out[33]) {
    md5_ctx c = {{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}, n, {0}};
    size_t i = 0;
    while (i + 64 <= n) { md5_block(&c, (const uint8_t *)data + i); i += 64; }
    size_t rem = n - i;
    memcpy(c.buf, data + i, rem);
    c.buf[rem++] = 0x80;
    if (rem > 56) {
        memset(c.buf + rem, 0, 64 - rem);
        md5_block(&c, c.buf);
        rem = 0;
    }
    memset(c.buf + rem, 0, 56 - rem);
    uint64_t bits = n * 8;
    for (int j = 0; j < 8; j++) c.buf[56 + j] = (uint8_t)(bits >> (j * 8));
    md5_block(&c, c.buf);
    uint8_t dig[16];
    for (int j = 0; j < 4; j++) {
        dig[j * 4]     = (uint8_t)(c.s[j] & 0xff);
        dig[j * 4 + 1] = (uint8_t)((c.s[j] >> 8) & 0xff);
        dig[j * 4 + 2] = (uint8_t)((c.s[j] >> 16) & 0xff);
        dig[j * 4 + 3] = (uint8_t)((c.s[j] >> 24) & 0xff);
    }
    for (int j = 0; j < 16; j++) snprintf(out + j * 2, 3, "%02x", dig[j]);
    out[32] = 0;
}

static int g_node_id = 1;
static int g_port = 8080;
static char g_peers[8][64];
static int g_npeers = 0;
static const bool g_fixed = (FIXED_MODE != 0);
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static bool send_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += (size_t)n;
    }
    return true;
}

static bool fsync_dir(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return false;
    bool ok = (fsync(fd) == 0);
    close(fd);
    return ok;
}

static bool write_local(const char *key, const char *val, size_t vlen, bool do_delete) {
    char p[512], tmp[512];
    if (snprintf(p, sizeof(p), "/mnt/data/%s.val", key) >= (int)sizeof(p)) return false;
    if (snprintf(tmp, sizeof(tmp), "/mnt/data/%s.tmp", key) >= (int)sizeof(tmp)) return false;
    if (do_delete) {
        if (unlink(p) != 0 && errno != ENOENT) return false;
        return g_fixed ? fsync_dir("/mnt/data") : true;
    }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < vlen) {
        ssize_t w = write(fd, val + off, vlen - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(tmp);
            return false;
        }
        if (w == 0) { close(fd); unlink(tmp); return false; }
        off += (size_t)w;
    }
    if (g_fixed && fsync(fd) != 0) { close(fd); unlink(tmp); return false; }
    if (close(fd) != 0) { unlink(tmp); return false; }
    if (rename(tmp, p) != 0) { unlink(tmp); return false; }
    return g_fixed ? fsync_dir("/mnt/data") : true;
}

/* Returns >= 0 (value byte length), -2 on ENOENT (key does not exist), or -1 on real I/O error! */
static ssize_t read_local(const char *key, char *buf, size_t cap) {
    char p[512];
    if (snprintf(p, sizeof(p), "/mnt/data/%s.val", key) >= (int)sizeof(p)) return -1;
    int fd = open(p, O_RDONLY);
    if (fd < 0) {
        return (errno == ENOENT) ? -2 : -1;
    }
    size_t tot = 0;
    while (tot + 1 < cap) {
        ssize_t n = read(fd, buf + tot, cap - 1 - tot);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        if (n == 0) break;
        tot += (size_t)n;
    }
    close(fd);
    buf[tot] = 0;
    return (ssize_t)tot;
}

/* Extract header value strictly at `\r\n` header boundaries (never matching `X-Content-Length:`). */
static bool find_header_line(const char *hdr_block, const char *hdr_end, const char *name,
                             char *out, size_t out_cap) {
    size_t nlen = strlen(name);
    const char *p = strstr(hdr_block, "\r\n");
    if (!p || p >= hdr_end) return false;
    p += 2;
    while (p < hdr_end) {
        const char *eol = strstr(p, "\r\n");
        if (!eol || eol > hdr_end) eol = hdr_end;
        if ((size_t)(eol - p) > nlen && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            const char *ve = eol;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            size_t vl = (size_t)(ve - v);
            if (vl >= out_cap) vl = out_cap - 1;
            memcpy(out, v, vl);
            out[vl] = 0;
            return true;
        }
        if (eol >= hdr_end) break;
        p = eol + 2;
    }
    return false;
}

/* Parse strict unsigned decimal Content-Length; returns 0=ok, 1=missing, -1=malformed. */
static int parse_content_length(const char *buf, const char *sep, size_t *out_cl) {
    char val[64];
    if (!find_header_line(buf, sep, "Content-Length", val, sizeof(val))) {
        *out_cl = 0;
        return 1;
    }
    if (val[0] == '\0') return -1;
    size_t acc = 0;
    for (const char *p = val; *p; p++) {
        if (!isdigit((unsigned char)*p)) return -1;
        size_t d = (size_t)(*p - '0');
        if (acc > (SIZE_MAX - d) / 10) return -1;
        acc = acc * 10 + d;
    }
    *out_cl = acc;
    return 0;
}

static int http_req(const char *ip, const char *method, const char *path,
                    const char *body, size_t blen) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = {0, 150000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)g_port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
        "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
        method, path, ip, blen);
    if (hlen < 0 || hlen >= (int)sizeof(hdr)) { close(fd); return -1; }
    if (!send_all(fd, hdr, (size_t)hlen) || (blen > 0 && !send_all(fd, body, blen))) {
        close(fd);
        return -1;
    }
    char raw[512];
    size_t tot = 0;
    while (tot + 1 < sizeof(raw)) {
        ssize_t r = recv(fd, raw + tot, sizeof(raw) - 1 - tot, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        tot += (size_t)r;
        raw[tot] = 0;
        if (strstr(raw, "\r\n")) break;
    }
    close(fd);
    if (tot == 0) return -1;
    int status = 0;
    return (sscanf(raw, "HTTP/%*s %d", &status) == 1) ? status : -1;
}

static bool match_if_match(const char *if_match, const char *cur, ssize_t clen) {
    if (!if_match || !if_match[0]) return true;
    if (clen < 0) return false;
    char got[33];
    md5_hex(cur, (size_t)clen, got);

    /* RFC 9110: support `*`, weak `W/"..."`, optional quotes, and comma-separated ETag lists. */
    const char *p = if_match;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ',') p++;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
        if (end - start == 1 && start[0] == '*') return true;
        if (end - start >= 2 && (start[0] == 'W' || start[0] == 'w') && start[1] == '/') {
            start += 2;
        }
        if (end - start >= 2 && start[0] == '"' && end[-1] == '"') {
            start++;
            end--;
        }
        size_t len = (size_t)(end - start);
        if (len == 32 && strncasecmp(start, got, 32) == 0) return true;
    }
    return false;
}

/* Coalesce HTTP response headers and body into a single contiguous write! */
static void send_resp(int fd, int code, const char *status, const char *body, size_t blen) {
    char out[RESP_BUF_CAP];
    int hlen = snprintf(out, sizeof(out),
        "HTTP/1.1 %d %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
        code, status, blen);
    if (hlen <= 0 || (size_t)hlen >= sizeof(out)) return;
    if (blen > 0 && (size_t)hlen + blen <= sizeof(out)) {
        memcpy(out + hlen, body, blen);
        (void)send_all(fd, out, (size_t)hlen + blen);
    } else {
        if (send_all(fd, out, (size_t)hlen) && blen > 0) {
            (void)send_all(fd, body, blen);
        }
    }
}

static bool valid_key(const char *key) {
    if (!key || !key[0]) return false;
    size_t n = 0;
    for (const char *p = key; *p; p++, n++) {
        char c = *p;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
               || (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok || n >= 64) return false;
    }
    return true;
}

static void *handle_client(void *arg) {
    int fd = (int)(intptr_t)arg;
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    char buf[REQ_BUF_CAP];
    size_t tot = 0;
    char *sep = NULL;
    while (tot + 1 < sizeof(buf)) {
        ssize_t r = recv(fd, buf + tot, sizeof(buf) - 1 - tot, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        tot += (size_t)r;
        buf[tot] = 0;
        sep = strstr(buf, "\r\n\r\n");
        if (sep) break;
    }
    if (!sep) { close(fd); return NULL; }

    size_t cl = 0;
    int cl_rc = parse_content_length(buf, sep, &cl);
    if (cl_rc < 0) {
        send_resp(fd, 400, "Bad Request", "bad content-length", 18);
        close(fd);
        return NULL;
    }
    if (cl > MAX_VAL_LEN) {
        send_resp(fd, 413, "Payload Too Large", "value too large", 15);
        close(fd);
        return NULL;
    }
    size_t hdr_end = (size_t)((sep + 4) - buf);
    if (hdr_end + cl >= sizeof(buf)) {
        send_resp(fd, 413, "Payload Too Large", "request too large", 17);
        close(fd);
        return NULL;
    }
    while (tot < hdr_end + cl) {
        ssize_t r = recv(fd, buf + tot, (hdr_end + cl) - tot, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return NULL;
        }
        if (r == 0) {
            /* Incomplete/truncated body on peer reset — NEVER commit partial bytes! */
            send_resp(fd, 400, "Bad Request", "truncated body", 14);
            close(fd);
            return NULL;
        }
        tot += (size_t)r;
    }
    buf[tot] = 0;

    char method[16] = {0}, path[256] = {0};
    if (sscanf(buf, "%15s %255s", method, path) != 2) { close(fd); return NULL; }
    if (strcmp(path, "/healthz") == 0) {
        send_resp(fd, 200, "OK", "ok", 2);
        close(fd);
        return NULL;
    }

    char if_match[128] = {0};
    (void)find_header_line(buf, sep, "If-Match", if_match, sizeof(if_match));

    bool is_internal = strncmp(path, "/internal/", 10) == 0;
    const char *key = is_internal ? path + 10 : (strncmp(path, "/kv/", 4) == 0 ? path + 4 : NULL);
    if (!valid_key(key)) {
        send_resp(fd, 400, "Bad Request", "bad key", 7);
        close(fd);
        return NULL;
    }
    const char *body = buf + hdr_end;
    size_t blen = cl;

    /* Fixed mode forwards ALL client ops through leader node 1; buggy mode serves GET locally
     * on followers and falls back locally on write when partitioned from leader! */
    bool should_forward = !is_internal && g_node_id != 1 && (g_fixed || strcmp(method, "GET") != 0);
    if (should_forward) {
        int sfd = socket(AF_INET, SOCK_STREAM, 0);
        if (sfd >= 0) {
            struct timeval ftv = {1, 0};
            setsockopt(sfd, SOL_SOCKET, SO_RCVTIMEO, &ftv, sizeof(ftv));
            setsockopt(sfd, SOL_SOCKET, SO_SNDTIMEO, &ftv, sizeof(ftv));
            struct sockaddr_in sa = {0};
            sa.sin_family = AF_INET;
            sa.sin_port = htons((uint16_t)g_port);
            inet_pton(AF_INET, "10.77.0.1", &sa.sin_addr);
            if (connect(sfd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                char fwd_hdr[512];
                int flen = snprintf(fwd_hdr, sizeof(fwd_hdr),
                    "%s %s HTTP/1.1\r\nHost: 10.77.0.1\r\n%s%s%sContent-Length: %zu\r\nConnection: close\r\n\r\n",
                    method, path,
                    if_match[0] ? "If-Match: " : "", if_match, if_match[0] ? "\r\n" : "",
                    blen);
                if (flen > 0 && flen < (int)sizeof(fwd_hdr)
                    && send_all(sfd, fwd_hdr, (size_t)flen)
                    && (blen == 0 || send_all(sfd, body, blen))) {
                    char rbuf[RESP_BUF_CAP];
                    size_t ftot = 0;
                    char *fsep = NULL;
                    bool recv_err = false;
                    while (ftot + 1 < sizeof(rbuf)) {
                        ssize_t r = recv(sfd, rbuf + ftot, sizeof(rbuf) - 1 - ftot, 0);
                        if (r < 0) {
                            if (errno == EINTR) continue;
                            recv_err = true;
                            break;
                        }
                        if (r == 0) break;
                        ftot += (size_t)r;
                        rbuf[ftot] = 0;
                        if (!fsep) fsep = strstr(rbuf, "\r\n\r\n");
                    }
                    close(sfd);
                    rbuf[ftot] = 0;
                    int st = 0;
                    if (!recv_err && fsep && sscanf(rbuf, "HTTP/%*s %d", &st) == 1) {
                        size_t f_cl = 0;
                        int f_cl_rc = parse_content_length(rbuf, fsep, &f_cl);
                        size_t f_hdr_end = (size_t)((fsep + 4) - rbuf);
                        size_t f_got = ftot - f_hdr_end;
                        /* Require full Content-Length bytes from leader so partial responses NEVER masquerade as 200 OK! */
                        if (f_cl_rc >= 0 && (f_cl_rc == 1 || f_got >= f_cl)) {
                            size_t rlen = (f_cl_rc == 0) ? f_cl : f_got;
                            const char *reason = st == 200 ? "OK"
                                : (st == 404 ? "Not Found"
                                : (st == 412 ? "Precondition Failed" : "Err"));
                            send_resp(fd, st, reason, fsep + 4, rlen);
                            close(fd);
                            return NULL;
                        }
                    }
                } else {
                    close(sfd);
                }
            } else {
                close(sfd);
            }
        }
        if (g_fixed) {
            send_resp(fd, 503, "Service Unavailable", "no leader", 9);
            close(fd);
            return NULL;
        }
    }

    pthread_mutex_lock(&g_mu);
    if (strcmp(method, "GET") == 0) {
        if (g_fixed && !is_internal) {
            int acks = 1;
            for (int i = 0; i < g_npeers && acks * 2 <= g_npeers + 1; i++) {
                if (http_req(g_peers[i], "GET", "/healthz", "", 0) == 200) acks++;
            }
            if (acks * 2 <= g_npeers + 1) {
                pthread_mutex_unlock(&g_mu);
                send_resp(fd, 503, "Service Unavailable", "no quorum", 9);
                close(fd);
                return NULL;
            }
        }
        char vbuf[MAX_VAL_LEN + 1];
        ssize_t n = read_local(key, vbuf, sizeof(vbuf));
        pthread_mutex_unlock(&g_mu);
        if (n == -2) send_resp(fd, 404, "Not Found", "", 0);
        else if (n < 0) send_resp(fd, 500, "Internal Server Error", "disk err", 8);
        else send_resp(fd, 200, "OK", vbuf, (size_t)n);
        close(fd);
        return NULL;
    }
    if (strcmp(method, "PUT") == 0 || strcmp(method, "DELETE") == 0) {
        bool is_del = strcmp(method, "DELETE") == 0;
        if (!is_internal && if_match[0]) {
            char cur[MAX_VAL_LEN + 1];
            ssize_t clen = read_local(key, cur, sizeof(cur));
            if (clen == -1) {
                pthread_mutex_unlock(&g_mu);
                send_resp(fd, 500, "Internal Server Error", "disk err", 8);
                close(fd);
                return NULL;
            }
            if (!match_if_match(if_match, cur, clen)) {
                pthread_mutex_unlock(&g_mu);
                send_resp(fd, 412, "Precondition Failed", "etag mismatch", 13);
                close(fd);
                return NULL;
            }
        }
        if (!is_internal) {
            char ipath[512];
            snprintf(ipath, sizeof(ipath), "/internal/%s", key);
            int acks = 1;
            for (int i = 0; i < g_npeers; i++) {
                if (http_req(g_peers[i], method, ipath, body, blen) == 200) acks++;
            }
            if (g_fixed && acks * 2 <= g_npeers + 1) {
                pthread_mutex_unlock(&g_mu);
                send_resp(fd, 503, "Service Unavailable", "no quorum", 9);
                close(fd);
                return NULL;
            }
        }
        if (!write_local(key, body, blen, is_del)) {
            pthread_mutex_unlock(&g_mu);
            send_resp(fd, 500, "Internal Server Error", "disk err", 8);
            close(fd);
            return NULL;
        }
        pthread_mutex_unlock(&g_mu);
        send_resp(fd, 200, "OK", "ok", 2);
        close(fd);
        return NULL;
    }
    pthread_mutex_unlock(&g_mu);
    send_resp(fd, 405, "Method Not Allowed", "", 0);
    close(fd);
    return NULL;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) {
            g_node_id = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            g_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--peers") == 0 && i + 1 < argc) {
            char copy[512];
            strncpy(copy, argv[++i], sizeof(copy) - 1);
            copy[sizeof(copy) - 1] = 0;
            for (char *tok = strtok(copy, ","); tok && g_npeers < 8; tok = strtok(NULL, ",")) {
                strncpy(g_peers[g_npeers++], tok, 63);
            }
        }
    }
    mkdir("/mnt/data", 0755);
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)g_port);
    sa.sin_addr.s_addr = INADDR_ANY;
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0) { perror("bind"); return 1; }
    if (listen(srv, 64) != 0) { perror("listen"); return 1; }
    for (;;) {
        int c = accept(srv, NULL, NULL);
        if (c < 0) {
            if (errno == EMFILE || errno == ENFILE) usleep(10000);
            continue;
        }
        pthread_t th;
        if (pthread_create(&th, NULL, handle_client, (void *)(intptr_t)c) == 0) {
            pthread_detach(th);
        } else {
            close(c);
        }
    }
}
