// exchange.c — Fast LAN file transfer over TCP with SHA-256 integrity
// Build:  gcc -O2 exchange.c -o exchange -lssl -lcrypto
// Serve:  ./exchange serve [port]
// Send:   ./exchange send <host>[:<port>] <file|dir> [...]
//
// Received files land in ./received/ (created automatically).
// Default port: 7878

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>
#include <time.h>

#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <ifaddrs.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>

#include <openssl/evp.h>

#define DEFAULT_PORT  7878
#define CHUNK         (1 << 19)      // 512 KB I/O chunks
#define SOCKBUF       (8 << 20)      // 8 MB socket buffers
#define MAGIC         0x52455846u    // "XFER" LE

#define PKT_FILE  1
#define PKT_END   0xFF

#define RESP_OK   0
#define RESP_BAD  1

#define WINDOW    256                // max files in flight before draining acks

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;
    uint8_t  type;
    uint32_t path_len;
    uint64_t file_size;
} Hdr;

typedef struct { uint8_t sha[32]; } Cksum;

typedef struct {
    uint8_t code;
    uint8_t sha[32];
} Reply;
#pragma pack(pop)

// ── I/O ──────────────────────────────────────────────────────────────────────

static int writeall(int fd, const void *buf, size_t n) {
    for (const char *p = buf; n;) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w; n -= w;
    }
    return 0;
}

static int readall(int fd, void *buf, size_t n) {
    for (char *p = buf; n;) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) return -1;
        p += r; n -= r;
    }
    return 0;
}

// ── Utilities ─────────────────────────────────────────────────────────────────

static void hex64(const uint8_t sha[32], char out[65]) {
    for (int i = 0; i < 32; i++) sprintf(out + i*2, "%02x", sha[i]);
    out[64] = '\0';
}

static void tune(int fd) {
    int n = SOCKBUF, one = 1;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &n, sizeof n);
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &n, sizeof n);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

static void show_progress(const char *name, uint64_t done, uint64_t total,
                           struct timespec t0) {
    struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
    double s = (now.tv_sec  - t0.tv_sec)
             + (now.tv_nsec - t0.tv_nsec) * 1e-9;
    double mbs = s > 0.001 ? done / s / (1 << 20) : 0;
    printf("\r  %-42.42s %5.1f%%  %6.1f MB/s ",
           name, total ? 100.0 * done / total : 0.0, mbs);
    fflush(stdout);
}

static int safe_path(const char *p) {
    // Block absolute paths and directory traversal
    return p[0] != '/' && !strstr(p, "..");
}

static void mkdirp(const char *path) {
    char t[4096]; strncpy(t, path, sizeof t - 1);
    for (char *p = t + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(t, 0755); *p = '/'; }
    }
    mkdir(t, 0755);  // create the final component too
}

static void local_ips(void) {
    struct ifaddrs *ifa, *it; char buf[INET_ADDRSTRLEN];
    if (getifaddrs(&ifa)) return;
    puts("Your LAN addresses (share one with the sender):");
    for (it = ifa; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)it->ifa_addr;
        if (ntohl(sin->sin_addr.s_addr) == INADDR_LOOPBACK) continue;
        inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof buf);
        printf("  %-16s  -> send to: ./exchange send %s <files>\n", buf, buf);
    }
    freeifaddrs(ifa);
    putchar('\n');
}

// ── SEND ──────────────────────────────────────────────────────────────────────

typedef struct {
    int  sock;
    int  inflight;     // files sent but not yet acknowledged
    long files;        // total files sent
    long failures;     // checksum failures reported by the receiver
} SendCtx;

// Reconcile per-file acks without stalling the send pipeline. The receiver
// emits one Reply per file; instead of blocking on each (a full round-trip per
// file — murder for many small files) we let acks trail behind. With final=0
// we only block when WINDOW files are outstanding; otherwise we drain whatever
// has arrived and return. final=1 blocks until every ack is in.
static int drain_replies(SendCtx *c, int final) {
    while (c->inflight > 0) {
        Reply rep;
        if (final || c->inflight >= WINDOW) {
            if (readall(c->sock, &rep, sizeof rep)) return -1;
        } else {
            ssize_t r = recv(c->sock, &rep, sizeof rep, MSG_DONTWAIT);
            if (r < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
                return -1;
            }
            if (r == 0) return -1;
            if ((size_t)r < sizeof rep &&
                readall(c->sock, (char *)&rep + r, sizeof rep - r)) return -1;
        }
        c->inflight--;
        if (rep.code != RESP_OK) c->failures++;
    }
    return 0;
}

static int send_file(SendCtx *c, const char *abs, const char *rel) {
    int sock = c->sock;
    struct stat st;
    if (stat(abs, &st)) { perror(abs); return -1; }

    Hdr h = { MAGIC, PKT_FILE, (uint32_t)strlen(rel), (uint64_t)st.st_size };
    if (writeall(sock, &h, sizeof h) || writeall(sock, rel, h.path_len))
        return -1;

    int fd = open(abs, O_RDONLY);
    if (fd < 0) { perror(abs); return -1; }
    posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);

    static uint8_t buf[CHUNK];
    uint64_t sent = 0;
    struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
    int err = 0; ssize_t n;

    while (!err && (n = read(fd, buf, sizeof buf)) > 0) {
        EVP_DigestUpdate(ctx, buf, n);
        if (writeall(sock, buf, n)) err = 1;
        else { sent += n; show_progress(rel, sent, st.st_size, t0); }
    }
    close(fd); putchar('\n');
    if (err) { EVP_MD_CTX_free(ctx); return -1; }

    Cksum ck; unsigned int dl;
    EVP_DigestFinal_ex(ctx, ck.sha, &dl);
    EVP_MD_CTX_free(ctx);

    if (writeall(sock, &ck, sizeof ck)) return -1;

    c->files++;
    c->inflight++;
    return drain_replies(c, 0);  // don't wait on this file's ack — keep the pipe full
}

static int send_path(SendCtx *c, const char *abs, const char *rel);

// Directory names skipped during recursive sends: build artifacts and
// virtualenvs — big and trivially regenerable. Add your own (e.g. "build",
// "dist", "target") and rebuild. Hidden names (.git, .venv, …) are already
// skipped by the leading-dot check in send_dir().
static const char *IGNORE_DIRS[] = {
    "node_modules", "ve", "venv", "__pycache__",
};

static int ignored_name(const char *name) {
    for (size_t i = 0; i < sizeof IGNORE_DIRS / sizeof *IGNORE_DIRS; i++)
        if (!strcmp(name, IGNORE_DIRS[i])) return 1;
    return 0;
}

static int send_dir(SendCtx *c, const char *abs, const char *rel) {
    DIR *d = opendir(abs);
    if (!d) { perror(abs); return -1; }
    struct dirent *e; int rc = 0;
    while (!rc && (e = readdir(d))) {
        if (e->d_name[0] == '.') continue;  // skip hidden files and . ..
        if (ignored_name(e->d_name)) { printf("  -- skipping %s\n", e->d_name); continue; }
        char a[4096], r[4096];
        snprintf(a, sizeof a, "%s/%s", abs, e->d_name);
        if (*rel) snprintf(r, sizeof r, "%s/%s", rel, e->d_name);
        else      snprintf(r, sizeof r, "%s",    e->d_name);
        rc = send_path(c, a, r);
    }
    closedir(d); return rc;
}

static int send_path(SendCtx *c, const char *abs, const char *rel) {
    struct stat st;
    if (stat(abs, &st)) return -1;
    if (S_ISREG(st.st_mode)) return send_file(c, abs, rel);
    if (S_ISDIR(st.st_mode)) return send_dir(c, abs, rel);
    return 0;  // skip sockets, pipes, etc.
}

static int do_send(const char *host, int port, int argc, char **argv) {
    char ps[8]; snprintf(ps, sizeof ps, "%d", port);
    struct addrinfo hints = {.ai_family=AF_INET, .ai_socktype=SOCK_STREAM}, *res;
    if (getaddrinfo(host, ps, &hints, &res)) { perror("getaddrinfo"); return 1; }

    int sock = socket(res->ai_family, res->ai_socktype, 0);
    if (sock < 0) { perror("socket"); return 1; }
    tune(sock);
    if (connect(sock, res->ai_addr, res->ai_addrlen) < 0) {
        perror("connect"); return 1;
    }
    freeaddrinfo(res);
    printf("Connected to %s:%d\n\n", host, port);

    SendCtx ctx = { .sock = sock };
    int rc = 0;
    for (int i = 0; i < argc && !rc; i++) {
        char path[4096]; strncpy(path, argv[i], sizeof path - 1);
        // strip trailing slashes
        for (size_t l = strlen(path); l > 1 && path[l-1] == '/'; l--)
            path[l-1] = '\0';
        const char *base = strrchr(path, '/');
        base = base ? base + 1 : path;
        rc = send_path(&ctx, path, base);
    }

    Hdr end = { MAGIC, PKT_END };
    writeall(sock, &end, sizeof end);
    if (!rc && drain_replies(&ctx, 1)) rc = -1;  // collect outstanding acks
    close(sock);

    if (!rc && ctx.failures)
        fprintf(stderr, "\n%ld file(s) sent, %ld failed checksum.\n",
                ctx.files, ctx.failures);
    else if (!rc)
        printf("\nAll done -- %ld file(s).\n", ctx.files);
    return (rc || ctx.failures) ? 1 : 0;
}

// ── SERVE ─────────────────────────────────────────────────────────────────────

static void handle_client(int sock, const char *ip) {
    printf("-- %s connected --\n", ip);
    mkdir("received", 0755);

    for (;;) {
        Hdr h;
        if (readall(sock, &h, sizeof h) < 0) break;
        if (h.magic != MAGIC)   { fputs("Bad magic, dropping\n", stderr); break; }
        if (h.type  == PKT_END) { puts("Transfer complete."); break; }
        if (h.type  != PKT_FILE || !h.path_len || h.path_len >= 4096) break;

        char rel[4096];
        if (readall(sock, rel, h.path_len) < 0) break;
        rel[h.path_len] = '\0';
        if (!safe_path(rel)) {
            fprintf(stderr, "Blocked unsafe path: %s\n", rel); break;
        }

        char out[4096];
        snprintf(out, sizeof out, "received/%s", rel);

        // Create parent directories
        char tmp[4096]; strncpy(tmp, out, sizeof tmp - 1);
        char *sl = strrchr(tmp, '/');
        if (sl) { *sl = '\0'; mkdirp(tmp); }

        printf("  <- %s  (%.2f MB)\n", rel, h.file_size / (1024.0 * 1024));
        int of = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (of < 0) { perror(out); break; }
        if (h.file_size) posix_fallocate(of, 0, (off_t)h.file_size);

        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);

        static uint8_t buf[CHUNK];
        uint64_t left = h.file_size, got = 0;
        struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
        int err = 0;

        while (!err && left) {
            size_t want = left < sizeof buf ? (size_t)left : sizeof buf;
            ssize_t r = read(sock, buf, want);
            if (r <= 0) { err = 1; break; }
            EVP_DigestUpdate(ctx, buf, r);
            if (writeall(of, buf, r)) { err = 1; break; }
            left -= r; got += r;
            show_progress(rel, got, h.file_size, t0);
        }
        putchar('\n');
        close(of);
        if (err) { EVP_MD_CTX_free(ctx); break; }

        // Read sender's checksum, compare with ours
        Cksum sender;
        if (readall(sock, &sender, sizeof sender) < 0) { EVP_MD_CTX_free(ctx); break; }

        uint8_t sha[32]; unsigned int dl;
        EVP_DigestFinal_ex(ctx, sha, &dl);
        EVP_MD_CTX_free(ctx);

        Reply rep = { .code = RESP_BAD };
        if (!memcmp(sha, sender.sha, 32)) {
            rep.code = RESP_OK; memcpy(rep.sha, sha, 32);
            char hx[65]; hex64(sha, hx);
            printf("  [OK]  %.16s...  %s\n", hx, rel);
        } else {
            fprintf(stderr, "  [FAIL] checksum mismatch: %s\n", rel);
        }
        if (writeall(sock, &rep, sizeof rep)) break;  // ack each file; one bad file won't abort the batch
    }
}

static int do_serve(int port) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in addr = {
        .sin_family      = AF_INET,
        .sin_port        = htons(port),
        .sin_addr.s_addr = INADDR_ANY,
    };
    if (bind(srv, (struct sockaddr *)&addr, sizeof addr) < 0) { perror("bind"); return 1; }
    if (listen(srv, 4) < 0) { perror("listen"); return 1; }

    printf("exchange serve  --  port %d\n\n", port);
    local_ips();

    for (;;) {
        struct sockaddr_in peer; socklen_t pl = sizeof peer;
        int c = accept(srv, (struct sockaddr *)&peer, &pl);
        if (c < 0) { perror("accept"); continue; }
        tune(c);
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof ip);
        handle_client(c, ip);
        close(c);
    }
}

// ── main ──────────────────────────────────────────────────────────────────────

static void usage(const char *p) {
    fprintf(stderr,
        "exchange -- LAN file transfer\n\n"
        "  %s serve [port]                   start receiver  (default port %d)\n"
        "  %s send <host>[:<port>] <f|dir>…  send files or directories\n\n"
        "Build:  gcc -O2 exchange.c -o exchange -lssl -lcrypto\n"
        "\nFiles are saved to ./received/ on the server.\n",
        p, DEFAULT_PORT, p);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc < 2) { usage(argv[0]); return 1; }

    if (!strcmp(argv[1], "serve"))
        return do_serve(argc >= 3 ? atoi(argv[2]) : DEFAULT_PORT);

    if (!strcmp(argv[1], "send")) {
        if (argc < 4) { usage(argv[0]); return 1; }
        char host[256] = {0}; int port = DEFAULT_PORT;
        char *colon = strchr(argv[2], ':');
        if (colon) {
            strncpy(host, argv[2], (size_t)(colon - argv[2]));
            port = atoi(colon + 1);
        } else {
            strncpy(host, argv[2], sizeof host - 1);
        }
        return do_send(host, port, argc - 3, argv + 3);
    }

    usage(argv[0]); return 1;
}
