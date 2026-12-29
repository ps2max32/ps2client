/* Fake PS2Link server for the Linux network-namespace integration suite.
 * Commands: script-based execee, dumpreg handshake, UDP console, host: I/O.
 * It also answers mxlink's commands (status, iopthreads), as mxlink's IOP
 * module does: to whoever asks, without a request connection.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

#define CMD_RESET 0xBABE0201u
#define CMD_EXECEE 0xBABE0203u
#define CMD_DUMPREG 0xBABE020Au
#define CMD_STATUS 0xBABE020Eu
#define CMD_THREADS 0xBABE0210u
#define REQ_OPEN 0xBABE0111u
#define REQ_CLOSE 0xBABE0121u
#define REQ_READ 0xBABE0131u
#define REQ_WRITE 0xBABE0141u
#define REQ_OPENDIR 0xBABE0161u
#define REQ_CLOSEDIR 0xBABE0171u
#define REQ_READDIR 0xBABE0181u

struct fake {
    int listener, commands, console, client;
    struct sockaddr_in client_addr;
    pthread_mutex_t lock;
    int ignore_dumpreg;
    int max_dumpreg;
    int dumpreg_count;
    int reset_outage_ms;
    long long unavailable_until_ms;
    /* mxlink's status: its version (0: a ps2link without the command) and
     * what it says. returns: the programs that returned, last: the last
     * one's status. The script's thread changes them, under lock. */
    int status_version;
    int menu, running, front_free, returns, last;
    const char *link, *mxlink;
    int kernel;
    const char *log;    /* append each command's number to this file */
};
static struct fake fake = {
    .client = -1, .lock = PTHREAD_MUTEX_INITIALIZER, .max_dumpreg = -1,
    .status_version = 3, .returns = 7, .last = 3, .link = "mxos", .mxlink = ""
};

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static uint32_t get32(const unsigned char *p)
{
    uint32_t n;
    memcpy(&n, p, 4);
    return ntohl(n);
}
static void put32(unsigned char *p, uint32_t n)
{
    n = htonl(n);
    memcpy(p, &n, 4);
}
static int recv_exact(int socket_fd, void *data, size_t length)
{
    size_t done = 0;
    while (done < length) {
        ssize_t received = recv(socket_fd, (char *)data + done, length - done, 0);
        if (received <= 0) return -1;
        done += (size_t)received;
    }
    return 0;
}
static int send_exact(int socket_fd, const void *data, size_t length)
{
    size_t done = 0;
    while (done < length) {
        ssize_t sent = send(socket_fd, (const char *)data + done, length - done, 0);
        if (sent <= 0) return -1;
        done += (size_t)sent;
    }
    return 0;
}
static int request_locked(uint32_t type, const unsigned char *payload,
                          size_t payload_len, const void *data, size_t length)
{
    unsigned char head[6];
    uint16_t packet_len = htons((uint16_t)(payload_len + 6));
    if (fake.client < 0) return -1;
    put32(head, type);
    memcpy(head + 4, &packet_len, 2);
    if (send_exact(fake.client, head, sizeof(head)) ||
        (payload_len && send_exact(fake.client, payload, payload_len)) ||
        (length && send_exact(fake.client, data, length))) return -1;
    return 0;
}
static int reply_locked(unsigned char *buffer, size_t length)
{
    return fake.client < 0 ? -1 : recv_exact(fake.client, buffer, length);
}
static int fake_open(const char *name, uint32_t flags)
{
    unsigned char payload[260] = {0}, reply[10];
    int result = -1;
    put32(payload, flags);
    snprintf((char *)payload + 4, 256, "%s", name);
    pthread_mutex_lock(&fake.lock);
    if (!request_locked(REQ_OPEN, payload, sizeof(payload), NULL, 0) &&
        !reply_locked(reply, sizeof(reply))) result = (int32_t)get32(reply + 6);
    pthread_mutex_unlock(&fake.lock);
    return result;
}
static void fake_close(int fd)
{
    unsigned char payload[4];
    put32(payload, (uint32_t)fd);
    pthread_mutex_lock(&fake.lock);
    if (!request_locked(REQ_CLOSE, payload, sizeof(payload), NULL, 0)) {
        unsigned char reply[10];
        reply_locked(reply, sizeof(reply));
    }
    pthread_mutex_unlock(&fake.lock);
}
static int fake_read(int fd, unsigned char *buffer, int max_size)
{
    unsigned char payload[8], reply[14];
    int count = -1;
    put32(payload, (uint32_t)fd);
    put32(payload + 4, (uint32_t)max_size);
    pthread_mutex_lock(&fake.lock);
    if (!request_locked(REQ_READ, payload, sizeof(payload), NULL, 0) &&
        !reply_locked(reply, sizeof(reply))) {
        count = (int32_t)get32(reply + 10);
        if (count < 0 || count > max_size ||
            (count && reply_locked(buffer, (size_t)count))) count = -1;
    }
    pthread_mutex_unlock(&fake.lock);
    return count;
}
static int fake_write(int fd, const unsigned char *data, int length)
{
    unsigned char payload[8], reply[10];
    int result = -1;
    put32(payload, (uint32_t)fd);
    put32(payload + 4, (uint32_t)length);
    pthread_mutex_lock(&fake.lock);
    if (!request_locked(REQ_WRITE, payload, sizeof(payload), data, length) &&
        !reply_locked(reply, sizeof(reply))) result = (int32_t)get32(reply + 6);
    pthread_mutex_unlock(&fake.lock);
    return result;
}
static int by_name(const void *a, const void *b)
{
    return strcmp(a, b);
}
/* "listdir <path>: " and the names in a host: directory, sorted, or none */
static void list_dir(const char *path, char *out, size_t size)
{
    unsigned char payload[260] = {0}, reply[306];
    char names[64][256];
    size_t used, count = 0, i;
    int dir = -1;
    snprintf((char *)payload + 4, 256, "%s", path);
    pthread_mutex_lock(&fake.lock);
    if (!request_locked(REQ_OPENDIR, payload, sizeof(payload), NULL, 0) &&
        !reply_locked(reply, 10)) dir = (int32_t)get32(reply + 6);
    if (dir >= 0) {
        put32(payload, (uint32_t)dir);
        while (count < 64 &&
               !request_locked(REQ_READDIR, payload, 4, NULL, 0) &&
               !reply_locked(reply, sizeof(reply)) &&
               (int32_t)get32(reply + 6) > 0)
            snprintf(names[count++], 256, "%.255s", (char *)reply + 50);
        if (!request_locked(REQ_CLOSEDIR, payload, 4, NULL, 0))
            reply_locked(reply, 10);
    }
    pthread_mutex_unlock(&fake.lock);
    qsort(names, count, sizeof(names[0]), by_name);
    snprintf(out, size, "listdir %s:%s", path, dir < 0 ? " none" : "");
    for (i = 0; i < count; i++) {
        const char *name = names[i];
        used = strlen(out);
        if (used + strlen(name) + 2 > size) break;
        out[used] = ' ';
        strcpy(out + used + 1, name);
    }
}
static unsigned char *load_file(const char *path, int flags, size_t *length)
{
    unsigned char *data = NULL;
    unsigned char chunk[128 * 1024];
    size_t allocated = 0;
    int fd = fake_open(path, flags), n;
    *length = 0;
    if (fd < 0) return NULL;
    while ((n = fake_read(fd, chunk, sizeof(chunk))) > 0) {
        if (*length + (size_t)n + 1 > allocated) {
            size_t target = (*length + (size_t)n + 1) * 2;
            unsigned char *grown = realloc(data, target);
            if (!grown) { free(data); data = NULL; break; }
            data = grown; allocated = target;
        }
        memcpy(data + *length, chunk, (size_t)n);
        *length += (size_t)n;
    }
    fake_close(fd);
    if (n < 0 || !data) { free(data); return NULL; }
    data[*length] = '\0';
    return data;
}
static void console(const void *data, size_t len)
{
    struct sockaddr_in peer;
    pthread_mutex_lock(&fake.lock);
    peer = fake.client_addr;
    pthread_mutex_unlock(&fake.lock);
    peer.sin_port = htons(0x4712);
    sendto(fake.console, data, len, 0, (struct sockaddr *)&peer, sizeof(peer));
}
static void line_out(const char *line)
{
    char text[2048];
    int n = snprintf(text, sizeof(text), "%s\n", line);
    if (n > 0) console(text, (size_t)n < sizeof(text) ? (size_t)n : sizeof(text) - 1);
}
static uint32_t crc32_bytes(const unsigned char *data, size_t length)
{
    uint32_t crc = ~0u;
    size_t i;
    int bit;
    for (i = 0; i < length; i++) {
        crc ^= data[i];
        for (bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (crc & 1 ? 0xedb88320u : 0);
    }
    return ~crc;
}
static void sleep_seconds(double seconds)
{
    struct timespec time;
    if (seconds < 0) return;
    time.tv_sec = (time_t)seconds;
    time.tv_nsec = (long)((seconds - time.tv_sec) * 1e9);
    nanosleep(&time, NULL);
}
/* A program returned to the kernel with this status; running: the script's
 * program itself still runs. */
static void count_return(const char *status, int running, int front_free)
{
    pthread_mutex_lock(&fake.lock);
    fake.returns++;
    fake.last = atoi(status);
    fake.running = running;
    fake.front_free = front_free;
    pthread_mutex_unlock(&fake.lock);
}
static void *run_script(void *context)
{
    char *script = context, *line, *next;
    pthread_mutex_lock(&fake.lock);
    fake.running = 1;
    fake.front_free = 0;
    pthread_mutex_unlock(&fake.lock);
    for (line = script; line && *line; line = next) {
        char *arg;
        next = strchr(line, '\n');
        if (next) *next++ = '\0';
        arg = strchr(line, ' ');
        if (arg) *arg++ = '\0';
        else arg = line + strcspn(line, "\r\n");
        if (!strcmp(line, "print")) line_out(arg);
        else if (!strcmp(line, "raw")) {
            int count = 0;
            char ch = 0;
            if (sscanf(arg, "%d %c", &count, &ch) == 2 && count > 0 &&
                count <= 1600) {
                char bytes[1600];
                memset(bytes, ch, (size_t)count);
                console(bytes, (size_t)count);
            }
        } else if (!strcmp(line, "sleep")) sleep_seconds(strtod(arg, NULL));
        else if (!strcmp(line, "close")) {
            pthread_mutex_lock(&fake.lock);
            if (fake.client >= 0) {
                shutdown(fake.client, SHUT_RDWR);
                close(fake.client);
                fake.client = -1;
            }
            pthread_mutex_unlock(&fake.lock);
            break;
        } else if (!strcmp(line, "returned")) {
            /* the program has returned to the kernel with this status, and
             * the end of its output (the marker) is lost on the way */
            count_return(arg, 0, 0);
            break;
        } else if (!strcmp(line, "counted")) {
            /* the kernel counts a return and is ready, but the end marker is
             * still on its way: the script goes on */
            count_return(arg, 0, 0);
        } else if (!strcmp(line, "childend")) {
            /* a child that was in front returns, the program runs on beside:
             * the front is free (state free), not the run's end */
            count_return(arg, 1, 1);
        } else if (!strcmp(line, "listdir")) {
            char names[1024];
            list_dir(arg, names, sizeof(names));
            line_out(names);
        } else if (!strcmp(line, "readback") || !strcmp(line, "rdwrback")) {
            /* rdwrback: the same, the file opened for reading and writing
             * (PS2 flags 3) */
            int rdwr = !strcmp(line, "rdwrback");
            size_t length = 0;
            unsigned char *data = load_file(arg, rdwr ? 3 : 1, &length);
            if (data) {
                char report[128];
                snprintf(report, sizeof(report), "%s %zu %08x", line,
                         length, crc32_bytes(data, length));
                line_out(report);
                free(data);
            }
        }
        /* A script may end at the last line without a trailing newline. */
    }
    pthread_mutex_lock(&fake.lock);
    fake.running = 0;
    pthread_mutex_unlock(&fake.lock);
    free(script);
    return NULL;
}
static void answer(uint32_t type, unsigned char *reply, size_t length,
                   const struct sockaddr_in *peer)
{
    uint16_t packet_len = htons((uint16_t)length);
    put32(reply, type + 1);
    memcpy(reply + 4, &packet_len, 2);
    sendto(fake.commands, reply, length, 0,
           (const struct sockaddr *)peer, sizeof(*peer));
}
/* mxlink's own commands. Returns 0 for any other. */
static int mxlink_packet(const unsigned char *packet, size_t length,
                         const struct sockaddr_in *peer)
{
    unsigned char reply[346] = {0};
    uint32_t type;
    if (length < 6) return 0;
    type = get32(packet);
    if (type != CMD_STATUS && type != CMD_THREADS) return 0;
    if (!fake.status_version || fake.unavailable_until_ms > now_ms()) return 1;
    if (type == CMD_THREADS) {
        /* two answers, the first naming the next thread to ask from */
        int first = length < 10 || get32(packet + 6) == 0;
        const char *text = first ? "2 threads\nthread 1 wait\n"
                                 : "thread 2 run\n";
        put32(reply + 6, first ? 1 : 0);
        strcpy((char *)reply + 10, text);
        answer(type, reply, 10 + strlen(text) + 1, peer);
        return 1;
    }
    pthread_mutex_lock(&fake.lock);
    put32(reply + 6, (uint32_t)fake.status_version);
    put32(reply + 10, fake.running ? (fake.front_free ? 4 : 2)
                                   : (fake.menu ? 3 : 1));
    put32(reply + 14, (uint32_t)fake.returns);
    put32(reply + 18, (uint32_t)fake.last);
    pthread_mutex_unlock(&fake.lock);
    strcpy((char *)reply + 22, "host:fake.elf");
    /* version 1 ends here, 2 has the model and rom, 3 the link too */
    strcpy((char *)reply + 278, "SCPH-70004");
    strcpy((char *)reply + 294, "0200EC20040614");
    snprintf((char *)reply + 310, 16, "%s", fake.link);
    put32(reply + 326, (uint32_t)fake.kernel);
    snprintf((char *)reply + 330, 16, "%s", fake.mxlink);
    answer(type, reply, fake.status_version == 1 ? 278 :
                        fake.status_version == 2 ? 310 : 346, peer);
    return 1;
}
static void command_packet(unsigned char *packet, size_t length)
{
    uint32_t type;
    if (length < 6) return;
    type = get32(packet);
    if (fake.log) {
        FILE *log = fopen(fake.log, "a");
        if (log) { fprintf(log, "command %08x\n", (unsigned)type); fclose(log); }
    }
    if (type == CMD_RESET && length == 6) {
        if (fake.reset_outage_ms > 0) {
            fake.unavailable_until_ms = now_ms() + fake.reset_outage_ms;
            pthread_mutex_lock(&fake.lock);
            if (fake.client >= 0) {
                shutdown(fake.client, SHUT_RDWR);
                close(fake.client);
                fake.client = -1;
            }
            pthread_mutex_unlock(&fake.lock);
        }
    } else if (type == CMD_DUMPREG && length >= 266) {
        int fd;
        if (fake.unavailable_until_ms > now_ms()) return;
        if (fake.ignore_dumpreg > 0) { fake.ignore_dumpreg--; return; }
        if (fake.max_dumpreg >= 0 &&
            fake.dumpreg_count++ >= fake.max_dumpreg) return;
        fd = fake_open((char *)packet + 10, 0x0202);
        if (fd >= 0) {
            unsigned char zeros[8] = {0};
            fake_write(fd, zeros, sizeof(zeros));
            fake_close(fd);
        }
    } else if (type == CMD_EXECEE && length >= 266) {
        char args[256], *first, *path;
        char output[512] = "fake: args ";
        size_t size = 0;
        unsigned char *script;
        pthread_t worker;
        uint32_t count;
        uint32_t i;
        size_t offset;
        count = get32(packet + 6);
        memcpy(args, packet + 10, sizeof(args));
        args[255] = '\0';
        first = args;
        path = strncmp(first, "host:", 5) == 0 ? first + 5 : first;
        script = load_file(path, 1, &size);
        if (!script) { line_out("fake: could not load script"); return; }
        offset = strnlen(first, sizeof(args)) + 1;
        for (i = 1; i < count && offset < 256; i++) {
            size_t used = strnlen(output, sizeof(output));
            size_t current = strnlen(args + offset, sizeof(args) - offset);
            snprintf(output + used, sizeof(output) - used, "%s%s",
                     i > 1 ? " " : "", args + offset);
            offset += current + 1;
        }
        line_out(output);
        if (!pthread_create(&worker, NULL, run_script, script))
            pthread_detach(worker);
        else free(script);
    }
}
static int bind_port(int type, const char *ip, uint16_t port)
{
    int fd = socket(AF_INET, type, 0), reuse = 1;
    struct sockaddr_in addr = {0};
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1 ||
        bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd); return -1;
    }
    return fd;
}
int main(int argc, char **argv)
{
    const char *ip = NULL;
    int i;
    fake.console = socket(AF_INET, SOCK_DGRAM, 0);
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--bind") && i + 1 < argc) ip = argv[++i];
        else if (!strcmp(argv[i], "--ignore-dumpreg") && i + 1 < argc)
            fake.ignore_dumpreg = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--max-dumpreg") && i + 1 < argc)
            fake.max_dumpreg = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--reset-outage-ms") && i + 1 < argc)
            fake.reset_outage_ms = atoi(argv[++i]);
        /* a ps2link without the status command, mxlinks with an older one */
        else if (!strcmp(argv[i], "--no-status")) fake.status_version = 0;
        else if (!strcmp(argv[i], "--status-v1")) fake.status_version = 1;
        else if (!strcmp(argv[i], "--status-v2")) fake.status_version = 2;
        else if (!strcmp(argv[i], "--menu")) fake.menu = 1;
        else if (!strcmp(argv[i], "--link") && i + 1 < argc)
            fake.link = argv[++i];
        else if (!strcmp(argv[i], "--kernel") && i + 1 < argc)
            fake.kernel = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--mxlink") && i + 1 < argc)
            fake.mxlink = argv[++i];
        else if (!strcmp(argv[i], "--log") && i + 1 < argc)
            fake.log = argv[++i];
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); return 2; }
    }
    if (!ip) { fprintf(stderr, "Usage: fake_ps2link --bind IPV4 [--ignore-dumpreg N] [--max-dumpreg N] [--reset-outage-ms N]\n"
                               "       [--no-status | --status-v1 | --status-v2] [--menu] [--link NAME] [--kernel N] [--mxlink VERSION] [--log FILE]\n"); return 2; }
    fake.listener = bind_port(SOCK_STREAM, ip, 0x4711);
    fake.commands = bind_port(SOCK_DGRAM, ip, 0x4712);
    if (fake.listener < 0 || fake.commands < 0 || listen(fake.listener, 5) < 0) {
        perror("fake_ps2link bind/listen"); return 1;
    }
    for (;;) {
        fd_set set;
        int ready, maxfd = fake.listener > fake.commands ? fake.listener : fake.commands;
        FD_ZERO(&set); FD_SET(fake.listener, &set); FD_SET(fake.commands, &set);
        ready = select(maxfd + 1, &set, NULL, NULL, NULL);
        if (ready <= 0) continue;
        if (FD_ISSET(fake.listener, &set)) {
            struct sockaddr_in peer;
            socklen_t len = sizeof(peer);
            int client = accept(fake.listener, (struct sockaddr *)&peer, &len);
            if (client < 0) continue;
            pthread_mutex_lock(&fake.lock);
            if (fake.client >= 0) close(fake.client);
            fake.client = client;
            fake.client_addr = peer;
            pthread_mutex_unlock(&fake.lock);
            { int one = 1;
              setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)); }
        } else if (FD_ISSET(fake.commands, &set)) {
            unsigned char packet[2048];
            struct sockaddr_in peer;
            socklen_t len = sizeof(peer);
            ssize_t n = recvfrom(fake.commands, packet, sizeof(packet), 0,
                                 (struct sockaddr *)&peer, &len);
            if (n > 0 && !mxlink_packet(packet, (size_t)n, &peer) &&
                fake.client >= 0) command_packet(packet, (size_t)n);
        }
    }
}
