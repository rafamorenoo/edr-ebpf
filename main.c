#include <signal.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include "event.h"
#include "exec.skel.h"

static volatile sig_atomic_t stop;
static void on_signal(int s) { (void)s; stop = 1; }

static int handle(void *ctx, void *data, size_t size)
{
    const struct event *e = data;
    (void)ctx; (void)size;
    if (e->type == EV_CONNECT) {
        char ip[INET6_ADDRSTRLEN] = "?";
        inet_ntop(e->family, e->daddr, ip, sizeof(ip));
        printf("CONNECT pid=%u ppid=%u uid=%u comm=%s destino=%s puerto=%u\n",
               e->pid, e->ppid, e->uid, e->comm, ip, e->dport);
        fflush(stdout);
        return 0;
    }
    printf("EXEC pid=%u ppid=%u uid=%u comm=%s file=%s args=",
           e->pid, e->ppid, e->uid, e->comm, e->file);
    for (unsigned int i = 0; i < e->args_len && i < ARGS_LEN; i++) {
        unsigned char c = e->args[i];
        /* los argumentos vienen separados por \0; se filtran caracteres de control */
        putchar(c == 0 ? ' ' : (c < 32 || c == 127) ? '?' : c);
    }
    if (e->truncated) printf(" [TRUNCADO]");
    putchar('\n');
    fflush(stdout);
    return 0;
}

int main(void)
{
    struct exec_bpf *skel = exec_bpf__open_and_load();
    if (!skel) return 1;
    struct ring_buffer *rb = NULL;
    if (exec_bpf__attach(skel)) goto out;
    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle, NULL, NULL);
    if (!rb) goto out;
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    while (!stop) {
        int err = ring_buffer__poll(rb, 100);
        if (err < 0 && !stop) break;
    }
    fprintf(stderr, "eventos perdidos: %llu\n", (unsigned long long)skel->bss->lost);
out:
    ring_buffer__free(rb);
    exec_bpf__destroy(skel);
    return 0;
}
