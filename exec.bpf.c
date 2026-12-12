#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "event.h"

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

__u64 lost = 0;

SEC("tp/sched/sched_process_exec")
int on_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __sync_fetch_and_add(&lost, 1);
        return 0;
    }
    e->type = EV_EXEC;
    e->truncated = 0;
    struct task_struct *t = (void *)bpf_get_current_task();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = BPF_CORE_READ(t, real_parent, tgid);
    e->uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    BPF_CORE_READ_STR_INTO(&e->pcomm, t, real_parent, comm);
    bpf_probe_read_kernel_str(e->file, sizeof(e->file),
                              (void *)ctx + (ctx->__data_loc_filename & 0xFFFF));

    unsigned long start = BPF_CORE_READ(t, mm, arg_start);
    unsigned long end = BPF_CORE_READ(t, mm, arg_end);
    __u32 len = end - start;
    if (len > ARGS_LEN) {
        len = ARGS_LEN;
        e->truncated = 1;
    }
    if (bpf_probe_read_user(e->args, len, (void *)start))
        len = 0;
    e->args_len = len;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/sock/inet_sock_set_state")
int on_connect(struct trace_event_raw_inet_sock_set_state *ctx)
{
    /* CLOSE -> SYN_SENT: conexion TCP saliente, aun en el contexto del proceso */
    if (ctx->protocol != 6 || ctx->newstate != TCP_SYN_SENT)
        return 0;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __sync_fetch_and_add(&lost, 1);
        return 0;
    }
    struct task_struct *t = (void *)bpf_get_current_task();
    e->type = EV_CONNECT;
    e->truncated = 0;
    e->args_len = 0;
    e->file[0] = 0;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = BPF_CORE_READ(t, real_parent, tgid);
    e->uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    BPF_CORE_READ_STR_INTO(&e->pcomm, t, real_parent, comm);

    e->family = ctx->family;
    e->dport = ctx->dport;
    __builtin_memset(e->daddr, 0, sizeof(e->daddr));
    if (ctx->family == 2) /* AF_INET */
        bpf_probe_read_kernel(e->daddr, 4, ctx->daddr);
    else
        bpf_probe_read_kernel(e->daddr, 16, ctx->daddr_v6);

    bpf_ringbuf_submit(e, 0);
    return 0;
}
