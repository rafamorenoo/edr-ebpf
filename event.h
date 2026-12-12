#define ARGS_LEN 256

#define EV_EXEC 1
#define EV_CONNECT 2

struct event {
    unsigned int type, truncated;
    unsigned short family, dport;
    unsigned char daddr[16];
    unsigned int pid, ppid, uid, args_len;
    char comm[16];
    char pcomm[16];
    char file[128];
    char args[ARGS_LEN];
};
