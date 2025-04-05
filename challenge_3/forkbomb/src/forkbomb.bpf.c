
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile int ancestor_separations;
const volatile int time_separation_ns ; // 1 second

struct process_info {
    pid_t ppid;
    __u64 timestamp;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, pid_t);
    __type(value, struct process_info);
} process_map SEC(".maps");


static __always_inline pid_t get_ppid() {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    return BPF_CORE_READ(parent, tgid);
}

static __always_inline void register_process_info(pid_t pid, pid_t ppid) {
    struct process_info info = {};
    info.ppid = ppid;
    info.timestamp = bpf_ktime_get_ns();
    bpf_get_current_comm(&info.comm, sizeof(info.comm));
    bpf_map_update_elem(&process_map, &pid, &info, BPF_ANY);
}

static __always_inline int is_forkbomb(pid_t pid, struct process_info *current_info) {
    struct process_info *ancestor_info = NULL;
    pid_t ancestor_pid = current_info->ppid;
    int level = 1;

    while (level <= ancestor_separations) {
        ancestor_info = bpf_map_lookup_elem(&process_map, &ancestor_pid);
        if (!ancestor_info) {
            return 0; // Ancestor not found
        }

        if (level == ancestor_separations) {
            // Check name
            if (__builtin_memcmp(current_info->comm, ancestor_info->comm, sizeof(current_info->comm)) != 0) {
                return 0; // Names don't match
            }

            // Check timing
            __u64 time_diff = current_info->timestamp - ancestor_info->timestamp;
            if (time_diff > time_separation_ns) {
                return 0; // Too much delay
            }

            // Fork bomb detected!
            return 1;
        }

        ancestor_pid = ancestor_info->ppid;
        level++;
    }

    return 0;
}


SEC("tracepoint/syscalls/sys_enter_clone")
int antifb(struct trace_event_raw_syscalls_sys_enter *ctx) {

    pid_t pid = bpf_get_current_pid_tgid() >> 32;
    pid_t ppid = get_ppid();

    register_process_info(pid, ppid);

    struct process_info *info = bpf_map_lookup_elem(&process_map, &pid);
    if (!info) {
        return 0;
    }

    if (is_forkbomb(pid, info)) {
        bpf_printk("[anti-forkbomb] Detected fork bomb: PID %d (%s)\n", pid, info->comm);
        bpf_send_signal(9);
    }

    return 0;
}

