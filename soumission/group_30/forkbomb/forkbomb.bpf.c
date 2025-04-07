#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// Specify dual license to satisfy kernel verifier
char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Configuration values, set by user space at load time
const volatile int ancestor_separations = 3;     // How many generations up the ancestry to compare (default: 3)
const volatile int time_separation_ns = 1000000000;       // Max allowed time difference in nanoseconds (default: 1 second)

// Structure to store process information
struct process_info {
    pid_t ppid;              // Parent PID
    __u64 timestamp;         // Timestamp of process creation (in nanoseconds)
    char comm[16];           // Command name (process name)
};

// eBPF hash map to store process information by PID
struct {
    __uint(type, BPF_MAP_TYPE_HASH);           // Hash map type
    __uint(max_entries, 4096);                 // Maximum number of tracked processes
    __type(key, pid_t);                        // Key type: PID
    __type(value, struct process_info);        // Value type: process_info struct
} process_map SEC(".maps");

// Helper function to get current process's parent PID (TGID)
static __always_inline pid_t get_ppid() {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();          // Get current task struct
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);                    // Read parent task
    return BPF_CORE_READ(parent, tgid);                                               // Return parent's TGID (PID)
}

// Helper function to record the current process's info in the process_map
static __always_inline void register_process_info(pid_t pid, pid_t ppid) {
    struct process_info info = {};
    info.ppid = ppid;
    info.timestamp = bpf_ktime_get_ns();                      // Record current time
    bpf_get_current_comm(&info.comm, sizeof(info.comm));      // Get process name
    bpf_map_update_elem(&process_map, &pid, &info, BPF_ANY);  // Store info in map
}

// Check whether a process is part of a fork bomb
static __always_inline int is_forkbomb(pid_t pid, struct process_info *current_info) {
    struct process_info *ancestor_info = NULL;
    pid_t ancestor_pid = current_info->ppid;
    int level = 1;

    // Traverse up the ancestor tree up to a configured number of steps
    while (level <= ancestor_separations) {
        ancestor_info = bpf_map_lookup_elem(&process_map, &ancestor_pid);
        if (!ancestor_info) {
            return 0; // If any ancestor info is missing, abort check
        }

        if (level == ancestor_separations) {
            // Check if the ancestor has the same process name
            if (__builtin_memcmp(current_info->comm, ancestor_info->comm, sizeof(current_info->comm)) != 0) {
                return 0; // Command names do not match
            }

            // Check if process was created too soon after the ancestor
            __u64 time_diff = current_info->timestamp - ancestor_info->timestamp;
            if (time_diff > time_separation_ns) {
                return 0; // Too much time passed; not suspicious
            }

            // All conditions met: suspect a fork bomb
            return 1;
        }

        // Move to next ancestor
        ancestor_pid = ancestor_info->ppid;
        level++;
    }

    return 0; // Default: not a fork bomb
}

// Main logic for handling a clone event (separated for clarity)
static __always_inline void handle_clone_event() {
    // Get current process PID and parent PID
    pid_t pid = bpf_get_current_pid_tgid() >> 32;
    pid_t ppid = get_ppid();

    // Record the current process's information
    register_process_info(pid, ppid);

    // Look up the recorded info for current process
    struct process_info *info = bpf_map_lookup_elem(&process_map, &pid);
    if (!info) {
        return; // Info not found, skip
    }

    // Check for fork bomb behavior
    if (is_forkbomb(pid, info)) {
        bpf_printk("[anti-forkbomb] Detected fork bomb: PID %d (%s)\n", pid, info->comm);
        bpf_send_signal(9); // Kill the process with SIGKILL
    }
}

// Attach to the syscall clone (fork) entry point
SEC("tracepoint/syscalls/sys_enter_clone")
int antifb(struct trace_event_raw_syscalls_sys_enter *ctx) {
    handle_clone_event();  // Delegate logic to helper
    return 0;              // Always return 0 from BPF tracepoints
}
