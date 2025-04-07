// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "page_fault.h"

// Required license declaration for eBPF programs (Dual BSD/GPL)
char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Number of page faults after which we log process information
const volatile int log_step = 50;

// Hash map to track the number of page faults per process
// Key: PID (process ID)
// Value: process_info structure containing PID, command name, and page fault count
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, pid_t);
  __type(value, struct process_info);
} page_fault_tracking_map SEC(".maps");

// Perf event array to send data to user space
struct {
  __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
  __uint(key_size, sizeof(u32));
  __uint(value_size, sizeof(u32));
} events SEC(".maps");

// Kernel probe attached to handle_mm_fault (triggered on page faults)
SEC("kprobe/handle_mm_fault")
int track_page_fault(struct pt_regs *ctx)
{
  // Get current process PID (upper 32 bits of bpf_get_current_pid_tgid)
  pid_t pid = bpf_get_current_pid_tgid() >> 32; 
  struct process_info *process_info;

  // Look up existing entry for this process
  process_info = bpf_map_lookup_elem(&page_fault_tracking_map, &pid);
  if (!process_info)
  {
    // First time this process is seen — initialize tracking entry
    struct process_info n_process = {0};
    n_process.pid = pid;
    n_process.nb_page_fault = 1;
    bpf_get_current_comm(&n_process.comm, sizeof(n_process.comm)); // Get process name
    bpf_map_update_elem(&page_fault_tracking_map, &pid, &n_process, BPF_ANY);
  }
  else 
  {
    // Increment page fault count for this process
    process_info->nb_page_fault++;

    // If the count reaches a multiple of log_step, send event to user space
    if (process_info->nb_page_fault % log_step == 0)
    {       
      bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, process_info, sizeof(*process_info));
    }
  }

  return 0;
};
