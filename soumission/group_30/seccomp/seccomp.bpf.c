#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

SEC("lsm/file_open")
int BPF_PROG(security_file_open, struct file *file){
  char comm[16];

  // Retrieve current process command name and store in comm array
  bpf_get_current_comm(&comm, sizeof(comm));

  // Check if the command name matches "malicious"
  if (bpf_strncmp(comm, sizeof(comm), "malicious") == 0){
    return -1; // Deny access if the process name is "malicious"
  }

  return 0;
}
