// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

SEC("lsm/file_open")
int BPF_PROG(security_file_open, struct file *file)
{
  char comm[16];
  bpf_get_current_comm(&comm, sizeof(comm));

  if(bpf_strncmp(comm, sizeof(comm), "malicious") == 0)
  {
    return -1;
  }
  return 0;
}
