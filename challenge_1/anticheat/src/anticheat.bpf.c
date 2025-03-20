// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <linux/sched.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

SEC("tracepoint/syscalls/sys_enter_execve")
int anticheat(struct trace_event_raw_sys_enter *ctx)
{
    int guesses = 0;


    char *argv0 = (char *)PT_REGS_PARM1(ctx);  // Nom du programme exécuté (hangman)


    if (guesses != 6) {
        bpf_printk("Cheating detected: guesses value is %d. Terminating the process.\n", guesses);
        bpf_task_kill(ctx->pid);  // Utiliser le PID pour tuer le processus
    }

    return 0;
}





