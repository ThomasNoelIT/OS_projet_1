// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

SEC("uprobe/read_guesses")
int anticheat(struct pt_regs *ctx)
{
    int guesses = 0;

    bpf_probe_read_user(&guesses, sizeof(guesses), (void *)PT_REGS_PARM1(ctx));

    if (guesses != 6) {
        bpf_printk("Cheating detected: guesses value is %d. Terminating the process.\n", guesses);

        // Envoie un signal SIGKILL (valeur numérique 9) au processus courant
        bpf_send_signal(9);
    }

    return 0;
}


