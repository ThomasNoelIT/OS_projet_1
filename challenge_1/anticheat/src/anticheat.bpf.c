// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

SEC("uprobe/r/home/student/projet_1/challenge_1/anticheat/hangman/hangman:read_guesses")
int anticheat_probe(struct pt_regs *ctx)
{
    bpf_printk("Anticheat probe triggered!\n");

    int guesses = 0;
    bpf_probe_read_user(&guesses, sizeof(guesses), (void *)PT_REGS_PARM1(ctx));

    bpf_printk("Read guesses: %d\n", guesses);

    if (guesses != 6) {
        bpf_printk("Cheating detected: guesses value is %d. Terminating the process.\n", guesses);
        bpf_send_signal(9);
    }

    return 0;
}


