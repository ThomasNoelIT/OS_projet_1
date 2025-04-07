#include "vmlinux.h"                 // Kernel type definitions generated from BTF
#include <bpf/bpf_helpers.h>        // BPF helper functions
#include <bpf/bpf_tracing.h>        // BPF tracing functionality

// Specify dual license to satisfy kernel verifier
char LICENSE[] SEC("license") = "Dual BSD/GPL";

// uretprobe: Attach to the return of the read_guesses() function
// in the hangman binary located at hangman/hangman
SEC("uretprobe/hangman/hangman:read_guesses")
int anticheat_probe(struct pt_regs *ctx) {
    // Get the return value of read_guesses (i.e., number of allowed guesses)
    int guesses = PT_REGS_RC(ctx);

    // Check if the number of guesses is not equal to 6
    if (guesses != 6) {
        // Log a message indicating potential cheating
        bpf_printk("Cheating detected: guesses value is %d. Terminating the process.\n", guesses);

        // Send SIGKILL (signal 9) to terminate the current process
        bpf_send_signal(9);
    }

    // Return 0 to indicate successful execution of the probe
    return 0;
}

/*sudo ecli src/package.json*/
