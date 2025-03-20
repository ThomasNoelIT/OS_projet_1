// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/uio.h>
#include <uapi/linux/ptrace.h>

SEC("prog")
int bpf_prog(struct __sk_buff *skb) {
    char buf[10];  // Buffer pour stocker la valeur lue
    int fd = bpf_open_file("guesses", O_RDONLY, 0);  // Ouvre le fichier guesses
    int len = bpf_read(fd, buf, sizeof(buf));  // Lit le fichier guesses

    if (len < 0) {
        return 0;  // Erreur de lecture
    }

    // Convertir la chaîne en entier
    int guesses = 0;
    if (kstrtoint(buf, 10, &guesses)) {
        return 0;  // Si la conversion échoue, retourner
    }

    // Vérifie si la valeur des tentatives est différente de 6
    if (guesses != 6) {
        bpf_task_kill(current);  // Tuer le processus actuel
    }

    return 0;
}

char _license[] SEC("license") = "GPL";

