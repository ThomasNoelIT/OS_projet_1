#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Définition des arguments de la ligne de commande pour la configuration
static __u32 ancestor_separations = 3;  // Par défaut, 3 générations
static __u64 time_separation_ns = 1000000000;  // Par défaut, 1 seconde

// Map pour stocker les informations des processus ancêtres
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, pid_t);
    __type(value, struct process_info);
} ancestor_map SEC(".maps");

// Structure pour stocker les informations relatives à un processus ancêtre
struct process_info {
    pid_t pid;
    __u64 timestamp;  // Timestamp du processus ancêtre
    char comm[16];    // Nom du processus
};

// Fonction pour comparer manuellement deux chaînes de caractères
int str_cmp(const char *str1, const char *str2, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (str1[i] != str2[i]) {
            return 1;  // Différence trouvée
        }
        if (str1[i] == '\0') {
            break;  // Fin de chaîne atteinte
        }
    }
    return 0;  // Identique
}

// La fonction eBPF qui va intercepter la syscall clone
SEC("uretprobe/forkbomb/forkbomb:clone")
int antifb_probe(struct pt_regs *ctx) {
    pid_t pid = bpf_get_current_pid_tgid();  // PID du processus actuel
    pid_t ppid = 0;  // Initialisation de ppid
    struct process_info *parent_info;
    struct process_info current_info = {};
    __u64 timestamp = bpf_ktime_get_ns();  // Heure actuelle du système

    // Récupérer l'objet de tâche du processus actuel
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    
    // Récupérer le PID du parent (ppid)
    if (task) {
        ppid = BPF_CORE_READ(task, real_parent, pid);
    }

    // Chercher les informations sur le parent dans la map
    parent_info = bpf_map_lookup_elem(&ancestor_map, &ppid);
    if (!parent_info) {
        return 0;  // Si aucun ancêtre trouvé, on ignore ce processus
    }

    // Récupérer le nom du processus actuel (le processus qui appelle clone)
    bpf_get_current_comm(&current_info.comm, sizeof(current_info.comm));
    current_info.pid = pid;
    current_info.timestamp = timestamp;

    // Vérifier si le processus actuel a le même nom que l'ancêtre et respecter les critères de temps
    if (str_cmp(current_info.comm, parent_info->comm, sizeof(current_info.comm)) == 0 &&
        timestamp - parent_info->timestamp < time_separation_ns) {

        // Vérifier si le nombre de générations (séparation) entre le processus et son ancêtre est respecté
        int generation_separation = 1;  // On commence à 1, car le parent est à 1 génération de distance
        pid_t grandparent_pid = parent_info->pid;

        while (1) {
            parent_info = bpf_map_lookup_elem(&ancestor_map, &grandparent_pid);
            if (!parent_info) break;  // Si on ne trouve plus d'ancêtre, on arrête

            generation_separation++;
            grandparent_pid = parent_info->pid;
        }

        if (generation_separation == ancestor_separations) {
            // Si les critères de séparation sont respectés, tuer le processus
            bpf_trace_printk("Fork bomb detected! Killing process %d at depth %d\n", pid, generation_separation);
            bpf_send_signal(9);
            return 0;
        }
    }

    // Ajouter ou mettre à jour l'entrée du parent dans la map
    bpf_map_update_elem(&ancestor_map, &pid, &current_info, BPF_ANY);

    return 0;
}


