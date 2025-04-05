#ifndef KEYLOGGER_H
#define KEYLOGGER_H

#define MAX_MSG_SIZE 32

#include <linux/types.h>

// Structure d'événement log envoyé à l'espace utilisateur
struct log_event {
    __u32 pid;                    // PID du processus ayant généré l'entrée
    char msg[MAX_MSG_SIZE];      // Message (caractères tapés)
};

#endif // __KEYLOGGER_H__