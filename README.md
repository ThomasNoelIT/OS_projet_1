# Challenge Collection

This repository contains a collection of challenges. 
Each challenge focuses on different aspects of system programming, algorithms, and performance tuning. 
Below is a brief description of each challenge.

---

## Table of Contents

1. [Challenge 1: anticheat](#challenge-1-anticheat)
2. [Challenge 2: seccomp](#challenge-2-seccomp)
3. [Challenge 3: forkbomb](#challenge-3-forkbomb)
4. [Challenge 4: page_faults](#challenge-4-page_faults)
5. [Challenge 5: keylogger](#challenge-5-keylogger)

---

## Challenge 1: anticheat

### Description
This challenge aims to detect cheating attempts in a hangman game using eBPF.  
The program attaches a `uretprobe` to the `read_guesses()` function in the `hangman` binary to verify that the number of allowed guesses is exactly 6.  
If the return value is different, it is considered cheating and the process is immediately terminated using `SIGKILL`.

### Setup Instructions
- Make sure your Linux kernel supports eBPF with BTF enabled.
- Required dependencies: `clang`, `llvm`, `libbpf`, `make`, `bpftool`, and `ecli`.
- To compile the program, run:
  make

### How to Run
- To run the eBPF program using ecli, use the following command:
sudo ecli src/package.json

---

## Challenge 2: seccomp

### Description
This challenge demonstrates the use of an eBPF Linux Security Module (LSM) hook to enforce access control based on the process name.  
The eBPF program hooks into the `file_open` operation and checks if the calling process is named `"malicious"`.  
If it is, the open operation is denied.

### Setup Instructions
- Make sure your system supports eBPF LSM and BTF is enabled in the kernel.
- Required dependencies: `clang`, `llvm`, `libbpf`, `make`, `bpftool`, and `ecli`.
- To compile the program, run:
  make

### How to Run
- To run the eBPF program using ecli, use the following command:
sudo ecli src/package.json

---

## Challenge 3: forkbomb

### Description
This challenge uses eBPF to detect fork bombs in the system.  
The eBPF program tracks process creation events by hooking into the `clone` syscall. It checks if a new process is created too soon after its parent process and whether the command name of the parent process matches the child process.  
If these conditions are met for multiple generations of processes, it is considered a fork bomb and the process is killed with `SIGKILL`.

### Setup Instructions
- Make sure your system supports eBPF tracepoints and has BTF enabled.
- Required dependencies: `clang`, `llvm`, `libbpf`, `make`, `bpftool`, and `ecli`.
- To compile the program, run:
  make

### How to Run
- To run the eBPF program using ecli, use the following command:
sudo ecli src/package.json --ancestor_separations 2 --time_separation_ns 1000000000

---

## Challenge 4: page_faults

### Description
This challenge tracks page faults for each process using eBPF.  
The eBPF program attaches to the `handle_mm_fault` kernel function to monitor page faults.  
When a process reaches a specified number of page faults (configured by `log_step`), the program sends the process information to user space.  
The program also tracks the process name and the number of page faults for each process.

### Setup Instructions
- Ensure your system supports eBPF kernel probes and BTF is enabled in the kernel.
- Required dependencies: `clang`, `llvm`, `libbpf`, `make`, `bpftool`, and `ecli`.
- To compile the program, run:
  make

### How to Run
- To run the eBPF program using ecli, use the following command:
sudo ecli src/package.json --log_step 70

---

## Challenge 5: keylogger

### Description
This challenge creates an eBPF-based keylogger that monitors keypress events.  
The eBPF program is attached to the `input_handle_event` kernel function and tracks keypresses for each process.  
It uses a circular buffer to store the typed characters, handles special keys like `Backspace` and `Enter`, and sends the contents of the buffer to user space.  
It also tracks the state of the `Caps Lock` and `Shift` keys for each process to ensure correct case translation.

### Important Note
This keylogger currently only works with the **QWERTY** keyboard layout.  
It may not function correctly with other layouts (such as AZERTY or Dvorak) due to hardcoded key mappings based on the QWERTY layout.

### Setup Instructions
- Ensure your system supports eBPF kernel probes and BTF is enabled in the kernel.
- Required dependencies: `clang`, `llvm`, `libbpf`, `make`, `bpftool`, and `ecli`.
- To compile the program, run:
  make

### How to Run
- To run the eBPF program using ecli, use the following command:
sudo ecli src/package.json 2> /dev/null
