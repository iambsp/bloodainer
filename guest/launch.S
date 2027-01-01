// Linux arm64 launcher. PID and other namespaces are already established by unshare.
.text
.global _start
_start:
    ldr x20, [sp]
    cmp x20, #2
    b.lo failed
    add x21, sp, #16                 // remove the launcher from argv
    ldr x22, [x21]
    add x23, x21, x20, lsl #3        // envp follows original argv terminator

    adr x0, rootfs
    mov x8, #51                     // chroot
    svc #0
    cbnz x0, failed
    adr x0, slash
    mov x8, #49                     // chdir
    svc #0
    cbnz x0, failed

    mov x0, #0
    mov x1, #0
    mov x8, #159                    // setgroups(0, NULL)
    svc #0
    cbnz x0, failed

    mov x0, #65534
    mov x1, x0
    mov x2, x0
    mov x8, #149                    // setresgid
    svc #0
    cbnz x0, failed

    mov x0, #65534
    mov x1, x0
    mov x2, x0
    mov x8, #147                    // setresuid
    svc #0
    cbnz x0, failed

    mov x0, #38                     // PR_SET_NO_NEW_PRIVS
    mov x1, #1
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #167                    // prctl
    svc #0
    cbnz x0, failed

    // Install minimal BPF seccomp filter (SECCOMP_MODE_FILTER).
    sub sp, sp, #16
    mov x9, #15                     // filter instruction count
    strh w9, [sp, #0]
    adr x9, bpf_filter
    str x9, [sp, #8]
    mov x0, #22                     // PR_SET_SECCOMP
    mov x1, #2                      // SECCOMP_MODE_FILTER
    mov x2, sp
    mov x3, #0
    mov x4, #0
    mov x8, #167                    // prctl
    svc #0
    add sp, sp, #16
    cbnz x0, failed

    mov x0, x22
    mov x1, x21
    mov x2, x23
    mov x8, #221                    // execve
    svc #0
    cmn x0, #2                     // ENOENT
    mov x0, #126
    cinc x0, x0, eq
    b finish
failed:
    mov x0, #125
finish:
    mov x8, #93                     // exit
    svc #0
.balign 8
bpf_filter:
    // BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr) = 0
    .hword 0x20; .byte 0, 0; .word 0
    // Jump to deny (at index 14) if nr matches blocked syscall; else fall through
    .hword 0x15; .byte 12, 0; .word 425   // io_uring_setup
    .hword 0x15; .byte 11, 0; .word 426   // io_uring_enter
    .hword 0x15; .byte 10, 0; .word 427   // io_uring_register
    .hword 0x15; .byte 9,  0; .word 104   // kexec_load
    .hword 0x15; .byte 8,  0; .word 105   // init_module
    .hword 0x15; .byte 7,  0; .word 106   // delete_module
    .hword 0x15; .byte 6,  0; .word 273   // finit_module
    .hword 0x15; .byte 5,  0; .word 280   // bpf
    .hword 0x15; .byte 4,  0; .word 117   // ptrace
    .hword 0x15; .byte 3,  0; .word 241   // perf_event_open
    .hword 0x15; .byte 2,  0; .word 282   // userfaultfd
    .hword 0x15; .byte 1,  0; .word 142   // reboot
    .hword 0x06; .byte 0, 0; .word 0x7fff0000 // SECCOMP_RET_ALLOW
    .hword 0x06; .byte 0, 0; .word 0x00050001 // SECCOMP_RET_ERRNO | EPERM
rootfs:
    .asciz "/rootfs"
slash:
    .asciz "/"
