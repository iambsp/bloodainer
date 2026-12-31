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
rootfs:
    .asciz "/rootfs"
slash:
    .asciz "/"
