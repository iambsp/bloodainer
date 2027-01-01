// Disposable Linux ARM64 port-publishing probe.
// Listen on 8080, send the unique argv marker, then wait for the client.
.text
.global _start
_start:
    ldr x0, [sp]
    cmp x0, #2
    b.ne fail
    ldr x20, [sp, #16]
    mov x21, #0
marker_length:
    ldrb w0, [x20, x21]
    cbz w0, open_socket
    add x21, x21, #1
    cmp x21, #256
    b.lo marker_length
    b fail
open_socket:
    mov x0, #2
    mov x1, #1
    mov x2, #0
    mov x8, #198   // socket(AF_INET, SOCK_STREAM, 0)
    svc #0
    tbnz x0, #63, fail
    mov x19, x0

    adr x1, address
    mov x2, #16
    mov x8, #200   // bind
    svc #0
    cbnz x0, fail

    mov x0, x19
    mov x1, #1
    mov x8, #201   // listen
    svc #0
    cbnz x0, fail

    mov x0, x19
    mov x1, #0
    mov x2, #0
    mov x8, #202   // accept
    svc #0
    tbnz x0, #63, fail
    mov x22, x0
    mov x1, x20
    mov x2, x21
    mov x8, #64    // write
    svc #0
    cmp x0, x21
    b.ne fail

    mov x0, x22
    sub sp, sp, #16
    mov x1, sp
    mov x2, #1
    mov x8, #63    // read
    svc #0
    cmp x0, #1
    b.ne fail
    ldrb w0, [sp]
    cmp w0, #0x21
    b.ne fail
    mov x0, #0
    b finish

fail:
    mov x0, #41
finish:
    mov x8, #93
    svc #0

address:
    .byte 2, 0, 0x1f, 0x90
    .zero 12
