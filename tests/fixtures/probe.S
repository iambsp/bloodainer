// Linux arm64 syscall-only workload. All references stay within .text.
.text
.global _start
_start:
    ldr x0, [sp]
    cmp x0, #2
    b.ne bad
    ldr x1, [sp, #16]
    mov w19, #0
    ldrb w2, [x1]
    cbz w2, bad
parse:
    sub w2, w2, #48
    cmp w2, #9
    b.hi bad
    mov w3, #10
    madd w19, w19, w3, w2
    cmp w19, #255
    b.hi bad
    ldrb w2, [x1, #1]!
    cbnz w2, parse

    mov x0, #-100
    adr x1, marker
    mov x2, #0
    mov x3, #0
    mov x8, #56
    svc #0
    tbnz x0, #63, bad
    mov x20, x0
    sub sp, sp, #1024
read_marker:
    mov x0, x20
    mov x1, sp
    mov x2, #1024
    mov x8, #63
    svc #0
    tbnz x0, #63, bad
    cbz x0, stderr_message
    mov x2, x0
    mov x0, #1
    mov x8, #64
    svc #0
    cmp x0, x2
    b.ne bad
    b read_marker
stderr_message:
    mov x0, #2
    adr x1, message
    mov x2, #message_end-message
    mov x8, #64
    svc #0
    cmp x0, x2
    b.ne bad
    mov w0, w19
    b finish
bad:
    mov x0, #125
finish:
    mov x8, #93
    svc #0
marker:
    .asciz "/marker"
message:
    .ascii "guest probe stderr\n"
message_end:
