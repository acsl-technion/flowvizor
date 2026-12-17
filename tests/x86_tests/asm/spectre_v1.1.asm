.intel_syntax noprefix
.test_case_enter:
.section .data.main
.macro.measurement_start: nop qword ptr [rax + 0xff]
lfence

# reduce the entropy of rax

# delay the cond. jump
and rax, 0xffff
and rdx, 0x001f
mov rcx, 0

lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]
lea rbx, qword ptr [rbx + rcx + 1]
lea rbx, qword ptr [rbx + rcx - 1]

and esi ,0x900fffff
or esi, 0xff
div esi

# reduce the entropy in rbx
and rbx, 0b1

cmp rbx, 0
je .l1  # misprediction
.l0:
    xor eax,eax # needs value of div
    # rbx != 0
    # mov rbx, qword ptr [r14 + 64]
    # mov qword ptr [r14+rax],rax
    mov rdx, qword ptr [r14+32+rax] # needs value of rax (will be 0 always)
    mov rdx, qword ptr [r14+64+rax]
    mov rdx, qword ptr [r14+96+rax]

.l1:
mfence

.exit_0:
.macro.measurement_end: nop qword ptr [rax + 0xff]
.test_case_exit:
