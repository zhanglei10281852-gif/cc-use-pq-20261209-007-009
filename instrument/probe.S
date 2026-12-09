/* x86-64 bench fixture. The alternate probe adds a fixed synthetic offset. */
.intel_syntax noprefix
.text
.globl probe_response
.type probe_response, @function
probe_response:
    lea eax, [rdi + rdi * 2 + PROBE_BIAS]
    ret
.size probe_response, .-probe_response
.section .note.GNU-stack,"",@progbits

