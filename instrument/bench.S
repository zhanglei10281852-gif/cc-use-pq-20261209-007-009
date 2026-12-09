/* Cooperative x86-64 bench. Only the supplied probe entry is called. */
.intel_syntax noprefix
.section .rodata
file_maps:      .asciz "/proc/self/maps"
read_mode:      .asciz "r"
map_record:     .asciz "MAP %s"
begin_record:   .asciz "BEGIN %s %d\n"
hit_record:     .asciz "HIT %s %lx\n"
end_record:     .asciz "END %s %d %d\n"
header_record:  .asciz "BENCH 1 %d\n"
done_record:    .asciz "DONE"
symbol_probe:   .asciz "probe_response"
reference_role: .asciz "reference"
probe_role:     .asciz "probe"
mode_mixed:     .asciz "mixed"
mode_cut:       .asciz "interrupted"
mode_reference: .asciz "reference"
warmup_name:    .asciz "warmup"
reload_name:    .asciz "reload"
return_name:    .asciz "return"
load_error:     .asciz "could not load the bench probe\n"
symbol_error:   .asciz "fixture probe entry missing\n"
cut_error:      .asciz "bench transport stopped before sealing the step\n"

.text
.globl bench_reference
.type bench_reference, @function
bench_reference:
    lea eax, [rdi + rdi * 2]
    ret
.size bench_reference, .-bench_reference

/* Emit full rows from /proc/self/maps. A read error leaves the step unsealed. */
.type print_maps, @function
print_maps:
    push rbp
    mov rbp, rsp
    sub rsp, 48
    mov QWORD PTR [rbp - 16], 0     /* getline storage */
    mov QWORD PTR [rbp - 24], 0     /* getline capacity */
    lea rdi, file_maps[rip]
    lea rsi, read_mode[rip]
    call fopen@PLT
    test rax, rax
    je .maps_failed
    mov [rbp - 8], rax
.maps_next:
    lea rdi, [rbp - 16]
    lea rsi, [rbp - 24]
    mov rdx, [rbp - 8]
    call getline@PLT
    test rax, rax
    js .maps_finished
    mov rsi, [rbp - 16]
    lea rdi, map_record[rip]
    xor eax, eax
    call printf@PLT
    jmp .maps_next
.maps_finished:
    mov rdi, [rbp - 8]
    call ferror@PLT
    mov [rbp - 32], eax
    mov rdi, [rbp - 16]
    call free@PLT
    mov rdi, [rbp - 8]
    call fclose@PLT
    or eax, [rbp - 32]
    sete al
    movzx eax, al
    leave
    ret
.maps_failed:
    xor eax, eax
    leave
    ret
.size print_maps, .-print_maps

/* step(name, input, probe_path, interrupt) returns true only after closure. */
.type step, @function
step:
    push rbp
    mov rbp, rsp
    sub rsp, 48
    mov [rbp - 8], rdi              /* step name */
    mov [rbp - 12], esi             /* synthetic input */
    mov [rbp - 16], ecx             /* interrupt flag */
    mov rdi, rdx
    mov esi, 2                     /* RTLD_NOW | RTLD_LOCAL */
    call dlopen@PLT
    test rax, rax
    je .step_no_library
    mov [rbp - 24], rax
    mov rdi, rax
    lea rsi, symbol_probe[rip]
    call dlsym@PLT
    test rax, rax
    je .step_no_symbol
    mov [rbp - 32], rax

    lea rdi, begin_record[rip]
    mov rsi, [rbp - 8]
    mov edx, [rbp - 12]
    xor eax, eax
    call printf@PLT
    call print_maps
    test eax, eax
    je .step_abort

    mov edi, [rbp - 12]
    call bench_reference
    mov [rbp - 36], eax
    lea rdi, hit_record[rip]
    lea rsi, reference_role[rip]
    lea rdx, bench_reference[rip]
    xor eax, eax
    call printf@PLT

    mov edi, [rbp - 12]
    call QWORD PTR [rbp - 32]
    mov [rbp - 40], eax
    lea rdi, hit_record[rip]
    lea rsi, probe_role[rip]
    mov rdx, [rbp - 32]
    xor eax, eax
    call printf@PLT
    cmp DWORD PTR [rbp - 16], 0
    jne .step_cut

    lea rdi, end_record[rip]
    mov rsi, [rbp - 8]
    mov edx, [rbp - 36]
    mov ecx, [rbp - 40]
    xor eax, eax
    call printf@PLT
    mov rdi, [rbp - 24]
    call dlclose@PLT
    test eax, eax
    sete al
    movzx eax, al
    leave
    ret
.step_no_library:
    lea rdi, load_error[rip]
    mov rsi, QWORD PTR stderr[rip]
    call fputs@PLT
    jmp .step_failed
.step_no_symbol:
    lea rdi, symbol_error[rip]
    jmp .step_diagnostic
.step_cut:
    lea rdi, cut_error[rip]
.step_diagnostic:
    mov rsi, QWORD PTR stderr[rip]
    call fputs@PLT
.step_abort:
    mov rdi, [rbp - 24]
    call dlclose@PLT
.step_failed:
    xor eax, eax
    leave
    ret
.size step, .-step

.globl main
.type main, @function
main:
    push rbp
    mov rbp, rsp
    sub rsp, 48
    cmp edi, 4
    jne .main_usage
    mov rax, [rsi + 8]
    mov [rbp - 8], rax             /* requested profile */
    mov rax, [rsi + 16]
    mov [rbp - 16], rax            /* original probe */
    mov [rbp - 24], rax            /* probe at reload */
    mov rax, [rsi + 24]
    mov [rbp - 32], rax            /* replacement probe */
    mov DWORD PTR [rbp - 36], 0     /* interrupt at reload */
    mov rdi, [rbp - 8]
    lea rsi, mode_mixed[rip]
    call strcmp@PLT
    test eax, eax
    jne .try_interrupted
    mov rax, [rbp - 32]
    mov [rbp - 24], rax
    jmp .main_run
.try_interrupted:
    mov rdi, [rbp - 8]
    lea rsi, mode_cut[rip]
    call strcmp@PLT
    test eax, eax
    jne .try_reference
    mov DWORD PTR [rbp - 36], 1
    jmp .main_run
.try_reference:
    mov rdi, [rbp - 8]
    lea rsi, mode_reference[rip]
    call strcmp@PLT
    test eax, eax
    jne .main_usage
.main_run:
    mov rdi, QWORD PTR stdout[rip]
    xor esi, esi
    mov edx, 1                     /* _IOLBF */
    xor ecx, ecx
    call setvbuf@PLT
    call getpid@PLT
    lea rdi, header_record[rip]
    mov esi, eax
    xor eax, eax
    call printf@PLT

    lea rdi, warmup_name[rip]
    mov esi, 12
    mov rdx, [rbp - 16]
    xor ecx, ecx
    call step
    test eax, eax
    je .main_interrupted
    lea rdi, reload_name[rip]
    mov esi, -7
    mov rdx, [rbp - 24]
    mov ecx, [rbp - 36]
    call step
    test eax, eax
    je .main_interrupted
    lea rdi, return_name[rip]
    mov esi, 24
    mov rdx, [rbp - 16]
    xor ecx, ecx
    call step
    test eax, eax
    je .main_interrupted
    lea rdi, done_record[rip]
    call puts@PLT
    xor eax, eax
    leave
    ret
.main_interrupted:
    mov eax, 70
    leave
    ret
.main_usage:
    mov eax, 64
    leave
    ret
.size main, .-main
.section .note.GNU-stack,"",@progbits

