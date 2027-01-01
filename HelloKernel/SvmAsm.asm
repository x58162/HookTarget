.code

EXTERN SvmVmExitHandler : PROC

GUEST_REGISTERS STRUCT
    RegRax QWORD ?      ; +0x00 (由 VMCB.StateSave.Rax 管理)
    RegRcx QWORD ?      ; +0x08
    RegRdx QWORD ?      ; +0x10
    RegRbx QWORD ?      ; +0x18
    RegRsp QWORD ?      ; +0x20 (由 VMCB.StateSave.Rsp 管理)
    RegRbp QWORD ?      ; +0x28
    RegRsi QWORD ?      ; +0x30
    RegRdi QWORD ?      ; +0x38
    RegR8  QWORD ?      ; +0x40
    RegR9  QWORD ?      ; +0x48
    RegR10 QWORD ?      ; +0x50
    RegR11 QWORD ?      ; +0x58
    RegR12 QWORD ?      ; +0x60
    RegR13 QWORD ?      ; +0x68
    RegR14 QWORD ?      ; +0x70
    RegR15 QWORD ?      ; +0x78
GUEST_REGISTERS ENDS

; extern "C" VOID SvmExecuteControlledGuest(PVOID GuestVmcbVa, ULONG64 GuestVmcbPa, ULONG64 HostVmcbPa);
; RCX = GuestVmcbVa, RDX = GuestVmcbPa, R8 = HostVmcbPa
SvmExecuteControlledGuest PROC
    ; 1. 保存 Host 非揮發性暫存器 (8 * 8 = 64 bytes)
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15

    ; 2. 保存 Host RFLAGS 與三個傳入參數 (4 * 8 = 32 bytes -> 累計 96 bytes，嚴格 16-byte 對齊)
    pushfq
    push r8         ; [rsp + 16] = HostVmcbPa
    push rdx        ; [rsp + 8]  = GuestVmcbPa
    push rcx        ; [rsp]      = GuestVmcbVa

    ; 3. 預留 Guest 通用暫存器空間 (128 bytes -> 累計 224 bytes，嚴格 16-byte 對齊)
    sub rsp, sizeof GUEST_REGISTERS

    ; 清空 Guest 通用暫存器快照
    xor rax, rax
    mov rcx, 16
    mov rdi, rsp
    rep stosq

    ; 保存 Host 隱藏暫存器 (FS, GS, TR, LDTR)
    mov rax, [rsp + sizeof GUEST_REGISTERS + 16]
    vmsave rax

VmRunLoop:
    ; 載入 Guest 隱藏暫存器並還原 Guest 通用暫存器
    mov rax, [rsp + sizeof GUEST_REGISTERS + 8]
    vmload rax

    mov r15, [rsp + GUEST_REGISTERS.RegR15]
    mov r14, [rsp + GUEST_REGISTERS.RegR14]
    mov r13, [rsp + GUEST_REGISTERS.RegR13]
    mov r12, [rsp + GUEST_REGISTERS.RegR12]
    mov r11, [rsp + GUEST_REGISTERS.RegR11]
    mov r10, [rsp + GUEST_REGISTERS.RegR10]
    mov r9,  [rsp + GUEST_REGISTERS.RegR9]
    mov r8,  [rsp + GUEST_REGISTERS.RegR8]
    mov rdi, [rsp + GUEST_REGISTERS.RegRdi]
    mov rsi, [rsp + GUEST_REGISTERS.RegRsi]
    mov rbp, [rsp + GUEST_REGISTERS.RegRbp]
    mov rbx, [rsp + GUEST_REGISTERS.RegRbx]
    mov rdx, [rsp + GUEST_REGISTERS.RegRdx]
    mov rcx, [rsp + GUEST_REGISTERS.RegRcx]

    ; === 進入受控 Guest ===
    vmrun rax
    ; === 發生 VM-Exit (硬體自動清除 GIF) ===

    ; 保存 Guest 通用暫存器
    mov [rsp + GUEST_REGISTERS.RegR15], r15
    mov [rsp + GUEST_REGISTERS.RegR14], r14
    mov [rsp + GUEST_REGISTERS.RegR13], r13
    mov [rsp + GUEST_REGISTERS.RegR12], r12
    mov [rsp + GUEST_REGISTERS.RegR11], r11
    mov [rsp + GUEST_REGISTERS.RegR10], r10
    mov [rsp + GUEST_REGISTERS.RegR9],  r9
    mov [rsp + GUEST_REGISTERS.RegR8],  r8
    mov [rsp + GUEST_REGISTERS.RegRdi], rdi
    mov [rsp + GUEST_REGISTERS.RegRsi], rsi
    mov [rsp + GUEST_REGISTERS.RegRbp], rbp
    mov [rsp + GUEST_REGISTERS.RegRbx], rbx
    mov [rsp + GUEST_REGISTERS.RegRdx], rdx
    mov [rsp + GUEST_REGISTERS.RegRcx], rcx

    ; 保存 Guest 隱藏暫存器，並還原 Host 隱藏暫存器
    mov rax, [rsp + sizeof GUEST_REGISTERS + 8]
    vmsave rax
    mov rax, [rsp + sizeof GUEST_REGISTERS + 16]
    vmload rax

    ; 呼叫 C++: BOOLEAN SvmVmExitHandler(PVMCB GuestVmcbVa, PGUEST_REGISTERS GuestRegs)
    mov rcx, [rsp + sizeof GUEST_REGISTERS]
    mov rdx, rsp
    sub rsp, 20h
    call SvmVmExitHandler
    add rsp, 20h

    ; AL != 0 繼續執行，AL == 0 退出受控工作負載
    test al, al
    jnz VmRunLoop

    ; 恢復全域中斷旗標 (GIF = 1)
    stgi

    ; 對稱清理堆疊並還原 Host 狀態
    add rsp, sizeof GUEST_REGISTERS
    pop rcx
    pop rdx
    pop r8
    popfq

    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    ret
SvmExecuteControlledGuest ENDP

SvmSgdt PROC
    sgdt [rcx]
    ret
SvmSgdt ENDP

SvmStr PROC
    str ax
    ret
SvmStr ENDP

SvmReadCs PROC
    mov ax, cs
    ret
SvmReadCs ENDP

SvmReadSs PROC
    mov ax, ss
    ret
SvmReadSs ENDP

SvmReadDs PROC
    mov ax, ds
    ret
SvmReadDs ENDP

SvmReadEs PROC
    mov ax, es
    ret
SvmReadEs ENDP

END
