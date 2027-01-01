#include "pch.h"
#include <Windows.h>
#include <TlHelp32.h>
#include <iostream>

// 存放我們要攔截的目標函式位址
uintptr_t g_TargetAddr = 0;

// =========================================================================
// 1. 向量化例外處理函式 (VEH)：當 CPU 踩到 DR0 硬體斷點時，會自動跳進這裡
// =========================================================================
LONG CALLBACK VehHandler(PEXCEPTION_POINTERS ExceptionInfo) {
    // 確認這是「硬體斷點 / 單步執行」觸發的異常 (EXCEPTION_SINGLE_STEP)
    if (ExceptionInfo->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP) {

        // 確認當前停下來的指令位址 (Rip)，正好是我們的目標函式 TakeDamage
        if ((uintptr_t)ExceptionInfo->ExceptionRecord->ExceptionAddress == g_TargetAddr) {

            // 【核心修改邏輯】把第二個參數 damage (存放在 Rdx) 改成 0！
            // 就跟你在 x64dbg 右上角把 EDX 改成 0 一模一樣
            ExceptionInfo->ContextRecord->Rdx = 0;

            // 【關鍵細節】設定 Resume Flag (RF 位元，第 16 位元)
            // 如果不設這個旗標，CPU 恢復執行後會立刻再次踩中同一個 DR0 斷點，陷入無窮迴圈！
            ExceptionInfo->ContextRecord->EFlags |= (1 << 16);

            // 告訴 Windows：這個異常我已經處理好了，請讓程式繼續往下跑
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    // 如果不是我們設的斷點，交給系統原本的處理機制
    return EXCEPTION_CONTINUE_SEARCH;
}

// =========================================================================
// 2. 設定硬體斷點：將目標位址寫入指定執行緒的 DR0 暫存器
// =========================================================================
void SetHardwareBreakpoint(HANDLE hThread, uintptr_t targetAddr) {
    CONTEXT ctx = { 0 };
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS; // 只讀取/修改除錯暫存器 (DR0~DR7)

    if (GetThreadContext(hThread, &ctx)) {
        ctx.Dr0 = targetAddr;      // 把 TakeDamage 位址放進 DR0
        ctx.Dr7 |= (1 << 0);       // 開啟 DR0 的局部斷點開關 (L0 = 1)
        ctx.Dr7 &= ~(3 << 16);     // 條件設為 00 (代表「執行」時觸發，而非讀寫)
        ctx.Dr7 &= ~(3 << 18);     // 長度設為 00 (執行斷點固定為 1 byte)

        SetThreadContext(hThread, &ctx);
    }
}

// =========================================================================
// 3. 遍歷目前程式的所有執行緒，逐一掛上 DR0 硬體斷點
// =========================================================================
void ApplyHookToAllThreads(uintptr_t targetAddr) {
    DWORD currentPid = GetCurrentProcessId();
    DWORD currentTid = GetCurrentThreadId();

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te = { sizeof(te) };
    if (Thread32First(hSnapshot, &te)) {
        do {
            // 只針對目前這個進程，且跳過我們自己建立的初始化執行緒
            if (te.th32OwnerProcessID == currentPid && te.th32ThreadID != currentTid) {
                HANDLE hThread = OpenThread(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID);
                if (hThread) {
                    SuspendThread(hThread); // 修改暫存器前必須先暫停該執行緒
                    SetHardwareBreakpoint(hThread, targetAddr);
                    ResumeThread(hThread);  // 設定完成，恢復執行
                    CloseHandle(hThread);
                }
            }
        } while (Thread32Next(hSnapshot, &te));
    }
    CloseHandle(hSnapshot);
}

// =========================================================================
// 4. DLL 初始化執行緒
// =========================================================================
DWORD WINAPI InitThread(LPVOID lpParam) {
    // 打開一個小視窗讓你輸入目標位址 (因為每次重開 HookTarget 位址會隨機變化 ASLR)
    AllocConsole();
    FILE* f;
    freopen_s(&f, "CONIN$", "r", stdin);
    freopen_s(&f, "CONOUT$", "w", stdout);

    std::cout << "[VehHookDll] 注入成功！\n";
    std::cout << "請輸入 HookTarget 視窗顯示的 TakeDamage 位址 (例如 7FF6E18F2170): 0x";
    std::cin >> std::hex >> g_TargetAddr;

    // 步驟 A：註冊 VEH 例外攔截器 (第一個參數 1 代表排在最優先順序)
    AddVectoredExceptionHandler(1, VehHandler);

    // 步驟 B：把位址寫入主程式執行緒的 DR0 暫存器
    ApplyHookToAllThreads(g_TargetAddr);

    std::cout << "[VehHookDll] 硬體斷點已掛載完成！現在去按 Enter 扣血試試看。\n";
    return 0;
}

// DLL 入口點
BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        CreateThread(nullptr, 0, InitThread, hModule, 0, nullptr);
    }
    return TRUE;
}
