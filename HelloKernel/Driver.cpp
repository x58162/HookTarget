#include <ntddk.h>
#include <intrin.h>
#include <stddef.h>

// ================= 1. IOCTL 與裝置定義 =================
#define SVM_DEVICE_NAME                 L"\\Device\\SvmDiagLab"
#define SVM_SYMBOLIC_NAME               L"\\DosDevices\\SvmDiagLab"

#define IOCTL_SVM_PREFLIGHT_CHECK       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS) // 0x222000
#define IOCTL_SVM_VERIFY_ADVANCED_SVM   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS) // 0x222004

// ================= 2. 結構化診斷回傳報告 =================
#define MAX_REPORTED_CORES 256

#pragma pack(push, 1)
struct CORE_DIAG_RECORD {
    ULONG   GlobalIndex;
    USHORT  Group;
    UCHAR   Number;
    BOOLEAN Passed;
    ULONG   ObservedFirstDword;     // Detour 內部自檢讀取 TargetFunc 開頭 (預期 0x244C8948)
    ULONG   ObservedFinalResult;    // 經過 Detour + Trampoline 呼叫原函式回傳值 (預期 610)
    ULONG   ObservedPage2ExecVal;   // 第二個獨立 NPT 頁面執行視圖回傳值 (預期 0xAABBCCDD)
    ULONG   ObservedGuestEferLow;   // Guest 執行 RDMSR(EFER) 看到的低 32 位 (Bit 12 SVME 應為 0)
    ULONG   NpfSwitchCount;         // #NPF 切換次數 (預期 5 次：Page1 4次 + Page2 1次)
    ULONG   DbRestoreCount;         // #DB 單步還原次數 (預期 5 次)
    ULONG   MsrInterceptCount;      // RDMSR 攔截次數 (預期 1 次)
};

struct SVM_DIAG_SUMMARY {
    ULONG            TotalCores;
    USHORT           GroupCount;
    USHORT           Reserved;
    ULONG            PassedCores;
    ULONG            MaxAsid;
    CORE_DIAG_RECORD Cores[MAX_REPORTED_CORES];
};
#pragma pack(pop)

// ================= 3. AMD SVM 與 NPT 常數 =================
#define CPUID_VENDOR_STRING     0x00000000
#define CPUID_EXT_FEATURES      0x80000001
#define CPUID_SVM_FEATURES      0x8000000A

#define CPUID_SVM_BIT           (1 << 2)
#define SVM_FEATURE_NP          (1 << 0)
#define SVM_FEATURE_NRIPS       (1 << 3)

#define MSR_EFER                0xC0000080
#define EFER_SVME               (1ULL << 12)
#define MSR_VM_CR               0xC0010114
#define VM_CR_SVMDIS            (1ULL << 4)
#define MSR_VM_HSAVE_PA         0xC0010117
#define MSR_PAT                 0x00000277

#define VMEXIT_EXCEPTION_DB     0x0041
#define VMEXIT_CPUID            0x0072
#define VMEXIT_MSR              0x007C
#define VMEXIT_VMMCALL          0x0081
#define VMEXIT_NPF              0x0400
#define VMEXIT_INVALID          -1

#define EXCEPTION_DB_MASK       (1UL << 1)
#define INTERCEPT_CPUID         (1UL << 18)
#define INTERCEPT_MSR_PROT      (1UL << 28)
#define INTERCEPT_VMRUN         (1UL << 0)
#define INTERCEPT_VMMCALL       (1UL << 1)

#define NP_ENABLE               (1ULL << 0)
#define RFLAGS_TF               (1ULL << 8)
#define NPF_INFO1_FETCH         (1ULL << 4)

#define NPT_PRESENT             (1ULL << 0)
#define NPT_WRITE               (1ULL << 1)
#define NPT_USER                (1ULL << 2)
#define NPT_LARGE_PAGE          (1ULL << 7)
#define NPT_NX                  (1ULL << 63)

#define NPT_MAX_GB              64
#define MAX_DYNAMIC_SPLIT_PTS   16  // 支援最多同時動態拆分 16 個 2MB 區域 (8192 個 4KB 頁面)

#pragma pack(push, 1)
struct VMCB_SEGMENT {
    USHORT Selector;
    USHORT Attrib;
    ULONG  Limit;
    ULONG64 Base;
};

struct VMCB_CONTROL_AREA {
    USHORT InterceptCrRead;
    USHORT InterceptCrWrite;
    USHORT InterceptDrRead;
    USHORT InterceptDrWrite;
    ULONG  InterceptExceptions;
    ULONG  InterceptMisc1;
    ULONG  InterceptMisc2;
    UCHAR  Reserved1[0x03C - 0x014];
    USHORT PauseFilterThreshold;
    USHORT PauseFilterCount;
    ULONG64 IopmBasePa;
    ULONG64 MsrpmBasePa;
    ULONG64 TscOffset;
    ULONG   GuestAsid;
    UCHAR   TlbControl;
    UCHAR   Reserved2[3];
    ULONG64 VIntr;
    ULONG64 InterruptShadow;
    ULONG64 ExitCode;
    ULONG64 ExitInfo1;
    ULONG64 ExitInfo2;
    ULONG64 ExitIntInfo;
    ULONG64 NestedControl;
    ULONG64 AvicApicBar;
    ULONG64 GuestPaOfGhcb;
    ULONG64 EventInj;
    ULONG64 NestedCr3;
    ULONG64 LbrVirtualizationEnable;
    ULONG64 VmcbClean;
    ULONG64 NRip;
    UCHAR   Reserved3[0x400 - 0x0D0];
};

struct VMCB_STATE_SAVE_AREA {
    VMCB_SEGMENT Es, Cs, Ss, Ds, Fs, Gs, Gdtr, Ldtr, Idtr, Tr;
    UCHAR Reserved1[0x4CB - 0x4A0];
    UCHAR Cpl;
    ULONG Reserved2;
    ULONG64 Efer;
    UCHAR Reserved3[0x548 - 0x4D8];
    ULONG64 Cr4, Cr3, Cr0, Dr7, Dr6, Rflags, Rip;
    UCHAR Reserved4[0x5D8 - 0x580];
    ULONG64 Rsp;
    UCHAR Reserved5[0x5F8 - 0x5E0];
    ULONG64 Rax, Star, Lstar, Cstar, Sfmask, KernelGsBase, SysenterCs, SysenterEsp, SysenterEip, Cr2;
    UCHAR Reserved6[0x668 - 0x648];
    ULONG64 GPat;
    UCHAR Reserved7[0x1000 - 0x670];
};

struct VMCB {
    VMCB_CONTROL_AREA Control;
    VMCB_STATE_SAVE_AREA StateSave;
};

static_assert(sizeof(VMCB) == 0x1000, "VMCB size must be 4096 bytes!");

typedef struct _GUEST_REGISTERS {
    ULONG64 Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;
    ULONG64 R8, R9, R10, R11, R12, R13, R14, R15;
} GUEST_REGISTERS, * PGUEST_REGISTERS;

struct DESCRIPTOR_TABLE_REGISTER {
    USHORT Limit;
    ULONG64 Base;
};
#pragma pack(pop)

extern "C" {
    VOID SvmExecuteControlledGuest(PVOID GuestVmcbVa, ULONG64 GuestVmcbPa, ULONG64 HostVmcbPa);
    VOID SvmSgdt(DESCRIPTOR_TABLE_REGISTER* Gdtr);
    USHORT SvmStr();
    USHORT SvmReadCs();
    USHORT SvmReadSs();
    USHORT SvmReadDs();
    USHORT SvmReadEs();
}

// ================= 4. 動態多頁面 NPT 池與受控上下文 =================
struct DYNAMIC_SPLIT_ENTRY {
    BOOLEAN  InUse;
    ULONG    PdptIdx;
    ULONG    PdIdx;
    PULONG64 PtVa;
    ULONG64  PtPa;
};

struct NPT_CONTEXT {
    PULONG64            Pml4Va;
    ULONG64             Pml4Pa;
    PULONG64            PdptVa;
    ULONG64             PdptPa;
    PULONG64            PdVa[NPT_MAX_GB];
    ULONG64             PdPa[NPT_MAX_GB];
    DYNAMIC_SPLIT_ENTRY SplitPool[MAX_DYNAMIC_SPLIT_PTS];
};

struct DIAG_VM_CONTEXT {
    VMCB* GuestVmcbVa;
    ULONG64     GuestVmcbPa;
    VMCB* HostVmcbVa;
    ULONG64     HostVmcbPa;
    PVOID       HostSaveVa;
    ULONG64     HostSavePa;
    PUCHAR      MsrpmVa;
    ULONG64     MsrpmPa;
    PVOID       IopmVa;
    ULONG64     IopmPa;

    PUCHAR      GuestMainCodeVa;
    ULONG64     GuestMainCodePa;
    PVOID       GuestStackVa;
    ULONG64     GuestStackPa;

    // 隔離頁面組 #1：透明改道 + Trampoline (TargetPage1 <-> ShadowPage1)
    PUCHAR      TargetPage1Va;
    ULONG64     TargetPage1Pa;
    PUCHAR      ShadowPage1Va;
    ULONG64     ShadowPage1Pa;
    PUCHAR      TrampolinePageVa;
    ULONG64     TrampolinePagePa;

    // 隔離頁面組 #2：第二個獨立雙視圖頁面 (ReadPage2 <-> ExecPage2)
    PUCHAR      ReadPage2Va;
    ULONG64     ReadPage2Pa;
    PUCHAR      ExecPage2Va;
    ULONG64     ExecPage2Pa;

    NPT_CONTEXT ReadNpt;
    NPT_CONTEXT ExecNpt;

    BOOLEAN     IsInExecView;
    BOOLEAN     NormalExitObserved;
    ULONG64     LastExitCode;
    ULONG64     LastExitInfo1;
    ULONG64     LastExitInfo2;
    ULONG       NpfSwitchCount;
    ULONG       DbRestoreCount;
    ULONG       MsrInterceptCount;

    // 受控 Guest 帶出的四項驗證結果
    ULONG       ObservedFinalResult;    // Rsi: 預期 610
    ULONG       ObservedFirstDword;     // Rdi: 預期 0x244C8948
    ULONG       ObservedPage2ExecVal;   // R8d: 預期 0xAABBCCDD
    ULONG       ObservedGuestEferLow;   // R9d: 預期 Bit 12 (0x1000) 為 0
};

DIAG_VM_CONTEXT* g_ActiveContext = nullptr;

PVOID SafeAllocContiguousPages(SIZE_T Size, ULONG64* OutPa) {
    PHYSICAL_ADDRESS maxAddr;
    maxAddr.QuadPart = MAXULONG64;
    PVOID va = MmAllocateContiguousMemory(Size, maxAddr);
    if (!va) return nullptr;

    RtlZeroMemory(va, Size);
    ULONG64 pa = MmGetPhysicalAddress(va).QuadPart;
    if ((pa & 0xFFF) != 0) {
        MmFreeContiguousMemory(va);
        return nullptr;
    }
    *OutPa = pa;
    return va;
}

VOID FreeNptContext(NPT_CONTEXT* Npt) {
    if (!Npt) return;
    for (ULONG i = 0; i < MAX_DYNAMIC_SPLIT_PTS; i++) {
        if (Npt->SplitPool[i].InUse && Npt->SplitPool[i].PtVa) {
            MmFreeContiguousMemory(Npt->SplitPool[i].PtVa);
            Npt->SplitPool[i].PtVa = nullptr;
            Npt->SplitPool[i].InUse = FALSE;
        }
    }
    for (ULONG i = 0; i < NPT_MAX_GB; i++) {
        if (Npt->PdVa[i]) { MmFreeContiguousMemory(Npt->PdVa[i]); Npt->PdVa[i] = nullptr; }
    }
    if (Npt->PdptVa) { MmFreeContiguousMemory(Npt->PdptVa); Npt->PdptVa = nullptr; }
    if (Npt->Pml4Va) { MmFreeContiguousMemory(Npt->Pml4Va); Npt->Pml4Va = nullptr; }
}

BOOLEAN BuildIdentityNpt(NPT_CONTEXT* Npt) {
    RtlZeroMemory(Npt, sizeof(NPT_CONTEXT));
    Npt->Pml4Va = (PULONG64)SafeAllocContiguousPages(PAGE_SIZE, &Npt->Pml4Pa);
    Npt->PdptVa = (PULONG64)SafeAllocContiguousPages(PAGE_SIZE, &Npt->PdptPa);
    if (!Npt->Pml4Va || !Npt->PdptVa) {
        FreeNptContext(Npt);
        return FALSE;
    }

    Npt->Pml4Va[0] = Npt->PdptPa | NPT_PRESENT | NPT_WRITE | NPT_USER;

    for (ULONG pdptIdx = 0; pdptIdx < NPT_MAX_GB; pdptIdx++) {
        Npt->PdVa[pdptIdx] = (PULONG64)SafeAllocContiguousPages(PAGE_SIZE, &Npt->PdPa[pdptIdx]);
        if (!Npt->PdVa[pdptIdx]) {
            FreeNptContext(Npt);
            return FALSE;
        }
        Npt->PdptVa[pdptIdx] = Npt->PdPa[pdptIdx] | NPT_PRESENT | NPT_WRITE | NPT_USER;
        for (ULONG pdIdx = 0; pdIdx < 512; pdIdx++) {
            ULONG64 physAddr = ((ULONG64)pdptIdx << 30) + ((ULONG64)pdIdx << 21);
            Npt->PdVa[pdptIdx][pdIdx] = physAddr | NPT_PRESENT | NPT_WRITE | NPT_USER | NPT_LARGE_PAGE;
        }
    }
    return TRUE;
}

// 動態多頁面拆分管理：自動查詢是否已拆分過同一 2MB 區段，若無則從池中分配新 PT
PULONG64 DynamicSplit2MbTo4KbAndGetPte(NPT_CONTEXT* Npt, ULONG64 TargetGpa) {
    ULONG pdptIdx = (ULONG)((TargetGpa >> 30) & 0x1FF);
    ULONG pdIdx = (ULONG)((TargetGpa >> 21) & 0x1FF);
    ULONG ptIdx = (ULONG)((TargetGpa >> 12) & 0x1FF);

    if (pdptIdx >= NPT_MAX_GB) return nullptr;

    // 1. 檢查該 (pdptIdx, pdIdx) 是否已經在 SplitPool 中拆分過
    for (ULONG i = 0; i < MAX_DYNAMIC_SPLIT_PTS; i++) {
        if (Npt->SplitPool[i].InUse &&
            Npt->SplitPool[i].PdptIdx == pdptIdx &&
            Npt->SplitPool[i].PdIdx == pdIdx) {
            return &Npt->SplitPool[i].PtVa[ptIdx];
        }
    }

    // 2. 尚未拆分過，從 SplitPool 尋找空閒插槽並展開 512 個 4KB PTE
    for (ULONG i = 0; i < MAX_DYNAMIC_SPLIT_PTS; i++) {
        if (!Npt->SplitPool[i].InUse) {
            ULONG64 ptPa = 0;
            PULONG64 ptVa = (PULONG64)SafeAllocContiguousPages(PAGE_SIZE, &ptPa);
            if (!ptVa) return nullptr;

            ULONG64 base2MbPa = TargetGpa & ~0x1FFFFFULL;
            for (ULONG j = 0; j < 512; j++) {
                ptVa[j] = (base2MbPa + ((ULONG64)j << 12)) | NPT_PRESENT | NPT_WRITE | NPT_USER;
            }

            Npt->SplitPool[i].InUse = TRUE;
            Npt->SplitPool[i].PdptIdx = pdptIdx;
            Npt->SplitPool[i].PdIdx = pdIdx;
            Npt->SplitPool[i].PtVa = ptVa;
            Npt->SplitPool[i].PtPa = ptPa;

            // 更新 PD 項指向新分配的 4KB Page Table
            Npt->PdVa[pdptIdx][pdIdx] = ptPa | NPT_PRESENT | NPT_WRITE | NPT_USER;
            return &ptVa[ptIdx];
        }
    }

    return nullptr; // SplitPool 已滿
}

VOID FreeDiagVmContext(DIAG_VM_CONTEXT* Ctx) {
    if (!Ctx) return;
    if (Ctx->GuestVmcbVa)      MmFreeContiguousMemory(Ctx->GuestVmcbVa);
    if (Ctx->HostVmcbVa)       MmFreeContiguousMemory(Ctx->HostVmcbVa);
    if (Ctx->HostSaveVa)       MmFreeContiguousMemory(Ctx->HostSaveVa);
    if (Ctx->MsrpmVa)          MmFreeContiguousMemory(Ctx->MsrpmVa);
    if (Ctx->IopmVa)           MmFreeContiguousMemory(Ctx->IopmVa);
    if (Ctx->GuestMainCodeVa)  MmFreeContiguousMemory(Ctx->GuestMainCodeVa);
    if (Ctx->GuestStackVa)     MmFreeContiguousMemory(Ctx->GuestStackVa);
    if (Ctx->TargetPage1Va)    MmFreeContiguousMemory(Ctx->TargetPage1Va);
    if (Ctx->ShadowPage1Va)    MmFreeContiguousMemory(Ctx->ShadowPage1Va);
    if (Ctx->TrampolinePageVa) MmFreeContiguousMemory(Ctx->TrampolinePageVa);
    if (Ctx->ReadPage2Va)      MmFreeContiguousMemory(Ctx->ReadPage2Va);
    if (Ctx->ExecPage2Va)      MmFreeContiguousMemory(Ctx->ExecPage2Va);
    FreeNptContext(&Ctx->ReadNpt);
    FreeNptContext(&Ctx->ExecNpt);
    RtlZeroMemory(Ctx, sizeof(DIAG_VM_CONTEXT));
}

BOOLEAN AllocateDiagVmContext(DIAG_VM_CONTEXT* Ctx) {
    RtlZeroMemory(Ctx, sizeof(DIAG_VM_CONTEXT));

    Ctx->GuestVmcbVa = (VMCB*)SafeAllocContiguousPages(PAGE_SIZE, &Ctx->GuestVmcbPa);
    Ctx->HostVmcbVa = (VMCB*)SafeAllocContiguousPages(PAGE_SIZE, &Ctx->HostVmcbPa);
    Ctx->HostSaveVa = SafeAllocContiguousPages(PAGE_SIZE, &Ctx->HostSavePa);
    Ctx->MsrpmVa = (PUCHAR)SafeAllocContiguousPages(PAGE_SIZE * 2, &Ctx->MsrpmPa);
    Ctx->IopmVa = SafeAllocContiguousPages(PAGE_SIZE * 3, &Ctx->IopmPa);
    Ctx->GuestMainCodeVa = (PUCHAR)SafeAllocContiguousPages(PAGE_SIZE, &Ctx->GuestMainCodePa);
    Ctx->GuestStackVa = SafeAllocContiguousPages(PAGE_SIZE, &Ctx->GuestStackPa);
    Ctx->TargetPage1Va = (PUCHAR)SafeAllocContiguousPages(PAGE_SIZE, &Ctx->TargetPage1Pa);
    Ctx->ShadowPage1Va = (PUCHAR)SafeAllocContiguousPages(PAGE_SIZE, &Ctx->ShadowPage1Pa);
    Ctx->TrampolinePageVa = (PUCHAR)SafeAllocContiguousPages(PAGE_SIZE, &Ctx->TrampolinePagePa);
    Ctx->ReadPage2Va = (PUCHAR)SafeAllocContiguousPages(PAGE_SIZE, &Ctx->ReadPage2Pa);
    Ctx->ExecPage2Va = (PUCHAR)SafeAllocContiguousPages(PAGE_SIZE, &Ctx->ExecPage2Pa);

    if (!Ctx->GuestVmcbVa || !Ctx->HostVmcbVa || !Ctx->HostSaveVa ||
        !Ctx->MsrpmVa || !Ctx->IopmVa || !Ctx->GuestMainCodeVa ||
        !Ctx->GuestStackVa || !Ctx->TargetPage1Va || !Ctx->ShadowPage1Va ||
        !Ctx->TrampolinePageVa || !Ctx->ReadPage2Va || !Ctx->ExecPage2Va) {
        FreeDiagVmContext(Ctx);
        return FALSE;
    }

    if (!BuildIdentityNpt(&Ctx->ReadNpt) || !BuildIdentityNpt(&Ctx->ExecNpt)) {
        FreeDiagVmContext(Ctx);
        return FALSE;
    }

    // 設定 MSRPM：攔截 MSR_EFER (0xC0000080) 的 RDMSR 與 WRMSR
    // 0xC0000000 ~ 0xC0001FFF 位於 MSRPM +0x800 區段
    // 偏移 0x80 -> byte offset = 0x800 + (0x80 * 2) / 8 = 0x820, bits [1:0] = 0x03
    Ctx->MsrpmVa[0x820] = 0x03;

    return TRUE;
}

VOID FillSegmentFromCurrentGdt(VMCB_SEGMENT* Seg, USHORT Sel, ULONG64 GdtBase) {
    Seg->Selector = Sel;
    if ((Sel & ~0x7) == 0) {
        Seg->Attrib = 0; Seg->Limit = 0; Seg->Base = 0;
        return;
    }
    ULONG64* desc = (ULONG64*)(GdtBase + (Sel & ~0x7));
    ULONG64 low = desc[0];
    Seg->Attrib = (USHORT)(((low >> 40) & 0xFF) | (((low >> 52) & 0x0F) << 8));
    ULONG lim = (ULONG)((low & 0xFFFF) | (((low >> 48) & 0x0F) << 16));
    if (low & (1ULL << 55)) lim = (lim << 12) | 0xFFF;
    Seg->Limit = lim;
    ULONG64 base = ((low >> 16) & 0xFFFF) | (((low >> 32) & 0xFF) << 16) | (((low >> 56) & 0xFF) << 24);
    if (!(low & (1ULL << 44))) base |= (desc[1] << 32);
    Seg->Base = base;
}

// ================= 5. 硬體支援度預檢 =================
NTSTATUS RunPreflightDiagnostic(ULONG* OutMaxAsid) {
    if (KeGetCurrentIrql() > APC_LEVEL) return STATUS_UNSUCCESSFUL;

    int info[4] = { 0 };
    __cpuid(info, CPUID_VENDOR_STRING);
    if (info[1] != 'htuA' || info[3] != 'itne' || info[2] != 'DMAc') return STATUS_NOT_SUPPORTED;

    __cpuid(info, CPUID_EXT_FEATURES);
    if (!(info[2] & CPUID_SVM_BIT)) return STATUS_NOT_SUPPORTED;

    __cpuid(info, CPUID_SVM_FEATURES);
    ULONG maxAsid = info[1];
    ULONG features = info[3];
    BOOLEAN hasNpt = (features & SVM_FEATURE_NP) != 0;
    BOOLEAN hasNrip = (features & SVM_FEATURE_NRIPS) != 0;

    if (OutMaxAsid) *OutMaxAsid = maxAsid;

    ULONG totalCores = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    USHORT groupCount = KeQueryActiveGroupCount();

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[SvmDiag] 預檢通過 -> 總核心數=%lu (Groups=%hu) | MaxASID=%lu | NPT=%s | NRIP=%s\n",
        totalCores, groupCount, maxAsid, hasNpt ? "支援" : "不支援", hasNrip ? "支援" : "不支援");

    if (maxAsid < 2 || !hasNpt || !hasNrip) return STATUS_NOT_SUPPORTED;
    if (__readmsr(MSR_VM_CR) & VM_CR_SVMDIS) return STATUS_HV_FEATURE_UNAVAILABLE;
    if (__readmsr(MSR_EFER) & EFER_SVME) return STATUS_DEVICE_BUSY;

    return STATUS_SUCCESS;
}

// ================= 6. 進階 VM-Exit 處理器 (多頁面 #NPF + #DB + MSR 透明模擬) =================
extern "C" BOOLEAN SvmVmExitHandler(VMCB * GuestVmcb, PGUEST_REGISTERS GuestRegs) {
    ULONG64 exitCode = GuestVmcb->Control.ExitCode;

    if (g_ActiveContext) {
        g_ActiveContext->LastExitCode = exitCode;
        g_ActiveContext->LastExitInfo1 = GuestVmcb->Control.ExitInfo1;
        g_ActiveContext->LastExitInfo2 = GuestVmcb->Control.ExitInfo2;
    }

    switch (exitCode) {
    case VMEXIT_CPUID: {
        int cpuInfo[4] = { 0 };
        __cpuidex(cpuInfo, (int)GuestVmcb->StateSave.Rax, (int)GuestRegs->Rcx);
        GuestVmcb->StateSave.Rax = (ULONG)cpuInfo[0];
        GuestRegs->Rbx = (ULONG)cpuInfo[1];
        GuestRegs->Rcx = (ULONG)cpuInfo[2];
        GuestRegs->Rdx = (ULONG)cpuInfo[3];
        GuestVmcb->StateSave.Rip = GuestVmcb->Control.NRip;
        return TRUE;
    }

    case VMEXIT_MSR: {
        ULONG msrIndex = (ULONG)GuestRegs->Rcx;
        BOOLEAN isWrite = (GuestVmcb->Control.ExitInfo1 & 1ULL) != 0;

        if (msrIndex == MSR_EFER) {
            if (!isWrite) {
                // RDMSR(MSR_EFER): 讀取真實值並遮罩清除 EFER_SVME (Bit 12)，對 Guest 透明隱藏
                ULONG64 realEfer = __readmsr(MSR_EFER);
                ULONG64 maskedEfer = realEfer & ~EFER_SVME;

                GuestVmcb->StateSave.Rax = (ULONG)(maskedEfer & 0xFFFFFFFFULL);
                GuestRegs->Rdx = (ULONG)((maskedEfer >> 32) & 0xFFFFFFFFULL);
                if (g_ActiveContext) g_ActiveContext->MsrInterceptCount++;
            }
            else {
                // WRMSR(MSR_EFER): 允許 Guest 修改其他位元，但強制保留 EFER_SVME 為 1
                ULONG64 newVal = ((GuestRegs->Rdx & 0xFFFFFFFFULL) << 32) |
                    (GuestVmcb->StateSave.Rax & 0xFFFFFFFFULL);
                __writemsr(MSR_EFER, newVal | EFER_SVME);
                GuestVmcb->StateSave.Efer = newVal | EFER_SVME;
            }
            GuestVmcb->StateSave.Rip = GuestVmcb->Control.NRip;
            return TRUE;
        }
        return FALSE;
    }

    case VMEXIT_NPF: {
        if (g_ActiveContext && (GuestVmcb->Control.ExitInfo1 & NPF_INFO1_FETCH)) {
            ULONG64 faultGpa = GuestVmcb->Control.ExitInfo2 & ~0xFFFULL;

            // 支援多個受控隔離頁面的動態切換 (Page1 或 Page2)
            if (faultGpa == g_ActiveContext->TargetPage1Pa ||
                faultGpa == g_ActiveContext->ReadPage2Pa) {

                GuestVmcb->Control.NestedCr3 = g_ActiveContext->ExecNpt.Pml4Pa;
                GuestVmcb->Control.TlbControl = 1;

                GuestVmcb->StateSave.Rflags |= RFLAGS_TF;
                GuestVmcb->Control.InterceptExceptions |= EXCEPTION_DB_MASK;
                g_ActiveContext->IsInExecView = TRUE;
                g_ActiveContext->NpfSwitchCount++;
                return TRUE;
            }
        }
        return FALSE;
    }

    case VMEXIT_EXCEPTION_DB: {
        if (g_ActiveContext && g_ActiveContext->IsInExecView) {
            GuestVmcb->Control.NestedCr3 = g_ActiveContext->ReadNpt.Pml4Pa;
            GuestVmcb->Control.TlbControl = 1;

            GuestVmcb->StateSave.Rflags &= ~RFLAGS_TF;
            GuestVmcb->Control.InterceptExceptions &= ~EXCEPTION_DB_MASK;
            g_ActiveContext->IsInExecView = FALSE;
            g_ActiveContext->DbRestoreCount++;
            return TRUE;
        }
        return FALSE;
    }

    case VMEXIT_VMMCALL: {
        if (g_ActiveContext) {
            g_ActiveContext->NormalExitObserved = TRUE;
            g_ActiveContext->ObservedFinalResult = (ULONG)GuestRegs->Rsi;
            g_ActiveContext->ObservedFirstDword = (ULONG)GuestRegs->Rdi;
            g_ActiveContext->ObservedPage2ExecVal = (ULONG)GuestRegs->R8;
            g_ActiveContext->ObservedGuestEferLow = (ULONG)GuestRegs->R9;
        }
        GuestVmcb->StateSave.Rip = GuestVmcb->Control.NRip;
        return FALSE;
    }

    case VMEXIT_INVALID:
    default: {
        if (g_ActiveContext) g_ActiveContext->NormalExitObserved = FALSE;
        return FALSE;
    }
    }
}

// ================= 7. 建構多頁面受控工作負載 (雙頁隔離 + MSR_EFER 讀取) =================
VOID SetupAdvancedControlledWorkload(DIAG_VM_CONTEXT* Ctx) {
    ULONG64 target1Va = (ULONG64)Ctx->TargetPage1Va;
    ULONG64 trampolineVa = (ULONG64)Ctx->TrampolinePageVa;
    ULONG64 detour1Va = (ULONG64)Ctx->TrampolinePageVa + 0x100;
    ULONG64 page2Va = (ULONG64)Ctx->ReadPage2Va;

    // --- 頁面組 #1：TargetFunc1 + ShadowPage1 + Trampoline + DetourFunc1 ---
    UCHAR origBytes[22] = {
        0x48, 0x89, 0x4C, 0x24, 0x08,
        0x48, 0x83, 0xEC, 0x28,
        0x8B, 0x44, 0x24, 0x30,
        0x90,
        0x83, 0xC0, 0x64,
        0x48, 0x83, 0xC4, 0x28,
        0xC3
    };
    RtlCopyMemory(Ctx->TargetPage1Va, origBytes, sizeof(origBytes));

    RtlCopyMemory(Ctx->ShadowPage1Va, Ctx->TargetPage1Va, PAGE_SIZE);
    Ctx->ShadowPage1Va[0] = 0xFF;
    Ctx->ShadowPage1Va[1] = 0x25;
    *(ULONG*)(Ctx->ShadowPage1Va + 2) = 0x00000000;
    *(ULONG64*)(Ctx->ShadowPage1Va + 6) = detour1Va;

    RtlCopyMemory(Ctx->TrampolinePageVa, origBytes, 14);
    Ctx->TrampolinePageVa[14] = 0xFF;
    Ctx->TrampolinePageVa[15] = 0x25;
    *(ULONG*)(Ctx->TrampolinePageVa + 16) = 0x00000000;
    *(ULONG64*)(Ctx->TrampolinePageVa + 20) = target1Va + 14;

    PUCHAR d = Ctx->TrampolinePageVa + 0x100;
    ULONG idx = 0;
    d[idx++] = 0x48; d[idx++] = 0x83; d[idx++] = 0xEC; d[idx++] = 0x28;
    d[idx++] = 0x48; d[idx++] = 0xB8; *(ULONG64*)(d + idx) = target1Va; idx += 8;
    d[idx++] = 0x8B; d[idx++] = 0x38; // mov edi, [target1Va] (自檢讀取乾淨指令)
    d[idx++] = 0x48; d[idx++] = 0xB8; *(ULONG64*)(d + idx) = trampolineVa; idx += 8;
    d[idx++] = 0xFF; d[idx++] = 0xD0; // call trampoline
    d[idx++] = 0x05; *(ULONG*)(d + idx) = 500; idx += 4;
    d[idx++] = 0x48; d[idx++] = 0x83; d[idx++] = 0xC4; d[idx++] = 0x28;
    d[idx++] = 0xC3;

    // --- 頁面組 #2：獨立的第二個雙視圖頁面 (ReadPage2 vs ExecPage2) ---
    *(ULONG*)Ctx->ReadPage2Va = 0x55667788;
    Ctx->ExecPage2Va[0] = 0x41; Ctx->ExecPage2Va[1] = 0xB8; // mov r8d, 0xAABBCCDD
    *(ULONG*)(Ctx->ExecPage2Va + 2) = 0xAABBCCDD;
    Ctx->ExecPage2Va[6] = 0xC3; // ret

    // --- Guest 主入口程式 ---
    // 1. 呼叫 TargetFunc1(10) -> 回傳 610 存入 ESI，自檢讀取存入 EDI
    // 2. 呼叫 Page2 -> 在 ExecNpt 下執行並將 0xAABBCCDD 存入 R8D
    // 3. 執行 RDMSR(0xC0000080) -> 將 Guest 看到的 EFER 低 32 位存入 R9D (驗證 Bit 12 已隱藏)
    // 4. VMMCALL 退出
    PUCHAR m = Ctx->GuestMainCodeVa;
    idx = 0;
    m[idx++] = 0xB9; *(ULONG*)(m + idx) = 10; idx += 4;
    m[idx++] = 0x48; m[idx++] = 0xB8; *(ULONG64*)(m + idx) = target1Va; idx += 8;
    m[idx++] = 0xFF; m[idx++] = 0xD0;
    m[idx++] = 0x89; m[idx++] = 0xC6; // mov esi, eax

    m[idx++] = 0x48; m[idx++] = 0xB8; *(ULONG64*)(m + idx) = page2Va; idx += 8;
    m[idx++] = 0xFF; m[idx++] = 0xD0; // call page2Va (觸發第 5 次 #NPF 與 #DB)

    m[idx++] = 0xB9; *(ULONG*)(m + idx) = MSR_EFER; idx += 4; // mov ecx, 0xC0000080
    m[idx++] = 0x0F; m[idx++] = 0x32; // rdmsr (觸發 VMEXIT_MSR)
    m[idx++] = 0x41; m[idx++] = 0x89; m[idx++] = 0xC1; // mov r9d, eax

    m[idx++] = 0x0F; m[idx++] = 0x01; m[idx++] = 0xD9; // vmmcall
}

// ================= 8. 全核心進階閉環驗證 =================
NTSTATUS ExecuteAdvancedSvmVerification(SVM_DIAG_SUMMARY* Summary) {
    ULONG maxAsid = 0;
    NTSTATUS status = RunPreflightDiagnostic(&maxAsid);
    if (!NT_SUCCESS(status)) return status;

    DIAG_VM_CONTEXT ctx;
    if (!AllocateDiagVmContext(&ctx)) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    SetupAdvancedControlledWorkload(&ctx);

    // 動態拆分兩個可能跨 2MB 邊界的獨立頁面，並分別配置雙視圖 PTE
    PULONG64 readPte1 = DynamicSplit2MbTo4KbAndGetPte(&ctx.ReadNpt, ctx.TargetPage1Pa);
    PULONG64 execPte1 = DynamicSplit2MbTo4KbAndGetPte(&ctx.ExecNpt, ctx.TargetPage1Pa);
    PULONG64 readPte2 = DynamicSplit2MbTo4KbAndGetPte(&ctx.ReadNpt, ctx.ReadPage2Pa);
    PULONG64 execPte2 = DynamicSplit2MbTo4KbAndGetPte(&ctx.ExecNpt, ctx.ReadPage2Pa);

    if (!readPte1 || !execPte1 || !readPte2 || !execPte2) {
        FreeDiagVmContext(&ctx);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    *readPte1 = ctx.TargetPage1Pa | NPT_PRESENT | NPT_WRITE | NPT_USER | NPT_NX;
    *execPte1 = ctx.ShadowPage1Pa | NPT_PRESENT | NPT_WRITE | NPT_USER;

    *readPte2 = ctx.ReadPage2Pa | NPT_PRESENT | NPT_WRITE | NPT_USER | NPT_NX;
    *execPte2 = ctx.ExecPage2Pa | NPT_PRESENT | NPT_WRITE | NPT_USER;

    ULONG totalCores = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    USHORT groupCount = KeQueryActiveGroupCount();

    if (Summary) {
        RtlZeroMemory(Summary, sizeof(SVM_DIAG_SUMMARY));
        Summary->TotalCores = totalCores;
        Summary->GroupCount = groupCount;
        Summary->MaxAsid = maxAsid;
    }

    ULONG passedCount = 0;

    for (ULONG i = 0; i < totalCores; i++) {
        PROCESSOR_NUMBER targetProc = { 0 };
        GROUP_AFFINITY targetAffinity = { 0 }, oldAffinity = { 0 };

        status = KeGetProcessorNumberFromIndex(i, &targetProc);
        if (!NT_SUCCESS(status)) break;

        targetAffinity.Group = targetProc.Group;
        targetAffinity.Mask = (1ULL << targetProc.Number);
        KeSetSystemGroupAffinityThread(&targetAffinity, &oldAffinity);

        ULONG globalCoreIdx = KeGetProcessorIndexFromNumber(&targetProc);

        ctx.IsInExecView = FALSE;
        ctx.NormalExitObserved = FALSE;
        ctx.NpfSwitchCount = 0;
        ctx.DbRestoreCount = 0;
        ctx.MsrInterceptCount = 0;
        ctx.ObservedFinalResult = 0;
        ctx.ObservedFirstDword = 0;
        ctx.ObservedPage2ExecVal = 0;
        ctx.ObservedGuestEferLow = 0xFFFFFFFF;
        RtlZeroMemory(ctx.GuestVmcbVa, PAGE_SIZE);
        RtlZeroMemory(ctx.HostVmcbVa, PAGE_SIZE);

        ULONG64 origEfer = __readmsr(MSR_EFER);
        ULONG64 origHsave = __readmsr(MSR_VM_HSAVE_PA);

        if (!(origEfer & EFER_SVME)) {
            VMCB* vmcb = ctx.GuestVmcbVa;
            vmcb->Control.MsrpmBasePa = ctx.MsrpmPa;
            vmcb->Control.IopmBasePa = ctx.IopmPa;
            vmcb->Control.InterceptMisc1 = INTERCEPT_CPUID | INTERCEPT_MSR_PROT;
            vmcb->Control.InterceptMisc2 = INTERCEPT_VMRUN | INTERCEPT_VMMCALL;
            vmcb->Control.GuestAsid = 1;
            vmcb->Control.TlbControl = 1;
            vmcb->Control.NestedControl = NP_ENABLE;
            vmcb->Control.NestedCr3 = ctx.ReadNpt.Pml4Pa;

            DESCRIPTOR_TABLE_REGISTER gdtr = { 0 }, idtr = { 0 };
            SvmSgdt(&gdtr);
            __sidt(&idtr);

            FillSegmentFromCurrentGdt(&vmcb->StateSave.Cs, SvmReadCs(), gdtr.Base);
            FillSegmentFromCurrentGdt(&vmcb->StateSave.Ss, SvmReadSs(), gdtr.Base);
            FillSegmentFromCurrentGdt(&vmcb->StateSave.Ds, SvmReadDs(), gdtr.Base);
            FillSegmentFromCurrentGdt(&vmcb->StateSave.Es, SvmReadEs(), gdtr.Base);
            FillSegmentFromCurrentGdt(&vmcb->StateSave.Tr, SvmStr(), gdtr.Base);

            vmcb->StateSave.Gdtr.Base = gdtr.Base;
            vmcb->StateSave.Gdtr.Limit = gdtr.Limit;
            vmcb->StateSave.Idtr.Base = idtr.Base;
            vmcb->StateSave.Idtr.Limit = idtr.Limit;

            vmcb->StateSave.Cr0 = __readcr0();
            vmcb->StateSave.Cr3 = __readcr3();
            vmcb->StateSave.Cr4 = __readcr4();
            vmcb->StateSave.Efer = origEfer | EFER_SVME;
            vmcb->StateSave.GPat = __readmsr(MSR_PAT);
            vmcb->StateSave.Rflags = 0x2;
            vmcb->StateSave.Rip = (ULONG64)ctx.GuestMainCodeVa;
            vmcb->StateSave.Rsp = (ULONG64)ctx.GuestStackVa + PAGE_SIZE - 0x28;

            __writemsr(MSR_EFER, origEfer | EFER_SVME);
            __writemsr(MSR_VM_HSAVE_PA, ctx.HostSavePa);

            g_ActiveContext = &ctx;
            SvmExecuteControlledGuest(ctx.GuestVmcbVa, ctx.GuestVmcbPa, ctx.HostVmcbPa);
            g_ActiveContext = nullptr;

            __writemsr(MSR_VM_HSAVE_PA, origHsave);
            __writemsr(MSR_EFER, origEfer);
            _enable();
        }

        KeRevertToUserGroupAffinityThread(&oldAffinity);

        BOOLEAN eferSvmeHidden = ((ctx.ObservedGuestEferLow & (ULONG)EFER_SVME) == 0);
        BOOLEAN corePassed = ctx.NormalExitObserved &&
            (ctx.ObservedFinalResult == 610) &&
            (ctx.ObservedFirstDword == 0x244C8948) &&
            (ctx.ObservedPage2ExecVal == 0xAABBCCDD) &&
            eferSvmeHidden &&
            (ctx.MsrInterceptCount == 1) &&
            (ctx.NpfSwitchCount == 6) &&
            (ctx.DbRestoreCount == 6);

        if (corePassed) passedCount++;

        if (Summary && globalCoreIdx < MAX_REPORTED_CORES) {
            CORE_DIAG_RECORD* rec = &Summary->Cores[globalCoreIdx];
            rec->GlobalIndex = globalCoreIdx;
            rec->Group = targetProc.Group;
            rec->Number = targetProc.Number;
            rec->Passed = corePassed;
            rec->ObservedFirstDword = ctx.ObservedFirstDword;
            rec->ObservedFinalResult = ctx.ObservedFinalResult;
            rec->ObservedPage2ExecVal = ctx.ObservedPage2ExecVal;
            rec->ObservedGuestEferLow = ctx.ObservedGuestEferLow;
            rec->NpfSwitchCount = ctx.NpfSwitchCount;
            rec->DbRestoreCount = ctx.DbRestoreCount;
            rec->MsrInterceptCount = ctx.MsrInterceptCount;
        }

        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[SvmDiag] 核心 #%lu (G%hu:N%hhu) -> %s | P1讀取=0x%08X | P1回傳=%lu | P2執行=0x%08X | GuestEFER=0x%08X (SVME隱藏=%s) | #NPF=%lu | #DB=%lu\n",
            globalCoreIdx, targetProc.Group, targetProc.Number,
            corePassed ? "通過" : "失敗",
            ctx.ObservedFirstDword, ctx.ObservedFinalResult,
            ctx.ObservedPage2ExecVal, ctx.ObservedGuestEferLow,
            eferSvmeHidden ? "是" : "否",
            ctx.NpfSwitchCount, ctx.DbRestoreCount);
    }

    if (Summary) {
        Summary->PassedCores = passedCount;
    }

    FreeDiagVmContext(&ctx);
    return (passedCount == totalCores) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

// ================= 9. 驅動派遣與生命週期管理 =================
NTSTATUS SvmDeviceCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS SvmDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR infoBytes = 0;

    switch (irpSp->Parameters.DeviceIoControl.IoControlCode) {
    case IOCTL_SVM_PREFLIGHT_CHECK:
        status = RunPreflightDiagnostic(nullptr);
        break;

    case IOCTL_SVM_VERIFY_ADVANCED_SVM: {
        ULONG outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
        if (outLen >= sizeof(SVM_DIAG_SUMMARY) && Irp->AssociatedIrp.SystemBuffer != nullptr) {
            SVM_DIAG_SUMMARY* summary = (SVM_DIAG_SUMMARY*)Irp->AssociatedIrp.SystemBuffer;
            status = ExecuteAdvancedSvmVerification(summary);
            infoBytes = sizeof(SVM_DIAG_SUMMARY);
        }
        else {
            status = ExecuteAdvancedSvmVerification(nullptr);
        }
        break;
    }

    default:
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = infoBytes;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNICODE_STRING symLink = RTL_CONSTANT_STRING(SVM_SYMBOLIC_NAME);
    IoDeleteSymbolicLink(&symLink);
    if (DriverObject->DeviceObject) IoDeleteDevice(DriverObject->DeviceObject);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[SvmDiag] 驅動已完整清理並安全卸載。\n");
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);
    UNICODE_STRING devName = RTL_CONSTANT_STRING(SVM_DEVICE_NAME);
    UNICODE_STRING symLink = RTL_CONSTANT_STRING(SVM_SYMBOLIC_NAME);
    PDEVICE_OBJECT deviceObject = nullptr;

    NTSTATUS status = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &deviceObject);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&symLink, &devName);
    if (!NT_SUCCESS(status)) { IoDeleteDevice(deviceObject); return status; }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = SvmDeviceCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = SvmDeviceCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = SvmDeviceControl;
    DriverObject->DriverUnload = DriverUnload;

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[SvmDiag] 驅動已安全載入 (待機模式)。支援動態多頁面 NPT 與 MSR_EFER 透明隱藏驗證。\n");
    return STATUS_SUCCESS;
}
