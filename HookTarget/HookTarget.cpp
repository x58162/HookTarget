#include <Windows.h>
#include <TlHelp32.h>
#include <cstdint>
#include <iostream>
#include <iomanip>
#include <string>
#include <cstring>
#include <vector>
#include <limits>

namespace
{
    constexpr wchar_t kTargetExe[] = L"CRC.exe";
    constexpr SIZE_T kChunkSize = 1u << 20;

    struct Candidate
    {
        std::uintptr_t address;
        std::int32_t value;
    };

    DWORD FindTargetPid()
    {
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE)
            return 0;

        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        DWORD pid = 0;
        if (Process32FirstW(snapshot, &entry))
        {
            do
            {
                if (_wcsicmp(entry.szExeFile, kTargetExe) == 0)
                {
                    pid = entry.th32ProcessID;
                    break;
                }
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
        return pid;
    }

    bool IsReadable(DWORD protect)
    {
        if (protect & (PAGE_GUARD | PAGE_NOACCESS))
            return false;
        const DWORD base = protect & 0xFF;
        return base == PAGE_READONLY || base == PAGE_READWRITE ||
               base == PAGE_WRITECOPY || base == PAGE_EXECUTE_READ ||
               base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
    }

    std::vector<Candidate> ScanInt32(HANDLE process, std::int32_t wanted)
    {
        std::vector<Candidate> found;
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        std::uintptr_t address = reinterpret_cast<std::uintptr_t>(si.lpMinimumApplicationAddress);
        const std::uintptr_t maximum = reinterpret_cast<std::uintptr_t>(si.lpMaximumApplicationAddress);

        while (address < maximum)
        {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)))
                break;

            const auto regionBase = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
            const auto regionEnd = regionBase + mbi.RegionSize;
            if (mbi.State == MEM_COMMIT && IsReadable(mbi.Protect))
            {
                for (std::uintptr_t cursor = regionBase; cursor < regionEnd; )
                {
                    const SIZE_T request = static_cast<SIZE_T>(
                        (regionEnd - cursor) < kChunkSize ? (regionEnd - cursor) : kChunkSize);
                    std::vector<std::uint8_t> buffer(request);
                    SIZE_T bytesRead = 0;
                    if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(cursor),
                                          buffer.data(), request, &bytesRead) && bytesRead >= sizeof(std::int32_t))
                    {
                        for (SIZE_T offset = 0; offset + sizeof(std::int32_t) <= bytesRead; offset += alignof(std::int32_t))
                        {
                            std::int32_t value = 0;
                            memcpy(&value, buffer.data() + offset, sizeof(value));
                            if (value == wanted)
                                found.push_back({ cursor + offset, value });
                        }
                    }
                    if (request == 0)
                        break;
                    cursor += request;
                }
            }
            if (regionEnd <= address)
                break;
            address = regionEnd;
        }
        return found;
    }

    bool WriteInt32(HANDLE process, std::uintptr_t address, std::int32_t value)
    {
        SIZE_T written = 0;
        return WriteProcessMemory(process, reinterpret_cast<LPVOID>(address),
                                  &value, sizeof(value), &written) && written == sizeof(value);
    }
}

int main()
{
    std::cout << "=== HookTarget - CRC.exe Memory Scanner ===\n"
              << "Target is intentionally restricted to CRC.exe.\n";

    const DWORD pid = FindTargetPid();
    if (!pid)
    {
        std::cout << "CRC.exe not found. Start CRC.exe first.\n";
        return 1;
    }

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ |
                                 PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    if (!process)
    {
        std::cout << "OpenProcess failed. Win32=" << GetLastError() << "\n";
        return 2;
    }

    std::cout << "Attached CRC.exe PID: " << pid << "\n"
              << "Enter the exact current HP value to scan (initial value: 1000): ";
    std::int32_t searchValue = 0;
    if (!(std::cin >> searchValue))
    {
        CloseHandle(process);
        return 3;
    }

    std::cout << "Scanning committed readable memory...\n";
    const auto candidates = ScanInt32(process, searchValue);
    std::cout << "Scan complete. Matches: " << candidates.size() << "\n";
    if (candidates.empty())
    {
        CloseHandle(process);
        return 4;
    }

    const std::size_t displayCount = candidates.size() < 64 ? candidates.size() : 64;
    for (std::size_t i = 0; i < displayCount; ++i)
        std::cout << "[" << i << "] 0x" << std::hex << candidates[i].address
                  << std::dec << " = " << candidates[i].value << "\n";
    if (candidates.size() > displayCount)
        std::cout << "(Showing first 64 matches; total " << candidates.size() << ")\n";

    std::cout << "Select match index: ";
    std::size_t index = 0;
    if (!(std::cin >> index) || index >= displayCount)
    {
        std::cout << "Invalid index.\n";
        CloseHandle(process);
        return 5;
    }

    std::cout << "Replacement HP value: ";
    std::int32_t replacement = 0;
    if (!(std::cin >> replacement))
    {
        CloseHandle(process);
        return 6;
    }

    const auto selected = candidates[index];
    if (!WriteInt32(process, selected.address, replacement))
    {
        std::cout << "WriteProcessMemory failed. Win32=" << GetLastError() << "\n";
        CloseHandle(process);
        return 7;
    }

    std::int32_t verify = 0;
    SIZE_T bytesRead = 0;
    const bool readBack = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(selected.address),
                                            &verify, sizeof(verify), &bytesRead) &&
                          bytesRead == sizeof(verify);
    std::cout << (readBack && verify == replacement ? "WRITE PASS" : "WRITE VERIFY FAILED") << "\n"
              << "PID       : " << pid << "\n"
              << "HP address: 0x" << std::hex << selected.address << std::dec << "\n"
              << "Old value : " << selected.value << "\n"
              << "New value : " << replacement << "\n"
              << "Read-back : " << (readBack ? std::to_string(verify) : "unavailable") << "\n";

    CloseHandle(process);
    return readBack && verify == replacement ? 0 : 8;
}
