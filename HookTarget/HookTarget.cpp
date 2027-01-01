#include <Windows.h>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>

namespace
{
    volatile int g_originalHp = 100;
    volatile int g_shadowHp = 999;
    bool g_shadowEnabled = true;
    std::mutex g_stateMutex;

    struct ReadResponse
    {
        int readValue;
        int originalValue;
        int shadowEnabled;
    };

    std::wstring MakePipeName(DWORD pid)
    {
        return L"\\\\.\\pipe\\HookTargetDualView-" + std::to_wstring(pid);
    }

    int ReadHpForCooperativeConsumer()
    {
        std::lock_guard<std::mutex> lock(g_stateMutex);
        return g_shadowEnabled ? g_shadowHp : g_originalHp;
    }

    void RunPipeServer(DWORD pid)
    {
        const std::wstring pipeName = MakePipeName(pid);
        for (;;)
        {
            HANDLE pipe = CreateNamedPipeW(
                pipeName.c_str(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                sizeof(ReadResponse),
                64,
                0,
                nullptr);

            if (pipe == INVALID_HANDLE_VALUE)
                return;

            const BOOL connected = ConnectNamedPipe(pipe, nullptr)
                ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
            if (connected)
            {
                char request[32] = {};
                DWORD bytesRead = 0;
                if (ReadFile(pipe, request, sizeof(request) - 1, &bytesRead, nullptr)
                    && bytesRead >= 4 && std::string(request, bytesRead).find("READ") == 0)
                {
                    ReadResponse response{};
                    {
                        std::lock_guard<std::mutex> lock(g_stateMutex);
                        response.originalValue = g_originalHp;
                        response.shadowEnabled = g_shadowEnabled ? 1 : 0;
                        response.readValue = g_shadowEnabled ? g_shadowHp : g_originalHp;
                    }
                    DWORD bytesWritten = 0;
                    WriteFile(pipe, &response, sizeof(response), &bytesWritten, nullptr);
                }
            }
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
        }
    }

    int RunConsumer(DWORD serverPid)
    {
        const std::wstring pipeName = MakePipeName(serverPid);
        HANDLE pipe = CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE,
                                  0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (pipe == INVALID_HANDLE_VALUE)
        {
            std::cerr << "Connect to HookTarget failed. Win32=" << GetLastError() << "\n";
            return 2;
        }

        const char request[] = "READ";
        DWORD bytesWritten = 0;
        if (!WriteFile(pipe, request, sizeof(request) - 1, &bytesWritten, nullptr))
        {
            std::cerr << "Send request failed. Win32=" << GetLastError() << "\n";
            CloseHandle(pipe);
            return 3;
        }

        ReadResponse response{};
        DWORD bytesRead = 0;
        const BOOL ok = ReadFile(pipe, &response, sizeof(response), &bytesRead, nullptr);
        CloseHandle(pipe);
        if (!ok || bytesRead != sizeof(response))
        {
            std::cerr << "Read response failed or incomplete. Win32=" << GetLastError() << "\n";
            return 4;
        }

        std::cout << "Cross-process cooperative read PASS\n"
                  << "Server PID       : " << serverPid << "\n"
                  << "Consumer PID     : " << GetCurrentProcessId() << "\n"
                  << "Consumer Read HP : " << response.readValue << "\n"
                  << "Original HP      : " << response.originalValue << "\n"
                  << "Read view        : " << (response.shadowEnabled ? "Shadow" : "Original") << "\n";
        return 0;
    }
}

int main(int argc, char** argv)
{
    if (argc == 3 && std::string(argv[1]) == "--consumer")
    {
        try
        {
            return RunConsumer(static_cast<DWORD>(std::stoul(argv[2])));
        }
        catch (...)
        {
            std::cerr << "Invalid server PID.\n";
            return 1;
        }
    }

    const DWORD processId = GetCurrentProcessId();
    std::thread pipeServer(RunPipeServer, processId);
    pipeServer.detach();

    std::cout << "=== HookTarget Cooperative Dual-View Demo ===\n";
    std::cout << "PID              : " << processId << "\n";
    std::cout << "Original HP addr : 0x" << std::hex
              << reinterpret_cast<std::uintptr_t>(&g_originalHp) << std::dec << "\n";
    std::cout << "Original HP      : " << g_originalHp << "\n";
    std::cout << "Shadow HP        : " << g_shadowHp << "\n";
    std::cout << "Read redirection : ON (cooperative reader)\n";
    std::cout << "Named pipe       : " << "\\\\.\\pipe\\HookTargetDualView-" << processId << "\n";
    std::cout << "--------------------------------------------\n";

    for (;;)
    {
        std::cout << "\n1. Read through cooperative reader (main thread)\n"
                  << "2. Set Shadow HP\n"
                  << "3. Read original HP directly\n"
                  << "4. Toggle cooperative redirection\n"
                  << "5. Read through cooperative reader (new native worker thread)\n"
                  << "6. Show command for separate Consumer process\n"
                  << "0. Exit\n"
                  << "Select: ";

        std::string line;
        if (!std::getline(std::cin, line))
            break;

        try
        {
            const int choice = std::stoi(line);
            switch (choice)
            {
            case 1:
                std::cout << "Main-thread Consumer Read HP : " << ReadHpForCooperativeConsumer()
                          << "\nOriginal HP                  : " << g_originalHp << "\n";
                break;

            case 2:
            {
                std::cout << "New Shadow HP: ";
                std::string valueLine;
                if (!std::getline(std::cin, valueLine))
                    return 0;
                const int newValue = std::stoi(valueLine);
                {
                    std::lock_guard<std::mutex> lock(g_stateMutex);
                    g_shadowHp = newValue;
                }
                std::cout << "Shadow updated    : " << g_shadowHp
                          << "\nOriginal unchanged: " << g_originalHp << "\n";
                break;
            }

            case 3:
                std::cout << "Original HP      : " << g_originalHp << "\n";
                break;

            case 4:
            {
                bool enabled = false;
                {
                    std::lock_guard<std::mutex> lock(g_stateMutex);
                    g_shadowEnabled = !g_shadowEnabled;
                    enabled = g_shadowEnabled;
                }
                std::cout << "Read redirection : " << (enabled ? "ON" : "OFF") << "\n"
                          << "Main-thread Read : " << ReadHpForCooperativeConsumer()
                          << "\nOriginal HP      : " << g_originalHp << "\n";
                break;
            }

            case 5:
            {
                int workerRead = 0;
                DWORD workerTid = 0;
                std::thread worker([&]()
                {
                    workerTid = GetCurrentThreadId();
                    workerRead = ReadHpForCooperativeConsumer();
                });
                worker.join();

                std::cout << "Worker-thread read PASS\n"
                          << "Worker TID       : " << workerTid << "\n"
                          << "Worker Read HP   : " << workerRead << "\n"
                          << "Original HP      : " << g_originalHp << "\n"
                          << "Read view        : "
                          << (g_shadowEnabled ? "Shadow" : "Original") << "\n";
                break;
            }

            case 6:
                std::cout << "Open a second terminal and run:\n"
                          << "HookTarget.exe --consumer " << processId << "\n";
                break;

            case 0:
                return 0;

            default:
                std::cout << "Unknown selection.\n";
                break;
            }
        }
        catch (...)
        {
            std::cout << "Invalid input. Please enter a number.\n";
        }
    }
    return 0;
}
