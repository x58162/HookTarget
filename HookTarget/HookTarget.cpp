#include <Windows.h>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>

// Cooperative read-view demo:
// originalHp remains the backing value. The explicit consumer read boundary
// returns shadowHp while redirection is enabled. This is not a process-wide
// hook or transparent interception of arbitrary Windows threads/processes.
__declspec(noinline)
int ReadHpForCooperativeConsumer(const volatile int* originalHp,
                                 const volatile int* shadowHp,
                                 bool shadowEnabled)
{
    return shadowEnabled ? *shadowHp : *originalHp;
}

int main()
{
    volatile int originalHp = 100;
    volatile int shadowHp = 999;
    bool shadowEnabled = true;

    std::cout << "=== HookTarget Cooperative Dual-View Demo ===\n";
    std::cout << "PID              : " << GetCurrentProcessId() << "\n";
    std::cout << "Original HP addr : 0x" << std::hex
              << reinterpret_cast<std::uintptr_t>(&originalHp) << std::dec << "\n";
    std::cout << "Original HP      : " << originalHp << "\n";
    std::cout << "Shadow HP        : " << shadowHp << "\n";
    std::cout << "Read redirection : ON (cooperative reader)\n";
    std::cout << "--------------------------------------------\n";

    for (;;)
    {
        std::cout << "\n1. Read through cooperative reader (main thread)\n"
                  << "2. Set Shadow HP\n"
                  << "3. Read original HP directly\n"
                  << "4. Toggle cooperative redirection\n"
                  << "5. Read through cooperative reader (new native worker thread)\n"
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
                std::cout << "Main-thread Consumer Read HP : "
                          << ReadHpForCooperativeConsumer(&originalHp, &shadowHp, shadowEnabled)
                          << "\nOriginal HP                  : " << originalHp << "\n";
                break;

            case 2:
            {
                std::cout << "New Shadow HP: ";
                std::string valueLine;
                if (!std::getline(std::cin, valueLine))
                    return 0;
                shadowHp = std::stoi(valueLine);
                std::cout << "Shadow updated    : " << shadowHp
                          << "\nOriginal unchanged: " << originalHp << "\n";
                break;
            }

            case 3:
                std::cout << "Original HP      : " << originalHp << "\n";
                break;

            case 4:
                shadowEnabled = !shadowEnabled;
                std::cout << "Read redirection : "
                          << (shadowEnabled ? "ON" : "OFF") << "\n"
                          << "Main-thread Read : "
                          << ReadHpForCooperativeConsumer(&originalHp, &shadowHp, shadowEnabled)
                          << "\nOriginal HP      : " << originalHp << "\n";
                break;

            case 5:
            {
                int workerRead = 0;
                DWORD workerTid = 0;
                std::thread worker([&]()
                {
                    workerTid = GetCurrentThreadId();
                    workerRead = ReadHpForCooperativeConsumer(
                        &originalHp, &shadowHp, shadowEnabled);
                });
                worker.join();

                std::cout << "Worker-thread read PASS\n"
                          << "Worker TID       : " << workerTid << "\n"
                          << "Worker Read HP   : " << workerRead << "\n"
                          << "Original HP      : " << originalHp << "\n"
                          << "Read view        : "
                          << (shadowEnabled ? "Shadow" : "Original") << "\n";
                break;
            }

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
