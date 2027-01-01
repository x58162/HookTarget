#include <Windows.h>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <thread>
#include <atomic>
#include <string>

namespace
{
    alignas(4) volatile LONG g_hp = 1000;
    std::mutex g_crcMutex;
    std::uint32_t g_expectedCrc = 0;
    std::atomic<bool> g_running{ true };
    std::atomic<bool> g_detected{ false };

    std::uint32_t Crc32(const void* data, std::size_t size)
    {
        auto bytes = static_cast<const std::uint8_t*>(data);
        std::uint32_t crc = 0xFFFFFFFFu;
        for (std::size_t i = 0; i < size; ++i)
        {
            crc ^= bytes[i];
            for (int bit = 0; bit < 8; ++bit)
                crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
        return ~crc;
    }

    void RefreshExpectedCrc()
    {
        const LONG hp = InterlockedCompareExchange(&g_hp, 0, 0);
        g_expectedCrc = Crc32(&hp, sizeof(hp));
    }

    void Monitor()
    {
        while (g_running.load())
        {
            LONG hp = 0;
            bool mismatch = false;
            std::uint32_t actual = 0;
            {
                std::lock_guard<std::mutex> lock(g_crcMutex);
                hp = InterlockedCompareExchange(&g_hp, 0, 0);
                actual = Crc32(&hp, sizeof(hp));
                mismatch = actual != g_expectedCrc;
            }
            if (mismatch && !g_detected.exchange(true))
            {
                std::cout << "\n[CRC ALERT] HP memory changed outside the program! "
                          << "Current HP=" << hp
                          << " CRC=0x" << std::hex << actual << std::dec << "\n";
            }
            Sleep(200);
        }
    }
}

int main()
{
    {
        std::lock_guard<std::mutex> lock(g_crcMutex);
        RefreshExpectedCrc();
    }

    std::cout << "=== CRC HP Integrity Target ===\n"
              << "PID          : " << GetCurrentProcessId() << "\n"
              << "HP address   : 0x" << std::hex
              << reinterpret_cast<std::uintptr_t>(&g_hp) << std::dec << "\n"
              << "Initial HP   : " << InterlockedCompareExchange(&g_hp, 0, 0) << "\n"
              << "CRC32 monitor: ON (checks HP every 200 ms)\n"
              << "Press ENTER to apply an authorized -10 HP update.\n"
              << "External memory edits should trigger CRC ALERT.\n";

    std::thread monitor(Monitor);
    std::string line;
    while (g_running.load() && !g_detected.load())
    {
        if (!std::getline(std::cin, line))
            break;
        if (g_detected.load())
            break;

        LONG hp = 0;
        {
            std::lock_guard<std::mutex> lock(g_crcMutex);
            InterlockedExchangeAdd(&g_hp, -10);
            hp = InterlockedCompareExchange(&g_hp, 0, 0);
            g_expectedCrc = Crc32(&hp, sizeof(hp));
        }
        std::cout << "[APP UPDATE] HP=" << hp << " CRC baseline refreshed.\n";
        if (hp <= 0)
            std::cout << "[APP] HP reached zero.\n";
    }

    g_running.store(false);
    monitor.join();
    return 0;
}
