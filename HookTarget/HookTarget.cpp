#include <iostream>
#include <Windows.h>

// 加上 __declspec(noinline) 防止編譯器把這個小函式直接優化消失
__declspec(noinline) int TakeDamage(int currentHp, int damage) {
    return currentHp - damage;
}

int main() {
    int hp = 100;

    // 印出 TakeDamage 在記憶體中的實際位址，方便等一下用 x64dbg 尋找
    std::cout << "TakeDamage 函式位址: 0x" << std::hex << (void*)TakeDamage << std::dec << "\n";
    std::cout << "----------------------------------------\n";

    while (true) {
        std::cout << "目前血量: " << hp << " (按 Enter 鍵受到 10 點傷害)\n";
        std::cin.get();
        hp = TakeDamage(hp, 10);
    }

    return 0;
}