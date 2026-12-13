#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <cstdint>
#include <cstring>

namespace
{
    bool PatchBytes(
        uintptr_t imageBase,
        DWORD imageSize,
        uintptr_t rva,
        const unsigned char* original,
        const unsigned char* patched,
        SIZE_T size)
    {
        if (rva > imageSize || size > imageSize - rva)
            return false;

        auto* address = reinterpret_cast<unsigned char*>(imageBase + rva);

        if (std::memcmp(address, patched, size) == 0)
            return true;

        if (std::memcmp(address, original, size) != 0)
            return false;

        DWORD oldProtect = 0;
        if (!VirtualProtect(address, size, PAGE_EXECUTE_READWRITE, &oldProtect))
            return false;

        std::memcpy(address, patched, size);
        FlushInstructionCache(GetCurrentProcess(), address, size);

        DWORD ignored = 0;
        const BOOL restored = VirtualProtect(address, size, oldProtect, &ignored);
        return restored != FALSE;
    }

    bool GetImageSize(uintptr_t imageBase, DWORD& imageSize)
    {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(imageBase);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
            return false;

        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
            imageBase + static_cast<uintptr_t>(dos->e_lfanew));

        if (nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
            return false;

        imageSize = nt->OptionalHeader.SizeOfImage;
        return imageSize != 0;
    }

    DWORD WINAPI PatchWorker(void*)
    {
        const uintptr_t imageBase = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
        if (imageBase == 0)
            return 1;

        DWORD imageSize = 0;
        if (!GetImageSize(imageBase, imageSize))
            return 2;

        static constexpr unsigned char p1Old[] = { 0x76, 0x19 };
        static constexpr unsigned char p1New[] = { 0xEB, 0x19 };

        static constexpr unsigned char p2Old[] = { 0x40, 0x80, 0xCD, 0x08 };
        static constexpr unsigned char p2New[] = { 0x90, 0x90, 0x90, 0x90 };

        static constexpr unsigned char p3Old[] = { 0x54, 0x06, 0x00, 0x00 };
        static constexpr unsigned char p3New[] = { 0xFF, 0x1F, 0x00, 0x00 };

        static constexpr unsigned char p4Old[] = {
            0x0F, 0x87, 0x37, 0x02, 0x00, 0x00
        };
        static constexpr unsigned char p4New[] = {
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90
        };

        static constexpr unsigned char p5Old[] = { 0x6C, 0x11, 0x00, 0x00 };
        static constexpr unsigned char p5New[] = { 0xFF, 0x1F, 0x00, 0x00 };

        const bool p1 = PatchBytes(
            imageBase, imageSize, 0x0053BBA6,
            p1Old, p1New, sizeof(p1Old));

        const bool p2 = PatchBytes(
            imageBase, imageSize, 0x005329B6,
            p2Old, p2New, sizeof(p2Old));

        const bool p3 = PatchBytes(
            imageBase, imageSize, 0x016CB6DF,
            p3Old, p3New, sizeof(p3Old));

        const bool p4 = PatchBytes(
            imageBase, imageSize, 0x016CBBD2,
            p4Old, p4New, sizeof(p4Old));

        const bool p5 = PatchBytes(
            imageBase, imageSize, 0x016B0447,
            p5Old, p5New, sizeof(p5Old));

        return (p1 && p2 && p3 && p4 && p5) ? 0 : 3;
    }
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(module);

        HANDLE thread = CreateThread(nullptr, 0, PatchWorker, nullptr, 0, nullptr);
        if (thread != nullptr)
            CloseHandle(thread);
    }

    return TRUE;
}
