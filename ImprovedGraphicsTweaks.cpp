#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <dinput.h>

#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cwchar>
#include <mutex>

#include "BuildProfiles.h"
#include "D3D11SamplerFix.h"
#include "DiagnosticLog.h"

#ifndef IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX
#define IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX 0
#endif

// Prey (2017) is a 64-bit process. This proxy is intentionally x64-only.
static_assert(sizeof(void*) == 8, "ImprovedGraphicsTweaks must be built for x64.");

namespace
{
    using DirectInput8CreateFn = HRESULT(WINAPI*)(
        HINSTANCE, DWORD, REFIID, LPVOID*, LPUNKNOWN);
    using DllCanUnloadNowFn = HRESULT(WINAPI*)();
    using DllGetClassObjectFn = HRESULT(WINAPI*)(REFCLSID, REFIID, LPVOID*);
    using DllRegisterServerFn = HRESULT(WINAPI*)();
    using DllUnregisterServerFn = HRESULT(WINAPI*)();
    using GetdfDIJoystickFn = LPCDIDATAFORMAT(WINAPI*)();

    struct RealDInput8
    {
        HMODULE module = nullptr;
        DirectInput8CreateFn directInput8Create = nullptr;
        DllCanUnloadNowFn dllCanUnloadNow = nullptr;
        DllGetClassObjectFn dllGetClassObject = nullptr;
        DllRegisterServerFn dllRegisterServer = nullptr;
        DllUnregisterServerFn dllUnregisterServer = nullptr;
        GetdfDIJoystickFn getdfDIJoystick = nullptr;
    };

    RealDInput8 g_real;
    std::once_flag g_loadOnce;
    std::once_flag g_pinOnce;
    HMODULE g_selfModule = nullptr;
    bool g_selfPinned = false;
    DWORD g_loadError = ERROR_SUCCESS;

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING || IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX
    void LogProxyD3DMessage(const char* message) noexcept
    {
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
        ImprovedGraphicsTweaks::LogD3D11Message(message);
#else
        UNREFERENCED_PARAMETER(message);
#endif
    }

    // The D3D11 sampler-fix worker is scheduled from process attach, then runs
    // after the loader has released its lock. The first DirectInput export waits
    // briefly for it so the game cannot pass that startup boundary while the
    // D3D11 export hooks are still being installed.
    std::atomic<bool> g_earlyD3DBootstrapThreadScheduled{ false };
    std::atomic<bool> g_earlyD3DBootstrapFinished{ false };
    std::atomic<DWORD> g_earlyD3DBootstrapError{ ERROR_SUCCESS };
    constexpr DWORD kEarlyD3DBootstrapWaitMs = 5000;

    bool PinProxyModuleForProcessLifetime() noexcept;

    DWORD WINAPI EarlyD3D11BootstrapThread(void*) noexcept
    {
        if (!PinProxyModuleForProcessLifetime())
        {
            g_earlyD3DBootstrapError.store(ERROR_ACCESS_DENIED, std::memory_order_release);
            g_earlyD3DBootstrapFinished.store(true, std::memory_order_release);
            return 0;
        }

        LogProxyD3DMessage(
            "Early D3D11 bootstrap worker started from proxy process attach; running outside DllMain/loader lock.");
        ImprovedGraphicsTweaks::StartD3D11SamplerFix();
        g_earlyD3DBootstrapFinished.store(true, std::memory_order_release);
        return 0;
    }
#endif

    bool PinProxyModuleForProcessLifetime() noexcept
    {
        try
        {
            std::call_once(g_pinOnce, []() noexcept
            {
                HMODULE pinnedModule = nullptr;
                if (g_selfModule && GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                    reinterpret_cast<LPCWSTR>(g_selfModule),
                    &pinnedModule))
                {
                    g_selfPinned = true;
                }
            });
        }
        catch (...)
        {
            return false;
        }

        return g_selfPinned;
    }

    void LoadOriginalDInput8() noexcept
    {
        // Always load the genuine system copy by absolute path. Loading just
        // "dinput8.dll" here would resolve back to this proxy and recurse.
        wchar_t systemDirectory[MAX_PATH] = {};
        const UINT length = GetSystemDirectoryW(systemDirectory, MAX_PATH);
        if (length == 0 || length >= MAX_PATH)
        {
            g_loadError = GetLastError();
            if (g_loadError == ERROR_SUCCESS)
                g_loadError = ERROR_INSUFFICIENT_BUFFER;
            return;
        }

        constexpr wchar_t suffix[] = L"\\dinput8.dll";
        constexpr size_t suffixLength = (sizeof(suffix) / sizeof(suffix[0])) - 1;
        if (static_cast<size_t>(length) + suffixLength + 1 > MAX_PATH)
        {
            g_loadError = ERROR_INSUFFICIENT_BUFFER;
            return;
        }

        if (wcscat_s(systemDirectory, MAX_PATH, suffix) != 0)
        {
            g_loadError = ERROR_INSUFFICIENT_BUFFER;
            return;
        }

        HMODULE module = LoadLibraryW(systemDirectory);
        if (!module)
        {
            g_loadError = GetLastError();
            return;
        }

        g_real.module = module;
        g_real.directInput8Create = reinterpret_cast<DirectInput8CreateFn>(
            GetProcAddress(module, "DirectInput8Create"));
        g_real.dllCanUnloadNow = reinterpret_cast<DllCanUnloadNowFn>(
            GetProcAddress(module, "DllCanUnloadNow"));
        g_real.dllGetClassObject = reinterpret_cast<DllGetClassObjectFn>(
            GetProcAddress(module, "DllGetClassObject"));
        g_real.dllRegisterServer = reinterpret_cast<DllRegisterServerFn>(
            GetProcAddress(module, "DllRegisterServer"));
        g_real.dllUnregisterServer = reinterpret_cast<DllUnregisterServerFn>(
            GetProcAddress(module, "DllUnregisterServer"));
        g_real.getdfDIJoystick = reinterpret_cast<GetdfDIJoystickFn>(
            GetProcAddress(module, "GetdfDIJoystick"));

        // Do not fail the whole proxy if a rarely used export is absent on a
        // particular Windows build. Each wrapper checks its own function.
        g_loadError = ERROR_SUCCESS;
    }

    bool EnsureOriginalLoaded() noexcept
    {
        try
        {
            // The first exported API call loads System32\dinput8.dll.
            // This avoids doing LoadLibrary while the loader lock is held
            // inside DllMain.
            std::call_once(g_loadOnce, LoadOriginalDInput8);
        }
        catch (...)
        {
            g_loadError = ERROR_GEN_FAILURE;
            return false;
        }

        if (g_real.module)
        {
            // The detour callback lives in this proxy DLL. Pin the module before
            // installing any hook so COM/FreeLibrary cannot unload code that a
            // patched engine function may still call. If pinning fails, keep
            // DirectInput proxying functional but skip engine diagnostics/hooks.
            if (PinProxyModuleForProcessLifetime())
            {
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING || IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX
                if (g_earlyD3DBootstrapThreadScheduled.load(std::memory_order_acquire))
                {
                    const ULONGLONG waitStart = GetTickCount64();
                    while (!g_earlyD3DBootstrapFinished.load(std::memory_order_acquire) &&
                        (GetTickCount64() - waitStart) < kEarlyD3DBootstrapWaitMs)
                    {
                        Sleep(1);
                    }

                    if (!g_earlyD3DBootstrapFinished.load(std::memory_order_acquire))
                    {
                        LogProxyD3DMessage(
                            "Early D3D11 bootstrap did not finish within 5000 ms; continuing DirectInput startup without waiting further.");
                    }
                    else if (g_earlyD3DBootstrapError.load(std::memory_order_acquire) != ERROR_SUCCESS)
                    {
                        const DWORD error = g_earlyD3DBootstrapError.load(std::memory_order_relaxed);
                        char message[192]{};
                        sprintf_s(message, sizeof(message),
                            "Early D3D11 bootstrap worker could not pin the proxy module (Win32 error=%lu); retrying diagnostics at first DirectInput call.",
                            error);
                        LogProxyD3DMessage(message);
                        ImprovedGraphicsTweaks::StartD3D11SamplerFix();
                    }
                    else
                    {
                        LogProxyD3DMessage(
                            "Early D3D11 bootstrap worker completed its initialization attempt before the first DirectInput call was forwarded.");
                    }
                }
                else
                {
                    const DWORD error = g_earlyD3DBootstrapError.load(std::memory_order_acquire);
                    char message[192]{};
                    sprintf_s(message, sizeof(message),
                        "Early D3D11 bootstrap thread was not created (Win32 error=%lu); starting diagnostics at first DirectInput call.",
                        error);
                    LogProxyD3DMessage(message);
                    ImprovedGraphicsTweaks::StartD3D11SamplerFix();
                }
#else
                ImprovedGraphicsTweaks::StartD3D11SamplerFix();
#endif

                // Start one bounded build-identification pass after leaving
                // DllMain. Engine access is restricted to exact SHA-256-matched
                // profiles whose method/layout checks succeed.
                ImprovedGraphicsTweaks::StartBuildDetection();
            }
            else
            {
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
                OutputDebugStringA("ImprovedGraphicsTweaks: could not pin proxy DLL; engine hook is disabled.\r\n");
#endif
            }
            return true;
        }

        return false;
    }

    HRESULT ProxyFailure() noexcept
    {
        const DWORD error = (g_loadError == ERROR_SUCCESS)
            ? ERROR_PROC_NOT_FOUND
            : g_loadError;
        return HRESULT_FROM_WIN32(error);
    }
}

// DllMain performs no loading, file I/O, MinHook, or engine work. When AF or Debug diagnostics are enabled, it only schedules a worker.
BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    UNREFERENCED_PARAMETER(reserved);

    if (reason == DLL_PROCESS_ATTACH)
    {
        g_selfModule = instance;
        DisableThreadLibraryCalls(instance);

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING || IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX
        // Do not load D3D11 or initialize MinHook under the loader lock.
        // A short-lived worker is scheduled here and performs all diagnostics
        // after DLL_PROCESS_ATTACH has returned. The first DirectInput export
        // waits for this worker (bounded) before forwarding to System32.
        HANDLE worker = CreateThread(
            nullptr,
            0,
            EarlyD3D11BootstrapThread,
            nullptr,
            0,
            nullptr);
        if (worker)
        {
            g_earlyD3DBootstrapThreadScheduled.store(true, std::memory_order_release);
            CloseHandle(worker);
        }
        else
        {
            g_earlyD3DBootstrapError.store(GetLastError(), std::memory_order_release);
        }
#endif
    }

    return TRUE;
}

// Export names and ordinal values are defined in dinput8.def.
extern "C" HRESULT WINAPI DirectInput8Create(
    HINSTANCE hinst,
    DWORD dwVersion,
    REFIID riidltf,
    LPVOID* ppvOut,
    LPUNKNOWN punkOuter)
{
    if (!EnsureOriginalLoaded() || !g_real.directInput8Create)
        return ProxyFailure();

    return g_real.directInput8Create(hinst, dwVersion, riidltf, ppvOut, punkOuter);
}

extern "C" HRESULT WINAPI DllCanUnloadNow()
{
    if (!EnsureOriginalLoaded() || !g_real.dllCanUnloadNow)
        return ProxyFailure();

    return g_real.dllCanUnloadNow();
}

extern "C" HRESULT WINAPI DllGetClassObject(
    REFCLSID rclsid,
    REFIID riid,
    LPVOID* ppv)
{
    if (!EnsureOriginalLoaded() || !g_real.dllGetClassObject)
        return ProxyFailure();

    return g_real.dllGetClassObject(rclsid, riid, ppv);
}

extern "C" HRESULT WINAPI DllRegisterServer()
{
    if (!EnsureOriginalLoaded() || !g_real.dllRegisterServer)
        return ProxyFailure();

    return g_real.dllRegisterServer();
}

extern "C" HRESULT WINAPI DllUnregisterServer()
{
    if (!EnsureOriginalLoaded() || !g_real.dllUnregisterServer)
        return ProxyFailure();

    return g_real.dllUnregisterServer();
}

extern "C" LPCDIDATAFORMAT WINAPI GetdfDIJoystick()
{
    if (!EnsureOriginalLoaded() || !g_real.getdfDIJoystick)
        return nullptr;

    return g_real.getdfDIJoystick();
}
