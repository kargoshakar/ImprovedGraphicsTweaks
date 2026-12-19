#pragma once

#include <Windows.h>
#include <cstddef>
#include <cstdint>

#ifndef IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
#define IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING 0
#endif

namespace ImprovedGraphicsTweaks
{
    enum class BuildId : std::uint8_t
    {
        Unknown = 0,
        SteamMainGame,
        SteamMooncrash,
        GOGMainGame,
        GOGMooncrash,
        EGSMainGame,
        EGSMooncrash
    };

    // A method's build-specific vtable location, implementation RVA and
    // optional machine-code fingerprint live together in the build profile.
    // A null fingerprint means that only the vtable slot and exact RVA are
    // validated. This is retained only for the already verified base-game
    // GetGlobalEnvironment getter; all other profile methods require fingerprints.
    struct MethodProfile
    {
        std::uintptr_t vtableByteOffset = 0;
        std::uintptr_t rva = 0;
        const BYTE* fingerprint = nullptr;
        std::size_t fingerprintSize = 0;
    };

    struct BuildProfile
    {
        BuildId id = BuildId::Unknown;
        const wchar_t* moduleName = nullptr;
        const char* displayName = nullptr;
        const char* sha256Hex = nullptr;

        // SSystemGlobalEnvironment layout.
        std::uintptr_t gEnvRva = 0;
        std::uintptr_t consoleOffset = 0;
        std::uintptr_t systemOffset = 0;
        std::uintptr_t rendererOffset = 0;

        // Engine methods and object vtables for this exact binary.
        MethodProfile consoleGetCVar{};
        std::uintptr_t systemVtableRva = 0;
        MethodProfile systemGetGlobalEnvironment{};
        MethodProfile systemUpdate{};
        MethodProfile cvarGetFVal{};
        MethodProfile cvarSetFloat{};

        // User-config policy. Bounds are inclusive.
        const char* fovCVarName = nullptr;
        float minimumFov = 50.0f;
        float maximumFov = 100.0f;
        const wchar_t* gameConfigRelativePath = nullptr;
    };

    // Starts one bounded startup identification pass. Exact SHA-256 matched
    // profiles share the same config, engine-validation and one-shot hook
    // pipeline. Build-specific values live only in the profile catalog.
    // GetCVar/GetFVal are called once on the game thread. Set(float) is called
    // at most once, only for a valid effective config value that differs from
    // the engine. Missing/invalid config never causes a fallback assignment.
    void StartBuildDetection() noexcept;
}
