#pragma once

#include <Windows.h>
#include <cstdint>

#include "BuildProfiles.h"
#include "GameConfig.h"

namespace ImprovedGraphicsTweaks
{
    // Installs a one-shot hook using only method layouts/fingerprints supplied
    // by the already matched BuildProfile. The first original ISystem::Update
    // callback looks up the configured CVar once, validates only GetFVal and
    // Set(float), then applies a valid differing config value at most once.
    // If GetCVar returns nullptr there is no retry. Missing/invalid config never
    // causes a fallback write. game.cfg is read-only.
    bool InstallSystemUpdateHook(
        const BuildProfile& profile,
        std::uintptr_t updateTargetAddress,
        std::uintptr_t consoleObjectAddress,
        std::uintptr_t getCVarFunctionAddress,
        std::uintptr_t engineImageBase,
        std::uint32_t engineImageSize,
        const GameConfigFovResult& gameConfigFov) noexcept;

    // Shared diagnostic bridge. Release builds compile logging calls out completely.
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
    void LogHookMessage(const char* message) noexcept;
#else
#define LogHookMessage(...) ((void)0)
#endif
}
