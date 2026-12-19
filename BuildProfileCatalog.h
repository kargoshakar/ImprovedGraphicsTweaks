#pragma once

#include <cstddef>

#include "BuildProfiles.h"

namespace ImprovedGraphicsTweaks
{
    // Returns a profile only when both the module basename and exact SHA-256
    // match. Unknown binaries must not be used for engine-memory access.
    std::size_t GetBuildProfileCount() noexcept;
    const BuildProfile* GetBuildProfileAt(std::size_t index) noexcept;

    const BuildProfile* FindBuildProfile(
        const wchar_t* moduleName,
        const char* sha256Hex) noexcept;
}
