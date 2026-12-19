#pragma once

#include <Windows.h>
#include <cstdint>

namespace ImprovedGraphicsTweaks
{
    enum class GameConfigStatus : std::uint8_t
    {
        NotChecked = 0,
        FoundValidValue,
        InvalidRelativePath,
        InvalidConfiguredRange,
        SavedGamesUnavailable,
        ConfigDirectoryMissing,
        ConfigFileMissing,
        ConfigPathTooLong,
        ConfigFileOpenFailed,
        ConfigFileTooLarge,
        ConfigFileReadFailed,
        ConfigEncodingUnsupported,
        ConfigKeyNotFound,
        ConfigValueInvalid
    };

    struct GameConfigFovResult
    {
        GameConfigStatus status = GameConfigStatus::NotChecked;
        // sourceValue preserves the finite numeric value read from game.cfg.
        // value is the effective float after clamping to the profile range.
        double sourceValue = 0.0;
        float value = 0.0f;
        bool wasClamped = false;
        float minimumAllowed = 50.0f;
        float maximumAllowed = 100.0f;
        DWORD win32Error = ERROR_SUCCESS;
        std::uint32_t assignmentCount = 0;
        wchar_t filePath[MAX_PATH]{};
    };

    // Reads only the cl_fov assignment from a path relative to the Windows
    // Saved Games known folder. Finite numeric values are clamped to the
    // inclusive profile range; malformed and non-finite values are rejected.
    // This function never creates directories/files or modifies game.cfg.
    GameConfigFovResult ReadGameConfigFov(
        const wchar_t* relativeConfigPath,
        float minimumAllowed,
        float maximumAllowed) noexcept;

    const char* GameConfigStatusName(GameConfigStatus status) noexcept;
}
