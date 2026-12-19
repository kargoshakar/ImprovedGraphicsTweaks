#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "BuildProfileCatalog.h"

namespace ImprovedGraphicsTweaks
{
    namespace
    {
        constexpr char kSteamMainSha256[] =
            "7D6E322F61B28331095A400F0BA5F09BD9A39C57BF993602285DD6ACB05311A7";
        constexpr char kSteamMooncrashSha256[] =
            "F2B778478CB96EB12B691A0AFAAEA9F0C3F72753C1547FFBB1579308A214C113";
        constexpr char kGogMainGameSha256[] =
            "874CB35311C6FF5C952704E9A1EE1CEB653FBA79DE944EE5A21DE812C40CF7B7";
        constexpr char kGogMooncrashSha256[] =
            "C3900DB6A2F2EE35443F489D9E9294C4C94B88746BA4D48592DA85869724E98A";
        constexpr char kEgsMainGameSha256[] =
            "0485C85BB741D6D2E5AF69114BAE54C521540D5868AAC476A8D9FBD1899F0A63";
        constexpr char kEgsMooncrashSha256[] =
            "B480D9C03D668A2FF6A80A6A4EB4E901A4E240D3DA9DD551AAACC7649BE5B5DF";

        // Shared properties are declared once. New stores/builds can override
        // only values that are actually different in their exact binary.
        constexpr wchar_t kPreyEngineModuleName[] = L"PreyDll.dll";
        constexpr wchar_t kGameConfigRelativePath[] = L"Arkane Studios\\Prey\\game.cfg";
        constexpr char kFovCVarName[] = "cl_fov";
        constexpr float kMinimumFov = 50.0f;
        constexpr float kMaximumFov = 100.0f;
        constexpr std::uintptr_t kConsoleGetCVarSlot = 0x0B8;
        constexpr std::uintptr_t kSystemUpdateSlot = 0x028;
        constexpr std::uintptr_t kCVarGetFValSlot = 0x020;
        constexpr std::uintptr_t kCVarSetFloatSlot = 0x040;
        constexpr std::uintptr_t kGEnvConsoleOffset = 0x0C0;
        // Mooncrash layouts (GOG and EGS) place IConsole at +0xC8 and
        // ISystem at +0xE8; Base-game layouts use +0xC0 / +0xE0.
        constexpr std::uintptr_t kGEnvMooncrashConsoleOffset = 0x0C8;
        constexpr std::uintptr_t kGEnvSystemOffset = 0x0E0;
        constexpr std::uintptr_t kGEnvMooncrashSystemOffset = 0x0E8;

        // These ICVar methods have byte-identical fingerprints in the supplied
        // Steam/GOG binaries, EGS Base, and EGS Mooncrash. Keep one copy and share it.
        constexpr BYTE kSharedGetFValFingerprint[] = {
            0x48, 0x8B, 0x41, 0x48, 0xF3, 0x0F, 0x10, 0x00, 0xC3
        };
        constexpr BYTE kSharedSetFloatFingerprint[] = {
            0x40, 0x53, 0x48, 0x81, 0xEC, 0xB0, 0x00, 0x00,
            0x00, 0x48, 0x8B, 0x41, 0x48, 0x48, 0x8B, 0xD9,
            0x0F, 0x29, 0xB4, 0x24, 0xA0, 0x00, 0x00, 0x00,
            0x0F, 0x28, 0xF1, 0x0F, 0x2E, 0x30, 0x75, 0x09
        };

        // Both GOG builds use the same tiny ISystem getter body. The object
        // vtable and exact RVA are still checked independently per profile.
        constexpr BYTE kGogSystemGetGlobalEnvironmentFingerprint[] = {
            0x48, 0x8B, 0x41, 0x28, 0xC3
        };

        // Steam Base IConsole::GetCVar fingerprint captured from its exact binary.
        constexpr BYTE kSteamMainGetCVarFingerprint[] = {
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C,
            0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57,
            0x48, 0x83, 0xEC, 0x20, 0x83, 0x3D, 0xED, 0x43,
            0xCF, 0x01, 0x00, 0x48, 0x8B, 0xEA, 0x48, 0x8B
        };
        constexpr BYTE kSteamMainSystemUpdateFingerprint[] = {
            0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x10, 0x44,
            0x89, 0x40, 0x18, 0x55, 0x56, 0x57, 0x41, 0x54,
            0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x8D,
            0xA8, 0xF8, 0xFE, 0xFF, 0xFF, 0x48, 0x81, 0xEC
        };
        // Mooncrash IConsole::GetCVar fingerprint (Steam build).
        constexpr BYTE kMooncrashGetCVarFingerprint[] = {
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C,
            0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57,
            0x48, 0x83, 0xEC, 0x20, 0x83, 0x3D, 0x2D, 0xFC,
            0xE4, 0x01, 0x00, 0x48, 0x8B, 0xEA, 0x48, 0x8B
        };
        constexpr BYTE kMooncrashSystemGetGlobalEnvironmentFingerprint[] = {
            0x48, 0x8B, 0x41, 0x28, 0xC3
        };
        // SystemUpdate body is byte-identical across Steam/GOG/EGS Mooncrash builds.
        constexpr BYTE kMooncrashSystemUpdateFingerprint[] = {
            0x48, 0x8B, 0xC4, 0x44, 0x89, 0x40, 0x18, 0x53,
            0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56,
            0x41, 0x57, 0x48, 0x81, 0xEC, 0xD0, 0x01, 0x00,
            0x00, 0x0F, 0x29, 0x70, 0xB8, 0x44, 0x8B, 0xEA
        };

        // GOG builds have different GetCVar implementations from Steam. Each
        // fingerprint is captured from the matching DLL at its exact RVA.
        constexpr BYTE kGogMainGetCVarFingerprint[] = {
            0x48, 0x89, 0x54, 0x24, 0x10, 0x53, 0x48, 0x83,
            0xEC, 0x20, 0x83, 0x3D, 0x87, 0xE1, 0xB3, 0x01,
            0x00, 0x48, 0x8B, 0xD9, 0x74, 0x23, 0x48, 0x8D,
            0x0D, 0xF3, 0x74, 0xED, 0x00, 0xE8, 0xCE, 0x32
        };
        constexpr BYTE kGogMooncrashGetCVarFingerprint[] = {
            0x48, 0x89, 0x54, 0x24, 0x10, 0x53, 0x48, 0x83,
            0xEC, 0x20, 0x83, 0x3D, 0x17, 0xF1, 0xC7, 0x01,
            0x00, 0x48, 0x8B, 0xD9, 0x74, 0x23, 0x48, 0x8D,
            0x0D, 0x13, 0x01, 0xFF, 0x00, 0xE8, 0x3E, 0xC1
        };

        // EGS Base fingerprints captured from the exact supplied
        // x64-Epic\Release\PreyDll.dll binary.
        constexpr BYTE kEgsMainGetCVarFingerprint[] = {
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C,
            0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57,
            0x48, 0x83, 0xEC, 0x20, 0x83, 0x3D, 0x8D, 0x30,
            0xD1, 0x01, 0x00, 0x48, 0x8B, 0xEA, 0x48, 0x8B
        };
        // This getter body is shared by the supplied EGS Base and EGS Mooncrash DLLs.
        constexpr BYTE kEgsMainSystemGetGlobalEnvironmentFingerprint[] = {
            0x48, 0x8B, 0x41, 0x18, 0xC3
        };

        // EGS Mooncrash GetCVar fingerprint captured from its exact x64-Epic DLL.
        constexpr BYTE kEgsMooncrashGetCVarFingerprint[] = {
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C,
            0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57,
            0x48, 0x83, 0xEC, 0x20, 0x83, 0x3D, 0x6D, 0x54,
            0xE6, 0x01, 0x00, 0x48, 0x8B, 0xEA, 0x48, 0x8B
        };

        BuildProfile MakeSteamMainGameProfile() noexcept
        {
            BuildProfile profile{};
            profile.id = BuildId::SteamMainGame;
            profile.moduleName = kPreyEngineModuleName;
            profile.displayName = "Steam - Prey (base game)";
            profile.sha256Hex = kSteamMainSha256;

            profile.gEnvRva = 0x224D980;
            profile.consoleOffset = kGEnvConsoleOffset;
            profile.systemOffset = kGEnvSystemOffset;
            profile.rendererOffset = 0x120;

            profile.consoleGetCVar = {
                kConsoleGetCVarSlot, 0x0E20E80,
                kSteamMainGetCVarFingerprint, sizeof(kSteamMainGetCVarFingerprint)
            };
            profile.systemVtableRva = 0x1D9B9C8;
            // v0.14.2 validated this slot by vtable address/RVA. A code
            // fingerprint was not captured for the base-game getter, so keep
            // that established address-only validation rather than invent one.
            profile.systemGetGlobalEnvironment = {
                0x018, 0x903CA0, nullptr, 0
            };
            profile.systemUpdate = {
                kSystemUpdateSlot, 0x0DF5640,
                kSteamMainSystemUpdateFingerprint, sizeof(kSteamMainSystemUpdateFingerprint)
            };
            profile.cvarGetFVal = {
                kCVarGetFValSlot, 0x0E21040,
                kSharedGetFValFingerprint, sizeof(kSharedGetFValFingerprint)
            };
            profile.cvarSetFloat = {
                kCVarSetFloatSlot, 0x0E24070,
                kSharedSetFloatFingerprint, sizeof(kSharedSetFloatFingerprint)
            };

            profile.fovCVarName = kFovCVarName;
            profile.minimumFov = kMinimumFov;
            profile.maximumFov = kMaximumFov;
            profile.gameConfigRelativePath = kGameConfigRelativePath;
            return profile;
        }

        BuildProfile MakeSteamMooncrashProfile() noexcept
        {
            BuildProfile profile{};
            profile.id = BuildId::SteamMooncrash;
            profile.moduleName = kPreyEngineModuleName;
            profile.displayName = "Steam - Mooncrash";
            profile.sha256Hex = kSteamMooncrashSha256;

            profile.gEnvRva = 0x23C4988;
            profile.consoleOffset = kGEnvConsoleOffset;
            profile.systemOffset = kGEnvSystemOffset;
            // Mooncrash profiles do not read pRenderer.
            profile.rendererOffset = 0;

            profile.consoleGetCVar = {
                kConsoleGetCVarSlot, 0x0E3EBA0,
                kMooncrashGetCVarFingerprint, sizeof(kMooncrashGetCVarFingerprint)
            };
            profile.systemVtableRva = 0x1EDBA88;
            profile.systemGetGlobalEnvironment = {
                0x018, 0x19E5070,
                kMooncrashSystemGetGlobalEnvironmentFingerprint,
                sizeof(kMooncrashSystemGetGlobalEnvironmentFingerprint)
            };
            profile.systemUpdate = {
                kSystemUpdateSlot, 0x0E13740,
                kMooncrashSystemUpdateFingerprint, sizeof(kMooncrashSystemUpdateFingerprint)
            };
            profile.cvarGetFVal = {
                kCVarGetFValSlot, 0x0E3ED90,
                kSharedGetFValFingerprint, sizeof(kSharedGetFValFingerprint)
            };
            profile.cvarSetFloat = {
                kCVarSetFloatSlot, 0x0E41DC0,
                kSharedSetFloatFingerprint, sizeof(kSharedSetFloatFingerprint)
            };

            profile.fovCVarName = kFovCVarName;
            profile.minimumFov = kMinimumFov;
            profile.maximumFov = kMaximumFov;
            profile.gameConfigRelativePath = kGameConfigRelativePath;
            return profile;
        }

        // GOG Prey (base game): statically mapped from the exact supplied DLL.
        // Runtime validation in the installed game is still required before
        // describing this profile as functionally verified.
        BuildProfile MakeGogMainGameProfile() noexcept
        {
            BuildProfile profile{};
            profile.id = BuildId::GOGMainGame;
            profile.moduleName = kPreyEngineModuleName;
            profile.displayName = "GOG - Prey (base game)";
            profile.sha256Hex = kGogMainGameSha256;

            profile.gEnvRva = 0x205E900;
            profile.consoleOffset = kGEnvConsoleOffset;
            profile.systemOffset = kGEnvSystemOffset;
            profile.rendererOffset = 0;

            profile.consoleGetCVar = {
                kConsoleGetCVarSlot, 0x0DE92F0,
                kGogMainGetCVarFingerprint, sizeof(kGogMainGetCVarFingerprint)
            };
            profile.systemVtableRva = 0x1CB42E8;
            profile.systemGetGlobalEnvironment = {
                0x018, 0x032E980,
                kGogSystemGetGlobalEnvironmentFingerprint,
                sizeof(kGogSystemGetGlobalEnvironmentFingerprint)
            };
            profile.systemUpdate = {
                kSystemUpdateSlot, 0x0DBF910,
                kSteamMainSystemUpdateFingerprint, sizeof(kSteamMainSystemUpdateFingerprint)
            };
            profile.cvarGetFVal = {
                kCVarGetFValSlot, 0x0DE9460,
                kSharedGetFValFingerprint, sizeof(kSharedGetFValFingerprint)
            };
            profile.cvarSetFloat = {
                kCVarSetFloatSlot, 0x0DEC770,
                kSharedSetFloatFingerprint, sizeof(kSharedSetFloatFingerprint)
            };

            profile.fovCVarName = kFovCVarName;
            profile.minimumFov = kMinimumFov;
            profile.maximumFov = kMaximumFov;
            profile.gameConfigRelativePath = kGameConfigRelativePath;
            return profile;
        }

        // GOG Mooncrash: this build's pSystem field is at gEnv + 0xE8,
        // unlike Base (gEnv + 0xE0). Do not share that layout assumption.
        BuildProfile MakeGogMooncrashProfile() noexcept
        {
            BuildProfile profile{};
            profile.id = BuildId::GOGMooncrash;
            profile.moduleName = kPreyEngineModuleName;
            profile.displayName = "GOG - Mooncrash";
            profile.sha256Hex = kGogMooncrashSha256;

            profile.gEnvRva = 0x21BD900;
            profile.consoleOffset = kGEnvMooncrashConsoleOffset;
            profile.systemOffset = kGEnvMooncrashSystemOffset;
            profile.rendererOffset = 0;

            profile.consoleGetCVar = {
                kConsoleGetCVarSlot, 0x0E09940,
                kGogMooncrashGetCVarFingerprint, sizeof(kGogMooncrashGetCVarFingerprint)
            };
            profile.systemVtableRva = 0x1DED418;
            profile.systemGetGlobalEnvironment = {
                0x018, 0x0349200,
                kGogSystemGetGlobalEnvironmentFingerprint,
                sizeof(kGogSystemGetGlobalEnvironmentFingerprint)
            };
            profile.systemUpdate = {
                kSystemUpdateSlot, 0x0DE0080,
                kMooncrashSystemUpdateFingerprint, sizeof(kMooncrashSystemUpdateFingerprint)
            };
            profile.cvarGetFVal = {
                kCVarGetFValSlot, 0x0E09AB0,
                kSharedGetFValFingerprint, sizeof(kSharedGetFValFingerprint)
            };
            profile.cvarSetFloat = {
                kCVarSetFloatSlot, 0x0E0CDB0,
                kSharedSetFloatFingerprint, sizeof(kSharedSetFloatFingerprint)
            };

            profile.fovCVarName = kFovCVarName;
            profile.minimumFov = kMinimumFov;
            profile.maximumFov = kMaximumFov;
            profile.gameConfigRelativePath = kGameConfigRelativePath;
            return profile;
        }

        // EGS Prey Base: mapped from the exact supplied Epic DLL and runtime-confirmed.
        BuildProfile MakeEgsMainGameProfile() noexcept
        {
            BuildProfile profile{};
            profile.id = BuildId::EGSMainGame;
            profile.moduleName = kPreyEngineModuleName;
            profile.displayName = "EGS - Prey (base game)";
            profile.sha256Hex = kEgsMainGameSha256;

            profile.gEnvRva = 0x22418C0;
            profile.consoleOffset = kGEnvConsoleOffset;
            profile.systemOffset = kGEnvSystemOffset;
            profile.rendererOffset = 0;

            profile.consoleGetCVar = {
                kConsoleGetCVarSlot, 0x0DF48E0,
                kEgsMainGetCVarFingerprint, sizeof(kEgsMainGetCVarFingerprint)
            };
            profile.systemVtableRva = 0x1D8BD38;
            profile.systemGetGlobalEnvironment = {
                0x018, 0x0D87500,
                kEgsMainSystemGetGlobalEnvironmentFingerprint,
                sizeof(kEgsMainSystemGetGlobalEnvironmentFingerprint)
            };
            profile.systemUpdate = {
                kSystemUpdateSlot, 0x0DC8A50,
                kSteamMainSystemUpdateFingerprint, sizeof(kSteamMainSystemUpdateFingerprint)
            };
            profile.cvarGetFVal = {
                kCVarGetFValSlot, 0x0DF4AC0,
                kSharedGetFValFingerprint, sizeof(kSharedGetFValFingerprint)
            };
            profile.cvarSetFloat = {
                kCVarSetFloatSlot, 0x0DF7B00,
                kSharedSetFloatFingerprint, sizeof(kSharedSetFloatFingerprint)
            };

            profile.fovCVarName = kFovCVarName;
            profile.minimumFov = kMinimumFov;
            profile.maximumFov = kMaximumFov;
            profile.gameConfigRelativePath = kGameConfigRelativePath;
            return profile;
        }

        // EGS Mooncrash: independently mapped from the exact supplied Epic DLC DLL.
        // Its layout matches the Mooncrash variant: pConsole at gEnv + 0xC8
        // and pSystem at gEnv + 0xE8. Runtime validation is still required.
        BuildProfile MakeEgsMooncrashProfile() noexcept
        {
            BuildProfile profile{};
            profile.id = BuildId::EGSMooncrash;
            profile.moduleName = kPreyEngineModuleName;
            profile.displayName = "EGS - Mooncrash";
            profile.sha256Hex = kEgsMooncrashSha256;

            profile.gEnvRva = 0x23AE8C0;
            profile.consoleOffset = kGEnvMooncrashConsoleOffset;
            profile.systemOffset = kGEnvMooncrashSystemOffset;
            profile.rendererOffset = 0;

            profile.consoleGetCVar = {
                kConsoleGetCVarSlot, 0x0E11770,
                kEgsMooncrashGetCVarFingerprint, sizeof(kEgsMooncrashGetCVarFingerprint)
            };
            profile.systemVtableRva = 0x1EC4D70;
            profile.systemGetGlobalEnvironment = {
                0x018, 0x0598E60,
                kEgsMainSystemGetGlobalEnvironmentFingerprint,
                sizeof(kEgsMainSystemGetGlobalEnvironmentFingerprint)
            };
            profile.systemUpdate = {
                kSystemUpdateSlot, 0x0DE5B10,
                kMooncrashSystemUpdateFingerprint, sizeof(kMooncrashSystemUpdateFingerprint)
            };
            profile.cvarGetFVal = {
                kCVarGetFValSlot, 0x0E11940,
                kSharedGetFValFingerprint, sizeof(kSharedGetFValFingerprint)
            };
            profile.cvarSetFloat = {
                kCVarSetFloatSlot, 0x0E14960,
                kSharedSetFloatFingerprint, sizeof(kSharedSetFloatFingerprint)
            };

            profile.fovCVarName = kFovCVarName;
            profile.minimumFov = kMinimumFov;
            profile.maximumFov = kMaximumFov;
            profile.gameConfigRelativePath = kGameConfigRelativePath;
            return profile;
        }

        const BuildProfile kProfiles[] = {
            MakeSteamMainGameProfile(),
            MakeSteamMooncrashProfile(),
            MakeGogMainGameProfile(),
            MakeGogMooncrashProfile(),
            MakeEgsMainGameProfile(),
            MakeEgsMooncrashProfile()
        };
    }

    std::size_t GetBuildProfileCount() noexcept
    {
        return _countof(kProfiles);
    }

    const BuildProfile* GetBuildProfileAt(std::size_t index) noexcept
    {
        return index < _countof(kProfiles) ? &kProfiles[index] : nullptr;
    }

    const BuildProfile* FindBuildProfile(
        const wchar_t* moduleName,
        const char* sha256Hex) noexcept
    {
        if (!moduleName || !sha256Hex)
            return nullptr;

        for (const BuildProfile& profile : kProfiles)
        {
            if (profile.moduleName && profile.sha256Hex &&
                _wcsicmp(profile.moduleName, moduleName) == 0 &&
                _stricmp(profile.sha256Hex, sha256Hex) == 0)
            {
                return &profile;
            }
        }
        return nullptr;
    }
}
