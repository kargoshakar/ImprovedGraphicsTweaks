#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <stdlib.h>
#include <bcrypt.h>

#include "BuildProfiles.h"
#include "DiagnosticLog.h"
#include "BuildProfileCatalog.h"
#include "GameConfig.h"
#include "SystemUpdateHook.h"

#include <atomic>
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
#include <cstdarg>
#endif
#include <cstdio>
#include <cstring>

#pragma comment(lib, "bcrypt.lib")

namespace ImprovedGraphicsTweaks
{
    namespace
    {
        std::atomic<bool> g_detectionStarted{ false };
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
        SRWLOCK g_logLock = SRWLOCK_INIT;
        bool g_logPathsInitialized = false;
        bool g_logPathsAvailable = false;
        wchar_t g_logPath[MAX_PATH]{};
        wchar_t g_backupLogPath[MAX_PATH]{};
        constexpr ULONGLONG kMaximumLogBytes = 1024ull * 1024ull;
        constexpr char kProjectVersion[] = "1.0";

        bool InitializeLogPathsLocked() noexcept
        {
            if (g_logPathsInitialized)
                return g_logPathsAvailable;
            g_logPathsInitialized = true;

            wchar_t localAppData[MAX_PATH]{};
            const DWORD length = GetEnvironmentVariableW(
                L"LOCALAPPDATA", localAppData, static_cast<DWORD>(_countof(localAppData)));
            if (length == 0 || length >= _countof(localAppData))
                return false;

            wchar_t directory[MAX_PATH]{};
            if (swprintf_s(directory, L"%ls\\ImprovedGraphicsTweaks", localAppData) <= 0 ||
                swprintf_s(g_logPath, L"%ls\\ImprovedGraphicsTweaks.log", directory) <= 0 ||
                swprintf_s(g_backupLogPath, L"%ls\\ImprovedGraphicsTweaks.log.1", directory) <= 0)
            {
                return false;
            }

            if (!CreateDirectoryW(directory, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
                return false;

            g_logPathsAvailable = true;
            return true;
        }

        void RotateLogIfNeededLocked() noexcept
        {
            WIN32_FILE_ATTRIBUTE_DATA attributes{};
            if (!GetFileAttributesExW(g_logPath, GetFileExInfoStandard, &attributes))
                return;

            const ULONGLONG fileSize =
                (static_cast<ULONGLONG>(attributes.nFileSizeHigh) << 32) |
                static_cast<ULONGLONG>(attributes.nFileSizeLow);
            if (fileSize < kMaximumLogBytes)
                return;

            DeleteFileW(g_backupLogPath);
            if (!MoveFileExW(g_logPath, g_backupLogPath,
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            {
                OutputDebugStringA("ImprovedGraphicsTweaks: log rotation failed; appending to current log.\r\n");
            }
        }

        void Log(const char* format, ...) noexcept
        {
            char message[1024]{};
            va_list args;
            va_start(args, format);
            const int count = vsnprintf_s(message, sizeof(message), _TRUNCATE, format, args);
            va_end(args);
            if (count < 0)
                return;

            SYSTEMTIME now{};
            GetLocalTime(&now);
            char line[1200]{};
            const int lineCount = sprintf_s(
                line, sizeof(line),
                "[%04u-%02u-%02u %02u:%02u:%02u.%03u] [INFO] %s\r\n",
                static_cast<unsigned>(now.wYear),
                static_cast<unsigned>(now.wMonth),
                static_cast<unsigned>(now.wDay),
                static_cast<unsigned>(now.wHour),
                static_cast<unsigned>(now.wMinute),
                static_cast<unsigned>(now.wSecond),
                static_cast<unsigned>(now.wMilliseconds),
                message);
            if (lineCount <= 0)
                return;

            OutputDebugStringA(line);

            AcquireSRWLockExclusive(&g_logLock);
            if (InitializeLogPathsLocked())
            {
                RotateLogIfNeededLocked();
                HANDLE file = CreateFileW(
                    g_logPath,
                    FILE_APPEND_DATA,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr,
                    OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL,
                    nullptr);
                if (file != INVALID_HANDLE_VALUE)
                {
                    DWORD written = 0;
                    WriteFile(file, line, static_cast<DWORD>(lineCount), &written, nullptr);
                    CloseHandle(file);
                }
            }
            ReleaseSRWLockExclusive(&g_logLock);
        }
#else
#define Log(...) ((void)0)
#endif

        bool GetLoadedModulePath(HMODULE module, wchar_t* path, DWORD capacity) noexcept
        {
            if (!module || !path || capacity == 0)
                return false;

            const DWORD length = GetModuleFileNameW(module, path, capacity);
            return length > 0 && length < capacity;
        }

        bool ComputeSha256(const wchar_t* path, BYTE* digest, ULONG digestLength) noexcept
        {
            if (!path || !digest || digestLength != 32)
                return false;

            HANDLE file = INVALID_HANDLE_VALUE;
            BCRYPT_ALG_HANDLE algorithm = nullptr;
            BCRYPT_HASH_HANDLE hash = nullptr;
            PUCHAR hashObject = nullptr;
            bool success = false;
            DWORD objectLength = 0;
            DWORD propertyBytes = 0;
            DWORD hashLength = 0;
            BYTE buffer[64 * 1024]{};

            file = CreateFileW(
                path,
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                nullptr);
            if (file == INVALID_HANDLE_VALUE)
                goto cleanup;

            if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
                goto cleanup;

            if (BCryptGetProperty(
                    algorithm,
                    BCRYPT_OBJECT_LENGTH,
                    reinterpret_cast<PUCHAR>(&objectLength),
                    sizeof(objectLength),
                    &propertyBytes,
                    0) < 0)
            {
                goto cleanup;
            }

            if (BCryptGetProperty(
                    algorithm,
                    BCRYPT_HASH_LENGTH,
                    reinterpret_cast<PUCHAR>(&hashLength),
                    sizeof(hashLength),
                    &propertyBytes,
                    0) < 0 || hashLength != digestLength)
            {
                goto cleanup;
            }

            hashObject = static_cast<PUCHAR>(HeapAlloc(GetProcessHeap(), 0, objectLength));
            if (!hashObject)
                goto cleanup;

            if (BCryptCreateHash(algorithm, &hash, hashObject, objectLength, nullptr, 0, 0) < 0)
                goto cleanup;

            for (;;)
            {
                DWORD bytesRead = 0;
                if (!ReadFile(file, buffer, static_cast<DWORD>(sizeof(buffer)), &bytesRead, nullptr))
                    goto cleanup;

                if (bytesRead == 0)
                    break;

                if (BCryptHashData(hash, buffer, bytesRead, 0) < 0)
                    goto cleanup;
            }

            if (BCryptFinishHash(hash, digest, digestLength, 0) < 0)
                goto cleanup;

            success = true;

        cleanup:
            if (hash)
                BCryptDestroyHash(hash);
            if (hashObject)
                HeapFree(GetProcessHeap(), 0, hashObject);
            if (algorithm)
                BCryptCloseAlgorithmProvider(algorithm, 0);
            if (file != INVALID_HANDLE_VALUE)
                CloseHandle(file);
            return success;
        }

        void FormatHash(const BYTE* digest, char* output, std::size_t outputSize) noexcept
        {
            if (!digest || !output || outputSize < 65)
                return;

            for (std::size_t i = 0; i < 32; ++i)
                sprintf_s(output + (i * 2), outputSize - (i * 2), "%02X", digest[i]);
            output[64] = '\0';
        }

        struct ImageInfo
        {
            std::uintptr_t base = 0;
            DWORD sizeOfImage = 0;
        };

        bool ReadCurrentProcessMemory(std::uintptr_t address, void* output, std::size_t size) noexcept
        {
            if (address == 0 || output == nullptr || size == 0)
                return false;

            SIZE_T bytesRead = 0;
            const BOOL ok = ReadProcessMemory(
                GetCurrentProcess(),
                reinterpret_cast<LPCVOID>(address),
                output,
                size,
                &bytesRead);
            return ok != FALSE && bytesRead == size;
        }

        bool ReadPointer(std::uintptr_t address, std::uintptr_t& value) noexcept
        {
            value = 0;
            return ReadCurrentProcessMemory(address, &value, sizeof(value));
        }

        bool GetImageInfo(HMODULE module, ImageInfo& info) noexcept
        {
            info = {};
            if (!module)
                return false;

            const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(module);
            IMAGE_DOS_HEADER dos{};
            if (!ReadCurrentProcessMemory(base, &dos, sizeof(dos)) ||
                dos.e_magic != IMAGE_DOS_SIGNATURE ||
                dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000)
            {
                return false;
            }

            IMAGE_NT_HEADERS64 nt{};
            const std::uintptr_t ntAddress = base + static_cast<std::uintptr_t>(dos.e_lfanew);
            if (!ReadCurrentProcessMemory(ntAddress, &nt, sizeof(nt)) ||
                nt.Signature != IMAGE_NT_SIGNATURE ||
                nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
                nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
                nt.OptionalHeader.SizeOfImage == 0)
            {
                return false;
            }

            info.base = base;
            info.sizeOfImage = nt.OptionalHeader.SizeOfImage;
            return true;
        }

        bool IsAddressInsideImage(const ImageInfo& image, std::uintptr_t address) noexcept
        {
            if (image.base == 0 || image.sizeOfImage == 0 || address < image.base)
                return false;

            const std::uintptr_t offset = address - image.base;
            return offset < image.sizeOfImage;
        }

        bool IsImageRange(const ImageInfo& image, std::uintptr_t address, std::size_t size) noexcept
        {
            if (image.base == 0 || image.sizeOfImage == 0 || size == 0 || address < image.base)
                return false;

            const std::uintptr_t offset = address - image.base;
            return offset <= image.sizeOfImage && size <= image.sizeOfImage - offset;
        }

        bool IsExecutableAddressInImage(const ImageInfo& image, std::uintptr_t address) noexcept
        {
            if (!IsAddressInsideImage(image, address))
                return false;

            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) != sizeof(mbi))
                return false;

            if (mbi.State != MEM_COMMIT || mbi.AllocationBase != reinterpret_cast<LPCVOID>(image.base))
                return false;
            if ((mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0)
                return false;

            const DWORD protection = mbi.Protect & 0xFF;
            return protection == PAGE_EXECUTE ||
                protection == PAGE_EXECUTE_READ ||
                protection == PAGE_EXECUTE_READWRITE ||
                protection == PAGE_EXECUTE_WRITECOPY;
        }

        bool IsProfileMethodUsable(const MethodProfile& method, bool requireFingerprint) noexcept
        {
            if (method.vtableByteOffset == 0 || method.rva == 0 ||
                (method.vtableByteOffset % sizeof(std::uintptr_t)) != 0)
            {
                return false;
            }
            if ((method.fingerprint == nullptr) != (method.fingerprintSize == 0))
                return false;
            if (method.fingerprintSize > 32)
                return false;
            if (requireFingerprint && (!method.fingerprint || method.fingerprintSize == 0))
                return false;
            return true;
        }

        void FormatBytes(const BYTE* bytes, std::size_t count, char* output, std::size_t outputSize) noexcept
        {
            if (!bytes || !output || outputSize == 0)
                return;
            output[0] = '\0';
            if (count == 0 || outputSize < count * 3)
                return;

            for (std::size_t index = 0; index < count; ++index)
            {
                const std::size_t offset = index * 3;
                sprintf_s(output + offset, outputSize - offset,
                    index + 1 == count ? "%02X" : "%02X ", bytes[index]);
            }
        }

        bool ProbeSupportedBuildEnginePointers(
            HMODULE module,
            const BuildProfile& profile,
            const GameConfigFovResult& configFov) noexcept
        {
            if (profile.gEnvRva == 0 || profile.consoleOffset == 0 || profile.systemOffset == 0 ||
                profile.systemVtableRva == 0 ||
                !IsProfileMethodUsable(profile.consoleGetCVar, true) ||
                !IsProfileMethodUsable(profile.systemGetGlobalEnvironment, false) ||
                !IsProfileMethodUsable(profile.systemUpdate, true) ||
                !IsProfileMethodUsable(profile.cvarGetFVal, true) ||
                !IsProfileMethodUsable(profile.cvarSetFloat, true) ||
                !profile.fovCVarName ||
                (profile.gameConfigRelativePath == nullptr && configFov.status != GameConfigStatus::NotChecked))
            {
                Log("Engine probe: the matched profile does not yet contain a complete validated engine layout; probe skipped.");
                return false;
            }

            ImageInfo image{};
            if (!GetImageInfo(module, image))
            {
                Log("Engine probe: could not validate the PE image headers for the selected module.");
                return false;
            }

            if (profile.gEnvRva >= image.sizeOfImage ||
                profile.gEnvRva > image.sizeOfImage - sizeof(std::uintptr_t))
            {
                Log("Engine probe: gEnv RVA falls outside the selected module image.");
                return false;
            }

            const std::uintptr_t gEnvAddress = image.base + profile.gEnvRva;
            if (!IsImageRange(image, gEnvAddress + profile.consoleOffset, sizeof(std::uintptr_t)) ||
                !IsImageRange(image, gEnvAddress + profile.systemOffset, sizeof(std::uintptr_t)) ||
                (profile.rendererOffset != 0 &&
                    !IsImageRange(image, gEnvAddress + profile.rendererOffset, sizeof(std::uintptr_t))))
            {
                Log("Engine probe: one or more gEnv fields fall outside the selected module image.");
                return false;
            }

            Log("Engine probe: read-only validation started; module base=0x%llX; gEnv RVA=0x%llX.",
                static_cast<unsigned long long>(image.base),
                static_cast<unsigned long long>(profile.gEnvRva));

            std::uintptr_t pConsole = 0;
            std::uintptr_t pSystem = 0;
            std::uintptr_t pRenderer = 0;
            const ULONGLONG start = GetTickCount64();
            constexpr ULONGLONG kReadyTimeoutMs = 30000;
            constexpr DWORD kReadyPollMs = 100;

            // One bounded startup readiness wait; this is not a gameplay/FOV poll.
            for (;;)
            {
                const bool consoleRead = ReadPointer(gEnvAddress + profile.consoleOffset, pConsole);
                const bool systemRead = ReadPointer(gEnvAddress + profile.systemOffset, pSystem);
                const bool rendererRead = profile.rendererOffset == 0 ||
                    ReadPointer(gEnvAddress + profile.rendererOffset, pRenderer);
                if (!consoleRead || !systemRead || !rendererRead)
                {
                    Log("Engine probe: could not read one or more gEnv pointer fields; no methods were called.");
                    return false;
                }
                if (pConsole != 0 && pSystem != 0)
                    break;
                if (GetTickCount64() - start >= kReadyTimeoutMs)
                {
                    Log("Engine probe: pConsole/pSystem were not ready within %llu ms.",
                        static_cast<unsigned long long>(kReadyTimeoutMs));
                    return false;
                }
                Sleep(kReadyPollMs);
            }

            Log("Engine probe: pConsole=0x%llX; pSystem=0x%llX; pRenderer=0x%llX.",
                static_cast<unsigned long long>(pConsole),
                static_cast<unsigned long long>(pSystem),
                static_cast<unsigned long long>(pRenderer));

            std::uintptr_t systemVtable = 0;
            if (!ReadPointer(pSystem, systemVtable) ||
                systemVtable != image.base + profile.systemVtableRva ||
                !IsAddressInsideImage(image, systemVtable))
            {
                Log("Engine probe: pSystem vtable did not match profile RVA 0x%llX; engine access refused.",
                    static_cast<unsigned long long>(profile.systemVtableRva));
                return false;
            }

            auto ReadAndMatchVtableMethod = [&](std::uintptr_t vtable,
                const MethodProfile& method,
                const char* methodName,
                bool checkFingerprint,
                std::uintptr_t& targetOut) noexcept -> bool
            {
                targetOut = 0;
                if (!IsImageRange(image, vtable + method.vtableByteOffset, sizeof(std::uintptr_t)) ||
                    !ReadPointer(vtable + method.vtableByteOffset, targetOut) ||
                    !IsExecutableAddressInImage(image, targetOut))
                {
                    Log("Engine probe: %s vtable slot is not a readable executable address inside PreyDll.dll.", methodName);
                    return false;
                }

                const std::uintptr_t expectedTarget = image.base + method.rva;
                if (targetOut != expectedTarget)
                {
                    Log("Engine probe: %s RVA mismatch (actual 0x%llX; expected 0x%llX).",
                        methodName,
                        static_cast<unsigned long long>(targetOut - image.base),
                        static_cast<unsigned long long>(method.rva));
                    return false;
                }

                if (checkFingerprint)
                {
                    BYTE code[32]{};
                    if (method.fingerprintSize > sizeof(code) ||
                        !ReadCurrentProcessMemory(targetOut, code, sizeof(code)) ||
                        std::memcmp(code, method.fingerprint, method.fingerprintSize) != 0)
                    {
                        Log("Engine probe: %s code fingerprint mismatch; no hook/call will be made.", methodName);
                        return false;
                    }
                    char codeHex[32 * 3 + 1]{};
                    FormatBytes(code, sizeof(code), codeHex, sizeof(codeHex));
                    Log("Engine probe: %s validated at RVA 0x%llX; code[0..31]=%s.",
                        methodName,
                        static_cast<unsigned long long>(method.rva),
                        codeHex);
                }
                else
                {
                    Log("Engine probe: %s validated at RVA 0x%llX (address check only).",
                        methodName,
                        static_cast<unsigned long long>(method.rva));
                }
                return true;
            };

            std::uintptr_t getGlobalEnvironmentTarget = 0;
            if (!ReadAndMatchVtableMethod(systemVtable,
                    profile.systemGetGlobalEnvironment,
                    "ISystem::GetGlobalEnvironment",
                    profile.systemGetGlobalEnvironment.fingerprint != nullptr,
                    getGlobalEnvironmentTarget))
            {
                return false;
            }

            std::uintptr_t updateTarget = 0;
            if (!ReadAndMatchVtableMethod(systemVtable,
                    profile.systemUpdate,
                    "ISystem::Update", true,
                    updateTarget))
            {
                return false;
            }

            std::uintptr_t consoleVtable = 0;
            if (!ReadPointer(pConsole, consoleVtable) || !IsAddressInsideImage(image, consoleVtable))
            {
                Log("Engine probe: pConsole vtable is unreadable or outside PreyDll.dll.");
                return false;
            }

            std::uintptr_t getCVarTarget = 0;
            if (!ReadAndMatchVtableMethod(consoleVtable,
                    profile.consoleGetCVar,
                    "IConsole::GetCVar", true,
                    getCVarTarget))
            {
                return false;
            }

            Log("Engine probe: pSystem vtable matched module + 0x%llX; pConsole vtable=0x%llX.",
                static_cast<unsigned long long>(profile.systemVtableRva),
                static_cast<unsigned long long>(consoleVtable));
            Log("Engine probe: profile methods: GetCVar slotOffset=0x%llX; Update slotOffset=0x%llX; GetFVal slotOffset=0x%llX; Set(float) slotOffset=0x%llX.",
                static_cast<unsigned long long>(profile.consoleGetCVar.vtableByteOffset),
                static_cast<unsigned long long>(profile.systemUpdate.vtableByteOffset),
                static_cast<unsigned long long>(profile.cvarGetFVal.vtableByteOffset),
                static_cast<unsigned long long>(profile.cvarSetFloat.vtableByteOffset));
            Log("Engine probe: profile FOV range is inclusive [%.6f, %.6f].",
                static_cast<double>(profile.minimumFov),
                static_cast<double>(profile.maximumFov));

            if (!InstallSystemUpdateHook(
                    profile,
                    updateTarget,
                    pConsole,
                    getCVarTarget,
                    image.base,
                    image.sizeOfImage,
                    configFov))
            {
                Log("Engine probe: ISystem::Update one-shot hook was not installed.");
                return false;
            }

            if (configFov.status == GameConfigStatus::NotChecked)
            {
                Log("Engine probe: read-only one-shot diagnostic hook armed. It will look up %s once and read its current value; game.cfg was not read and Set(float) is disabled.",
                    profile.fovCVarName);
            }
            else
            {
                Log("Engine probe: one-shot startup hook armed. Only %s will be queried; one Set(float) call is allowed when a valid config value in [%.6f, %.6f] differs from the engine value.",
                    profile.fovCVarName,
                    static_cast<double>(profile.minimumFov),
                    static_cast<double>(profile.maximumFov));
            }
            return true;
        }

        void LogGameConfigResult(const GameConfigFovResult& result) noexcept
        {
            if (result.filePath[0] != L'\0')
                Log("Config: game.cfg path = %ls", result.filePath);

            if (result.status == GameConfigStatus::FoundValidValue)
            {
                if (result.wasClamped)
                {
                    const char* bound = result.sourceValue < static_cast<double>(result.minimumAllowed)
                        ? "below minimum" : "above maximum";
                    Log("Config: cl_fov input=%.6f is %s; effective value clamped to %.6f within inclusive range [%.6f, %.6f] (assignments=%lu).",
                        result.sourceValue,
                        bound,
                        static_cast<double>(result.value),
                        static_cast<double>(result.minimumAllowed),
                        static_cast<double>(result.maximumAllowed),
                        static_cast<unsigned long>(result.assignmentCount));
                }
                else
                {
                    Log("Config: cl_fov = %.6f (assignments=%lu; allowed range=[%.6f, %.6f], inclusive; no clamping needed).",
                        static_cast<double>(result.value),
                        static_cast<unsigned long>(result.assignmentCount),
                        static_cast<double>(result.minimumAllowed),
                        static_cast<double>(result.maximumAllowed));
                }
                return;
            }

            Log("Config: %s (Win32 error=%lu). No fallback value will be assigned; the engine's current CVar will be left unchanged.",
                GameConfigStatusName(result.status),
                static_cast<unsigned long>(result.win32Error));
        }

        bool InspectModule(HMODULE module, const wchar_t* moduleName) noexcept
        {
            wchar_t path[MAX_PATH]{};
            if (!GetLoadedModulePath(module, path, static_cast<DWORD>(_countof(path))))
            {
                Log("Build detection: could not resolve the path for %ls (Win32 error %lu).",
                    moduleName, GetLastError());
                return false;
            }

            BYTE digest[32]{};
            if (!ComputeSha256(path, digest, sizeof(digest)))
            {
                Log("Build detection: SHA-256 calculation failed for %ls (Win32 error %lu).",
                    moduleName, GetLastError());
                return false;
            }

            char hashHex[65]{};
            FormatHash(digest, hashHex, sizeof(hashHex));
            Log("Build detection: loaded module path = %ls", path);
            Log("Build detection: %ls SHA-256 = %s", moduleName, hashHex);

            const BuildProfile* profile = FindBuildProfile(moduleName, hashHex);
            if (!profile)
            {
                Log("Build detection: unsupported %ls build. Engine access is disabled.", moduleName);
                return false;
            }

            Log("Build detection: matched profile: %s.", profile->displayName);
            Log("Config: startup config read started for profile %s; path is relative to the Windows Saved Games known folder.",
                profile->displayName ? profile->displayName : "unknown build");

            const GameConfigFovResult configFov = ReadGameConfigFov(
                profile->gameConfigRelativePath,
                profile->minimumFov,
                profile->maximumFov);
            LogGameConfigResult(configFov);
            Log("Config: read-only game.cfg result will be passed to the one-shot game-thread hook. The file itself will never be modified.");
            Log("Config policy: only a valid cl_fov value from game.cfg may be applied; missing/invalid config never produces a fallback assignment.");

            // All exact-hash-matched profiles share the same config, engine
            // validation and one-shot hook pipeline. Build-specific data lives
            // in BuildProfileCatalog.cpp; no per-game FOV implementation exists.
            ProbeSupportedBuildEnginePointers(module, *profile, configFov);
            return true;
        }

        HMODULE FindLoadedProfileModule(const wchar_t** moduleNameOut) noexcept
        {
            if (moduleNameOut)
                *moduleNameOut = nullptr;

            const std::size_t profileCount = GetBuildProfileCount();
            for (std::size_t index = 0; index < profileCount; ++index)
            {
                const BuildProfile* profile = GetBuildProfileAt(index);
                if (!profile || !profile->moduleName || profile->moduleName[0] == L'\0')
                    continue;

                // Multiple profiles may share a module basename (Base and
                // Mooncrash both use PreyDll.dll). Query each distinct name once.
                bool alreadyChecked = false;
                for (std::size_t prior = 0; prior < index; ++prior)
                {
                    const BuildProfile* previous = GetBuildProfileAt(prior);
                    if (previous && previous->moduleName &&
                        _wcsicmp(previous->moduleName, profile->moduleName) == 0)
                    {
                        alreadyChecked = true;
                        break;
                    }
                }
                if (alreadyChecked)
                    continue;

                HMODULE module = GetModuleHandleW(profile->moduleName);
                if (module)
                {
                    if (moduleNameOut)
                        *moduleNameOut = profile->moduleName;
                    return module;
                }
            }
            return nullptr;
        }

        DWORD WINAPI BuildDetectionThread(void*) noexcept
        {
            Log("========== ImprovedGraphicsTweaks v%s session started; pid=%lu ==========", kProjectVersion, GetCurrentProcessId());
            Log("Build detection: startup identification pass started.");

            HMODULE engineModule = nullptr;
            const wchar_t* engineModuleName = nullptr;

            // Discover a loaded module by enumerating names in the profile
            // catalog. Adding a GOG/EGS module basename will not require a
            // separate hard-coded loader branch here.
            constexpr DWORD kPollIntervalMs = 100;
            constexpr DWORD kMaximumWaitMs = 60000;
            const DWORD start = GetTickCount();

            do
            {
                engineModule = FindLoadedProfileModule(&engineModuleName);
                if (engineModule)
                    break;

                Sleep(kPollIntervalMs);
            } while (GetTickCount() - start < kMaximumWaitMs);

            // Allow loader initialization to settle, then resolve the selected
            // profile module one final time before hashing it.
            Sleep(500);
            engineModule = FindLoadedProfileModule(&engineModuleName);

            if (!engineModule || !engineModuleName)
            {
                Log("Build detection: no module registered in the current build-profile catalog appeared within %lu ms.",
                    kMaximumWaitMs);
                return 0;
            }

            InspectModule(engineModule, engineModuleName);
            return 0;
        }
    }

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
    void LogHookMessage(const char* message) noexcept
    {
        Log("Hook: %s", message ? message : "(null)");
    }

    void LogD3D11Message(const char* message) noexcept
    {
        // The proxy can be loaded by more than one process (for example, a
        // launcher and the game). Tag every D3D11 line so merged/appended logs
        // can be attributed unambiguously to the process that produced it.
        Log("D3D11 [pid=%lu]: %s", GetCurrentProcessId(), message ? message : "(null)");
    }
#endif

    void StartBuildDetection() noexcept
    {
        bool expected = false;
        if (!g_detectionStarted.compare_exchange_strong(expected, true))
            return;

        HANDLE thread = CreateThread(nullptr, 0, BuildDetectionThread, nullptr, 0, nullptr);
        if (!thread)
        {
            g_detectionStarted.store(false);
            Log("Build detection: CreateThread failed (Win32 error %lu).", GetLastError());
            return;
        }

        CloseHandle(thread);
    }
}
