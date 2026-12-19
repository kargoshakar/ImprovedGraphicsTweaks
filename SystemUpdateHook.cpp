#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <MinHook.h>

#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "SystemUpdateHook.h"

namespace ImprovedGraphicsTweaks
{
    namespace
    {
        using SystemUpdateFunction = bool(__fastcall*)(void* self, int updateFlags, int pauseMode);
        using ConsoleGetCVarFunction = void* (__fastcall*)(void* console, const char* name);
        using CVarGetFValFunction = float(__fastcall*)(void* cvar);
        using CVarSetFloatFunction = void(__fastcall*)(void* cvar, float value);

        constexpr std::size_t kMethodCodeReadBytes = 32;
        constexpr DWORD kFirstUpdateTimeoutMs = 120000;
        constexpr float kComparisonTolerance = 0.0001f;

        struct MethodEntrySnapshot
        {
            bool attempted = false;
            bool slotPointerRead = false;
            bool executableImageTarget = false;
            bool codeRead = false;
            bool fingerprintMatches = false;
            DWORD readError = ERROR_SUCCESS;
            std::uintptr_t target = 0;
            std::uintptr_t allocationBase = 0;
            std::uintptr_t rva = 0;
            BYTE code[kMethodCodeReadBytes]{};
        };

        struct CVarMethodsSnapshot
        {
            bool attempted = false;
            std::uintptr_t cvarObject = 0;
            std::uintptr_t vtable = 0;
            std::uintptr_t vtableAllocationBase = 0;
            std::uintptr_t engineImageBase = 0;
            std::uint32_t engineImageSize = 0;
            DWORD threadId = 0;
            DWORD readError = ERROR_SUCCESS;
            bool vtableInEngineImage = false;
            MethodEntrySnapshot getFVal{};
            MethodEntrySnapshot setFloat{};
        };

        enum class SetFloatOutcome : std::uint32_t
        {
            NotAttempted = 0,
            SkippedNoValidConfig,
            SkippedOutOfRangeConfig,
            SkippedGetFValUnavailable,
            SkippedInvalidEngineValue,
            SkippedAlreadyMatches,
            SkippedCandidateMismatch,
            CallRaisedException,
            ReadbackRaisedException,
            ReadbackVerified,
            ReadbackMismatch
        };

        // Controls whether the one-shot callback is still allowed to perform FOV work.
        // The monitor can atomically cancel an update that never arrived before timeout.
        enum class UpdateCallbackState : std::uint32_t
        {
            Armed = 0,
            Running,
            Completed,
            Cancelled
        };

        std::atomic<SystemUpdateFunction> g_originalUpdate{ nullptr };
        std::atomic<ConsoleGetCVarFunction> g_getCVar{ nullptr };
        std::atomic<void*> g_consoleObject{ nullptr };
        std::atomic<bool> g_installAttempted{ false };
        std::atomic<bool> g_hookEnabled{ false };
        std::atomic<bool> g_firstUpdateSeen{ false };
        std::atomic<UpdateCallbackState> g_updateCallbackState{ UpdateCallbackState::Armed };
        std::atomic<bool> g_getCVarLookupCompleted{ false };

        std::atomic<DWORD> g_firstUpdateThreadId{ 0 };
        std::atomic<int> g_firstUpdateFlags{ 0 };
        std::atomic<int> g_firstPauseMode{ 0 };
        std::atomic<bool> g_firstUpdateResult{ false };

        std::atomic<DWORD> g_getCVarThreadId{ 0 };
        std::atomic<DWORD> g_getCVarExceptionCode{ 0 };
        std::atomic<std::uintptr_t> g_getCVarResult{ 0 };

        std::atomic<bool> g_getFValAttempted{ false };
        std::atomic<bool> g_getFValCallCompleted{ false };
        std::atomic<DWORD> g_getFValExceptionCode{ 0 };
        std::atomic<std::uintptr_t> g_getFValTarget{ 0 };
        std::atomic<std::uint32_t> g_getFValBits{ 0 };

        std::atomic<SetFloatOutcome> g_setFloatOutcome{ SetFloatOutcome::NotAttempted };
        std::atomic<DWORD> g_setFloatExceptionCode{ 0 };
        std::atomic<DWORD> g_setFloatReadbackExceptionCode{ 0 };
        std::atomic<std::uintptr_t> g_setFloatTarget{ 0 };
        std::atomic<std::uint32_t> g_setFloatRequestedBits{ 0 };
        std::atomic<std::uint32_t> g_setFloatReadbackBits{ 0 };

        const BuildProfile* g_profile = nullptr;
        std::uintptr_t g_engineImageBase = 0;
        std::uint32_t g_engineImageSize = 0;
        GameConfigFovResult g_gameConfigFov{};
        void* g_updateTarget = nullptr;
        HANDLE g_firstUpdateEvent = nullptr;
        CVarMethodsSnapshot g_cvarMethodsSnapshot{};

        bool ReadCurrentProcessMemory(
            std::uintptr_t address,
            void* output,
            std::size_t size) noexcept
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

        bool IsReadableCommittedMemory(
            std::uintptr_t address,
            std::size_t size,
            MEMORY_BASIC_INFORMATION* information = nullptr) noexcept
        {
            if (address == 0 || size == 0)
                return false;

            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) != sizeof(mbi))
                return false;
            if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0)
                return false;

            const DWORD protection = mbi.Protect & 0xFF;
            const bool readable = protection == PAGE_READONLY ||
                protection == PAGE_READWRITE ||
                protection == PAGE_WRITECOPY ||
                protection == PAGE_EXECUTE_READ ||
                protection == PAGE_EXECUTE_READWRITE ||
                protection == PAGE_EXECUTE_WRITECOPY;
            if (!readable)
                return false;

            const std::uintptr_t regionStart = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
            if (address < regionStart || size > mbi.RegionSize ||
                address - regionStart > mbi.RegionSize - size)
            {
                return false;
            }

            if (information)
                *information = mbi;
            return true;
        }

        bool IsExecutableImageAddress(
            std::uintptr_t address,
            MEMORY_BASIC_INFORMATION* information = nullptr) noexcept
        {
            if (address == 0)
                return false;

            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) != sizeof(mbi))
                return false;
            if (mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE ||
                (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0)
            {
                return false;
            }

            const DWORD protection = mbi.Protect & 0xFF;
            const bool executable = protection == PAGE_EXECUTE ||
                protection == PAGE_EXECUTE_READ ||
                protection == PAGE_EXECUTE_READWRITE ||
                protection == PAGE_EXECUTE_WRITECOPY;
            if (!executable)
                return false;

            if (information)
                *information = mbi;
            return true;
        }

        bool IsMethodProfileUsable(const MethodProfile& method) noexcept
        {
            return method.vtableByteOffset != 0 &&
                (method.vtableByteOffset % sizeof(std::uintptr_t)) == 0 &&
                method.rva != 0 &&
                method.fingerprint != nullptr &&
                method.fingerprintSize != 0 &&
                method.fingerprintSize <= kMethodCodeReadBytes;
        }

        MethodEntrySnapshot ReadVtableMethodReadOnly(
            std::uintptr_t vtable,
            std::uintptr_t vtableAllocationBase,
            std::uintptr_t engineImageBase,
            std::uint32_t engineImageSize,
            const MethodProfile& method) noexcept
        {
            MethodEntrySnapshot record{};
            record.attempted = true;

            if (!IsMethodProfileUsable(method) || vtable == 0 ||
                vtable < engineImageBase || engineImageSize == 0 ||
                method.vtableByteOffset > engineImageSize)
            {
                record.readError = ERROR_INVALID_PARAMETER;
                return record;
            }

            const std::uintptr_t vtableRva = vtable - engineImageBase;
            if (vtableRva >= engineImageSize ||
                method.vtableByteOffset > engineImageSize - vtableRva ||
                sizeof(std::uintptr_t) > engineImageSize - vtableRva - method.vtableByteOffset)
            {
                record.readError = ERROR_INVALID_ADDRESS;
                return record;
            }

            const std::uintptr_t slotAddress = vtable + method.vtableByteOffset;
            MEMORY_BASIC_INFORMATION slotMbi{};
            if (!IsReadableCommittedMemory(slotAddress, sizeof(std::uintptr_t), &slotMbi) ||
                slotMbi.Type != MEM_IMAGE ||
                reinterpret_cast<std::uintptr_t>(slotMbi.AllocationBase) != vtableAllocationBase)
            {
                record.readError = ERROR_NOACCESS;
                return record;
            }

            if (!ReadCurrentProcessMemory(slotAddress, &record.target, sizeof(record.target)) ||
                record.target == 0)
            {
                record.readError = ERROR_INVALID_ADDRESS;
                return record;
            }
            record.slotPointerRead = true;

            MEMORY_BASIC_INFORMATION targetMbi{};
            if (!IsExecutableImageAddress(record.target, &targetMbi))
            {
                record.readError = ERROR_INVALID_FUNCTION;
                return record;
            }

            record.executableImageTarget = true;
            record.allocationBase = reinterpret_cast<std::uintptr_t>(targetMbi.AllocationBase);
            if (record.allocationBase != engineImageBase || record.target < engineImageBase)
            {
                record.readError = ERROR_MOD_NOT_FOUND;
                return record;
            }

            record.rva = record.target - engineImageBase;
            if (record.rva >= engineImageSize ||
                !ReadCurrentProcessMemory(record.target, record.code, sizeof(record.code)))
            {
                record.readError = ERROR_PARTIAL_COPY;
                return record;
            }

            record.codeRead = true;
            record.fingerprintMatches = record.rva == method.rva &&
                std::memcmp(record.code, method.fingerprint, method.fingerprintSize) == 0;
            return record;
        }

        void InspectCVarMethodsReadOnly(
            void* cvar,
            DWORD threadId,
            const BuildProfile& profile,
            CVarMethodsSnapshot* snapshot) noexcept
        {
            if (!snapshot)
                return;

            *snapshot = {};
            snapshot->attempted = true;
            snapshot->cvarObject = reinterpret_cast<std::uintptr_t>(cvar);
            snapshot->threadId = threadId;
            snapshot->engineImageBase = g_engineImageBase;
            snapshot->engineImageSize = g_engineImageSize;

            if (!cvar)
            {
                snapshot->readError = ERROR_INVALID_ADDRESS;
                return;
            }

            const std::uintptr_t objectAddress = reinterpret_cast<std::uintptr_t>(cvar);
            if (!IsReadableCommittedMemory(objectAddress, sizeof(std::uintptr_t)))
            {
                snapshot->readError = ERROR_NOACCESS;
                return;
            }

            if (!ReadCurrentProcessMemory(objectAddress, &snapshot->vtable, sizeof(snapshot->vtable)) ||
                snapshot->vtable == 0)
            {
                snapshot->readError = ERROR_INVALID_ADDRESS;
                return;
            }

            MEMORY_BASIC_INFORMATION vtableMbi{};
            if (!IsReadableCommittedMemory(snapshot->vtable, sizeof(std::uintptr_t), &vtableMbi) ||
                vtableMbi.Type != MEM_IMAGE)
            {
                snapshot->readError = ERROR_INVALID_ADDRESS;
                return;
            }

            snapshot->vtableAllocationBase = reinterpret_cast<std::uintptr_t>(vtableMbi.AllocationBase);
            snapshot->vtableInEngineImage = snapshot->vtableAllocationBase == g_engineImageBase &&
                snapshot->vtable >= g_engineImageBase &&
                snapshot->vtable - g_engineImageBase < g_engineImageSize;
            if (!snapshot->vtableInEngineImage)
            {
                snapshot->readError = ERROR_MOD_NOT_FOUND;
                return;
            }

            // Inspect exactly the two ICVar methods used by this mod. No vtable
            // enumeration, unrelated method reads, or speculative slot guesses.
            snapshot->getFVal = ReadVtableMethodReadOnly(
                snapshot->vtable, snapshot->vtableAllocationBase,
                g_engineImageBase, g_engineImageSize, profile.cvarGetFVal);
            snapshot->setFloat = ReadVtableMethodReadOnly(
                snapshot->vtable, snapshot->vtableAllocationBase,
                g_engineImageBase, g_engineImageSize, profile.cvarSetFloat);
        }

        bool IsExpectedMethod(
            const CVarMethodsSnapshot& snapshot,
            const MethodEntrySnapshot& entry,
            const MethodProfile& method) noexcept
        {
            return snapshot.attempted && snapshot.cvarObject != 0 &&
                snapshot.vtableInEngineImage && entry.attempted &&
                entry.slotPointerRead && entry.executableImageTarget &&
                entry.codeRead && entry.fingerprintMatches &&
                entry.allocationBase == snapshot.engineImageBase &&
                entry.rva == method.rva &&
                method.rva != 0 && method.fingerprint != nullptr &&
                method.fingerprintSize != 0 && method.fingerprintSize <= kMethodCodeReadBytes;
        }

        void* InvokeGetCVarWithSeh(
            void* console,
            ConsoleGetCVarFunction getCVar,
            const char* variableName,
            DWORD* exceptionCode) noexcept
        {
            if (exceptionCode)
                *exceptionCode = 0;
            __try
            {
                return getCVar(console, variableName);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                if (exceptionCode)
                    *exceptionCode = GetExceptionCode();
                return nullptr;
            }
        }

        float InvokeGetFValWithSeh(
            void* cvar,
            CVarGetFValFunction getFVal,
            DWORD* exceptionCode) noexcept
        {
            if (exceptionCode)
                *exceptionCode = 0;
            __try
            {
                return getFVal(cvar);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                if (exceptionCode)
                    *exceptionCode = GetExceptionCode();
                return 0.0f;
            }
        }

        bool InvokeSetFloatWithSeh(
            void* cvar,
            CVarSetFloatFunction setFloat,
            float value,
            DWORD* exceptionCode) noexcept
        {
            if (exceptionCode)
                *exceptionCode = 0;
            __try
            {
                setFloat(cvar, value);
                return true;
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                if (exceptionCode)
                    *exceptionCode = GetExceptionCode();
                return false;
            }
        }

        void StoreFloatBits(std::atomic<std::uint32_t>& destination, float value) noexcept
        {
            std::uint32_t bits = 0;
            static_assert(sizeof(bits) == sizeof(value), "float must be 32-bit");
            std::memcpy(&bits, &value, sizeof(bits));
            destination.store(bits, std::memory_order_release);
        }

        float LoadFloatBits(const std::atomic<std::uint32_t>& source) noexcept
        {
            const std::uint32_t bits = source.load(std::memory_order_acquire);
            float value = 0.0f;
            std::memcpy(&value, &bits, sizeof(value));
            return value;
        }

        void TryReadCVarFloatValue(void* cvar) noexcept
        {
            g_getFValAttempted.store(true, std::memory_order_release);

            if (!g_profile || !cvar ||
                !IsExpectedMethod(g_cvarMethodsSnapshot,
                    g_cvarMethodsSnapshot.getFVal, g_profile->cvarGetFVal))
            {
                g_getFValExceptionCode.store(ERROR_INVALID_FUNCTION, std::memory_order_release);
                g_getFValTarget.store(g_cvarMethodsSnapshot.getFVal.target, std::memory_order_release);
                g_getFValCallCompleted.store(true, std::memory_order_release);
                return;
            }

            const CVarGetFValFunction getFVal =
                reinterpret_cast<CVarGetFValFunction>(g_cvarMethodsSnapshot.getFVal.target);
            DWORD exceptionCode = 0;
            const float value = InvokeGetFValWithSeh(cvar, getFVal, &exceptionCode);

            g_getFValTarget.store(g_cvarMethodsSnapshot.getFVal.target, std::memory_order_release);
            g_getFValExceptionCode.store(exceptionCode, std::memory_order_release);
            StoreFloatBits(g_getFValBits, value);
            g_getFValCallCompleted.store(true, std::memory_order_release);
        }

        void TryApplyConfiguredFov(void* cvar) noexcept
        {
            if (!g_profile || g_gameConfigFov.status != GameConfigStatus::FoundValidValue)
            {
                g_setFloatOutcome.store(SetFloatOutcome::SkippedNoValidConfig, std::memory_order_release);
                return;
            }

            const float requestedValue = g_gameConfigFov.value;
            if (!std::isfinite(requestedValue))
            {
                g_setFloatOutcome.store(SetFloatOutcome::SkippedNoValidConfig, std::memory_order_release);
                return;
            }

            if (requestedValue < g_profile->minimumFov || requestedValue > g_profile->maximumFov)
            {
                g_setFloatOutcome.store(SetFloatOutcome::SkippedOutOfRangeConfig, std::memory_order_release);
                return;
            }

            if (!g_getFValAttempted.load(std::memory_order_acquire) ||
                !g_getFValCallCompleted.load(std::memory_order_acquire) ||
                g_getFValExceptionCode.load(std::memory_order_acquire) != 0)
            {
                g_setFloatOutcome.store(SetFloatOutcome::SkippedGetFValUnavailable, std::memory_order_release);
                return;
            }

            const float currentValue = LoadFloatBits(g_getFValBits);
            if (!std::isfinite(currentValue))
            {
                g_setFloatOutcome.store(SetFloatOutcome::SkippedInvalidEngineValue, std::memory_order_release);
                return;
            }

            if (std::fabs(requestedValue - currentValue) <= kComparisonTolerance)
            {
                g_setFloatOutcome.store(SetFloatOutcome::SkippedAlreadyMatches, std::memory_order_release);
                return;
            }

            if (!cvar || !g_profile ||
                !IsExpectedMethod(g_cvarMethodsSnapshot,
                    g_cvarMethodsSnapshot.setFloat, g_profile->cvarSetFloat) ||
                !IsExpectedMethod(g_cvarMethodsSnapshot,
                    g_cvarMethodsSnapshot.getFVal, g_profile->cvarGetFVal))
            {
                g_setFloatOutcome.store(SetFloatOutcome::SkippedCandidateMismatch, std::memory_order_release);
                return;
            }

            const CVarSetFloatFunction setFloat =
                reinterpret_cast<CVarSetFloatFunction>(g_cvarMethodsSnapshot.setFloat.target);
            const CVarGetFValFunction getFVal =
                reinterpret_cast<CVarGetFValFunction>(g_cvarMethodsSnapshot.getFVal.target);

            g_setFloatTarget.store(g_cvarMethodsSnapshot.setFloat.target, std::memory_order_release);
            StoreFloatBits(g_setFloatRequestedBits, requestedValue);

            DWORD setExceptionCode = 0;
            const bool setCompleted = InvokeSetFloatWithSeh(
                cvar, setFloat, requestedValue, &setExceptionCode);
            g_setFloatExceptionCode.store(setExceptionCode, std::memory_order_release);
            if (!setCompleted)
            {
                g_setFloatOutcome.store(SetFloatOutcome::CallRaisedException, std::memory_order_release);
                return;
            }

            DWORD readbackExceptionCode = 0;
            const float readbackValue = InvokeGetFValWithSeh(cvar, getFVal, &readbackExceptionCode);
            g_setFloatReadbackExceptionCode.store(readbackExceptionCode, std::memory_order_release);
            StoreFloatBits(g_setFloatReadbackBits, readbackValue);

            if (readbackExceptionCode != 0)
            {
                g_setFloatOutcome.store(SetFloatOutcome::ReadbackRaisedException, std::memory_order_release);
                return;
            }

            if (std::isfinite(readbackValue) &&
                std::fabs(requestedValue - readbackValue) <= kComparisonTolerance)
            {
                g_setFloatOutcome.store(SetFloatOutcome::ReadbackVerified, std::memory_order_release);
            }
            else
            {
                g_setFloatOutcome.store(SetFloatOutcome::ReadbackMismatch, std::memory_order_release);
            }
        }

        void LogMethodValidation(const char* methodName, const MethodProfile& profile,
            const MethodEntrySnapshot& record) noexcept
        {
            char message[640]{};
            const std::size_t slot = profile.vtableByteOffset / sizeof(std::uintptr_t);
            const char* status = !record.attempted ? "not-inspected" :
                !record.slotPointerRead ? "slot-unreadable" :
                !record.executableImageTarget ? "target-not-executable-image" :
                !record.codeRead ? "code-unreadable" :
                record.rva != profile.rva ? "rva-mismatch" :
                !record.fingerprintMatches ? "fingerprint-mismatch" : "match";

            sprintf_s(message,
                "%s: slot[%02llu] byteOffset=0x%llX; target=0x%llX; observedRva=0x%llX; expectedRva=0x%llX; fingerprint=%s; readError=%lu.",
                methodName,
                static_cast<unsigned long long>(slot),
                static_cast<unsigned long long>(profile.vtableByteOffset),
                static_cast<unsigned long long>(record.target),
                static_cast<unsigned long long>(record.rva),
                static_cast<unsigned long long>(profile.rva),
                status,
                static_cast<unsigned long>(record.readError));
            LogHookMessage(message);
        }

        void LogCVarMethodsInspection() noexcept
        {
            const CVarMethodsSnapshot& snapshot = g_cvarMethodsSnapshot;
            if (!snapshot.attempted)
            {
                LogHookMessage("ICVar methods: inspection was not performed.");
                return;
            }

            char message[512]{};
            sprintf_s(message,
                "ICVar: object=0x%llX; vtable=0x%llX; vtableInPreyDll=%s; threadId=%lu.",
                static_cast<unsigned long long>(snapshot.cvarObject),
                static_cast<unsigned long long>(snapshot.vtable),
                snapshot.vtableInEngineImage ? "yes" : "no",
                static_cast<unsigned long>(snapshot.threadId));
            LogHookMessage(message);

            if (!g_profile)
            {
                LogHookMessage("ICVar methods: no active Build Profile; no method can be validated.");
                return;
            }

            LogMethodValidation("ICVar::GetFVal", g_profile->cvarGetFVal, snapshot.getFVal);
            LogMethodValidation("ICVar::Set(float)", g_profile->cvarSetFloat, snapshot.setFloat);
        }

        bool __fastcall HookedSystemUpdate(void* self, int updateFlags, int pauseMode) noexcept
        {
            const SystemUpdateFunction original = g_originalUpdate.load(std::memory_order_acquire);
            if (!original)
                return false;

            const bool result = original(self, updateFlags, pauseMode);
            UpdateCallbackState expectedState = UpdateCallbackState::Armed;
            if (g_updateCallbackState.compare_exchange_strong(
                    expectedState,
                    UpdateCallbackState::Running,
                    std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                g_firstUpdateSeen.store(true, std::memory_order_release);
                const DWORD callbackThreadId = GetCurrentThreadId();
                g_firstUpdateThreadId.store(callbackThreadId, std::memory_order_release);
                g_firstUpdateFlags.store(updateFlags, std::memory_order_release);
                g_firstPauseMode.store(pauseMode, std::memory_order_release);
                g_firstUpdateResult.store(result, std::memory_order_release);

                const ConsoleGetCVarFunction getCVar = g_getCVar.load(std::memory_order_acquire);
                void* const console = g_consoleObject.load(std::memory_order_acquire);
                const char* variableName = (g_profile && g_profile->fovCVarName)
                    ? g_profile->fovCVarName : "cl_fov";

                DWORD exceptionCode = 0;
                void* cvar = nullptr;
                if (getCVar && console)
                    cvar = InvokeGetCVarWithSeh(console, getCVar, variableName, &exceptionCode);
                else
                    exceptionCode = ERROR_INVALID_ADDRESS;

                g_getCVarThreadId.store(callbackThreadId, std::memory_order_release);
                g_getCVarExceptionCode.store(exceptionCode, std::memory_order_release);
                g_getCVarResult.store(reinterpret_cast<std::uintptr_t>(cvar), std::memory_order_release);
                g_getCVarLookupCompleted.store(true, std::memory_order_release);

                if (exceptionCode == 0 && cvar != nullptr && g_profile)
                {
                    InspectCVarMethodsReadOnly(cvar, callbackThreadId, *g_profile, &g_cvarMethodsSnapshot);
                    TryReadCVarFloatValue(cvar);
                    TryApplyConfiguredFov(cvar);
                }
                else
                {
                    g_cvarMethodsSnapshot = {};
                    g_cvarMethodsSnapshot.attempted = true;
                    g_cvarMethodsSnapshot.cvarObject = reinterpret_cast<std::uintptr_t>(cvar);
                    g_cvarMethodsSnapshot.threadId = callbackThreadId;
                    g_cvarMethodsSnapshot.readError = exceptionCode;
                    g_getFValAttempted.store(false, std::memory_order_release);
                    g_getFValCallCompleted.store(false, std::memory_order_release);
                    g_setFloatOutcome.store(SetFloatOutcome::SkippedGetFValUnavailable, std::memory_order_release);
                }

                // Publish completion before signalling the monitor. If SetEvent fails,
                // the monitor's timeout path can still observe Completed and disable the hook.
                g_updateCallbackState.store(UpdateCallbackState::Completed, std::memory_order_release);
                if (g_firstUpdateEvent && !SetEvent(g_firstUpdateEvent))
                {
                    char message[192]{};
                    sprintf_s(message,
                        "Could not signal the first-update monitor (Win32 error=%lu); monitor timeout will perform cleanup.",
                        GetLastError());
                    LogHookMessage(message);
                }
            }

            return result;
        }

        void LogGetCVarResult() noexcept
        {
            if (!g_getCVarLookupCompleted.load(std::memory_order_acquire))
            {
                LogHookMessage("GetCVar: no lookup result was recorded.");
                return;
            }

            const DWORD exceptionCode = g_getCVarExceptionCode.load(std::memory_order_acquire);
            const std::uintptr_t cvarAddress = g_getCVarResult.load(std::memory_order_acquire);
            const DWORD threadId = g_getCVarThreadId.load(std::memory_order_acquire);
            const char* variableName = (g_profile && g_profile->fovCVarName)
                ? g_profile->fovCVarName : "cl_fov";
            char message[512]{};

            if (exceptionCode != 0)
            {
                sprintf_s(message,
                    "GetCVar(\"%s\") raised SEH exception 0x%08lX on threadId=%lu; one lookup only, no retry.",
                    variableName, static_cast<unsigned long>(exceptionCode),
                    static_cast<unsigned long>(threadId));
            }
            else if (cvarAddress != 0)
            {
                sprintf_s(message,
                    "GetCVar(\"%s\") returned ICVar*=0x%llX on threadId=%lu.",
                    variableName, static_cast<unsigned long long>(cvarAddress),
                    static_cast<unsigned long>(threadId));
            }
            else
            {
                sprintf_s(message,
                    "GetCVar(\"%s\") returned nullptr on threadId=%lu. CVar was not available at the first ISystem::Update; no retry is performed by design.",
                    variableName, static_cast<unsigned long>(threadId));
            }
            LogHookMessage(message);
        }

        void LogGetFValResult() noexcept
        {
            if (!g_getFValAttempted.load(std::memory_order_acquire))
            {
                LogHookMessage("GetFVal: not attempted because GetCVar did not return a usable ICVar pointer.");
                return;
            }

            if (!g_getFValCallCompleted.load(std::memory_order_acquire))
            {
                LogHookMessage("GetFVal: read attempt did not complete.");
                return;
            }

            const DWORD exceptionCode = g_getFValExceptionCode.load(std::memory_order_acquire);
            const std::uintptr_t target = g_getFValTarget.load(std::memory_order_acquire);
            char message[512]{};
            if (exceptionCode == ERROR_INVALID_FUNCTION)
            {
                sprintf_s(message,
                    "GetFVal: call skipped because the profile's slot/RVA/fingerprint did not match; target=0x%llX.",
                    static_cast<unsigned long long>(target));
                LogHookMessage(message);
                return;
            }
            if (exceptionCode != 0)
            {
                sprintf_s(message,
                    "GetFVal: call raised SEH exception 0x%08lX; target=0x%llX.",
                    static_cast<unsigned long>(exceptionCode),
                    static_cast<unsigned long long>(target));
                LogHookMessage(message);
                return;
            }

            const float value = LoadFloatBits(g_getFValBits);
            sprintf_s(message,
                "GetFVal: succeeded; target=0x%llX; value=%.6f; finite=%s.",
                static_cast<unsigned long long>(target),
                static_cast<double>(value),
                std::isfinite(value) ? "yes" : "no");
            LogHookMessage(message);
        }

        void LogConfigComparison() noexcept
        {
            if (!g_profile)
            {
                LogHookMessage("Config comparison: skipped because no Build Profile is active.");
                return;
            }

            if (g_gameConfigFov.status != GameConfigStatus::FoundValidValue)
            {
                char message[640]{};
                sprintf_s(message,
                    "Config comparison: skipped (%s). No fallback value will be assigned; the engine CVar is left unchanged.",
                    GameConfigStatusName(g_gameConfigFov.status));
                LogHookMessage(message);
                return;
            }

            if (!g_getFValCallCompleted.load(std::memory_order_acquire) ||
                g_getFValExceptionCode.load(std::memory_order_acquire) != 0)
            {
                LogHookMessage("Config comparison: skipped because the engine value could not be read; Set was not called.");
                return;
            }

            const float engineValue = LoadFloatBits(g_getFValBits);
            if (!std::isfinite(engineValue))
            {
                LogHookMessage("Config comparison: skipped because the engine value is not finite; Set was not called.");
                return;
            }

            const float difference = std::fabs(g_gameConfigFov.value - engineValue);
            char message[768]{};
            if (g_gameConfigFov.wasClamped)
            {
                sprintf_s(message,
                    "Config comparison: %s sourceConfig=%.6f; effectiveConfig=%.6f (clamped to inclusive range [%.6f, %.6f]); engine=%.6f; absoluteDifference=%.6f; result=%s.",
                    g_profile->fovCVarName ? g_profile->fovCVarName : "cl_fov",
                    g_gameConfigFov.sourceValue,
                    static_cast<double>(g_gameConfigFov.value),
                    static_cast<double>(g_profile->minimumFov),
                    static_cast<double>(g_profile->maximumFov),
                    static_cast<double>(engineValue),
                    static_cast<double>(difference),
                    difference <= kComparisonTolerance ? "match" : "different");
            }
            else
            {
                sprintf_s(message,
                    "Config comparison: %s sourceConfig=%.6f; effectiveConfig=%.6f (unchanged); engine=%.6f; absoluteDifference=%.6f; allowedRange=[%.6f, %.6f]; result=%s.",
                    g_profile->fovCVarName ? g_profile->fovCVarName : "cl_fov",
                    g_gameConfigFov.sourceValue,
                    static_cast<double>(g_gameConfigFov.value),
                    static_cast<double>(engineValue),
                    static_cast<double>(difference),
                    static_cast<double>(g_profile->minimumFov),
                    static_cast<double>(g_profile->maximumFov),
                    difference <= kComparisonTolerance ? "match" : "different");
            }
            LogHookMessage(message);
        }

        void LogSetFloatApplyResult() noexcept
        {
            const SetFloatOutcome outcome = g_setFloatOutcome.load(std::memory_order_acquire);
            char message[768]{};

            switch (outcome)
            {
            case SetFloatOutcome::NotAttempted:
                LogHookMessage("Set(float): no application attempt was recorded.");
                return;
            case SetFloatOutcome::SkippedNoValidConfig:
                sprintf_s(message,
                    "Set(float): skipped because config status is %s. No fallback value was assigned.",
                    GameConfigStatusName(g_gameConfigFov.status));
                LogHookMessage(message);
                return;
            case SetFloatOutcome::SkippedOutOfRangeConfig:
                sprintf_s(message,
                    "Set(float): skipped because requested value %.6f is outside the inclusive profile range [%.6f, %.6f].",
                    static_cast<double>(g_gameConfigFov.value),
                    g_profile ? static_cast<double>(g_profile->minimumFov) : 0.0,
                    g_profile ? static_cast<double>(g_profile->maximumFov) : 0.0);
                LogHookMessage(message);
                return;
            case SetFloatOutcome::SkippedGetFValUnavailable:
                LogHookMessage("Set(float): skipped because GetCVar/GetFVal was unavailable or failed. The CVar was not modified.");
                return;
            case SetFloatOutcome::SkippedInvalidEngineValue:
                LogHookMessage("Set(float): skipped because the current engine value is not finite.");
                return;
            case SetFloatOutcome::SkippedAlreadyMatches:
                sprintf_s(message,
                    "Set(float): skipped because values already match (%.6f). Setter was not called.",
                    static_cast<double>(LoadFloatBits(g_getFValBits)));
                LogHookMessage(message);
                return;
            case SetFloatOutcome::SkippedCandidateMismatch:
                LogHookMessage("Set(float): skipped because the profile's slot/RVA/fingerprint validation failed. Setter was not called.");
                return;
            default:
                break;
            }

            const float requestedValue = LoadFloatBits(g_setFloatRequestedBits);
            const std::uintptr_t target = g_setFloatTarget.load(std::memory_order_acquire);
            if (outcome == SetFloatOutcome::CallRaisedException)
            {
                sprintf_s(message,
                    "Set(float): call raised SEH exception 0x%08lX; target=0x%llX; requested=%.6f.",
                    static_cast<unsigned long>(g_setFloatExceptionCode.load(std::memory_order_acquire)),
                    static_cast<unsigned long long>(target),
                    static_cast<double>(requestedValue));
                LogHookMessage(message);
                return;
            }
            if (outcome == SetFloatOutcome::ReadbackRaisedException)
            {
                sprintf_s(message,
                    "Set(float): setter returned, but GetFVal read-back raised SEH exception 0x%08lX; requested=%.6f.",
                    static_cast<unsigned long>(g_setFloatReadbackExceptionCode.load(std::memory_order_acquire)),
                    static_cast<double>(requestedValue));
                LogHookMessage(message);
                return;
            }

            const float readback = LoadFloatBits(g_setFloatReadbackBits);
            sprintf_s(message,
                "Set(float): invoked once; target=0x%llX; requested=%.6f; post-Set GetFVal=%.6f; absoluteDifference=%.6f; result=%s.",
                static_cast<unsigned long long>(target),
                static_cast<double>(requestedValue),
                static_cast<double>(readback),
                static_cast<double>(std::fabs(requestedValue - readback)),
                outcome == SetFloatOutcome::ReadbackVerified ? "verified" : "mismatch");
            LogHookMessage(message);
        }

        bool IsHookDisabledStatus(MH_STATUS status) noexcept
        {
            // MinHook reports MH_ERROR_DISABLED when another cleanup path has
            // already restored the original target bytes. Treat that as success.
            return status == MH_OK || status == MH_ERROR_DISABLED;
        }

        bool TryDisableHookWithRetries(unsigned int recoveryRound) noexcept
        {
            if (!g_updateTarget)
            {
                LogHookMessage("CRITICAL: cannot disable ISystem::Update hook because the target pointer is null.");
                return false;
            }

            constexpr unsigned int kDirectDisableAttempts = 8;
            constexpr DWORD kRetryDelaysMs[kDirectDisableAttempts] =
                { 50, 100, 200, 400, 600, 800, 1000, 1000 };

            MH_STATUS lastStatus = MH_UNKNOWN;
            for (unsigned int attempt = 0; attempt < kDirectDisableAttempts; ++attempt)
            {
                lastStatus = MH_DisableHook(g_updateTarget);
                if (IsHookDisabledStatus(lastStatus))
                {
                    g_hookEnabled.store(false, std::memory_order_release);
                    char message[256]{};
                    sprintf_s(message,
                        "Hook disable confirmed in recovery round %u, direct attempt %u (MinHook status=%d).",
                        recoveryRound, attempt + 1, static_cast<int>(lastStatus));
                    LogHookMessage(message);
                    return true;
                }

                // A short backoff gives MinHook another chance to freeze/resume
                // the process threads if a transient thread-enumeration or
                // page-protection failure caused the previous attempt to fail.
                Sleep(kRetryDelaysMs[attempt]);
            }

            char directFailure[256]{};
            sprintf_s(directFailure,
                "Direct hook-disable attempts exhausted in recovery round %u (last MinHook status=%d); trying queued disable.",
                recoveryRound, static_cast<int>(lastStatus));
            LogHookMessage(directFailure);

            // MinHook's queued path performs a separate apply phase. It is a
            // fallback, not a guarantee: its result is checked before we mark
            // the hook disabled.
            const MH_STATUS queueStatus = MH_QueueDisableHook(g_updateTarget);
            if (queueStatus == MH_OK)
            {
                const MH_STATUS applyStatus = MH_ApplyQueued();
                if (applyStatus == MH_OK)
                {
                    const MH_STATUS confirmStatus = MH_DisableHook(g_updateTarget);
                    if (IsHookDisabledStatus(confirmStatus))
                    {
                        g_hookEnabled.store(false, std::memory_order_release);
                        char message[256]{};
                        sprintf_s(message,
                            "Hook disable confirmed through queued fallback in recovery round %u (apply=%d, confirm=%d).",
                            recoveryRound, static_cast<int>(applyStatus), static_cast<int>(confirmStatus));
                        LogHookMessage(message);
                        return true;
                    }

                    char message[256]{};
                    sprintf_s(message,
                        "Queued disable applied but confirmation failed in recovery round %u (status=%d).",
                        recoveryRound, static_cast<int>(confirmStatus));
                    LogHookMessage(message);
                }
                else
                {
                    char message[256]{};
                    sprintf_s(message,
                        "MH_ApplyQueued failed in recovery round %u (status=%d).",
                        recoveryRound, static_cast<int>(applyStatus));
                    LogHookMessage(message);
                }
            }
            else if (queueStatus == MH_ERROR_DISABLED)
            {
                // The target is already disabled; confirm via a normal call.
                const MH_STATUS confirmStatus = MH_DisableHook(g_updateTarget);
                if (IsHookDisabledStatus(confirmStatus))
                {
                    g_hookEnabled.store(false, std::memory_order_release);
                    LogHookMessage("Hook was already disabled when the queued fallback was requested.");
                    return true;
                }
            }
            else
            {
                char message[256]{};
                sprintf_s(message,
                    "MH_QueueDisableHook failed in recovery round %u (status=%d).",
                    recoveryRound, static_cast<int>(queueStatus));
                LogHookMessage(message);
            }

            return false;
        }

        void DisableHookFromMonitor(const char* reason) noexcept
        {
            if (!g_hookEnabled.load(std::memory_order_acquire))
            {
                LogHookMessage("Hook cleanup requested, but the hook is already marked disabled.");
                return;
            }

            // If the monitor times out before a callback claims the one-shot
            // work, cancel it atomically. A callback that arrives later will
            // still call the original Update but will not touch any CVar.
            UpdateCallbackState expectedState = UpdateCallbackState::Armed;
            g_updateCallbackState.compare_exchange_strong(
                expectedState,
                UpdateCallbackState::Cancelled,
                std::memory_order_acq_rel,
                std::memory_order_acquire);

            constexpr unsigned int kRecoveryRounds = 5;
            bool disabled = false;
            for (unsigned int round = 1; round <= kRecoveryRounds; ++round)
            {
                if (TryDisableHookWithRetries(round))
                {
                    disabled = true;
                    break;
                }

                if (round < kRecoveryRounds)
                {
                    char message[256]{};
                    sprintf_s(message,
                        "Hook remains enabled after recovery round %u/%u; retrying cleanup in 2 seconds. The one-shot callback is no longer allowed to perform FOV work unless it already entered Running state.",
                        round, kRecoveryRounds);
                    LogHookMessage(message);
                    Sleep(2000);
                }
            }

            if (!disabled)
            {
                // Never remove an enabled MinHook entry and never unpin this
                // proxy while the engine may still branch into its detour.
                // The callback state is no longer Armed. If it is already
                // Running, that single in-flight operation may finish; every
                // later detour invocation only forwards to the original.
                LogHookMessage("CRITICAL: MinHook could not disable ISystem::Update after bounded retries and queued fallback. The detour may remain installed. The one-shot state is no longer Armed: at most the already-claimed callback may finish FOV work; later invocations only forward to the original trampoline. The proxy DLL is pinned for process lifetime. Do not attempt to unload it before process exit.");
                return;
            }

            char message[640]{};
            if (g_firstUpdateSeen.load(std::memory_order_acquire))
            {
                sprintf_s(message,
                    "ISystem::Update one-shot hook disabled. threadId=%lu; flags=%d; pauseMode=%d; result=%s. %s",
                    static_cast<unsigned long>(g_firstUpdateThreadId.load(std::memory_order_acquire)),
                    g_firstUpdateFlags.load(std::memory_order_acquire),
                    g_firstPauseMode.load(std::memory_order_acquire),
                    g_firstUpdateResult.load(std::memory_order_acquire) ? "true" : "false",
                    reason ? reason : "Cleanup completed.");
            }
            else
            {
                sprintf_s(message, "ISystem::Update hook disabled without observing a call. %s",
                    reason ? reason : "Cleanup completed.");
            }
            LogHookMessage(message);

            if (g_firstUpdateSeen.load(std::memory_order_acquire))
            {
                LogGetCVarResult();
                LogCVarMethodsInspection();
                LogGetFValResult();
                LogConfigComparison();
                LogSetFloatApplyResult();
            }
        }

        DWORD WINAPI FirstUpdateMonitorThread(void*) noexcept
        {
            const DWORD waitResult = WaitForSingleObject(g_firstUpdateEvent, kFirstUpdateTimeoutMs);
            if (waitResult == WAIT_OBJECT_0)
            {
                DisableHookFromMonitor("First original Update callback completed; one CVar lookup and one optional Set (only when a valid config was supplied) were performed.");
            }
            else if (waitResult == WAIT_TIMEOUT)
            {
                const UpdateCallbackState state = g_updateCallbackState.load(std::memory_order_acquire);
                if (state == UpdateCallbackState::Running)
                {
                    LogHookMessage("Startup timeout elapsed while the one-shot callback was still running; waiting up to 10 additional seconds for callback completion before disabling the hook.");
                    const DWORD drainResult = WaitForSingleObject(g_firstUpdateEvent, 10000);
                    if (drainResult == WAIT_OBJECT_0)
                        DisableHookFromMonitor("Callback completed during the additional drain interval after startup timeout.");
                    else
                        DisableHookFromMonitor("Callback did not signal completion within the additional drain interval; cleanup was attempted while the callback state was no longer pending.");
                }
                else if (state == UpdateCallbackState::Completed)
                {
                    DisableHookFromMonitor("Callback completed but the monitor event was not observed before timeout; cleanup was performed from the completed state.");
                }
                else
                {
                    DisableHookFromMonitor("No ISystem::Update callback was observed within the 120-second startup timeout; pending FOV work was cancelled and no CVar lookup was performed.");
                }
            }
            else
            {
                char message[256]{};
                sprintf_s(message, "First-update monitor wait failed (Win32 error=%lu).", GetLastError());
                LogHookMessage(message);
                DisableHookFromMonitor("Monitor wait failed; pending FOV work was cancelled and hook cleanup was attempted as a safety measure.");
            }

            // The event handle remains open until process exit. The callback
            // may be returning from SetEvent concurrently with this monitor.
            return 0;
        }

    }

    bool InstallSystemUpdateHook(
        const BuildProfile& profile,
        std::uintptr_t updateTargetAddress,
        std::uintptr_t consoleObjectAddress,
        std::uintptr_t getCVarFunctionAddress,
        std::uintptr_t engineImageBase,
        std::uint32_t engineImageSize,
        const GameConfigFovResult& gameConfigFov) noexcept
    {
        bool expected = false;
        if (!g_installAttempted.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
        {
            LogHookMessage("ISystem::Update hook installation was already attempted; duplicate request skipped.");
            return false;
        }

        if (!updateTargetAddress || !consoleObjectAddress || !getCVarFunctionAddress ||
            !engineImageBase || !engineImageSize || !profile.fovCVarName ||
            !profile.consoleGetCVar.rva || !profile.cvarGetFVal.rva ||
            !profile.cvarSetFloat.rva)
        {
            LogHookMessage("ISystem::Update hook refused: required profile methods, engine image bounds, or engine objects are missing.");
            return false;
        }

        g_profile = &profile;
        g_updateTarget = reinterpret_cast<void*>(updateTargetAddress);
        g_consoleObject.store(reinterpret_cast<void*>(consoleObjectAddress), std::memory_order_release);
        g_getCVar.store(reinterpret_cast<ConsoleGetCVarFunction>(getCVarFunctionAddress), std::memory_order_release);
        g_engineImageBase = engineImageBase;
        g_engineImageSize = engineImageSize;
        g_gameConfigFov = gameConfigFov;

        g_firstUpdateEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!g_firstUpdateEvent)
        {
            char message[256]{};
            sprintf_s(message, "CreateEvent for the update-hook monitor failed (Win32 error=%lu).", GetLastError());
            LogHookMessage(message);
            return false;
        }

        const MH_STATUS initializeStatus = MH_Initialize();
        if (initializeStatus != MH_OK && initializeStatus != MH_ERROR_ALREADY_INITIALIZED)
        {
            char message[256]{};
            sprintf_s(message, "MH_Initialize failed (status=%d).", static_cast<int>(initializeStatus));
            LogHookMessage(message);
            CloseHandle(g_firstUpdateEvent);
            g_firstUpdateEvent = nullptr;
            return false;
        }

        LPVOID trampoline = nullptr;
        const MH_STATUS createStatus = MH_CreateHook(
            g_updateTarget,
            reinterpret_cast<LPVOID>(&HookedSystemUpdate),
            &trampoline);
        if (createStatus != MH_OK || !trampoline)
        {
            char message[256]{};
            sprintf_s(message, "MH_CreateHook failed or returned no trampoline (status=%d).", static_cast<int>(createStatus));
            LogHookMessage(message);
            if (createStatus == MH_OK)
            {
                const MH_STATUS removeStatus = MH_RemoveHook(g_updateTarget);
                if (removeStatus != MH_OK)
                {
                    char cleanupMessage[192]{};
                    sprintf_s(cleanupMessage,
                        "MH_RemoveHook cleanup after trampoline failure also failed (status=%d); created hook was never enabled.",
                        static_cast<int>(removeStatus));
                    LogHookMessage(cleanupMessage);
                }
            }
            CloseHandle(g_firstUpdateEvent);
            g_firstUpdateEvent = nullptr;
            return false;
        }

        g_originalUpdate.store(reinterpret_cast<SystemUpdateFunction>(trampoline), std::memory_order_release);

        const MH_STATUS enableStatus = MH_EnableHook(g_updateTarget);
        if (enableStatus != MH_OK)
        {
            char message[256]{};
            sprintf_s(message, "MH_EnableHook failed (status=%d); no CVar lookup was performed.", static_cast<int>(enableStatus));
            LogHookMessage(message);
            const MH_STATUS removeStatus = MH_RemoveHook(g_updateTarget);
            if (removeStatus != MH_OK)
            {
                char cleanupMessage[192]{};
                sprintf_s(cleanupMessage,
                    "MH_RemoveHook cleanup after MH_EnableHook failure also failed (status=%d); target was not intentionally left enabled.",
                    static_cast<int>(removeStatus));
                LogHookMessage(cleanupMessage);
            }
            g_originalUpdate.store(nullptr, std::memory_order_release);
            CloseHandle(g_firstUpdateEvent);
            g_firstUpdateEvent = nullptr;
            return false;
        }

        g_hookEnabled.store(true, std::memory_order_release);
        HANDLE monitorThread = CreateThread(nullptr, 0, FirstUpdateMonitorThread, nullptr, 0, nullptr);
        if (!monitorThread)
        {
            const DWORD error = GetLastError();
            char message[320]{};
            sprintf_s(message,
                "Could not create a dedicated update-hook monitor thread (Win32 error=%lu); the build-detection worker will perform the monitor wait and cleanup synchronously.",
                error);
            LogHookMessage(message);

            // The hook is already enabled. Do not leave it unmanaged just
            // because a second worker thread could not be created: the current
            // BuildDetectionThread is not the game thread and can safely act
            // as the bounded monitor instead.
            FirstUpdateMonitorThread(nullptr);
            return true;
        }
        CloseHandle(monitorThread);

        char message[640]{};
        if (gameConfigFov.status == GameConfigStatus::NotChecked)
        {
            sprintf_s(message,
                "Read-only one-shot ISystem::Update diagnostic hook enabled for %s. It will look up %s once, validate GetFVal/Set(float) vtable targets, and call GetFVal once. Config was not read; Set(float) cannot be invoked in this mode.",
                profile.displayName ? profile.displayName : "unknown build",
                profile.fovCVarName);
        }
        else
        {
            sprintf_s(message,
                "One-shot ISystem::Update hook enabled for %s. It will look up %s once, inspect only GetFVal/Set(float), and apply a valid differing config value once within [%.6f, %.6f].",
                profile.displayName ? profile.displayName : "unknown build",
                profile.fovCVarName,
                static_cast<double>(profile.minimumFov),
                static_cast<double>(profile.maximumFov));
        }
        LogHookMessage(message);
        return true;
    }
}
