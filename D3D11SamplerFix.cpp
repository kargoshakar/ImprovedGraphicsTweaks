#define WIN32_LEAN_AND_MEAN
#include <Windows.h>

#include "D3D11SamplerFix.h"
#include "BuildProfiles.h"
#include "DiagnosticLog.h"

#ifndef IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX
#define IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX 0
#endif

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING || IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX

#include <dxgi.h>
#include <d3d11.h>
#include <MinHook.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdlib.h>
#include <wchar.h>

namespace ImprovedGraphicsTweaks
{
    namespace
    {
        using D3D11CreateDeviceFunction = HRESULT(WINAPI*)(
            IDXGIAdapter*,
            D3D_DRIVER_TYPE,
            HMODULE,
            UINT,
            const D3D_FEATURE_LEVEL*,
            UINT,
            UINT,
            ID3D11Device**,
            D3D_FEATURE_LEVEL*,
            ID3D11DeviceContext**);

        using D3D11CreateDeviceAndSwapChainFunction = HRESULT(WINAPI*)(
            IDXGIAdapter*,
            D3D_DRIVER_TYPE,
            HMODULE,
            UINT,
            const D3D_FEATURE_LEVEL*,
            UINT,
            UINT,
            const DXGI_SWAP_CHAIN_DESC*,
            IDXGISwapChain**,
            ID3D11Device**,
            D3D_FEATURE_LEVEL*,
            ID3D11DeviceContext**);

        using CreateSamplerStateFunction = HRESULT(STDMETHODCALLTYPE*)(
            ID3D11Device*,
            const D3D11_SAMPLER_DESC*,
            ID3D11SamplerState**);

        // ID3D11Device inherits the three IUnknown entries. CreateSamplerState
        // is the 21st ID3D11Device method, hence vtable entry 23 / byte offset 0xB8.
        constexpr std::size_t kCreateSamplerStateVtableIndex = 23;
        constexpr std::size_t kMaximumSamplerMethodHooks = 8;
        constexpr float kTargetAnisotropicMipLodBias = -1.0f;
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
        constexpr std::size_t kMaximumUniqueSamplerDescriptions = 256;
#endif

        struct SamplerMethodHook
        {
            void* target = nullptr;
            CreateSamplerStateFunction original = nullptr;
        };

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
        struct SamplerDescriptionRecord
        {
            D3D11_SAMPLER_DESC description{};
            std::uint64_t firstCall = 0;
            std::uint64_t observedCalls = 0;
        };
#endif

        SRWLOCK g_samplerMethodLock = SRWLOCK_INIT;
        SamplerMethodHook g_samplerMethodHooks[kMaximumSamplerMethodHooks]{};
        std::size_t g_samplerMethodHookCount = 0;

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
        SRWLOCK g_samplerDescriptionLock = SRWLOCK_INIT;
        SamplerDescriptionRecord g_samplerDescriptions[kMaximumUniqueSamplerDescriptions]{};
        std::size_t g_samplerDescriptionCount = 0;
        std::atomic<std::uint64_t> g_samplerCreateCallCount{ 0 };
        std::atomic<bool> g_descriptorLimitReported{ false };
        std::atomic<bool> g_unreadableDescriptorReported{ false };
        std::atomic<bool> g_samplerHookMissingReported{ false };
#endif
        std::atomic<D3D11CreateDeviceFunction> g_originalCreateDevice{ nullptr };
        std::atomic<D3D11CreateDeviceAndSwapChainFunction> g_originalCreateDeviceAndSwapChain{ nullptr };
        std::atomic<bool> g_started{ false };
        HMODULE g_d3d11Module = nullptr; // Intentionally retained for process lifetime.

        void LogMessage(const char* message) noexcept
        {
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
            LogD3D11Message(message ? message : "(null)");
#else
            UNREFERENCED_PARAMETER(message);
#endif
        }

        bool FilterUsesAnisotropy(D3D11_FILTER filter) noexcept
        {
            return filter == D3D11_FILTER_ANISOTROPIC ||
                filter == D3D11_FILTER_COMPARISON_ANISOTROPIC;
        }

        bool TryReadSamplerDescription(
            const D3D11_SAMPLER_DESC* source,
            D3D11_SAMPLER_DESC& destination) noexcept
        {
            if (!source)
                return false;

            SIZE_T bytesRead = 0;
            return ReadProcessMemory(
                GetCurrentProcess(),
                source,
                &destination,
                sizeof(destination),
                &bytesRead) != FALSE && bytesRead == sizeof(destination);
        }

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
        const char* FilterName(D3D11_FILTER filter) noexcept
        {
            switch (filter)
            {
            case D3D11_FILTER_MIN_MAG_MIP_POINT: return "MIN_MAG_MIP_POINT";
            case D3D11_FILTER_MIN_MAG_POINT_MIP_LINEAR: return "MIN_MAG_POINT_MIP_LINEAR";
            case D3D11_FILTER_MIN_POINT_MAG_LINEAR_MIP_POINT: return "MIN_POINT_MAG_LINEAR_MIP_POINT";
            case D3D11_FILTER_MIN_POINT_MAG_MIP_LINEAR: return "MIN_POINT_MAG_MIP_LINEAR";
            case D3D11_FILTER_MIN_LINEAR_MAG_MIP_POINT: return "MIN_LINEAR_MAG_MIP_POINT";
            case D3D11_FILTER_MIN_LINEAR_MAG_POINT_MIP_LINEAR: return "MIN_LINEAR_MAG_POINT_MIP_LINEAR";
            case D3D11_FILTER_MIN_MAG_LINEAR_MIP_POINT: return "MIN_MAG_LINEAR_MIP_POINT";
            case D3D11_FILTER_MIN_MAG_MIP_LINEAR: return "MIN_MAG_MIP_LINEAR";
            case D3D11_FILTER_ANISOTROPIC: return "ANISOTROPIC";
            case D3D11_FILTER_COMPARISON_MIN_MAG_MIP_POINT: return "COMPARISON_MIN_MAG_MIP_POINT";
            case D3D11_FILTER_COMPARISON_MIN_MAG_POINT_MIP_LINEAR: return "COMPARISON_MIN_MAG_POINT_MIP_LINEAR";
            case D3D11_FILTER_COMPARISON_MIN_POINT_MAG_LINEAR_MIP_POINT: return "COMPARISON_MIN_POINT_MAG_LINEAR_MIP_POINT";
            case D3D11_FILTER_COMPARISON_MIN_POINT_MAG_MIP_LINEAR: return "COMPARISON_MIN_POINT_MAG_MIP_LINEAR";
            case D3D11_FILTER_COMPARISON_MIN_LINEAR_MAG_MIP_POINT: return "COMPARISON_MIN_LINEAR_MAG_MIP_POINT";
            case D3D11_FILTER_COMPARISON_MIN_LINEAR_MAG_POINT_MIP_LINEAR: return "COMPARISON_MIN_LINEAR_MAG_POINT_MIP_LINEAR";
            case D3D11_FILTER_COMPARISON_MIN_MAG_LINEAR_MIP_POINT: return "COMPARISON_MIN_MAG_LINEAR_MIP_POINT";
            case D3D11_FILTER_COMPARISON_MIN_MAG_MIP_LINEAR: return "COMPARISON_MIN_MAG_MIP_LINEAR";
            case D3D11_FILTER_COMPARISON_ANISOTROPIC: return "COMPARISON_ANISOTROPIC";
            default: return "UNKNOWN";
            }
        }

        const char* AddressModeName(D3D11_TEXTURE_ADDRESS_MODE mode) noexcept
        {
            switch (mode)
            {
            case D3D11_TEXTURE_ADDRESS_WRAP: return "WRAP";
            case D3D11_TEXTURE_ADDRESS_MIRROR: return "MIRROR";
            case D3D11_TEXTURE_ADDRESS_CLAMP: return "CLAMP";
            case D3D11_TEXTURE_ADDRESS_BORDER: return "BORDER";
            case D3D11_TEXTURE_ADDRESS_MIRROR_ONCE: return "MIRROR_ONCE";
            default: return "UNKNOWN";
            }
        }

        const char* ComparisonFuncName(D3D11_COMPARISON_FUNC function) noexcept
        {
            switch (function)
            {
            case D3D11_COMPARISON_NEVER: return "NEVER";
            case D3D11_COMPARISON_LESS: return "LESS";
            case D3D11_COMPARISON_EQUAL: return "EQUAL";
            case D3D11_COMPARISON_LESS_EQUAL: return "LESS_EQUAL";
            case D3D11_COMPARISON_GREATER: return "GREATER";
            case D3D11_COMPARISON_NOT_EQUAL: return "NOT_EQUAL";
            case D3D11_COMPARISON_GREATER_EQUAL: return "GREATER_EQUAL";
            case D3D11_COMPARISON_ALWAYS: return "ALWAYS";
            default: return "UNKNOWN";
            }
        }

        bool SameFloatBits(float left, float right) noexcept
        {
            return std::memcmp(&left, &right, sizeof(float)) == 0;
        }

        bool FilterUsesComparison(D3D11_FILTER filter) noexcept
        {
            switch (filter)
            {
            case D3D11_FILTER_COMPARISON_MIN_MAG_MIP_POINT:
            case D3D11_FILTER_COMPARISON_MIN_MAG_POINT_MIP_LINEAR:
            case D3D11_FILTER_COMPARISON_MIN_POINT_MAG_LINEAR_MIP_POINT:
            case D3D11_FILTER_COMPARISON_MIN_POINT_MAG_MIP_LINEAR:
            case D3D11_FILTER_COMPARISON_MIN_LINEAR_MAG_MIP_POINT:
            case D3D11_FILTER_COMPARISON_MIN_LINEAR_MAG_POINT_MIP_LINEAR:
            case D3D11_FILTER_COMPARISON_MIN_MAG_LINEAR_MIP_POINT:
            case D3D11_FILTER_COMPARISON_MIN_MAG_MIP_LINEAR:
            case D3D11_FILTER_COMPARISON_ANISOTROPIC:
                return true;
            default:
                return false;
            }
        }

        // D3D11 ignores MaxAnisotropy for non-anisotropic filters and ignores
        // ComparisonFunc for non-comparison filters. Some runtime read-backs
        // canonicalize those inactive fields (for example to 0 / NEVER), so
        // compare only fields that are meaningful for the selected Filter.
        bool SameSamplerDescription(
            const D3D11_SAMPLER_DESC& left,
            const D3D11_SAMPLER_DESC& right) noexcept
        {
            if (left.Filter != right.Filter ||
                left.AddressU != right.AddressU ||
                left.AddressV != right.AddressV ||
                left.AddressW != right.AddressW ||
                !SameFloatBits(left.MipLODBias, right.MipLODBias) ||
                !SameFloatBits(left.MinLOD, right.MinLOD) ||
                !SameFloatBits(left.MaxLOD, right.MaxLOD))
            {
                return false;
            }

            if (FilterUsesAnisotropy(left.Filter) && left.MaxAnisotropy != right.MaxAnisotropy)
                return false;
            if (FilterUsesComparison(left.Filter) && left.ComparisonFunc != right.ComparisonFunc)
                return false;

            for (std::size_t index = 0; index < 4; ++index)
            {
                if (!SameFloatBits(left.BorderColor[index], right.BorderColor[index]))
                    return false;
            }
            return true;
        }

        void FormatSamplerDifferenceFields(
            const D3D11_SAMPLER_DESC& requested,
            const D3D11_SAMPLER_DESC& returned,
            char* output,
            std::size_t outputSize) noexcept
        {
            if (!output || outputSize == 0)
                return;

            output[0] = '\0';
            std::size_t used = 0;
            auto append = [&](const char* field) noexcept
            {
                if (used >= outputSize)
                    return;
                const int written = sprintf_s(
                    output + used,
                    outputSize - used,
                    "%s%s",
                    used == 0 ? "" : ",",
                    field);
                if (written > 0)
                    used += static_cast<std::size_t>(written);
            };

            if (requested.Filter != returned.Filter) append("Filter");
            if (requested.AddressU != returned.AddressU) append("AddressU");
            if (requested.AddressV != returned.AddressV) append("AddressV");
            if (requested.AddressW != returned.AddressW) append("AddressW");
            if (!SameFloatBits(requested.MipLODBias, returned.MipLODBias)) append("MipLODBias");
            if (FilterUsesAnisotropy(requested.Filter) && requested.MaxAnisotropy != returned.MaxAnisotropy)
                append("MaxAnisotropy");
            if (FilterUsesComparison(requested.Filter) && requested.ComparisonFunc != returned.ComparisonFunc)
                append("ComparisonFunc");
            for (std::size_t index = 0; index < 4; ++index)
            {
                if (!SameFloatBits(requested.BorderColor[index], returned.BorderColor[index]))
                {
                    char field[32]{};
                    sprintf_s(field, "BorderColor[%llu]", static_cast<unsigned long long>(index));
                    append(field);
                }
            }
            if (!SameFloatBits(requested.MinLOD, returned.MinLOD)) append("MinLOD");
            if (!SameFloatBits(requested.MaxLOD, returned.MaxLOD)) append("MaxLOD");

            if (used == 0)
                strcpy_s(output, outputSize, "(none)");
        }

        void FormatSamplerDescription(
            const D3D11_SAMPLER_DESC& description,
            std::uint64_t callNumber,
            char* output,
            std::size_t outputSize) noexcept
        {
            if (!output || outputSize == 0)
                return;

            sprintf_s(
                output,
                outputSize,
                "Sampler descriptor: firstCall=%llu; Filter=%s(0x%08X); AddressU/V/W=%s/%s/%s; MipLODBias=%.7g; MaxAnisotropy=%u; ComparisonFunc=%s; BorderColor=(%.5g, %.5g, %.5g, %.5g); MinLOD=%.7g; MaxLOD=%.7g.",
                static_cast<unsigned long long>(callNumber),
                FilterName(description.Filter),
                static_cast<unsigned>(description.Filter),
                AddressModeName(description.AddressU),
                AddressModeName(description.AddressV),
                AddressModeName(description.AddressW),
                static_cast<double>(description.MipLODBias),
                static_cast<unsigned>(description.MaxAnisotropy),
                ComparisonFuncName(description.ComparisonFunc),
                static_cast<double>(description.BorderColor[0]),
                static_cast<double>(description.BorderColor[1]),
                static_cast<double>(description.BorderColor[2]),
                static_cast<double>(description.BorderColor[3]),
                static_cast<double>(description.MinLOD),
                static_cast<double>(description.MaxLOD));
        }

        void RecordSamplerDescription(
            const D3D11_SAMPLER_DESC& requestedDescription,
            const D3D11_SAMPLER_DESC& submittedDescription,
            bool afAdjusted,
            bool mipLodBiasAdjusted,
            std::uint64_t callNumber,
            HRESULT createResult,
            const char* readbackStatus,
            const D3D11_SAMPLER_DESC* returnedDescription) noexcept
        {
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
            std::size_t recordIndex = 0;
            bool isNewDescription = false;
            bool limitReached = false;
            std::uint64_t observedCalls = 0;

            AcquireSRWLockExclusive(&g_samplerDescriptionLock);
            for (; recordIndex < g_samplerDescriptionCount; ++recordIndex)
            {
                if (SameSamplerDescription(
                        g_samplerDescriptions[recordIndex].description,
                        requestedDescription))
                {
                    observedCalls = ++g_samplerDescriptions[recordIndex].observedCalls;
                    break;
                }
            }

            if (recordIndex == g_samplerDescriptionCount)
            {
                if (g_samplerDescriptionCount < kMaximumUniqueSamplerDescriptions)
                {
                    SamplerDescriptionRecord& record = g_samplerDescriptions[g_samplerDescriptionCount];
                    record.description = requestedDescription;
                    record.firstCall = callNumber;
                    record.observedCalls = 1;
                    ++g_samplerDescriptionCount;
                    observedCalls = 1;
                    isNewDescription = true;
                }
                else
                {
                    limitReached = true;
                }
            }
            ReleaseSRWLockExclusive(&g_samplerDescriptionLock);

            if (limitReached)
            {
                if (!g_descriptorLimitReported.exchange(true))
                    LogMessage("Sampler descriptor capture limit (256 unique descriptions) reached; further unique descriptions are not recorded.");
                return;
            }

            char message[3600]{};
            if (isNewDescription)
            {
                char requestedText[900]{};
                char submittedText[900]{};
                FormatSamplerDescription(requestedDescription, callNumber, requestedText, sizeof(requestedText));
                FormatSamplerDescription(submittedDescription, callNumber, submittedText, sizeof(submittedText));
                const char* status = readbackStatus ? readbackStatus : "not-requested";

                if (returnedDescription && status[0] != '\0' && strcmp(status, "mismatch") == 0)
                {
                    char returnedText[900]{};
                    char differingFields[256]{};
                    FormatSamplerDescription(*returnedDescription, callNumber, returnedText, sizeof(returnedText));
                    FormatSamplerDifferenceFields(submittedDescription, *returnedDescription, differingFields, sizeof(differingFields));
                    sprintf_s(
                        message,
                        sizeof(message),
                        "Sampler request firstCall=%llu; AF-upgraded=%s; MipLODBias-adjusted=%s; requested={%s}; submitted={%s}; CreateSamplerState HRESULT=0x%08lX; returned-object GetDesc=mismatch; differingFields={%s}; readback={%s}",
                        static_cast<unsigned long long>(callNumber),
                        afAdjusted ? "yes" : "no",
                        mipLodBiasAdjusted ? "yes" : "no",
                        requestedText,
                        submittedText,
                        static_cast<unsigned long>(createResult),
                        differingFields,
                        returnedText);
                }
                else
                {
                    sprintf_s(
                        message,
                        sizeof(message),
                        "Sampler request firstCall=%llu; AF-upgraded=%s; MipLODBias-adjusted=%s; requested={%s}; submitted={%s}; CreateSamplerState HRESULT=0x%08lX; returned-object GetDesc=%s.",
                        static_cast<unsigned long long>(callNumber),
                        afAdjusted ? "yes" : "no",
                        mipLodBiasAdjusted ? "yes" : "no",
                        requestedText,
                        submittedText,
                        static_cast<unsigned long>(createResult),
                        status);
                }
                LogMessage(message);
            }
            else if (observedCalls == 2 || observedCalls == 4 || observedCalls == 8 ||
                observedCalls == 16 || observedCalls == 32 || observedCalls == 64 ||
                observedCalls == 128 || observedCalls == 256 || observedCalls == 512 ||
                observedCalls == 1024)
            {
                sprintf_s(
                    message,
                    sizeof(message),
                    "Sampler request #%llu has been repeated %llu times (latest global CreateSamplerState call #%llu).",
                    static_cast<unsigned long long>(recordIndex + 1),
                    static_cast<unsigned long long>(observedCalls),
                    static_cast<unsigned long long>(callNumber));
                LogMessage(message);
            }
#else
            UNREFERENCED_PARAMETER(requestedDescription);
            UNREFERENCED_PARAMETER(submittedDescription);
            UNREFERENCED_PARAMETER(afAdjusted);
            UNREFERENCED_PARAMETER(mipLodBiasAdjusted);
            UNREFERENCED_PARAMETER(callNumber);
            UNREFERENCED_PARAMETER(createResult);
            UNREFERENCED_PARAMETER(readbackStatus);
            UNREFERENCED_PARAMETER(returnedDescription);
#endif
        }

#endif // IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING

        CreateSamplerStateFunction FindOriginalSamplerMethod(ID3D11Device* device) noexcept
        {
            if (!device)
                return nullptr;

            void*** object = reinterpret_cast<void***>(device);
            if (!object || !*object)
                return nullptr;

            void* target = (*object)[kCreateSamplerStateVtableIndex];
            CreateSamplerStateFunction original = nullptr;

            AcquireSRWLockShared(&g_samplerMethodLock);
            for (std::size_t index = 0; index < g_samplerMethodHookCount; ++index)
            {
                if (g_samplerMethodHooks[index].target == target)
                {
                    original = g_samplerMethodHooks[index].original;
                    break;
                }
            }
            ReleaseSRWLockShared(&g_samplerMethodLock);
            return original;
        }

        HRESULT STDMETHODCALLTYPE HookedCreateSamplerState(
            ID3D11Device* device,
            const D3D11_SAMPLER_DESC* description,
            ID3D11SamplerState** samplerState) noexcept
        {
            const CreateSamplerStateFunction original = FindOriginalSamplerMethod(device);
            if (!original)
            {
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
                if (!g_samplerHookMissingReported.exchange(true))
                    LogMessage("CRITICAL: CreateSamplerState detour could not locate its original trampoline; returning E_UNEXPECTED rather than recursively calling the patched method.");
#endif
                return E_UNEXPECTED;
            }

            D3D11_SAMPLER_DESC requestedDescription{};
            const bool descriptionReadable = TryReadSamplerDescription(description, requestedDescription);
            D3D11_SAMPLER_DESC submittedDescription = requestedDescription;
            bool afAdjusted = false;
            bool mipLodBiasAdjusted = false;

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
            const std::uint64_t callNumber = g_samplerCreateCallCount.fetch_add(1, std::memory_order_relaxed) + 1;
#endif

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX
            if (descriptionReadable && FilterUsesAnisotropy(submittedDescription.Filter))
            {
                // Apply both changes only to already-anisotropic samplers.
                // Work on a private copy: the caller's const descriptor is untouched.
                if (submittedDescription.MaxAnisotropy < D3D11_REQ_MAXANISOTROPY)
                {
                    submittedDescription.MaxAnisotropy = D3D11_REQ_MAXANISOTROPY;
                    afAdjusted = true;
                }

                // This experiment deliberately applies a fixed -1 bias without
                // detecting TAA. Linear and point samplers are not affected.
                if (submittedDescription.MipLODBias != kTargetAnisotropicMipLodBias)
                {
                    submittedDescription.MipLODBias = kTargetAnisotropicMipLodBias;
                    mipLodBiasAdjusted = true;
                }
            }
#endif
#if !IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
            UNREFERENCED_PARAMETER(afAdjusted);
            UNREFERENCED_PARAMETER(mipLodBiasAdjusted);
#endif

            const D3D11_SAMPLER_DESC* descriptionToForward =
                descriptionReadable ? &submittedDescription : description;
            const HRESULT result = original(device, descriptionToForward, samplerState);

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
            const char* readbackStatus = "not-requested";
            D3D11_SAMPLER_DESC returnedDescription{};
            bool returnedDescriptionAvailable = false;
            if (SUCCEEDED(result) && samplerState && *samplerState)
            {
                (*samplerState)->GetDesc(&returnedDescription);
                returnedDescriptionAvailable = true;
                readbackStatus = descriptionReadable &&
                    SameSamplerDescription(submittedDescription, returnedDescription)
                    ? "match"
                    : (descriptionReadable ? "mismatch" : "input-unreadable");
            }

            if (descriptionReadable)
            {
                RecordSamplerDescription(
                    requestedDescription,
                    submittedDescription,
                    afAdjusted,
                    mipLodBiasAdjusted,
                    callNumber,
                    result,
                    readbackStatus,
                    returnedDescriptionAvailable ? &returnedDescription : nullptr);
            }
            else if (!g_unreadableDescriptorReported.exchange(true))
            {
                LogMessage("CreateSamplerState was called with a null or unreadable D3D11_SAMPLER_DESC pointer; the original API call was forwarded unchanged.");
            }
#endif

            return result;
        }

        bool IsExecutableImageFunction(void* address, MEMORY_BASIC_INFORMATION* information) noexcept
        {
            if (!address)
                return false;

            MEMORY_BASIC_INFORMATION local{};
            if (VirtualQuery(address, &local, sizeof(local)) != sizeof(local))
                return false;
            if (local.State != MEM_COMMIT || local.Type != MEM_IMAGE ||
                (local.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0)
            {
                return false;
            }

            const DWORD protection = local.Protect & 0xFF;
            const bool executable = protection == PAGE_EXECUTE ||
                protection == PAGE_EXECUTE_READ ||
                protection == PAGE_EXECUTE_READWRITE ||
                protection == PAGE_EXECUTE_WRITECOPY;
            if (!executable)
                return false;

            if (information)
                *information = local;
            return true;
        }

        bool AttachSamplerMethodHook(ID3D11Device* device) noexcept
        {
            if (!device)
                return false;

            void*** object = reinterpret_cast<void***>(device);
            if (!object || !*object)
            {
                LogMessage("D3D11 device has no readable COM vtable; sampler-state capture was not attached.");
                return false;
            }

            void* target = (*object)[kCreateSamplerStateVtableIndex];
            MEMORY_BASIC_INFORMATION targetInformation{};
            if (!IsExecutableImageFunction(target, &targetInformation))
            {
                LogMessage("ID3D11Device::CreateSamplerState vtable entry is not a committed executable image address; sampler-state capture was not attached.");
                return false;
            }

            AcquireSRWLockExclusive(&g_samplerMethodLock);
            for (std::size_t index = 0; index < g_samplerMethodHookCount; ++index)
            {
                if (g_samplerMethodHooks[index].target == target)
                {
                    ReleaseSRWLockExclusive(&g_samplerMethodLock);
                    return true;
                }
            }

            if (g_samplerMethodHookCount >= kMaximumSamplerMethodHooks)
            {
                ReleaseSRWLockExclusive(&g_samplerMethodLock);
                LogMessage("Sampler-method hook table is full; an additional D3D11 device implementation was not captured.");
                return false;
            }

            LPVOID trampoline = nullptr;
            const MH_STATUS createStatus = MH_CreateHook(
                target,
                reinterpret_cast<LPVOID>(&HookedCreateSamplerState),
                &trampoline);
            if (createStatus != MH_OK || !trampoline)
            {
                const MH_STATUS removeStatus = (createStatus == MH_OK)
                    ? MH_RemoveHook(target)
                    : MH_UNKNOWN;
                ReleaseSRWLockExclusive(&g_samplerMethodLock);
                char message[320]{};
                sprintf_s(message,
                    "MH_CreateHook for ID3D11Device::CreateSamplerState failed (status=%d; removeStatus=%d; target=%p).",
                    static_cast<int>(createStatus), static_cast<int>(removeStatus), target);
                LogMessage(message);
                return false;
            }

            SamplerMethodHook& record = g_samplerMethodHooks[g_samplerMethodHookCount];
            record.target = target;
            record.original = reinterpret_cast<CreateSamplerStateFunction>(trampoline);
            ++g_samplerMethodHookCount;

            const MH_STATUS enableStatus = MH_EnableHook(target);
            if (enableStatus != MH_OK)
            {
                --g_samplerMethodHookCount;
                record = {};
                const MH_STATUS removeStatus = MH_RemoveHook(target);
                ReleaseSRWLockExclusive(&g_samplerMethodLock);

                char message[320]{};
                sprintf_s(message,
                    "MH_EnableHook for ID3D11Device::CreateSamplerState failed (status=%d; removeStatus=%d).",
                    static_cast<int>(enableStatus), static_cast<int>(removeStatus));
                LogMessage(message);
                return false;
            }

            const std::uintptr_t moduleBase = reinterpret_cast<std::uintptr_t>(targetInformation.AllocationBase);
            char message[384]{};
            sprintf_s(message,
                "ID3D11Device::CreateSamplerState capture enabled: vtableIndex=%llu; byteOffset=0x%llX; target=%p; targetModuleBase=%p.",
                static_cast<unsigned long long>(kCreateSamplerStateVtableIndex),
                static_cast<unsigned long long>(kCreateSamplerStateVtableIndex * sizeof(void*)),
                target,
                reinterpret_cast<void*>(moduleBase));
            ReleaseSRWLockExclusive(&g_samplerMethodLock);
            LogMessage(message);
            return true;
        }

        void AttachSamplerMethodFromOutputs(
            ID3D11Device** deviceOutput,
            ID3D11DeviceContext** contextOutput) noexcept
        {
            ID3D11Device* device = (deviceOutput != nullptr) ? *deviceOutput : nullptr;
            bool releaseDevice = false;

            if (!device && contextOutput && *contextOutput)
            {
                (*contextOutput)->GetDevice(&device);
                releaseDevice = (device != nullptr);
            }

            if (device)
            {
                AttachSamplerMethodHook(device);
                if (releaseDevice)
                    device->Release();
            }
            else
            {
                LogMessage("D3D11 device creation succeeded, but no ID3D11Device output was available; sampler-state capture could not attach.");
            }
        }

        HRESULT WINAPI HookedD3D11CreateDevice(
            IDXGIAdapter* adapter,
            D3D_DRIVER_TYPE driverType,
            HMODULE software,
            UINT flags,
            const D3D_FEATURE_LEVEL* featureLevels,
            UINT featureLevelCount,
            UINT sdkVersion,
            ID3D11Device** device,
            D3D_FEATURE_LEVEL* selectedFeatureLevel,
            ID3D11DeviceContext** immediateContext) noexcept
        {
            const D3D11CreateDeviceFunction original =
                g_originalCreateDevice.load(std::memory_order_acquire);
            if (!original)
                return E_UNEXPECTED;

            const HRESULT result = original(
                adapter, driverType, software, flags,
                featureLevels, featureLevelCount, sdkVersion,
                device, selectedFeatureLevel, immediateContext);

            char message[256]{};
            sprintf_s(message,
                "D3D11CreateDevice returned HRESULT=0x%08lX; device=%p; immediateContext=%p.",
                static_cast<unsigned long>(result),
                device ? *device : nullptr,
                immediateContext ? *immediateContext : nullptr);
            LogMessage(message);

            if (SUCCEEDED(result))
                AttachSamplerMethodFromOutputs(device, immediateContext);
            return result;
        }

        HRESULT WINAPI HookedD3D11CreateDeviceAndSwapChain(
            IDXGIAdapter* adapter,
            D3D_DRIVER_TYPE driverType,
            HMODULE software,
            UINT flags,
            const D3D_FEATURE_LEVEL* featureLevels,
            UINT featureLevelCount,
            UINT sdkVersion,
            const DXGI_SWAP_CHAIN_DESC* swapChainDescription,
            IDXGISwapChain** swapChain,
            ID3D11Device** device,
            D3D_FEATURE_LEVEL* selectedFeatureLevel,
            ID3D11DeviceContext** immediateContext) noexcept
        {
            const D3D11CreateDeviceAndSwapChainFunction original =
                g_originalCreateDeviceAndSwapChain.load(std::memory_order_acquire);
            if (!original)
                return E_UNEXPECTED;

            const HRESULT result = original(
                adapter, driverType, software, flags,
                featureLevels, featureLevelCount, sdkVersion,
                swapChainDescription, swapChain, device,
                selectedFeatureLevel, immediateContext);

            char message[256]{};
            sprintf_s(message,
                "D3D11CreateDeviceAndSwapChain returned HRESULT=0x%08lX; device=%p; swapChain=%p; immediateContext=%p.",
                static_cast<unsigned long>(result),
                device ? *device : nullptr,
                swapChain ? *swapChain : nullptr,
                immediateContext ? *immediateContext : nullptr);
            LogMessage(message);

            if (SUCCEEDED(result))
                AttachSamplerMethodFromOutputs(device, immediateContext);
            return result;
        }

        HMODULE LoadSystemD3D11() noexcept
        {
            HMODULE module = GetModuleHandleW(L"d3d11.dll");
            if (module)
                return module;

            wchar_t path[MAX_PATH]{};
            const UINT length = GetSystemDirectoryW(path, MAX_PATH);
            if (length == 0 || length >= MAX_PATH)
                return nullptr;

            constexpr wchar_t suffix[] = L"\\d3d11.dll";
            constexpr std::size_t suffixLength = (sizeof(suffix) / sizeof(suffix[0])) - 1;
            if (static_cast<std::size_t>(length) + suffixLength + 1 > MAX_PATH)
                return nullptr;
            if (wcscat_s(path, MAX_PATH, suffix) != 0)
                return nullptr;

            // Load the system runtime by absolute path, avoiding the game's
            // working directory and ordinary DLL search-order redirection.
            return LoadLibraryW(path);
        }

        bool CreateExportHook(
            HMODULE module,
            const char* exportName,
            LPVOID detour,
            void** targetOut,
            void** trampolineOut) noexcept
        {
            if (targetOut)
                *targetOut = nullptr;
            if (trampolineOut)
                *trampolineOut = nullptr;
            if (!module || !exportName || !detour || !targetOut || !trampolineOut)
                return false;

            void* target = reinterpret_cast<void*>(GetProcAddress(module, exportName));
            if (!target)
            {
                char message[256]{};
                sprintf_s(message, "D3D11 export %s was not found (Win32 error=%lu).", exportName, GetLastError());
                LogMessage(message);
                return false;
            }

            LPVOID trampoline = nullptr;
            const MH_STATUS createStatus = MH_CreateHook(target, detour, &trampoline);
            if (createStatus != MH_OK || !trampoline)
            {
                const MH_STATUS removeStatus = (createStatus == MH_OK)
                    ? MH_RemoveHook(target)
                    : MH_UNKNOWN;
                char message[320]{};
                sprintf_s(message,
                    "MH_CreateHook for %s failed (status=%d; removeStatus=%d).",
                    exportName, static_cast<int>(createStatus), static_cast<int>(removeStatus));
                LogMessage(message);
                return false;
            }

            *targetOut = target;
            *trampolineOut = trampoline;
            return true;
        }

        bool EnableExportHook(const char* exportName, void* target) noexcept
        {
            if (!exportName || !target)
                return false;

            const MH_STATUS enableStatus = MH_EnableHook(target);
            if (enableStatus != MH_OK)
            {
                const MH_STATUS removeStatus = MH_RemoveHook(target);
                char message[320]{};
                sprintf_s(message,
                    "MH_EnableHook for %s failed (status=%d; removeStatus=%d).",
                    exportName, static_cast<int>(enableStatus), static_cast<int>(removeStatus));
                LogMessage(message);
                return false;
            }

            char message[256]{};
            sprintf_s(message, "D3D11 export hook enabled: %s at %p.", exportName, target);
            LogMessage(message);
            return true;
        }

    }

    void StartD3D11SamplerFix() noexcept
    {
        bool expected = false;
        if (!g_started.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
            return;

#if IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX
        LogMessage("D3D11 sampler fix starting: all anisotropic filters will use MipLODBias=-1.0; MaxAnisotropy will be raised to 16 when lower; non-anisotropic filters and other sampler fields are preserved.");
#else
        LogMessage("D3D11 sampler diagnostics starting in observe-only mode; no sampler parameters will be changed.");
#endif

        const bool runtimeWasLoadedBeforeBootstrap = (GetModuleHandleW(L"d3d11.dll") != nullptr);
        const MH_STATUS initializeStatus = MH_Initialize();
        if (initializeStatus != MH_OK && initializeStatus != MH_ERROR_ALREADY_INITIALIZED)
        {
            char message[192]{};
            sprintf_s(message, "MH_Initialize for D3D11 sampler fix/diagnostics failed (status=%d).", static_cast<int>(initializeStatus));
            LogMessage(message);
            return;
        }

        g_d3d11Module = LoadSystemD3D11();
        if (!g_d3d11Module)
        {
            LogMessage("Could not load/find the system d3d11.dll; sampler fix/diagnostics are unavailable. FOV functionality is unaffected.");
            return;
        }

        wchar_t modulePath[MAX_PATH]{};
        const DWORD modulePathLength = GetModuleFileNameW(g_d3d11Module, modulePath, MAX_PATH);
        char message[512]{};
        if (modulePathLength > 0 && modulePathLength < MAX_PATH)
        {
            char narrowPath[MAX_PATH]{};
            const int converted = WideCharToMultiByte(
                CP_UTF8, 0, modulePath, -1, narrowPath,
                static_cast<int>(sizeof(narrowPath)), nullptr, nullptr);
            if (converted > 0)
                sprintf_s(message, "D3D11 runtime module: %s; moduleWasLoadedBeforeBootstrap=%s.",
                    narrowPath, runtimeWasLoadedBeforeBootstrap ? "yes" : "no");
            else
                sprintf_s(message, "D3D11 runtime module loaded at %p; moduleWasLoadedBeforeBootstrap=%s.",
                    g_d3d11Module, runtimeWasLoadedBeforeBootstrap ? "yes" : "no");
        }
        else
        {
            sprintf_s(message, "D3D11 runtime module loaded at %p; moduleWasLoadedBeforeBootstrap=%s.",
                g_d3d11Module, runtimeWasLoadedBeforeBootstrap ? "yes" : "no");
        }
        LogMessage(message);

        void* createDeviceTarget = nullptr;
        void* createDeviceTrampoline = nullptr;
        if (CreateExportHook(
                g_d3d11Module,
                "D3D11CreateDevice",
                reinterpret_cast<LPVOID>(&HookedD3D11CreateDevice),
                &createDeviceTarget,
                &createDeviceTrampoline))
        {
            // Publish the original trampoline before enabling the detour so a
            // concurrent device creation can never observe a null original.
            g_originalCreateDevice.store(
                reinterpret_cast<D3D11CreateDeviceFunction>(createDeviceTrampoline),
                std::memory_order_release);
            if (!EnableExportHook("D3D11CreateDevice", createDeviceTarget))
                g_originalCreateDevice.store(nullptr, std::memory_order_release);
        }

        void* createDeviceAndSwapChainTarget = nullptr;
        void* createDeviceAndSwapChainTrampoline = nullptr;
        if (CreateExportHook(
                g_d3d11Module,
                "D3D11CreateDeviceAndSwapChain",
                reinterpret_cast<LPVOID>(&HookedD3D11CreateDeviceAndSwapChain),
                &createDeviceAndSwapChainTarget,
                &createDeviceAndSwapChainTrampoline))
        {
            g_originalCreateDeviceAndSwapChain.store(
                reinterpret_cast<D3D11CreateDeviceAndSwapChainFunction>(createDeviceAndSwapChainTrampoline),
                std::memory_order_release);
            if (!EnableExportHook("D3D11CreateDeviceAndSwapChain", createDeviceAndSwapChainTarget))
                g_originalCreateDeviceAndSwapChain.store(nullptr, std::memory_order_release);
        }

        if (!g_originalCreateDevice.load(std::memory_order_acquire) &&
            !g_originalCreateDeviceAndSwapChain.load(std::memory_order_acquire))
        {
            LogMessage("Neither D3D11 device-creation export could be hooked. Sampler creation may have occurred before the early bootstrap, or the game may use a different device-creation path; no sampler descriptors will be captured unless a device is created through a hooked path.");
            return;
        }

        LogMessage("D3D11 sampler fix/diagnostics armed. Waiting for D3D11 device creation; existing samplers created before hook installation cannot be enumerated through this API path.");
    }
}

#else

namespace ImprovedGraphicsTweaks
{
    void StartD3D11SamplerFix() noexcept
    {
        // AF modification and Debug logging are both disabled; no D3D11 hooks are installed.
    }
}

#endif
