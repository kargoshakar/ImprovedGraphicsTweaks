#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <stdlib.h>
#include <ShlObj.h>
#include <KnownFolders.h>
#include <objbase.h>

#include <cmath>
#include <cstddef>
#include <cwchar>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <locale.h>
#include <string>
#include <string_view>
#include <vector>

#include "GameConfig.h"

namespace ImprovedGraphicsTweaks
{
    namespace
    {
        constexpr DWORD kMaximumConfigSize = 1024 * 1024;

        class ComUninitializeGuard
        {
        public:
            explicit ComUninitializeGuard(bool active) noexcept : m_active(active) {}
            ~ComUninitializeGuard() noexcept
            {
                if (m_active)
                    CoUninitialize();
            }
            ComUninitializeGuard(const ComUninitializeGuard&) = delete;
            ComUninitializeGuard& operator=(const ComUninitializeGuard&) = delete;
        private:
            bool m_active;
        };

        std::string_view Trim(std::string_view value) noexcept
        {
            while (!value.empty() &&
                (value.front() == ' ' || value.front() == '\t' ||
                 value.front() == '\r' || value.front() == '\n' || value.front() == '\f' ||
                 value.front() == '\v'))
            {
                value.remove_prefix(1);
            }

            while (!value.empty() &&
                (value.back() == ' ' || value.back() == '\t' ||
                 value.back() == '\r' || value.back() == '\n' || value.back() == '\f' ||
                 value.back() == '\v'))
            {
                value.remove_suffix(1);
            }

            return value;
        }

        bool IsClFovKey(std::string_view key) noexcept
        {
            constexpr char expected[] = "cl_fov";
            if (key.size() != sizeof(expected) - 1)
                return false;

            for (std::size_t i = 0; i < key.size(); ++i)
            {
                char ch = key[i];
                if (ch >= 'A' && ch <= 'Z')
                    ch = static_cast<char>(ch - 'A' + 'a');
                if (ch != expected[i])
                    return false;
            }
            return true;
        }

        bool ConvertFileBytesToText(const std::vector<char>& bytes, std::string& text) noexcept
        {
            try
            {
                if (bytes.empty())
                {
                    text.clear();
                    return true;
                }

                if (bytes.size() >= 2 &&
                    static_cast<unsigned char>(bytes[0]) == 0xFF &&
                    static_cast<unsigned char>(bytes[1]) == 0xFE)
                {
                    const std::size_t payloadBytes = bytes.size() - 2;
                    if ((payloadBytes % sizeof(wchar_t)) != 0)
                        return false;

                    const int wideCount = static_cast<int>(payloadBytes / sizeof(wchar_t));
                    if (wideCount == 0)
                    {
                        text.clear();
                        return true;
                    }

                    const wchar_t* wideText = reinterpret_cast<const wchar_t*>(bytes.data() + 2);
                    const int required = WideCharToMultiByte(
                        CP_UTF8, WC_ERR_INVALID_CHARS, wideText, wideCount,
                        nullptr, 0, nullptr, nullptr);
                    if (required <= 0)
                        return false;

                    text.resize(static_cast<std::size_t>(required));
                    const int written = WideCharToMultiByte(
                        CP_UTF8, WC_ERR_INVALID_CHARS, wideText, wideCount,
                        text.data(), required, nullptr, nullptr);
                    return written == required;
                }

                // UTF-16BE is deliberately rejected rather than misparsed.
                if (bytes.size() >= 2 &&
                    static_cast<unsigned char>(bytes[0]) == 0xFE &&
                    static_cast<unsigned char>(bytes[1]) == 0xFF)
                {
                    return false;
                }

                std::size_t offset = 0;
                if (bytes.size() >= 3 &&
                    static_cast<unsigned char>(bytes[0]) == 0xEF &&
                    static_cast<unsigned char>(bytes[1]) == 0xBB &&
                    static_cast<unsigned char>(bytes[2]) == 0xBF)
                {
                    offset = 3; // UTF-8 BOM
                }

                text.assign(bytes.data() + offset, bytes.size() - offset);
                return true;
            }
            catch (...)
            {
                return false;
            }
        }

        bool ParseClFov(std::string_view text, double& output,
            std::uint32_t& assignmentCount, bool& lastAssignmentValid) noexcept
        {
            output = 0.0;
            assignmentCount = 0;
            lastAssignmentValid = false;

            _locale_t cLocale = _create_locale(LC_NUMERIC, "C");
            if (!cLocale)
                return false;

            std::size_t lineStart = 0;
            while (lineStart <= text.size())
            {
                const std::size_t lineEnd = text.find('\n', lineStart);
                std::string_view line = text.substr(
                    lineStart,
                    lineEnd == std::string_view::npos ? text.size() - lineStart : lineEnd - lineStart);
                line = Trim(line);

                if (!line.empty() && !(line.size() >= 2 && line[0] == '-' && line[1] == '-'))
                {
                    // CryEngine game.cfg uses '--' for full-line comments. Also
                    // accept an inline comment after an assignment's value.
                    const std::size_t commentStart = line.find("--");
                    if (commentStart != std::string_view::npos)
                        line = Trim(line.substr(0, commentStart));

                    const std::size_t equals = line.find('=');
                    if (equals != std::string_view::npos)
                    {
                        const std::string_view key = Trim(line.substr(0, equals));
                        if (IsClFovKey(key))
                        {
                            ++assignmentCount;
                            const std::string_view rawValue = Trim(line.substr(equals + 1));
                            bool valid = false;
                            double parsed = 0.0;

                            if (!rawValue.empty())
                            {
                                try
                                {
                                    const std::string valueString(rawValue);
                                    char* end = nullptr;
                                    parsed = _strtod_l(valueString.c_str(), &end, cLocale);

                                    // Require a complete numeric token and a finite result.
                                    // Underflow to a finite zero/subnormal remains numeric and
                                    // is subsequently clamped to the lower FOV bound. Overflow
                                    // to infinity and explicit NaN/Inf tokens are rejected.
                                    if (end != valueString.c_str() && std::isfinite(parsed))
                                    {
                                        while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')
                                            ++end;
                                        valid = (*end == '\0');
                                    }
                                }
                                catch (...)
                                {
                                    valid = false;
                                }
                            }

                            // As with ordinary config files, the last cl_fov
                            // assignment wins. If the last one is invalid, do
                            // not silently fall back to an earlier value.
                            lastAssignmentValid = valid;
                            output = valid ? parsed : 0.0;
                        }
                    }
                }

                if (lineEnd == std::string_view::npos)
                    break;
                lineStart = lineEnd + 1;
            }

            _free_locale(cLocale);
            return true;
        }

        bool IsRelativeSafePath(const wchar_t* path) noexcept
        {
            if (!path || !*path)
                return false;
            if (path[0] == L'\\' || path[0] == L'/' || wcschr(path, L':'))
                return false;

            const wchar_t* cursor = path;
            while (*cursor)
            {
                if (cursor[0] == L'.' && cursor[1] == L'.' &&
                    (cursor[2] == L'\\' || cursor[2] == L'/' || cursor[2] == L'\0'))
                    return false;
                ++cursor;
            }
            return true;
        }

        void CopyPath(wchar_t* destination, std::size_t capacity, const std::wstring& source) noexcept
        {
            if (!destination || capacity == 0)
                return;
            destination[0] = L'\0';
            if (source.size() >= capacity)
                return;
            wcscpy_s(destination, capacity, source.c_str());
        }
    }

    GameConfigFovResult ReadGameConfigFov(
        const wchar_t* relativeConfigPath,
        float minimumAllowed,
        float maximumAllowed) noexcept
    {
        GameConfigFovResult result{};
        result.minimumAllowed = minimumAllowed;
        result.maximumAllowed = maximumAllowed;

        if (!std::isfinite(minimumAllowed) || !std::isfinite(maximumAllowed) ||
            minimumAllowed > maximumAllowed)
        {
            result.status = GameConfigStatus::InvalidConfiguredRange;
            result.win32Error = ERROR_INVALID_PARAMETER;
            return result;
        }

        if (!IsRelativeSafePath(relativeConfigPath))
        {
            result.status = GameConfigStatus::InvalidRelativePath;
            result.win32Error = ERROR_INVALID_PARAMETER;
            return result;
        }

        // Microsoft documents that SHGetKnownFolderPath requires COM to be
        // initialized on the calling thread. Build detection runs on a private
        // worker thread, so initialize an MTA here and release it on return.
        const HRESULT comResult = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(comResult) && comResult != RPC_E_CHANGED_MODE)
        {
            result.status = GameConfigStatus::SavedGamesUnavailable;
            result.win32Error = HRESULT_FACILITY(comResult) == FACILITY_WIN32
                ? HRESULT_CODE(comResult) : ERROR_DLL_INIT_FAILED;
            return result;
        }
        const ComUninitializeGuard comGuard(SUCCEEDED(comResult));

        PWSTR savedGamesPathRaw = nullptr;
        const HRESULT knownFolderResult = SHGetKnownFolderPath(
            FOLDERID_SavedGames, KF_FLAG_DEFAULT, nullptr, &savedGamesPathRaw);
        if (FAILED(knownFolderResult) || !savedGamesPathRaw)
        {
            result.status = GameConfigStatus::SavedGamesUnavailable;
            result.win32Error = HRESULT_FACILITY(knownFolderResult) == FACILITY_WIN32
                ? HRESULT_CODE(knownFolderResult) : ERROR_PATH_NOT_FOUND;
            if (savedGamesPathRaw)
                CoTaskMemFree(savedGamesPathRaw);
            return result;
        }

        try
        {
            const std::wstring savedGamesPath(savedGamesPathRaw);
            CoTaskMemFree(savedGamesPathRaw);
            savedGamesPathRaw = nullptr;
            if (savedGamesPath.empty())
            {
                result.status = GameConfigStatus::SavedGamesUnavailable;
                result.win32Error = ERROR_PATH_NOT_FOUND;
                return result;
            }

            std::wstring fullPath = savedGamesPath;
            if (!fullPath.empty() && fullPath.back() != L'\\' && fullPath.back() != L'/')
                fullPath.push_back(L'\\');
            fullPath.append(relativeConfigPath);

            if (fullPath.size() >= _countof(result.filePath))
            {
                result.status = GameConfigStatus::ConfigPathTooLong;
                result.win32Error = ERROR_FILENAME_EXCED_RANGE;
                return result;
            }
            CopyPath(result.filePath, _countof(result.filePath), fullPath);

            const std::size_t separator = fullPath.find_last_of(L"\\/");
            if (separator == std::wstring::npos)
            {
                result.status = GameConfigStatus::InvalidRelativePath;
                result.win32Error = ERROR_INVALID_PARAMETER;
                return result;
            }

            const std::wstring parentDirectory = fullPath.substr(0, separator);
            const DWORD parentAttributes = GetFileAttributesW(parentDirectory.c_str());
            if (parentAttributes == INVALID_FILE_ATTRIBUTES)
            {
                const DWORD error = GetLastError();
                if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
                {
                    result.status = GameConfigStatus::ConfigDirectoryMissing;
                    result.win32Error = error;
                }
                else
                {
                    result.status = GameConfigStatus::ConfigFileOpenFailed;
                    result.win32Error = error;
                }
                return result;
            }
            if ((parentAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
            {
                result.status = GameConfigStatus::ConfigDirectoryMissing;
                result.win32Error = ERROR_DIRECTORY;
                return result;
            }

            const DWORD fileAttributes = GetFileAttributesW(fullPath.c_str());
            if (fileAttributes == INVALID_FILE_ATTRIBUTES)
            {
                const DWORD error = GetLastError();
                if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
                {
                    result.status = GameConfigStatus::ConfigFileMissing;
                    result.win32Error = error;
                }
                else
                {
                    result.status = GameConfigStatus::ConfigFileOpenFailed;
                    result.win32Error = error;
                }
                return result;
            }
            if ((fileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
            {
                result.status = GameConfigStatus::ConfigFileOpenFailed;
                result.win32Error = ERROR_DIRECTORY;
                return result;
            }

            HANDLE file = CreateFileW(
                fullPath.c_str(), GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
            if (file == INVALID_HANDLE_VALUE)
            {
                result.status = GameConfigStatus::ConfigFileOpenFailed;
                result.win32Error = GetLastError();
                return result;
            }

            LARGE_INTEGER fileSize{};
            if (!GetFileSizeEx(file, &fileSize) || fileSize.QuadPart < 0)
            {
                result.status = GameConfigStatus::ConfigFileReadFailed;
                result.win32Error = GetLastError();
                CloseHandle(file);
                return result;
            }
            if (fileSize.QuadPart > kMaximumConfigSize)
            {
                result.status = GameConfigStatus::ConfigFileTooLarge;
                result.win32Error = ERROR_FILE_TOO_LARGE;
                CloseHandle(file);
                return result;
            }

            std::vector<char> bytes;
            try
            {
                bytes.resize(static_cast<std::size_t>(fileSize.QuadPart));
            }
            catch (...)
            {
                result.status = GameConfigStatus::ConfigFileReadFailed;
                result.win32Error = ERROR_NOT_ENOUGH_MEMORY;
                CloseHandle(file);
                return result;
            }

            std::size_t totalRead = 0;
            while (totalRead < bytes.size())
            {
                const DWORD remaining = static_cast<DWORD>(bytes.size() - totalRead);
                DWORD bytesRead = 0;
                if (!ReadFile(file, bytes.data() + totalRead, remaining, &bytesRead, nullptr) || bytesRead == 0)
                {
                    result.status = GameConfigStatus::ConfigFileReadFailed;
                    result.win32Error = GetLastError();
                    CloseHandle(file);
                    return result;
                }
                totalRead += bytesRead;
            }
            CloseHandle(file);

            std::string text;
            if (!ConvertFileBytesToText(bytes, text))
            {
                result.status = GameConfigStatus::ConfigEncodingUnsupported;
                result.win32Error = ERROR_NO_UNICODE_TRANSLATION;
                return result;
            }

            bool lastAssignmentValid = false;
            double parsedFov = 0.0;
            if (!ParseClFov(text, parsedFov, result.assignmentCount, lastAssignmentValid))
            {
                result.status = GameConfigStatus::ConfigValueInvalid;
                result.win32Error = ERROR_INVALID_DATA;
                return result;
            }

            if (result.assignmentCount == 0)
            {
                result.status = GameConfigStatus::ConfigKeyNotFound;
                result.win32Error = ERROR_NOT_FOUND;
                return result;
            }

            if (!lastAssignmentValid)
            {
                result.status = GameConfigStatus::ConfigValueInvalid;
                result.win32Error = ERROR_INVALID_DATA;
                return result;
            }

            result.sourceValue = parsedFov;
            if (parsedFov < static_cast<double>(minimumAllowed))
            {
                result.value = minimumAllowed;
                result.wasClamped = true;
            }
            else if (parsedFov > static_cast<double>(maximumAllowed))
            {
                result.value = maximumAllowed;
                result.wasClamped = true;
            }
            else
            {
                result.value = static_cast<float>(parsedFov);
                result.wasClamped = false;
            }

            result.status = GameConfigStatus::FoundValidValue;
            result.win32Error = ERROR_SUCCESS;
            return result;
        }
        catch (...)
        {
            if (savedGamesPathRaw)
                CoTaskMemFree(savedGamesPathRaw);
            result.status = GameConfigStatus::ConfigFileReadFailed;
            result.win32Error = ERROR_NOT_ENOUGH_MEMORY;
            return result;
        }
    }

    const char* GameConfigStatusName(GameConfigStatus status) noexcept
    {
        switch (status)
        {
        case GameConfigStatus::NotChecked: return "not checked";
        case GameConfigStatus::FoundValidValue: return "valid cl_fov found";
        case GameConfigStatus::InvalidRelativePath: return "invalid config path";
        case GameConfigStatus::InvalidConfiguredRange: return "invalid configured FOV range";
        case GameConfigStatus::SavedGamesUnavailable: return "Saved Games known folder unavailable";
        case GameConfigStatus::ConfigDirectoryMissing: return "config directory missing";
        case GameConfigStatus::ConfigFileMissing: return "game.cfg missing";
        case GameConfigStatus::ConfigPathTooLong: return "config path too long";
        case GameConfigStatus::ConfigFileOpenFailed: return "game.cfg could not be opened";
        case GameConfigStatus::ConfigFileTooLarge: return "game.cfg exceeds size limit";
        case GameConfigStatus::ConfigFileReadFailed: return "game.cfg read failed";
        case GameConfigStatus::ConfigEncodingUnsupported: return "unsupported game.cfg encoding";
        case GameConfigStatus::ConfigKeyNotFound: return "cl_fov not found";
        case GameConfigStatus::ConfigValueInvalid: return "cl_fov value invalid";
        default: return "unknown config status";
        }
    }
}
