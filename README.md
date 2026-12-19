# Improved Graphics Tweaks

Improved Graphics Tweaks is an unofficial `dinput8.dll` proxy mod for Prey (2017). It addresses two issues:

1. **Anisotropic filtering:** improves the game's existing anisotropic sampler states by raising `MaxAnisotropy` to 16 when necessary and setting `MipLODBias` to `-1.0`.
2. **Field of view reset:** restores the configured `cl_fov` value when the game starts, preventing the in-game FOV from reverting after a restart.

## Building from source

### Requirements

- Windows x64.
- Microsoft C++ build tools with the MSVC v143 toolset.
- Visual Studio 2022 or newer, or standalone Visual Studio Build Tools
  with the MSVC v143 toolset installed.
- Desktop development with C++ workload (or equivalent Build Tools components).
- Windows 10 SDK or compatible Windows SDK.
- [vcpkg](https://github.com/microsoft/vcpkg).

### Build steps

1. Clone or extract this repository.
2. Install and bootstrap vcpkg if it is not already installed. For example, in PowerShell:

   ```powershell
   git clone https://github.com/microsoft/vcpkg C:\vcpkg
   & C:\vcpkg\bootstrap-vcpkg.bat
   ```

3. Set `VCPKG_ROOT` to the vcpkg directory. For the current PowerShell session:

   ```powershell
   $env:VCPKG_ROOT = "C:\vcpkg"
   ```

   If you set `VCPKG_ROOT` as a Windows user or system environment variable instead, restart Visual Studio after changing it.

4. Open `ImprovedGraphicsTweaks.sln` in Visual Studio. The project uses vcpkg manifest mode; its `vcpkg.json` declares MinHook and `vcpkg-configuration.json` adds the project's custom triplet overlay.

5. If vcpkg has not restored the dependency yet, run this command from the repository root (adjust `VCPKG_ROOT` if needed):

   ```powershell
   & "$env:VCPKG_ROOT\vcpkg.exe" install --triplet=improvedgraphicstweaks-x64-windows-static-md --overlay-triplets=.\triplets
   ```

6. In Visual Studio, select **Release | x64**, then choose **Build → Rebuild Solution**.

The resulting proxy DLL is written to:

```text
bin\x64\Release\dinput8.dll
```

For a diagnostic build, select **Debug | x64**. Its output is:

```text
bin\x64\Debug\dinput8.dll
```

The project uses the static MinHook library with the dynamic MSVC runtime (`/MD` for Release and `/MDd` for Debug), as configured by the custom vcpkg triplet.

## Build configurations and logging

- **Release | x64:** FOV and sampler fixes are enabled; diagnostic file logging and `OutputDebugString` logging are disabled. Recommended for normal gameplay.
- **Debug | x64:** fixes are enabled and detailed diagnostics are written to:

  ```text
  %LOCALAPPDATA%\ImprovedGraphicsTweaks\ImprovedGraphicsTweaks.log
  ```

Debug builds use the debug MSVC runtime (`/MDd`).
