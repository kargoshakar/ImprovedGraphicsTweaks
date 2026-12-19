#pragma once

namespace ImprovedGraphicsTweaks
{
    // Installs the early D3D11 sampler hook. In Debug it also records sampler
    // descriptions; when IMPROVEDGRAPHICSTWEAKS_ENABLE_AF_FIX is enabled it sets MipLODBias
    // to -1.0 for anisotropic sampler states and raises MaxAnisotropy to 16 when lower.
    void StartD3D11SamplerFix() noexcept;
}
