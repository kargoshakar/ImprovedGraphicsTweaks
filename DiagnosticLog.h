#pragma once

#ifndef IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
#define IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING 0
#endif

namespace ImprovedGraphicsTweaks
{
#if IMPROVEDGRAPHICSTWEAKS_ENABLE_LOGGING
    void LogD3D11Message(const char* message) noexcept;
#else
#define LogD3D11Message(...) ((void)0)
#endif
}
