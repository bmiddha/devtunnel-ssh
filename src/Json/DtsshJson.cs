using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.DevTunnels.Contracts;

namespace Dtssh.Json;

internal static class DtsshJson
{
    private static bool installed;

    // Must run before any SDK use: the SDK serializes by reflection, which NativeAOT lacks.
    // JIT builds fall back to reflection; NativeAOT builds need every type in DtsshSerializerContext.
    public static void Install()
    {
        if (installed) return;
        installed = true;

        IJsonTypeInfoResolver resolver = DtsshSerializerContext.Default;
#pragma warning disable IL2026, IL3050 // DefaultJsonTypeInfoResolver is a JIT-only backstop.
        if (JsonSerializer.IsReflectionEnabledByDefault)
            resolver = JsonTypeInfoResolver.Combine(DtsshSerializerContext.Default, new DefaultJsonTypeInfoResolver());
#pragma warning restore IL2026, IL3050

        TunnelContracts.JsonOptions.TypeInfoResolver = resolver;
    }
}

