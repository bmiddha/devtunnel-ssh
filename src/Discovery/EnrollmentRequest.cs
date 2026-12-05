using System.Text.Json;
using Dtssh.Auth;
using Dtssh.Json;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Discovery;

internal sealed record EnrollmentRequest(string Name, string PublicKey)
{
    public const string Label = "dtssh-client-v2";

    public string Encode()
    {
        SshInput.Name(Name);
        var key = SshPublicKey.Parse(PublicKey);
        var json = JsonSerializer.Serialize(
            new ClientRequestMeta { V = 2, Name = Name, PublicKey = key.Line },
            AppJsonContext.Default.ClientRequestMeta);
        if (json.Length > 400)
            throw new DtsshException("public-key request exceeds the 400-character description limit");
        return json;
    }

    public static EnrollmentRequest Decode(string? description)
    {
        if (string.IsNullOrEmpty(description) || description.Length > 400)
            throw new DtsshException("missing or oversized public-key request");
        ClientRequestMeta? meta;
        try { meta = JsonSerializer.Deserialize(description, AppJsonContext.Default.ClientRequestMeta); }
        catch (JsonException) { throw new DtsshException("invalid public-key request metadata"); }
        if (meta is null || meta.V != 2)
            throw new DtsshException("unsupported public-key request version");
        SshInput.Name(meta.Name ?? "");
        var key = SshPublicKey.Parse(meta.PublicKey ?? "");
        return new EnrollmentRequest(meta.Name!, key.Line);
    }
}
