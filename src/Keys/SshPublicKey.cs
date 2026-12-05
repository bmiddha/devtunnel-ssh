using System.Buffers.Binary;
using System.Security.Cryptography;
using Dtssh.Auth;

namespace Dtssh.Keys;

internal sealed record SshPublicKey(string Line, string Fingerprint, string Comment)
{
    public static SshPublicKey Parse(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Any(char.IsControl))
            throw new DtsshException("expected one ssh-ed25519 public-key record");

        var parts = text.Trim().Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || parts[0] != "ssh-ed25519")
            throw new DtsshException("only ssh-ed25519 public keys are supported");

        byte[] blob;
        try { blob = Convert.FromBase64String(parts[1]); }
        catch (FormatException)
        {
            throw new DtsshException("invalid public-key encoding");
        }

        if (blob.Length != 51 ||
            BinaryPrimitives.ReadUInt32BigEndian(blob) != 11 ||
            !blob.AsSpan(4, 11).SequenceEqual("ssh-ed25519"u8) ||
            BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(15)) != 32)
            throw new DtsshException("invalid ssh-ed25519 public-key structure");

        var encoded = Convert.ToBase64String(blob);
        if (parts[1] != encoded)
            throw new DtsshException("non-canonical public-key encoding");

        var fingerprint = "SHA256:" + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('=');
        return new SshPublicKey("ssh-ed25519 " + encoded, fingerprint,
            parts.Length == 3 ? parts[2].Trim() : "");
    }

    public static void ValidateFingerprint(string fingerprint)
    {
        if (fingerprint.Length != 50 || !fingerprint.StartsWith("SHA256:", StringComparison.Ordinal))
            throw new DtsshException("expected a full SHA256: public-key fingerprint");
        try
        {
            var bytes = Convert.FromBase64String(fingerprint[7..] + "=");
            if (bytes.Length == 32 &&
                Convert.ToBase64String(bytes).TrimEnd('=') == fingerprint[7..])
                return;
        }
        catch (FormatException) { }
        throw new DtsshException("invalid SHA256: public-key fingerprint");
    }

    public void RequireFingerprint(string expected)
    {
        ValidateFingerprint(expected);
        if (Fingerprint != expected)
            throw new DtsshException("public-key fingerprint does not match; no trust was granted");
    }
}
