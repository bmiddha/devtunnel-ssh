using Dtssh.Auth;
using Dtssh.Infra;

namespace Dtssh.Keys;

// Manages the on-disk SSH identities dtssh uses. Keys are generated with the
// OpenSSH `ssh-keygen`, guaranteeing the files are in a format the local
// ssh/sshd binaries accept.
//
// Ported from the Go internal/keys package; paths and semantics are unchanged.
internal readonly record struct KeyPair(string PrivatePath, string PublicPath)
{
    public string ReadPublicKey() => SshPublicKey.Parse(PrivateFiles.ReadAllText(PublicPath).Trim()).Line;
}

internal static class KeyStore
{
    public static string ClientIdentityPath => Path.Combine(Paths.ClientDir(), "id_ed25519");

    // This identity belongs only to this client. Discovery never supplies it.
    public static async Task<KeyPair> EnsureClientIdentityAsync(CancellationToken ct = default)
    {
        PrivateFiles.EnsureDirectory(Paths.ClientDir());
        return await EnsureAsync(ClientIdentityPath, "dtssh-client", null, ct).ConfigureAwait(false);
    }

    // The dedicated sshd host key. Generated on first use.
    public static async Task<KeyPair> EnsureHostKeyAsync(
        string? sshKeygenPath = null, CancellationToken ct = default)
    {
        PrivateFiles.EnsureDirectory(Paths.HostDir());
        var priv = Path.Combine(Paths.HostDir(), "ssh_host_ed25519_key");
        return await EnsureAsync(priv, "dtssh-host", sshKeygenPath, ct).ConfigureAwait(false);
    }

    private static async Task<KeyPair> EnsureAsync(
        string privPath, string comment, string? sshKeygenPath, CancellationToken ct)
    {
        var pair = new KeyPair(privPath, privPath + ".pub");
        using var gate = PrivateFiles.Lock(privPath + ".lock");
        PrivateFiles.RejectLink(pair.PrivatePath);
        PrivateFiles.RejectLink(pair.PublicPath);
        var kg = sshKeygenPath ?? Proc.Which("ssh-keygen")
            ?? throw new DtsshException("ssh-keygen not found in PATH: install OpenSSH");

        if (File.Exists(pair.PrivatePath) != File.Exists(pair.PublicPath))
            throw new DtsshException("incomplete local key pair; restore it or explicitly replace it and re-enroll");
        if (!File.Exists(pair.PrivatePath))
        {
            var result = await Proc.RunAsync(kg,
                new[] { "-t", "ed25519", "-N", "", "-C", comment, "-f", pair.PrivatePath }, ct)
                .ConfigureAwait(false);
            if (!result.Ok)
                throw new DtsshException($"ssh-keygen failed: {result.StderrTrim}");
        }

        PrivateFiles.Restrict(pair.PrivatePath);
        var derived = await Proc.RunAsync(kg, new[] { "-y", "-P", "", "-f", pair.PrivatePath }, ct)
            .ConfigureAwait(false);
        if (!derived.Ok)
            throw new DtsshException($"could not read the local unencrypted SSH key: {derived.StderrTrim}");
        if (SshPublicKey.Parse(derived.StdoutTrim).Line != pair.ReadPublicKey())
            throw new DtsshException("local private and public keys do not match; no key was replaced");
        return pair;
    }
}
