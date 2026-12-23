using Dtssh.Auth;
using Dtssh.Infra;

namespace Dtssh.Keys;

// Keys come from ssh-keygen so local ssh and sshd accept their format.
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

    public static async Task<KeyPair> EnsureHostKeyAsync(
        string? sshKeygenPath = null, CancellationToken ct = default)
    {
        PrivateFiles.EnsureDirectory(Paths.HostDir());
        var privatePath = Path.Combine(Paths.HostDir(), "ssh_host_ed25519_key");
        return await EnsureAsync(privatePath, "dtssh-host", sshKeygenPath, ct).ConfigureAwait(false);
    }

    private static async Task<KeyPair> EnsureAsync(
        string privatePath, string comment, string? sshKeygenPath, CancellationToken ct)
    {
        var pair = new KeyPair(privatePath, privatePath + ".pub");
        using var gate = PrivateFiles.Lock(privatePath + ".lock");
        PrivateFiles.RejectLink(pair.PrivatePath);
        PrivateFiles.RejectLink(pair.PublicPath);
        var keygen = sshKeygenPath ?? Proc.Which("ssh-keygen")
            ?? throw new DtsshException("ssh-keygen not found in PATH: install OpenSSH");

        if (File.Exists(pair.PrivatePath) != File.Exists(pair.PublicPath))
            throw new DtsshException($"incomplete key pair at {pair.PrivatePath}; restore the missing file, or delete both to create a new key, which must then be approved or paired again");
        if (!File.Exists(pair.PrivatePath))
        {
            // Always finishes once started: killed between writing its two files, ssh-keygen would
            // leave half a key pair, which every later start refuses.
            var result = await Proc.RunAsync(keygen,
                new[] { "-t", "ed25519", "-N", "", "-C", comment, "-f", pair.PrivatePath }, ct, Timeout.InfiniteTimeSpan)
                .ConfigureAwait(false);
            if (!result.Ok)
                throw new DtsshException($"ssh-keygen failed: {result.StderrTrim}");
        }

        PrivateFiles.Restrict(pair.PrivatePath);
        var derived = await Proc.RunAsync(keygen, new[] { "-y", "-P", "", "-f", pair.PrivatePath }, ct)
            .ConfigureAwait(false);
        if (!derived.Ok)
            throw new DtsshException($"could not read the local unencrypted SSH key: {derived.StderrTrim}");
        if (SshPublicKey.Parse(derived.StdoutTrim).Line != pair.ReadPublicKey())
            throw new DtsshException("local private and public keys do not match; no key was replaced");
        return pair;
    }
}
