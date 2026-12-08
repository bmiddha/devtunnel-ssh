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
    public string ReadPublicKey() => File.ReadAllText(PublicPath).Trim();
    public string ReadPrivateKey() => File.ReadAllText(PrivatePath);
}

internal static class KeyStore
{
    // The ephemeral client identity that authenticates the SSH session; the tunnel
    // itself provides transport authorization. Generated on first use.
    public static async Task<KeyPair> EnsureClientIdentityAsync(CancellationToken ct = default)
    {
        Paths.EnsureDir(Paths.ClientDir());
        var priv = Path.Combine(Paths.ClientDir(), "id_ed25519");
        return await EnsureAsync(priv, "dtssh-client", null, ct).ConfigureAwait(false);
    }

    // The dedicated sshd host key. Generated on first use.
    public static async Task<KeyPair> EnsureHostKeyAsync(
        string? sshKeygenPath = null, CancellationToken ct = default)
    {
        Paths.EnsureDir(Paths.HostDir());
        var priv = Path.Combine(Paths.HostDir(), "ssh_host_ed25519_key");
        return await EnsureAsync(priv, "dtssh-host", sshKeygenPath, ct).ConfigureAwait(false);
    }

    private static async Task<KeyPair> EnsureAsync(
        string privPath, string comment, string? sshKeygenPath, CancellationToken ct)
    {
        var pair = new KeyPair(privPath, privPath + ".pub");
        if (FileExists(pair.PrivatePath) && FileExists(pair.PublicPath))
            return pair;

        // Clean up a half-written keypair before regenerating.
        TryDelete(pair.PrivatePath);
        TryDelete(pair.PublicPath);

        var kg = sshKeygenPath ?? Proc.Which("ssh-keygen")
            ?? throw new DtsshException("ssh-keygen not found in PATH: install OpenSSH");

        var res = await Proc.RunAsync(kg,
            new[] { "-t", "ed25519", "-N", "", "-C", comment, "-f", pair.PrivatePath }, ct)
            .ConfigureAwait(false);
        if (res.ExitCode != 0)
            throw new DtsshException($"ssh-keygen failed: {res.Stderr.Trim()}{res.Stdout.Trim()}");

        ChmodPrivate(pair.PrivatePath);
        return pair;
    }

    // <alias><ext> in the client dir, or null unless alias is a plain file name there
    // (aliases come from tunnel metadata).
    public static string? AliasFile(string alias, string ext)
    {
        if (!IsPlainFileName(alias)) return null;
        var dir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Paths.ClientDir()));
        var full = Path.GetFullPath(Path.Combine(dir, alias + ext));
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return string.Equals(Path.GetDirectoryName(full), dir, cmp) ? full : null;
    }

    // Writes via rename, so a symlink at the target is replaced, not followed.
    public static string WriteClientKey(string alias, string blob)
    {
        Paths.EnsureDir(Paths.ClientDir());
        var p = AliasFile(alias, ".key")
            ?? throw new DtsshException($"unsafe key file name for alias \"{Ssh.SshSyntax.Printable(alias)}\"");
        if (!blob.EndsWith('\n')) blob += "\n";
        var tmp = Path.Combine(Path.GetDirectoryName(p)!, $".{Path.GetFileName(p)}.{Guid.NewGuid():N}.tmp");
        try
        {
            var opts = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) opts.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var w = new StreamWriter(new FileStream(tmp, opts), new System.Text.UTF8Encoding(false)))
                w.Write(blob);
            ChmodPrivate(tmp);
            File.Move(tmp, p, overwrite: true);
        }
        catch
        {
            TryDelete(tmp);
            throw;
        }
        return p;
    }

    // Removes a symlink itself, never its target. False when the alias isn't safe.
    public static bool DeleteAliasFile(string alias, string ext)
    {
        var p = AliasFile(alias, ext);
        if (p is null) return false;
        try
        {
            var fi = new FileInfo(p);
            if (fi.Exists || fi.LinkTarget is not null) File.Delete(p);
        }
        catch { /* best effort */ }
        return true;
    }

    private static readonly HashSet<string> WindowsDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    private static bool IsPlainFileName(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > Ssh.SshSyntax.MaxAlias || name[0] is '.' or ' ' || name[^1] == ' ')
            return false;
        foreach (var c in name)
            if (c is < ' ' or > '~' or '/' or '\\' or ':' or '*' or '?' or '"' or '<' or '>' or '|')
                return false;
        if (OperatingSystem.IsWindows())
        {
            var dot = name.IndexOf('.');
            if (WindowsDeviceNames.Contains((dot < 0 ? name : name[..dot]).TrimEnd(' '))) return false;
        }
        return true;
    }

    private static void ChmodPrivate(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            try { File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
            catch { /* best effort */ }
        }
    }

    private static bool FileExists(string p) => File.Exists(p);

    private static void TryDelete(string p)
    {
        try { if (File.Exists(p)) File.Delete(p); } catch { /* best effort */ }
    }
}
