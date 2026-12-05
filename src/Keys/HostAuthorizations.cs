using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Ssh;

namespace Dtssh.Keys;

internal static class HostAuthorizations
{
    // Never import the old seed-derived authorized_keys file into this allowlist.
    public static string FilePath => Path.Combine(Paths.HostDir(), "approved_keys");

    public static void Ensure()
    {
        using var gate = Lock();
        if (!File.Exists(FilePath)) PrivateFiles.WriteAllText(FilePath, "");
        _ = Read();
        PrivateFiles.Restrict(FilePath);
    }

    public static IReadOnlyList<SshPublicKey> List()
    {
        using var gate = Lock();
        return Read();
    }

    public static bool Approve(string publicKey, string expectedFingerprint, string name)
    {
        var key = SshPublicKey.Parse(publicKey);
        key.RequireFingerprint(expectedFingerprint);
        SshInput.Name(name);
        using var gate = Lock();
        var keys = Read();
        if (keys.Any(k => k.Fingerprint == key.Fingerprint)) return false;
        keys.Add(key with { Comment = name.Trim() });
        Write(keys);
        return true;
    }

    public static bool Revoke(string fingerprint)
    {
        SshPublicKey.ValidateFingerprint(fingerprint);
        using var gate = Lock();
        var keys = Read();
        var removed = keys.RemoveAll(k => k.Fingerprint == fingerprint);
        if (removed != 0) Write(keys);
        return removed != 0;
    }

    private static FileStream Lock() =>
        PrivateFiles.Lock(Path.Combine(Paths.HostDir(), "approved_keys.lock"));

    private static List<SshPublicKey> Read()
    {
        var keys = new List<SshPublicKey>();
        if (!File.Exists(FilePath)) return keys;
        foreach (var line in PrivateFiles.ReadAllText(FilePath).Split('\n'))
        {
            var text = line.TrimEnd('\r');
            if (text.Length == 0) continue;
            var key = SshPublicKey.Parse(text);
            if (key.Comment.Length > 0) SshInput.Name(key.Comment);
            if (keys.Any(k => k.Fingerprint == key.Fingerprint))
                throw new DtsshException("duplicate key in the local approval file");
            keys.Add(key);
        }
        return keys;
    }

    private static void Write(IEnumerable<SshPublicKey> keys) =>
        PrivateFiles.WriteAllText(FilePath,
            string.Concat(keys.Select(k => k.Line + (k.Comment.Length > 0 ? " " + k.Comment : "") + "\n")));
}
