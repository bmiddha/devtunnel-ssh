using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Ssh;

namespace Dtssh.Keys;

internal static class HostAuthorizations
{
    // Never import the old seed-derived authorized_keys file into this allowlist.
    public static string FilePath => Path.Combine(Paths.HostDir(), "approved_keys");

    // Fingerprints that `dtssh revoke` blocked. Requests stay on the account after approval,
    // so without this list automatic approval would add a revoked key back on its next pass.
    public static string RevokedPath => Path.Combine(Paths.HostDir(), "revoked_keys");

    public sealed record Block(string Fingerprint, string Name);

    public enum AutoResult { Approved, AlreadyApproved, Blocked }

    public static void Ensure()
    {
        using var gate = Lock();
        if (!File.Exists(FilePath)) PrivateFiles.WriteAllText(FilePath, "");
        _ = Read();
        PrivateFiles.Restrict(FilePath);
        if (File.Exists(RevokedPath))
        {
            _ = ReadBlocks();
            PrivateFiles.Restrict(RevokedPath);
        }
    }

    public static IReadOnlyList<SshPublicKey> List()
    {
        using var gate = Lock();
        return Read();
    }

    public static IReadOnlyList<Block> ListBlocked()
    {
        using var gate = Lock();
        return ReadBlocks();
    }

    public static bool Approve(string publicKey, string expectedFingerprint, string name) =>
        Approve(publicKey, expectedFingerprint, name, out _);

    // An explicit approval by fingerprint also lifts a block from an earlier revoke.
    public static bool Approve(string publicKey, string expectedFingerprint, string name, out bool unblocked)
    {
        var key = SshPublicKey.Parse(publicKey);
        key.RequireFingerprint(expectedFingerprint);
        SshInput.Name(name);
        using var gate = Lock();
        var keys = Read();
        var blocks = ReadBlocks();
        var added = !keys.Any(k => k.Fingerprint == key.Fingerprint);
        if (added)
        {
            keys.Add(key with { Comment = name.Trim() });
            Write(keys);
        }
        unblocked = blocks.RemoveAll(b => b.Fingerprint == key.Fingerprint) != 0;
        if (unblocked) WriteBlocks(blocks);
        return added;
    }

    // Automatic approval never overrides a revoke. The block check and the append share one
    // lock with Revoke, so a revoke can't land between them.
    public static AutoResult ApproveAutomatically(string publicKey, string name)
    {
        var key = SshPublicKey.Parse(publicKey);
        SshInput.Name(name);
        using var gate = Lock();
        if (ReadBlocks().Any(b => b.Fingerprint == key.Fingerprint)) return AutoResult.Blocked;
        var keys = Read();
        if (keys.Any(k => k.Fingerprint == key.Fingerprint)) return AutoResult.AlreadyApproved;
        keys.Add(key with { Comment = name.Trim() });
        Write(keys);
        return AutoResult.Approved;
    }

    public static bool Revoke(string fingerprint) => Revoke(fingerprint, out _);

    // Removes the key if it's approved, and blocks it from automatic approval either way,
    // so a request can be stopped before its first approval too. Returns whether it was approved.
    public static bool Revoke(string fingerprint, out bool newlyBlocked)
    {
        SshPublicKey.ValidateFingerprint(fingerprint);
        using var gate = Lock();
        var keys = Read();
        var blocks = ReadBlocks();
        var name = keys.FirstOrDefault(k => k.Fingerprint == fingerprint)?.Comment ?? "";
        newlyBlocked = !blocks.Any(b => b.Fingerprint == fingerprint);
        // Block first: if the second write fails, the key stays approved but is never re-added.
        if (newlyBlocked)
        {
            blocks.Add(new Block(fingerprint, name));
            WriteBlocks(blocks);
        }
        var removed = keys.RemoveAll(k => k.Fingerprint == fingerprint);
        if (removed != 0) Write(keys);
        return removed != 0;
    }

    // The host's automatic approval takes this lock briefly once a minute, so wait a moment
    // for it rather than failing a command that happens to run at the same time.
    private static FileStream Lock()
    {
        var path = Path.Combine(Paths.HostDir(), "approved_keys.lock");
        for (var attempt = 1; ; attempt++)
        {
            try { return PrivateFiles.Lock(path); }
            catch (IOException) when (attempt < 20) { Thread.Sleep(100); }
        }
    }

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

    // One "SHA256:... name" line per blocked key; the name is the approval's, when it had one.
    private static List<Block> ReadBlocks()
    {
        var blocks = new List<Block>();
        if (!File.Exists(RevokedPath)) return blocks;
        foreach (var line in PrivateFiles.ReadAllText(RevokedPath).Split('\n'))
        {
            var text = line.TrimEnd('\r');
            if (text.Length == 0) continue;
            var parts = text.Split(' ', 2);
            SshPublicKey.ValidateFingerprint(parts[0]);
            var name = parts.Length == 2 ? parts[1].Trim() : "";
            if (name.Length > 0) SshInput.Name(name);
            if (blocks.Any(b => b.Fingerprint == parts[0]))
                throw new DtsshException("duplicate fingerprint in the local revocation file");
            blocks.Add(new Block(parts[0], name));
        }
        return blocks;
    }

    private static void WriteBlocks(IEnumerable<Block> blocks) =>
        PrivateFiles.WriteAllText(RevokedPath,
            string.Concat(blocks.Select(b => b.Fingerprint + (b.Name.Length > 0 ? " " + b.Name : "") + "\n")));
}
