using System.Text;
using System.Text.RegularExpressions;
using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Keys;

namespace Dtssh.Ssh;

// Installs explicit, fingerprint-verified pairings. Legacy marker spelling is
// retained for deliberate replacement/removal, not to grant legacy entries trust.
internal static partial class SshConfigFile
{
    public sealed record Entry
    {
        public required string Alias { get; init; }
        public string User { get; init; } = "";
        public int Port { get; init; }
        public required string TunnelId { get; init; }
        public string IdentityFile { get; init; } = "";
        public string HostPublicKey { get; init; } = "";
        public string DtsshBin { get; init; } = "";

        public void Validate()
        {
            SshInput.Alias(Alias);
            SshInput.User(User);
            SshInput.Port(Port);
            SshInput.TunnelId(TunnelId);
            SshInput.ConfigPath(IdentityFile);
            SshInput.ConfigPath(DtsshBin);
            SshInput.ConfigPath(KnownHostsPath());
            _ = SshPublicKey.Parse(HostPublicKey);
        }

        public string Block()
        {
            Validate();
            var proxy = $"{SshInput.QuoteExecutable(DtsshBin)} proxy {TunnelId} --port {Port}";
            var pins = SshInput.QuotePath(KnownHostsPath());

            var b = new StringBuilder();
            b.Append(MarkerStart(Alias)).Append('\n');
            b.Append("# dtssh pairing-version: 2\n");
            b.Append($"Host {Alias}\n");
            b.Append($"    User {SshInput.QuoteValue(User)}\n");
            b.Append($"    IdentityFile {SshInput.QuotePath(IdentityFile)}\n");
            b.Append("    IdentitiesOnly yes\n");
            b.Append($"    ProxyCommand {proxy}\n");
            b.Append($"    HostKeyAlias {Alias}\n");
            // ssh reads this whole file for every connection, so this block must suit older
            // clients too. Don't add KnownHostsCommand or set either file to "none". OpenSSH
            // before 8.5 doesn't know that keyword, and an unknown keyword in any Host block
            // makes every ssh command fail. It also reads "none" as a relative file name,
            // trusting any file of that name in the working directory. TrustTests checks
            // the keywords and paths used here.
            b.Append($"    UserKnownHostsFile {pins}\n");
            b.Append($"    GlobalKnownHostsFile {pins}\n");
            b.Append("    StrictHostKeyChecking yes\n");
            b.Append("    HostKeyAlgorithms ssh-ed25519\n");
            b.Append("    VerifyHostKeyDNS no\n");
            b.Append("    UpdateHostKeys no\n");
            b.Append("    CanonicalizeHostname no\n");
            b.Append("    ServerAliveInterval 30\n");
            b.Append("Host *\n");
            b.Append(MarkerEnd(Alias)).Append('\n');
            return b.ToString();
        }

        // Only explicit pairing may install or replace a trusted binding. With expectedPin, the
        // alias's pin must still be that key once the lock is held, and with expectedTunnel, its
        // saved tunnel must still be that one: discover passes what it planned from, so a
        // `pair --replace` or another discover running meanwhile can't be undone by it.
        public string Install(bool replace = false, string? expectedPin = null, string? expectedTunnel = null, bool dryRun = false)
        {
            var block = Block();
            var cfgPath = Paths.SshConfigPath();
            SshInput.ConfigPath(cfgPath);
            RequireReplaceableConfig(cfgPath);
            // Preview the same replacement, including marker validation, without creating a lock file.
            using var gate = dryRun ? null : Lock();
            var matches = List().Where(e => e.Alias.Equals(Alias, StringComparison.OrdinalIgnoreCase)).ToList();
            if (matches.Count > 1) throw new DtsshException("duplicate managed aliases; resolve them before pairing");
            if (expectedTunnel is not null &&
                (matches.Count != 1 || !matches[0].TunnelId.Equals(expectedTunnel, StringComparison.OrdinalIgnoreCase)))
                throw new DtsshException("this alias's pairing changed while dtssh was updating it; nothing was changed, so run the command again");
            if (expectedPin is not null && !TunnelId.Contains('.') && matches.Any(e => e.TunnelId.Contains('.')))
                throw new DtsshException("discovery cannot replace a saved tunnel with an ID missing its cluster");
            var (oldKey, pinned) = PinnedKey(Alias);
            if (expectedPin is not null && (!pinned || !SameHostKey(oldKey, expectedPin)))
                throw new DtsshException("this alias's pinned host key changed while dtssh was updating it; nothing was changed, so run the command again");
            if (!replace && ((pinned && !SameHostKey(oldKey, HostPublicKey)) ||
                matches.Any(e => e.PairingVersion != 2 || !e.Pinned ||
                    e.TunnelId != TunnelId || e.Port != Port || e.User != User ||
                    !SamePath(e.IdentityFile, IdentityFile))))
                throw new DtsshException("existing pairing differs; verify the host and use pair --replace to change it");

            var existing = File.Exists(cfgPath) ? File.ReadAllText(cfgPath) : "";
            var aliasToRemove = matches.Count == 1 ? matches[0].Alias : Alias;
            var remainder = UpsertBlock(existing, aliasToRemove, "");
            if (dryRun) return cfgPath;
            // OpenSSH uses the first value. Keep the verified binding before user defaults.
            var updated = block + remainder;
            var pins = KnownHostsPath();
            PrivateFiles.RejectLink(pins);
            var previous = File.Exists(pins) ? File.ReadAllBytes(pins) : null;
            PinHostKey(Alias, HostPublicKey, previous is null ? null : Encoding.UTF8.GetString(previous).TrimStart('\uFEFF'));
            try { PrivateFiles.WriteAllText(cfgPath, updated, protectDirectory: false); }
            catch
            {
                try
                {
                    if (previous is null) File.Delete(pins);
                    else PrivateFiles.WriteAllBytes(pins, previous);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or DtsshException)
                {
                    Console.Error.WriteLine($"dtssh: could not restore {pins}: {e.Message}");
                }
                throw;
            }
            return cfgPath;
        }
    }

    public sealed record ManagedEntry
    {
        public string Alias = "";
        public string User = "";
        public string TunnelId = "";
        public int Port;
        public string IdentityFile = "";
        public bool Pinned;
        public int PairingVersion;
    }

    private static string MarkerStart(string alias) => "# >>> dtssh " + alias + " >>>";
    private static string MarkerEnd(string alias) => "# <<< dtssh " + alias + " <<<";

    public static string KnownHostsPath() => Path.Combine(Paths.ClientDir(), "known_hosts");

    [GeneratedRegex(@"^#\s*>>>\s*dtssh\s+(\S+)\s+>>>\s*$")]
    private static partial Regex BlockStartRe();
    [GeneratedRegex(@"\bproxy\s+([A-Za-z0-9][A-Za-z0-9.-]*)\s+--port\s+(\d+)\s*$")]
    private static partial Regex ProxyTunRe();

    // Parses the dtssh-managed blocks from the ssh_config in file order. This follows
    // links, as ssh does: dotfile managers often make the user's config a symlink.
    public static List<ManagedEntry> List()
    {
        var path = Paths.SshConfigPath();
        if (!File.Exists(path)) return new List<ManagedEntry>();

        var entries = new List<ManagedEntry>();
        ManagedEntry? cur = null;
        foreach (var raw in File.ReadAllText(path).Split('\n'))
        {
            var line = raw.Trim();
            var m = BlockStartRe().Match(line);
            if (m.Success)
            {
                cur = new ManagedEntry { Alias = m.Groups[1].Value };
                entries.Add(cur);
                continue;
            }
            if (cur is null) continue;
            if (line == MarkerEnd(cur.Alias)) { cur = null; continue; }
            if (line == "# dtssh pairing-version: 2") { cur.PairingVersion = 2; continue; }

            var fields = line.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 2) continue;
            switch (fields[0])
            {
                case "User": cur.User = Unquote(fields[1]); break;
                case "IdentityFile": cur.IdentityFile = Unquote(fields[1]); break;
                case "StrictHostKeyChecking": cur.Pinned = fields[1] == "yes"; break;
                case "ProxyCommand":
                    var tm = ProxyTunRe().Match(line);
                    if (tm.Success)
                    {
                        cur.TunnelId = tm.Groups[1].Value;
                        cur.Port = int.TryParse(tm.Groups[2].Value, out var port) ? port : 0;
                    }
                    break;
            }
        }
        return entries;
    }

    // Deletes the ssh_config block and known_hosts pin for an alias.
    public static void Remove(string alias)
    {
        SshInput.Alias(alias);
        using var gate = Lock();
        var match = List().FirstOrDefault(e => e.Alias.Equals(alias, StringComparison.OrdinalIgnoreCase));
        if (match is not null) alias = match.Alias;
        var cfgPath = Paths.SshConfigPath();
        if (File.Exists(cfgPath))
        {
            RequireReplaceableConfig(cfgPath);
            PrivateFiles.WriteAllText(cfgPath, UpsertBlock(File.ReadAllText(cfgPath), alias, ""),
                protectDirectory: false);
        }

        var kh = KnownHostsPath();
        if (File.Exists(kh))
        {
            var kept = PrivateFiles.ReadAllText(kh).Split('\n')
                .Where(l => l.Length > 0 && !l.StartsWith(alias + " ", StringComparison.OrdinalIgnoreCase))
                .ToList();
            PrivateFiles.WriteAllText(kh, string.Join('\n', kept) + "\n");
        }
    }

    private static void PinHostKey(string alias, string pub, string? previous)
    {
        SshInput.Alias(alias);
        var line = alias + " " + SshPublicKey.Parse(pub).Line;
        var kh = KnownHostsPath();
        var kept = previous is not null
            ? previous.Split('\n')
                .Where(l => l.Length > 0 && !l.StartsWith(alias + " ", StringComparison.OrdinalIgnoreCase))
                .ToList()
            : new List<string>();
        kept.Add(line);
        PrivateFiles.WriteAllText(kh, string.Join('\n', kept) + "\n");
    }

    // The currently pinned host public key line for alias, if any.
    public static (string key, bool ok) PinnedKey(string alias)
    {
        SshInput.Alias(alias);
        var kh = KnownHostsPath();
        if (!File.Exists(kh)) return ("", false);
        foreach (var l in PrivateFiles.ReadAllText(kh).Split('\n'))
            if (l.StartsWith(alias + " ", StringComparison.OrdinalIgnoreCase))
                return (l[(alias.Length + 1)..].Trim(), true);
        return ("", false);
    }

    // Reports whether two known_hosts key lines denote the same key, comparing
    // only the key type and base64 material (ignoring any trailing comment).
    public static bool SameHostKey(string a, string b)
    {
        return SshPublicKey.Parse(a).Line == SshPublicKey.Parse(b).Line;
    }

    public static bool SamePath(string a, string b) =>
        Path.GetFullPath(a).Equals(Path.GetFullPath(b),
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    private static FileStream Lock() =>
        PrivateFiles.Lock(Path.Combine(Paths.ClientDir(), "ssh-config.lock"));

    // Writes replace the config with a renamed temporary file, which would turn a linked
    // config into a separate copy, and PrivateFiles refuses linked directories too. Check
    // both here, before changing any pin, so the error can say how to proceed.
    private static void RequireReplaceableConfig(string path)
    {
        foreach (var candidate in new[] { path, Path.GetDirectoryName(Path.GetFullPath(path))! })
            if (PrivateFiles.IsLink(candidate))
                throw new DtsshException(
                    $"{candidate} is a symbolic link or reparse point, and dtssh doesn't write SSH configuration through links; " +
                    "set DTSSH_SSH_CONFIG persistently to a separate file and Include it near the top of your SSH config");
    }

    private static string Unquote(string text)
    {
        if (text.Length < 2 || text[0] != '"' || text[^1] != '"') return text;
        var result = new StringBuilder();
        for (var i = 1; i < text.Length - 1; i++)
        {
            if (text[i] == '\\' && i + 1 < text.Length - 1) i++;
            result.Append(text[i]);
        }
        return result.ToString();
    }

    // Replaces the marked block for alias with newBlock (empty removes it),
    // preserving everything else. newBlock should end with a newline.
    private static string UpsertBlock(string content, string alias, string newBlock)
    {
        var start = MarkerStart(alias);
        var end = MarkerEnd(alias);
        var outLines = new List<string>();
        var inBlock = false;
        var replaced = false;
        foreach (var line in content.Split('\n'))
        {
            var t = line.Trim();
            if (t == start)
            {
                if (inBlock || replaced)
                    throw new DtsshException("duplicate or malformed managed SSH block; configuration was not changed");
                inBlock = true;
                if (newBlock.Length > 0 && !replaced)
                {
                    outLines.Add(newBlock.TrimEnd('\n'));
                    replaced = true;
                }
            }
            else if (t == end) { inBlock = false; }
            else if (!inBlock) { outLines.Add(line); }
        }
        if (inBlock)
            throw new DtsshException("unterminated managed SSH block; configuration was not changed");
        var result = string.Join('\n', outLines);
        if (!replaced && newBlock.Length > 0)
        {
            if (result.Length > 0 && !result.EndsWith('\n')) result += "\n";
            result += newBlock;
        }
        result = result.TrimEnd('\n');
        if (result.Length > 0) result += "\n";
        return result;
    }
}
