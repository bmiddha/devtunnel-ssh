using System.Buffers.Binary;
using System.Text;
using Dtssh.Auth;

namespace Dtssh.Ssh;

// Validation and quoting for values from tunnel metadata, which any host on the account can
// set, before they reach ssh_config or known_hosts.
internal static class SshSyntax
{
    public const int MaxAlias = 200;
    public const int MaxUser = 128;
    public const int MaxTunnelId = 128;

    private static readonly string[] HostKeyTypes =
    {
        "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
        "ssh-rsa", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    };

    // A literal Host and file name: no patterns, negation, whitespace or separators.
    public static bool IsAlias(string? s) => IsWord(s, MaxAlias);

    // e.g. "quiet-lake-abc1234.usw2".
    public static bool IsTunnelId(string? s) => IsWord(s, MaxTunnelId);

    private static bool IsWord(string? s, int max)
    {
        if (string.IsNullOrEmpty(s) || s.Length > max || !char.IsAsciiLetterOrDigit(s[0])) return false;
        foreach (var c in s)
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('.' or '_' or '-')) return false;
        return true;
    }

    // One ssh_config word; allows DOMAIN\user and user@domain.
    public static bool IsUser(string? s)
    {
        if (string.IsNullOrEmpty(s) || s.Length > MaxUser || s[0] == '-') return false;
        foreach (var c in s)
            if (!char.IsLetterOrDigit(c) && c is not ('.' or '_' or '-' or '@' or '\\')) return false;
        return true;
    }

    public static bool IsPort(int port) => port is > 0 and <= 65535;

    // Exactly one public key, returned as canonical "type base64" without the comment.
    public static bool TryCanonicalHostKey(string? s, out string key)
    {
        key = "";
        if (string.IsNullOrWhiteSpace(s)) return false;
        s = s.Trim();
        foreach (var c in s)
            if (char.IsControl(c)) return false;
        var fields = s.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length < 2 || Array.IndexOf(HostKeyTypes, fields[0]) < 0) return false;

        byte[] blob;
        try { blob = Convert.FromBase64String(fields[1]); }
        catch (FormatException) { return false; }
        if (Convert.ToBase64String(blob) != fields[1]) return false;
        if (!TryReadString(blob, 0, out var type, out var next) || Encoding.ASCII.GetString(type) != fields[0])
            return false;
        if (fields[0] == "ssh-ed25519"
            && !(TryReadString(blob, next, out var pub, out var end) && pub.Length == 32 && end == blob.Length))
            return false;

        key = fields[0] + " " + fields[1];
        return true;
    }

    private static bool TryReadString(byte[] blob, int at, out byte[] value, out int next)
    {
        value = Array.Empty<byte>();
        next = at;
        if (blob.Length - at < 4) return false;
        var len = BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(at));
        if (len > (uint)(blob.Length - at - 4)) return false;
        value = blob.AsSpan(at + 4, (int)len).ToArray();
        next = at + 4 + (int)len;
        return true;
    }

    // Quoted for OpenSSH's argv_split; '%' doubled for %-token expansion.
    public static string ConfigPath(string path)
    {
        RequirePrintable(path);
        path = path.Replace("%", "%%");
        if (path.Length == 0 || (IsPlainPath(path) && !path.Contains("\\\\", StringComparison.Ordinal))) return path;

        var b = new StringBuilder("\"");
        for (var i = 0; i < path.Length; i++)
        {
            var c = path[i];
            var next = i + 1 < path.Length ? path[i + 1] : '\0';
            if (c == '"' || (c == '\\' && next is '\\' or '"' or '\'' or '\0')) b.Append('\\');
            b.Append(c);
        }
        return b.Append('"').ToString();
    }

    // ProxyCommand runs through a shell after %-token expansion.
    public static string ProxyProgram(string path)
    {
        RequirePrintable(path);
        path = path.Replace("%", "%%");
        if (path.Length == 0 || IsPlainPath(path)) return path;
        if (OperatingSystem.IsWindows())
        {
            if (path.Contains('"')) throw new DtsshException($"unsupported character in path {path}");
            return "\"" + path + "\"";
        }
        return "'" + path.Replace("'", "'\\''") + "'";
    }

    // '~' only past the start, where neither ssh nor a shell expands it (8.3 names).
    private static bool IsPlainPath(string s)
    {
        if (s.Length == 0) return false;
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '/' or '.' or '_' or '-' or '+' or ':' or '@' or ',' or '%') continue;
            if (c == '~' && i > 0) continue;
            if (c == '\\' && OperatingSystem.IsWindows()) continue;
            return false;
        }
        return true;
    }

    private static void RequirePrintable(string s)
    {
        foreach (var c in s)
            if (char.IsControl(c))
                throw new DtsshException($"unsupported control character in path {Printable(s)}");
    }

    // s with control characters replaced, safe to echo in a message.
    public static string Printable(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var b = new StringBuilder(Math.Min(s.Length, 80));
        foreach (var c in s.Length > 80 ? s[..80] : s) b.Append(char.IsControl(c) ? '?' : c);
        if (s.Length > 80) b.Append("...");
        return b.ToString();
    }
}
