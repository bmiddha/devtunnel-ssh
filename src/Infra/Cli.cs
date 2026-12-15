using System.Net;
using System.Text;

namespace Dtssh.Infra;

internal static class Cli
{
    public static string SelfPath() =>
        Environment.ProcessPath ?? "dtssh";

    public static string SanitizeAlias(string s)
    {
        var sb = new StringBuilder();
        foreach (var c in s.ToLowerInvariant())
        {
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') sb.Append(c);
            else if (c is '.' or '_' or ' ') sb.Append('-');
        }
        var alias = sb.ToString().Trim('-');
        return alias.Length == 0 ? "host" : alias;
    }

    public static string CurrentUser() =>
        Environment.UserName is { Length: > 0 } u ? u : "user";

    public static string Hostname()
    {
        try { return Dns.GetHostName(); } catch { return "host"; }
    }
}
