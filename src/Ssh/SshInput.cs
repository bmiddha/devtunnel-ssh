using Dtssh.Auth;

namespace Dtssh.Ssh;

internal static class SshInput
{
    public static void Alias(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 128 ||
            !char.IsAsciiLetterOrDigit(value[0]) || value.EndsWith('.') ||
            value.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_' and not '.'))
            throw new DtsshException("invalid alias: use letters, digits, '.', '_' or '-', starting with a letter or digit");

        var stem = value.Split('.')[0].ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" ||
            (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) ||
                                 stem.StartsWith("LPT", StringComparison.Ordinal)) &&
             stem[3] is >= '1' and <= '9'))
            throw new DtsshException("alias is a reserved filename");
    }

    public static void User(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 256 ||
            value.Any(c => !char.IsLetterOrDigit(c) && c is not '_' and not '-' and not '.' and
                          not '\\' and not '@' and not '$' and not '+'))
            throw new DtsshException("invalid SSH user: whitespace, controls and configuration syntax are not allowed");
    }

    public static void Port(int value)
    {
        if (value is < 1 or > 65535)
            throw new DtsshException("SSH port must be between 1 and 65535");
    }

    public static void TunnelId(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 200)
            throw new DtsshException("invalid tunnel ID");
        var parts = value.Split('.');
        if (parts.Length > 2 || parts.Any(p =>
                p.Length == 0 || !char.IsAsciiLetterOrDigit(p[0]) ||
                !char.IsAsciiLetterOrDigit(p[^1]) ||
                p.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')))
            throw new DtsshException("invalid tunnel ID");
    }

    public static void Name(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128 ||
            value.Any(c => char.IsControl(c) || char.IsSurrogate(c) ||
                           char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format ||
                           (char.IsWhiteSpace(c) && c != ' ')))
            throw new DtsshException("name must be a single printable line, at most 128 characters");
    }

    public static void ConfigPath(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || !Path.IsPathFullyQualified(value) ||
            value.Any(c => char.IsControl(c) || c is '"' or '%' or '$' or '`' or '!'))
            throw new DtsshException("SSH paths must be absolute and contain no controls, quotes or expansion characters");
    }

    public static string QuoteValue(string value) =>
        "\"" + value.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";

    public static string QuotePath(string value)
    {
        ConfigPath(value);
        return QuoteValue(OperatingSystem.IsWindows() ? value.Replace('\\', '/') : value);
    }

    public static string QuoteExecutable(string value)
    {
        ConfigPath(value);
        return OperatingSystem.IsWindows()
            ? "\"" + value.Replace('\\', '/') + "\""
            : "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
    }
}
