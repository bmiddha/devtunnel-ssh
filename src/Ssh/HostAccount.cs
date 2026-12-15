using System.Security.Principal;
using Dtssh.Auth;

namespace Dtssh.Ssh;

internal static class HostAccount
{
    public static string Name() => Name(Environment.UserName, Environment.UserDomainName, Environment.MachineName,
        OperatingSystem.IsWindows());

    internal static string Name(string user, string domain, string machine, bool windows)
    {
        var name = user;
        if (windows)
        {
            if (domain.Length > 0 && !domain.Equals(machine, StringComparison.OrdinalIgnoreCase))
                name = domain + "\\" + user;
            name = FoldAscii(name);
        }
        try { SshInput.User(name); }
        catch (DtsshException) { throw new DtsshException($"cannot restrict sshd to this account: unsupported name \"{name}\""); }
        return name;
    }

    public static void RequireLogin(string login)
    {
        SshInput.User(login);
        if (!Matches(login))
            throw new DtsshException($"--user {login} is not the account running dtssh ({Name()}); " +
                "the dedicated sshd only accepts logins as that account");
    }

    // Win32-OpenSSH folds only ASCII letters.
    private static string FoldAscii(string name) =>
        new(name.Select(c => char.IsAsciiLetterUpper(c) ? char.ToLowerInvariant(c) : c).ToArray());

    internal static bool MatchesWindowsName(string login, string user, string domain, string? dnsDomain)
    {
        // Name() is either the bare or qualified form. Neither needs a domain controller.
        var name = FoldAscii(login);
        return name == FoldAscii(user) ||
            (domain.Length > 0 && name == FoldAscii(domain + "\\" + user)) ||
            (!string.IsNullOrEmpty(dnsDomain) && name == FoldAscii(user + "@" + dnsDomain));
    }

    private static bool Matches(string login)
    {
        if (!OperatingSystem.IsWindows()) return login == Environment.UserName;
        if (MatchesWindowsName(login, Environment.UserName, Environment.UserDomainName,
            Environment.GetEnvironmentVariable("USERDNSDOMAIN"))) return true;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new NTAccount(login).Translate(typeof(SecurityIdentifier)).Equals(identity.User);
        }
        catch (SystemException e) { throw new DtsshException($"cannot resolve --user {login}: {e.Message}"); }
    }
}
