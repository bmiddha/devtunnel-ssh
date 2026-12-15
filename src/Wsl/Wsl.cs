using System.Text;

namespace Dtssh.Wsl;

// Inside WSL the hostname is the Windows computer name, so without AliasSuffix() a WSL host
// and its Windows host would derive the same alias and tunnel name.
internal static class Wsl
{
    public static bool IsWsl()
    {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WSL_DISTRO_NAME")) ||
            !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WSL_INTEROP")))
            return true;
        foreach (var p in new[] { "/proc/sys/kernel/osrelease", "/proc/version" })
        {
            try
            {
                var s = File.ReadAllText(p).ToLowerInvariant();
                if (s.Contains("microsoft") || s.Contains("wsl")) return true;
            }
            catch { /* not present */ }
        }
        return false;
    }

    // Falls back to the /etc/os-release ID.
    public static string Distro()
    {
        var env = Environment.GetEnvironmentVariable("WSL_DISTRO_NAME");
        if (!string.IsNullOrEmpty(env)) return env;
        try
        {
            foreach (var line in File.ReadAllLines("/etc/os-release"))
                if (line.StartsWith("ID=", StringComparison.Ordinal))
                    return line[3..].Trim('"');
        }
        catch { /* not present */ }
        return "wsl";
    }

    // Empty outside WSL.
    public static string AliasSuffix() => IsWsl() ? "wsl-" + Sanitize(Distro()) : "";

    private const string BootScriptName = "dtssh-wsl-boot.vbs";

    private static string StartupDir()
    {
        var appdata = WinEnv("APPDATA");
        var unix = WslPath(appdata);
        return Path.Combine(unix, "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
    }

    // Boots the distro at Windows logon, which with systemd and lingering starts the dtssh
    // service. Returns the path written.
    public static string InstallBoot(string distro)
    {
        var dir = StartupDir();
        if (!Directory.Exists(dir))
            throw new Auth.DtsshException($"Windows Startup folder not found ({dir})");
        // Window style 0 runs wsl.exe hidden; False doesn't wait, so logon isn't blocked.
        var script = $"CreateObject(\"WScript.Shell\").Run \"wsl.exe -d {VbsEscape(distro)} -e /bin/true\", 0, False\r\n";
        var path = Path.Combine(dir, BootScriptName);
        File.WriteAllText(path, script);
        return path;
    }

    public static void UninstallBoot()
    {
        var path = Path.Combine(StartupDir(), BootScriptName);
        try { if (File.Exists(path)) File.Delete(path); } catch (Exception e) { throw new Auth.DtsshException(e.Message); }
    }

    private static string WinEnv(string name)
    {
        var r = Infra.Proc.RunAsync("cmd.exe", new[] { "/c", "echo %" + name + "%" }).GetAwaiter().GetResult();
        var v = r.Stdout.TrimEnd('\r', '\n', ' ');
        if (v.Length == 0 || v == "%" + name + "%")
            throw new Auth.DtsshException($"Windows environment variable %{name}% is empty");
        return v;
    }

    private static string WslPath(string winPath)
    {
        var r = Infra.Proc.RunAsync("wslpath", new[] { "-u", winPath }).GetAwaiter().GetResult();
        if (!r.Ok) throw new Auth.DtsshException($"wslpath -u {winPath}: {r.StderrTrim}");
        return r.Stdout.TrimEnd('\r', '\n');
    }

    private static string VbsEscape(string s) => s.Replace("\"", "\"\"");

    private static string Sanitize(string s)
    {
        s = s.ToLowerInvariant();
        var b = new StringBuilder();
        foreach (var c in s)
        {
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') b.Append(c);
            else if (c is '.' or '_' or ' ') b.Append('-');
        }
        var result = b.ToString().Trim('-');
        return result.Length == 0 ? "wsl" : result;
    }
}
