using System.Buffers;
using System.Buffers.Text;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Dtssh.Auth;
using Dtssh.Commands;
using Dtssh.Infra;

namespace Dtssh.Service;

// Runs `dtssh host` under each platform's per-user supervisor, without administrator
// rights, starting it at login and restarting it on failure:
//
//   Linux    systemd user unit    (~/.config/systemd/user/dtssh-host.service)
//   macOS    launchd LaunchAgent  (~/Library/LaunchAgents/com.bmiddha.dtssh-host.plist)
//   Windows  Task Scheduler task  (\dtssh-host, logon trigger; ServiceTask restarts the host)
internal sealed record ServiceConfig(string Exe, IReadOnlyList<string> HostArgs, IReadOnlyList<string> Env);

internal interface IServiceManager
{
    void Install(ServiceConfig cfg);
    void Uninstall();
    void Start();
    void Stop();
    void Restart();
    void Status();
    void Logs();
    string UnitPath();
}

internal static class ServiceManager
{
    public const string Name = "dtssh-host";

    public static IServiceManager New()
    {
        if (OperatingSystem.IsLinux()) return new SystemdManager();
        if (OperatingSystem.IsMacOS()) return new LaunchdManager();
        if (OperatingSystem.IsWindows()) return new SchtasksManager();
        throw new DtsshException("dtssh service is not supported on this platform");
    }

    // macOS and Windows services log here; systemd uses the journal.
    public static string LogPath() => Path.Combine(Paths.LogsDir(), Name + ".log");

    // Set for the host by every installed service.
    private const string SupervisedVariable = "DTSSH_SERVICE";
    internal const string SupervisedEnv = SupervisedVariable + "=1";

    // The service gets the installing shell's PATH, DTSSH_HOME and DTSSH_DEVTUNNEL, so it finds
    // the same tools and state.
    public static IReadOnlyList<string> DefaultEnv()
    {
        var env = new List<string> { SupervisedEnv };
        void Add(string k) { var v = Environment.GetEnvironmentVariable(k); if (!string.IsNullOrEmpty(v)) env.Add($"{k}={v}"); }
        Add("PATH");
        Add("DTSSH_HOME");
        Add("DTSSH_DEVTUNNEL");
        return env;
    }
}

internal static class Svc
{
    // Runs supervisor commands; offline checks stand in a fake supervisor here.
    internal static Func<string, string[], ProcResult> Exec { get; set; } =
        (name, args) => Proc.RunAsync(name, args).GetAwaiter().GetResult();

    // Copies the command's output to stderr; throws on failure.
    public static void Run(string name, params string[] args)
    {
        var r = Exec(name, args);
        if (r.Stdout.Length > 0) Console.Error.Write(r.Stdout);
        if (r.Stderr.Length > 0) Console.Error.Write(r.Stderr);
        if (!r.Ok) throw new DtsshException($"`{name} {string.Join(' ', args)}` exited with code {r.ExitCode}");
    }

    // Discards the output; false on any failure.
    public static bool TryRun(string name, params string[] args)
    {
        try { return Exec(name, args).Ok; }
        catch { return false; }
    }

    public static string XmlEsc(string s) => s
        .Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;")
        .Replace("\"", "&quot;").Replace("'", "&apos;");

    public static (string key, string value) SplitEnv(string e)
    {
        var i = e.IndexOf('=');
        return i >= 0 ? (e[..i], e[(i + 1)..]) : (e, "");
    }

    public static void TailFile(string path)
    {
        if (!File.Exists(path)) throw new DtsshException($"no log at {path} yet");
        // The running host keeps the log open for writing; Windows refuses a read that doesn't share it.
        byte[] bytes;
        bool partial;
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                   FileShare.ReadWrite | FileShare.Delete))
        {
            const int max = 16 * 1024;
            partial = fs.Length > max;
            if (partial) fs.Seek(-max, SeekOrigin.End);
            using var ms = new MemoryStream();
            fs.CopyTo(ms);
            bytes = ms.ToArray();
        }
        var text = DecodeLog(bytes, partial);
        Console.Error.WriteLine($"==> {path} <==");
        Console.Error.Write(text);
        if (text.Length > 0 && text[^1] != '\n') Console.Error.WriteLine();
    }

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    // Logs are UTF-8 now; older Windows logs hold UTF-16LE (PowerShell `>>`) or
    // console code page (cmd `>>`) lines, so each line is decoded on its own.
    internal static string DecodeLog(ReadOnlySpan<byte> bytes, bool partial)
    {
        if (partial && bytes.IndexOf((byte)'\n') is var cut and >= 0) bytes = bytes[(cut + 1)..];
        var text = new StringBuilder();
        while (!bytes.IsEmpty)
        {
            var nl = bytes.IndexOf((byte)'\n');
            var line = nl < 0 ? bytes : bytes[..(nl + 1)];
            bytes = bytes[line.Length..];
            text.Append(DecodeLine(line));
        }
        return text.Replace("\uFEFF", "").ToString();
    }

    private static string DecodeLine(ReadOnlySpan<byte> line)
    {
        // A UTF-16LE line starts after the 0x00 high byte of the previous '\n'.
        var wide = line.StartsWith((byte)0) ? line[1..] : line;
        if (wide.Contains((byte)0))
        {
            var newline = wide.Length % 2 == 1 && wide[^1] == (byte)'\n';
            return Encoding.Unicode.GetString(wide[..(wide.Length & ~1)]) + (newline ? "\n" : "");
        }
        try { return StrictUtf8.GetString(wide); }
        catch (DecoderFallbackException) { return LegacyText(wide); }
    }

    private static string LegacyText(ReadOnlySpan<byte> line)
    {
        if (!OperatingSystem.IsWindows()) return Encoding.UTF8.GetString(line);
        const uint OemCodePage = 1;
        var bytes = line.ToArray();
        var chars = new ushort[bytes.Length];
        var n = MultiByteToWideChar(OemCodePage, 0, bytes, bytes.Length, chars, chars.Length);
        return n > 0 ? new string(MemoryMarshal.Cast<ushort, char>(chars.AsSpan(0, n))) : Encoding.UTF8.GetString(line);
    }

    [DllImport("kernel32.dll")]
    private static extern int MultiByteToWideChar(uint codePage, uint flags, byte[] source, int sourceLength, ushort[] destination, int destinationLength);

    public static string HomeDir() => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
}

// --- Linux: systemd user unit ---
internal sealed class SystemdManager : IServiceManager
{
    private static string Unit => ServiceManager.Name + ".service";
    private readonly string _home;
    private readonly Func<string, string?> _which;
    private readonly Func<string?> _runtimeDir;

    public SystemdManager() : this(Svc.HomeDir(), Proc.Which, UserRuntimeDir) { }

    internal SystemdManager(string home, Func<string, string?> which, Func<string?> runtimeDir)
    {
        _home = home;
        _which = which;
        _runtimeDir = runtimeDir;
    }

    public string UnitPath() =>
        Path.Combine(_home, ".config", "systemd", "user", Unit);

    public void Install(ServiceConfig cfg)
    {
        if (_which("systemctl") is null)
            throw new DtsshException("systemctl not found; `dtssh service` needs systemd on Linux");
        // Check that the user manager answers before changing its unit: when it can't be reached,
        // install fails here with systemctl's own error and leaves the unit as it was.
        Systemctl("daemon-reload");
        var path = UnitPath();
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, Render(cfg));
        Systemctl("daemon-reload");
        if (!Svc.TryRun("loginctl", "enable-linger"))
            Console.Error.WriteLine("dtssh: could not enable lingering, so the service runs only while you're logged in; run `loginctl enable-linger $USER` to fix this.");
        Systemctl("enable", Unit);
        // `enable --now` leaves a running host alone, so it would keep its old arguments, approval
        // mode included, while install reports the new ones. systemd runs the restart itself, so it
        // finishes even when stopping the host ends the SSH session this runs in; say so first.
        if (TrySystemctl("is-active", "--quiet", Unit))
            Console.Error.WriteLine("dtssh: restarting the running host to apply the new settings; this ends SSH sessions through it, including this one if you're connected through it.");
        Systemctl("restart", Unit);
    }

    private static string Render(ServiceConfig cfg)
    {
        var b = new StringBuilder();
        b.Append("[Unit]\n");
        b.Append("Description=dtssh — seamless SSH over Microsoft Dev Tunnels host\n");
        b.Append("After=network-online.target\n");
        b.Append("Wants=network-online.target\n\n");
        b.Append("[Service]\n");
        b.Append("Type=simple\n");
        var argv = new List<string> { cfg.Exe, "host" };
        argv.AddRange(cfg.HostArgs);
        b.Append($"ExecStart={QuoteArgs(argv)}\n");
        b.Append("Restart=always\n");
        b.Append("RestartSec=5\n");
        foreach (var e in cfg.Env) b.Append($"Environment={e}\n");
        b.Append("\n[Install]\n");
        b.Append("WantedBy=default.target\n");
        return b.ToString();
    }

    public void Uninstall()
    {
        // As in Install, fail with systemctl's own error, changing nothing, when the user manager
        // can't be reached.
        Systemctl("daemon-reload");
        // Stopping the host ends this process when it runs over the host's own SSH, so stopping
        // first, as `disable --now` does, would leave the unit file behind. Remove the unit first,
        // so nothing starts the host at the next login or boot even if the uninstall goes no
        // further, then stop the host. disable fails without the unit file, as after an earlier
        // uninstall, and once the file is gone it can't remove the unit's link, so disable only a
        // unit that has its file, and give up before deleting the file if that fails.
        if (File.Exists(UnitPath())) Systemctl("disable", Unit);
        try { if (File.Exists(UnitPath())) File.Delete(UnitPath()); } catch (Exception e) { throw new DtsshException(e.Message); }
        Systemctl("daemon-reload");
        if (TrySystemctl("is-active", "--quiet", Unit))
            Console.Error.WriteLine("dtssh: stopping the running host; this ends SSH sessions through it, including this one if you're connected through it.");
        StopUnlessUnloaded();
    }

    // systemctl's exit code for a unit the user manager doesn't have loaded.
    private const int NotLoaded = 5;

    // A running unit stays loaded without its file, so systemd can still stop it. Once nothing
    // runs, systemd unloads the unit and stop exits with NotLoaded, as when no host was running.
    // Stop whatever is-active said: a probe that failed doesn't mean no host runs, and uninstall
    // mustn't report success while one does. Any other failure is reported as Svc.Run does.
    private void StopUnlessUnloaded()
    {
        FindUserManager();
        var r = Svc.Exec("systemctl", ["--user", "stop", Unit]);
        if (r.ExitCode == NotLoaded) return;
        if (r.Stdout.Length > 0) Console.Error.Write(r.Stdout);
        if (r.Stderr.Length > 0) Console.Error.Write(r.Stderr);
        if (!r.Ok) throw new DtsshException($"`systemctl --user stop {Unit}` exited with code {r.ExitCode}");
    }

    public void Start() => Systemctl("start", Unit);
    public void Stop() => Systemctl("stop", Unit);
    public void Restart() => Systemctl("restart", Unit);
    public void Status() => Systemctl("--no-pager", "status", Unit);
    public void Logs() => Svc.Run("journalctl", "--user", "-u", Unit, "-n", "200", "--no-pager");

    private void Systemctl(params string[] args)
    {
        FindUserManager();
        Svc.Run("systemctl", ["--user", .. args]);
    }

    private bool TrySystemctl(params string[] args)
    {
        FindUserManager();
        return Svc.TryRun("systemctl", ["--user", .. args]);
    }

    // dtssh's sshd runs without PAM, so its SSH sessions get neither XDG_RUNTIME_DIR nor
    // DBUS_SESSION_BUS_ADDRESS, and `systemctl --user` then fails with "Failed to connect to bus:
    // No medium found". With either one set, systemctl finds the manager itself. journalctl and
    // loginctl work without them.
    private void FindUserManager()
    {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR")) ||
            !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS")) ||
            _runtimeDir() is not { } dir)
            return;
        Log.Debugf("service: XDG_RUNTIME_DIR is unset; using {0}", dir);
        Environment.SetEnvironmentVariable("XDG_RUNTIME_DIR", dir);
    }

    // systemd-logind keeps /run/user/<uid>, owned by the user, while their user manager runs.
    private static string? UserRuntimeDir() =>
        OperatingSystem.IsLinux() ? UserRuntimeDir("/run/user", Paths.CurrentUserId()) : null;

    // lstat, so a link there doesn't count as the directory logind made.
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    internal static string? UserRuntimeDir(string root, uint uid)
    {
        var dir = Path.Combine(root, uid.ToString(CultureInfo.InvariantCulture));
        return Paths.LStat(dir) is { } st && st.Uid == uid && (st.Mode & 0xF000) == 0x4000 ? dir : null;
    }

    private static string QuoteArgs(IReadOnlyList<string> argv) =>
        string.Join(' ', argv.Select(a =>
            a.Any(c => c is ' ' or '\t') ? "\"" + a.Replace("\"", "\\\"") + "\"" : a));
}

// --- macOS: launchd LaunchAgent ---
internal sealed class LaunchdManager : IServiceManager
{
    // Only the launchd smoke test changes this, to a throwaway label.
    internal static string Label { get; set; } = "com.bmiddha.dtssh-host";
    private readonly uint _uid;
    private readonly string _home;

    [DllImport("libc", SetLastError = false)]
    private static extern uint getuid();

    public LaunchdManager() : this(getuid(), Svc.HomeDir()) { }

    internal LaunchdManager(uint uid, string home) { _uid = uid; _home = home; }

    public string UnitPath() =>
        Path.Combine(_home, "Library", "LaunchAgents", Label + ".plist");

    private string Domain() => "gui/" + _uid;
    private string Target() => Domain() + "/" + Label;

    // launchctl's exit code for "Could not find service".
    internal const int NotFound = 113;
    private const int NoGuiDomain = 112;

    // Only a "not found" answer means unloaded; any other failure is an unknown state.
    private bool Loaded()
    {
        ProcResult r;
        try { r = Svc.Exec("launchctl", ["print", Target()]); }
        catch (Exception e) { throw new DtsshException($"could not tell whether {Label} is loaded: {e.Message}"); }
        if (r.Ok) return true;
        if (r.ExitCode == NotFound) return false;
        // Agents load only into gui/<uid>. Only a missing domain proves this one isn't loaded.
        if (r.ExitCode == NoGuiDomain && Svc.Exec("launchctl", ["print", Domain()]).ExitCode == NoGuiDomain) return false;
        throw new DtsshException($"could not tell whether {Label} is loaded: launchctl print exit {r.ExitCode}");
    }

    public void Install(ServiceConfig cfg)
    {
        var path = UnitPath();
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        Directory.CreateDirectory(Path.GetDirectoryName(ServiceManager.LogPath())!);
        File.WriteAllText(path, Render(cfg));
        Svc.TryRun("launchctl", "bootout", Target());
        // An interrupted uninstall can leave the label disabled, which blocks bootstrap.
        Svc.TryRun("launchctl", "enable", Target());
        if (!Svc.TryRun("launchctl", "bootstrap", Domain(), path))
            Svc.Run("launchctl", "load", "-w", path);
        Svc.TryRun("launchctl", "kickstart", "-k", Target());
    }

    private static string Render(ServiceConfig cfg)
    {
        var argv = new List<string> { cfg.Exe, "host" };
        argv.AddRange(cfg.HostArgs);
        var b = new StringBuilder();
        b.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        b.Append("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
        b.Append("<plist version=\"1.0\">\n<dict>\n");
        b.Append($"  <key>Label</key>\n  <string>{Svc.XmlEsc(Label)}</string>\n");
        b.Append("  <key>ProgramArguments</key>\n  <array>\n");
        foreach (var a in argv) b.Append($"    <string>{Svc.XmlEsc(a)}</string>\n");
        b.Append("  </array>\n");
        b.Append("  <key>RunAtLoad</key>\n  <true/>\n");
        b.Append("  <key>KeepAlive</key>\n  <true/>\n");
        b.Append("  <key>ThrottleInterval</key>\n  <integer>5</integer>\n");
        b.Append("  <key>ProcessType</key>\n  <string>Background</string>\n");
        b.Append($"  <key>StandardOutPath</key>\n  <string>{Svc.XmlEsc(ServiceManager.LogPath())}</string>\n");
        b.Append($"  <key>StandardErrorPath</key>\n  <string>{Svc.XmlEsc(ServiceManager.LogPath())}</string>\n");
        if (cfg.Env.Count > 0)
        {
            b.Append("  <key>EnvironmentVariables</key>\n  <dict>\n");
            foreach (var e in cfg.Env)
            {
                var (k, v) = Svc.SplitEnv(e);
                b.Append($"    <key>{Svc.XmlEsc(k)}</key>\n    <string>{Svc.XmlEsc(v)}</string>\n");
            }
            b.Append("  </dict>\n");
        }
        b.Append("</dict>\n</plist>\n");
        return b.ToString();
    }

    public void Uninstall()
    {
        // A stopped agent isn't loaded; `unload -w` would leave it disabled for a reinstall.
        if (Loaded())
        {
            // bootout ends the caller when it runs over the host's SSH; disabled, the agent won't load at login.
            Svc.TryRun("launchctl", "disable", Target());
            if (!Svc.TryRun("launchctl", "bootout", Target()))
                Svc.Run("launchctl", "unload", "-w", UnitPath());
            if (Loaded())
            {
                Svc.TryRun("launchctl", "enable", Target());
                throw new DtsshException("launchctl left the service loaded; its plist was retained");
            }
        }
        try { if (File.Exists(UnitPath())) File.Delete(UnitPath()); } catch (Exception e) { throw new DtsshException(e.Message); }
        // Clears the override so a later install can load the label.
        Svc.TryRun("launchctl", "enable", Target());
    }

    // A stopped agent is unloaded, so `start` loads it again (RunAtLoad starts the host).
    public void Start()
    {
        if (Loaded()) { Svc.Run("launchctl", "kickstart", "-k", Target()); return; }
        var path = UnitPath();
        if (!File.Exists(path))
            throw new DtsshException($"service is not installed ({path}); run `dtssh service install`");
        Svc.TryRun("launchctl", "enable", Target());
        // launchd may still be tearing down a just-booted-out agent ("Bootstrap failed: 5").
        for (var attempt = 1; attempt < BootstrapAttempts; attempt++)
        {
            if (Svc.TryRun("launchctl", "bootstrap", Domain(), path) || Loaded()) return;
            BootstrapBackoff(TimeSpan.FromMilliseconds(250 << (attempt - 1)));
        }
        Svc.Run("launchctl", "bootstrap", Domain(), path);
    }

    internal const int BootstrapAttempts = 4;
    internal static Action<TimeSpan> BootstrapBackoff { get; set; } = Thread.Sleep;

    // Start already kickstarts loaded agents. Never boot out the caller's SSH session first.
    public void Restart() => Start();

    // KeepAlive relaunches a signalled host, so unload the agent instead.
    public void Stop()
    {
        if (Loaded()) Svc.Run("launchctl", "bootout", Target());
    }

    public void Status()
    {
        if (!Loaded())
            throw new DtsshException(File.Exists(UnitPath())
                ? "service is stopped; start it with `dtssh service start`"
                : $"service is not installed ({UnitPath()})");
        Svc.Run("launchctl", "print", Target());
    }

    public void Logs() => Svc.TailFile(ServiceManager.LogPath());
}

// `dtssh __service-run <data>`: the Windows task's fixed launcher. data is base64url
// JSON {"v":1,"log":...,"env":["K=V"],"args":[...]}; it is never run as script.
internal static class ServiceTask
{
    public const string Verb = "__service-run";

    // The host stops gracefully when the task's conhost ends; it is killed after this.
    internal static TimeSpan StopGrace { get; set; } = TimeSpan.FromSeconds(15);
    internal static TimeSpan LockWait { get; set; } = TimeSpan.FromSeconds(30);
    // A host that exits while its task runs starts again after this, as under systemd's
    // RestartSec=5 and launchd's ThrottleInterval. Only tests limit how often.
    internal static TimeSpan RestartDelay { get; set; } = TimeSpan.FromSeconds(5);
    internal static int Restarts { get; set; } = int.MaxValue;
    // Only tests set these, to end a task while its launcher waits for a lock, or at the last
    // moment before its host would start.
    internal static Action? WaitingForLock { get; set; }
    internal static Action? BeforeHost { get; set; }

    // stateRoot is the host's Paths.StateRoot(); callers outside the host derive it from the task.
    internal static string LockPath(string? stateRoot = null) => Path.Combine(stateRoot ?? Paths.StateRoot(), "service", "host.lock");
    private static string PidPath(string? stateRoot = null) => Path.Combine(stateRoot ?? Paths.StateRoot(), "service", "host.pid");

    // The state root of a host launched with this environment, as Paths computes it on Windows.
    internal static string StateRoot(Launch launch) =>
        Home(launch) is { } home ? home
            : Environment.GetEnvironmentVariable("LOCALAPPDATA") is { Length: > 0 } local ? Path.Combine(local, "dtssh")
            : Path.Combine(Svc.HomeDir(), "AppData", "Local", "dtssh");

    // The DTSSH_HOME the task carries, as Paths reads it; null without one. Windows ignores the
    // case of environment names, and the last entry wins.
    private static string? Home(Launch launch) =>
        launch.Env.LastOrDefault(e => string.Equals(e.Key, "DTSSH_HOME",
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)).Value is { Length: > 0 } home ? home : null;

    internal sealed record Launch(string Log, IReadOnlyList<(string Key, string Value)> Env, IReadOnlyList<string> Args);

    public static string Encode(IEnumerable<string> env, IEnumerable<string> args, string log)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteNumber("v", 1);
            w.WriteString("log", log);
            w.WriteStartArray("env");
            foreach (var e in env) w.WriteStringValue(e);
            w.WriteEndArray();
            w.WriteStartArray("args");
            foreach (var a in args) w.WriteStringValue(a);
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return Base64Url.EncodeToString(buffer.WrittenSpan);
    }

    public static Launch Decode(string data)
    {
        var bad = new DtsshException("invalid service task; reinstall it with `dtssh service install`");
        try
        {
            using var doc = JsonDocument.Parse(Base64Url.DecodeFromChars(data));
            if (doc.RootElement.ValueKind != JsonValueKind.Object) throw bad;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            int? version = null;
            string? log = null;
            List<(string, string)>? env = null;
            List<string>? args = null;
            foreach (var p in doc.RootElement.EnumerateObject())
            {
                if (!seen.Add(p.Name)) throw bad;
                switch (p.Name)
                {
                    case "v": version = p.Value.GetInt32(); break;
                    case "log": log = Text(p.Value); break;
                    case "env":
                        env = Texts(p.Value).Select(e => e.IndexOf('=') is var i and > 0 ? (e[..i], e[(i + 1)..]) : throw bad).ToList();
                        break;
                    case "args": args = Texts(p.Value); break;
                    default: throw bad;
                }
            }
            if (version != 1 || log is null || !Path.IsPathFullyQualified(log) || env is null || args is null) throw bad;
            return new Launch(log, env, args);
        }
        catch (Exception e) when (e is FormatException or JsonException or InvalidOperationException) { throw bad; }

        string Text(JsonElement v) => v.GetString() is { } s && !s.Contains('\0') ? s : throw bad;
        List<string> Texts(JsonElement v) => v.ValueKind == JsonValueKind.Array ? v.EnumerateArray().Select(Text).ToList() : throw bad;
    }

    private const string NotStarted = "dtssh: service task ended before the host started; not starting it";

    // Applies the task's environment, appends all output to its log as UTF-8, then runs host.
    public static async Task<int> RunAsync(string[] args, Func<string[], Task<int>> host)
    {
        Launch launch;
        try { launch = args.Length == 1 ? Decode(args[0]) : throw new DtsshException($"usage: dtssh {Verb} <data>"); }
        catch (DtsshException e)
        {
            Console.Error.WriteLine($"dtssh: {e.Message}");
            try { File.AppendAllText(ServiceManager.LogPath(), $"dtssh: {e.Message}{Environment.NewLine}"); } catch { }
            return 2;
        }
        foreach (var (key, value) in launch.Env) Environment.SetEnvironmentVariable(key, value);
        // `service stop` looks for the lock where StateRoot(launch) says, so a DTSSH_HOME that the
        // task inherits from the logon environment, rather than carries, mustn't move it.
        var inherited = Home(launch) is null ? Environment.GetEnvironmentVariable("DTSSH_HOME") : null;
        if (Home(launch) is null) Environment.SetEnvironmentVariable("DTSSH_HOME", null);
        FileStream file;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(launch.Log)!);
            file = OpenLog(launch.Log);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"dtssh: could not open {launch.Log}: {e.Message}");
            return 1;
        }
        var log = TextWriter.Synchronized(new StreamWriter(file, new UTF8Encoding(false)) { AutoFlush = true });
        Console.SetOut(log);
        Console.SetError(log);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => log.WriteLine($"dtssh: {e.ExceptionObject}");

        // Watched before the lock waits, so a task that ends while this waits for the previous host,
        // as `service stop` ends it, starts no host after the stop has returned.
        using var parent = OperatingSystem.IsWindows() ? ParentExitMonitor.Start() : null;
        // A host from before dtssh cleared an inherited DTSSH_HOME keeps its lock under it, and its
        // sshd keeps the port, until it has stopped, as it does when this task replaces it. A task
        // that has already ended doesn't look for it.
        var previousGone = parent?.HasExited == true || inherited is not { Length: > 0 }
            || await PreviousHostGoneAsync(inherited, parent?.Token ?? CancellationToken.None).ConfigureAwait(false);
        // A task that ended before this started, or during that wait, leaves its own lock alone, even
        // if the wait ran out.
        if (parent?.HasExited == true)
        {
            log.WriteLine(NotStarted);
            return 0;
        }
        if (!previousGone)
        {
            log.WriteLine($"dtssh: another service host still holds {LockPath(inherited)}; not starting a second one");
            return 1;
        }
        using var instance = await LockAsync(parent?.Token ?? CancellationToken.None).ConfigureAwait(false);
        // The task can also end just as the lock comes free, and the token can lag conhost's exit,
        // so ask the process itself.
        if (parent?.HasExited == true)
        {
            log.WriteLine(NotStarted);
            return 0;
        }
        if (instance is null)
        {
            log.WriteLine($"dtssh: another service host still holds {LockPath()}; not starting a second one");
            return 1;
        }
        using (var self = Process.GetCurrentProcess())
            PrivateFiles.WriteAllText(PidPath(), Owner(self), protectDirectory: false);
        // Never closed: closing a kill-on-close job ends this process too. Exit closes it.
        var job = OperatingSystem.IsWindows() ? HostJob.Join(log) : 0;
        using var stop = parent?.Token.Register(() =>
        {
            log.WriteLine("dtssh: service task ended; stopping the host");
            // Set before the request, which runs the host's own cancellation: whatever blocks there,
            // such as the SDK closing a connection, mustn't hold up the kill.
            _ = Task.Delay(StopGrace).ContinueWith(_ =>
            {
                // Some calls and relay teardown can outlast the request; this frees the lock for the next host.
                log.WriteLine("dtssh: host did not stop in time; ending it and its processes");
                HostJob.EndAll(job, log);
            }, TaskScheduler.Default);
            HostShutdown.RequestStop();
        });
        var code = 0;
        try
        {
            for (var run = 0; ; run++)
            {
                BeforeHost?.Invoke();
                // The token can lag conhost's exit, so ask the process itself. From here on, ending the
                // task asks the host to stop through the handler above.
                if (parent?.HasExited == true)
                {
                    log.WriteLine(NotStarted);
                    return code;
                }
                code = await RunHostAsync(host, launch.Args, log).ConfigureAwait(false);
                // Task Scheduler retries only an action that fails to start, and conhost exits 0
                // whatever the host returns, so the launcher restarts the host until its task ends.
                if (parent is null || parent.HasExited || run >= Restarts) return code;
                log.WriteLine(string.Create(CultureInfo.InvariantCulture,
                    $"dtssh: host exited with code {code}; restarting it in {RestartDelay.TotalSeconds:0.#} seconds"));
                try { await Task.Delay(RestartDelay, parent.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return code; }
            }
        }
        finally
        {
            try { File.Delete(PidPath()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    // Reports a host that throws as Main would, so its task can start it again.
    private static async Task<int> RunHostAsync(Func<string[], Task<int>> host, IReadOnlyList<string> args, TextWriter log)
    {
        try { return await host([.. args]).ConfigureAwait(false); }
        catch (Exception e)
        {
            log.WriteLine($"dtssh: {e.Message}");
            Log.Debugf("unhandled: {0}", e);
            return 1;
        }
    }

    // Each write lands at the end of the log, after whatever another host wrote meanwhile. A stream
    // opened with FileMode.Append fixes its offset when it opens, so a host that opened the log while
    // the previous one still wrote would overwrite that host's last lines. With only append access,
    // Windows ignores that offset, which it promises only for local files, so a log on a share keeps
    // the stream it had.
    private static FileStream OpenLog(string path)
    {
        if (OperatingSystem.IsWindows() && OnLocalDrive(path))
            return new FileInfo(path).Create(FileMode.Append, FileSystemRights.AppendData | FileSystemRights.Synchronize,
                FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.None, null);
        return new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
    }

    // A UNC path has no drive letter, and DriveInfo refuses it.
    private static bool OnLocalDrive(string path)
    {
        try { return new DriveInfo(Path.GetPathRoot(Path.GetFullPath(path))!).DriveType is DriveType.Fixed or DriveType.Removable; }
        catch (ArgumentException) { return false; }
    }

    // Waits up to LockWait for the previous host to let go of the lock; null if it doesn't, or if
    // the task ends first.
    private static async Task<FileStream?> LockAsync(CancellationToken ended)
    {
        PrivateFiles.EnsureDirectory(Path.GetDirectoryName(LockPath())!);
        var clock = Stopwatch.StartNew();
        var waiting = false;
        while (true)
        {
            try { return PrivateFiles.Lock(LockPath()); }
            catch (IOException) when (clock.Elapsed < LockWait && !ended.IsCancellationRequested)
            {
                if (!waiting) { waiting = true; WaitingForLock?.Invoke(); }
                try { await Task.Delay(250, ended).ConfigureAwait(false); }
                catch (OperationCanceledException) { return null; }
            }
            catch (IOException) { return null; }
        }
    }

    // Waits up to LockWait for any host that holds the lock under stateRoot to let go of it, never
    // creating it; false if one still holds it. The task ending ends the wait too, which the check
    // right after it then reports.
    private static async Task<bool> PreviousHostGoneAsync(string stateRoot, CancellationToken ended)
    {
        var clock = Stopwatch.StartNew();
        var waiting = false;
        while (Holds(stateRoot))
        {
            if (clock.Elapsed >= LockWait) return false;
            if (!waiting) { waiting = true; WaitingForLock?.Invoke(); }
            try { await Task.Delay(250, ended).ConfigureAwait(false); }
            catch (OperationCanceledException) { return true; }
        }
        return true;
    }

    // Whether a host holds the lock under stateRoot, which on Windows only a sharing violation shows.
    // A lock that can't be checked holds nothing, so an odd file there, or a share that fails to open
    // it, can't keep the host from starting.
    private static bool Holds(string stateRoot)
    {
        var path = LockPath(stateRoot);
        try
        {
            PrivateFiles.RejectLink(path);
            try
            {
                using var probe = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                return false;
            }
            // Only opening the lock can show that another process holds it, never a failed lookup.
            catch (IOException e) when (e is not (FileNotFoundException or DirectoryNotFoundException)
                && (!OperatingSystem.IsWindows() || e.HResult == SharingViolation))
            {
                return true;
            }
        }
        catch (Exception e) when (e is DtsshException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    private const int SharingViolation = unchecked((int)0x80070020);

    private static string Owner(Process p) => string.Create(CultureInfo.InvariantCulture,
        $"{p.Id} {p.StartTime.ToUniversalTime().Ticks}");

    // Windows start times are exact; Unix ones are derived from boot time and drift by milliseconds between processes.
    private static bool SameStart(Process p, long ticks)
    {
        var diff = Math.Abs(p.StartTime.ToUniversalTime().Ticks - ticks);
        return OperatingSystem.IsWindows() ? diff == 0 : diff <= TimeSpan.TicksPerSecond;
    }

    // Whether no service host holds the lock. Never creates it.
    internal static bool Stopped(string? stateRoot = null)
    {
        var lockPath = LockPath(stateRoot);
        PrivateFiles.RejectLink(lockPath);
        try
        {
            using var probe = new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            return true;
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return true; }
        catch (IOException) { return false; }
    }

    // Waits for the host to release its lock, then kills the recorded host if it hasn't.
    internal static void ConfirmStopped(TimeSpan timeout, string? stateRoot = null)
    {
        if (WaitStopped(timeout, stateRoot)) return;
        Process? p = null;
        try
        {
            var owner = PrivateFiles.ReadAllText(PidPath(stateRoot)).Trim().Split(' ');
            p = Process.GetProcessById(int.Parse(owner[0], CultureInfo.InvariantCulture));
            if (owner.Length == 2 && SameStart(p, long.Parse(owner[1], CultureInfo.InvariantCulture)))
            {
                Console.Error.WriteLine($"dtssh: service host {p.Id} did not stop; killing it");
                p.Kill(entireProcessTree: true);
                p.WaitForExit(5000);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException
            or FormatException or OverflowException or InvalidOperationException
            or System.ComponentModel.Win32Exception) { }
        finally { p?.Dispose(); }
        if (!WaitStopped(TimeSpan.FromSeconds(5), stateRoot))
            throw new DtsshException($"the service host is still running; it holds {LockPath(stateRoot)}");
    }

    private static bool WaitStopped(TimeSpan timeout, string? stateRoot)
    {
        var clock = Stopwatch.StartNew();
        while (!Stopped(stateRoot))
        {
            if (clock.Elapsed >= timeout) return false;
            Thread.Sleep(200);
        }
        return true;
    }
}

// --- Windows: Task Scheduler ---
internal sealed class SchtasksManager(Func<string, string?>? readTask = null) : IServiceManager
{
    // Live probes use throwaway names; never the real task.
    internal static string TaskName { get; set; } = "\\dtssh-host";

    internal static TimeSpan StopTimeout { get; set; } = TimeSpan.FromSeconds(30);

    public string UnitPath() => TaskName;

    // CreateProcess's limit for a command line, its terminating NUL included.
    private const int MaxCommandLine = 32767;

    public void Install(ServiceConfig cfg)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(ServiceManager.LogPath())!);
        var dir = Path.Combine(Paths.StateRoot(), "tasks");
        PrivateFiles.EnsureDirectory(dir);
        var xmlPath = Path.Combine(dir, Path.GetRandomFileName() + ".xml");
        WriteXml(xmlPath, cfg);
        try
        {
            var registered = false;
            void Register()
            {
                Svc.Run("schtasks", "/Create", "/TN", TaskName, "/XML", xmlPath, "/F");
                registered = true;
            }
            // An older task's host ends only once its replacement is registered, so an install that
            // can't register the new task leaves the old task and its host as they were.
            if (ReadTask() is { } existing)
                EndLegacy(existing, Register);
            if (!registered) Register();
            Svc.Run("schtasks", "/Run", "/TN", TaskName);
        }
        finally
        {
            try { File.Delete(xmlPath); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            { Console.Error.WriteLine($"dtssh: could not remove {xmlPath}: {e.Message}"); }
        }
    }

    internal static void WriteXml(string path, ServiceConfig cfg)
    {
        var xml = Render(cfg);
        var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            using (file)
            using (var writer = new StreamWriter(file, Encoding.Unicode))
                writer.Write(xml);
        }
        catch
        {
            File.Delete(path);
            throw;
        }
    }

    private static string Render(ServiceConfig cfg)
    {
        // Task Scheduler expands %VAR% in arguments.
        if (cfg.Exe.IndexOfAny(['%', '"']) >= 0)
            throw new DtsshException($"cannot install the service from a path containing % or \": {cfg.Exe}");
        var data = ServiceTask.Encode(
            cfg.Env.Where(e => e != ServiceManager.SupervisedEnv).Append(ServiceManager.SupervisedEnv),
            cfg.HostArgs, ServiceManager.LogPath());
        _ = ServiceTask.Decode(data);
        var conhost = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32",
            "conhost.exe");
        var arguments = $"--headless \"{cfg.Exe}\" {ServiceTask.Verb} {data}";
        // Task Scheduler registers any length, then starts the quoted conhost path, a space and the
        // arguments, which CreateProcess refuses at 32,767 characters with its NUL: no launch would work.
        var length = conhost.Length + 3 + arguments.Length;
        if (length >= MaxCommandLine)
        {
            var path = cfg.Env.Select(Svc.SplitEnv).LastOrDefault(e => e.key.Equals("PATH", StringComparison.OrdinalIgnoreCase)).value;
            throw new DtsshException($"the service's command line would be {length} characters, over Windows' limit of {MaxCommandLine - 1}; " +
                $"it carries this shell's PATH ({path?.Length ?? 0} characters), so shorten PATH and run this again");
        }

        var b = new StringBuilder();
        b.Append("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n");
        b.Append("<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n");
        b.Append("  <RegistrationInfo>\n");
        b.Append("    <Description>dtssh — seamless SSH over Microsoft Dev Tunnels host</Description>\n");
        b.Append("  </RegistrationInfo>\n");
        b.Append("  <Triggers>\n");
        // Without a UserId this trigger fires at any user's logon, and Task Scheduler lets only
        // administrators register that ([MS-TSCH] SchRpcRegisterTask), so name the installing user.
        b.Append($"    <LogonTrigger>\n      <Enabled>true</Enabled>\n      <UserId>{Svc.XmlEsc(LogonUser())}</UserId>\n    </LogonTrigger>\n");
        b.Append("  </Triggers>\n");
        b.Append("  <Principals>\n");
        b.Append("    <Principal id=\"Author\">\n");
        b.Append("      <LogonType>InteractiveToken</LogonType>\n");
        b.Append("      <RunLevel>LeastPrivilege</RunLevel>\n");
        b.Append("    </Principal>\n");
        b.Append("  </Principals>\n");
        b.Append("  <Settings>\n");
        b.Append("    <MultipleInstancesPolicy>StopExisting</MultipleInstancesPolicy>\n");
        b.Append("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n");
        b.Append("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n");
        b.Append("    <AllowHardTerminate>true</AllowHardTerminate>\n");
        b.Append("    <StartWhenAvailable>true</StartWhenAvailable>\n");
        b.Append("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n");
        b.Append("    <Enabled>true</Enabled>\n");
        b.Append("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n");
        // Retries only an action that fails to start; ServiceTask restarts a host that exits.
        b.Append("    <RestartOnFailure>\n");
        b.Append("      <Interval>PT1M</Interval>\n");
        b.Append("      <Count>999</Count>\n");
        b.Append("    </RestartOnFailure>\n");
        b.Append("  </Settings>\n");
        b.Append("  <Actions Context=\"Author\">\n");
        b.Append("    <Exec>\n");
        b.Append($"      <Command>{Svc.XmlEsc(conhost)}</Command>\n");
        b.Append($"      <Arguments>{Svc.XmlEsc(arguments)}</Arguments>\n");
        b.Append("    </Exec>\n");
        b.Append("  </Actions>\n");
        b.Append("</Task>\n");
        return b.ToString();
    }

    // The installing user's SID; Task Scheduler reads it back as the account name.
    private static string LogonUser()
    {
        // Only the offline tests render the task on other platforms.
        if (!OperatingSystem.IsWindows()) return Environment.UserName;
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        return identity.User?.Value ?? throw new DtsshException("could not determine the current Windows user");
    }

    public void Uninstall()
    {
        // Stopping the host can end this process when it runs over the host's SSH; disable autostart first.
        var xml = Definition();
        var arguments = Arguments(xml);
        Svc.Run("schtasks", "/Change", "/TN", TaskName, "/DISABLE");
        EndLegacy(xml);
        Svc.TryRun("schtasks", "/End", "/TN", TaskName);
        ServiceTask.ConfirmStopped(StopTimeout, StateRoot(arguments));
        Svc.Run("schtasks", "/Delete", "/TN", TaskName, "/F");
    }

    private string? ReadTask() => (readTask ?? RegisteredTask.ReadXml)(TaskName);

    private string Definition()
    {
        var xml = ReadTask() ?? throw new DtsshException("Windows task not found; run `dtssh service install`");
        if (LegacyShape(xml) is not null)
            Console.Error.WriteLine("dtssh: this Windows task uses an old launcher; reinstall it with `dtssh service install`");
        return xml;
    }

    private static string Arguments(string xml)
    {
        var m = Regex.Match(xml, "<Arguments>(.*?)</Arguments>", RegexOptions.Singleline);
        var args = System.Net.WebUtility.HtmlDecode(m.Groups[1].Value).Trim();
        if (!m.Success || args.Length == 0 || args.Contains('\uFFFD'))
            throw new DtsshException("cannot read the Windows task arguments safely; disable the task, then sign out or restart Windows before removing it");
        return args;
    }

    // Older tasks ran `dtssh host ... >> log` under cmd.exe: v0.1.0-v0.2.1 as the task's command,
    // v0.2.2-v0.3.0 inside `conhost --headless cmd.exe /d /s /c "..."`.
    private const string LegacyPrefix = "--headless cmd.exe ";

    private static (string? Conhost, string Cmd)? LegacyShape(string xml)
    {
        var arguments = Arguments(xml);
        var command = Regex.Match(xml, "<Command>(.*?)</Command>", RegexOptions.Singleline) is { Success: true } m
            ? System.Net.WebUtility.HtmlDecode(m.Groups[1].Value).Trim().Trim('"') : "";
        if (Path.GetFileName(command).Equals("cmd.exe", StringComparison.OrdinalIgnoreCase)) return (null, arguments);
        return arguments.StartsWith(LegacyPrefix, StringComparison.OrdinalIgnoreCase)
            ? (arguments, arguments[LegacyPrefix.Length..]) : null;
    }

    private static readonly Regex SystemSshd = new(@"(?<![^\s""])--system-sshd(?![\w-])");

    private static void EndLegacy(string xml, Action? beforeInstallStop = null)
    {
        if (LegacyShape(xml) is not { } shape) return;
        // With --system-sshd, sessions come from Windows OpenSSH rather than the host's tree,
        // but still end with its tunnel, before the new task starts.
        if (beforeInstallStop is not null && SystemSshd.IsMatch(shape.Cmd) && LegacyTask.InSshSession())
            throw new DtsshException(LegacyTask.FromSsh);
        // An install registers the new task before it ends the old host, so if any of that host
        // outlives the kill, the old task a retry would need to find it is already gone.
        LegacyTask.End(shape.Conhost, shape.Cmd, beforeInstallStop, beforeInstallStop is null ? LegacyTask.RunAgain
            : "restart Windows, or sign out of the session it runs in, to end it, since the new task is already registered and set to start at sign-in");
    }

    // Where the task's host keeps its lock; the caller's DTSSH_HOME may differ.
    private static string? StateRoot(string arguments)
    {
        var at = arguments.LastIndexOf(ServiceTask.Verb + " ", StringComparison.Ordinal);
        if (at < 0) return null;
        try { return ServiceTask.StateRoot(ServiceTask.Decode(arguments[(at + ServiceTask.Verb.Length + 1)..].Trim())); }
        catch (DtsshException) { return null; }
    }

    public void Start()
    {
        Definition();
        Svc.Run("schtasks", "/Change", "/TN", TaskName, "/ENABLE");
        Svc.Run("schtasks", "/Run", "/TN", TaskName);
    }

    public void Restart()
    {
        // Task Scheduler owns both steps even if stopping the host disconnects the caller.
        if (!Definition().Contains(">StopExisting<", StringComparison.OrdinalIgnoreCase))
            throw new DtsshException("reinstall with `dtssh service install` before restarting this Windows task");
        Svc.Run("schtasks", "/Change", "/TN", TaskName, "/ENABLE");
        Svc.Run("schtasks", "/Run", "/TN", TaskName);
    }

    // /End ends only the launcher; find an older task's tree first, while its root still runs.
    // The current host notices its launcher exit and stops, which ConfirmStopped verifies.
    public void Stop()
    {
        var xml = Definition();
        var arguments = Arguments(xml);
        EndLegacy(xml);
        Svc.Run("schtasks", "/End", "/TN", TaskName);
        ServiceTask.ConfirmStopped(StopTimeout, StateRoot(arguments));
    }
    public void Status()
    {
        Definition();
        Svc.Run("schtasks", "/Query", "/TN", TaskName, "/V", "/FO", "LIST");
    }
    public void Logs() => Svc.TailFile(ServiceManager.LogPath());

}
