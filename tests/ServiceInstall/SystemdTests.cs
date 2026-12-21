using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Service;

// systemd user unit lifecycle against a fake systemctl, so these run on any OS.
internal static class SystemdTests
{
    private const string Exe = "/usr/local/bin/dtssh";
    private const string Restarting = "dtssh: restarting the running host";
    private const string Stopping = "dtssh: stopping the running host";
    private const string RuntimeDir = "XDG_RUNTIME_DIR";
    private const string SessionBus = "DBUS_SESSION_BUS_ADDRESS";

    public static IEnumerable<(string Name, Action Run)> All(string root) =>
    [
        ("systemd-install-starts", Systemd(root, (f, m, err) =>
        {
            m.Install(Config("auto"));
            Ensure(f.Running == ExecStart("auto") && f.Enabled && f.Launches == 1, $"install did not start one host: {f}");
            Ensure(!err.ToString().Contains(Restarting, StringComparison.Ordinal), "install announced a restart with no host running");
        })),
        ("systemd-reinstall-applies-new-args", Systemd(root, (f, m, _) =>
        {
            m.Install(Config("auto"));
            m.Install(Config("manual"));
            Ensure(f.Running == ExecStart("manual"), $"the running host kept its old arguments: {f}");
            Ensure(f.Launches == 2, $"expected one restart: {f}");
        })),
        ("systemd-reinstall-announces-restart-first", Systemd(root, (f, m, err) =>
        {
            m.Install(Config("auto"));
            var printed = new List<string>();
            f.BeforeRestart = () => printed.Add(err.ToString());
            m.Install(Config("manual"));
            Ensure(printed is [var before] && before.Contains(Restarting, StringComparison.Ordinal),
                "reinstall didn't say it was restarting the host before it did");
        })),
        ("systemd-reinstall-over-own-ssh", Systemd(root, (f, m, err) =>
        {
            m.Install(Config("auto"));
            f.CallerInService = true;
            Throws<IOException>(() => m.Install(Config("manual")), "SSH session");
            Ensure(f.Running == ExecStart("manual") && f.Enabled && f.Launches == 2, $"the old host still runs: {f}");
            Ensure(f.Calls[^1] == "systemctl --user restart " + FakeSystemd.Unit, $"restart wasn't the last step: {string.Join("; ", f.Calls)}");
            Ensure(err.ToString().Contains(Restarting, StringComparison.Ordinal), "the caller wasn't told before its session ended");
        })),
        ("systemd-unreachable-manager-keeps-unit", Systemd(root, (f, m, _) =>
        {
            m.Install(Config("auto"));
            var before = File.ReadAllText(m.UnitPath());
            f.BusMissing = true;
            Throws<DtsshException>(() => m.Install(Config("manual")), "daemon-reload");
            Ensure(File.ReadAllText(m.UnitPath()) == before, "a failed install left its unit for the next reload or boot");
            Ensure(f.Running == ExecStart("auto") && f.Launches == 1, $"a failed install changed the host: {f}");
        })),
        ("systemd-unreachable-manager-writes-nothing", Systemd(root, (f, m, _) =>
        {
            f.BusMissing = true;
            Throws<DtsshException>(() => m.Install(Config("auto")), "daemon-reload");
            Ensure(!Directory.Exists(Path.GetDirectoryName(m.UnitPath())), "a failed first install left a unit folder or file behind");
        })),
        ("systemd-uninstall-removes-unit", Systemd(root, (f, m, err) =>
        {
            m.Install(Config("auto"));
            m.Uninstall();
            Ensure(!File.Exists(m.UnitPath()) && !f.Enabled && f.Loaded is null, $"uninstall left the unit installed: {f}");
            Ensure(f.Running is null, $"uninstall left the host running: {f}");
            Ensure(err.ToString().Contains(Stopping, StringComparison.Ordinal), "uninstall didn't say it was stopping the host");
        })),
        ("systemd-uninstall-over-own-ssh", Systemd(root, (f, m, _) =>
        {
            m.Install(Config("auto"));
            f.CallerInService = true;
            // Stopping the host ends the caller, so whatever uninstall hadn't done or printed by then is lost.
            try { m.Uninstall(); }
            catch (Exception e) when (e is IOException or InvalidOperationException) { }
            Ensure(f.Running is null, $"uninstall left the host running: {f}");
            Ensure(f.AtCallerEnd is { UnitFile: false, Enabled: false, Loaded: null },
                "the caller ended before the unit was gone, so the host could start at the next login or boot: " +
                $"unit file {f.AtCallerEnd?.UnitFile}, enabled {f.AtCallerEnd?.Enabled}, loaded {f.AtCallerEnd?.Loaded ?? "nothing"}");
            Ensure(f.AtCallerEnd?.Calls == f.Calls.Count && f.Calls[^1] == "systemctl --user stop " + FakeSystemd.Unit,
                $"stop wasn't the last step: {string.Join("; ", f.Calls)}");
            Ensure(f.AtCallerEnd?.Printed.Contains(Stopping, StringComparison.Ordinal) == true,
                "the caller wasn't told before its session ended");
        })),
        ("systemd-uninstall-when-gone", Systemd(root, (f, m, err) =>
        {
            m.Uninstall();
            m.Install(Config("auto"));
            m.Stop();
            m.Uninstall();
            m.Uninstall();
            Ensure(!File.Exists(m.UnitPath()) && !f.Enabled && f.Running is null, $"uninstall left the unit installed: {f}");
            Ensure(err.ToString().Length == 0, $"uninstall printed something with no host running: {err}");
        })),
        ("systemd-uninstall-unreachable-manager-keeps-unit", Systemd(root, (f, m, err) =>
        {
            m.Install(Config("auto"));
            f.BusMissing = true;
            Throws<DtsshException>(m.Uninstall, "daemon-reload");
            Ensure(File.Exists(m.UnitPath()) && f.Enabled && f.Running == ExecStart("auto"), $"a failed uninstall changed the service: {f}");
            Ensure(err.ToString().Contains("No medium found", StringComparison.Ordinal), "systemctl's own error was hidden");
        })),
        ("systemd-uninstall-reports-a-host-it-could-not-stop", Systemd(root, (f, m, err) =>
        {
            m.Install(Config("auto"));
            // The manager stops answering once it has unloaded the unit, before the host is stopped.
            f.LoseBusOnUnload = true;
            Throws<DtsshException>(m.Uninstall, "stop");
            Ensure(f.Running is not null && !File.Exists(m.UnitPath()) && !f.Enabled, $"a failed stop left an unexpected state: {f}");
            Ensure(err.ToString().Contains("No medium found", StringComparison.Ordinal), "systemctl's own error was hidden");
            // Once the manager answers again, another uninstall stops the host the first one left running.
            f.LoseBusOnUnload = f.BusMissing = false;
            m.Uninstall();
            Ensure(f.Running is null, $"uninstalling again left the host running: {f}");
        })),
        ("systemd-uninstall-keeps-unit-when-disable-fails", Systemd(root, (f, m, err) =>
        {
            m.Install(Config("auto"));
            f.DisableFails = true;
            Throws<DtsshException>(m.Uninstall, "disable");
            Ensure(File.Exists(m.UnitPath()) && f.Enabled && f.Running == ExecStart("auto"),
                $"a failed disable deleted the unit file, whose link no later disable can remove: {f}");
            Ensure(err.ToString().Contains("Permission denied", StringComparison.Ordinal), "systemctl's own error was hidden");
        })),
        ("systemd-needs-systemctl", () =>
        {
            var m = new SystemdManager(Path.Combine(root, "home-" + Guid.NewGuid().ToString("N")), _ => null, () => null);
            Throws<DtsshException>(() => m.Install(Config("auto")), "systemctl not found");
            Ensure(!File.Exists(m.UnitPath()), "install wrote a unit without systemctl");
        }),
        ("systemd-finds-user-manager", Systemd(root, (f, m, _) =>
        {
            // A dtssh SSH session has no XDG_RUNTIME_DIR; every systemctl call needs it.
            f.BusMissing = true;
            f.RuntimeDir = "/run/user/1000";
            var ops = new (string Name, Action Run)[]
            {
                ("install", () => m.Install(Config("auto"))), ("status", m.Status), ("restart", m.Restart),
                ("stop", m.Stop), ("start", m.Start), ("uninstall", m.Uninstall),
            };
            foreach (var (name, op) in ops)
            {
                Environment.SetEnvironmentVariable(RuntimeDir, null);
                var seen = f.RuntimeDirs.Count;
                op();
                Ensure(f.RuntimeDirs.Count > seen && f.RuntimeDirs.Skip(seen).All(d => d == "/run/user/1000"),
                    $"{name} ran systemctl without the user's runtime directory: {string.Join(", ", f.RuntimeDirs.Skip(seen))}");
            }
        })),
        ("systemd-keeps-runtime-dir", Systemd(root, (f, m, _) =>
        {
            Environment.SetEnvironmentVariable(RuntimeDir, "/run/user/custom");
            f.RuntimeDir = "/run/user/1000";
            m.Install(Config("auto"));
            Ensure(f.RuntimeDirs.Count > 0 && f.RuntimeDirs.All(d => d == "/run/user/custom"),
                $"replaced the caller's XDG_RUNTIME_DIR: {string.Join(", ", f.RuntimeDirs)}");
        })),
        ("systemd-keeps-session-bus", Systemd(root, (f, m, _) =>
        {
            // systemctl reaches the manager through DBUS_SESSION_BUS_ADDRESS alone.
            Environment.SetEnvironmentVariable(SessionBus, "unix:path=/run/user/1000/bus");
            f.BusMissing = true;
            f.RuntimeDir = "/run/user/1000";
            m.Install(Config("auto"));
            Ensure(f.RuntimeDirs.Count > 0 && f.RuntimeDirs.All(d => d is null),
                $"set XDG_RUNTIME_DIR beside the caller's session bus: {string.Join(", ", f.RuntimeDirs)}");
        })),
        ("systemd-without-runtime-dir", Systemd(root, (f, m, err) =>
        {
            f.BusMissing = true;
            Throws<DtsshException>(() => m.Install(Config("auto")), "daemon-reload");
            Ensure(err.ToString().Contains("No medium found", StringComparison.Ordinal), "systemctl's own error was hidden");
            Ensure(Environment.GetEnvironmentVariable(RuntimeDir) is null, "set XDG_RUNTIME_DIR with no runtime directory");
        })),
        ("systemd-user-runtime-dir", () =>
        {
            if (OperatingSystem.IsWindows()) { Console.WriteLine("  (skipped: needs Unix file owners)"); return; }
            var runtime = Path.Combine(root, "run-user-" + Guid.NewGuid().ToString("N"));
            var uid = Paths.CurrentUserId();
            var dir = Path.Combine(runtime, uid.ToString());
            Ensure(SystemdManager.UserRuntimeDir(runtime, uid) is null, "found a runtime directory that doesn't exist");
            Directory.CreateDirectory(dir);
            Ensure(SystemdManager.UserRuntimeDir(runtime, uid) == dir, "missed the user's own runtime directory");
            // Named for another user but owned by this one, so it isn't that user's.
            Directory.CreateDirectory(Path.Combine(runtime, (uid + 1).ToString()));
            Ensure(SystemdManager.UserRuntimeDir(runtime, uid + 1) is null, "trusted a runtime directory its user doesn't own");
            var target = Directory.CreateDirectory(Path.Combine(runtime, "target")).FullName;
            Directory.Delete(dir);
            Directory.CreateSymbolicLink(dir, target);
            Ensure(SystemdManager.UserRuntimeDir(runtime, uid) is null, "trusted a link in place of the runtime directory");
            File.Delete(dir);
            File.WriteAllText(dir, "");
            Ensure(SystemdManager.UserRuntimeDir(runtime, uid) is null, "trusted a file in place of the runtime directory");
        }),
    ];

    private static ServiceConfig Config(string approval) =>
        new(Exe, ["--persist", "--approval", approval, "--port", "2222", "--alias", "dt-test"], ["DTSSH_SERVICE=1"]);

    private static string ExecStart(string approval) =>
        $"{Exe} host --persist --approval {approval} --port 2222 --alias dt-test";

    private static Action Systemd(string root, Action<FakeSystemd, SystemdManager, StringWriter> body) => () =>
    {
        FakeSystemd? f = null;
        var m = new SystemdManager(Path.Combine(root, "home-" + Guid.NewGuid().ToString("N")), _ => "/usr/bin/systemctl", () => f!.RuntimeDir);
        f = new FakeSystemd(m.UnitPath());
        var saved = Svc.Exec;
        var savedError = Console.Error;
        var savedRuntimeDir = Environment.GetEnvironmentVariable(RuntimeDir);
        var savedSessionBus = Environment.GetEnvironmentVariable(SessionBus);
        using var errors = new StringWriter();
        f.Errors = errors;
        Environment.SetEnvironmentVariable(RuntimeDir, null);
        Environment.SetEnvironmentVariable(SessionBus, null);
        Svc.Exec = f.Exec;
        Console.SetError(errors);
        try { body(f, m, errors); }
        finally
        {
            Svc.Exec = saved;
            Console.SetError(savedError);
            Environment.SetEnvironmentVariable(RuntimeDir, savedRuntimeDir);
            Environment.SetEnvironmentVariable(SessionBus, savedSessionBus);
        }
    };

    private static void Throws<T>(Action run, string message) where T : Exception
    {
        try { run(); }
        catch (T e) when (e.Message.Contains(message, StringComparison.Ordinal)) { return; }
        throw new InvalidOperationException($"expected {typeof(T).Name} mentioning \"{message}\"");
    }

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}

// A user manager: daemon-reload reads the unit file, start runs the ExecStart it read, and
// stopping the unit ends everything in its cgroup, including a caller in one of its SSH sessions.
internal sealed class FakeSystemd(string unitPath)
{
    public const string Unit = "dtssh-host.service";

    public string? Loaded { get; private set; }
    public string? Running { get; private set; }
    public bool Enabled { get; private set; }
    public int Launches { get; private set; }
    // Neither XDG_RUNTIME_DIR nor DBUS_SESSION_BUS_ADDRESS, so systemctl can't reach the manager.
    public bool BusMissing { get; set; }
    // The manager stops answering once a reload finds the unit file gone.
    public bool LoseBusOnUnload { get; set; }
    // disable fails even though the unit file is there.
    public bool DisableFails { get; set; }
    public string? RuntimeDir { get; set; }
    // The caller's SSH session runs through the host, so stopping the host ends the caller.
    public bool CallerInService { get; set; }
    public Action? BeforeRestart { get; set; }
    public List<string> Calls { get; } = [];
    public List<string?> RuntimeDirs { get; } = [];
    // The caller's stderr, so AtCallerEnd can say what it had printed.
    public StringWriter? Errors { get; set; }
    // What the caller had done, printed and run by the time stopping the host ended it.
    public (bool UnitFile, bool Enabled, string? Loaded, string Printed, int Calls)? AtCallerEnd { get; private set; }
    private bool _dead;

    public ProcResult Exec(string name, string[] args)
    {
        // Recorded even once the caller has ended, so a test sees any call that came too late.
        Calls.Add(name + " " + string.Join(' ', args));
        if (_dead) throw new InvalidOperationException($"{name} ran after its caller was ended");
        if (name == "loginctl" && args is ["enable-linger"]) return Ok;
        if (name != "systemctl" || args is not ["--user", .. var command]) return Fail(127, $"unexpected command {name}");
        var runtimeDir = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR");
        RuntimeDirs.Add(runtimeDir);
        if (BusMissing && string.IsNullOrEmpty(runtimeDir) && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS")))
            return Fail(1, "Failed to connect to bus: No medium found");
        switch (command)
        {
            case ["daemon-reload"]:
                Loaded = File.Exists(unitPath)
                    ? File.ReadAllLines(unitPath).FirstOrDefault(l => l.StartsWith("ExecStart=", StringComparison.Ordinal))?["ExecStart=".Length..]
                    : null;
                if (LoseBusOnUnload && Loaded is null) BusMissing = true;
                return Ok;
            case ["enable", Unit]:
                if (Loaded is null) return Fail(1, $"Unit file {Unit} does not exist.");
                Enabled = true;
                return Ok;
            case ["enable", "--now", Unit]:
                if (Loaded is null) return Fail(1, $"Unit file {Unit} does not exist.");
                Enabled = true;
                // Starting an active unit does nothing, so the host keeps its old arguments.
                if (Running is null) Launch();
                return Ok;
            case ["disable", Unit]:
                // An existing link stays when the file is gone (systemd 255).
                if (!File.Exists(unitPath)) return Fail(1, $"Failed to disable unit: Unit file {Unit} does not exist.");
                if (DisableFails) return Fail(1, "Failed to disable unit: Permission denied");
                Enabled = false;
                return Ok;
            case ["disable", "--now", Unit]:
                Enabled = false;
                Stop();
                return Ok;
            case ["is-active", "--quiet", Unit]:
                // 4 for a unit systemd doesn't have; 3 for one it has that isn't running.
                return Running is not null ? Ok : Loaded is null ? Fail(4, "") : Fail(3, "");
            case ["start", Unit]:
                if (Loaded is null) return Fail(5, $"Unit {Unit} not found.");
                if (Running is null) Launch();
                return Ok;
            case ["restart", Unit]:
                if (Loaded is null) return Fail(5, $"Unit {Unit} not found.");
                BeforeRestart?.Invoke();
                // systemd runs the job itself: the new host starts even if the stop ended the caller.
                Running = null;
                Launch();
                if (CallerInService) EndCaller();
                return Ok;
            case ["stop", Unit]:
                // A running unit stays loaded after its file is gone; one that isn't loaded can't be stopped.
                if (Loaded is null && Running is null) return Fail(5, $"Failed to stop {Unit}: Unit {Unit} not loaded.");
                Stop();
                return Ok;
            case ["--no-pager", "status", Unit]:
                return Loaded is null ? Fail(4, $"Unit {Unit} could not be found.") : Ok;
            default:
                return Fail(64, "unexpected systemctl " + string.Join(' ', command));
        }
    }

    public override string ToString() => $"running={Running ?? "nothing"}, enabled={Enabled}, launches={Launches}";

    private void Launch()
    {
        Running = Loaded;
        Launches++;
    }

    private void Stop()
    {
        if (Running is null) return;
        Running = null;
        if (CallerInService) EndCaller();
    }

    private void EndCaller()
    {
        AtCallerEnd = (File.Exists(unitPath), Enabled, Loaded, Errors?.ToString() ?? "", Calls.Count);
        _dead = true;
        throw new IOException("SSH session ended with the host");
    }

    private static ProcResult Ok => new(0, "", "");
    private static ProcResult Fail(int code, string error) => new(code, "", error.Length > 0 ? error + "\n" : "");
}
