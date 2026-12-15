using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Service;

// LaunchAgent lifecycle against a fake launchctl, so these run on any OS.
internal static class LaunchdTests
{
    public static IEnumerable<(string Name, Action Run)> All(string root) =>
    [
        ("launchd-stop-unloads", Launchd(root, (f, m) =>
        {
            f.Load();
            m.Stop();
            Ensure(!f.Loaded && !f.Running, "stop left the agent loaded, so launchd relaunches the host");
            Ensure(f.Launches == 1, $"host relaunched after stop ({f.Launches} launches)");
        })),
        ("launchd-stop-when-stopped", Launchd(root, (f, m) =>
        {
            m.Stop();
            Equal(["print " + FakeLaunchd.Target], f.Calls);
        })),
        ("launchd-stop-failure-reported", Launchd(root, (f, m) =>
        {
            f.Load();
            f.FailBootout = true;
            Throws(m.Stop, "bootout");
            Ensure(f.Loaded, "fake changed state on a failed bootout");
        })),
        ("launchd-unknown-state-is-an-error", Launchd(root, (f, m) =>
        {
            Installed(m);
            f.Load();
            foreach (var broken in new Action[] { () => f.PrintFailure = 1, () => f.Unavailable = true })
            {
                f.PrintFailure = null;
                f.Unavailable = false;
                broken();
                foreach (var op in new Action[] { m.Stop, m.Start, m.Status, m.Uninstall })
                    Throws(op, "could not tell whether");
            }
            Ensure(f.Loaded && f.Running && f.Launches == 1 && File.Exists(m.UnitPath()), "acted on an unknown state");
            Ensure(f.Calls.All(c => c.StartsWith("print", StringComparison.Ordinal)), $"ran more than print: {string.Join("; ", f.Calls)}");
        })),
        ("launchd-start-after-stop", Launchd(root, (f, m) =>
        {
            Installed(m);
            m.Start();
            Ensure(f.Loaded && f.Running, "start did not load the stopped agent");
            Ensure(f.Launches == 1, $"start launched the host {f.Launches} times");
        })),
        ("launchd-start-reenables", Launchd(root, (f, m) =>
        {
            Installed(m);
            f.Disabled = true;
            m.Start();
            Ensure(f.Loaded && f.Running && !f.Disabled, "start did not load a disabled agent");
        })),
        ("launchd-start-when-running", Launchd(root, (f, m) =>
        {
            Installed(m);
            f.Load();
            m.Start();
            Ensure(f.Loaded && f.Running && f.Launches == 2, "start no longer restarts a running agent");
            Ensure(!f.Calls.Any(c => c.StartsWith("bootstrap", StringComparison.Ordinal)), "start bootstrapped a loaded agent");
        })),
        ("launchd-start-not-installed", Launchd(root, (f, m) =>
        {
            Throws(m.Start, "dtssh service install");
            Ensure(!f.Loaded && f.Calls.All(c => c.StartsWith("print", StringComparison.Ordinal)),
                $"start ran launchctl without a plist: {string.Join("; ", f.Calls)}");
        })),
        ("launchd-restart", Launchd(root, (f, m) =>
        {
            Installed(m);
            f.Load();
            f.DisconnectOnBootout = true;
            m.Restart();
            Equal(["print " + FakeLaunchd.Target, "kickstart -k " + FakeLaunchd.Target], f.Calls);
            Ensure(f.Loaded && f.Running && f.Launches == 2, "restart did not leave one fresh host running");
        })),
        ("launchd-restart-teardown-race", Launchd(root, (f, m) =>
        {
            Installed(m);
            f.Load();
            // launchd is still tearing the booted-out agent down for the first bootstrap.
            f.FailBootstraps = 2;
            m.Stop();
            m.Restart();
            Ensure(f.Loaded && f.Running && f.Launches == 2, "restart gave up while launchd finished the bootout");
            Ensure(f.Calls.Count(c => c.StartsWith("bootstrap", StringComparison.Ordinal)) == 3,
                $"expected 3 bootstrap attempts: {string.Join("; ", f.Calls)}");
        })),
        ("launchd-start-bootstrap-fails", Launchd(root, (f, m) =>
        {
            Installed(m);
            f.FailBootstraps = int.MaxValue;
            Throws(m.Start, "launchctl bootstrap");
            Ensure(!f.Loaded, "fake loaded the agent on a failed bootstrap");
            Ensure(f.Calls.Count(c => c.StartsWith("bootstrap", StringComparison.Ordinal)) == LaunchdManager.BootstrapAttempts,
                $"bootstrap retried an unexpected number of times: {string.Join("; ", f.Calls)}");
        })),
        ("launchd-status", Launchd(root, (f, m) =>
        {
            Throws(m.Status, "not installed");
            Installed(m);
            Throws(m.Status, "service is stopped");
            f.Load();
            m.Status();
        })),
        ("launchd-uninstall-stopped", Launchd(root, (f, m) =>
        {
            Installed(m);
            m.Uninstall();
            Ensure(!File.Exists(m.UnitPath()), "plist left behind");
            Ensure(!f.Disabled, "uninstall disabled the label, which blocks a later install");
        })),
        ("launchd-uninstall-without-gui", Launchd(root, (f, m) =>
        {
            Installed(m);
            f.GuiDomain = false;
            m.Uninstall();
            Ensure(!File.Exists(m.UnitPath()), "agent plist survived uninstall without a GUI domain");
        })),
        ("launchd-112-with-gui-domain-retains-plist", Launchd(root, (f, m) =>
        {
            Installed(m);
            f.Load();
            f.PrintFailure = 112;
            Throws(m.Uninstall, "exit 112");
            Ensure(f.Loaded && File.Exists(m.UnitPath()), "uninstall removed a possibly loaded agent's plist");
        })),
        ("launchd-uninstall-failure-retains-plist", Launchd(root, (f, m) =>
        {
            Installed(m);
            f.Load();
            f.FailBootout = f.FailUnload = true;
            Throws(m.Uninstall, "unload");
            Ensure(f.Loaded && File.Exists(m.UnitPath()), "failed uninstall removed the live service's plist");
            f.FailUnload = false;
            m.Uninstall();
            Ensure(!f.Loaded && !File.Exists(m.UnitPath()), "successful fallback failed to uninstall");
        })),
        ("launchd-uninstall-over-own-ssh-disables-first", Launchd(root, (f, m) =>
        {
            Installed(m);
            f.Load();
            f.DisconnectOnBootout = true;
            try { m.Uninstall(); }
            catch (InvalidOperationException) { }
            Ensure(!f.Loaded && f.Disabled, "an interrupted uninstall left the agent to load at next login");
            f.DisconnectOnBootout = f.Dead = false;
            m.Install(new ServiceConfig("/usr/local/bin/dtssh", ["--persist"], ["DTSSH_SERVICE=1"]));
            Ensure(f.Loaded && f.Running && !f.Disabled, "reinstall after an interrupted uninstall did not start the agent");
        })),
        ("launchd-lifecycle", Launchd(root, (f, m) =>
        {
            m.Install(new ServiceConfig("/usr/local/bin/dtssh", ["--persist", "--port", "2222"], ["DTSSH_SERVICE=1"]));
            Ensure(File.Exists(m.UnitPath()) && f.Loaded && f.Running, "install did not start the agent");
            m.Stop();
            Ensure(!f.Loaded && !f.Running, "stop after install did not stay stopped");
            m.Start();
            Ensure(f.Loaded && f.Running, "start after stop did not run the host");
            m.Uninstall();
            Ensure(!f.Loaded && !File.Exists(m.UnitPath()) && !f.Disabled, "uninstall did not remove the agent cleanly");
        })),
    ];

    private static Action Launchd(string root, Action<FakeLaunchd, LaunchdManager> body) => () =>
    {
        var m = new LaunchdManager(501, Path.Combine(root, "home-" + Guid.NewGuid().ToString("N")));
        var f = new FakeLaunchd(m.UnitPath());
        var saved = Svc.Exec;
        var savedBackoff = LaunchdManager.BootstrapBackoff;
        Svc.Exec = f.Exec;
        LaunchdManager.BootstrapBackoff = _ => { };
        try { body(f, m); }
        finally { Svc.Exec = saved; LaunchdManager.BootstrapBackoff = savedBackoff; }
    };

    private static void Installed(LaunchdManager m)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(m.UnitPath())!);
        File.WriteAllText(m.UnitPath(), "<plist/>");
    }

    private static void Throws(Action run, string message)
    {
        try { run(); }
        catch (DtsshException e) when (e.Message.Contains(message, StringComparison.Ordinal)) { return; }
        throw new InvalidOperationException($"expected an error mentioning \"{message}\"");
    }

    private static void Equal(IEnumerable<string> expected, IEnumerable<string> actual) =>
        Ensure(expected.SequenceEqual(actual, StringComparer.Ordinal),
            $"Expected [{string.Join(", ", expected)}], got [{string.Join(", ", actual)}]");

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}

// RunAtLoad starts the host on bootstrap; KeepAlive restarts it whenever it exits while loaded.
internal sealed class FakeLaunchd(string plist)
{
    public const string Domain = "gui/501";
    public const string Target = Domain + "/com.bmiddha.dtssh-host";

    public bool Loaded { get; private set; }
    public bool Running { get; private set; }
    public bool Disabled { get; set; }
    public bool FailBootout { get; set; }
    public bool DisconnectOnBootout { get; set; }
    // The caller ran over the agent's SSH and was ended with it.
    public bool Dead { get; set; }
    public bool FailUnload { get; set; }
    public int FailBootstraps { get; set; }
    public int? PrintFailure { get; set; }
    public bool GuiDomain { get; set; } = true;
    public bool Unavailable { get; set; }
    public int Launches { get; private set; }
    public List<string> Calls { get; } = [];

    public void Load() { Loaded = true; Launch(); }

    public ProcResult Exec(string name, string[] args)
    {
        if (name != "launchctl") return Fail(127, $"unexpected command {name}");
        if (Dead) throw new InvalidOperationException("launchctl ran after its caller was ended");
        Calls.Add(string.Join(' ', args));
        if (Unavailable) throw new InvalidOperationException("launchctl could not be started");
        switch (args)
        {
            case ["print", Domain]:
                return GuiDomain ? Ok : Fail(112, "Could not find domain");
            case ["print", Target]:
                if (!GuiDomain) return Fail(112, "Could not find domain");
                if (PrintFailure is { } code) return Fail(code, "Bad request.");
                return Loaded ? Ok : Fail(LaunchdManager.NotFound, "Could not find service");
            case ["bootout", Target]:
                if (!Loaded) return Fail(3, "Boot-out failed: 3: No such process");
                if (FailBootout) return Fail(5, "Boot-out failed: 5: Input/output error");
                Loaded = Running = false;
                if (DisconnectOnBootout) { Dead = true; throw new IOException("SSH session disconnected"); }
                return Ok;
            case ["bootstrap", Domain, var p] when p == plist:
                if (FailBootstraps > 0) { FailBootstraps--; return Fail(5, "Bootstrap failed: 5: Input/output error"); }
                if (Loaded || Disabled || !File.Exists(p)) return Fail(5, "Bootstrap failed: 5: Input/output error");
                Load();
                return Ok;
            case ["enable", Target]:
                Disabled = false;
                return Ok;
            case ["disable", Target]:
                Disabled = true;
                return Ok;
            case ["kickstart", "-k", Target]:
                if (!Loaded) return Fail(113, "Could not find service");
                Launch();
                return Ok;
            case ["kill", _, Target]:
                if (!Loaded) return Fail(113, "Could not find service");
                // KeepAlive: the signalled host is relaunched.
                Launch();
                return Ok;
            case ["load", "-w", var p] when p == plist:
                Disabled = false;
                if (!Loaded) Load();
                return Ok;
            case ["unload", "-w", var p] when p == plist:
                if (FailUnload) return Fail(5, "Unload failed");
                Disabled = true;
                Loaded = Running = false;
                return Ok;
            default:
                return Fail(64, "unexpected launchctl " + string.Join(' ', args));
        }
    }

    private void Launch() { Running = true; Launches++; }

    private static ProcResult Ok => new(0, "", "");
    private static ProcResult Fail(int code, string error) => new(code, "", error + "\n");
}
