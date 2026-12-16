using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Service;

// systemd user unit lifecycle against a fake systemctl, so these run on any OS.
internal static class SystemdTests
{
    private const string Exe = "/usr/local/bin/dtssh";
    private const string Restarting = "dtssh: restarting the running host";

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
        ("systemd-needs-systemctl", () =>
        {
            var m = new SystemdManager(Path.Combine(root, "home-" + Guid.NewGuid().ToString("N")), _ => null);
            Throws<DtsshException>(() => m.Install(Config("auto")), "systemctl not found");
            Ensure(!File.Exists(m.UnitPath()), "install wrote a unit without systemctl");
        }),
    ];

    private static ServiceConfig Config(string approval) =>
        new(Exe, ["--persist", "--approval", approval, "--port", "2222", "--alias", "dt-test"], ["DTSSH_SERVICE=1"]);

    private static string ExecStart(string approval) =>
        $"{Exe} host --persist --approval {approval} --port 2222 --alias dt-test";

    private static Action Systemd(string root, Action<FakeSystemd, SystemdManager, StringWriter> body) => () =>
    {
        var m = new SystemdManager(Path.Combine(root, "home-" + Guid.NewGuid().ToString("N")), _ => "/usr/bin/systemctl");
        var f = new FakeSystemd(m.UnitPath());
        var saved = Svc.Exec;
        var savedError = Console.Error;
        using var errors = new StringWriter();
        Svc.Exec = f.Exec;
        Console.SetError(errors);
        try { body(f, m, errors); }
        finally
        {
            Svc.Exec = saved;
            Console.SetError(savedError);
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
    // The caller's SSH session runs through the host, so stopping the host ends the caller.
    public bool CallerInService { get; set; }
    public Action? BeforeRestart { get; set; }
    public List<string> Calls { get; } = [];
    private bool _dead;

    public ProcResult Exec(string name, string[] args)
    {
        if (_dead) throw new InvalidOperationException($"{name} ran after its caller was ended");
        Calls.Add(name + " " + string.Join(' ', args));
        if (name == "loginctl" && args is ["enable-linger"]) return Ok;
        if (name != "systemctl" || args is not ["--user", .. var command]) return Fail(127, $"unexpected command {name}");
        switch (command)
        {
            case ["daemon-reload"]:
                Loaded = File.Exists(unitPath)
                    ? File.ReadAllLines(unitPath).FirstOrDefault(l => l.StartsWith("ExecStart=", StringComparison.Ordinal))?["ExecStart=".Length..]
                    : null;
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
            case ["disable", "--now", Unit]:
                Enabled = false;
                Stop();
                return Ok;
            case ["is-active", "--quiet", Unit]:
                return Running is not null ? Ok : Fail(3, "");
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
        _dead = true;
        throw new IOException("SSH session ended with the host");
    }

    private static ProcResult Ok => new(0, "", "");
    private static ProcResult Fail(int code, string error) => new(code, "", error.Length > 0 ? error + "\n" : "");
}
