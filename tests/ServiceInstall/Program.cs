using System.Buffers.Text;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Dtssh.Auth;
using Dtssh.Commands;
using Dtssh.Infra;
using Dtssh.Service;

internal static class Program
{
    private const string TunnelId = "amusing-shoe-xwn7v2l.usw2";
    private static readonly XNamespace TaskNs = "http://schemas.microsoft.com/windows/2004/02/mit/task";
    private static readonly string Description =
        "dtssh " + (char)0x2014 + " seamless SSH over Microsoft Dev Tunnels host";
    private const string NonAscii = "caf\u00e9 \u2713 \u65e5\u672c";

    private static async Task<int> Main(string[] args)
    {
        // Restarts only where a test asks for them, so the others see their host's own exit.
        ServiceTask.Restarts = int.TryParse(Environment.GetEnvironmentVariable("DTSSH_TEST_RESTARTS"), out var restarts) ? restarts : 0;
        if (int.TryParse(Environment.GetEnvironmentVariable("DTSSH_TEST_RESTART_DELAY_MS"), out var restartDelay))
            ServiceTask.RestartDelay = TimeSpan.FromMilliseconds(restartDelay);
        if (args is [ServiceTask.Verb, ..])
        {
            ServiceTask.StopGrace = TimeSpan.FromSeconds(3);
            if (int.TryParse(Environment.GetEnvironmentVariable("DTSSH_TEST_LOCK_WAIT_MS"), out var lockWait))
                ServiceTask.LockWait = TimeSpan.FromMilliseconds(lockWait);
            // For tests that end the task at a given moment: the launcher's ID once it waits for the
            // lock, or once it's about to start the host, where it pauses until the test lets it go.
            if (Environment.GetEnvironmentVariable("DTSSH_TEST_WAITING") is { Length: > 0 } waiting)
                ServiceTask.WaitingForLock = () => File.WriteAllText(waiting, $"{Environment.ProcessId}\n");
            if (Environment.GetEnvironmentVariable("DTSSH_TEST_BEFORE_HOST") is { Length: > 0 } pause)
            {
                // Longer than the pause can last, so the stop's fallback can't end a launcher the test holds.
                ServiceTask.StopGrace = TimeSpan.FromSeconds(60);
                ServiceTask.BeforeHost = () =>
                {
                    File.WriteAllText(pause + ".reached", $"{Environment.ProcessId}\n");
                    WaitFor(pause + ".go");
                };
            }
            return await ServiceTask.RunAsync(args[1..], FixtureHostAsync);
        }
        // A task's launcher that runs only once the file exists, so its test can end its conhost first.
        if (args is ["--wait-for", var go, ServiceTask.Verb, .. var waitingArgs])
        {
            WaitFor(go);
            ServiceTask.StopGrace = TimeSpan.FromSeconds(3);
            if (Environment.GetEnvironmentVariable("DTSSH_TEST_WAITING") is { Length: > 0 } orphanWaiting)
                ServiceTask.WaitingForLock = () => File.WriteAllText(orphanWaiting, $"{Environment.ProcessId}\n");
            return await ServiceTask.RunAsync(waitingArgs, FixtureHostAsync);
        }
        if (args is ["--task-noop", ..]) return 0;
        if (args is ["--task-sleep"]) { Thread.Sleep(Timeout.Infinite); return 0; }
        // The launchd smoke's agent: records each launch, then runs until stopped.
        if (args is ["host", "--launchd-probe", var launches])
        {
            File.AppendAllText(launches, $"launched {Environment.ProcessId}\n");
            Thread.Sleep(Timeout.Infinite);
        }
        // Stands in for a v0.3.0 `dtssh host` under the task's cmd.exe.
        // Live probe only: drives SchtasksManager against a throwaway task.
        if (args is ["--probe", var probeTask, var op, .. var rest] && probeTask.StartsWith("\\dtssh-probe-", StringComparison.Ordinal))
        {
            SchtasksManager.TaskName = probeTask;
            var manager = new SchtasksManager();
            switch (op)
            {
                case "install":
                    manager.Install(new ServiceConfig(Exe(), rest, ["DTSSH_HOME=" + Environment.GetEnvironmentVariable("DTSSH_HOME")]));
                    break;
                case "stop": manager.Stop(); break;
                case "uninstall": manager.Uninstall(); break;
                default: return 2;
            }
            Console.Error.WriteLine($"probe {op} done");
            return 0;
        }
        if (args is ["--task-legacy", var legacyMarker, .. var legacyArgs])
        {
            File.AppendAllText(legacyMarker, $"legacy {Environment.ProcessId}\n");
            if (legacyArgs is [var taskName, ..] && taskName.StartsWith("\\dtssh-probe-", StringComparison.Ordinal))
            {
                SchtasksManager.TaskName = taskName;
                var home = Path.GetDirectoryName(legacyMarker)!;
                Environment.SetEnvironmentVariable("DTSSH_HOME", home);
                try { new SchtasksManager().Install(new ServiceConfig(Exe(), ["--task-noop"], ["DTSSH_HOME=" + home])); }
                catch (DtsshException e) { File.AppendAllText(legacyMarker, e.Message + "\n"); }
            }
            Thread.Sleep(Timeout.Infinite);
        }
        if (args is ["--ssh-session"]) return LegacyTask.InSshSession() ? 0 : 1;
        if (args is ["--ssh-child", var sshChild])
        {
            using var child = Process.Start(new ProcessStartInfo(sshChild, ["--ssh-session"]) { UseShellExecute = false })!;
            child.WaitForExit();
            return child.ExitCode;
        }
        // Stands in for the task's conhost: tests kill it, not its child.
        if (args is ["--task-parent", var taskData])
        {
            using var task = StartTask(taskData, viaParent: false);
            Thread.Sleep(Timeout.Infinite);
        }
        // A conhost that exits as soon as it has started the launcher; the file gets the launcher's ID.
        if (args is ["--task-orphan", var orphanData, var orphanFile, var orphanGo])
        {
            using var task = Process.Start(new ProcessStartInfo(Exe())
            {
                ArgumentList = { "--wait-for", orphanGo, ServiceTask.Verb, orphanData },
                UseShellExecute = false,
            })!;
            File.WriteAllText(orphanFile, $"{task.Id}\n");
            return 0;
        }
        var root = Path.Combine(Path.GetTempPath(), "dtssh-service-tests-" + Guid.NewGuid().ToString("N"));
        var previousHome = Environment.GetEnvironmentVariable("DTSSH_HOME");
        try
        {
            Directory.CreateDirectory(root);
            Environment.SetEnvironmentVariable("DTSSH_HOME", root);
            if (args is ["--scheduler-smoke"] or ["--scheduler-smoke", "--require-standard-user"])
            {
                await SchedulerSmokeAsync(root, requireStandardUser: args.Length == 2);
                return 0;
            }
            if (args is ["--legacy-scheduler-smoke"])
            {
                await LegacySchedulerSmokeAsync(root);
                return 0;
            }
            if (args is ["--launchd-smoke"])
            {
                await LaunchdSmokeAsync(root);
                return 0;
            }
            if (args is ["--cli-smoke", var exe])
            {
                await CliSmokeAsync(root, exe);
                return 0;
            }
            if (args.Length != 0)
                throw new ArgumentException("Expected no arguments, --scheduler-smoke [--require-standard-user], --legacy-scheduler-smoke, --launchd-smoke, or --cli-smoke <dtssh>");
            return RunTests(root);
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"FAIL harness: {e}");
            return 1;
        }
        finally
        {
            Environment.SetEnvironmentVariable("DTSSH_HOME", previousHome);
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    private static int RunTests(string root)
    {
        var tests = new List<(string Name, Action Run)>
        {
            ("reported-order", () => Tunnel(["--port", "2222", "--persist", "--tunnel", TunnelId])),
            ("without-persist", () => Tunnel(["--port", "2222", "--tunnel", TunnelId])),
            ("persist-last", () => Tunnel(["--tunnel", TunnelId, "--persist"])),
            ("inline-tunnel", () => Tunnel(["--persist", "--tunnel=" + TunnelId])),
            ("single-dash", () => Tunnel(["-persist", "-tunnel", TunnelId])),
            ("duplicate-tunnel", () => Tunnel(["--tunnel", "old", "--tunnel", TunnelId])),
            ("duplicate-persist", () => Tunnel(["--persist", "--persist", "--tunnel", TunnelId])),
            ("persist-true-last", () => Tunnel(["--persist=false", "--persist=true", "--tunnel", TunnelId])),
            ("persist-false-last", () => Reject(["--persist", "--persist=false"], "services always persist; omit --persist=false")),
            ("defaults", () => Equal(["--persist", "--approval", "auto", "--port", "2222"], ServiceInstallOptions.Parse([]).HostArgs)),
            ("forward-options", () =>
            {
                var options = ServiceInstallOptions.Parse([
                    "--port=2200", "--user", "A&B", "--alias", "my host",
                    "--tunnel", TunnelId, "--expiration", "24h", "--system-sshd", "--no-wsl-boot"]);
                Equal(["--persist", "--approval", "auto", "--port", "2200", "--user", "A&B", "--alias", "my host",
                    "--tunnel", TunnelId, "--expiration", "24h", "--system-sshd"], options.HostArgs);
                Ensure(options.NoWslBoot, "no-wsl-boot was not retained");
            }),
            ("install-only-default", () => Ensure(!ServiceInstallOptions.Parse([]).NoWslBoot, "WSL boot default changed")),
            ("approval-manual", () =>
            {
                var options = ServiceInstallOptions.Parse(["--approval", "manual"]);
                Equal(["--persist", "--approval", "manual", "--port", "2222"], options.HostArgs);
                Ensure(options.Approval == "manual", "approval mode was not retained");
            }),
            ("approval-invalid", () => Reject(["--approval", "sometimes"], "--approval must be auto or manual")),
            ("approval-case", () => Reject(["--approval=Manual"], "--approval must be auto or manual")),
            ("duplicate-port", () => Equal(["--persist", "--approval", "auto", "--port", "2201"],
                ServiceInstallOptions.Parse(["--port", "2200", "--port", "2201"]).HostArgs)),
            ("negative-integer", () => Equal(["--persist", "--approval", "auto", "--port", "-1"],
                ServiceInstallOptions.Parse(["--port", "-1"]).HostArgs)),
            ("dash-prefixed-value", () => Equal(["--persist", "--approval", "auto", "--port", "2222", "--alias", "-host"],
                ServiceInstallOptions.Parse(["--alias", "-host"]).HostArgs)),
            ("unknown-before-tunnel", () => Reject(["--typo", "--tunnel", TunnelId], "unknown option \"--typo\"")),
            ("unknown-inline", () => Reject(["--typo=value"], "unknown option \"--typo=value\"")),
            ("unknown-single-dash", () => Reject(["-typo"], "unknown option \"-typo\"")),
            ("stray-positional", () => Reject([TunnelId], $"unexpected argument \"{TunnelId}\"")),
            ("extra-positional", () => Reject(["--tunnel", TunnelId, "extra"], "unexpected argument \"extra\"")),
            ("bare-dash", () => Reject(["-"], "unexpected argument \"-\"")),
            ("boolean-separated-value", () => Reject(["--persist", "false"], "unexpected argument \"false\"")),
            ("noninteger-port", () => Reject(["--port", "abc"], "--port requires an integer")),
            ("overflow-port", () => Reject(["--port", "2147483648"], "--port requires an integer")),
            ("legacy-unknown-consumes-flag", () =>
            {
                var f = Flags.Parse(["--persist", "--tunnel", TunnelId]);
                Ensure(f.Str("persist") == "--tunnel" && f.Arg(0) == TunnelId, "Legacy parsing changed");
            }),
            ("legacy-missing-value", () => Ensure(Flags.Parse(["--tunnel"]).Str("tunnel") == "", "Legacy missing-value behavior changed")),
            ("integer-rejected", () =>
            {
                try { Flags.Parse(["--port", "abc"]).Int("port", 2222); }
                catch (ArgumentException e) when (e.Message == "--port requires an integer") { return; }
                throw new InvalidOperationException("Flags.Int accepted a non-integer");
            }),
            ("legacy-proxy", () =>
            {
                var f = Flags.Parse([TunnelId, "--port", "2222", "--direct", "localhost:22"]);
                Ensure(f.Arg(0) == TunnelId && f.Int("port", 0) == 2222 &&
                    f.Str("direct") == "localhost:22", "Legacy proxy arguments changed");
            }),
            ("legacy-direct-without-tunnel", () =>
            {
                var f = Flags.Parse(["--direct=localhost:22"]);
                Ensure(f.Arg(0) is null && f.Str("direct") == "localhost:22", "Direct-only parsing changed");
            }),
            ("legacy-boolean-and-positionals", () =>
            {
                var f = Flags.Parse(["before", "-q", "--prune=false", "after"], "q", "prune");
                Ensure(f.Bool("q", false) && !f.Bool("prune", false), "Legacy boolean parsing changed");
                Equal(["before", "after"], f.Positionals);
            }),
            ("restart-is-supervisor-owned", () =>
            {
                var saved = Svc.Exec;
                var calls = new List<string>();
                var original = Console.Error;
                using var errors = new StringWriter();
                try
                {
                    Console.SetError(errors);
                    string? xml = null;
                    var task = new SchtasksManager(_ => xml);
                    var files = new List<string>();
                    Svc.Exec = (name, args) =>
                    {
                        calls.Add(name + " " + (name == "systemctl" ? string.Join(' ', args) : args[0]));
                        if (args[0] == "/Create")
                        {
                            var path = args[Array.IndexOf(args, "/XML") + 1];
                            files.Add(path);
                            xml = File.ReadAllText(path, Encoding.Unicode);
                        }
                        return new ProcResult(0, "", "");
                    };
                    var cfg = new ServiceConfig(Path.Combine(root, "dtssh.exe"), ["--persist"], []);
                    task.Install(cfg);
                    task.Install(cfg);
                    Ensure(files.Count == 2 && files.Distinct().Count() == 2 && files.All(p =>
                        !File.Exists(p) && Path.GetDirectoryName(p) == Path.Combine(Paths.StateRoot(), "tasks")), "task file reused or retained");
                    calls.Clear();
                    task.Restart();
                    new SystemdManager().Restart();
                    // An interrupted uninstall leaves the task disabled; restart turns it back on.
                    Equal(["schtasks /Change", "schtasks /Run", "systemctl --user restart dtssh-host.service"], calls);
                    xml = "<Arguments>--headless cmd.exe /d /s /c</Arguments>";
                    task.Status();
                    calls.Clear();
                    task.Start();
                    Equal(["schtasks /Change", "schtasks /Run"], calls);
                    xml = "<Command>cmd.exe</Command><Arguments>/c \"dtssh.exe host &gt;&gt; \"log\" 2&gt;&amp;1\"</Arguments>";
                    task.Status();
                    Ensure(errors.ToString().Split("reinstall").Length == 4, "old task warning missing");
                    try { task.Restart(); }
                    catch (DtsshException e) when (e.Message.Contains("reinstall")) { return; }
                    throw new InvalidOperationException("old task claimed to restart");
                }
                finally { Svc.Exec = saved; Console.SetError(original); }
            }),
            ("parent-monitor-ignores-an-exit-after-dispose", () =>
            {
                // Process.Exited can run after Dispose has unsubscribed it, when the parent exits just then.
                var monitor = ParentExitMonitor.Start();
                monitor.Dispose();
                typeof(ParentExitMonitor).GetMethod("OnExited", BindingFlags.NonPublic | BindingFlags.Instance)!
                    .Invoke(monitor, [null, EventArgs.Empty]);
            }),
            ("task-parent-exit-stops-host", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var marker = Path.Combine(root, "parent-exit.txt");
                using var parent = StartTask(TaskData(root, "--task-wait", marker), viaParent: true);
                var started = WaitLines(marker, 1)[0].Split(' ');
                parent.Kill();
                Ensure(WaitLines(marker, 2)[1] == $"stopped {started[1]} True", "host did not stop gracefully");
                Ensure(Exited(int.Parse(started[1])) && Exited(int.Parse(started[2])), "host or its child survived");
                Ensure(ServiceTask.Stopped(), "host lock still held");
            }),
            ("task-second-instance-waits-for-first", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var marker = Path.Combine(root, "single.txt");
                var log = Path.Combine(root, "single.log");
                var data = ServiceTask.Encode(["DTSSH_HOME=" + root], ["--task-wait", marker], log);
                using var first = StartTask(data, viaParent: true);
                WaitLines(marker, 1);
                var waiting = Path.Combine(root, "single-second.pid");
                using var second = StartTask(data, viaParent: true, waiting);
                try
                {
                    // The second launcher has opened the log, and waits for the lock while the first host writes.
                    WaitLines(waiting, 1);
                    Ensure(ReadLines(marker)?.Length == 1, "a second host ran beside the first");
                    first.Kill();
                    var lines = WaitLines(marker, 3);
                    Ensure(lines[1].StartsWith("stopped", StringComparison.Ordinal) &&
                        lines[2].StartsWith("started", StringComparison.Ordinal), string.Join("; ", lines));
                    // The second host opened the log first, yet the first host's last lines survive its start.
                    var (a, b) = (lines[0].Split(' ')[1], lines[2].Split(' ')[1]);
                    InOrder(ReadShared(log), $"fixture started {a}", "dtssh: service task ended; stopping the host",
                        $"fixture stopped {a}", $"fixture started {b}");
                    second.Kill();
                    lines = WaitLines(marker, 4);
                    Ensure(lines.All(l => Exited(int.Parse(l.Split(' ')[1]))) &&
                        Exited(int.Parse(lines[0].Split(' ')[2])) && Exited(int.Parse(lines[2].Split(' ')[2])), "a host survived");
                }
                finally { Stop(first); Stop(second); }
            }),
            ("task-stop-kills-unresponsive-host", () =>
            {
                var saved = Svc.Exec;
                var timeout = SchtasksManager.StopTimeout;
                var marker = Path.Combine(root, "hang.txt");
                using var host = StartTask(TaskData(root, "--task-hang", marker), viaParent: false);
                try
                {
                    var started = WaitLines(marker, 1)[0].Split(' ');
                    Svc.Exec = (_, _) => new ProcResult(0, "", "");
                    SchtasksManager.StopTimeout = TimeSpan.FromSeconds(1);
                    new SchtasksManager(_ => TaskXml(TaskData(root, "--task-noop"))).Stop();
                    Ensure(Exited(int.Parse(started[1])) && Exited(int.Parse(started[2])), "stop left the host running");
                    Ensure(ServiceTask.Stopped(), "host lock still held");
                }
                finally
                {
                    Svc.Exec = saved;
                    SchtasksManager.StopTimeout = timeout;
                    if (!host.HasExited) host.Kill(entireProcessTree: true);
                }
            }),
            ("task-stop-never-kills-a-reused-pid", () =>
            {
                PrivateFiles.EnsureDirectory(Path.GetDirectoryName(ServiceTask.LockPath())!);
                using var held = PrivateFiles.Lock(ServiceTask.LockPath());
                using var other = Process.Start(new ProcessStartInfo(Exe(), "--task-sleep") { UseShellExecute = false })!;
                try
                {
                    File.WriteAllText(Path.Combine(Path.GetDirectoryName(ServiceTask.LockPath())!, "host.pid"), $"{other.Id} 1");
                    try { ServiceTask.ConfirmStopped(TimeSpan.FromMilliseconds(200)); throw new InvalidOperationException("stop claimed success"); }
                    catch (DtsshException e) when (e.Message.Contains("still running", StringComparison.Ordinal)) { }
                    Ensure(!other.HasExited, "stop killed a process that was not the host");
                }
                finally { other.Kill(); other.WaitForExit(); }
            }),
            ("task-lock-timeout-fails-clearly", () =>
            {
                PrivateFiles.EnsureDirectory(Path.GetDirectoryName(ServiceTask.LockPath())!);
                var wait = ServiceTask.LockWait;
                var (output, error) = (Console.Out, Console.Error);
                var ran = false;
                try
                {
                    using var held = PrivateFiles.Lock(ServiceTask.LockPath());
                    ServiceTask.LockWait = TimeSpan.FromMilliseconds(300);
                    var code = ServiceTask.RunAsync([TaskData(root, "--task-env", "unused")], _ => { ran = true; return Task.FromResult(0); })
                        .GetAwaiter().GetResult();
                    Ensure(code == 1 && !ran, "second host started");
                }
                finally
                {
                    ServiceTask.LockWait = wait;
                    if (!ReferenceEquals(Console.Out, output)) Console.Out.Dispose();
                    Console.SetOut(output);
                    Console.SetError(error);
                }
                Ensure(File.ReadAllText(Path.Combine(root, "task.log")).Contains("another service host", StringComparison.Ordinal),
                    "lock failure was not logged");
            }),
            ("task-ended-while-waiting-starts-no-host", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                // As `service stop` ends a task whose launcher still waits for the previous host.
                var marker = Path.Combine(root, "ended-waiting.txt");
                var log = Path.Combine(root, "ended-waiting.log");
                var waiting = Path.Combine(root, "ended-waiting.pid");
                PrivateFiles.EnsureDirectory(Path.GetDirectoryName(ServiceTask.LockPath())!);
                Process? parent = null, launcher = null;
                try
                {
                    using (PrivateFiles.Lock(ServiceTask.LockPath()))
                    {
                        parent = StartTask(ServiceTask.Encode(["DTSSH_HOME=" + root], ["--task-wait", marker], log), viaParent: true, waiting);
                        launcher = Hold(int.Parse(WaitLines(waiting, 1)[0]));
                        parent.Kill();
                        Ensure(launcher.WaitForExit(10000), "the launcher kept waiting after its task ended");
                    }
                    Ensure(launcher.ExitCode == 0, $"the launcher exited with {launcher.ExitCode}");
                    Ensure(!File.Exists(marker), "a host started after its task ended");
                    Ensure(File.ReadAllText(log).Contains("ended before the host started", StringComparison.Ordinal), "the end was not logged");
                }
                finally { Stop(launcher); Stop(parent); }
            }),
            ("task-ended-before-start-starts-no-host", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                // The task's conhost is gone before its launcher runs, which then leaves the lock alone:
                // here a file stands where the lock's folder goes, so touching it would fail.
                var home = Path.Combine(root, "ended-early-home");
                Directory.CreateDirectory(home);
                File.WriteAllText(Path.Combine(home, "service"), "a file where the lock's folder goes");
                var marker = Path.Combine(root, "ended-early.txt");
                var log = Path.Combine(root, "ended-early.log");
                var ids = Path.Combine(root, "ended-early.pid");
                var go = Path.Combine(root, "ended-early.go");
                Process? orphan = null, launcher = null;
                try
                {
                    orphan = Process.Start(new ProcessStartInfo(Exe())
                    {
                        ArgumentList = { "--task-orphan", ServiceTask.Encode(["DTSSH_HOME=" + home], ["--task-wait", marker], log), ids, go },
                        UseShellExecute = false,
                    })!;
                    Ensure(orphan.WaitForExit(20000), "the stand-in conhost didn't exit");
                    launcher = Hold(int.Parse(WaitLines(ids, 1)[0]));
                    File.WriteAllText(go, "");
                    Ensure(launcher.WaitForExit(10000), "the launcher did not exit");
                    Ensure(launcher.ExitCode == 0, $"the launcher exited with {launcher.ExitCode}");
                    Ensure(!File.Exists(marker), "a host started after its task ended");
                    var text = File.ReadAllText(log);
                    Ensure(text.Contains("ended before the host started", StringComparison.Ordinal) &&
                        !text.Contains("stopping the host", StringComparison.Ordinal), "log: " + text);
                }
                finally { Stop(launcher); Stop(orphan); }
            }),
            ("task-ended-at-the-last-moment-starts-no-host", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                // The task ends after the launcher has taken the lock, just before the host would start.
                var marker = Path.Combine(root, "ended-late.txt");
                var log = Path.Combine(root, "ended-late.log");
                var pause = Path.Combine(root, "ended-late");
                Process? parent = null, launcher = null;
                try
                {
                    parent = StartTask(ServiceTask.Encode(["DTSSH_HOME=" + root], ["--task-wait", marker], log), viaParent: true, pause: pause);
                    launcher = Hold(int.Parse(WaitLines(pause + ".reached", 1)[0]));
                    parent.Kill();
                    Ensure(parent.WaitForExit(10000), "the stand-in conhost didn't exit");
                    File.WriteAllText(pause + ".go", "");
                    Ensure(launcher.WaitForExit(10000), "the launcher did not exit");
                    Ensure(launcher.ExitCode == 0, $"the launcher exited with {launcher.ExitCode}");
                    Ensure(!File.Exists(marker), "a host started after its task ended");
                    Ensure(ReadShared(log).Contains("ended before the host started", StringComparison.Ordinal), "the end was not logged");
                }
                finally { Stop(launcher); Stop(parent); }
            }),
            ("task-host-restarts-until-its-task-ends", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                // Task Scheduler restarts nothing that exits, and conhost exits 0 whatever the host
                // returns, so the launcher restarts a host that fails until its task ends.
                var runs = Path.Combine(root, "restarts.txt");
                var log = Path.Combine(root, "restarts.log");
                Process? parent = null, launcher = null;
                try
                {
                    parent = StartTask(ServiceTask.Encode(["DTSSH_HOME=" + root], ["--task-exit", runs], log), viaParent: true,
                        restartDelay: TimeSpan.FromMilliseconds(200));
                    // The third run waits to be stopped.
                    launcher = Hold(int.Parse(WaitLines(runs, 3)[0].Split(' ')[1]));
                    parent.Kill();
                    Ensure(launcher.WaitForExit(10000), "the launcher did not exit after its task ended");
                    Ensure(launcher.ExitCode == 0, $"the launcher exited with {launcher.ExitCode}");
                    Thread.Sleep(1000);
                    Ensure(ReadLines(runs)!.Length == 3, "a host started after its task ended");
                    var text = ReadShared(log);
                    InOrder(text, "fixture ran", "dtssh: fixture host failed", "dtssh: host exited with code 1; restarting it in 0.2 seconds",
                        "fixture ran", "dtssh: host exited with code 7; restarting it in 0.2 seconds", "fixture ran",
                        "dtssh: service task ended; stopping the host");
                    var ended = text[text.IndexOf("dtssh: service task ended", StringComparison.Ordinal)..];
                    Ensure(!ended.Contains("restarting", StringComparison.Ordinal) && !ended.Contains("did not stop in time", StringComparison.Ordinal),
                        "the launcher kept going after its task ended: " + ended);
                    Ensure(ServiceTask.Stopped(), "host lock still held");
                }
                finally { Stop(launcher); Stop(parent); }
            }),
            ("task-ended-while-restarting-starts-no-host", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var runs = Path.Combine(root, "restart-ended.txt");
                var log = Path.Combine(root, "restart-ended.log");
                Process? parent = null, launcher = null;
                try
                {
                    parent = StartTask(ServiceTask.Encode(["DTSSH_HOME=" + root], ["--task-exit", runs], log), viaParent: true,
                        restartDelay: TimeSpan.FromSeconds(60));
                    launcher = Hold(int.Parse(WaitLines(runs, 1)[0].Split(' ')[1]));
                    WaitText(log, "restarting it in 60 seconds");
                    parent.Kill();
                    Ensure(launcher.WaitForExit(10000), "the launcher waited out its restart delay after its task ended");
                    Ensure(launcher.ExitCode == 1, $"the launcher exited with {launcher.ExitCode}");
                    Ensure(ReadLines(runs)!.Length == 1, "a host started after its task ended");
                    // The stop's fallback would end a launcher that kept waiting, so it mustn't have run.
                    Ensure(!ReadShared(log).Contains("did not stop in time", StringComparison.Ordinal), "the launcher had to be killed");
                    Ensure(ServiceTask.Stopped(), "host lock still held");
                }
                finally { Stop(launcher); Stop(parent); }
            }),
            ("task-state-root-ignores-case", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                // Windows' environment names ignore case, and the last entry wins.
                string Root(params string[] env) => ServiceTask.StateRoot(ServiceTask.Decode(ServiceTask.Encode(env, [], Path.Combine(root, "case.log"))));
                var (a, b) = (Path.Combine(root, "home-a"), Path.Combine(root, "home-b"));
                Ensure(Root("dtssh_home=" + a) == a, "a lowercase DTSSH_HOME was ignored");
                Ensure(Root("DTSSH_HOME=" + a, "Dtssh_Home=" + b) == b, "the last DTSSH_HOME didn't win");
                Ensure(Root("DTSSH_HOME=" + a, "dtssh_home=") == Root(), "an empty last DTSSH_HOME didn't clear it");
            }),
            ("task-launcher-ignores-inherited-home", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                // A DTSSH_HOME from the logon environment rather than the task mustn't move the
                // host's lock away from where `service stop` looks for it.
                var marker = Path.Combine(root, "inherited.txt");
                var data = ServiceTask.Encode([], ["--task-wait", marker], Path.Combine(root, "inherited.log"));
                var inherited = Path.Combine(root, "inherited-home");
                var info = new ProcessStartInfo(Exe()) { ArgumentList = { ServiceTask.Verb, data }, UseShellExecute = false };
                Isolate(info, root);
                info.Environment["DTSSH_HOME"] = inherited;
                var local = Environment.GetEnvironmentVariable("LOCALAPPDATA");
                Process? launcher = null;
                try
                {
                    // Where stop looks, from a prompt with the task's LOCALAPPDATA.
                    Environment.SetEnvironmentVariable("LOCALAPPDATA", info.Environment["LOCALAPPDATA"]);
                    launcher = Process.Start(info)!;
                    WaitLines(marker, 1);
                    Ensure(!ServiceTask.Stopped(ServiceTask.StateRoot(ServiceTask.Decode(data))), "the host's lock isn't where stop looks");
                    Ensure(ServiceTask.Stopped(inherited), "the host used the inherited DTSSH_HOME");
                }
                finally
                {
                    Environment.SetEnvironmentVariable("LOCALAPPDATA", local);
                    Stop(launcher);
                }
            }),
            ("task-launcher-waits-for-a-host-under-the-inherited-home", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                // A host from before the launcher cleared an inherited DTSSH_HOME keeps its lock
                // there, and its sshd keeps the port, while it stops for the task's next host.
                var held = ServiceTask.LockPath(Path.Combine(root, "previous-home"));
                PrivateFiles.EnsureDirectory(Path.GetDirectoryName(held)!);
                var marker = Path.Combine(root, "previous.txt");
                var waiting = Path.Combine(root, "previous.pid");
                var info = new ProcessStartInfo(Exe())
                {
                    ArgumentList = { ServiceTask.Verb, ServiceTask.Encode([], ["--task-env", marker], Path.Combine(root, "previous.log")) },
                    UseShellExecute = false,
                };
                Isolate(info, root);
                info.Environment["DTSSH_HOME"] = Path.Combine(root, "previous-home");
                info.Environment["DTSSH_TEST_WAITING"] = waiting;
                Process? launcher = null;
                try
                {
                    using (PrivateFiles.Lock(held))
                    {
                        launcher = Process.Start(info)!;
                        WaitLines(waiting, 1);
                        Ensure(!File.Exists(marker), "the host started while the previous host held its lock");
                    }
                    Ensure(launcher.WaitForExit(20000), "the launcher did not exit");
                    Ensure(launcher.ExitCode == 3 && File.Exists(marker), $"the host didn't run once the previous one let go: exit {launcher.ExitCode}");
                }
                finally { Stop(launcher); }
            }),
            ("task-launcher-gives-up-on-a-host-under-the-inherited-home", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var held = ServiceTask.LockPath(Path.Combine(root, "stuck-home"));
                PrivateFiles.EnsureDirectory(Path.GetDirectoryName(held)!);
                var marker = Path.Combine(root, "stuck.txt");
                var log = Path.Combine(root, "stuck.log");
                var info = new ProcessStartInfo(Exe()) { ArgumentList = { ServiceTask.Verb, ServiceTask.Encode([], ["--task-env", marker], log) } };
                info.Environment["DTSSH_HOME"] = Path.Combine(root, "stuck-home");
                info.Environment["DTSSH_TEST_LOCK_WAIT_MS"] = "300";
                using (PrivateFiles.Lock(held))
                    Ensure(RunLauncher(info, root) == 1 && !File.Exists(marker), "a host started beside the previous one");
                Ensure(ReadShared(log).Contains($"another service host still holds {held}", StringComparison.Ordinal), "the refusal was not logged");
            }),
            ("task-ended-while-waiting-for-the-previous-home-starts-no-host", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var held = ServiceTask.LockPath(Path.Combine(root, "ended-home"));
                PrivateFiles.EnsureDirectory(Path.GetDirectoryName(held)!);
                var marker = Path.Combine(root, "ended-home.txt");
                var log = Path.Combine(root, "ended-home.log");
                var waiting = Path.Combine(root, "ended-home.pid");
                // The stand-in conhost passes its environment on to the launcher. A file stands where
                // the task's own lock folder goes, so an ended task that went on to its lock would fail.
                var info = new ProcessStartInfo(Exe()) { ArgumentList = { "--task-parent", ServiceTask.Encode([], ["--task-wait", marker], log) }, UseShellExecute = false };
                Isolate(info, root);
                var local = Path.Combine(root, "ended-home-local");
                Directory.CreateDirectory(Path.Combine(local, "dtssh"));
                var blocked = Path.Combine(local, "dtssh", "service");
                File.WriteAllText(blocked, "a file where the task's lock folder goes");
                info.Environment["LOCALAPPDATA"] = local;
                info.Environment["DTSSH_HOME"] = Path.Combine(root, "ended-home");
                info.Environment["DTSSH_TEST_WAITING"] = waiting;
                Process? parent = null, launcher = null;
                try
                {
                    using (PrivateFiles.Lock(held))
                    {
                        parent = Process.Start(info)!;
                        launcher = Hold(int.Parse(WaitLines(waiting, 1)[0]));
                        parent.Kill();
                        Ensure(launcher.WaitForExit(10000), "the launcher kept waiting after its task ended");
                    }
                    Ensure(launcher.ExitCode == 0, $"the launcher exited with {launcher.ExitCode}");
                    Ensure(!File.Exists(marker), "a host started after its task ended");
                    Ensure(ReadShared(log).Contains("ended before the host started", StringComparison.Ordinal), "the end was not logged");
                    Ensure(File.Exists(blocked), "the ended task touched its own lock folder");
                }
                finally { Stop(launcher); Stop(parent); }
            }),
            ("task-ended-before-start-ignores-the-previous-home", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                // A launcher whose conhost is gone before it runs doesn't look for a previous host
                // under the inherited DTSSH_HOME, which could be a share that's slow to answer.
                var held = ServiceTask.LockPath(Path.Combine(root, "gone-home"));
                PrivateFiles.EnsureDirectory(Path.GetDirectoryName(held)!);
                var marker = Path.Combine(root, "gone-home.txt");
                var log = Path.Combine(root, "gone-home.log");
                var ids = Path.Combine(root, "gone-home.pid");
                var go = Path.Combine(root, "gone-home.go");
                var waiting = Path.Combine(root, "gone-home.waiting");
                var info = new ProcessStartInfo(Exe())
                {
                    ArgumentList = { "--task-orphan", ServiceTask.Encode([], ["--task-wait", marker], log), ids, go },
                    UseShellExecute = false,
                };
                Isolate(info, root);
                info.Environment["DTSSH_HOME"] = Path.Combine(root, "gone-home");
                info.Environment["DTSSH_TEST_WAITING"] = waiting;
                Process? orphan = null, launcher = null;
                try
                {
                    using (PrivateFiles.Lock(held))
                    {
                        orphan = Process.Start(info)!;
                        Ensure(orphan.WaitForExit(20000), "the stand-in conhost didn't exit");
                        launcher = Hold(int.Parse(WaitLines(ids, 1)[0]));
                        File.WriteAllText(go, "");
                        Ensure(launcher.WaitForExit(10000), "the launcher did not exit");
                    }
                    Ensure(launcher.ExitCode == 0, $"the launcher exited with {launcher.ExitCode}");
                    Ensure(!File.Exists(waiting), "the launcher looked for the previous host after its task ended");
                    Ensure(!File.Exists(marker), "a host started after its task ended");
                    Ensure(ReadShared(log).Contains("ended before the host started", StringComparison.Ordinal), "the end was not logged");
                }
                finally { Stop(launcher); Stop(orphan); }
            }),
            ("task-launcher-ignores-a-previous-lock-it-cannot-check", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                // Here a folder stands where the lock goes, which can't be opened as one.
                Directory.CreateDirectory(ServiceTask.LockPath(Path.Combine(root, "odd-home")));
                var marker = Path.Combine(root, "odd.txt");
                var info = new ProcessStartInfo(Exe()) { ArgumentList = { ServiceTask.Verb, ServiceTask.Encode([], ["--task-env", marker], Path.Combine(root, "odd.log")) } };
                info.Environment["DTSSH_HOME"] = Path.Combine(root, "odd-home");
                Ensure(RunLauncher(info, root) == 3 && File.Exists(marker), "a lock that can't be checked kept the host from starting");
            }),
            ("task-parent-exit-kills-hung-host", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var marker = Path.Combine(root, "hung-parent.txt");
                using var parent = StartTask(TaskData(root, "--task-hang", marker), viaParent: true);
                var started = WaitLines(marker, 1)[0].Split(' ');
                parent.Kill();
                Ensure(Exited(int.Parse(started[1])) && Exited(int.Parse(started[2])), "a host ignoring stop survived its task");
                Ensure(ServiceTask.Stopped(), "host lock still held");
                Ensure(File.ReadAllText(Path.Combine(root, "task.log")).Contains("ending it and its processes", StringComparison.Ordinal),
                    "fallback was not logged");
            }),
            ("task-parent-exit-kills-host-that-blocks-its-stop", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                // Asking a host to stop runs its own cancellation. If that blocks, the launcher must still end it.
                var marker = Path.Combine(root, "blocked-stop.txt");
                var log = Path.Combine(root, "blocked-stop.log");
                Process? parent = null, host = null, child = null;
                try
                {
                    parent = StartTask(ServiceTask.Encode(["DTSSH_HOME=" + root], ["--task-block", marker], log), viaParent: true);
                    var started = WaitLines(marker, 1)[0].Split(' ');
                    host = Hold(int.Parse(started[1]));
                    child = Hold(int.Parse(started[2]));
                    parent.Kill();
                    Ensure(host.WaitForExit(10000) && child.WaitForExit(10000), "a host that blocked its stop survived its task");
                    Ensure(ServiceTask.Stopped(), "host lock still held");
                    Ensure(ReadShared(log).Contains("ending it and its processes", StringComparison.Ordinal), "fallback was not logged");
                }
                finally { Stop(host); Stop(child); Stop(parent); }
            }),
            ("task-uninstall-disables-before-stopping", () =>
            {
                var saved = Svc.Exec;
                var calls = new List<string>();
                var ended = false;
                try
                {
                    // Over the host's SSH, ending the host ends the uninstall too: nothing runs after /End.
                    Svc.Exec = (_, args) =>
                    {
                        if (ended) throw new InvalidOperationException("uninstall kept running after its host ended");
                        calls.Add(string.Join(' ', args.Where(a => a.StartsWith('/'))));
                        ended = args[0] == "/End";
                        return new ProcResult(0, "", "");
                    };
                    try { new SchtasksManager(_ => TaskXml(TaskData(root, "--task-noop"))).Uninstall(); }
                    catch (InvalidOperationException) { }
                    Equal(["/Change /TN /DISABLE", "/End /TN"], calls);
                }
                finally { Svc.Exec = saved; }
            }),
            ("task-stop-uses-the-task-state", () =>
            {
                var saved = Svc.Exec;
                var timeout = SchtasksManager.StopTimeout;
                var other = Path.Combine(root, "other-home");
                PrivateFiles.EnsureDirectory(Path.Combine(other, "service"));
                using var held = PrivateFiles.Lock(ServiceTask.LockPath(other));
                try
                {
                    var data = ServiceTask.Encode(["DTSSH_HOME=" + other], ["--task-noop"], Path.Combine(other, "task.log"));
                    Svc.Exec = (_, _) => new ProcResult(0, "", "");
                    SchtasksManager.StopTimeout = TimeSpan.FromMilliseconds(200);
                    try { new SchtasksManager(_ => TaskXml(data)).Stop(); throw new InvalidOperationException("stop checked the caller's lock"); }
                    catch (DtsshException e) when (e.Message.Contains(other, StringComparison.Ordinal)) { }
                }
                finally { Svc.Exec = saved; SchtasksManager.StopTimeout = timeout; }
            }),
            ("task-legacy-host-is-ended", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var saved = Svc.Exec;
                var trees = new List<Process>();
                try
                {
                    // direct: v0.1.0-v0.2.1 ran cmd.exe as the task's command; otherwise conhost (v0.2.2-v0.3.0).
                    foreach (var direct in new[] { false, true })
                    {
                        var tag = direct ? "direct" : "conhost";
                        var (xml, launcher, legacy) = StartLegacy(root, $"legacy-{tag}-Jos\u00e9-\u65e5", trees, direct);
                        var (_, _, decoy) = StartLegacy(root, $"legacy-{tag}-decoy", trees, direct);
                        // Like Task Scheduler, /End ends only the task's own process.
                        Svc.Exec = (_, a) =>
                        {
                            if (a[0] == "/End" && !launcher.HasExited) launcher.Kill();
                            return new ProcResult(0, "", "");
                        };
                        new SchtasksManager(_ => xml).Stop();
                        Ensure(launcher.WaitForExit(10000) && Exited(legacy), $"stop left the {tag} host running");
                        Ensure(!Exited(decoy, 500), $"stop ended an unrelated {tag} tree");

                        (xml, launcher, legacy) = StartLegacy(root, $"legacy-{tag}-uninstall", trees, direct);
                        var calls = new List<string>();
                        Svc.Exec = (_, a) =>
                        {
                            calls.Add(a[0]);
                            if (a[0] == "/End" && !launcher.HasExited) launcher.Kill();
                            return new ProcResult(0, "", "");
                        };
                        new SchtasksManager(_ => xml).Uninstall();
                        Ensure(Exited(legacy), $"uninstall left the {tag} host running");
                        Equal(["/Change", "/End", "/Delete"], calls);
                    }
                }
                finally { Svc.Exec = saved; foreach (var p in trees) Stop(p); }
            }),
            ("task-legacy-orphan-is-ended", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var saved = Svc.Exec;
                var trees = new List<Process>();
                try
                {
                    var (xml, conhost, legacy) = StartLegacy(root, "legacy-c", trees);
                    // What StopExisting or /End leaves: conhost gone, cmd.exe and the host running.
                    conhost.Kill();
                    conhost.WaitForExit();
                    Ensure(!Exited(legacy, 500), "fixture host died with conhost");
                    var calls = new List<string>();
                    Svc.Exec = (_, a) =>
                    {
                        calls.Add(a[0]);
                        return new ProcResult(0, "", "");
                    };
                    new SchtasksManager(_ => xml).Uninstall();
                    Ensure(Exited(legacy), "uninstall left the orphaned host running");
                    Equal(["/Change", "/End", "/Delete"], calls);
                }
                finally { Svc.Exec = saved; foreach (var p in trees) Stop(p); }
            }),
            ("task-install-registers-before-ending-legacy-host", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var saved = Svc.Exec;
                var trees = new List<Process>();
                try
                {
                    foreach (var direct in new[] { false, true })
                    {
                        var (xml, _, legacy) = StartLegacy(root, "legacy-d-" + direct, trees, direct);
                        var calls = new List<string>();
                        var runningAtCreate = false;
                        var endedBeforeRun = false;
                        Svc.Exec = (_, a) =>
                        {
                            calls.Add(a[0]);
                            if (a[0] == "/Create") runningAtCreate = !Exited(legacy, 0);
                            if (a[0] == "/Run") endedBeforeRun = Exited(legacy, 0);
                            return new ProcResult(0, "", "");
                        };
                        new SchtasksManager(_ => xml).Install(new ServiceConfig(Path.Combine(root, "dtssh.exe"), ["--persist"], []));
                        Equal(["/Create", "/Run"], calls);
                        Ensure(runningAtCreate && endedBeforeRun, $"install (direct={direct}) must register the new task, end the old host, then start the new one");
                    }
                }
                finally { Svc.Exec = saved; foreach (var p in trees) Stop(p); }
            }),
            ("task-install-keeps-legacy-host-when-replacement-fails", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var saved = Svc.Exec;
                var original = Console.Error;
                var trees = new List<Process>();
                try
                {
                    // The old host ends only once /Create has registered its replacement, so a failed
                    // /Create leaves the old task as it was and its host running.
                    foreach (var direct in new[] { false, true })
                    {
                        var (xml, _, legacy) = StartLegacy(root, "legacy-r-" + direct, trees, direct);
                        var calls = new List<string>();
                        string? staged = null;
                        Svc.Exec = (_, a) =>
                        {
                            calls.Add(string.Join(' ', a.Where(x => x.StartsWith('/'))));
                            if (a[0] == "/Create") staged = a[Array.IndexOf(a, "/XML") + 1];
                            return new ProcResult(a[0] == "/Create" ? 1 : 0, "", a[0] == "/Create" ? "ERROR: injected\n" : "");
                        };
                        using var errors = new StringWriter();
                        Console.SetError(errors);
                        try
                        {
                            new SchtasksManager(_ => xml).Install(new ServiceConfig(Path.Combine(root, "dtssh.exe"), ["--persist"], []));
                            throw new InvalidOperationException("a failed /Create was reported as success");
                        }
                        catch (DtsshException e) when (e.Message.Contains("/Create", StringComparison.Ordinal)) { }
                        finally { Console.SetError(original); }
                        Equal(["/Create /TN /XML /F"], calls);
                        Ensure(!Exited(legacy, 0) && !errors.ToString().Contains("ending the old service host", StringComparison.Ordinal) &&
                            staged is not null && !File.Exists(staged), $"direct={direct}: old host stopped or staged XML left: {errors}");
                    }
                }
                finally { Svc.Exec = saved; Console.SetError(original); foreach (var p in trees) Stop(p); }
            }),
            ("task-install-refuses-system-sshd-host-over-ssh", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var saved = Svc.Exec;
                var trees = new List<Process>();
                var previous = Environment.GetEnvironmentVariable("SSH_CONNECTION");
                var cfg = new ServiceConfig(Path.Combine(root, "dtssh.exe"), ["--persist"], []);
                try
                {
                    Environment.SetEnvironmentVariable("SSH_CONNECTION", "192.0.2.1 50000 127.0.0.1 22");
                    foreach (var direct in new[] { false, true })
                    {
                        // Its SSH sessions come from Windows OpenSSH, outside the old host's tree.
                        var (xml, _, legacy) = StartLegacy(root, "system-sshd-" + direct, trees, direct, " --system-sshd");
                        Svc.Exec = (_, _) => throw new InvalidOperationException("changed the old task");
                        try { new SchtasksManager(_ => xml).Install(cfg); throw new InvalidOperationException("replaced the host over SSH"); }
                        catch (DtsshException e) when (e.Message == LegacyTask.FromSsh) { }
                        Ensure(!Exited(legacy, 500), "the refused install stopped the old host");
                    }
                    // Without --system-sshd, only the old host's own tree is refused.
                    var (plain, _, host) = StartLegacy(root, "dedicated-sshd", trees);
                    Svc.Exec = (_, _) => new ProcResult(0, "", "");
                    new SchtasksManager(_ => plain).Install(cfg);
                    Ensure(Exited(host), "install over another SSH session left a dedicated-sshd host running");
                }
                finally
                {
                    Environment.SetEnvironmentVariable("SSH_CONNECTION", previous);
                    Svc.Exec = saved;
                    foreach (var p in trees) Stop(p);
                }
            }),
            ("ssh-session-is-detected", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var copy = Path.Combine(root, "openssh");
                Directory.CreateDirectory(copy);
                foreach (var file in Directory.GetFiles(AppContext.BaseDirectory))
                    File.Copy(file, Path.Combine(copy, Path.GetFileName(file)));
                File.Move(Path.Combine(copy, Path.GetFileName(Exe())), Path.Combine(copy, "sshd-session.exe"));
                ProcessStartInfo Clean(string exe, params string[] args)
                {
                    var info = new ProcessStartInfo(exe, args);
                    info.Environment.Remove("SSH_CONNECTION");
                    info.Environment.Remove("SSH_CLIENT");
                    return info;
                }
                // 0 = in an SSH session; a process under an sshd is, whatever its environment says.
                Ensure(RunLauncher(Clean(Path.Combine(copy, "sshd-session.exe"), "--ssh-child", Exe())) == 0, "missed an sshd ancestor");
                var withEnv = Clean(Exe(), "--ssh-session");
                withEnv.Environment["SSH_CLIENT"] = "192.0.2.1 50000 22";
                Ensure(RunLauncher(withEnv) == 0, "missed SSH_CLIENT");
                var (connection, client) = (Environment.GetEnvironmentVariable("SSH_CONNECTION"), Environment.GetEnvironmentVariable("SSH_CLIENT"));
                bool runner;
                try
                {
                    Environment.SetEnvironmentVariable("SSH_CONNECTION", null);
                    Environment.SetEnvironmentVariable("SSH_CLIENT", null);
                    runner = LegacyTask.InSshSession();
                }
                finally
                {
                    Environment.SetEnvironmentVariable("SSH_CONNECTION", connection);
                    Environment.SetEnvironmentVariable("SSH_CLIENT", client);
                }
                Ensure(RunLauncher(Clean(Exe(), "--ssh-session")) == (runner ? 0 : 1), "a plain child disagreed with its parent");
            }),
            ("ssh-ancestor-walk-passes-unreadable-start-times", () =>
            {
                var t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                bool Walk(Dictionary<int, (int Parent, string Name, int? Minute)> table) => LegacyTask.HasSshdAncestor(10,
                    pid => table.TryGetValue(pid, out var e) ? (e.Parent, e.Name) : null,
                    pid => table.TryGetValue(pid, out var e) && e.Minute is { } m ? t.AddMinutes(m) : null);
                // An elevated or other user's parent hides its start time; the sshd above it still counts.
                Ensure(Walk(new() { [10] = (20, "dtssh.exe", 30), [20] = (30, "pwsh.exe", null), [30] = (4, "sshd-session.exe", 5) }),
                    "stopped at an unreadable start time");
                // The newest readable time below still exposes a reused parent ID.
                Ensure(!Walk(new() { [10] = (20, "dtssh.exe", 30), [20] = (30, "pwsh.exe", null), [30] = (4, "sshd.exe", 40) }),
                    "trusted an sshd that started after the caller");
                Ensure(!Walk(new() { [10] = (20, "dtssh.exe", 30), [20] = (30, "pwsh.exe", 20), [30] = (4, "sshd.exe", 25) }),
                    "trusted an sshd that started after a readable ancestor");
                Ensure(!Walk(new() { [10] = (20, "dtssh.exe", 30), [20] = (21, "a.exe", null), [21] = (20, "b.exe", null) }),
                    "a parent cycle");
                Ensure(!Walk(new() { [10] = (20, "dtssh.exe", null), [20] = (4, "sshd.exe", 5) }), "own start time unreadable");
                Ensure(Walk(new() { [10] = (20, "dtssh.exe", 30), [20] = (4, "SSHD.EXE", 5) }), "a direct sshd parent");
            }),
            ("task-registration-failure-cleans-only-new-file", () =>
            {
                var saved = Svc.Exec;
                var cfg = new ServiceConfig(Path.Combine(root, "dtssh.exe"), ["--persist"], []);
                var original = WriteTask(root);
                var before = File.ReadAllBytes(original);
                try { SchtasksManager.WriteXml(original, cfg); throw new InvalidOperationException("overwrote existing XML"); }
                catch (IOException) { }
                Ensure(before.SequenceEqual(File.ReadAllBytes(original)), "existing file changed");
                string? staged = null;
                try
                {
                    Svc.Exec = (_, args) =>
                    {
                        if (args[0] == "/Create") staged = args[Array.IndexOf(args, "/XML") + 1];
                        return new ProcResult(1, "", "");
                    };
                    new SchtasksManager(_ => null).Install(cfg);
                    throw new InvalidOperationException("registration failure was ignored");
                }
                catch (DtsshException) { Ensure(staged is not null && !File.Exists(staged), "staged XML was not removed"); }
                finally { Svc.Exec = saved; }
            }),
            ("task-install-leaves-current-task-when-replacement-fails", () =>
            {
                var saved = Svc.Exec;
                var calls = new List<string>();
                try
                {
                    // Nothing is turned off first: a current task runs on until /Create replaces it.
                    Svc.Exec = (_, a) => { calls.Add(a[0]); return new ProcResult(a[0] == "/Create" ? 1 : 0, "", ""); };
                    try
                    {
                        new SchtasksManager(_ => TaskXml(TaskData(root, "--task-noop"))).Install(new ServiceConfig(Path.Combine(root, "dtssh.exe"), ["--persist"], []));
                        throw new InvalidOperationException("a failed /Create was reported as success");
                    }
                    catch (DtsshException) { }
                    Equal(["/Create"], calls);
                }
                finally { Svc.Exec = saved; }
            }),
            ("unreadable-legacy-definition-fails-closed", () =>
            {
                var task = new SchtasksManager(_ => TaskXml("--headless cmd.exe /c Jos\uFFFD", raw: true));
                var saved = Svc.Exec;
                Svc.Exec = (_, _) => throw new InvalidOperationException("modified the unreadable task");
                try
                {
                    foreach (Action op in new Action[] { task.Stop, task.Uninstall,
                        () => task.Install(new ServiceConfig(Exe(), ["--task-noop"], [])) })
                    {
                        try { op(); throw new InvalidOperationException("accepted damaged arguments"); }
                        catch (DtsshException e) when (e.Message.Contains("sign out or restart Windows")) { }
                    }
                }
                finally { Svc.Exec = saved; }
            }),
            ("task-utf16-bom", () =>
            {
                var path = WriteTask(root);
                var bytes = File.ReadAllBytes(path);
                Ensure(bytes.Length >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe, "Task XML needs a UTF-16LE BOM");
                Ensure(Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2)
                    .StartsWith("<?xml version=\"1.0\" encoding=\"UTF-16\"?>", StringComparison.Ordinal),
                    "Task XML declaration does not match its encoding");
            }),
            ("task-xml-description", () =>
            {
                var doc = XDocument.Load(WriteTask(root));
                Ensure(doc.Root?.Element(TaskNs + "RegistrationInfo")?.Element(TaskNs + "Description")?.Value == Description,
                    "Task XML description did not preserve U+2014");
            }),
            ("task-xml-arguments", () =>
            {
                var arguments = TaskArguments(XDocument.Load(WriteTask(root)));
                var prefix = $"--headless \"{Path.Combine(root, "tool & host.exe")}\" {ServiceTask.Verb} ";
                Ensure(arguments.StartsWith(prefix, StringComparison.Ordinal), "Task action changed: " + arguments);
                var data = arguments[prefix.Length..];
                Ensure(Regex.IsMatch(data, "^[A-Za-z0-9_-]+$"), "Task data is not base64url: " + data);
                var launch = ServiceTask.Decode(data);
                Equal(["--persist", "--approval", "auto", "--port", "2222", "--user", "A&B", "--alias", "my host", "--tunnel", TunnelId], launch.Args);
                Equal(["DTSSH_SERVICE=1"], launch.Env.Where(e => e.Key == "DTSSH_SERVICE").Select(e => e.Key + "=" + e.Value));
                Ensure(launch.Log == ServiceManager.LogPath(), "Task log path changed: " + launch.Log);
            }),
            ("task-logon-trigger-names-installer", () =>
            {
                // A logon trigger without a UserId fires for any user, which only an administrator may register.
                var triggers = XDocument.Load(WriteTask(root)).Root?.Element(TaskNs + "Triggers")?.Elements().ToList() ?? [];
                var user = triggers is [var t] && t.Name == TaskNs + "LogonTrigger" ? t.Element(TaskNs + "UserId")?.Value : null;
                if (OperatingSystem.IsWindows())
                {
                    using var me = System.Security.Principal.WindowsIdentity.GetCurrent();
                    Ensure(user == me.User?.Value, $"Logon trigger names {user ?? "no user"}, not {me.User}");
                }
                else Ensure(!string.IsNullOrEmpty(user), "Logon trigger names no user");
            }),
            ("task-command-line-fits-windows", () =>
            {
                // Task Scheduler starts the quoted conhost path, a space and the arguments, and CreateProcess
                // refuses 32,767 characters with the NUL. Base64url grows one or two characters a byte, so
                // for exe names a character apart, the longest fitting line is 32,766 for at least one.
                var longest = new List<int>();
                foreach (var name in new[] { "dtssh.exe", "dtssh1.exe" })
                {
                    int? Length(int pathLength)
                    {
                        var path = Path.Combine(root, Guid.NewGuid().ToString("N") + ".xml");
                        try { SchtasksManager.WriteXml(path, new ServiceConfig(Path.Combine(root, name), ["--persist"], ["PATH=" + new string('p', pathLength)])); }
                        catch (DtsshException e) when (e.Message.Contains("shorten PATH", StringComparison.Ordinal))
                        {
                            Ensure(!File.Exists(path), "a refused task left its file");
                            return null;
                        }
                        var exec = XDocument.Load(path).Root!.Element(TaskNs + "Actions")!.Element(TaskNs + "Exec")!;
                        return exec.Element(TaskNs + "Command")!.Value.Length + 3 + exec.Element(TaskNs + "Arguments")!.Value.Length;
                    }
                    var (fits, fails) = (0, 40000);
                    Ensure(Length(fits) is not null && Length(fails) is null, $"{name}: no limit between 0 and 40000 characters of PATH");
                    while (fails - fits > 1)
                    {
                        var mid = (fits + fails) / 2;
                        if (Length(mid) is null) fails = mid; else fits = mid;
                    }
                    longest.Add(Length(fits)!.Value);
                }
                Ensure(longest.All(l => l is 32765 or 32766) && longest.Contains(32766), $"longest command lines: {string.Join(", ", longest)}");
            }),
            ("task-install-checks-command-line-first", () =>
            {
                var saved = Svc.Exec;
                var touched = new List<string>();
                try
                {
                    Svc.Exec = (name, a) => { touched.Add(name + " " + a[0]); return new ProcResult(0, "", ""); };
                    var task = new SchtasksManager(name => { touched.Add("read " + name); return null; });
                    try
                    {
                        task.Install(new ServiceConfig(Path.Combine(root, "dtssh.exe"), ["--persist"], ["PATH=" + new string('p', 40000)]));
                        throw new InvalidOperationException("installed a task Windows can't start");
                    }
                    catch (DtsshException e) when (e.Message.Contains("PATH (40000 characters)", StringComparison.Ordinal)) { }
                    Ensure(touched.Count == 0, "touched the scheduler first: " + string.Join("; ", touched));
                }
                finally { Svc.Exec = saved; }
            }),
            ("task-rejects-expandable-exe", () =>
            {
                try { SchtasksManager.WriteXml(Path.Combine(root, "bad.xml"), new ServiceConfig(Path.Combine(root, "%TEMP%.exe"), [], [])); }
                catch (DtsshException e) when (e.Message.Contains("% or", StringComparison.Ordinal)) { return; }
                throw new InvalidOperationException("Expected % in the executable path to be rejected");
            }),
            ("task-launcher-environment-log-and-exit-code", () =>
            {
                var exe = Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "ServiceInstall.exe" : "ServiceInstall");
                var output = Path.Combine(root, "environment.txt");
                var home = Path.Combine(root, "a' \u2019 \u2018 \u201a \u201b & %DTSSH_SERVICE% ! ^ $(not-a-command) " + NonAscii);
                var tool = Path.Combine(root, "tool ^ & %.exe");
                var search = Environment.GetEnvironmentVariable("PATH")!;
                var path = Path.Combine(root, "run.xml");
                SchtasksManager.WriteXml(path, new ServiceConfig(exe, ["--task-env", output],
                    ["DTSSH_HOME=" + home, "DTSSH_DEVTUNNEL=" + tool, "PATH=" + search]));
                var doc = XDocument.Load(path);
                var arguments = TaskArguments(doc);
                var runs = new List<ProcessStartInfo> { new(exe) { ArgumentList = { ServiceTask.Verb, arguments.Split(' ').Last() } } };
                // conhost --headless passes the rest of its command line to the child; conhost itself is not run here.
                var quoted = $"--headless \"{exe}\" ";
                Ensure(arguments.StartsWith(quoted, StringComparison.Ordinal), "Task action changed: " + arguments);
                if (OperatingSystem.IsWindows()) runs.Add(new ProcessStartInfo(exe, arguments[quoted.Length..]));
                foreach (var info in runs)
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(ServiceManager.LogPath())!);
                    File.WriteAllText(ServiceManager.LogPath(), "earlier\n");
                    File.Delete(output);
                    Ensure(RunLauncher(info, root) == 3, "Launcher did not return the host exit code: " + info.FileName);
                    Equal(["1", home, tool, search], File.ReadAllLines(output, Encoding.UTF8));
                    var log = new UTF8Encoding(false, true).GetString(File.ReadAllBytes(ServiceManager.LogPath()));
                    Ensure(log.StartsWith("earlier\n", StringComparison.Ordinal) &&
                        log.Contains("service-fixture " + NonAscii, StringComparison.Ordinal) &&
                        log.Contains("fixture-error " + NonAscii, StringComparison.Ordinal), "log: " + log);
                }
            }),
            ("task-launcher-rejects-invalid-data", () =>
            {
                var exe = Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "ServiceInstall.exe" : "ServiceInstall");
                var marker = Path.Combine(root, "marker.txt");
                var log = JsonEncode(ServiceManager.LogPath());
                var args = $"[\"--task-env\",{JsonEncode(marker)}]";
                string Data(string json) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json));
                var cases = new (string Name, string[] Args)[]
                {
                    ("not base64", [ServiceTask.Verb, "@@@"]),
                    ("array root", [ServiceTask.Verb, Data("[]")]),
                    ("missing log", [ServiceTask.Verb, Data($"{{\"v\":1,\"env\":[],\"args\":{args}}}")]),
                    ("relative log", [ServiceTask.Verb, Data($"{{\"v\":1,\"log\":\"host.log\",\"env\":[],\"args\":{args}}}")]),
                    ("empty env name", [ServiceTask.Verb, Data($"{{\"v\":1,\"log\":{log},\"env\":[\"=x\"],\"args\":{args}}}")]),
                    ("NUL in env", [ServiceTask.Verb, Data($"{{\"v\":1,\"log\":{log},\"env\":[\"A\\u0000B=x\"],\"args\":{args}}}")]),
                    ("unknown property", [ServiceTask.Verb, Data($"{{\"v\":1,\"log\":{log},\"env\":[],\"args\":{args},\"x\":1}}")]),
                    ("duplicate version", [ServiceTask.Verb, Data($"{{\"v\":1,\"v\":1,\"log\":{log},\"env\":[],\"args\":{args}}}")]),
                    ("future version", [ServiceTask.Verb, Data($"{{\"v\":2,\"log\":{log},\"env\":[],\"args\":{args}}}")]),
                    ("null argument", [ServiceTask.Verb, Data($"{{\"v\":1,\"log\":{log},\"env\":[],\"args\":[\"--task-env\",null]}}")]),
                    ("extra launcher argument", [ServiceTask.Verb, Data($"{{\"v\":1,\"log\":{log},\"env\":[],\"args\":{args}}}"), "x"]),
                };
                Ensure(RunLauncher(new ProcessStartInfo(exe) { ArgumentList = { ServiceTask.Verb, Data($"{{\"v\":1,\"log\":{log},\"env\":[],\"args\":{args}}}") } }, root) == 3 &&
                    File.Exists(marker), "Valid control data did not run the host");
                foreach (var (name, caseArgs) in cases)
                {
                    File.Delete(marker);
                    var info = new ProcessStartInfo(exe);
                    foreach (var a in caseArgs) info.ArgumentList.Add(a);
                    Ensure(RunLauncher(info, root) == 2 && !File.Exists(marker), "Launcher accepted " + name);
                }
            }),
            ("log-decodes-utf8", () =>
                Ensure(Svc.DecodeLog(Encoding.UTF8.GetBytes("a " + NonAscii + "\nb\n"), false) == "a " + NonAscii + "\nb\n",
                    "UTF-8 log text changed")),
            ("log-decodes-legacy-utf16-then-utf8", () =>
            {
                var bytes = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes("old \u2713 line\r\nnext\r\n"))
                    .Concat(Encoding.UTF8.GetBytes("new " + NonAscii + "\n")).ToArray();
                var text = Svc.DecodeLog(bytes, false);
                Ensure(text == "old \u2713 line\r\nnext\r\nnew " + NonAscii + "\n", "Mixed log: " + text);
            }),
            ("log-decodes-legacy-console-code-page", () =>
            {
                var text = Svc.DecodeLog([.. Encoding.ASCII.GetBytes("caf"), 0x82, (byte)'\n'], false);
                if (!OperatingSystem.IsWindows()) { Ensure(text == "caf\ufffd\n", "Invalid UTF-8: " + text); return; }
                if (GetOEMCP() is not (437 or 850)) { Console.WriteLine($"  (skipped: OEM code page {GetOEMCP()})"); return; }
                Ensure(text == "caf\u00e9\n", "OEM log: " + text);
            }),
            ("log-tail-starts-at-a-line", () =>
            {
                var path = Path.Combine(root, "tail.log");
                var body = string.Concat(Enumerable.Repeat(NonAscii + " \u00e9\u00e9\u00e9\n", 2000)) + "last " + NonAscii;
                var last = "";
                for (var pad = ""; last.Length == 0; pad += "x")
                {
                    var bytes = Encoding.UTF8.GetBytes(body + pad + "\n");
                    if ((bytes[^(16 * 1024)] & 0xc0) != 0x80) continue;
                    File.WriteAllBytes(path, bytes);
                    last = "last " + NonAscii + pad + "\n";
                }
                var previous = Console.Error;
                var captured = new StringWriter();
                Console.SetError(captured);
                try { Svc.TailFile(path); }
                finally { Console.SetError(previous); }
                var text = captured.ToString();
                Ensure(!text.Contains('\ufffd') && text.EndsWith(last, StringComparison.Ordinal) &&
                    text.Split('\n')[1] == NonAscii + " \u00e9\u00e9\u00e9", "Tail: " + text[..Math.Min(200, text.Length)]);
            }),
        };

        foreach (var value in new[] { "true", "false", "0", "no", "off", "1" })
        {
            tests.Add(($"persist-{value}", () =>
            {
                if (value is "false" or "0" or "no" or "off")
                    Reject(["--persist=" + value, "--tunnel", TunnelId], "services always persist; omit --persist=" + value);
                else
                    Tunnel(["--persist=" + value, "--tunnel", TunnelId]);
            }));
            tests.Add(($"booleans-{value}", () =>
            {
                var options = ServiceInstallOptions.Parse(["--system-sshd=" + value, "--no-wsl-boot=" + value]);
                var expected = value is not ("false" or "0" or "no" or "off");
                Ensure(options.HostArgs.Contains("--system-sshd") == expected, "system-sshd boolean changed");
                Ensure(options.NoWslBoot == expected, "no-wsl-boot boolean changed");
            }));
        }
        foreach (var name in new[] { "approval", "port", "user", "alias", "tunnel", "expiration" })
        {
            tests.Add(($"missing-{name}", () => Reject(["--" + name], $"--{name} requires a value")));
            tests.Add(($"empty-{name}", () => Reject(["--" + name + "="], $"--{name} requires a value")));
            tests.Add(($"empty-next-{name}", () => Reject(["--" + name, ""], $"--{name} requires a value")));
            tests.Add(($"flag-as-{name}", () => Reject(["--" + name, "--persist"], $"--{name} requires a value")));
        }

        tests.AddRange(LaunchdTests.All(root));
        tests.AddRange(SystemdTests.All(root));
        var failures = 0;
        foreach (var (name, run) in tests)
        {
            var errors = new List<string>();
            try { run(); }
            catch (Exception e) { errors.Add(e.Message); }
            // A test whose cleanup couldn't end its fixtures fails too.
            errors.AddRange(CleanupErrors.Select(c => "cleanup: " + c));
            CleanupErrors.Clear();
            if (errors.Count == 0) Console.WriteLine($"PASS {name}");
            else { failures++; Console.Error.WriteLine($"FAIL {name}: {string.Join("; ", errors)}"); }
        }
        Console.WriteLine($"{tests.Count - failures} passed; {failures} failed; {tests.Count} total");
        return failures == 0 ? 0 : 1;
    }

    private static void Tunnel(string[] args)
    {
        var hostArgs = ServiceInstallOptions.Parse(args).HostArgs;
        Equal(["--persist", "--approval", "auto", "--port", "2222", "--tunnel", TunnelId], hostArgs);
    }

    private static void Reject(string[] args, string message)
    {
        try { ServiceInstallOptions.Parse(args); }
        catch (ArgumentException e) when (e.Message == message) { return; }
        throw new InvalidOperationException("Expected error: " + message);
    }

    private static string WriteTask(string root)
    {
        var options = ServiceInstallOptions.Parse(["--persist", "--tunnel", TunnelId, "--user", "A&B", "--alias", "my host"]);
        var path = Path.Combine(root, Guid.NewGuid().ToString("N") + ".xml");
        SchtasksManager.WriteXml(path, new ServiceConfig(
            Path.Combine(root, "tool & host.exe"), options.HostArgs, []));
        return path;
    }

    private static string TaskArguments(XDocument doc) =>
        doc.Root?.Element(TaskNs + "Actions")?.Element(TaskNs + "Exec")?.Element(TaskNs + "Arguments")?.Value
            ?? throw new InvalidOperationException("Task action arguments are missing");

    private static async Task<int> FixtureHostAsync(string[] args)
    {
        if (args is ["--task-wait" or "--task-hang" or "--task-block", var marker, ..])
        {
            // Stands in for a host and its sshd child; with a task name, the child uninstalls it.
            using var child = Process.Start(args is [_, _, var task]
                ? new ProcessStartInfo(Exe()) { ArgumentList = { "--probe", task, "uninstall" }, UseShellExecute = false }
                : new ProcessStartInfo(Exe(), "--task-sleep") { UseShellExecute = false })!;
            if (args[0] == "--task-block") HostShutdown.StopRequested.Register(() => Thread.Sleep(Timeout.Infinite));
            // In the task's log too, so a test can check that the next host doesn't overwrite them.
            Console.WriteLine($"fixture started {Environment.ProcessId}");
            File.AppendAllText(marker, $"started {Environment.ProcessId} {child.Id}\n");
            if (args[0] != "--task-wait") await Task.Delay(Timeout.Infinite);
            using var cts = new CancellationTokenSource();
            var stopping = await HostShutdown.WaitForShutdownAsync((done, _) => done, cts);
            child.Kill();
            child.WaitForExit();
            Console.WriteLine($"fixture stopped {Environment.ProcessId}");
            File.AppendAllText(marker, $"stopped {Environment.ProcessId} {stopping}\n");
            return 0;
        }
        // Ends on its own twice, as a failing host would: it throws on its first run and returns 7
        // on its second; later runs wait to be stopped. Each run adds a line to the file.
        if (args is ["--task-exit", var runs])
        {
            Console.WriteLine("fixture ran");
            File.AppendAllText(runs, $"ran {Environment.ProcessId}\n");
            switch (ReadLines(runs)!.Length)
            {
                case 1: throw new DtsshException("fixture host failed");
                case 2: return 7;
            }
            using var cts = new CancellationTokenSource();
            await HostShutdown.WaitForShutdownAsync((done, _) => done, cts);
            return 0;
        }
        if (args is not ["--task-env", var destination]) return 9;
        File.WriteAllLines(destination, new[] { "DTSSH_SERVICE", "DTSSH_HOME", "DTSSH_DEVTUNNEL", "PATH" }
            .Select(k => Environment.GetEnvironmentVariable(k) ?? "<missing>"));
        Console.WriteLine("service-fixture " + NonAscii);
        Console.Error.WriteLine("fixture-error " + NonAscii);
        return 3;
    }

    private static string Exe() =>
        Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "ServiceInstall.exe" : "ServiceInstall");

    private static string TaskData(string root, params string[] args) =>
        ServiceTask.Encode(["DTSSH_HOME=" + root], args, Path.Combine(root, "task.log"));

    // waiting gets the launcher's ID once it waits for the lock; pause holds it just before it would
    // start the host, writing its ID to pause.reached, until pause.go exists; with restartDelay, the
    // launcher restarts a host that exits after that long.
    private static Process StartTask(string data, bool viaParent, string? waiting = null, string? pause = null,
        TimeSpan? restartDelay = null)
    {
        var info = viaParent
            ? new ProcessStartInfo(Exe()) { ArgumentList = { "--task-parent", data } }
            : new ProcessStartInfo(Exe()) { ArgumentList = { ServiceTask.Verb, data } };
        if (waiting is not null) info.Environment["DTSSH_TEST_WAITING"] = waiting;
        if (pause is not null) info.Environment["DTSSH_TEST_BEFORE_HOST"] = pause;
        if (restartDelay is { } delay)
        {
            info.Environment["DTSSH_TEST_RESTARTS"] = int.MaxValue.ToString();
            info.Environment["DTSSH_TEST_RESTART_DELAY_MS"] = ((int)delay.TotalMilliseconds).ToString();
        }
        info.UseShellExecute = false;
        return Process.Start(info)!;
    }

    // Waits until the file, shared with a host still writing it, contains text.
    private static void WaitText(string path, string text)
    {
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < TimeSpan.FromSeconds(20))
        {
            try { if (ReadShared(path).Contains(text, StringComparison.Ordinal)) return; }
            catch (IOException) { }
            Thread.Sleep(100);
        }
        throw new InvalidOperationException($"timed out waiting for \"{text}\" in {path}");
    }

    private static string[] WaitLines(string marker, int count)
    {
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < TimeSpan.FromSeconds(20))
        {
            if (ReadLines(marker) is { } lines && lines.Length >= count) return lines;
            Thread.Sleep(100);
        }
        throw new InvalidOperationException($"timed out waiting for {count} lines in {marker}");
    }

    // Complete lines only; shares the file with the fixture host appending to it.
    private static string[]? ReadLines(string marker)
    {
        try
        {
            using var stream = new FileStream(marker, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var lines = new StreamReader(stream).ReadToEnd().Split('\n');
            return lines[..^1];
        }
        catch (IOException) { return null; }
    }

    private static bool Exited(int pid, int wait = 10000)
    {
        try { using var p = Process.GetProcessById(pid); return p.WaitForExit(wait); }
        catch (ArgumentException) { return true; }
    }

    // The whole file, shared with a host still writing it.
    private static string ReadShared(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return new StreamReader(stream).ReadToEnd();
    }

    private static void InOrder(string text, params string[] parts)
    {
        var at = 0;
        foreach (var part in parts)
        {
            var i = text.IndexOf(part, at, StringComparison.Ordinal);
            Ensure(i >= 0, $"\"{part}\" missing or out of order in:\n{text}");
            at = i + part.Length;
        }
    }

    // A process whose exit code the test can read after it exits, which a bare ID can't promise.
    private static Process Hold(int pid)
    {
        var p = Process.GetProcessById(pid);
        _ = p.SafeHandle;
        return p;
    }

    // What Stop couldn't end, reported as its test's failure once every fixture has had its turn.
    private static readonly List<string> CleanupErrors = [];

    // Ends a fixture process the test holds, if it still runs.
    private static void Stop(Process? p)
    {
        if (p is null) return;
        try
        {
            if (!p.HasExited)
            {
                p.Kill(entireProcessTree: true);
                if (!p.WaitForExit(10000)) CleanupErrors.Add($"fixture process {p.Id} survived its kill");
            }
        }
        catch (InvalidOperationException) { }
        // Kill reports a tree it couldn't end in full as an AggregateException.
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or AggregateException)
        {
            CleanupErrors.Add($"could not end fixture process {p.Id}: {e.Message}");
        }
        finally { p.Dispose(); }
    }

    private static void WaitFor(string file)
    {
        var clock = Stopwatch.StartNew();
        while (!File.Exists(file))
        {
            if (clock.Elapsed > TimeSpan.FromSeconds(20)) throw new InvalidOperationException($"timed out waiting for {file}");
            Thread.Sleep(50);
        }
    }

    private static string TaskXml(string value, bool raw = false, string command = "C:\\Windows\\System32\\conhost.exe")
    {
        var arguments = raw ? value : $"--headless \"C:\\dtssh\\dtssh.exe\" {ServiceTask.Verb} {value}";
        return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task xmlns=\"" + TaskNs.NamespaceName + "\"><Settings>" +
            "<MultipleInstancesPolicy>StopExisting</MultipleInstancesPolicy></Settings><Actions Context=\"Author\"><Exec>" +
            $"<Command>{Svc.XmlEsc(command)}</Command>" +
            $"<Arguments>{Svc.XmlEsc(arguments)}</Arguments></Exec></Actions></Task>";
    }

    // An older task's action, as those versions rendered it: v0.1.0-v0.2.1 ran
    // `cmd.exe /c "<host> >> log"`; v0.2.2-v0.3.0 ran `conhost --headless cmd.exe /d /s /c "..."`.
    private static (string Command, string Cmd, string Arguments) LegacyAction(string marker, string log, string extra, bool direct)
    {
        static string Q(string s) => s.Contains(' ') ? $"\"{s}\"" : s;
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        if (direct)
        {
            var cmd = $"/c \"{Q(Exe())} --task-legacy {Q(marker)}{extra} >> \"{log}\" 2>&1\"";
            return ("cmd.exe", cmd, cmd);
        }
        var wrapped = $"/d /s /c \"{Q(Exe())} --task-legacy {Q(marker)}{extra} >> \"{log}\" 2>&1\"";
        return (Path.Combine(system, "conhost.exe"), wrapped, "--headless cmd.exe " + wrapped);
    }

    // An older task's tree, outside Task Scheduler. Returns its task XML, its launcher and its host.
    private static (string Xml, Process Launcher, int Host) StartLegacy(string root, string name, List<Process> trees,
        bool direct = false, string extra = "")
    {
        var marker = Path.Combine(root, name + ".txt");
        var (command, _, arguments) = LegacyAction(marker, Path.Combine(root, name + ".log"), extra, direct);
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var launcher = Process.Start(new ProcessStartInfo(Path.Combine(system, direct ? "cmd.exe" : "conhost.exe"), arguments)
        { UseShellExecute = false, CreateNoWindow = true })!;
        trees.Add(launcher);
        var host = int.Parse(WaitLines(marker, 1)[0].Split(' ')[1]);
        trees.Add(Hold(host));
        return (TaskXml(arguments, raw: true, command), launcher, host);
    }

    private static int RunLauncher(ProcessStartInfo info, string? root = null)
    {
        info.UseShellExecute = false;
        info.Environment.Remove("DTSSH_SERVICE");
        if (root is not null) Isolate(info, root);
        using var p = Process.Start(info) ?? throw new InvalidOperationException("Launcher did not start");
        if (!p.WaitForExit(20000)) { p.Kill(entireProcessTree: true); throw new InvalidOperationException("Launcher timed out"); }
        return p.ExitCode;
    }

    // A launcher whose task carries no DTSSH_HOME keeps its lock and state in the default
    // folders, which may be a real service host's, so these stand in for them.
    private static void Isolate(ProcessStartInfo info, string root)
    {
        foreach (var name in new[] { "LOCALAPPDATA", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME" })
            info.Environment[name] = Path.Combine(root, "default-" + name.ToLowerInvariant());
    }

    private static string JsonEncode(string value) =>
        "\"" + System.Text.Encodings.Web.JavaScriptEncoder.Default.Encode(value) + "\"";

    [DllImport("kernel32.dll")]
    private static extern uint GetOEMCP();

    private static async Task CliSmokeAsync(string root, string exe)
    {
        if (!File.Exists(exe)) throw new FileNotFoundException("CLI binary is missing", exe);
        var blockedHome = Path.Combine(root, "blocked-home");
        File.WriteAllText(blockedHome, "not a directory");
        var cases = new (string[] Args, int ExitCode, string Message)[]
        {
            (["--help"], 0, "services always persist"),
            (["-h"], 0, "services always persist"),
            (["help"], 0, "services always persist"),
            (["--persist", "--tunnel"], 1, "dtssh: --tunnel requires a value"),
            (["--typo", "--tunnel", TunnelId], 1, "dtssh: unknown option \"--typo\""),
            (["--tunnel", TunnelId, "extra"], 1, "dtssh: unexpected argument \"extra\""),
            (["--user", "--tunnel", TunnelId], 1, "dtssh: --user requires a value"),
            (["--port", "abc"], 1, "dtssh: --port requires an integer"),
            (["--tunnel="], 1, "dtssh: --tunnel requires a value"),
            (["--persist=false"], 1, "dtssh: services always persist; omit --persist=false"),
            (["--persist=0"], 1, "dtssh: services always persist; omit --persist=0"),
            (["--persist=no"], 1, "dtssh: services always persist; omit --persist=no"),
            (["--persist=off"], 1, "dtssh: services always persist; omit --persist=off"),
        };
        foreach (var test in cases)
        {
            var start = new ProcessStartInfo(Path.GetFullPath(exe))
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            // If validation regresses, directory creation fails before any real
            // tool download or service installation can occur.
            start.Environment["DTSSH_HOME"] = blockedHome;
            start.ArgumentList.Add("service");
            start.ArgumentList.Add("install");
            foreach (var arg in test.Args) start.ArgumentList.Add(arg);
            using var child = Process.Start(start) ?? throw new InvalidOperationException("CLI did not start");
            var stdout = child.StandardOutput.ReadToEndAsync();
            var stderr = child.StandardError.ReadToEndAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try { await child.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                child.Kill(entireProcessTree: true);
                await child.WaitForExitAsync();
                throw new TimeoutException("CLI validation did not finish");
            }
            var output = await stdout;
            var errors = await stderr;
            Ensure(child.ExitCode == test.ExitCode && output.Length == 0 &&
                (test.ExitCode == 0 ? errors.Contains(test.Message, StringComparison.Ordinal) : errors.TrimEnd() == test.Message),
                $"CLI [{string.Join(' ', test.Args)}]: exit={child.ExitCode}, stdout={output}, stderr={errors}");
            Ensure(File.ReadAllText(blockedHome) == "not a directory", "CLI touched the blocked data root");
            Console.WriteLine($"PASS native CLI {string.Join(' ', test.Args)}: exit={child.ExitCode}, validated before setup");
        }
        var launcher = new ProcessStartInfo(Path.GetFullPath(exe), [ServiceTask.Verb, "@@@"])
            { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        launcher.Environment["DTSSH_HOME"] = blockedHome;
        using (var child = Process.Start(launcher) ?? throw new InvalidOperationException("CLI did not start"))
        {
            var stdout = child.StandardOutput.ReadToEndAsync();
            var stderr = child.StandardError.ReadToEndAsync();
            await child.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(15)).Token);
            var errors = await stderr;
            Ensure(child.ExitCode == 2 && (await stdout).Length == 0 &&
                errors.TrimEnd() == "dtssh: invalid service task; reinstall it with `dtssh service install`" &&
                File.ReadAllText(blockedHome) == "not a directory", $"Launcher: exit={child.ExitCode}, stderr={errors}");
        }
        Console.WriteLine($"PASS native CLI {ServiceTask.Verb} @@@: exit=2, rejected before setup");
        Console.WriteLine($"{cases.Length + 1} native CLI checks passed");
    }

    private static async Task SchedulerSmokeAsync(string root, bool requireStandardUser)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Task Scheduler requires Windows");
        if (requireStandardUser)
        {
            // An administrator token would hide what Task Scheduler refuses a standard user.
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var principal = new System.Security.Principal.WindowsPrincipal(identity);
            Ensure(!principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator),
                $"Scheduler smoke ran with an administrator token: {identity.Name}");
            Console.WriteLine($"PASS standard user: {identity.Name}, without administrator rights");
        }
        var path = WriteTask(root);
        var bytes = File.ReadAllBytes(path);
        Ensure(bytes.Length >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe, "Production task file has no UTF-16LE BOM");
        var doc = XDocument.Load(path);
        Ensure(doc.Root?.Element(TaskNs + "RegistrationInfo")?.Element(TaskNs + "Description")?.Value == Description,
            "Production task description is incorrect");
        var originalArguments = TaskArguments(doc);
        var launch = ServiceTask.Decode(originalArguments.Split(' ').Last());
        Ensure(launch.Args.SkipWhile(a => a != "--tunnel").Skip(1).FirstOrDefault() == TunnelId, "Production task lost tunnel");
        Console.WriteLine("PASS original production XML: UTF-16LE BOM, exact description, explicit tunnel");

        // Only the disabled, inert copy is registered. Never call Install here:
        // it overwrites and starts the real \dtssh-host task. The copy keeps its logon
        // trigger, which a standard user may register only for their own logon.
        doc.Root!.Element(TaskNs + "Settings")!.Element(TaskNs + "Enabled")!.Value = "false";
        var exec = doc.Root.Element(TaskNs + "Actions")!.Element(TaskNs + "Exec")!;
        var testExe = Environment.ProcessPath ?? throw new InvalidOperationException("Test executable is unavailable");
        exec.Element(TaskNs + "Command")!.Value = testExe;
        var inertArguments = "--task-noop " + originalArguments;
        if (Path.GetFileNameWithoutExtension(testExe).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            inertArguments = "\"" + System.Reflection.Assembly.GetExecutingAssembly().Location + "\" " + inertArguments;
        exec.Element(TaskNs + "Arguments")!.Value = inertArguments;
        var fixture = Path.Combine(root, "disabled-task.xml");
        using (var writer = System.Xml.XmlWriter.Create(fixture,
            new System.Xml.XmlWriterSettings { Encoding = Encoding.Unicode }))
            doc.Save(writer);

        var name = "\\dtssh-service-test-" + Guid.NewGuid().ToString("N");
        var created = false;
        try
        {
            await SchtasksAsync("/Create", "/TN", name, "/XML", fixture);
            created = true;
            // schtasks stdout uses a console code page. Read the registered
            // definition as a Unicode BSTR so that decoding cannot mask the result.
            var imported = XDocument.Parse(RegisteredTask.ReadXml(name)!);
            Ensure(imported.Root?.Element(TaskNs + "RegistrationInfo")?.Element(TaskNs + "Description")?.Value == Description,
                "Task Scheduler changed the description");
            Ensure(TaskArguments(imported) == inertArguments, "Task Scheduler changed the action arguments");
            Ensure(imported.Root?.Element(TaskNs + "Settings")?.Element(TaskNs + "Enabled")?.Value == "false",
                "Task Scheduler did not retain disabled state");
            // Task Scheduler stores the trigger's SID and reads it back as the account name.
            var triggers = imported.Root?.Element(TaskNs + "Triggers")?.Elements().ToList() ?? [];
            var user = triggers is [var t] && t.Name == TaskNs + "LogonTrigger" ? t.Element(TaskNs + "UserId")?.Value : null;
            using (var me = System.Security.Principal.WindowsIdentity.GetCurrent())
                Ensure(user is not null && (user == me.User?.Value || user.Equals(me.Name, StringComparison.OrdinalIgnoreCase)),
                    $"Task Scheduler changed the logon trigger: {user ?? "<none>"}");
            Console.WriteLine($"PASS scheduler roundtrip: {name}, exact description and tunnel arguments, disabled, logon trigger for this user");
        }
        finally
        {
            if (created)
            {
                await SchtasksAsync("/Delete", "/TN", name, "/F");
                var result = await Proc.RunAsync("schtasks.exe", ["/Query", "/TN", name, "/XML"]);
                Ensure(result.ExitCode == 1 && result.Stderr.Contains("cannot find", StringComparison.OrdinalIgnoreCase),
                    $"Could not confirm task removal: {result.ExitCode} {result.Stderr}");
                Console.WriteLine($"PASS scheduler cleanup: {name} is absent");
            }
        }
    }

    private static async Task<string> SchtasksAsync(params string[] args)
    {
        var result = await Proc.RunAsync("schtasks.exe", args);
        Ensure(result.Ok, $"schtasks {string.Join(' ', args)}: exit {result.ExitCode}\n{result.Stdout}{result.Stderr}");
        return result.Stdout;
    }

    [DllImport("libc")]
    private static extern uint getuid();

    // Real launchd with a throwaway label (never the real agent): stop must not relaunch,
    // start and restart must run one new host, uninstall must remove the agent.
    private static async Task LaunchdSmokeAsync(string root)
    {
        if (!OperatingSystem.IsMacOS()) throw new PlatformNotSupportedException("launchd requires macOS");
        var label = LaunchdManager.Label;
        LaunchdManager.Label = "com.bmiddha.dtssh-probe-" + Guid.NewGuid().ToString("N");
        var target = $"gui/{getuid()}/{LaunchdManager.Label}";
        var manager = new LaunchdManager();
        var launches = Path.Combine(root, "launches.txt");
        async Task<bool> Loaded() => (await Proc.RunAsync("launchctl", ["print", target])).Ok;
        // Waits for a new launch, then lets launchd settle (install's kickstart -k replaces
        // its RunAtLoad launch). Only the newest launch may still run.
        (int Pid, int Count) Launched(int atLeast)
        {
            WaitLines(launches, atLeast);
            Thread.Sleep(TimeSpan.FromSeconds(3));
            var pids = ReadLines(launches)!.Select(l => int.Parse(l.Split(' ')[1])).ToArray();
            Ensure(pids[..^1].All(p => Exited(p)), "an earlier host is still running");
            Ensure(!Exited(pids[^1], 0), "the host is not running");
            return (pids[^1], pids.Length);
        }
        void Quiet(int count, string step)
        {
            Thread.Sleep(TimeSpan.FromSeconds(8)); // ThrottleInterval is 5 s.
            Ensure(ReadLines(launches)?.Length == count, $"{step}: launchd relaunched the host");
        }
        try
        {
            // The agent runs this framework-dependent probe without `dotnet run`'s environment.
            var dotnet = Path.GetFullPath(Path.Combine(
                System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", ".."));
            manager.Install(new ServiceConfig(Exe(), ["--launchd-probe", launches],
                ["DTSSH_HOME=" + root, "DOTNET_ROOT=" + dotnet]));
            var (first, count) = Launched(1);
            Ensure(await Loaded(), "install did not load the agent");
            Console.WriteLine($"PASS launchd install: {target} loaded, host {first} running");

            manager.Stop();
            Ensure(Exited(first) && !await Loaded(), "stop left the host or agent");
            Quiet(count, "stop");
            Console.WriteLine("PASS launchd stop: host ended, agent unloaded, no relaunch");

            manager.Start();
            var (second, started) = Launched(count + 1);
            Ensure(started == count + 1 && await Loaded(), "start did not run one host");
            Console.WriteLine($"PASS launchd start: host {second} running");

            manager.Restart();
            var (third, restarted) = Launched(started + 1);
            Ensure(restarted == started + 1 && Exited(second) && await Loaded(), "restart did not replace the host");
            Console.WriteLine($"PASS launchd restart: host {second} replaced by {third}");

            manager.Uninstall();
            Ensure(Exited(third) && !await Loaded() && !File.Exists(manager.UnitPath()), "uninstall left the host or agent");
            Quiet(restarted, "uninstall");
            Console.WriteLine("PASS launchd uninstall: host ended, agent unloaded, plist removed, no relaunch");
        }
        finally
        {
            if (await Loaded()) await Proc.RunAsync("launchctl", ["bootout", target]);
            if (File.Exists(manager.UnitPath())) File.Delete(manager.UnitPath());
            await Proc.RunAsync("launchctl", ["enable", target]);
            LaunchdManager.Label = label;
        }
    }

    private static async Task LegacySchedulerSmokeAsync(string root)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        await LegacyShapeSmokeAsync(root, direct: false);
        await LegacyShapeSmokeAsync(root, direct: true);
    }

    // A throwaway task in an older shape: direct is v0.1.0-v0.2.1's cmd.exe command (with
    // --system-sshd here), otherwise v0.2.2-v0.3.0's conhost. Never the real task.
    private static async Task LegacyShapeSmokeAsync(string root, bool direct)
    {
        var name = "\\dtssh-probe-" + Guid.NewGuid().ToString("N");
        SchtasksManager.TaskName = name;
        var tag = direct ? "v0.1.0-v0.2.1 cmd.exe" : "v0.2.2-v0.3.0 conhost";
        var dir = Path.Combine(root, direct ? "direct" : "conhost");
        Directory.CreateDirectory(dir);
        var marker = Path.Combine(dir, "Jos\u00e9-\u65e5.txt");
        var (command, cmd, args) = LegacyAction(marker, Path.Combine(dir, "host.log"), " " + name + (direct ? " --system-sshd" : ""), direct);
        var path = WriteTask(root);
        var doc = XDocument.Load(path);
        doc.Root!.Element(TaskNs + "Triggers")!.Remove();
        doc.Descendants(TaskNs + "Command").Single().Value = command;
        doc.Descendants(TaskNs + "Arguments").Single().Value = args;
        // As 0.3.0 and earlier registered it: a second start is ignored while the host runs.
        doc.Descendants(TaskNs + "MultipleInstancesPolicy").Single().Value = "IgnoreNew";
        using (var writer = System.Xml.XmlWriter.Create(path, new System.Xml.XmlWriterSettings { Encoding = Encoding.Unicode }))
            doc.Save(writer);
        await SchtasksAsync("/Create", "/TN", name, "/XML", path);
        try
        {
            var before = RegisteredTask.ReadXml(name)!;
            Ensure(TaskArguments(XDocument.Parse(before)) == args, $"{tag}: lost Unicode in the registered task action");
            // IgnoreNew is Task Scheduler's default, so a definition without the setting has it too.
            var policy = XDocument.Parse(before).Descendants(TaskNs + "MultipleInstancesPolicy").SingleOrDefault()?.Value ?? "IgnoreNew";
            Ensure(policy == "IgnoreNew", $"{tag}: the old task's MultipleInstancesPolicy is {policy}, not IgnoreNew");
            await SchtasksAsync("/Run", "/TN", name);
            var lines = WaitLines(marker, 2);
            var host = int.Parse(lines[0].Split(' ')[1]);
            Ensure(lines[1] == LegacyTask.FromSsh && !Exited(host, 0) && RegisteredTask.ReadXml(name) == before,
                $"{tag}: install from its own tree changed or stopped the task: {lines[1]}");
            Console.WriteLine($"PASS {tag}: install from its own tree refused; task unchanged and host still running");
            Ensure(!LegacyTask.InSshSession(), "the probe itself runs over SSH; run it locally");
            var replacement = Path.Combine(dir, "new-host.txt");
            var cfg = new ServiceConfig(Exe(), ["--task-wait", replacement], ["DTSSH_HOME=" + dir]);
            // A replacement that can't be registered leaves the old task and its host as they were.
            var scheduler = Svc.Exec;
            Svc.Exec = (n, a) => a is ["/Create", ..] ? new ProcResult(1, "", "ERROR: injected\n") : scheduler(n, a);
            try { new SchtasksManager().Install(cfg); throw new InvalidOperationException($"{tag}: an injected /Create failure was ignored"); }
            catch (DtsshException e) when (e.Message.Contains("/Create", StringComparison.Ordinal)) { }
            finally { Svc.Exec = scheduler; }
            Ensure(!Exited(host, 500) && RegisteredTask.ReadXml(name) == before,
                $"{tag}: a failed replacement changed the old task or stopped its host");
            Console.WriteLine($"PASS {tag}: a failed replacement left the old task and its host running");
            if (!direct)
            {
                new SchtasksManager().Uninstall();
                Ensure(Exited(host) && RegisteredTask.ReadXml(name) is null, $"{tag}: host or task survived uninstall");
                Console.WriteLine($"PASS {tag}: Unicode arguments preserved; uninstall stopped the host and removed the task");
                return;
            }
            Environment.SetEnvironmentVariable("SSH_CONNECTION", "192.0.2.1 50000 127.0.0.1 22");
            try { new SchtasksManager().Install(cfg); throw new InvalidOperationException($"{tag}: --system-sshd host replaced over SSH"); }
            catch (DtsshException e) when (e.Message == LegacyTask.FromSsh) { }
            finally { Environment.SetEnvironmentVariable("SSH_CONNECTION", null); }
            Ensure(!Exited(host, 500) && RegisteredTask.ReadXml(name) == before, $"{tag}: refused SSH install changed the task or host");
            Console.WriteLine($"PASS {tag}: --system-sshd host not replaced from an SSH session; task unchanged and host still running");
            new SchtasksManager().Install(cfg);
            var started = WaitLines(replacement, 1);
            Ensure(Exited(host) && RegisteredTask.ReadXml(name)!.Contains(ServiceTask.Verb, StringComparison.Ordinal) &&
                started.Length == 1, $"{tag}: local install did not replace the old host with one new host");
            Console.WriteLine($"PASS {tag}: local install ended the old host and started one new host");
            new SchtasksManager().Uninstall();
            Ensure(Exited(int.Parse(started[0].Split(' ')[1])) && RegisteredTask.ReadXml(name) is null,
                $"{tag}: new host or task survived uninstall");
            Console.WriteLine($"PASS {tag}: uninstall stopped the new host and removed the task");
        }
        finally
        {
            if (RegisteredTask.ReadXml(name) is not null)
            {
                await Proc.RunAsync("schtasks.exe", ["/End", "/TN", name]);
                LegacyTask.End(direct ? null : args, cmd);
                await SchtasksAsync("/Delete", "/TN", name, "/F");
            }
        }
    }

    private static void Equal(IEnumerable<string> expected, IEnumerable<string> actual) =>
        Ensure(expected.SequenceEqual(actual, StringComparer.Ordinal),
            $"Expected [{string.Join(", ", expected)}], got [{string.Join(", ", actual)}]");

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
