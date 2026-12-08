using System.Diagnostics;
using System.Text;
using Dtssh.Auth;
using Dtssh.Commands;
using Dtssh.Infra;
using Dtssh.Keys;
using Dtssh.Service;
using Dtssh.Ssh;

// --system-sshd removes only the authorized_keys lines it adds. Offline: this program is
// also the devtunnel CLI stand-in and the ledger's owning processes.
internal static class Checks
{
    private const string AuthorizedKeysVariable = "DTSSH_TEST_AUTHORIZED_KEYS";
    private const string SnapshotVariable = "DTSSH_TEST_SNAPSHOT";
    private const string FailVariable = "DTSSH_TEST_DEVTUNNEL_FAIL";
    private const string HomeVariable = "DTSSH_TEST_HOMEDIR";

    // Lines a user might already have: plain keys, options, comments, a CRLF line, a blank line.
    private const string UserKeys =
        "# my keys\n" +
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl laptop\n" +
        "from=\"10.0.0.0/8\",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhP4ZtXqRaEzYKyLGzR0sXu2Sx2sbtTn86kNWMJ3aVU ci\r\n" +
        "\n" +
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 work\n";

    private static readonly Ed25519Identity Box = Identity(1, "dt-box");
    private static readonly Ed25519Identity Other = Identity(2, "dt-other");
    private static readonly Ed25519Identity Gone = Identity(3, "dt-gone");

    private static string root = "";
    private static string home = "";
    private static string data = "";

    private static async Task<int> Main(string[] args)
    {
        if (args.Length != 0) return Helper(args);

        root = Path.Combine(Path.GetTempPath(), "dtssh-systemsshd-" + Guid.NewGuid().ToString("N"));
        try
        {
            home = Path.Combine(root, "home");
            data = Path.Combine(root, "data");
            Paths.HomeOverride = home;
            Environment.SetEnvironmentVariable("DTSSH_HOME", data);
            Environment.SetEnvironmentVariable(HomeVariable, home);
            Environment.SetEnvironmentVariable("DTSSH_DEBUG", null);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", AppHost());
            Environment.SetEnvironmentVariable(AuthorizedKeysVariable, AuthorizedKeys());
            return await RunChecksAsync();
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"FAIL harness: {e}");
            return 1;
        }
        finally
        {
            Paths.HomeOverride = null;
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    // Child modes: --exit, --sleep, --hold <alias> (authorizes Box like a service); anything
    // else is a devtunnel command that snapshots authorized_keys and fails.
    private static int Helper(string[] args)
    {
        switch (args[0])
        {
            case "--exit": return 0;
            case "--sleep": Thread.Sleep(Timeout.Infinite); return 0;
            case "--hold":
                Paths.HomeOverride = Environment.GetEnvironmentVariable(HomeVariable);
                using (SystemAuthorizedKeys.Authorize(args[1], Box.PublicLine, persist: true))
                {
                    Console.Out.WriteLine("ready");
                    Console.Out.Flush();
                    Thread.Sleep(Timeout.Infinite);
                }
                return 0;
        }
        var snapshot = Environment.GetEnvironmentVariable(SnapshotVariable);
        var keys = Environment.GetEnvironmentVariable(AuthorizedKeysVariable);
        if (!string.IsNullOrEmpty(snapshot) && !string.IsNullOrEmpty(keys))
            File.WriteAllText(snapshot, File.Exists(keys) ? File.ReadAllText(keys) : "<missing>");
        Console.Error.WriteLine(args[0] == Environment.GetEnvironmentVariable(FailVariable)
            ? "stand-in: refused" : "stand-in: unexpected command");
        return 1;
    }

    private static async Task<int> RunChecksAsync()
    {
        var checks = new List<(string Name, Func<Task> Run)>
        {
            ("authorize-appends-tagged-line-and-stop-restores-file", () =>
            {
                Reset(UserKeys);
                using (var grant = SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: false))
                {
                    Same(Read(), UserKeys + Tagged(Box, "dt-box") + "\n");
                    Ensure(Ledger().Length == 1, "ledger: " + string.Join(" | ", Ledger()));
                }
                Same(Read(), UserKeys);
                Ensure(!File.Exists(LedgerPath()), "the ledger outlived its last entry");
                return Task.CompletedTask;
            }),
            ("authorize-keeps-a-last-line-without-newline-intact", () =>
            {
                var keys = UserKeys.TrimEnd('\n');
                Reset(keys);
                using (SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: false))
                    Same(Read(), keys + "\n" + Tagged(Box, "dt-box") + "\n");
                Same(Read(), keys + "\n");
                return Task.CompletedTask;
            }),
            ("authorize-creates-a-private-ssh-dir", () =>
            {
                Reset(null);
                using (SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: false))
                {
                    Same(Read(), Tagged(Box, "dt-box") + "\n");
                    if (!OperatingSystem.IsWindows())
                    {
                        Same(File.GetUnixFileMode(AuthorizedKeys()).ToString(), (UnixFileMode.UserRead | UnixFileMode.UserWrite).ToString());
                        Same(File.GetUnixFileMode(Path.GetDirectoryName(AuthorizedKeys())!).ToString(),
                            (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute).ToString());
                    }
                }
                Same(Read(), "");
                return Task.CompletedTask;
            }),
            ("revoke-is-idempotent", () =>
            {
                Reset(UserKeys);
                var grant = SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: false);
                grant.Dispose();
                File.AppendAllText(AuthorizedKeys(), Tagged(Box, "dt-box") + "\n");
                grant.Dispose();
                Same(Read(), UserKeys + Tagged(Box, "dt-box") + "\n");
                return Task.CompletedTask;
            }),
            ("start-removes-entries-of-hosts-that-are-gone", () =>
            {
                Reset(UserKeys + Tagged(Gone, "dt-gone") + "\n" + Tagged(Other, "dt-other") + "\n" + Tagged(Box, "dt-reused") + "\n");
                var dead = ExitedPid();
                var self = SelfStart();
                WriteLedger(
                    Row(dead, self, false, "dt-gone", Gone),
                    Row(Environment.ProcessId, self, false, "dt-other", Other),
                    // This pid, but another process's start time: the pid was reused.
                    Row(Environment.ProcessId, self - 60 * TimeSpan.TicksPerSecond, false, "dt-reused", Box));
                using (SystemAuthorizedKeys.Authorize("dt-new", Identity(4, "dt-new").PublicLine, persist: false))
                {
                    Same(Read(), UserKeys + Tagged(Other, "dt-other") + "\n" + Tagged(Identity(4, "dt-new"), "dt-new") + "\n");
                    Ensure(Ledger().Length == 2, "ledger: " + string.Join(" | ", Ledger()));
                }
                Same(Read(), UserKeys + Tagged(Other, "dt-other") + "\n");
                Same(string.Join("\n", Ledger()), Row(Environment.ProcessId, self, false, "dt-other", Other));
                return Task.CompletedTask;
            }),
            ("a-ledger-entry-without-its-line-is-dropped", () =>
            {
                // A host that died between recording its entry and appending its line.
                Reset(UserKeys);
                WriteLedger(Row(ExitedPid(), SelfStart(), false, "dt-gone", Gone));
                Same(SystemAuthorizedKeys.RemoveStale().ToString(), "0");
                Same(Read(), UserKeys);
                Ensure(!File.Exists(LedgerPath()), "the stale entry was kept");
                return Task.CompletedTask;
            }),
            ("a-restarted-service-reuses-its-line", () =>
            {
                Reset(UserKeys + Tagged(Box, "dt-box") + "\n");
                WriteLedger(Row(ExitedPid(), SelfStart(), true, "dt-box", Box));
                using (SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: true))
                {
                    Same(Read(), UserKeys + Tagged(Box, "dt-box") + "\n");
                    Ensure(Ledger().Length == 1, "ledger: " + string.Join(" | ", Ledger()));
                }
                Same(Read(), UserKeys);
                return Task.CompletedTask;
            }),
            ("two-hosts-sharing-a-key-keep-it-until-both-stop", async () =>
            {
                // A service restart can overlap the old and new processes.
                Reset(UserKeys);
                using var other = Start("--hold", "dt-box");
                var ready = await other.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30));
                Same(ready ?? "<eof>", "ready");
                using (SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: true))
                    Same(Read(), UserKeys + Tagged(Box, "dt-box") + "\n");
                Same(Read(), UserKeys + Tagged(Box, "dt-box") + "\n");
                // Killed outright, so the next cleanup takes the key back.
                other.Kill();
                await other.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
                Same(Read(), UserKeys + Tagged(Box, "dt-box") + "\n");
                Same(SystemAuthorizedKeys.RemoveStale().ToString(), "1");
                Same(Read(), UserKeys);
                Ensure(!File.Exists(LedgerPath()), "the killed host's entry was kept");
            }),
            ("hosts-with-different-aliases-are-independent", () =>
            {
                Reset(UserKeys);
                var box = SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: false);
                using (SystemAuthorizedKeys.Authorize("dt-other", Other.PublicLine, persist: false))
                {
                    box.Dispose();
                    Same(Read(), UserKeys + Tagged(Other, "dt-other") + "\n");
                }
                Same(Read(), UserKeys);
                return Task.CompletedTask;
            }),
            ("an-older-dtssh-line-for-this-key-is-adopted", () =>
            {
                // dtssh 0.2.4 appended the service's key as is; the service takes it back now.
                Reset(UserKeys + Box.PublicLine + "\n");
                var errors = CaptureErrors(() =>
                {
                    using (SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: true))
                        Same(Read(), UserKeys + Box.PublicLine + "\n");
                });
                Same(Read(), UserKeys);
                Ensure(!errors.Contains("older dtssh", StringComparison.Ordinal), "errors: " + errors);
                return Task.CompletedTask;
            }),
            ("unknown-older-dtssh-lines-are-kept-with-a-note", () =>
            {
                var keys = UserKeys + Other.PublicLine + "\n";
                Reset(keys);
                var errors = CaptureErrors(() =>
                {
                    using (SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: false)) { }
                });
                Same(Read(), keys);
                Ensure(errors.Contains("1 key(s) added by an older dtssh", StringComparison.Ordinal), "errors: " + errors);
                return Task.CompletedTask;
            }),
            ("a-users-own-line-with-the-key-is-never-touched", () =>
            {
                var keys = UserKeys + "no-port-forwarding " + Canonical(Box) + " my-own\n";
                Reset(keys);
                using (SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: false))
                    Same(Read(), keys);
                Same(Read(), keys);
                return Task.CompletedTask;
            }),
            ("edited-lines-are-left-alone", () =>
            {
                Reset(UserKeys);
                using (SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: false))
                {
                    var edited = Read().Replace(Tagged(Box, "dt-box"), "restrict " + Tagged(Box, "dt-box"), StringComparison.Ordinal);
                    File.WriteAllText(AuthorizedKeys(), edited);
                }
                Same(Read(), UserKeys + "restrict " + Tagged(Box, "dt-box") + "\n");
                return Task.CompletedTask;
            }),
            ("uninstall-cleanup-removes-service-entries-only", () =>
            {
                Reset(UserKeys + Tagged(Box, "dt-box") + "\n" + Tagged(Other, "dt-other") + "\n");
                var self = SelfStart();
                WriteLedger(Row(Environment.ProcessId, self, true, "dt-box", Box), Row(Environment.ProcessId, self, false, "dt-other", Other));
                Same(SystemAuthorizedKeys.RemoveStale().ToString(), "0");
                Same(SystemAuthorizedKeys.RemoveStale(includeService: true).ToString(), "1");
                Same(Read(), UserKeys + Tagged(Other, "dt-other") + "\n");
                Same(string.Join("\n", Ledger()), Row(Environment.ProcessId, self, false, "dt-other", Other));
                return Task.CompletedTask;
            }),
            ("service-stop-takes-back-the-killed-services-key", async () =>
            {
                Reset(UserKeys + Tagged(Box, "dt-box") + "\n" + Tagged(Other, "dt-other") + "\n");
                using var service = Start("--sleep");
                var self = SelfStart();
                WriteLedger(Row(service.Id, StartOf(service), true, "dt-box", Box), Row(Environment.ProcessId, self, false, "dt-other", Other));
                var manager = new FakeManager(service);
                ServiceCommand.NewManager = () => manager;
                try
                {
                    var errors = await CaptureErrorsAsync(() => ServiceCommand.RunAsync(["stop"]));
                    Same(manager.Calls, "stop");
                    Ensure(errors.Contains("removed 1 stale dtssh key(s)", StringComparison.Ordinal), "errors: " + errors);
                }
                finally { ServiceCommand.NewManager = ServiceManager.New; }
                Same(Read(), UserKeys + Tagged(Other, "dt-other") + "\n");
            }),
            ("service-uninstall-takes-back-the-services-key", async () =>
            {
                // Under WSL, uninstall also removes the Windows Startup launcher, which isn't ours to touch.
                if (Dtssh.Wsl.Wsl.IsWsl()) { Console.WriteLine("  (skipped under WSL)"); return; }
                Reset(UserKeys + Tagged(Box, "dt-box") + "\n");
                using var service = Start("--sleep");
                WriteLedger(Row(service.Id, StartOf(service), true, "dt-box", Box));
                var manager = new FakeManager(service);
                ServiceCommand.NewManager = () => manager;
                try { await CaptureErrorsAsync(() => ServiceCommand.RunAsync(["uninstall"])); }
                finally { ServiceCommand.NewManager = ServiceManager.New; }
                Same(manager.Calls, "uninstall");
                Same(Read(), UserKeys);
                Ensure(!File.Exists(LedgerPath()), "the service entry was kept");
            }),
            ("a-failed-host-start-leaves-authorized-keys-unchanged", async () =>
            {
                Reset(UserKeys);
                var snapshot = Path.Combine(root, "snapshot");
                Environment.SetEnvironmentVariable(SnapshotVariable, snapshot);
                Environment.SetEnvironmentVariable(FailVariable, "create");
                try
                {
                    Exception? failure = null;
                    await CaptureErrorsAsync(async () =>
                    {
                        try { await HostCommand.RunAsync(["--system-sshd", "--user", "alice", "--alias", "dt-box"]); }
                        catch (DtsshException e) { failure = e; }
                        return 0;
                    });
                    Ensure(failure?.Message.Contains("devtunnel create", StringComparison.Ordinal) == true, "failure: " + failure?.Message);
                }
                finally
                {
                    Environment.SetEnvironmentVariable(SnapshotVariable, null);
                    Environment.SetEnvironmentVariable(FailVariable, null);
                }
                // The key was authorized while the tunnel was being set up, and taken back after.
                Ensure(File.ReadAllText(snapshot).Contains(" dtssh-managed:dt-box\n", StringComparison.Ordinal), "snapshot: " + File.ReadAllText(snapshot));
                Same(Read(), UserKeys);
                Ensure(!File.Exists(LedgerPath()), "the host's entry was kept");
            }),
            ("a-symlinked-authorized-keys-stays-a-symlink", () =>
            {
                Reset(null);
                var target = Path.Combine(root, "dotfiles", "authorized_keys");
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.WriteAllText(target, UserKeys);
                Directory.CreateDirectory(Path.GetDirectoryName(AuthorizedKeys())!);
                try { File.CreateSymbolicLink(AuthorizedKeys(), target); }
                catch (Exception e) when (OperatingSystem.IsWindows()) { Console.WriteLine($"  (skipped: {e.Message})"); return Task.CompletedTask; }
                using (SystemAuthorizedKeys.Authorize("dt-box", Box.PublicLine, persist: false))
                    Same(File.ReadAllText(target), UserKeys + Tagged(Box, "dt-box") + "\n");
                Same(new FileInfo(AuthorizedKeys()).LinkTarget ?? "<not a link>", target);
                Same(File.ReadAllText(target), UserKeys);
                return Task.CompletedTask;
            }),
        };
        foreach (var signal in new[] { "TERM", "HUP", "INT" })
        {
            checks.Add(($"sig{signal.ToLowerInvariant()}-takes-back-the-key", async () =>
            {
                if (OperatingSystem.IsWindows()) { Console.WriteLine("  (skipped on Windows)"); return; }
                Reset(UserKeys);
                using var host = Start("--hold", "dt-box");
                var ready = await host.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30));
                Same(ready ?? "<eof>", "ready");
                Same(Read(), UserKeys + Tagged(Box, "dt-box") + "\n");
                using (var kill = Process.Start("kill", ["-" + signal, host.Id.ToString()])) kill.WaitForExit();
                await host.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
                Same(Read(), UserKeys);
                Ensure(!File.Exists(LedgerPath()), "the host's entry was kept");
            }));
        }

        var failed = 0;
        foreach (var (name, run) in checks)
        {
            try
            {
                await run();
                Console.WriteLine($"PASS {name}");
            }
            catch (Exception e)
            {
                failed++;
                Console.WriteLine($"FAIL {name}: {e.Message}");
            }
        }
        Console.WriteLine($"{checks.Count - failed} passed; {failed} failed; {checks.Count} total");
        return failed == 0 ? 0 : 1;
    }

    private sealed class FakeManager(Process service) : IServiceManager
    {
        public string Calls { get; private set; } = "";
        public void Install(ServiceConfig cfg) => Calls += "install";
        public void Uninstall() { Calls += "uninstall"; Kill(); }
        public void Start() => Calls += "start";
        // Like Task Scheduler's /End: the service gets no chance to clean up.
        public void Stop() { Calls += "stop"; Kill(); }
        public void Status() => Calls += "status";
        public void Logs() => Calls += "logs";
        public string UnitPath() => "";
        private void Kill() { try { service.Kill(); } catch (InvalidOperationException) { } }
    }

    private static void Reset(string? keys)
    {
        if (Directory.Exists(home)) Directory.Delete(home, recursive: true);
        if (Directory.Exists(data)) Directory.Delete(data, recursive: true);
        var dotfiles = Path.Combine(root, "dotfiles");
        if (Directory.Exists(dotfiles)) Directory.Delete(dotfiles, recursive: true);
        Directory.CreateDirectory(home);
        if (keys is null) return;
        Directory.CreateDirectory(Path.GetDirectoryName(AuthorizedKeys())!);
        File.WriteAllBytes(AuthorizedKeys(), Encoding.UTF8.GetBytes(keys));
    }

    private static string AuthorizedKeys() => Path.Combine(home, ".ssh", "authorized_keys");
    private static string LedgerPath() => Path.Combine(data, "host", "system-authorized-keys");
    private static string Read() => File.Exists(AuthorizedKeys()) ? Encoding.UTF8.GetString(File.ReadAllBytes(AuthorizedKeys())) : "<missing>";
    private static string[] Ledger() => File.Exists(LedgerPath()) ? File.ReadAllLines(LedgerPath()) : [];

    private static void WriteLedger(params string[] rows)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(LedgerPath())!);
        File.WriteAllText(LedgerPath(), string.Concat(rows.Select(r => r + "\n")));
    }

    private static string Row(int pid, long started, bool persist, string alias, Ed25519Identity id) =>
        $"{pid} {started} {(persist ? "service" : "host")} {alias} {Canonical(id)}";

    private static string Canonical(Ed25519Identity id) => string.Join(' ', id.PublicLine.Split(' ').Take(2));
    private static string Tagged(Ed25519Identity id, string alias) => Canonical(id) + " dtssh-managed:" + alias;

    private static Ed25519Identity Identity(byte fill, string alias) =>
        Ed25519Identity.FromSeed(Enumerable.Repeat(fill, Ed25519Identity.SeedSize).ToArray(), "dtssh-client-" + alias);

    private static long SelfStart()
    {
        using var p = Process.GetCurrentProcess();
        return p.StartTime.ToUniversalTime().Ticks;
    }

    private static long StartOf(Process p) => p.StartTime.ToUniversalTime().Ticks;

    private static int ExitedPid()
    {
        using var p = Start("--exit");
        p.WaitForExit();
        return p.Id;
    }

    private static Process Start(params string[] args)
    {
        var info = new ProcessStartInfo(AppHost()) { UseShellExecute = false, RedirectStandardOutput = true };
        foreach (var a in args) info.ArgumentList.Add(a);
        return Process.Start(info) ?? throw new InvalidOperationException("could not start the helper");
    }

    private static string AppHost()
    {
        var path = Path.Combine(AppContext.BaseDirectory,
            typeof(Checks).Assembly.GetName().Name + (OperatingSystem.IsWindows() ? ".exe" : ""));
        return File.Exists(path) ? path : throw new FileNotFoundException("The harness's apphost is missing", path);
    }

    private static string CaptureErrors(Action action)
    {
        var previous = Console.Error;
        var errors = new StringWriter();
        Console.SetError(errors);
        try { action(); }
        finally { Console.SetError(previous); }
        return errors.ToString();
    }

    private static async Task<string> CaptureErrorsAsync(Func<Task<int>> action)
    {
        var previous = Console.Error;
        var errors = new StringWriter();
        Console.SetError(errors);
        try { await action(); }
        finally { Console.SetError(previous); }
        return errors.ToString();
    }

    private static void Same(string actual, string expected)
    {
        if (actual != expected)
            throw new InvalidOperationException($"expected [{Escape(expected)}] but got [{Escape(actual)}]");
    }

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static string Escape(string s) => s.Replace("\r", "\\r").Replace("\n", "\\n");
}
