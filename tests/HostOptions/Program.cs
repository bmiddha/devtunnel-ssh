using System.Diagnostics;
using Dtssh.Commands;

// Checks `dtssh host`'s option parsing. With --cli-smoke, also runs a dtssh binary with
// mistyped options and help, against a data root it can't create, so a regression fails
// before any tunnel, sshd or download. No Dev Tunnel, SSH server or sign-in is needed.
internal static class Program
{
    private const string TunnelId = "amusing-shoe-xwn7v2l.usw2";

    private static async Task<int> Main(string[] args)
    {
        try
        {
            if (args is ["--cli-smoke", var exe]) return await CliSmokeAsync(exe);
            if (args.Length != 0) throw new ArgumentException("Expected no arguments, or --cli-smoke <dtssh>");
            return RunChecks();
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"FAIL harness: {e}");
            return 1;
        }
    }

    private static int RunChecks()
    {
        var checks = new List<(string Name, Action Run)>
        {
            ("defaults", () => Equal(new HostOptions(2222, "", "", "", "", false, false), HostOptions.Parse([]))),
            ("all-options", () => Equal(new HostOptions(2200, "erin", "my host", TunnelId, "8h", true, true),
                HostOptions.Parse(["--port", "2200", "--user", "erin", "--alias", "my host", "--tunnel", TunnelId,
                    "--expiration", "8h", "--system-sshd", "--persist"]))),
            ("inline-values", () => Equal(new HostOptions(2200, "", "", TunnelId, "", false, false),
                HostOptions.Parse(["--port=2200", "--tunnel=" + TunnelId, "--persist=false"]))),
            ("single-dash", () => Equal(new HostOptions(2200, "", "", "", "", false, true),
                HostOptions.Parse(["-port", "2200", "-persist"]))),
            // A service runs `dtssh host` with the arguments `service install` built.
            ("service-arguments", () => Equal(new HostOptions(2200, "erin", "my host", TunnelId, "8h", true, true),
                HostOptions.Parse([.. ServiceInstallOptions.Parse([
                    "--port", "2200", "--user", "erin", "--alias", "my host", "--tunnel", TunnelId,
                    "--expiration", "8h", "--system-sshd"]).HostArgs]))),
            ("unknown-option", () => Reject(["--prot", "2200"], "unknown option \"--prot\"")),
            ("unknown-inline", () => Reject(["--tunel=" + TunnelId], $"unknown option \"--tunel={TunnelId}\"")),
            ("unknown-boolean", () => Reject(["--persistent"], "unknown option \"--persistent\"")),
            ("stray-positional", () => Reject([TunnelId], $"unexpected argument \"{TunnelId}\"")),
            ("boolean-separated-value", () => Reject(["--persist", "false"], "unexpected argument \"false\"")),
            ("noninteger-port", () => Reject(["--port", "22o2"], "--port requires an integer")),
            // `service install` accepts a value that begins with a dash, such as --alias=-host,
            // and stores it as two arguments, as services installed by older releases do too.
            ("service-dash-value", () => Equal(new HostOptions(2222, "", "-host", "", "", false, true),
                HostOptions.Parse([.. ServiceInstallOptions.Parse(["--alias=-host"]).HostArgs]))),
            ("stored-dash-value", () => Equal(new HostOptions(2222, "", "-host", "", "", false, true),
                HostOptions.Parse(["--persist", "--port", "2222", "--alias", "-host"]))),
            // The command's own options still count as a missing value, in any form.
            ("option-as-value", () => Reject(["--alias", "-tunnel=x"], "--alias requires a value")),
            ("approval-manual", () => Equal(new HostOptions(2222, "", "", "", "", false, false, "manual"),
                HostOptions.Parse(["--approval", "manual"]))),
            ("approval-inline", () => Equal(new HostOptions(2222, "", "", "", "", false, false, "manual"),
                HostOptions.Parse(["--approval=manual"]))),
            ("approval-invalid", () => Reject(["--approval", "sometimes"], "--approval must be auto or manual")),
            ("approval-case", () => Reject(["--approval=Manual"], "--approval must be auto or manual")),
            ("approval-empty", () => Reject(["--approval="], "--approval requires a value")),
        };
        foreach (var name in new[] { "approval", "port", "user", "alias", "tunnel", "expiration" })
        {
            checks.Add(($"missing-{name}", () => Reject(["--" + name], $"--{name} requires a value")));
            checks.Add(($"flag-as-{name}", () => Reject(["--" + name, "--persist"], $"--{name} requires a value")));
        }

        var failures = 0;
        foreach (var (name, run) in checks)
        {
            try { run(); Console.WriteLine($"PASS {name}"); }
            catch (Exception e) { failures++; Console.Error.WriteLine($"FAIL {name}: {e.Message}"); }
        }
        Console.WriteLine($"{checks.Count - failures} passed; {failures} failed; {checks.Count} total");
        return failures == 0 ? 0 : 1;
    }

    private static async Task<int> CliSmokeAsync(string exe)
    {
        if (!File.Exists(exe)) throw new FileNotFoundException("CLI binary is missing", exe);
        var root = Path.Combine(Path.GetTempPath(), "dtssh-host-options-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var blockedHome = Path.Combine(root, "blocked-home");
            File.WriteAllText(blockedHome, "not a directory");
            var cases = new (string[] Args, int ExitCode, string Message)[]
            {
                (["--help"], 0, "expose this machine for SSH over a dev tunnel"),
                (["-h"], 0, "expose this machine for SSH over a dev tunnel"),
                (["help"], 0, "expose this machine for SSH over a dev tunnel"),
                (["--prot", "2200"], 1, "dtssh: unknown option \"--prot\""),
                (["--persist", "--tunnel"], 1, "dtssh: --tunnel requires a value"),
                (["--port", "22o2"], 1, "dtssh: --port requires an integer"),
                (["extra"], 1, "dtssh: unexpected argument \"extra\""),
            };
            var failures = 0;
            foreach (var test in cases)
            {
                var start = new ProcessStartInfo(Path.GetFullPath(exe))
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                // If parsing regresses, creating the data folders fails before the host starts.
                start.Environment["DTSSH_HOME"] = blockedHome;
                start.ArgumentList.Add("host");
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
                var errors = (await stderr).TrimEnd();
                var name = $"native CLI host {string.Join(' ', test.Args)}";
                if (child.ExitCode == test.ExitCode && output.Length == 0 &&
                    (test.ExitCode == 0 ? errors.Contains(test.Message, StringComparison.Ordinal) : errors == test.Message) &&
                    File.ReadAllText(blockedHome) == "not a directory")
                {
                    Console.WriteLine($"PASS {name}: exit={child.ExitCode}");
                }
                else
                {
                    failures++;
                    Console.Error.WriteLine($"FAIL {name}: exit={child.ExitCode}, stdout={output}, stderr={errors}");
                }
            }
            Console.WriteLine($"{cases.Length - failures} passed; {failures} failed; {cases.Length} total");
            return failures == 0 ? 0 : 1;
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static void Reject(string[] args, string message)
    {
        try { HostOptions.Parse(args); }
        catch (ArgumentException e) when (e.Message == message) { return; }
        throw new InvalidOperationException("Expected error: " + message);
    }

    private static void Equal(HostOptions expected, HostOptions actual) =>
        Ensure(expected == actual, $"Expected {expected}, got {actual}");

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
