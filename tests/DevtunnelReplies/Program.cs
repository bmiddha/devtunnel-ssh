using System.Text;
using Dtssh.Auth;
using Dtssh.Json;

// Checks that dtssh reads the devtunnel CLI's -j replies when the CLI prints other text with
// them. This program also stands in for the CLI: DTSSH_DEVTUNNEL points dtssh at it, and it
// prints the reply a check chose. No Dev Tunnel, sign-in or network is needed.
internal static class Program
{
    // devtunnel 1.0.2115's first-run banner, byte for byte as it printed it on stdout before a
    // -j reply after its settings file was removed.
    private const string Banner =
        "Welcome to dev tunnels!\n" +
        "CLI version: 1.0.2115+e16833f284\n" +
        "\n" +
        "By using the software, you agree to\n" +
        "  - the dev tunnels License Terms: https://aka.ms/devtunnels/tos\n" +
        "  - the Microsoft Privacy Statement: https://privacy.microsoft.com/privacystatement\n" +
        "\n" +
        "Report issues on GitHub: https://aka.ms/devtunnels/issues\n" +
        "Use 'devtunnel --help' to see available commands or visit: https://aka.ms/devtunnels/docs\n" +
        "\r\n";

    private const string BannerWarning =
        "dtssh: warning: skipped 7 lines that devtunnel printed with its JSON reply, " +
        "starting \"Welcome to dev tunnels!\"";

    private const string ReplyVariable = "DTSSH_TEST_DEVTUNNEL_REPLY";
    private const string TunnelId = "quiet-lake-abc1234.usw2";
    private const string OtherTunnelId = "brave-river-xyz9876.usw2";
    private const string Token = "fake-access-token";

    // Replies shaped like the CLI's, which ends each line of its JSON with CRLF.
    private static readonly string TokenReply = Lines(
        "{",
        $"  \"tunnelId\": \"{TunnelId}\",",
        "  \"scopes\": [",
        "    \"connect\"",
        "  ],",
        $"  \"token\": \"{Token}\"",
        "}");

    private static readonly string ShowReply = Lines(
        "{",
        "  \"tunnel\": {",
        $"    \"tunnelId\": \"{TunnelId}\",",
        "    \"hostConnections\": 1,",
        "    \"labels\": [",
        "      \"dtssh\"",
        "    ],",
        "    \"description\": \"test host\",",
        "    \"ports\": [",
        "      {",
        "        \"portNumber\": 2222,",
        "        \"protocol\": \"auto\"",
        "      }",
        "    ]",
        "  }",
        "}");

    private static readonly string ListReply = Lines(
        "{",
        "  \"tunnels\": [",
        "    {",
        $"      \"tunnelId\": \"{TunnelId}\",",
        "      \"hostConnections\": 1,",
        "      \"labels\": [",
        "        \"dtssh\"",
        "      ]",
        "    },",
        "    {",
        $"      \"tunnelId\": \"{OtherTunnelId}\",",
        "      \"hostConnections\": 0,",
        "      \"labels\": [",
        "        \"dtssh\"",
        "      ]",
        "    }",
        "  ]",
        "}");

    private static async Task<int> Main(string[] args)
    {
        var reply = Environment.GetEnvironmentVariable(ReplyVariable);
        if (!string.IsNullOrEmpty(reply))
        {
            // Standing in for the CLI: print the chosen reply, bytes unchanged.
            using var stdout = Console.OpenStandardOutput();
            stdout.Write(File.ReadAllBytes(reply));
            return 0;
        }
        if (args.Length != 0) return 2;

        var root = Path.Combine(Path.GetTempPath(), "dtssh-devtunnel-replies-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(root);
            Environment.SetEnvironmentVariable("DTSSH_HOME", root);
            Environment.SetEnvironmentVariable("DTSSH_DEBUG", null);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", StandIn());
            return await RunChecksAsync(Path.Combine(root, "reply.txt"));
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"FAIL harness: {e}");
            return 1;
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    private static async Task<int> RunChecksAsync(string replyPath)
    {
        var checks = new List<(string Name, Func<Task> Run)>
        {
            ("token-after-banner", async () =>
            {
                var token = "";
                var errors = await WithReply(replyPath, Banner + TokenReply,
                    async () => token = await DevtunnelCli.IssueTokenAsync(TunnelId, "connect"));
                Ensure(token == Token, $"got token \"{token}\"");
                Ensure(!errors.Contains(Token, StringComparison.Ordinal), "the warning quoted the token");
                Warned(errors, BannerWarning);
            }),
            ("show-after-banner", async () =>
            {
                CliTunnel? tunnel = null;
                var errors = await WithReply(replyPath, Banner + ShowReply,
                    async () => tunnel = await DevtunnelCli.ShowAsync(TunnelId));
                Ensure(tunnel?.TunnelId == TunnelId && tunnel.Description == "test host", "show lost the tunnel");
                Warned(errors, BannerWarning);
            }),
            // A --persist host reuses its saved tunnel only when this is true, and creates a
            // new one otherwise.
            ("exists-after-banner", async () =>
            {
                var exists = false;
                var errors = await WithReply(replyPath, Banner + ShowReply,
                    async () => exists = await DevtunnelCli.ExistsAsync(TunnelId));
                Ensure(exists, "the tunnel was reported missing");
                Warned(errors, BannerWarning);
            }),
            ("list-after-banner", async () =>
            {
                IReadOnlyList<CliTunnel> tunnels = [];
                var errors = await WithReply(replyPath, Banner + ListReply,
                    async () => tunnels = await DevtunnelCli.ListByLabelAsync("dtssh"));
                Ensure(tunnels.Select(t => t.TunnelId).SequenceEqual([TunnelId, OtherTunnelId]),
                    $"listed [{string.Join(", ", tunnels.Select(t => t.TunnelId))}]");
                Warned(errors, BannerWarning);
            }),
            // `list` reports an empty result as a warning object, not a list.
            ("empty-list-after-banner", async () =>
            {
                IReadOnlyList<CliTunnel>? tunnels = null;
                var errors = await WithReply(replyPath, Banner + Lines("{", "  \"warning\": \"No tunnels found.\"", "}"),
                    async () => tunnels = await DevtunnelCli.ListByLabelAsync("dtssh"));
                Ensure(tunnels is { Count: 0 }, $"listed {tunnels?.Count.ToString() ?? "nothing"}");
                Warned(errors, BannerWarning);
            }),
            ("create-after-banner", async () =>
            {
                var id = "";
                var errors = await WithReply(replyPath, Banner + ShowReply,
                    async () => id = await DevtunnelCli.CreateAsync(2222, null, ["dtssh"], "test host"));
                Ensure(id == TunnelId, $"created \"{id}\"");
                Warned(errors, BannerWarning);
            }),
            ("text-after-reply", async () =>
            {
                CliTunnel? tunnel = null;
                var errors = await WithReply(replyPath, ShowReply + "Some text after the reply\r\n",
                    async () => tunnel = await DevtunnelCli.ShowAsync(TunnelId));
                Ensure(tunnel?.TunnelId == TunnelId, "show lost the tunnel");
                Warned(errors,
                    "dtssh: warning: skipped 1 line that devtunnel printed with its JSON reply, " +
                    "starting \"Some text after the reply\"");
            }),
            // Text after the reply can end in a bracket, too.
            ("bracket-after-reply", async () =>
            {
                CliTunnel? tunnel = null;
                var errors = await WithReply(replyPath, ShowReply + "Some text after the reply ]\r\n",
                    async () => tunnel = await DevtunnelCli.ShowAsync(TunnelId));
                Ensure(tunnel?.TunnelId == TunnelId, "show lost the tunnel");
                Warned(errors,
                    "dtssh: warning: skipped 1 line that devtunnel printed with its JSON reply, " +
                    "starting \"Some text after the reply ]\"");
            }),

            // Replies without other text parse as before, without a warning.
            ("clean-token", async () =>
            {
                var token = "";
                Quiet(await WithReply(replyPath, TokenReply,
                    async () => token = await DevtunnelCli.IssueTokenAsync(TunnelId, "connect")));
                Ensure(token == Token, $"got token \"{token}\"");
            }),
            ("clean-show", async () =>
            {
                CliTunnel? tunnel = null;
                Quiet(await WithReply(replyPath, ShowReply, async () => tunnel = await DevtunnelCli.ShowAsync(TunnelId)));
                Ensure(tunnel?.TunnelId == TunnelId, "show lost the tunnel");
            }),
            ("clean-list", async () =>
            {
                IReadOnlyList<CliTunnel> tunnels = [];
                Quiet(await WithReply(replyPath, ListReply,
                    async () => tunnels = await DevtunnelCli.ListByLabelAsync("dtssh")));
                Ensure(tunnels.Count == 2, $"listed {tunnels.Count} tunnels");
            }),
            ("clean-create", async () =>
            {
                var id = "";
                Quiet(await WithReply(replyPath, ShowReply,
                    async () => id = await DevtunnelCli.CreateAsync(2222, null, ["dtssh"], "test host")));
                Ensure(id == TunnelId, $"created \"{id}\"");
            }),

            // Without any JSON, each command fails as it did before.
            ("token-without-json", async () => Quiet(await WithReply(replyPath, Banner, () =>
                Throws(() => DevtunnelCli.IssueTokenAsync(TunnelId, "connect"),
                    $"could not parse connect token for {TunnelId}")))),
            ("show-without-json", async () =>
            {
                CliTunnel? tunnel = null;
                Quiet(await WithReply(replyPath, Banner, async () => tunnel = await DevtunnelCli.ShowAsync(TunnelId)));
                Ensure(tunnel is null, "show found a tunnel in the banner");
            }),
            ("list-without-json", async () => Quiet(await WithReply(replyPath, Banner, () =>
                Throws(() => DevtunnelCli.ListByLabelAsync("dtssh"), "parse devtunnel list output: ")))),
            ("create-without-json", async () => Quiet(await WithReply(replyPath, Banner, () =>
                Throws(() => DevtunnelCli.CreateAsync(2222, null, ["dtssh"], "test host"),
                    "could not parse created tunnel id")))),

            // Never from a shared temp dir.
            ("no-shared-temp-candidate", () =>
            {
                // The harness keeps DTSSH_HOME (dtssh's private install dir) under temp.
                var temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar);
                foreach (var c in DevtunnelCli.DefaultLocations().Where(c => c != DevtunnelCli.ManagedPath()))
                {
                    var full = Path.GetFullPath(c);
                    Ensure(!full.StartsWith(temp + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                        && !c.StartsWith("/tmp/", StringComparison.Ordinal), $"candidate {c} is in a temp dir");
                }
                return Task.CompletedTask;
            }),
            ("shared-temp-binary-not-run", async () =>
            {
                if (OperatingSystem.IsWindows() || File.Exists("/tmp/devtunnel") || File.Exists("/usr/local/bin/devtunnel"))
                {
                    Console.WriteLine("  (skipped: needs a Unix host without /tmp/devtunnel or /usr/local/bin/devtunnel)");
                    return;
                }
                var dir = TempDir();
                var marker = Path.Combine(dir, "ran");
                try
                {
                    File.WriteAllText("/tmp/devtunnel", $"#!/bin/sh\necho ran > '{marker}'\n");
                    Chmod("/tmp/devtunnel", 0b111_101_101);
                    await WithoutDevtunnel(dir, "", async () =>
                        await Throws(() => DevtunnelCli.ShowAsync(TunnelId), "devtunnel CLI not found"));
                    Ensure(!File.Exists(marker), "the planted /tmp/devtunnel ran");
                }
                finally
                {
                    File.Delete("/tmp/devtunnel");
                    Directory.Delete(dir, recursive: true);
                }
            }),
            ("world-writable-fallback-skipped", async () =>
            {
                if (OperatingSystem.IsWindows())
                {
                    Console.WriteLine("  (skipped: Unix file modes)");
                    return;
                }
                var dir = TempDir();
                var marker = Path.Combine(dir, "ran");
                try
                {
                    await WithoutDevtunnel(dir, "", () =>
                    {
                        var managed = DevtunnelCli.ManagedPath();
                        Directory.CreateDirectory(Path.GetDirectoryName(managed)!);
                        File.WriteAllText(managed, $"#!/bin/sh\necho ran > '{marker}'\n");
                        Chmod(managed, 0b111_101_101);
                        Chmod(Path.GetDirectoryName(managed)!, 0b111_111_111);
                        Ensure(Resolve() != managed, "resolved a binary in a world-writable dir");
                        Chmod(Path.GetDirectoryName(managed)!, 0b111_000_000);
                        Chmod(managed, 0b111_101_111);
                        Ensure(Resolve() != managed, "resolved a world-writable binary");
                        Chmod(managed, 0b111_101_101);
                        Ensure(Resolve() == managed, "did not resolve dtssh's own install");
                        return Task.CompletedTask;
                    });
                    Ensure(!File.Exists(marker), "a fallback binary ran");
                }
                finally { Directory.Delete(dir, recursive: true); }
            }),
            ("relative-path-entry-skipped", async () =>
            {
                var dir = TempDir();
                var previous = Environment.CurrentDirectory;
                try
                {
                    File.WriteAllText(Path.Combine(dir, OperatingSystem.IsWindows() ? "devtunnel.exe" : "devtunnel"), "");
                    Environment.CurrentDirectory = dir;
                    await WithoutDevtunnel(dir, ".", () =>
                    {
                        var got = Resolve();
                        Ensure(got is null || (Path.IsPathFullyQualified(got) && !got.StartsWith(dir, StringComparison.Ordinal)),
                            $"resolved {got} from a relative PATH entry");
                        return Task.CompletedTask;
                    });
                }
                finally
                {
                    Environment.CurrentDirectory = previous;
                    Directory.Delete(dir, recursive: true);
                }
            }),
        };

        var failures = 0;
        foreach (var (name, run) in checks)
        {
            try { await run(); Console.WriteLine($"PASS {name}"); }
            catch (Exception e) { failures++; Console.Error.WriteLine($"FAIL {name}: {e.Message}"); }
        }
        Console.WriteLine($"{checks.Count - failures} passed; {failures} failed; {checks.Count} total");
        return failures == 0 ? 0 : 1;
    }

    // Runs action while the stand-in CLI prints reply, and returns what dtssh wrote to stderr.
    private static async Task<string> WithReply(string replyPath, string reply, Func<Task> action)
    {
        File.WriteAllBytes(replyPath, Encoding.UTF8.GetBytes(reply));
        var errors = new StringWriter();
        var previous = Console.Error;
        Environment.SetEnvironmentVariable(ReplyVariable, replyPath);
        Console.SetError(errors);
        try { await action(); }
        finally
        {
            Console.SetError(previous);
            Environment.SetEnvironmentVariable(ReplyVariable, null);
        }
        return errors.ToString();
    }

    // DTSSH_DEVTUNNEL takes a path without arguments, so name the apphost even under `dotnet`.
    private static string StandIn()
    {
        var path = Path.Combine(AppContext.BaseDirectory,
            typeof(Program).Assembly.GetName().Name + (OperatingSystem.IsWindows() ? ".exe" : ""));
        return File.Exists(path) ? path : throw new FileNotFoundException("The harness's apphost is missing", path);
    }

    private static string Lines(params string[] lines) => string.Join("\r\n", lines) + "\r\n";

    private static string TempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dtssh-resolve-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    // Leaves only dtssh's own fallbacks able to resolve devtunnel.
    private static async Task WithoutDevtunnel(string home, string path, Func<Task> action)
    {
        string[] names = ["DTSSH_DEVTUNNEL", "PATH", "HOME", "DTSSH_HOME"];
        var saved = names.ToDictionary(n => n, Environment.GetEnvironmentVariable);
        Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
        Environment.SetEnvironmentVariable("PATH", path);
        Environment.SetEnvironmentVariable("HOME", home);
        Environment.SetEnvironmentVariable("DTSSH_HOME", home);
        DevtunnelCli.ResetCache();
        try { await action(); }
        finally
        {
            foreach (var (n, v) in saved) Environment.SetEnvironmentVariable(n, v);
            DevtunnelCli.ResetCache();
        }
    }

    private static string? Resolve()
    {
        DevtunnelCli.ResetCache();
        try { return DevtunnelCli.Binary(); }
        catch (DtsshException) { return null; }
    }

    private static void Chmod(string path, int mode)
    {
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, (UnixFileMode)mode);
    }

    private static async Task Throws(Func<Task> action, string messageStart)
    {
        try { await action(); }
        catch (DtsshException e) when (e.Message.StartsWith(messageStart, StringComparison.Ordinal)) { return; }
        throw new InvalidOperationException("Expected error: " + messageStart);
    }

    private static void Warned(string errors, string warning) =>
        Ensure(errors.TrimEnd() == warning, $"expected the warning \"{warning}\", got \"{errors.TrimEnd()}\"");

    private static void Quiet(string errors) =>
        Ensure(errors.Length == 0, $"expected nothing on stderr, got \"{errors.TrimEnd()}\"");

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
