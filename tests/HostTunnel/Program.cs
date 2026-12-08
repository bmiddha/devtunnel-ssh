using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Dtssh.Auth;
using Dtssh.Connections;
using Dtssh.Infra;
using Dtssh.Json;
using Microsoft.DevTunnels.Contracts;
using Microsoft.DevTunnels.Management;

// Tunnel creation and configuration. Offline: this program is also the devtunnel CLI
// stand-in, and a fake HTTP handler plays the Dev Tunnels service.
internal static class Program
{
    private const string ArgvVariable = "DTSSH_TEST_DEVTUNNEL_ARGV";
    private const string FailVariable = "DTSSH_TEST_DEVTUNNEL_FAIL";
    private const char Separator = '\u001f';

    private const string TunnelName = "quiet-lake-abc1234";
    private const string Cluster = "usw2";
    private const string TunnelId = TunnelName + "." + Cluster;
    private const string ManageToken = "fake-manage-token-0123456789";

    // Stands in for the pairing seed: it must never reach a command line, a log or an error.
    private const string Sentinel = "SENTINEL-seed-must-not-leak-0123456789abcd";

    private static readonly string Description = JsonSerializer.Serialize(
        new PairingMeta { V = 1, Alias = "dt-box", Port = 2222, User = "alice", HostPub = "", Seed = Sentinel, CreatedBy = "box" },
        AppJsonContext.Default.PairingMeta);

    private static readonly string CreateReply =
        $"{{\"tunnel\":{{\"tunnelId\":\"{TunnelId}\",\"labels\":[\"dtssh\"]}}}}\n";

    private static readonly string TokenReply =
        $"{{\"tunnelId\":\"{TunnelId}\",\"scopes\":[\"manage\"],\"token\":\"{ManageToken}\"}}\n";

    private static async Task<int> Main(string[] args)
    {
        var argvLog = Environment.GetEnvironmentVariable(ArgvVariable);
        if (!string.IsNullOrEmpty(argvLog)) return StandIn(argvLog, args);
        if (args.Length != 0) return 2;

        var root = Path.Combine(Path.GetTempPath(), "dtssh-host-tunnel-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(root);
            Environment.SetEnvironmentVariable("DTSSH_HOME", root);
            Environment.SetEnvironmentVariable("DTSSH_DEBUG", null);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", AppHost());
            // Source-generated JSON only, as in the NativeAOT build.
            TunnelContracts.JsonOptions.TypeInfoResolver = DtsshSerializerContext.Default;
            return await RunChecksAsync(Path.Combine(root, "argv.log"));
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

    // devtunnel stand-in: records argv, fails DTSSH_TEST_DEVTUNNEL_FAIL (echoing argv).
    private static int StandIn(string argvLog, string[] args)
    {
        File.AppendAllText(argvLog, string.Join(Separator, args) + "\n");
        if (args.Length > 0 && args[0] == Environment.GetEnvironmentVariable(FailVariable))
        {
            Console.Error.WriteLine("devtunnel: failed: " + string.Join(' ', args));
            return 1;
        }
        switch (args.FirstOrDefault())
        {
            case "create": Console.Out.Write(CreateReply); break;
            case "token": Console.Out.Write(TokenReply); break;
        }
        return 0;
    }

    private static async Task<int> RunChecksAsync(string argvLog)
    {
        var checks = new List<(string Name, Func<Task> Run)>
        {
            // The metadata goes in the update request, never on the command line.
            ("create-keeps-seed-off-command-line", async () =>
            {
                var service = new FakeService();
                var id = "";
                var errors = await Capture(argvLog,
                    async () => id = await DevtunnelCli.CreateAsync(2222, null, ["dtssh"], Publish(service)));
                var calls = Calls(argvLog);

                Ensure(id == TunnelId, $"created \"{id}\"");
                Ensure(errors.Contains("exec: ", StringComparison.Ordinal), "debug logging was off");
                NoSecrets(errors, "the debug log");
                NoSecrets(string.Join("\n", calls.Select(c => string.Join(' ', c))), "a devtunnel command line");
                Ensure(!calls.Any(c => c.Contains("--description")), "devtunnel got --description");
                Ensure(calls.Any(c => c.SequenceEqual(["create", "-j", "--labels", "dtssh"])), "no create command");
                Ensure(calls.Any(c => c.SequenceEqual(["port", "create", TunnelId, "-p", "2222", "--protocol", "auto"])),
                    "no port create command");
                Ensure(calls.Any(c => c.SequenceEqual(["token", TunnelId, "--scopes", "manage", "-j"])),
                    "no manage token was issued");
                Ensure(!calls.Any(c => c[0] == "delete"), "the tunnel was deleted");

                var update = service.Requests.SingleOrDefault(r => r.Method == "PUT");
                Ensure(update is not null, "no update request");
                Ensure(update!.Authorization == "Tunnel " + ManageToken, $"update authorized by \"{update.Authorization}\"");
                using var body = JsonDocument.Parse(update.Body);
                var tunnel = body.RootElement;
                Ensure(tunnel.GetProperty("description").GetString() == Description, "update lost the description");
                Ensure(tunnel.GetProperty("labels").EnumerateArray().Select(l => l.GetString()).SequenceEqual(["dtssh"]),
                    "update changed the labels");
                Ensure(tunnel.GetProperty("ports").EnumerateArray().Select(p => p.GetProperty("portNumber").GetInt32())
                    .SequenceEqual([2222]), "update changed the ports");
            }),
            // The service's error can quote the request; dtssh's error and logs must not.
            ("rejected-update-deletes-tunnel-and-hides-seed", async () =>
            {
                var service = new FakeService { RejectUpdate = true };
                DtsshException? error = null;
                var errors = await Capture(argvLog, async () =>
                {
                    try { await DevtunnelCli.CreateAsync(2222, null, ["dtssh"], Publish(service)); }
                    catch (DtsshException e) { error = e; }
                });

                Ensure(error is not null, "create succeeded");
                Ensure(error!.Message.StartsWith($"publish discovery metadata to tunnel {TunnelId}: ", StringComparison.Ordinal),
                    $"error \"{error.Message}\"");
                Ensure(error.Message.Contains("[redacted]", StringComparison.Ordinal),
                    $"the service's message wasn't quoted: \"{error.Message}\"");
                NoSecrets(error.ToString(), "the error");
                NoSecrets(errors, "the debug log");
                Ensure(Calls(argvLog).Any(c => c.SequenceEqual(["delete", TunnelId])), "the tunnel wasn't deleted");
            }),
            ("failed-cleanup-warns-and-keeps-error", async () =>
            {
                var service = new FakeService { RejectUpdate = true };
                DtsshException? error = null;
                var errors = await Capture(argvLog, async () =>
                {
                    try { await DevtunnelCli.CreateAsync(2222, null, ["dtssh"], Publish(service)); }
                    catch (DtsshException e) { error = e; }
                }, fail: "delete");

                Ensure(error?.Message.StartsWith("publish discovery metadata", StringComparison.Ordinal) == true,
                    $"error \"{error?.Message}\"");
                Ensure(errors.Contains($"dtssh: warning: could not delete tunnel {TunnelId}", StringComparison.Ordinal),
                    "no warning about the tunnel left behind");
                NoSecrets(errors, "the debug log");
            }),
            // Before this fix, a failing create echoed the description it was given.
            ("failed-create-hides-seed", async () =>
            {
                DtsshException? error = null;
                var errors = await Capture(argvLog, async () =>
                {
                    try { await DevtunnelCli.CreateAsync(2222, null, ["dtssh"], Publish(new FakeService())); }
                    catch (DtsshException e) { error = e; }
                }, fail: "create");

                Ensure(error?.Message.StartsWith("devtunnel create: devtunnel: failed: create", StringComparison.Ordinal) == true,
                    $"error \"{error?.Message}\"");
                NoSecrets(error!.ToString(), "the error");
                NoSecrets(errors, "the debug log");
            }),
            ("debug-log-redacts-secret-arguments", async () =>
            {
                var errors = await Capture(argvLog, async () =>
                {
                    await Proc.RunAsync(AppHost(), ["update", TunnelId, "--description", Description]);
                    using var child = Proc.Spawn(AppHost(), ["update", TunnelId, $"--description={Description}"], "[child] ");
                    await child.WaitForExitAsync();
                });
                Ensure(errors.Contains("exec: ", StringComparison.Ordinal) && errors.Contains("spawn: ", StringComparison.Ordinal),
                    "the commands weren't logged");
                Ensure(errors.Contains("--description [redacted]", StringComparison.Ordinal), "exec log not redacted");
                Ensure(errors.Contains("--description=[redacted]", StringComparison.Ordinal), "spawn log not redacted");
                NoSecrets(errors, "the debug log");
            }),
            ("describe-args", () =>
            {
                Same(Proc.DescribeArgs(["create", "-j", "--description", Description]), "create -j --description [redacted]");
                Same(Proc.DescribeArgs(["update", "--description=" + Description]), "update --description=[redacted]");
                Same(Proc.DescribeArgs(["update", "-d", "secret-value"]), "update -d [redacted]");
                Same(Proc.DescribeArgs(["connect", "--access-token", "abc.def"]), "connect --access-token [redacted]");
                Same(Proc.DescribeArgs(["set", Description]), "set [redacted]");
                // Ordinary sshd and ssh-keygen command lines are logged as they are.
                Same(Proc.DescribeArgs(["-t", "-f", "/tmp/sshd_config"]), "-t -f /tmp/sshd_config");
                Same(Proc.DescribeArgs(["-q", "-t", "ed25519", "-f", "key"]), "-q -t ed25519 -f key");
                Same(Proc.DescribeArgs(["token", TunnelId, "--scopes", "host", "-j"]), $"token {TunnelId} --scopes host -j");
                return Task.CompletedTask;
            }),
            ("scrub", () =>
            {
                Same(Log.Scrub($"bad {Description} and {ManageToken}", Description, ManageToken), "bad [redacted] and [redacted]");
                Same(Log.Scrub("seed " + Sentinel, null, "", Sentinel), "seed [redacted]");
                // Short values would redact ordinary words.
                Same(Log.Scrub("port 22", "22"), "port 22");
                return Task.CompletedTask;
            }),
        };

        var failures = 0;
        foreach (var (name, run) in checks)
        {
            try
            {
                await run();
                Console.WriteLine($"PASS {name}");
            }
            catch (Exception e)
            {
                failures++;
                Console.WriteLine($"FAIL {name}: {e.Message}");
            }
        }
        Console.WriteLine($"{checks.Count - failures} passed; {failures} failed; {checks.Count} total");
        return failures == 0 ? 0 : 1;
    }

    private static Func<string, CancellationToken, Task> Publish(FakeService service) =>
        (id, ct) => Relay.PublishDescriptionAsync(service.Client(), id, Description, ct);

    // Returns stderr with debug logging on. fail names a devtunnel command to fail.
    private static async Task<string> Capture(string argvLog, Func<Task> action, string? fail = null)
    {
        File.Delete(argvLog);
        var errors = new StringWriter();
        var previous = Console.Error;
        Environment.SetEnvironmentVariable(ArgvVariable, argvLog);
        Environment.SetEnvironmentVariable(FailVariable, fail);
        Console.SetError(errors);
        Log.ForceEnabled(true);
        try { await action(); }
        finally
        {
            Log.ForceEnabled(null);
            Console.SetError(previous);
            Environment.SetEnvironmentVariable(ArgvVariable, null);
            Environment.SetEnvironmentVariable(FailVariable, null);
        }
        return errors.ToString();
    }

    private static List<string[]> Calls(string argvLog) =>
        File.Exists(argvLog)
            ? File.ReadAllLines(argvLog).Select(l => l.Split(Separator)).ToList()
            : [];

    // DTSSH_DEVTUNNEL takes a path without arguments, so name the apphost even under `dotnet`.
    private static string AppHost()
    {
        var path = Path.Combine(AppContext.BaseDirectory,
            typeof(Program).Assembly.GetName().Name + (OperatingSystem.IsWindows() ? ".exe" : ""));
        return File.Exists(path) ? path : throw new FileNotFoundException("The harness's apphost is missing", path);
    }

    private static void NoSecrets(string text, string where)
    {
        Ensure(!text.Contains(Sentinel, StringComparison.Ordinal), $"the seed appeared in {where}");
        Ensure(!text.Contains(ManageToken, StringComparison.Ordinal), $"the manage token appeared in {where}");
    }

    private static void Same(string actual, string expected) =>
        Ensure(actual == expected, $"expected \"{expected}\", got \"{actual}\"");

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    // Fake management service. A rejected PUT quotes the request (description and token).
    // The SDK requires a chain ending in a real HTTP handler, which is never called.
    private sealed class FakeService : DelegatingHandler
    {
        public FakeService() : base(new SocketsHttpHandler { AllowAutoRedirect = false }) { }

        public bool RejectUpdate { get; init; }
        public List<Request> Requests { get; } = [];

        public TunnelManagementClient Client() => new(
            new ProductInfoHeaderValue("dtssh-test", "1.0"),
            () => Task.FromResult<AuthenticationHeaderValue?>(null),
            new Uri("https://global.rel.tunnels.api.visualstudio.com/"),
            this,
            ManagementApiVersions.Version20230927Preview);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            Requests.Add(new Request(request.Method.Method, request.Headers.Authorization?.ToString(), body));
            if (request.Method == HttpMethod.Get) return Reply(HttpStatusCode.OK, TunnelJson());
            if (request.Method != HttpMethod.Put) return new HttpResponseMessage(HttpStatusCode.MethodNotAllowed);
            if (!RejectUpdate) return Reply(HttpStatusCode.OK, body);
            var problem = new ProblemDetails
            {
                Title = "Invalid tunnel",
                Detail = $"description {Description} is not allowed for token {ManageToken}",
            };
            return Reply(HttpStatusCode.BadRequest, JsonSerializer.Serialize(problem, DtsshSerializerContext.Default.ProblemDetails),
                "application/problem+json");
        }

        private static string TunnelJson() =>
            $"{{\"tunnelId\":\"{TunnelName}\",\"clusterId\":\"{Cluster}\",\"labels\":[\"dtssh\"]," +
            $"\"ports\":[{{\"tunnelId\":\"{TunnelName}\",\"clusterId\":\"{Cluster}\",\"portNumber\":2222,\"protocol\":\"auto\"}}]}}";

        private static HttpResponseMessage Reply(HttpStatusCode status, string json, string type = "application/json") =>
            new(status) { Content = new StringContent(json, Encoding.UTF8, type) };
    }

    private sealed record Request(string Method, string? Authorization, string Body);
}
