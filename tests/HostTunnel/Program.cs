using System.Diagnostics;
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
using Microsoft.DevTunnels.Ssh.Tcp.Events;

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
    private const string HostToken = "fake-host-token-0123456789";

    private const string SshPort = "{\"portNumber\":2222,\"protocol\":\"auto\"}";
    private const string AnonymousConnect = "{\"type\":\"Anonymous\",\"subjects\":[],\"scopes\":[\"connect\"]}";

    // Stands in for the pairing seed: it must never reach a command line, a log or an error.
    private const string Sentinel = "SENTINEL-seed-must-not-leak-0123456789abcd";

    private static readonly string Description = JsonSerializer.Serialize(
        new PairingMeta { V = 1, Alias = "dt-box", Port = 2222, User = "alice", HostPub = "", Seed = Sentinel, CreatedBy = "box" },
        AppJsonContext.Default.PairingMeta);

    private static readonly string CreateReply =
        $"{{\"tunnel\":{{\"tunnelId\":\"{TunnelId}\",\"labels\":[\"dtssh\"]}}}}\n";

    private static string TokenReply(string scope) =>
        $"{{\"tunnelId\":\"{TunnelId}\",\"scopes\":[\"{scope}\"],\"token\":\"fake-{scope}-token-0123456789\"}}\n";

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
            case "token": Console.Out.Write(TokenReply(args.Length > 3 ? args[3] : "")); break;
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
            ("policy-accepts-ssh-port-alone", () =>
            {
                foreach (var protocol in new[] { "auto", "tcp", "SSH", "" })
                    Same(string.Join("; ", TunnelPolicy.Problems(2222, [Port(2222, protocol)], null)), "");
                // A fresh tunnel has no entries; deny entries, and entries of no type, grant nothing.
                var owned = Hosted([Port(2222, "auto", Entry(TunnelAccessControlEntryType.Anonymous, deny: true))],
                    Entry(TunnelAccessControlEntryType.Anonymous, deny: true), Entry(TunnelAccessControlEntryType.None));
                Same(string.Join("; ", TunnelPolicy.Problems(2222, owned.Ports, owned)), "");
                Same(string.Join("; ", TunnelPolicy.Problems(2222, [Port(2222)], Hosted([Port(2222)]))), "");
                return Task.CompletedTask;
            }),
            ("policy-names-wrong-ports", () =>
            {
                Same(string.Join("; ", TunnelPolicy.Problems(2222, [Port(2222, "http"), Port(3389), Port(80), Port(3389)], null)),
                    "port 2222 uses the \"http\" protocol, not auto, tcp or ssh; it also forwards ports 80, 3389");
                Same(string.Join("; ", TunnelPolicy.Problems(2222, [Port(3389)], null)),
                    "it doesn't forward port 2222; it also forwards port 3389");
                Same(string.Join("; ", TunnelPolicy.Problems(2222, null, null)), "it doesn't forward port 2222");
                Same(string.Join("; ", TunnelPolicy.Problems(2222, [Port(2222, "h\nttp ; rm")], null)),
                    "port 2222 uses the \"httprm\" protocol, not auto, tcp or ssh");
                return Task.CompletedTask;
            }),
            ("policy-refuses-access-beyond-owner", () =>
            {
                var anonymous = Entry(TunnelAccessControlEntryType.Anonymous, "connect");
                var tunnel = Hosted(
                    [Port(2222, "auto", Entry(TunnelAccessControlEntryType.Anonymous, "connect", inherited: true),
                        Entry(TunnelAccessControlEntryType.Organizations, "connect"))],
                    anonymous, Entry(TunnelAccessControlEntryType.Users, "host", deny: true));
                Same(string.Join("; ", TunnelPolicy.Problems(2222, tunnel.Ports, tunnel)),
                    "its access control allows anonymous access (connect); its access control allows organizations (connect)");
                var inverse = Hosted([Port(2222)], Entry(TunnelAccessControlEntryType.IPAddressRanges, "connect\n; x", inverse: true));
                Same(string.Join("; ", TunnelPolicy.Problems(2222, inverse.Ports, inverse)),
                    "its access control allows everyone but some IP address ranges (connectx)");
                var unscoped = Hosted([Port(2222)], Entry(TunnelAccessControlEntryType.PublicKeys));
                Same(string.Join("; ", TunnelPolicy.Problems(2222, unscoped.Ports, unscoped)),
                    "its access control allows public keys");
                return Task.CompletedTask;
            }),
            ("reused-tunnel-with-extra-port-is-refused", async () =>
            {
                var service = new FakeService { Ports = SshPort + ",{\"portNumber\":3389,\"protocol\":\"auto\"}" };
                var error = await RefusedAsync(argvLog, service);
                Same(error, $"refusing to host tunnel {TunnelId}: it also forwards port 3389. dtssh only hosts a tunnel that " +
                    "forwards port 2222 alone, to your account alone: remove the rest with `devtunnel port delete` and " +
                    "`devtunnel access reset`, or drop --tunnel to have dtssh create a tunnel");
            }),
            ("reused-tunnel-with-anonymous-access-is-refused", async () =>
            {
                var service = new FakeService { AccessEntries = AnonymousConnect };
                var error = await RefusedAsync(argvLog, service);
                Ensure(error.StartsWith($"refusing to host tunnel {TunnelId}: its access control allows anonymous access (connect). ",
                    StringComparison.Ordinal), $"error \"{error}\"");
                // Hosting uses a host token; only the access check uses a manage token.
                var gets = service.Requests.Where(r => r.Method == "GET").ToArray();
                Ensure(gets.Length == 2, $"{gets.Length} GET requests");
                Ensure(gets[0].Authorization == "Tunnel " + HostToken && !gets[0].Query.Contains("includeAccessControl"),
                    $"tunnel fetched with \"{gets[0].Authorization}\" {gets[0].Query}");
                Ensure(gets[1].Authorization == "Tunnel " + ManageToken && gets[1].Query.Contains("includeAccessControl=true"),
                    $"access control fetched with \"{gets[1].Authorization}\" {gets[1].Query}");
            }),
            ("reused-tunnel-forwarding-ssh-alone-is-hosted", async () =>
            {
                var service = new FakeService();
                Tunnel? tunnel = null;
                var errors = await Capture(argvLog, async () => tunnel = await Relay.FetchForHostingAsync(
                    service.Client(), TunnelId, 2222, reused: true, "or drop --tunnel", CancellationToken.None));
                Ensure(tunnel?.Ports?.Select(p => (int)p.PortNumber).SequenceEqual([2222]) == true, "ports changed");
                Ensure(tunnel!.AccessTokens?.TryGetValue(TunnelAccessScopes.Host, out var token) == true && token == HostToken,
                    "no host token for the relay");
                Ensure(!errors.Contains("warning", StringComparison.Ordinal), "warned: " + errors);
                Ensure(service.Requests.Count(r => r.Query.Contains("includeAccessControl=true")) == 1, "access wasn't checked");
            }),
            // A new tunnel isn't checked, but still only gets the SSH port.
            ("fresh-tunnel-is-trimmed-not-checked", async () =>
            {
                var service = new FakeService
                {
                    Ports = SshPort + ",{\"portNumber\":3389,\"protocol\":\"auto\"}",
                    AccessEntries = AnonymousConnect,
                };
                Tunnel? tunnel = null;
                await Capture(argvLog, async () => tunnel = await Relay.FetchForHostingAsync(
                    service.Client(), TunnelId, 2222, reused: false, "", CancellationToken.None));
                Ensure(tunnel?.Ports?.Select(p => (int)p.PortNumber).SequenceEqual([2222]) == true, "port 3389 is hosted");
                Ensure(!service.Requests.Any(r => r.Query.Contains("includeAccessControl")), "access was read");
                Ensure(!Calls(argvLog).Any(c => c.Contains(TunnelAccessScopes.Manage)), "a manage token was issued");
            }),
            ("unreadable-access-control-warns-and-checks-ports", async () =>
            {
                var service = new FakeService { DenyAccessControl = true };
                Tunnel? tunnel = null;
                var errors = await Capture(argvLog, async () => tunnel = await Relay.FetchForHostingAsync(
                    service.Client(), TunnelId, 2222, reused: true, "", CancellationToken.None));
                Ensure(tunnel?.Ports?.Length == 1, "the tunnel wasn't hosted");
                Ensure(errors.Contains($"dtssh: warning: could not read the access control of tunnel {TunnelId}, so only its " +
                    "ports were checked: ", StringComparison.Ordinal), "no warning: " + errors);
                NoSecrets(errors, "the warning");

                var extra = new FakeService { DenyAccessControl = true, Ports = "{\"portNumber\":22,\"protocol\":\"auto\"}" };
                var error = await RefusedAsync(argvLog, extra);
                Ensure(error.Contains("it doesn't forward port 2222; it also forwards port 22.", StringComparison.Ordinal),
                    $"error \"{error}\"");
            }),
            // The relay host refetches the tunnel when its ports change.
            ("relay-host-keeps-ssh-port-after-refresh", async () =>
            {
                var service = new FakeService { Ports = SshPort + ",{\"portNumber\":3389,\"protocol\":\"auto\"}" };
                var host = new ProbeHost(service.Client());
                var hosted = new Tunnel
                {
                    TunnelId = TunnelName,
                    ClusterId = Cluster,
                    Ports = [Port(2222)],
                    AccessTokens = new Dictionary<string, string> { [TunnelAccessScopes.Host] = HostToken },
                };
                var ports = await host.RefreshedPortsAsync(hosted);
                Ensure(service.Requests.Count(r => r.Method == "GET") == 1, "the tunnel wasn't fetched again");
                Same(string.Join(",", ports), "2222");
            }),
            ("relay-host-refuses-other-ports", () =>
            {
                var host = new ProbeHost(new FakeService().Client());
                Ensure(host.Refuses(3389), "a connection to port 3389 went through");
                Ensure(host.Refuses(22), "a connection to port 22 went through");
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

    // Hosts the service's tunnel as a reused one, which it must refuse; returns the error.
    private static async Task<string> RefusedAsync(string argvLog, FakeService service)
    {
        DtsshException? error = null;
        var errors = await Capture(argvLog, async () =>
        {
            try
            {
                await Relay.FetchForHostingAsync(service.Client(), TunnelId, 2222, reused: true,
                    "or drop --tunnel to have dtssh create a tunnel", CancellationToken.None);
            }
            catch (DtsshException e) { error = e; }
        });
        Ensure(error is not null, "the tunnel was hosted");
        NoSecrets(error!.ToString() + errors, "the error");
        Ensure(!error.Message.Contains(HostToken, StringComparison.Ordinal), "the host token appeared in the error");
        return error.Message;
    }

    private static TunnelPort Port(int number, string protocol = "auto", params TunnelAccessControlEntry[] access) => new()
    {
        TunnelId = TunnelName,
        ClusterId = Cluster,
        PortNumber = (ushort)number,
        Protocol = protocol,
        AccessControl = access.Length == 0 ? null : new TunnelAccessControl { Entries = access },
    };

    private static Tunnel Hosted(TunnelPort[] ports, params TunnelAccessControlEntry[] access) => new()
    {
        TunnelId = TunnelName,
        ClusterId = Cluster,
        Ports = ports,
        AccessControl = new TunnelAccessControl { Entries = access },
    };

    private static TunnelAccessControlEntry Entry(
        TunnelAccessControlEntryType type, string? scope = null, bool deny = false, bool inverse = false, bool inherited = false) => new()
    {
        Type = type,
        IsDeny = deny,
        IsInverse = inverse,
        IsInherited = inherited,
        Subjects = [],
        Scopes = scope is null ? [] : [scope],
    };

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
        // Comma-separated JSON objects.
        public string Ports { get; init; } = SshPort;
        public string AccessEntries { get; init; } = "";
        public bool DenyAccessControl { get; init; }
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
            var query = request.RequestUri?.Query ?? "";
            Requests.Add(new Request(request.Method.Method, request.Headers.Authorization?.ToString(), body, query));
            if (request.Method == HttpMethod.Get)
            {
                var withAccess = query.Contains("includeAccessControl=true", StringComparison.Ordinal);
                if (withAccess && DenyAccessControl) return Reply(HttpStatusCode.Forbidden, "{}");
                return Reply(HttpStatusCode.OK, TunnelJson(withAccess));
            }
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

        private string TunnelJson(bool withAccess) =>
            $"{{\"tunnelId\":\"{TunnelName}\",\"clusterId\":\"{Cluster}\",\"labels\":[\"dtssh\"]," +
            (withAccess ? $"\"accessControl\":{{\"entries\":[{AccessEntries}]}}," : "") +
            $"\"ports\":[{Ports}]}}";

        private static HttpResponseMessage Reply(HttpStatusCode status, string json, string type = "application/json") =>
            new(status) { Content = new StringContent(json, Encoding.UTF8, type) };
    }

    private sealed record Request(string Method, string? Authorization, string Body, string Query);

    // Calls the relay host as the SDK does.
    private sealed class ProbeHost(TunnelManagementClient mgmt) : SinglePortTunnelHost(mgmt, new TraceSource("test"), 2222)
    {
        public async Task<int[]> RefreshedPortsAsync(Tunnel hosted)
        {
            Tunnel = hosted;
            await RefreshTunnelAsync(includePorts: true, CancellationToken.None);
            return (Tunnel?.Ports ?? []).Select(p => (int)p.PortNumber).ToArray();
        }

        public bool Refuses(int port)
        {
            var e = new ForwardedPortConnectingEventArgs(port, isIncoming: true, stream: null!, CancellationToken.None);
            OnForwardedPortConnecting(this, e);
            return e.TransformTask is { IsCompletedSuccessfully: true, Result: null };
        }
    }
}
