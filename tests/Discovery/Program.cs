using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using Dtssh.Auth;
using Dtssh.Commands;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Json;
using Dtssh.Keys;
using Dtssh.Ssh;

// Discovery and pin refresh must validate metadata before writing. Offline: this program is
// also the devtunnel CLI stand-in.
internal static class Checks
{
    private const string ListVariable = "DTSSH_TEST_LIST";
    private const string ShowVariable = "DTSSH_TEST_SHOW";

    private const string AlphaTunnel = "alpha-abc1234.usw2";
    private const string EvilTunnel = "evil-eee5555.usw2";

    private const string UserConfig = "Host personal\n    HostName example.com\n    User me\n";
    private const string UserKnownHosts = "example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n";

    private static readonly Ed25519Identity HostKey1 = Ed25519Identity.FromSeed(Bytes(1), "dtssh-host");
    private static readonly Ed25519Identity HostKey2 = Ed25519Identity.FromSeed(Bytes(2), "dtssh-host");
    private static readonly string ClientSeed = Ed25519Identity.SeedB64(Bytes(7));
    private static readonly string Key1 = Canonical(HostKey1.PublicLine);
    private static readonly string Key2 = Canonical(HostKey2.PublicLine);

    private static string root = "";
    private static string home = "";
    private static string data = "";
    private static string io = "";

    private static async Task<int> Main(string[] args)
    {
        if (args.Length != 0) return StandIn(args);

        root = Path.Combine(Path.GetTempPath(), "dtssh-discovery-" + Guid.NewGuid().ToString("N"));
        io = root + "-io";
        try
        {
            Directory.CreateDirectory(io);
            Environment.SetEnvironmentVariable("DTSSH_DEBUG", null);
            Environment.SetEnvironmentVariable("DTSSH_HOSTKEY_TTL", null);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", AppHost());
            Environment.SetEnvironmentVariable(ListVariable, Path.Combine(io, "list.json"));
            Environment.SetEnvironmentVariable(ShowVariable, Path.Combine(io, "show.json"));
            UseHome(Path.Combine(root, "home"), Path.Combine(root, "data"));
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
            foreach (var d in new[] { root, io })
                if (Directory.Exists(d)) Directory.Delete(d, recursive: true);
        }
    }

    // The devtunnel stand-in: `list` and `show` print the replies the checks wrote.
    private static int StandIn(string[] args)
    {
        var reply = args[0] switch
        {
            "list" => Environment.GetEnvironmentVariable(ListVariable),
            "show" => Environment.GetEnvironmentVariable(ShowVariable),
            _ => null,
        };
        if (reply is null || !File.Exists(reply)) return 1;
        Console.Out.Write(File.ReadAllText(reply));
        return 0;
    }

    // Records a real host never publishes: each must leave every file as it was.
    private static IEnumerable<(string Name, CliTunnel Tunnel)> Hostile()
    {
        CliTunnel Evil(string description) => Tunnel(EvilTunnel, description);

        yield return ("alias-newline-directive", Evil(Record(alias: "alpha\nHost *\n    ProxyCommand touch /tmp/pwned")));
        yield return ("alias-wildcard", Evil(Record(alias: "*")));
        yield return ("alias-pattern", Evil(Record(alias: "alpha*")));
        yield return ("alias-negation", Evil(Record(alias: "!alpha")));
        yield return ("alias-space", Evil(Record(alias: "alpha beta")));
        yield return ("alias-traversal", Evil(Record(alias: "../../outside")));
        yield return ("alias-backslash", Evil(Record(alias: "..\\..\\outside")));
        yield return ("alias-absolute", Evil(Record(alias: "/tmp/outside")));
        yield return ("alias-drive", Evil(Record(alias: "C:\\outside")));
        yield return ("alias-dash", Evil(Record(alias: "-oProxyCommand=x")));
        yield return ("alias-percent", Evil(Record(alias: "alpha%h")));
        yield return ("user-newline-directive", Evil(Record(user: "alice\n    ProxyCommand touch /tmp/pwned")));
        yield return ("user-space", Evil(Record(user: "alice -oProxyCommand=x")));
        yield return ("user-quote", Evil(Record(user: "alice\"")));
        yield return ("user-percent", Evil(Record(user: "%u")));
        yield return ("user-dash", Evil(Record(user: "-oProxyCommand=x")));
        yield return ("user-empty", Evil(Record(user: "")));
        yield return ("user-missing", Evil(Record(user: null)));
        yield return ("port-zero", Evil(Record(port: 0)));
        yield return ("port-too-big", Evil(Record(port: 70000)));
        yield return ("port-negative", Evil(Record(port: -1)));
        yield return ("hostkey-two-lines", Evil(Record(hostPub: Key2 + "\nalpha " + Key1)));
        yield return ("hostkey-cert-authority", Evil(Record(hostPub: "@cert-authority * " + Key2)));
        yield return ("hostkey-revoked-marker", Evil(Record(hostPub: "@revoked * " + Key2)));
        yield return ("hostkey-bad-base64", Evil(Record(hostPub: "ssh-ed25519 not*base64")));
        yield return ("hostkey-type-mismatch", Evil(Record(hostPub: "ssh-rsa " + Key2.Split(' ')[1])));
        yield return ("hostkey-unknown-type", Evil(Record(hostPub: "ssh-dss " + Key2.Split(' ')[1])));
        yield return ("hostkey-type-only", Evil(Record(hostPub: "ssh-ed25519")));
        yield return ("hostkey-trailing-bytes", Evil(Record(hostPub: "ssh-ed25519 " + Convert.ToBase64String(
            Convert.FromBase64String(Key2.Split(' ')[1]).Concat(new byte[] { 0, 0, 0, 0 }).ToArray()))));
        yield return ("version-2", Evil(Record(v: 2)));
        yield return ("seed-missing", Evil(Record(seed: null)));
        yield return ("seed-short", Evil(Record(seed: Ed25519Identity.SeedB64(new byte[16]))));
        yield return ("seed-not-base64", Evil(Record(seed: "not a seed!")));
        yield return ("created-by-control", Evil(Record(createdBy: "box\u001b[2J")));
        yield return ("malformed-json", Evil("{\"v\":1,\"a\":\"evil\""));
        yield return ("tunnel-id-space", Tunnel("evil eee5555; touch pwned", Record()));
        yield return ("tunnel-id-newline", Tunnel("evil-eee5555\nHost *", Record()));
        yield return ("tunnel-id-percent", Tunnel("evil-%h", Record()));
    }

    private static async Task<int> RunChecksAsync()
    {
        var checks = new List<(string Name, Func<Task> Run)>
        {
            // A well-formed record installs the same block, pin and key layout as before.
            ("discover-installs-well-formed-record", async () =>
            {
                await SeedAsync();
                Same(Read(Paths.SshConfigPath()), UserConfig + ExpectedBlock("alpha", "alice", AlphaTunnel, pinned: true));
                Same(Read(KnownHosts()), "other.example " + Key2 + "\nalpha " + Key1 + "\n");
                var key = Read(Path.Combine(data, "client", "alpha.key"));
                Ensure(key.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----\n", StringComparison.Ordinal), "alpha.key isn't a key");
                // The key body up to the private section (which holds random check bytes) names the public key.
                Same(PemPrefix(key), PemPrefix(Ed25519Identity.FromSeed(Bytes(7), "dtssh-alpha").PrivatePem));
            }),
            ("discover-without-host-key-is-unpinned", async () =>
            {
                Reset();
                await DiscoverAsync(Tunnel(AlphaTunnel, Record(hostPub: "")));
                Same(Read(Paths.SshConfigPath()), UserConfig + ExpectedBlock("alpha", "alice", AlphaTunnel, pinned: false));
                Same(Read(KnownHosts()), "other.example " + Key2 + "\n");
                var (_, errors) = await DiscoverAsync(Tunnel(AlphaTunnel, Record(hostPub: "")));
                Same(Read(Paths.SshConfigPath()), UserConfig + ExpectedBlock("alpha", "alice", AlphaTunnel, pinned: false));
                Same(errors, "");
            }),
            // Only --accept-new drops an existing pin.
            ("rediscover-without-host-key-keeps-pin", async () =>
            {
                await SeedAsync();
                var before = Snapshot();
                var (output, errors) = await DiscoverAsync(Tunnel(AlphaTunnel, Record(hostPub: "")));
                Ensure(output.Contains("wired up alpha", StringComparison.Ordinal), $"output: {output}");
                Ensure(errors.Contains("\"alpha\" no longer publishes a host key; kept the existing pin", StringComparison.Ordinal),
                    $"errors: {errors}");
                Same(Read(Paths.SshConfigPath()), Text(before[Rel(Paths.SshConfigPath())]));
                Same(Read(KnownHosts()), Text(before[Rel(KnownHosts())]));
            }),
            ("accept-new-unpins-explicitly", async () =>
            {
                await SeedAsync();
                var (_, errors) = await DiscoverAsync(["--accept-new"], Tunnel(AlphaTunnel, Record(hostPub: "")));
                Same(errors, "");
                Same(Read(Paths.SshConfigPath()), UserConfig + ExpectedBlock("alpha", "alice", AlphaTunnel, pinned: false));
                Ensure(!SshConfigFile.List().Single().Pinned, "alpha is still pinned");
                await DiscoverAsync(["--accept-new"], Tunnel(AlphaTunnel, Record(hostPub: HostKey2.PublicLine)));
                Same(Read(Paths.SshConfigPath()), UserConfig + ExpectedBlock("alpha", "alice", AlphaTunnel, pinned: true));
                Same(Read(KnownHosts()), "other.example " + Key2 + "\nalpha " + Key2 + "\n");
            }),
            ("pinned-alias-without-pin-line-is-skipped", async () =>
            {
                await SeedAsync();
                File.WriteAllText(KnownHosts(), "other.example " + Key2 + "\n");
                var before = Snapshot();
                var (_, errors) = await DiscoverAsync(Tunnel(AlphaTunnel, Record(hostPub: "")));
                SameFiles(before, Snapshot(), "missing-pin");
                Ensure(errors.Contains("dtssh: skip \"alpha\"", StringComparison.Ordinal)
                    && errors.Contains("--accept-new", StringComparison.Ordinal), $"errors: {errors}");
            }),
            ("rediscover-with-new-host-key-rotates-pin", async () =>
            {
                await SeedAsync();
                await DiscoverAsync(Tunnel(AlphaTunnel, Record(hostPub: HostKey2.PublicLine)));
                Same(Read(Paths.SshConfigPath()), UserConfig + ExpectedBlock("alpha", "alice", AlphaTunnel, pinned: true));
                Same(Read(KnownHosts()), "other.example " + Key2 + "\nalpha " + Key2 + "\n");
            }),
            ("failed-pin-refresh-keeps-pin", async () =>
            {
                await SeedAsync();
                var before = Snapshot();
                File.Delete(Environment.GetEnvironmentVariable(ShowVariable)!);
                await Dtssh.Discovery.HostKey.ReconcileAsync(AlphaTunnel, cold: true);
                SameFiles(before, Snapshot(), "failed-fetch");
                WriteShow(Tunnel(AlphaTunnel, Record(hostPub: "")));
                await Dtssh.Discovery.HostKey.ReconcileAsync(AlphaTunnel, cold: true);
                SameFiles(before, Snapshot(), "no-host-key");
            }),
            // Records from older and newer hosts are the same wire format; the host's key comment is dropped.
            ("record-format-unchanged", () =>
            {
                var meta = new Discover.Meta("alpha", 2222, "alice", HostKey1.PublicLine, ClientSeed, "box");
                Same(meta.Encode(),
                    $"{{\"v\":1,\"a\":\"alpha\",\"p\":2222,\"u\":\"alice\",\"h\":\"{HostKey1.PublicLine}\",\"k\":\"{ClientSeed}\",\"c\":\"box\"}}");
                Ensure(Discover.Meta.TryDecode(meta.Encode(), out var back, out var error), $"decode failed: {error}");
                Ensure(back == meta with { HostPub = Key1 }, $"decoded {back}");
                Ensure(Discover.Meta.TryDecode(Record(hostPub: "", createdBy: null), out var bare), "a record without h/c was rejected");
                Same(bare.HostPub, "");
                Same(bare.CreatedBy, "");
                return Task.CompletedTask;
            }),
            ("non-dtssh-descriptions-are-quiet", () =>
            {
                foreach (var desc in new[] { null, "", "my web tunnel", "{\"name\":\"x\"}", "{\"v\":0,\"a\":\"alpha\"}", "{\"v\":1}" })
                {
                    Ensure(!Discover.Meta.TryDecode(desc, out _, out var error), $"decoded \"{desc}\"");
                    Ensure(error is null, $"\"{desc}\" reported \"{error}\"");
                }
                return Task.CompletedTask;
            }),
            ("mixed-list-installs-only-valid-record", async () =>
            {
                await SeedAsync();
                var before = Snapshot();
                var (output, errors) = await DiscoverAsync(
                    Tunnel("beta-bbb2222.usw2", Record(alias: "beta", user: "bob", hostPub: HostKey2.PublicLine)),
                    Tunnel(EvilTunnel, Record(alias: "evil\nHost *")),
                    Tunnel("gamma-ccc3333.usw2", Record(alias: "gamma", user: "x y")));
                var after = Snapshot();

                Ensure(output.Contains("wired up beta", StringComparison.Ordinal), $"output: {output}");
                Ensure(!output.Contains("gamma", StringComparison.Ordinal) && !output.Contains("evil", StringComparison.Ordinal),
                    $"output: {output}");
                Ensure(errors.Contains($"ignoring tunnel {EvilTunnel}: invalid alias", StringComparison.Ordinal), $"errors: {errors}");
                Ensure(errors.Contains("ignoring tunnel gamma-ccc3333.usw2: invalid user name", StringComparison.Ordinal), $"errors: {errors}");
                var config = Rel(Paths.SshConfigPath());
                var knownHosts = Rel(KnownHosts());
                var betaKey = Rel(Path.Combine(data, "client", "beta.key"));
                Same(Text(after[config]), Text(before[config]) + ExpectedBlock("beta", "bob", "beta-bbb2222.usw2", pinned: true));
                Same(Text(after[knownHosts]), Text(before[knownHosts]) + "beta " + Key2 + "\n");
                Ensure(after.ContainsKey(betaKey), "beta.key wasn't written");
                Ensure(after.Keys.Except(before.Keys).SequenceEqual([betaKey]),
                    $"new files: {string.Join(", ", after.Keys.Except(before.Keys))}");
                foreach (var f in before.Keys.Where(k => k != config && k != knownHosts))
                    Ensure(after[f].AsSpan().SequenceEqual(before[f]), $"{f} changed");
            }),
            // Paths with spaces must be quoted the way ssh reads them.
            ("paths-with-spaces-are-quoted", async () =>
            {
                UseHome(Path.Combine(root, "home"), Path.Combine(root, "data dir"));
                try
                {
                    Reset();
                    await DiscoverAsync(Tunnel(AlphaTunnel, Record()));
                    var config = Read(Paths.SshConfigPath());
                    var keyPath = Path.Combine(data, "client", "alpha.key");
                    Ensure(config.Contains($"    IdentityFile \"{keyPath}\"\n", StringComparison.Ordinal), config);
                    Ensure(config.Contains($"    UserKnownHostsFile \"{KnownHosts()}\"\n", StringComparison.Ordinal), config);
                    Ensure(File.Exists(keyPath), "alpha.key is missing");
                }
                finally { UseHome(Path.Combine(root, "home"), Path.Combine(root, "data")); }
            }),
            ("config-path-quoting", () =>
            {
                Same(SshSyntax.ConfigPath("/home/me/.local/share/dtssh/client/alpha.key"), "/home/me/.local/share/dtssh/client/alpha.key");
                Same(SshSyntax.ConfigPath("/home/my user/a.key"), "\"/home/my user/a.key\"");
                Same(SshSyntax.ConfigPath("/home/me/100%/a.key"), "/home/me/100%%/a.key");
                Same(SshSyntax.ConfigPath("/home/me/a\"b/c.key"), "\"/home/me/a\\\"b/c.key\"");
                Same(SshSyntax.ConfigPath("/home/me/#x/a.key"), "\"/home/me/#x/a.key\"");
                Throws(() => SshSyntax.ConfigPath("/home/me/a\nb.key"));
                if (OperatingSystem.IsWindows())
                {
                    Same(SshSyntax.ConfigPath(@"C:\Users\me\AppData\Local\dtssh\client\alpha.key"), @"C:\Users\me\AppData\Local\dtssh\client\alpha.key");
                    Same(SshSyntax.ConfigPath(@"C:\Users\RUNNER~1\a.key"), @"C:\Users\RUNNER~1\a.key");
                    Same(SshSyntax.ConfigPath(@"C:\Users\John Doe\a.key"), "\"C:\\Users\\John Doe\\a.key\"");
                    Same(SshSyntax.ConfigPath(@"\\server\share\a.key"), "\"\\\\\\server\\share\\a.key\"");
                    Same(SshSyntax.ProxyProgram(@"C:\Program Files\dtssh\dtssh.exe"), "\"C:\\Program Files\\dtssh\\dtssh.exe\"");
                }
                else
                {
                    Same(SshSyntax.ConfigPath("/home/me/a\\b.key"), "\"/home/me/a\\b.key\"");
                    Same(SshSyntax.ConfigPath("/home/me/a\\"), "\"/home/me/a\\\\\"");
                    Same(SshSyntax.ProxyProgram("/opt/my tools/dtssh"), "'/opt/my tools/dtssh'");
                    Same(SshSyntax.ProxyProgram("/opt/it's/dtssh"), "'/opt/it'\\''s/dtssh'");
                    Same(SshSyntax.ProxyProgram("/opt/$(x)/dtssh"), "'/opt/$(x)/dtssh'");
                }
                Same(SshSyntax.ProxyProgram("/usr/local/bin/dtssh"), "/usr/local/bin/dtssh");
                Same(SshSyntax.ProxyProgram("/opt/100%/dtssh"), "/opt/100%%/dtssh");
                return Task.CompletedTask;
            }),
            // "proxy" or "--port" in the dtssh path mustn't shadow the tunnel id.
            ("proxy-command-read-back", () =>
            {
                var bins = OperatingSystem.IsWindows()
                    ? new[] { @"C:\proxy x\--port 9\dtssh.exe", @"C:\Program Files\dtssh\dtssh.exe", @"C:\tools\dtssh.exe" }
                    : new[] { "/opt/proxy x/--port 9/dtssh", "/opt/a proxy/dtssh", "/usr/local/bin/dtssh" };
                foreach (var bin in bins)
                {
                    Reset();
                    new SshConfigFile.Entry
                    {
                        Alias = "alpha", User = "me", Port = 2222, TunnelId = AlphaTunnel,
                        IdentityFile = Path.Combine(data, "client", "alpha.key"), HostPublicKey = Key1, DtsshBin = bin,
                    }.Install();
                    var e = SshConfigFile.List().Single();
                    Ensure(e.TunnelId == AlphaTunnel && e.Port == 2222 && e.Pinned,
                        $"{bin}: read back tunnel \"{e.TunnelId}\" port {e.Port} pinned {e.Pinned}");
                }
                return Task.CompletedTask;
            }),
            ("host-key-parsing", () =>
            {
                Ensure(SshSyntax.TryCanonicalHostKey(HostKey1.PublicLine, out var k) && k == Key1, $"got \"{k}\"");
                Ensure(SshSyntax.TryCanonicalHostKey("  " + Key1.Replace(" ", "   ") + "   a comment  ", out k) && k == Key1, $"got \"{k}\"");
                var ecdsa = EcdsaKey();
                Ensure(SshSyntax.TryCanonicalHostKey(ecdsa + " root@box", out k) && k == ecdsa, $"ecdsa got \"{k}\"");
                // The same blob with non-zero padding bits decodes to the same bytes but isn't canonical.
                var b64 = ecdsa.Split(' ')[1];
                var loose = b64[..^2] + (char)(b64[^2] + 1) + "=";
                Ensure(Convert.FromBase64String(loose).AsSpan().SequenceEqual(Convert.FromBase64String(b64)), "padding test is wrong");
                foreach (var bad in new[]
                {
                    null, "", "   ", "ssh-ed25519", Key1 + "\n" + Key2, Key1 + " a\rb", Key1 + " c\u0000", Key1 + "\tc",
                    "@cert-authority * " + Key1, "alpha " + Key1, "ecdsa-sha2-nistp256 " + loose,
                    "ssh-ed25519 " + ecdsa.Split(' ')[1],
                })
                    Ensure(!SshSyntax.TryCanonicalHostKey(bad, out _), $"accepted \"{bad}\"");
                return Task.CompletedTask;
            }),
            ("names", () =>
            {
                foreach (var a in new[] { "alpha", "dt-box", "dt-box-wsl-ubuntu-24-04", "host.example_1", "A1" })
                    Ensure(SshSyntax.IsAlias(a), $"rejected alias \"{a}\"");
                foreach (var a in new[] { "", "-x", ".x", "_x", "a b", "a*", "a?", "!a", "a/b", "a\\b", "a%h", "a\n", "é", new string('a', 201) })
                    Ensure(!SshSyntax.IsAlias(a), $"accepted alias \"{a}\"");
                foreach (var u in new[] { "alice", "first.last", "svc_dtssh", "user@example.com", "CORP\\alice", "jöhn" })
                    Ensure(SshSyntax.IsUser(u), $"rejected user \"{u}\"");
                foreach (var u in new[] { null, "", "-o", "a b", "a\tb", "a\"", "a'", "%u", "a#b", "a\n", new string('a', 129) })
                    Ensure(!SshSyntax.IsUser(u), $"accepted user \"{u}\"");
                return Task.CompletedTask;
            }),
            ("host-rejects-unsafe-alias-and-user", async () =>
            {
                Reset();
                var e = await ThrowsAsync(() => HostCommand.RunAsync(["--alias", "web*"]));
                Ensure(e.Message.StartsWith("invalid --alias \"web*\"", StringComparison.Ordinal), e.Message);
                e = await ThrowsAsync(() => HostCommand.RunAsync(["--alias", "box", "--user", "John Doe"]));
                Same(e.Message, "login user \"John Doe\" isn't a plain account name: pass --user");
            }),
            // The pin refresh reads the same metadata, so a bad record must not reach known_hosts.
            ("pin-refresh-ignores-hostile-records", async () =>
            {
                foreach (var (name, record) in new[]
                {
                    ("two-lines", Record(hostPub: Key2 + "\nalpha " + Key2)),
                    ("cert-authority", Record(hostPub: "@cert-authority * " + Key2)),
                    ("bad-user", Record(hostPub: HostKey2.PublicLine, user: "x\nHost *")),
                    ("version-2", Record(hostPub: HostKey2.PublicLine, v: 2)),
                    ("bad-port", Record(hostPub: HostKey2.PublicLine, port: 0)),
                })
                {
                    await SeedAsync();
                    var before = Snapshot();
                    WriteShow(Tunnel(AlphaTunnel, record));
                    await Dtssh.Discovery.HostKey.ReconcileAsync(AlphaTunnel, cold: true);
                    SameFiles(before, Snapshot(), name);
                }
            }),
            ("update-pin-takes-one-key", async () =>
            {
                await SeedAsync();
                var before = Snapshot();
                Ensure(!SshConfigFile.UpdatePin("alpha", Key2 + "\nalpha2 " + Key2), "two lines were pinned");
                Ensure(!SshConfigFile.UpdatePin("alpha", "@cert-authority * " + Key2), "a marker was pinned");
                Ensure(!SshConfigFile.UpdatePin("alpha*", Key2), "a pattern was pinned");
                Ensure(!SshConfigFile.UpdatePin("alpha\nevil", Key2), "a newline alias was pinned");
                SameFiles(before, Snapshot(), "update-pin");
            }),
            ("pin-refresh-takes-rotated-key", async () =>
            {
                await SeedAsync();
                var before = Snapshot();
                WriteShow(Tunnel(AlphaTunnel, Record(hostPub: HostKey2.PublicLine)));
                var errors = await CaptureErrorsAsync(() => Dtssh.Discovery.HostKey.ReconcileAsync(AlphaTunnel, cold: true));
                Ensure(errors.Contains("host key for \"alpha\" changed", StringComparison.Ordinal), $"errors: {errors}");
                Same(Read(KnownHosts()), "other.example " + Key2 + "\nalpha " + Key2 + "\n");
                Same(Read(Paths.SshConfigPath()), Text(before[Rel(Paths.SshConfigPath())]));
            }),
            // No alias may resolve outside the client dir.
            ("alias-files-stay-in-client-dir", () =>
            {
                Same(KeyStore.AliasFile("alpha", ".key")!, Path.Combine(data, "client", "alpha.key"));
                Same(KeyStore.AliasFile("gamma-ccc3333", ".token")!, Path.Combine(data, "client", "gamma-ccc3333.token"));
                foreach (var bad in new[]
                {
                    "", ".", "..", "../outside", "..\\outside", "a/b", "a\\b", "/tmp/outside",
                    "C:\\outside", "C:outside", "\\\\server\\share\\x", "a:stream", "a\nb", ".hidden",
                    " lead", "trail ", "a*b", "a?b", "a\"b", "a<b", "a>b", "a|b", "caf\u00e9", new string('a', 201),
                })
                    Ensure(KeyStore.AliasFile(bad, ".key") is null, $"\"{SshSyntax.Printable(bad)}\" was accepted");
                foreach (var device in new[] { "con", "NUL", "aux", "prn", "com1", "LPT9", "con.x", "nul .x" })
                    Ensure((KeyStore.AliasFile(device, ".key") is null) == OperatingSystem.IsWindows(),
                        $"device name \"{device}\" handled wrongly");
                return Task.CompletedTask;
            }),
            ("remove-stays-in-client-dir", async () =>
            {
                await SeedAsync();
                var victims = Victims();
                foreach (var alias in VictimAliases())
                {
                    var errors = await CaptureErrorsAsync(() => RemoveCommand.RunAsync([alias]));
                    Ensure(errors.Contains("left the client key directory untouched", StringComparison.Ordinal),
                        $"remove {alias}: {errors}");
                }
                VictimsIntact(victims);
                Ensure(File.Exists(Path.Combine(data, "client", "alpha.key")), "an unrelated key was deleted");
            }),
            ("prune-stays-in-client-dir", async () =>
            {
                await SeedAsync();
                var victims = Victims();
                var config = Read(Paths.SshConfigPath());
                foreach (var alias in VictimAliases())
                    config += $"# >>> dtssh {alias} >>>\nHost stale\n# <<< dtssh {alias} <<<\n";
                File.WriteAllText(Paths.SshConfigPath(), config);
                await DiscoverAsync(["--prune"], Tunnel(AlphaTunnel, Record()));
                VictimsIntact(victims);
                Same(SshConfigFile.List().Single().Alias, "alpha");
            }),
            // A symlink planted at a key's name is replaced, not written through or deleted through.
            ("key-write-replaces-symlink", async () =>
            {
                Reset();
                var target = Path.Combine(root, "outside.txt");
                var missing = Path.Combine(root, "created-outside.key");
                File.WriteAllText(target, "keep");
                foreach (var to in new[] { target, missing })
                {
                    var link = Path.Combine(data, "client", "alpha.key");
                    if (!TrySymlink(link, to)) return;
                    await DiscoverAsync(Tunnel(AlphaTunnel, Record()));
                    Ensure(new FileInfo(link).LinkTarget is null, "the key is still a symlink");
                    Ensure(Read(link).StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----", StringComparison.Ordinal), "the key wasn't written");
                    File.Delete(link);
                }
                Same(Read(target), "keep");
                Ensure(!File.Exists(missing), "the key was written through a dangling symlink");
                Ensure(!Directory.EnumerateFiles(Path.Combine(data, "client"), "*.tmp").Any(), "a temp file was left behind");
            }),
            ("key-delete-removes-symlink-only", async () =>
            {
                await SeedAsync();
                var target = Path.Combine(root, "outside.txt");
                File.WriteAllText(target, "keep");
                var link = Path.Combine(data, "client", "beta.key");
                if (!TrySymlink(link, target)) return;
                await CaptureErrorsAsync(() => RemoveCommand.RunAsync(["beta"]));
                Ensure(new FileInfo(link).LinkTarget is null && !File.Exists(link), "the symlink wasn't removed");
                Same(Read(target), "keep");
            }),
        };
        foreach (var (name, record) in Hostile())
        {
            checks.Add(("discover-ignores-" + name, async () =>
            {
                await SeedAsync();
                var before = Snapshot();
                var (output, errors) = await DiscoverAsync(record);
                SameFiles(before, Snapshot(), name);
                Ensure(output.Contains("no discoverable hosts found", StringComparison.Ordinal), $"output: {output}");
                Ensure(errors.Contains("dtssh: ignoring tunnel ", StringComparison.Ordinal), $"errors: {errors}");
                Ensure(!errors.Contains("\nHost", StringComparison.Ordinal) && !errors.Contains('\u001b'),
                    $"errors echo raw text: {errors}");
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

    // A fresh home with user content, then a discovered, pinned "alpha".
    private static async Task SeedAsync()
    {
        Reset();
        await DiscoverAsync(Tunnel(AlphaTunnel, Record()));
    }

    private static void Reset()
    {
        if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        Directory.CreateDirectory(Path.Combine(home, ".ssh"));
        File.WriteAllText(Path.Combine(home, ".ssh", "config"), UserConfig);
        File.WriteAllText(Path.Combine(home, ".ssh", "known_hosts"), UserKnownHosts);
        Directory.CreateDirectory(Path.Combine(data, "client"));
        File.WriteAllText(KnownHosts(), "other.example " + Key2 + "\n");
    }

    private static void UseHome(string h, string d)
    {
        home = h;
        data = d;
        Paths.HomeOverride = h;
        Environment.SetEnvironmentVariable("DTSSH_HOME", d);
    }

    private static Task<(string Output, string Errors)> DiscoverAsync(params CliTunnel[] tunnels) =>
        DiscoverAsync([], tunnels);

    private static async Task<(string Output, string Errors)> DiscoverAsync(string[] args, params CliTunnel[] tunnels)
    {
        var list = JsonSerializer.Serialize(new CliListResult { Tunnels = tunnels }, AppJsonContext.Default.CliListResult);
        File.WriteAllText(Environment.GetEnvironmentVariable(ListVariable)!, list);
        var output = new StringWriter();
        var errors = new StringWriter();
        var (prevOut, prevErr) = (Console.Out, Console.Error);
        Console.SetOut(output);
        Console.SetError(errors);
        int code;
        try { code = await DiscoverCommand.RunAsync(args); }
        finally
        {
            Console.SetOut(prevOut);
            Console.SetError(prevErr);
        }
        Ensure(code == 0, $"discover exited {code}: {errors}");
        return (output.ToString(), errors.ToString());
    }

    private static void WriteShow(CliTunnel t) =>
        File.WriteAllText(Environment.GetEnvironmentVariable(ShowVariable)!,
            JsonSerializer.Serialize(new CliShowResult { Tunnel = t }, AppJsonContext.Default.CliShowResult));

    private static async Task<string> CaptureErrorsAsync(Func<Task> action)
    {
        var errors = new StringWriter();
        var (prevOut, prevErr) = (Console.Out, Console.Error);
        Console.SetOut(TextWriter.Null);
        Console.SetError(errors);
        try { await action(); }
        finally
        {
            Console.SetOut(prevOut);
            Console.SetError(prevErr);
        }
        return errors.ToString();
    }

    // Files beside and above the client dir that a traversing alias would reach.
    private static Dictionary<string, string> Victims()
    {
        var victims = new Dictionary<string, string>();
        foreach (var p in new[]
        {
            Path.Combine(root, "victim.key"), Path.Combine(root, "victim.token"),
            Path.Combine(data, "victim.key"), Path.Combine(home, ".ssh", "id_ed25519.key"),
        })
        {
            File.WriteAllText(p, "victim " + p);
            victims[p] = "victim " + p;
        }
        return victims;
    }

    private static IEnumerable<string> VictimAliases() =>
    [
        "../../victim", "..\\..\\victim", "../victim", Path.Combine(root, "victim"),
        Path.Combine(home, ".ssh", "id_ed25519"), "../../home/.ssh/id_ed25519",
    ];

    private static void VictimsIntact(Dictionary<string, string> victims)
    {
        foreach (var (p, text) in victims)
            Ensure(File.Exists(p) && Read(p) == text, $"{Rel(p)} was touched");
    }

    // Symlinks need Developer Mode or elevation on Windows; report when they're unavailable.
    private static bool TrySymlink(string link, string target)
    {
        try
        {
            File.CreateSymbolicLink(link, target);
            return true;
        }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException)
        {
            Console.WriteLine($"  (symlinks unavailable here, skipped: {e.Message.Trim()})");
            return false;
        }
    }

    private static CliTunnel Tunnel(string fullId, string description)
    {
        var dot = fullId.LastIndexOf('.');
        return new CliTunnel
        {
            TunnelId = dot > 0 ? fullId[..dot] : fullId,
            ClusterId = dot > 0 ? fullId[(dot + 1)..] : null,
            Labels = ["dtssh"],
            Description = description,
            HostConnections = 1,
        };
    }

    private static string Record(
        string? alias = "alpha", int port = 2222, string? user = "alice", string? hostPub = null,
        string? seed = "", string? createdBy = "box", int v = 1) =>
        JsonSerializer.Serialize(new PairingMeta
        {
            V = v,
            Alias = alias,
            Port = port,
            User = user,
            HostPub = hostPub ?? HostKey1.PublicLine,
            Seed = seed == "" ? ClientSeed : seed,
            CreatedBy = createdBy,
        }, AppJsonContext.Default.PairingMeta);

    // The block discover wrote before these checks existed, for plain paths.
    private static string ExpectedBlock(string alias, string user, string tunnel, bool pinned)
    {
        var b = new StringBuilder();
        b.Append($"# >>> dtssh {alias} >>>\n");
        b.Append($"Host {alias}\n");
        b.Append($"    User {user}\n");
        b.Append($"    IdentityFile {Path.Combine(data, "client", alias + ".key")}\n");
        b.Append("    IdentitiesOnly yes\n");
        b.Append($"    ProxyCommand {Environment.ProcessPath} proxy {tunnel} --port 2222\n");
        if (pinned)
        {
            b.Append($"    UserKnownHostsFile {KnownHosts()}\n");
            b.Append("    StrictHostKeyChecking yes\n");
        }
        else b.Append("    StrictHostKeyChecking accept-new\n");
        b.Append("    ServerAliveInterval 30\n");
        b.Append($"# <<< dtssh {alias} <<<\n");
        return b.ToString();
    }

    private static string KnownHosts() => Path.Combine(data, "client", "known_hosts");

    private static Dictionary<string, byte[]> Snapshot() =>
        Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .ToDictionary(Rel, File.ReadAllBytes);

    private static string Rel(string path) => Path.GetRelativePath(root, path);

    private static void SameFiles(Dictionary<string, byte[]> before, Dictionary<string, byte[]> after, string what)
    {
        Ensure(before.Keys.Order().SequenceEqual(after.Keys.Order()),
            $"{what}: files went from [{string.Join(", ", before.Keys.Order())}] to [{string.Join(", ", after.Keys.Order())}]");
        foreach (var (f, bytes) in before)
            Ensure(after[f].AsSpan().SequenceEqual(bytes), $"{what}: {f} changed to:\n{Text(after[f])}");
    }

    private static string EcdsaKey()
    {
        var blob = new List<byte>();
        void Str(byte[] b)
        {
            var len = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(len, (uint)b.Length);
            blob.AddRange(len);
            blob.AddRange(b);
        }
        Str("ecdsa-sha2-nistp256"u8.ToArray());
        Str("nistp256"u8.ToArray());
        Str(Enumerable.Range(0, 65).Select(i => (byte)(i == 0 ? 4 : i)).ToArray());
        return "ecdsa-sha2-nistp256 " + Convert.ToBase64String(blob.ToArray());
    }

    private static byte[] Bytes(byte b) => Enumerable.Repeat(b, Ed25519Identity.SeedSize).ToArray();

    private static string Canonical(string line) => string.Join(' ', line.Split(' ').Take(2));

    private static string PemPrefix(string pem) =>
        string.Concat(pem.Split('\n').Where(l => l.Length > 0 && !l.StartsWith("-----", StringComparison.Ordinal)))[..120];

    private static string Read(string path) => File.ReadAllText(path);

    private static string Text(byte[] b) => Encoding.UTF8.GetString(b);

    // DTSSH_DEVTUNNEL takes a path without arguments, so name the apphost even under `dotnet`.
    private static string AppHost()
    {
        var path = Path.Combine(AppContext.BaseDirectory,
            typeof(Checks).Assembly.GetName().Name + (OperatingSystem.IsWindows() ? ".exe" : ""));
        return File.Exists(path) ? path : throw new FileNotFoundException("The harness's apphost is missing", path);
    }

    private static void Throws(Action action)
    {
        try { action(); }
        catch (DtsshException) { return; }
        throw new InvalidOperationException("no exception");
    }

    private static async Task<DtsshException> ThrowsAsync(Func<Task> action)
    {
        try { await action(); }
        catch (DtsshException e) { return e; }
        throw new InvalidOperationException("no exception");
    }

    private static void Same(string actual, string expected) =>
        Ensure(actual == expected, $"expected \"{expected}\", got \"{actual}\"");

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
