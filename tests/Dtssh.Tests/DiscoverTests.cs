using Dtssh.Commands;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Keys;
using Dtssh.Ssh;
using FakeDevtunnel;

namespace Dtssh.Tests;

// `dtssh discover` sets up a client in one step. It pins each host key the account publishes
// the first time, and never changes a pin afterwards.
public sealed class DiscoverTests
{
    [Fact]
    public async Task OneStepPairsEveryHostAndPublishesOneRequest()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1), "dt-one");
        scope.AddHost("host-two.usw2", TestScope.Key(2), "dt-two");

        var first = await scope.Run("client", "discover", "--name", "laptop");
        first.Succeeded();
        scope.UseRole("client");
        Assert.Equal(new[] { "dt-one", "dt-two" }, SshConfigFile.List().Select(e => e.Alias).Order());
        Assert.All(SshConfigFile.List(), e => Assert.True(e.PairingVersion == 2 && e.Pinned));
        Assert.Equal(TestScope.Key(1), SshConfigFile.PinnedKey("dt-one").key);
        Assert.Equal(TestScope.Key(2), SshConfigFile.PinnedKey("dt-two").key);
        HostKey.RequirePairing("host-one.usw2", 2222);
        var client = SshPublicKey.Parse(File.ReadAllText(KeyStore.ClientIdentityPath + ".pub").Trim());
        var request = Assert.Single(SimulationState.Load(scope.StatePath).Tunnels,
            t => t.Labels.Contains(EnrollmentRequest.Label));
        Assert.Equal(new EnrollmentRequest("laptop", client.Line), EnrollmentRequest.Decode(request.Description));
        Assert.DoesNotContain("PRIVATE KEY", File.ReadAllText(scope.StatePath));
        Assert.Contains($"host key {SshPublicKey.Parse(TestScope.Key(1)).Fingerprint}", first.Output);
        Assert.Contains($"published request {request.TunnelId}", first.Output);
        Assert.Contains($"dtssh approve {request.TunnelId} --fingerprint {client.Fingerprint}", first.Output);
        Assert.Contains("On each host in manual mode that should let this client log in, run:", first.Output);
        Assert.Contains("Connect with:  ssh dt-one", first.Output);

        // Running it again changes nothing, and skips the update when the request is current.
        var config = File.ReadAllBytes(Paths.SshConfigPath());
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        var calls = scope.Calls().Count;
        var second = await scope.Run("client", "discover", "--name", "laptop");
        second.Succeeded();
        Assert.Contains("ready    dt-one", second.Output);
        Assert.Equal(config, File.ReadAllBytes(Paths.SshConfigPath()));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        Assert.Equal(new[] { "list", "show" }, scope.Calls().Skip(calls));

        // And a host in automatic mode then lets this client in.
        using (scope.InProcess("host"))
        {
            Assert.Equal(1, await new AutoApproval(new StringWriter()).SyncOnceAsync());
            Assert.Equal(client.Fingerprint, Assert.Single(HostAuthorizations.List()).Fingerprint);
        }
    }

    [Fact]
    public async Task AChangedHostKeyIsNeverPinnedByDiscover()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        (await scope.Run("client", "discover")).Succeeded();
        scope.UseRole("client");
        var config = File.ReadAllBytes(Paths.SshConfigPath());
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());

        // The same tunnel publishing a new key.
        var state = SimulationState.Load(scope.StatePath);
        state.Tunnels[0].Description = new Discover.Meta("dt-test", 2222, "testuser", TestScope.Key(2), "host").Encode();
        state.Save(scope.StatePath);
        var sameTunnel = await scope.Run("client", "discover");
        sameTunnel.Failed();
        Assert.Contains("NOT changed dt-test", sameTunnel.Error);
        Assert.Equal(config, File.ReadAllBytes(Paths.SshConfigPath()));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));

        // A new tunnel for the alias, with a new key.
        scope.RemoveTunnel("host-one.usw2");
        scope.AddHost("host-two.usw2", TestScope.Key(2));
        var newTunnel = await scope.Run("client", "discover");
        newTunnel.Failed();
        Assert.Contains("NOT changed dt-test", newTunnel.Error);
        Assert.Contains("dtssh pair host-two.usw2 --host-key <fingerprint shown on the host> --replace", newTunnel.Error);
        var listed = await scope.Run("client", "discover", "--list");
        listed.Failed();
        Assert.Contains("refused   dt-test", listed.Output);
        Assert.Contains("dtssh pair host-two.usw2 --host-key <fingerprint shown on the host> --replace", listed.Error);
        Assert.DoesNotContain("To set these up", listed.Output);
        Assert.Equal(config, File.ReadAllBytes(Paths.SshConfigPath()));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));

        // Only an explicit, verified re-pair replaces it.
        (await scope.Run("client", "pair", "host-two.usw2", "--host-key",
            SshPublicKey.Parse(TestScope.Key(2)).Fingerprint, "--replace")).Succeeded();
        Assert.Equal(TestScope.Key(2), SshConfigFile.PinnedKey("dt-test").key);
        Assert.Equal("host-two.usw2", Assert.Single(SshConfigFile.List()).TunnelId);
    }

    [Fact]
    public async Task AnAliasFollowsItsHostToANewTunnelWithTheSameKey()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        (await scope.Run("client", "discover")).Succeeded();
        scope.UseRole("client");
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        var identity = File.ReadAllBytes(KeyStore.ClientIdentityPath);

        scope.RemoveTunnel("host-one.usw2");
        scope.AddHost("host-two.usw2", TestScope.Key(1));
        var moved = await scope.Run("client", "discover");
        moved.Succeeded();
        Assert.Contains("updated  dt-test", moved.Output);
        Assert.Contains("now uses tunnel host-two.usw2 (same host key)", moved.Output);
        var entry = Assert.Single(SshConfigFile.List());
        Assert.Equal(("dt-test", "host-two.usw2"), (entry.Alias, entry.TunnelId));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        Assert.Equal(identity, File.ReadAllBytes(KeyStore.ClientIdentityPath));
        HostKey.RequirePairing("host-two.usw2", 2222);
    }

    [Theory]
    [InlineData("same key", true)]
    [InlineData("other key", false)]
    [InlineData("no pin", false)]
    public async Task AnUpstreamAliasMovesOnlyWhenItsPinMatches(string pin, bool moves)
    {
        using var scope = new TestScope();
        scope.AddHost("host-new.usw2", TestScope.Key(1));
        // What upstream v0.2.2's discover wrote: no version marker, a seed-derived key file,
        // and a pin in the same known_hosts file (or none, with accept-new).
        scope.UseRole("client");
        var clientDir = Paths.ClientDir();
        Directory.CreateDirectory(clientDir);
        var known = SshConfigFile.KnownHostsPath();
        var legacyBlock =
            "# >>> dtssh dt-test >>>\nHost dt-test\n    User testuser\n" +
            $"    IdentityFile {Path.Combine(clientDir, "dt-test.key")}\n    IdentitiesOnly yes\n" +
            "    ProxyCommand dtssh proxy host-old.usw2 --port 2222\n" +
            (pin == "no pin"
                ? "    StrictHostKeyChecking accept-new\n"
                : $"    UserKnownHostsFile {known}\n    StrictHostKeyChecking yes\n") +
            "    ServerAliveInterval 30\n# <<< dtssh dt-test <<<\nHost manual\n    User kept\n";
        File.WriteAllText(scope.Config("client"), legacyBlock);
        if (pin != "no pin")
            File.WriteAllText(known, "dt-test " + (pin == "same key" ? TestScope.Key(1) : TestScope.Key(2)) + "\n");
        var pins = File.Exists(known) ? File.ReadAllBytes(known) : null;

        var result = await scope.Run("client", "discover");
        var entry = Assert.Single(SshConfigFile.List());
        Assert.Contains("Host manual\n    User kept\n", File.ReadAllText(scope.Config("client")));
        if (moves)
        {
            result.Succeeded();
            Assert.Contains("updated  dt-test", result.Output);
            Assert.Contains("from an older dtssh", result.Output);
            Assert.Equal(("host-new.usw2", 2), (entry.TunnelId, entry.PairingVersion));
            Assert.True(SshConfigFile.SamePath(KeyStore.ClientIdentityPath, entry.IdentityFile));
            Assert.Equal(pins, File.ReadAllBytes(known));
            HostKey.RequirePairing("host-new.usw2", 2222);
        }
        else
        {
            result.Failed();
            Assert.Contains("NOT changed dt-test", result.Error);
            Assert.Equal(legacyBlock, File.ReadAllText(scope.Config("client")));
            Assert.Equal(pins, File.Exists(known) ? File.ReadAllBytes(known) : null);
            Assert.Equal(("host-old.usw2", 0), (entry.TunnelId, entry.PairingVersion));
        }
    }

    [Fact]
    public async Task UnconfirmedTunnelsSharingAnAliasWaitUntilOneIsLive()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        (await scope.Run("client", "discover")).Succeeded();
        // The host restarts on a new tunnel; neither shows a connection yet.
        scope.AddHost("host-two.usw2", TestScope.Key(1));
        var state = SimulationState.Load(scope.StatePath);
        foreach (var t in state.Tunnels) t.HostConnections = 0;
        state.Save(scope.StatePath);
        scope.UseRole("client");
        var config = File.ReadAllBytes(Paths.SshConfigPath());

        var waiting = await scope.Run("client", "discover");
        waiting.Succeeded();
        Assert.Contains("ready    dt-test", waiting.Output);
        Assert.Contains("none of the 2 tunnels for dt-test is online", waiting.Output);
        Assert.Equal(config, File.ReadAllBytes(Paths.SshConfigPath()));

        // Once the new tunnel is live, the old one is dropped and the alias follows the host.
        state = SimulationState.Load(scope.StatePath);
        state.Tunnels.Single(t => t.TunnelId == "host-two.usw2").HostConnections = 1;
        state.Save(scope.StatePath);
        (await scope.Run("client", "discover")).Succeeded();
        var entry = Assert.Single(SshConfigFile.List());
        Assert.Equal(("dt-test", "host-two.usw2"), (entry.Alias, entry.TunnelId));
    }

    [Fact]
    public async Task OfflineTunnelsSharingAnAliasAreReportedOnceAndLeftAlone()
    {
        using var scope = new TestScope();
        scope.AddHost("host-live.usw2", TestScope.Key(1), "dt-live");
        foreach (var id in new[] { "old-one.usw2", "old-two.usw2", "old-three.usw2" })
            scope.AddHost(id, TestScope.Key(2), "dt-gone");
        var state = SimulationState.Load(scope.StatePath);
        foreach (var t in state.Tunnels.Where(t => t.TunnelId.StartsWith("old-"))) t.HostConnections = 0;
        state.Save(scope.StatePath);

        var result = await scope.Run("client", "discover");
        result.Succeeded();
        var lines = result.Output.Split('\n');
        Assert.Single(lines, l => l.Contains("offline  dt-gone"));
        Assert.Contains("none of its 3 tunnels is online (old-one.usw2, old-two.usw2, old-three.usw2)", result.Output);
        Assert.DoesNotContain("dt-gone", result.Error);
        scope.UseRole("client");
        Assert.Equal("dt-live", Assert.Single(SshConfigFile.List()).Alias);
        Assert.Contains("Connect with:  ssh dt-live", result.Output);

        var quiet = await scope.Run("client", "discover", "-q");
        quiet.Succeeded();
        Assert.Equal("dt-live", quiet.Output.Trim());
    }

    [Fact]
    public async Task OnlyDtsshAliasesArePairedAutomatically()
    {
        using var scope = new TestScope();
        scope.AddHost("host-good.usw2", TestScope.Key(1), "dt-good_box");
        scope.AddHost("host-github.usw2", TestScope.Key(2), "github.com");
        scope.AddHost("host-dotted.usw2", TestScope.Key(3), "dt-box.lan");
        scope.AddHost("host-plain.usw2", TestScope.Key(4), "work-box");
        scope.AddHost("host-ip.usw2", TestScope.Key(5), "10.0.0.5");

        var result = await scope.Run("client", "discover");
        result.Failed();
        scope.UseRole("client");
        Assert.Equal("dt-good_box", Assert.Single(SshConfigFile.List()).Alias);
        foreach (var (alias, id) in new[] { ("github.com", "host-github.usw2"), ("dt-box.lan", "host-dotted.usw2"),
                     ("work-box", "host-plain.usw2"), ("10.0.0.5", "host-ip.usw2") })
        {
            Assert.Contains($"skipped {alias} (tunnel {id}): discover sets up only aliases that start with dt-", result.Error);
            Assert.False(SshConfigFile.PinnedKey(alias).ok);
        }
        Assert.Contains("dtssh pair host-github.usw2 --host-key <fingerprint shown on the host> --alias dt-<name>", result.Error);
        Assert.DoesNotContain("github.com", File.ReadAllText(scope.Config("client")));

        // An explicit, verified pairing can still use another name.
        (await scope.Run("client", "pair", "host-plain.usw2", "--host-key",
            SshPublicKey.Parse(TestScope.Key(4)).Fingerprint, "--alias", "work-box")).Succeeded();
        Assert.Contains(SshConfigFile.List(), e => e.Alias == "work-box");
    }

    [Theory]
    [InlineData("work-box")]
    [InlineData("dt-")]
    [InlineData("dt-box.lan")]
    [InlineData("github.com")]
    [InlineData("10.0.0.5")]
    public async Task PairRequiresAnExplicitAliasOutsideTheDiscoveryNamespace(string suggested)
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1), suggested);
        var fingerprint = SshPublicKey.Parse(TestScope.Key(1)).Fingerprint;
        var result = await scope.Run("client", "pair", "host-one.usw2", "--host-key", fingerprint, "--replace");
        result.Failed();
        Assert.Contains("--alias", result.Error);
        Assert.False(Directory.Exists(scope.Home("client")));
        Assert.Equal(new[] { "show" }, scope.Calls());
    }

    [Fact]
    public void HostAdvertisesAnExplicitCustomAliasInBothModes()
    {
        var meta = new Discover.Meta("work.box", 2222, "user", TestScope.Key(1), "host");
        var fingerprint = SshPublicKey.Parse(meta.HostPub).Fingerprint;
        foreach (var mode in new[] { HostCommand.Approval.Manual, HostCommand.Approval.Auto })
        {
            var original = Console.Out;
            using var text = new StringWriter();
            Console.SetOut(text);
            try { HostCommand.PrintBanner("host-one.usw2", meta, mode); }
            finally { Console.SetOut(original); }
            Assert.Contains($"dtssh pair host-one.usw2 --host-key {fingerprint} --alias work.box", text.ToString());
            Assert.Contains("dtssh request", text.ToString());
        }
    }

    [Fact]
    public async Task PairKeepsCustomNamesExplicitWhenReplacingAPin()
    {
        using var scope = new TestScope();
        const string id = "host-one.usw2";
        scope.AddHost(id, TestScope.Key(1), "work.box");
        var first = SshPublicKey.Parse(TestScope.Key(1)).Fingerprint;
        var next = SshPublicKey.Parse(TestScope.Key(2)).Fingerprint;
        (await scope.Run("client", "pair", id, "--alias", "work.box", "--host-key", next)).Failed();
        Assert.False(Directory.Exists(scope.Home("client")));
        (await scope.Run("client", "pair", id, "--alias", "work.box", "--host-key", first)).Succeeded();
        scope.UseRole("client");
        var config = File.ReadAllBytes(scope.Config("client"));
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        var identity = File.ReadAllBytes(KeyStore.ClientIdentityPath);
        scope.RemoveTunnel(id);
        scope.AddHost(id, TestScope.Key(2), "work.box");
        (await scope.Run("client", "pair", id, "--host-key", next, "--replace")).Failed();
        (await scope.Run("client", "pair", id, "--host-key", next, "--alias", "work.box")).Failed();
        Assert.Equal(config, File.ReadAllBytes(scope.Config("client")));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        Assert.Equal(identity, File.ReadAllBytes(KeyStore.ClientIdentityPath));
        var discovery = await scope.Run("client", "discover");
        discovery.Failed();
        Assert.Contains("--alias work.box --replace", discovery.Error);
        (await scope.Run("client", "pair", id, "--host-key", next, "--alias", "work.box", "--replace")).Succeeded();
        Assert.Equal(TestScope.Key(2), SshConfigFile.PinnedKey("work.box").key);
    }

    [Fact]
    public async Task ANewTunnelWaitsWhileTheOldOneStillCountsAsLive()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        (await scope.Run("client", "discover")).Succeeded();
        // The host moved to a new tunnel, and the old one's count hasn't dropped yet.
        scope.AddHost("host-two.usw2", TestScope.Key(1));
        scope.UseRole("client");
        var config = File.ReadAllBytes(Paths.SshConfigPath());

        var waiting = await scope.Run("client", "discover");
        waiting.Failed();
        Assert.Contains("not yet dt-test: tunnel host-two.usw2 has the host key pinned for it", waiting.Error);
        Assert.Contains("ready    dt-test", waiting.Output);
        Assert.Equal(config, File.ReadAllBytes(Paths.SshConfigPath()));

        var state = SimulationState.Load(scope.StatePath);
        state.Tunnels.Single(t => t.TunnelId == "host-one.usw2").HostConnections = 0;
        state.Save(scope.StatePath);
        (await scope.Run("client", "discover")).Succeeded();
        var entry = Assert.Single(SshConfigFile.List());
        Assert.Equal(("dt-test", "host-two.usw2"), (entry.Alias, entry.TunnelId));

        // Two different hosts sharing an alias still get one suffixed alias each.
        scope.AddHost("other-host.usw2", TestScope.Key(9));
        var both = await scope.Run("client", "discover");
        both.Succeeded();
        Assert.Contains(SshConfigFile.List(), e => e.TunnelId == "other-host.usw2" && e.Alias.StartsWith("dt-test-"));
        Assert.Equal("host-two.usw2", SshConfigFile.List().Single(e => e.Alias == "dt-test").TunnelId);
    }

    [Fact]
    public async Task AVerifiedPairingKeepsItsChosenAlias()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        (await scope.Run("client", "pair", "host-one.usw2", "--alias", "work-box", "--host-key",
            SshPublicKey.Parse(TestScope.Key(1)).Fingerprint)).Succeeded();
        var result = await scope.Run("client", "discover");
        result.Succeeded();
        Assert.Contains("ready    work-box", result.Output);
        scope.UseRole("client");
        Assert.Equal("work-box", Assert.Single(SshConfigFile.List()).Alias);
    }

    [Fact]
    public async Task ListOnlyChangesNothing()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        var result = await scope.Run("client", "discover", "--list");
        result.Succeeded();
        Assert.Contains("available dt-test", result.Output);
        Assert.False(Directory.Exists(scope.Home("client")));
        Assert.False(File.Exists(scope.Config("client")));
        Assert.Equal(new[] { "list" }, scope.Calls());
        Assert.Single(SimulationState.Load(scope.StatePath).Tunnels);
    }

    // --prune removed aliases and --clean deleted tunnels, so the hint has to cover both.
    [Theory]
    [InlineData("--prune")]
    [InlineData("--clean")]
    [InlineData("--prune --clean")]
    public async Task RetiredFlagsSayHowToRemoveAnAliasOrATunnel(string flags)
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        var result = await scope.Run("client", ["discover", .. flags.Split(' ')]);
        result.Exited(1);
        Assert.Contains("`dtssh remove <alias>`", result.Error);
        Assert.Contains("`devtunnel delete <tunnel-id>`", result.Error);
        Assert.Contains("`dtssh doctor` shows where it is", result.Error);
        Assert.Empty(scope.Calls());
        Assert.False(Directory.Exists(scope.Home("client")));
    }
}
