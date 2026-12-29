using System.Text.Json;
using Dtssh.Auth;
using Dtssh.Commands;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Keys;
using Dtssh.Ssh;
using FakeDevtunnel;

namespace Dtssh.Tests;

// Saved tunnel IDs outlive their tunnels when one expires or is deleted. dtssh replaces
// only what it can prove is gone, and otherwise says how to recover.
public sealed class StaleTunnelTests
{
    [Fact]
    public async Task RequestReplacesASavedRecordThatIsGone()
    {
        using var scope = new TestScope();
        (await scope.Run("client", "request", "--name", "laptop")).Succeeded();
        var old = Assert.Single(SimulationState.Load(scope.StatePath).Tunnels);
        scope.RemoveTunnel(old.TunnelId);

        var result = await scope.Run("client", "request", "--name", "laptop");
        result.Succeeded();
        var replacement = Assert.Single(SimulationState.Load(scope.StatePath).Tunnels);
        Assert.NotEqual(old.TunnelId, replacement.TunnelId);
        Assert.Equal(EnrollmentRequest.Decode(old.Description).PublicKey,
            EnrollmentRequest.Decode(replacement.Description).PublicKey);
        Assert.Equal(replacement.TunnelId, File.ReadAllText(SavedRequest(scope)).Trim());
        Assert.Contains($"saved request {old.TunnelId} is no longer on your devtunnel account", result.Output);
        Assert.Contains("Hosts where this client is still approved don't need to approve it again.", result.Output);
        Assert.Contains("On any other host in manual mode that should let this client log in, run:", result.Output);
        Assert.Contains($"dtssh approve {replacement.TunnelId} --fingerprint", result.Output);
    }

    [Fact]
    public async Task RequestKeepsASavedRecordWhenTheListCannotConfirmItIsGone()
    {
        using var scope = new TestScope();
        (await scope.Run("client", "request")).Succeeded();
        var old = Assert.Single(SimulationState.Load(scope.StatePath).Tunnels).TunnelId;
        scope.RemoveTunnel(old);
        scope.FailOperations = "list";

        var result = await scope.Run("client", "request");
        result.Failed();
        Assert.Contains("dtssh request --new", result.Error);
        Assert.Empty(SimulationState.Load(scope.StatePath).Tunnels);
        Assert.Equal(old, File.ReadAllText(SavedRequest(scope)).Trim());
        Assert.Equal(1, scope.Calls().Count(c => c == "create"));
    }

    [Fact]
    public async Task RequestKeepsASavedRecordThatIsStillListed()
    {
        using var scope = new TestScope();
        (await scope.Run("client", "request")).Succeeded();
        var old = Assert.Single(SimulationState.Load(scope.StatePath).Tunnels).TunnelId;
        scope.FailOperations = "show";

        var result = await scope.Run("client", "request");
        result.Failed();
        Assert.Contains("dtssh request --new", result.Error);
        Assert.Equal(old, Assert.Single(SimulationState.Load(scope.StatePath).Tunnels).TunnelId);
        Assert.Equal(old, File.ReadAllText(SavedRequest(scope)).Trim());
        Assert.Equal(1, scope.Calls().Count(c => c == "create"));
    }

    [Fact]
    public async Task FailedCallsSayWhatTheCliReported()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        scope.FailOperations = "list,show";

        var requests = await scope.Run("host", "requests");
        requests.Failed();
        Assert.Contains("could not list tunnels: simulated failure: list (are you logged in?", requests.Error);
        var pair = await scope.Run("client", "pair", "host-one.usw2", "--host-key",
            SshPublicKey.Parse(TestScope.Key(1)).Fingerprint);
        pair.Failed();
        Assert.Contains("could not look up tunnel host-one.usw2: simulated failure: show;", pair.Error);
    }

    [Fact]
    public void CliFailureTextIsOnePrintableLine()
    {
        Assert.Equal("", DevtunnelCli.Detail(new ProcResult(1, "", " \r\n\u0007")));
        Assert.Equal(": [31mRate limit exceeded. [0m Please wait a minute.", DevtunnelCli.Detail(new ProcResult(1, "",
            "\u001b[31mRate limit exceeded.\u001b[0m\r\nPlease wait\u202e a minute.\u0007\n")));
        // Cut at 500 characters, never between the two halves of an emoji.
        Assert.Equal(": " + new string('x', 499) + "...",
            DevtunnelCli.Detail(new ProcResult(1, "", new string('x', 499) + "\U0001F60A and more")));
    }

    [Fact]
    public async Task MissingClusterNeverConfirmsThatASavedRequestIsGone()
    {
        using var scope = new TestScope();
        (await scope.Run("client", "request")).Succeeded();
        var state = SimulationState.Load(scope.StatePath);
        var id = Assert.Single(state.Tunnels).TunnelId;
        var name = id.Split('.')[0];
        scope.FailOperations = "show";
        foreach (var (reply, exact) in new[]
        {
            ($$"""[{"tunnelId":"{{id}}"}]""", true),
            ($$"""[{"tunnelId":"{{name}}","clusterId":"usw2"}]""", true),
            ($$"""[{"tunnelId":"{{name}}"}]""", false),
            ("[null]", false),
        })
        {
            state.ListReply = reply;
            state.Save(scope.StatePath);
            var doctor = await scope.Run("client", "doctor");
            doctor.Succeeded();
            Assert.DoesNotContain("is missing", doctor.Output);
            Assert.Contains(exact ? $"[ok] request {id}" : "[--]", doctor.Output);
            var request = await scope.Run("client", "request");
            request.Failed();
            Assert.Equal(id, File.ReadAllText(SavedRequest(scope)).Trim());
            Assert.Equal(1, scope.Calls().Count(c => c == "create"));
        }
    }

    [Fact]
    public async Task DiscoveryNeverDropsASavedCluster()
    {
        using var scope = new TestScope();
        scope.AddHost("current.usw2", TestScope.Key(1));
        (await scope.Run("client", "discover")).Succeeded();
        var before = Snapshot(scope.Home("client"));
        var state = SimulationState.Load(scope.StatePath);
        var calls = scope.Calls().Count;
        foreach (var id in new[] { "current", "other" })
        {
            state.ListReply = $"[{HostRow(id, 1)}]";
            state.Save(scope.StatePath);
            var result = await scope.Run("client", "discover");
            result.Failed();
            Assert.Contains("cluster", result.Error);
            Assert.Equal(before, Snapshot(scope.Home("client")));
        }
        Assert.Equal(new[] { "list", "list" }, scope.Calls().Skip(calls));

        scope.UseRole("client");
        state.ListReply = $"[{HostRow("current", null, "usw2")}]";
        state.Save(scope.StatePath);
        (await scope.Run("client", "discover")).Succeeded();
        Assert.Equal(before, Snapshot(scope.Home("client")));
        state.ListReply = $"[{HostRow("next", 1, "use2")}]";
        state.Save(scope.StatePath);
        (await scope.Run("client", "discover")).Succeeded();
        Assert.Equal("next.use2", Assert.Single(SshConfigFile.List()).TunnelId);
    }

    [Fact]
    public async Task SingleBareHostWithoutACountCanStillBePaired()
    {
        using var scope = new TestScope();
        new SimulationState { ListReply = $"[{HostRow("bare", null)}]" }.Save(scope.StatePath);
        (await scope.Run("client", "discover")).Succeeded();
        (await scope.Run("client", "discover")).Succeeded();
        scope.UseRole("client");
        Assert.Equal("bare", Assert.Single(SshConfigFile.List()).TunnelId);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OfflineBareTunnelCannotLetAnotherTunnelReplaceTheSavedRoute(bool bareFirst)
    {
        using var scope = new TestScope();
        scope.AddHost("current.usw2", TestScope.Key(1));
        (await scope.Run("client", "discover")).Succeeded();
        var before = Snapshot(scope.Home("client"));
        var bare = HostRow("current", 0);
        var older = HostRow("older.usw2", 1);
        var state = SimulationState.Load(scope.StatePath);
        state.ListReply = bareFirst ? $"[{bare},{older}]" : $"[{older},{bare}]";
        state.Save(scope.StatePath);
        var calls = scope.Calls().Count;

        var result = await scope.Run("client", "discover");
        result.Failed();
        Assert.Contains("incomplete tunnel ID current for dt-test: missing cluster", result.Error);
        Assert.DoesNotContain("older.usw2", result.Error);
        Assert.Equal(before, Snapshot(scope.Home("client")));
        Assert.Equal(new[] { "list" }, scope.Calls().Skip(calls));
        var listed = await scope.Run("client", "discover", "--list");
        listed.Failed();
        Assert.Contains("incomplete tunnel ID current for dt-test: missing cluster", listed.Error);
        Assert.DoesNotContain("older.usw2", listed.Error);
        Assert.Contains("older.usw2", listed.Output);
        Assert.DoesNotContain("To set these up", listed.Output);
        Assert.Equal(before, Snapshot(scope.Home("client")));
        scope.UseRole("client");
        Assert.Equal("current.usw2", Assert.Single(SshConfigFile.List()).TunnelId);
    }

    // Saved pairings are matched by tunnel first, from one read before any write, so a renamed
    // host keeps its pairing whichever record the list returns first.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARenamedHostKeepsItsPairingWhenAnotherTunnelPublishesItsOldAlias(bool renamedFirst)
    {
        using var scope = new TestScope();
        scope.AddHost("current.usw2", TestScope.Key(1), "dt-old");
        (await scope.Run("client", "discover")).Succeeded();
        scope.UseRole("client");
        var config = File.ReadAllBytes(scope.Config("client"));
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        var renamed = HostRow("current.usw2", null, alias: "dt-new");
        var older = HostRow("older.usw2", null, alias: "dt-old");
        var state = SimulationState.Load(scope.StatePath);
        state.ListReply = renamedFirst ? $"[{renamed},{older}]" : $"[{older},{renamed}]";
        state.Save(scope.StatePath);

        var listed = await scope.Run("client", "discover", "--list");
        listed.Failed();
        Assert.Contains("NOT changed dt-old: tunnel older.usw2 publishes it, but its tunnel current.usw2 is still listed", listed.Error);
        Assert.DoesNotContain("To set these up", listed.Output);
        var result = await scope.Run("client", "discover");
        result.Failed();
        Assert.Contains("NOT changed dt-old: tunnel older.usw2 publishes it", result.Error);
        Assert.Contains("ready    dt-old", result.Output);
        Assert.Equal(config, File.ReadAllBytes(scope.Config("client")));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        var entry = Assert.Single(SshConfigFile.List());
        Assert.Equal(("dt-old", "current.usw2"), (entry.Alias, entry.TunnelId));
    }

    // A tunnel paired exactly (here under a custom name, by a bare ID) is set up by that
    // pairing; another saved route for the alias it publishes is not its destination.
    [Theory]
    [InlineData("offline-first")]
    [InlineData("offline-last")]
    [InlineData("absent")]
    public async Task AnExactBarePairingIsNotBlockedByAnotherRouteForItsAlias(string listing)
    {
        using var scope = new TestScope();
        scope.AddHost("first.usw2", TestScope.Key(1), "dt-lab");
        (await scope.Run("client", "discover")).Succeeded();
        scope.AddHost("second", TestScope.Key(2), "dt-lab");
        (await scope.Run("client", "pair", "second", "--host-key", SshPublicKey.Parse(TestScope.Key(2)).Fingerprint,
            "--alias", "spare")).Succeeded();
        scope.UseRole("client");
        var config = File.ReadAllBytes(scope.Config("client"));
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        var first = HostRow("first.usw2", 0, alias: "dt-lab");
        var second = HostRow("second", 1, alias: "dt-lab", key: 2);
        var state = SimulationState.Load(scope.StatePath);
        state.ListReply = listing switch
        {
            "offline-first" => $"[{first},{second}]",
            "offline-last" => $"[{second},{first}]",
            _ => $"[{second}]",
        };
        state.Save(scope.StatePath);

        var listed = await scope.Run("client", "discover", "--list");
        listed.Succeeded();
        Assert.Contains("To set these up", listed.Output);
        var result = await scope.Run("client", "discover");
        result.Succeeded();
        Assert.Contains("ready    spare", result.Output);
        Assert.DoesNotContain("cluster", result.Error);
        Assert.Equal(config, File.ReadAllBytes(scope.Config("client")));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
    }

    // A restarted host moves to its one live replacement once its old tunnel is gone or listed
    // offline, even when another host publishing the same alias is already paired by name.
    [Theory]
    [InlineData("absent", true)]
    [InlineData("absent", false)]
    [InlineData("offline", true)]
    [InlineData("offline", false)]
    public async Task ARestartedHostMovesWhileAnotherHostSharesItsAlias(string old, bool replacementFirst)
    {
        using var scope = new TestScope();
        scope.AddHost("old.usw2", TestScope.Key(1), "dt-build");
        (await scope.Run("client", "discover")).Succeeded();
        scope.AddHost("spare.usw2", TestScope.Key(2), "DT-BUILD");
        (await scope.Run("client", "pair", "spare.usw2", "--host-key", SshPublicKey.Parse(TestScope.Key(2)).Fingerprint,
            "--alias", "spare")).Succeeded();
        scope.UseRole("client");
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        var config = File.ReadAllBytes(scope.Config("client"));
        var replacement = HostRow("new.usw2", 1, alias: "dt-build");
        var spare = HostRow("spare.usw2", 1, alias: "DT-BUILD", key: 2);
        var oldRow = old == "offline" ? "," + HostRow("old.usw2", 0, alias: "dt-build") : "";
        var state = SimulationState.Load(scope.StatePath);

        // While the old tunnel still counts as live, or two live tunnels publish its key, it waits.
        foreach (var waiting in new[] { HostRow("old.usw2", 1, alias: "dt-build"), HostRow("twin.usw2", 1, alias: "dt-build") })
        {
            state.ListReply = $"[{replacement},{spare},{waiting}]";
            state.Save(scope.StatePath);
            var listed = await scope.Run("client", "discover", "--list");
            listed.Failed();
            Assert.Contains("not yet dt-build", listed.Error);
            var result = await scope.Run("client", "discover");
            result.Failed();
            Assert.Contains("not yet dt-build", result.Error);
            Assert.Equal(config, File.ReadAllBytes(scope.Config("client")));
            Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        }

        state.ListReply = replacementFirst ? $"[{replacement},{spare}{oldRow}]" : $"[{spare}{oldRow},{replacement}]";
        state.Save(scope.StatePath);
        var preview = await scope.Run("client", "discover", "--list");
        preview.Succeeded();
        AssertListed(preview, "dt-build", "new.usw2");
        AssertListed(preview, "spare", "spare.usw2");
        Assert.Contains("published as DT-BUILD", preview.Output);
        Assert.DoesNotContain("dt-build-", preview.Output);
        var moved = await scope.Run("client", "discover");
        moved.Succeeded();
        Assert.Contains("updated  dt-build", moved.Output);
        Assert.Contains("ready    spare", moved.Output);
        Assert.Equal(new[] { ("dt-build", "new.usw2"), ("spare", "spare.usw2") },
            SshConfigFile.List().Select(e => (e.Alias, e.TunnelId)).Order());
        Assert.Equal(TestScope.Key(1), SshConfigFile.PinnedKey("dt-build").key);
        Assert.Equal(TestScope.Key(2), SshConfigFile.PinnedKey("spare").key);
        (await scope.Run("client", "discover")).Succeeded();
        Assert.Equal(new[] { ("dt-build", "new.usw2"), ("spare", "spare.usw2") },
            SshConfigFile.List().Select(e => (e.Alias, e.TunnelId)).Order());
        var relisted = await scope.Run("client", "discover", "--list");
        relisted.Succeeded();
        AssertListed(relisted, "dt-build", "new.usw2");
        AssertListed(relisted, "spare", "spare.usw2");
        Assert.DoesNotContain("dt-build-", relisted.Output);
    }

    // The saved tunnel, now listed offline under another name, doesn't hold its pairing back
    // from the host's one live replacement. It's then set up like any other single host.
    [Theory]
    [InlineData(false, true)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public async Task AnOfflineSavedTunnelCannotHoldBackItsHostsMove(bool withSpare, bool newFirst)
    {
        using var scope = new TestScope();
        scope.AddHost("old.usw2", TestScope.Key(1), "dt-build");
        (await scope.Run("client", "discover")).Succeeded();
        var rows = new List<string> { HostRow("new.usw2", 1, alias: "dt-build") };
        if (withSpare)
        {
            scope.AddHost("spare.usw2", TestScope.Key(2), "DT-BUILD");
            (await scope.Run("client", "pair", "spare.usw2", "--host-key", SshPublicKey.Parse(TestScope.Key(2)).Fingerprint,
                "--alias", "spare")).Succeeded();
            rows.Add(HostRow("spare.usw2", 1, alias: "DT-BUILD", key: 2));
        }
        scope.UseRole("client");
        var config = File.ReadAllBytes(scope.Config("client"));
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        var state = SimulationState.Load(scope.StatePath);
        void Reply(int? oldCount)
        {
            var old = HostRow("old.usw2", oldCount, alias: "dt-box");
            state.ListReply = "[" + string.Join(",", newFirst ? rows.Append(old) : rows.Prepend(old)) + "]";
            state.Save(scope.StatePath);
        }

        // Until the old tunnel is shown offline, it may still be the host, so nothing moves.
        foreach (var count in new int?[] { null, 1 })
        {
            Reply(count);
            var listed = await scope.Run("client", "discover", "--list");
            listed.Failed();
            Assert.Contains("old.usw2", listed.Error);
            var waiting = await scope.Run("client", "discover");
            waiting.Failed();
            Assert.Contains("old.usw2", waiting.Error);
            Assert.Contains("ready    dt-build", waiting.Output);
            Assert.Equal(config, File.ReadAllBytes(scope.Config("client")));
            Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        }

        Reply(0);
        var preview = await scope.Run("client", "discover", "--list");
        preview.Succeeded();
        AssertListed(preview, "dt-build", "new.usw2");
        AssertListed(preview, "dt-box", "old.usw2");
        if (withSpare) AssertListed(preview, "spare", "spare.usw2");
        Assert.DoesNotContain("dt-build-", preview.Output);
        Assert.Equal(config, File.ReadAllBytes(scope.Config("client")));
        var moved = await scope.Run("client", "discover");
        moved.Succeeded();
        Assert.Contains("updated  dt-build", moved.Output);
        Assert.Contains("now uses tunnel new.usw2", moved.Output);
        Assert.DoesNotContain("ready    dt-build", moved.Output);
        var expected = new List<(string, string)> { ("dt-box", "old.usw2"), ("dt-build", "new.usw2") };
        if (withSpare) expected.Add(("spare", "spare.usw2"));
        Assert.Equal(expected, SshConfigFile.List().Select(e => (e.Alias, e.TunnelId)).Order());
        Assert.Equal(TestScope.Key(1), SshConfigFile.PinnedKey("dt-build").key);
        var after = File.ReadAllBytes(scope.Config("client"));
        var afterPins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        (await scope.Run("client", "discover")).Succeeded();
        var relisted = await scope.Run("client", "discover", "--list");
        relisted.Succeeded();
        AssertListed(relisted, "dt-build", "new.usw2");
        AssertListed(relisted, "dt-box", "old.usw2");
        Assert.DoesNotContain("dt-build-", relisted.Output);
        Assert.Equal(after, File.ReadAllBytes(scope.Config("client")));
        Assert.Equal(afterPins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
    }

    // A saved block dtssh can't read is left exactly as it is, and doesn't stop other hosts.
    [Fact]
    public async Task AnUnreadableSavedBlockDoesNotStopDiscovery()
    {
        using var scope = new TestScope();
        scope.AddHost("new-host.usw2", TestScope.Key(1));
        const string malformed = "# >>> dtssh malformed! >>>\nHost malformed!\n# <<< dtssh malformed! <<<\n";
        Directory.CreateDirectory(scope.Home("client"));
        File.WriteAllText(scope.Config("client"), malformed);

        var listed = await scope.Run("client", "discover", "--list");
        listed.Succeeded();
        AssertListed(listed, "dt-test", "new-host.usw2");
        Assert.Equal(malformed, File.ReadAllText(scope.Config("client")));
        (await scope.Run("client", "discover")).Succeeded();
        (await scope.Run("client", "discover")).Succeeded();
        Assert.Contains(malformed, File.ReadAllText(scope.Config("client")));
        scope.UseRole("client");
        Assert.Equal(new[] { ("dt-test", "new-host.usw2"), ("malformed!", "") },
            SshConfigFile.List().Select(e => (e.Alias, e.TunnelId)).Order());
    }

    private static void AssertListed(ProcessResult result, string alias, string tunnel) =>
        Assert.Contains(result.Output.Split('\n'), l => l.Contains($"available {alias} ") && l.Contains($"tunnel {tunnel})"));

    // The verb and alias --list or setup shows for a tunnel.
    private static (string verb, string alias) Shown(ProcessResult result, string tunnel)
    {
        var words = Assert.Single(result.Output.Split('\n'), l => l.Contains($"tunnel {tunnel})"))
            .Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return (words[1], words[2]);
    }

    private static List<(string, string)> Pairings() =>
        SshConfigFile.List().Select(e => (e.Alias, e.TunnelId)).Order().ToList();

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task SkippedMetadataDoesNotVacateASavedTunnel(bool legacy, bool pairedSpare)
    {
        using var scope = new TestScope();
        scope.AddHost("old.usw2", TestScope.Key(1), "dt-build");
        (await scope.Run("client", "discover")).Succeeded();
        if (pairedSpare)
        {
            scope.AddHost("other.usw2", TestScope.Key(2), "DT-BUILD");
            (await scope.Run("client", "pair", "other.usw2", "--host-key",
                SshPublicKey.Parse(TestScope.Key(2)).Fingerprint, "--alias", "spare")).Succeeded();
        }
        scope.UseRole("client");
        var state = SimulationState.Load(scope.StatePath);
        var description = JsonEncodedText.Encode(legacy ? OldTunnel("old.usw2").Description : "ordinary text");
        var count = legacy ? "" : ",\"hostConnections\":1";
        var old = $$"""{"tunnelId":"old","clusterId":"usw2","description":"{{description}}"{{count}}}""";
        var other = HostRow("other.usw2", 1, alias: "DT-BUILD", key: 2);
        var next = HostRow("new.usw2", 1, alias: "dt-build");
        var independent = HostRow("lab.usw2", 1, alias: "dt-lab", key: 3);
        foreach (var reply in new[] { $"[{old},{other},{next},{independent}]", $"[{independent},{next},{other},{old}]" })
        {
            state.ListReply = reply;
            state.Save(scope.StatePath);
            var before = Snapshot(scope.Home("client"));
            var listed = await scope.Run("client", "discover", "--list");
            listed.Failed();
            Assert.DoesNotContain("available dt-build ", listed.Output);
            AssertListed(listed, "dt-lab", "lab.usw2");
            Assert.Contains("old.usw2 is still listed", listed.Error);
            AssertRedacted(listed);
            Assert.Equal(before, Snapshot(scope.Home("client")));
            var setup = await scope.Run("client", "discover");
            setup.Failed();
            Assert.Contains("old.usw2 is still listed", setup.Error);
            AssertRedacted(setup);
            Assert.Contains(("dt-build", "old.usw2"), Pairings());
            Assert.Contains(("dt-lab", "lab.usw2"), Pairings());
            Assert.Contains((pairedSpare ? "spare" : "DT-BUILD-other", "other.usw2"), Pairings());
            Assert.DoesNotContain(Pairings(), p => p.Item2 == "new.usw2");
        }

        // A skipped bare ID is still uncertain, even with zero connections. A qualified
        // explicit zero permits the move, but the skipped record itself is never paired.
        string Offline(string id) => $$"""{"tunnelId":"{{id}}","description":"{{description}}","hostConnections":0}""";
        state.ListReply = $"[{next},{Offline("old")},{other}]";
        state.Save(scope.StatePath);
        var uncertain = await scope.Run("client", "discover");
        uncertain.Failed();
        Assert.Contains("missing cluster", uncertain.Error);
        Assert.Contains(("dt-build", "old.usw2"), Pairings());
        state.ListReply = $"[{next},{Offline("old.usw2")},{other}]";
        state.Save(scope.StatePath);
        var moved = await scope.Run("client", "discover");
        moved.Failed(); // Still warns about skipped metadata.
        Assert.Contains("updated  dt-build", moved.Output);
        Assert.Contains(("dt-build", "new.usw2"), Pairings());
        Assert.DoesNotContain(Pairings(), p => p.Item2 == "old.usw2");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DistinctBareSiblingGetsAFreshNameWithoutReplacingASavedCluster(bool bareFirst)
    {
        using var scope = new TestScope();
        scope.AddHost("one.usw2", TestScope.Key(1), "dt-build");
        (await scope.Run("client", "discover")).Succeeded();
        scope.UseRole("client");
        var one = HostRow("one.usw2", 1, alias: "dt-build");
        var two = HostRow("two", 1, alias: "dt-build", key: 2);
        var state = SimulationState.Load(scope.StatePath);
        state.ListReply = bareFirst ? $"[{two},{one}]" : $"[{one},{two}]";
        state.Save(scope.StatePath);
        for (var run = 0; run < 2; run++)
        {
            var listed = await scope.Run("client", "discover", "--list");
            listed.Succeeded();
            AssertListed(listed, "dt-build", "one.usw2");
            AssertListed(listed, "dt-build-two", "two");
            (await scope.Run("client", "discover")).Succeeded();
            Assert.Equal(new[] { ("dt-build", "one.usw2"), ("dt-build-two", "two") }, Pairings());
            Assert.Equal(TestScope.Key(1), SshConfigFile.PinnedKey("dt-build").key);
            Assert.Equal(TestScope.Key(2), SshConfigFile.PinnedKey("dt-build-two").key);
        }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task MovingOneBindingKeepsTheOtherForAnOfflineTunnel(bool spareFirst, bool newFirst)
    {
        using var scope = new TestScope();
        scope.AddHost("old.usw2", TestScope.Key(1), "dt-box");
        foreach (var alias in spareFirst ? new[] { "spare", "dt-build" } : new[] { "dt-build", "spare" })
            (await scope.Run("client", "pair", "old.usw2", "--alias", alias, "--host-key",
                SshPublicKey.Parse(TestScope.Key(1)).Fingerprint)).Succeeded();
        scope.UseRole("client");
        var old = HostRow("old.usw2", 0, alias: "dt-box");
        var next = HostRow("new.usw2", 1, alias: "dt-build");
        new SimulationState { ListReply = newFirst ? $"[{next},{old}]" : $"[{old},{next}]" }.Save(scope.StatePath);
        for (var run = 0; run < 2; run++)
        {
            var listed = await scope.Run("client", "discover", "--list");
            listed.Succeeded();
            AssertListed(listed, "spare", "old.usw2");
            AssertListed(listed, "dt-build", "new.usw2");
            (await scope.Run("client", "discover")).Succeeded();
            Assert.Equal(new[] { ("dt-build", "new.usw2"), ("spare", "old.usw2") }, Pairings());
            Assert.False(SshConfigFile.PinnedKey("dt-box").ok);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UnterminatedBindingDoesNotReleaseTheOfflineTunnel(bool newFirst)
    {
        using var scope = new TestScope();
        scope.AddHost("old.usw2", TestScope.Key(1), "dt-box");
        (await scope.Run("client", "pair", "old.usw2", "--alias", "dt-build", "--host-key",
            SshPublicKey.Parse(TestScope.Key(1)).Fingerprint)).Succeeded();
        scope.UseRole("client");
        var path = scope.Config("client");
        File.WriteAllText(path, File.ReadAllText(path).Replace("# <<< dtssh dt-build <<<\n", ""));
        var config = File.ReadAllBytes(path);
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        var old = HostRow("old.usw2", 0, alias: "dt-box");
        var next = HostRow("new.usw2", 1, alias: "dt-build");
        new SimulationState { ListReply = newFirst ? $"[{next},{old}]" : $"[{old},{next}]" }.Save(scope.StatePath);
        for (var run = 0; run < 2; run++)
        {
            var listed = await scope.Run("client", "discover", "--list");
            var result = await scope.Run("client", "discover");
            listed.Failed();
            Assert.Equal(("refused", "dt-build"), Shown(listed, "new.usw2"));
            Assert.Contains("unterminated managed SSH block", listed.Error);
            result.Failed();
            Assert.Contains("unterminated managed SSH block for this alias, so dtssh left it alone", result.Error);
            Assert.Equal(config, File.ReadAllBytes(path));
            Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
            Assert.Equal(new[] { ("dt-build", "old.usw2") }, Pairings());
        }
    }

    [Fact]
    public async Task FailedMoveAfterPreviewDoesNotInstallADependentAlias()
    {
        using var scope = new TestScope();
        using var cli = scope.InProcess("client");
        var key = TestScope.Key(1);
        (scope.Entry("dt-build", key) with { TunnelId = "old.usw2" }).Install();
        var config = File.ReadAllBytes(scope.Config("client"));
        var hosts = new[]
        {
            new Discover.Host("old.usw2", new Discover.Meta("dt-box", 2222, "testuser", key, ""), 0),
            new Discover.Host("new.usw2", new Discover.Meta("dt-build", 2222, "testuser", key, ""), 1),
        };
        var plan = DiscoverCommand.Plan(hosts, Discover.Resolve(hosts).resolved);
        Assert.Contains(plan, p => p.Step == DiscoverCommand.Step.SetUp && p.R.Alias == "dt-box");

        // Losing the pin after planning makes the move fail at execution time.
        File.WriteAllText(SshConfigFile.KnownHostsPath(), "");
        Assert.Equal(1, await DiscoverCommand.SetUpAsync(plan, "client", true, 0, default));
        Assert.Equal(config, File.ReadAllBytes(scope.Config("client")));
        Assert.Empty(File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        Assert.Equal(new[] { ("dt-build", "old.usw2") }, Pairings());
    }

    // A claim that would be refused (another key, or no pin to compare) never releases the
    // pairing it claims, so the offline tunnel keeps its one pairing and gets no second one.
    [Theory]
    [InlineData(false, true)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public async Task ARefusedClaimCannotReleaseAnOfflineTunnelsPairing(bool missingPin, bool newFirst)
    {
        using var scope = new TestScope();
        scope.AddHost("old.usw2", TestScope.Key(1), "dt-box");
        (await scope.Run("client", "pair", "old.usw2", "--host-key", SshPublicKey.Parse(TestScope.Key(1)).Fingerprint,
            "--alias", "dt-build")).Succeeded();
        scope.UseRole("client");
        if (missingPin) File.WriteAllText(SshConfigFile.KnownHostsPath(), "");
        var config = File.ReadAllBytes(scope.Config("client"));
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        var old = HostRow("old.usw2", 0, alias: "dt-box");
        var next = HostRow("new.usw2", 1, alias: "dt-build", key: 2);
        var state = SimulationState.Load(scope.StatePath);
        state.ListReply = newFirst ? $"[{next},{old}]" : $"[{old},{next}]";
        state.Save(scope.StatePath);

        for (var run = 0; run < 2; run++)
        {
            var listed = await scope.Run("client", "discover", "--list");
            listed.Failed();
            Assert.Equal(("refused", "dt-build"), Shown(listed, "new.usw2"));
            Assert.Equal((missingPin ? "refused" : "available", "dt-build"), Shown(listed, "old.usw2"));
            Assert.Contains("NOT changed dt-build", listed.Error);
            var result = await scope.Run("client", "discover");
            result.Failed();
            Assert.Contains("NOT changed dt-build", result.Error);
            Assert.Contains("dtssh pair new.usw2 --host-key", result.Error);
            Assert.DoesNotContain("dt-box ", result.Output);
            if (!missingPin) Assert.Contains("ready    dt-build", result.Output);
            Assert.Equal(config, File.ReadAllBytes(scope.Config("client")));
            Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
            Assert.Equal(new[] { ("dt-build", "old.usw2") }, Pairings());
        }
        if (!missingPin) (await scope.Run("client", "config", "old.usw2")).Succeeded();
    }

    // Two live hosts publish dt-build in either case. The one already paired as spare doesn't
    // compete for that name, so the other gets plain dt-build, and keeps it when it restarts.
    // A third host publishing dt-build-one gets its own name.
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task ATunnelPairedUnderACustomNameDoesNotCompeteForItsPublishedAlias(bool spareFirst, bool literal)
    {
        using var scope = new TestScope();
        scope.AddHost("spare.usw2", TestScope.Key(2), "DT-BUILD");
        (await scope.Run("client", "pair", "spare.usw2", "--host-key", SshPublicKey.Parse(TestScope.Key(2)).Fingerprint,
            "--alias", "spare")).Succeeded();
        scope.UseRole("client");
        var spare = HostRow("spare.usw2", 1, alias: "DT-BUILD", key: 2);
        var lit = literal ? "," + HostRow("lit.usw2", 1, alias: "dt-build-one", key: 4) : "";
        var state = SimulationState.Load(scope.StatePath);
        void Reply(params string[] rows)
        {
            state.ListReply = spareFirst ? $"[{spare},{string.Join(",", rows)}{lit}]" : $"[{string.Join(",", rows)}{lit},{spare}]";
            state.Save(scope.StatePath);
        }
        var expected = new List<(string, string)> { ("dt-build", "host-one.usw2"), ("spare", "spare.usw2") };
        if (literal) expected.Add(("dt-build-one", "lit.usw2"));

        Reply(HostRow("host-one.usw2", 1, alias: "dt-build", key: 3));
        var listed = await scope.Run("client", "discover", "--list");
        listed.Succeeded();
        Assert.Equal(("available", "dt-build"), Shown(listed, "host-one.usw2"));
        Assert.Equal(("available", "spare"), Shown(listed, "spare.usw2"));
        if (literal) Assert.Equal(("available", "dt-build-one"), Shown(listed, "lit.usw2"));
        var paired = await scope.Run("client", "discover");
        paired.Succeeded();
        Assert.Contains("paired   dt-build ", paired.Output);
        Assert.Contains("ready    spare", paired.Output);
        Assert.Equal(expected.Order(), Pairings());

        Reply(HostRow("host-two.usw2", 1, alias: "dt-build", key: 3), HostRow("host-one.usw2", 0, alias: "dt-build", key: 3));
        listed = await scope.Run("client", "discover", "--list");
        listed.Succeeded();
        Assert.Equal(("available", "dt-build"), Shown(listed, "host-two.usw2"));
        var moved = await scope.Run("client", "discover");
        moved.Succeeded();
        Assert.Contains("updated  dt-build", moved.Output);
        Assert.Contains("now uses tunnel host-two.usw2", moved.Output);
        expected[0] = ("dt-build", "host-two.usw2");
        Assert.Equal(expected.Order(), Pairings());
        var config = File.ReadAllBytes(scope.Config("client"));
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        (await scope.Run("client", "discover")).Succeeded();
        Assert.Equal(config, File.ReadAllBytes(scope.Config("client")));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        Assert.DoesNotContain(Pairings(), p => p.Item1.StartsWith("dt-build-", StringComparison.OrdinalIgnoreCase) && p.Item2 != "lit.usw2");
    }

    // A suffixed name can't take a name another host publishes or a saved pairing uses: every
    // tunnel that would get it is refused, before anything is written, and the others go ahead.
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task NoTwoTunnelsGetTheSameAlias(bool literalFirst, bool literalPaired)
    {
        using var scope = new TestScope();
        var lit = HostRow("lit.usw2", 1, alias: "dt-build-one", key: 4);
        var rows = new[] { HostRow("one.usw2", 1, alias: "dt-build", key: 3), HostRow("two.usw2", 1, alias: "DT-BUILD", key: 5) };
        var state = new SimulationState { ListReply = $"[{lit}]" };
        state.Save(scope.StatePath);
        if (literalPaired) (await scope.Run("client", "discover")).Succeeded();
        state.ListReply = literalFirst ? $"[{lit},{string.Join(",", rows)}]" : $"[{string.Join(",", rows)},{lit}]";
        state.Save(scope.StatePath);

        for (var run = 0; run < 2; run++)
        {
            var listed = await scope.Run("client", "discover", "--list");
            listed.Failed();
            Assert.Equal(("refused", "dt-build-one"), Shown(listed, "one.usw2"));
            Assert.Equal((literalPaired ? "available" : "refused", "dt-build-one"), Shown(listed, "lit.usw2"));
            Assert.Equal(("available", "DT-BUILD-two"), Shown(listed, "two.usw2"));
            Assert.DoesNotContain("To set these up", listed.Output);
            var result = await scope.Run("client", "discover");
            result.Failed();
            Assert.Contains("dt-build-one", result.Error);
            Assert.Contains("one.usw2", result.Error);
            scope.UseRole("client");
            var expected = new List<(string, string)> { ("DT-BUILD-two", "two.usw2") };
            if (literalPaired) expected.Add(("dt-build-one", "lit.usw2"));
            Assert.Equal(expected.Order(), Pairings());
            if (!literalPaired) Assert.False(SshConfigFile.PinnedKey("dt-build-one").ok);
        }
    }

    [Fact]
    public async Task UnknownConnectionCountCannotSelectAnOlderLiveTunnel()
    {
        using var scope = new TestScope();
        scope.AddHost("current.usw2", TestScope.Key(1));
        (await scope.Run("client", "discover")).Succeeded();
        var before = Snapshot(scope.Home("client"));
        var state = SimulationState.Load(scope.StatePath);
        var calls = scope.Calls().Count;
        var current = HostRow("current.usw2", null);
        var older = HostRow("older.usw2", 1);
        foreach (var reply in new[] { $"[{current},{older}]", $"[{older},{current}]" })
        {
            state.ListReply = reply;
            state.Save(scope.StatePath);
            var result = await scope.Run("client", "discover");
            result.Failed();
            Assert.Contains("connection count", result.Error);
            var list = await scope.Run("client", "discover", "--list");
            list.Failed();
            Assert.Contains("current.usw2", list.Output);
            Assert.Contains("older.usw2", list.Output);
            Assert.Equal(before, Snapshot(scope.Home("client")));
        }
        Assert.Equal(new[] { "list", "list", "list", "list" }, scope.Calls().Skip(calls));

        state.ListReply = $"[{HostRow("current.usw2", 0)},{older}]";
        state.Save(scope.StatePath);
        (await scope.Run("client", "discover")).Succeeded();
        scope.UseRole("client");
        Assert.Equal("older.usw2", Assert.Single(SshConfigFile.List()).TunnelId);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PartialDiscoveryStillListsValidHostsAndWarnsAboutOldOnes(bool missingFirst)
    {
        using var scope = new TestScope();
        var good = HostRow("good.usw2", 1);
        var old = JsonSerializer.Serialize(OldTunnel("old.usw2"), FakeJson.Default.SimulatedTunnel);
        const string missing = """{"tunnelId":"other.usw2"}""";
        var reply = missingFirst ? $"[{missing},{good},{old}]" : $"[{old},{good},{missing}]";
        new SimulationState { ListReply = reply }.Save(scope.StatePath);
        var listed = await scope.Run("client", "discover", "--list");
        listed.Failed();
        Assert.Contains("available dt-test", listed.Output);
        Assert.Contains("good.usw2", listed.Output);
        Assert.Contains("incomplete", listed.Error);
        Assert.Contains("`devtunnel delete other.usw2`", listed.Error);
        Assert.Contains("old.usw2", listed.Error);
        Assert.Contains("version-1", listed.Error);
        AssertRedacted(listed);
        var setup = await scope.Run("client", "discover");
        setup.Failed();
        Assert.Contains("incomplete", setup.Error);
        Assert.Contains("`devtunnel delete other.usw2`", setup.Error);
        Assert.Contains("version-1", setup.Error);
        AssertRedacted(setup);
        Assert.False(Directory.Exists(scope.Home("client")));
        Assert.Equal(new[] { "list", "list" }, scope.Calls());
    }

    [Fact]
    public async Task BlankDescriptionSuggestsCleanupOnlyForAValidTunnelId()
    {
        using var scope = new TestScope();
        new SimulationState
        {
            ListReply = """
                {"tunnels":[
                    {"tunnelId":"pending","clusterId":"usw2","description":" \t"},
                    {"tunnelId":"bad!","description":""}
                ]}
                """,
        }.Save(scope.StatePath);

        var result = await scope.Run("client", "discover", "--list");
        result.Failed();
        var advice = Assert.Single(result.Error.Split('\n'), line => line.Contains("devtunnel delete"));
        Assert.Contains("tunnel pending.usw2", advice);
        Assert.Contains("Retry shortly", advice);
        Assert.Contains("leftover", advice);
        Assert.Contains("`devtunnel delete pending.usw2`", advice);
        Assert.DoesNotContain("bad!", result.Error);
        Assert.False(Directory.Exists(scope.Home("client")));
        Assert.Equal(new[] { "list" }, scope.Calls());
    }

    private static string HostRow(string id, int? connections, string? cluster = null, string alias = "dt-test", byte key = 1)
    {
        var description = new Discover.Meta(alias, 2222, "testuser", TestScope.Key(key), "test-host").Encode();
        var count = connections is null ? "" : $",\"hostConnections\":{connections}";
        var region = cluster is null ? "" : $",\"clusterId\":\"{cluster}\"";
        return $$"""{"tunnelId":"{{id}}","description":"{{JsonEncodedText.Encode(description)}}"{{count}}{{region}}}""";
    }

    [Fact]
    public async Task PartialHostListCannotMoveAPairingToAnOfflineTunnel()
    {
        using var scope = new TestScope();
        scope.AddHost("current.usw2", TestScope.Key(1));
        (await scope.Run("client", "discover")).Succeeded();
        var before = Snapshot(scope.Home("client"));
        var state = SimulationState.Load(scope.StatePath);
        var description = state.Tunnels.Single(t => t.TunnelId == "current.usw2").Description;
        var offline = JsonSerializer.Serialize(new SimulatedTunnel
        {
            TunnelId = "old.usw2", Description = description, Labels = [Discover.Label],
        }, FakeJson.Default.SimulatedTunnel);
        var calls = scope.Calls().Count;
        foreach (var reply in new[] { $"[{offline},null]", $$"""[{{offline}},{"tunnelId":"current.usw2"}]""",
                     $$"""{"tunnels":[{{offline}}],"nextLink":"more"}""" })
        {
            state.ListReply = reply;
            state.Save(scope.StatePath);
            var result = await scope.Run("client", "discover");
            result.Failed();
            Assert.Contains("incomplete", result.Error, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(before, Snapshot(scope.Home("client")));
        }
        Assert.Equal(new[] { "list", "list", "list" }, scope.Calls().Skip(calls));
    }

    [Theory]
    [InlineData("discover")]
    [InlineData("requests")]
    public async Task IncompleteListsAreNotReportedAsEmpty(string command)
    {
        using var scope = new TestScope();
        new SimulationState { ListReply = "[null]" }.Save(scope.StatePath);
        var result = await scope.Run("client", command);
        result.Failed();
        Assert.Contains("incomplete", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("no discoverable hosts", result.Output);
        Assert.DoesNotContain("no requests found", result.Output);
        Assert.False(Directory.Exists(scope.Home("client")));
    }

    [Fact]
    public async Task ProxySaysHowToPairAgainWhenItsTunnelIsGone()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        (await scope.Run("client", "pair", "host-one.usw2", "--host-key",
            SshPublicKey.Parse(TestScope.Key(1)).Fingerprint)).Succeeded();
        scope.RemoveTunnel("host-one.usw2");

        var result = await scope.Run("client", "proxy", "host-one.usw2", "--port", "2222");
        result.Failed();
        Assert.Contains("dtssh pair <new-tunnel-id>", result.Error);
        Assert.Contains("--replace", result.Error);
    }

    [Fact]
    public async Task HostNamesTheSavedFileWhenItsServiceTunnelIsGone()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        var meta = new Discover.Meta("dt-test", 2222, "testuser", TestScope.Key(1), "test-host");
        var savedPath = Path.Combine(scope.Root, "service-v2-dt-test.tunnel");
        var names = new[] { "DTSSH_DEVTUNNEL", "DTSSH_FAKE_STATE", "DTSSH_FAKE_LOG", "DTSSH_FAKE_FAIL" };
        var old = names.ToDictionary(n => n, Environment.GetEnvironmentVariable);
        try
        {
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", scope.CliPath);
            Environment.SetEnvironmentVariable("DTSSH_FAKE_STATE", scope.StatePath);
            Environment.SetEnvironmentVariable("DTSSH_FAKE_LOG", scope.LogPath);
            Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "");
            // Never let this in-process call reach a real devtunnel CLI.
            Assert.Equal(scope.CliPath, DevtunnelCli.Binary());

            await HostCommand.RequireReusableTunnelAsync("host-one.usw2", meta, savedPath, default);
            scope.RemoveTunnel("host-one.usw2");
            var gone = await Assert.ThrowsAsync<DtsshException>(() =>
                HostCommand.RequireReusableTunnelAsync("host-one.usw2", meta, savedPath, default));
            Assert.Contains(savedPath, gone.Message);
            Assert.Contains("delete that file", gone.Message);
            var explicitTunnel = await Assert.ThrowsAsync<DtsshException>(() =>
                HostCommand.RequireReusableTunnelAsync("host-one.usw2", meta, null, default));
            Assert.DoesNotContain("delete that file", explicitTunnel.Message);
        }
        finally
        {
            foreach (var (name, value) in old) Environment.SetEnvironmentVariable(name, value);
        }
    }

    [Fact]
    public async Task DoctorFindsMissingSavedTunnelsWithoutChangingAnything()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1), "dt-one");
        scope.AddHost("host-two.usw2", TestScope.Key(2), "dt-two");
        (await scope.Run("client", "request")).Succeeded();
        var request = Assert.Single(SimulationState.Load(scope.StatePath).Tunnels,
            t => t.Labels.Contains(EnrollmentRequest.Label)).TunnelId;
        foreach (var (id, key) in new[] { ("host-one.usw2", TestScope.Key(1)), ("host-two.usw2", TestScope.Key(2)) })
            (await scope.Run("client", "pair", id, "--host-key", SshPublicKey.Parse(key).Fingerprint)).Succeeded();

        var before = await scope.Run("client", "doctor");
        before.Succeeded();
        Assert.Contains($"[ok] request {request}", before.Output);
        Assert.Contains("[ok] pairing dt-one (tunnel host-one.usw2)", before.Output);
        Assert.DoesNotContain("[!!] request", before.Output);

        scope.RemoveTunnel(request);
        scope.RemoveTunnel("host-one.usw2");
        var files = Snapshot(scope.Home("client"));
        var config = File.ReadAllBytes(scope.Config("client"));
        var calls = scope.Calls().Count;

        var after = await scope.Run("client", "doctor");
        after.Exited(1);
        Assert.Contains($"[!!] request {request} is missing", after.Output);
        Assert.Contains("Fix: run `dtssh request`", after.Output);
        Assert.Contains("[!!] pairing dt-one (tunnel host-one.usw2) is missing", after.Output);
        Assert.Contains("[ok] pairing dt-two (tunnel host-two.usw2)", after.Output);
        Assert.Equal(new[] { "list", "list" }, scope.Calls().Skip(calls));
        Assert.Equal(files, Snapshot(scope.Home("client")));
        Assert.Equal(config, File.ReadAllBytes(scope.Config("client")));

        scope.FailOperations = "list";
        var offline = await scope.Run("client", "doctor");
        offline.Succeeded();
        Assert.Contains("[--] not checked", offline.Output);
        Assert.DoesNotContain("is missing", offline.Output);
    }

    [Fact]
    public async Task DoctorHelpDoesNotInspectTheAccountOrLocalFiles()
    {
        using var scope = new TestScope();
        var result = await scope.Run("client", "doctor", "--help");
        result.Succeeded();
        Assert.Contains("USAGE:", result.Output);
        Assert.Contains("dtssh doctor", result.Output);
        Assert.Contains("Exits 1 if it finds a problem", result.Output);
        Assert.DoesNotContain("This client:", result.Output);
        Assert.Empty(scope.Calls());
        Assert.False(Directory.Exists(scope.Home("client")));
    }

    [Fact]
    public async Task DoctorDistinguishesUnknownMetadataAndKeepsPositiveFindings()
    {
        using var scope = new TestScope();
        const string unknown = """{"tunnelId":"unknown.usw2"}""";
        var state = new SimulationState { ListReply = $"[{unknown}]" };
        state.Save(scope.StatePath);
        var result = await scope.Run("client", "doctor");
        result.Succeeded();
        Assert.DoesNotContain("No version-1 tunnels", result.Output);
        Assert.Contains("unknown.usw2", result.Output);
        Assert.Contains("unknown version", result.Output);

        var dir = Directory.CreateDirectory(Path.Combine(scope.Home("client"), "host")).FullName;
        File.WriteAllText(Path.Combine(dir, "service-v2-dt-test.tunnel"), "unknown.usw2\n");
        var old = JsonSerializer.Serialize(OldTunnel("old.usw2"), FakeJson.Default.SimulatedTunnel);
        state.ListReply = $"[{unknown},null,{old}]";
        state.Save(scope.StatePath);
        var mixed = await scope.Run("client", "doctor");
        mixed.Exited(1);
        Assert.Contains("version-1 tunnel old.usw2", mixed.Output);
        Assert.Contains("unknown version", mixed.Output);
        Assert.DoesNotContain("[ok] service tunnel unknown.usw2", mixed.Output);
        Assert.DoesNotContain("is missing", mixed.Output);
        AssertRedacted(mixed);
    }

    [Fact]
    public async Task DoctorReportsPossibleOldFilesWithoutReadingThemOrFlaggingCurrentFiles()
    {
        using var scope = new TestScope();
        var home = scope.Home("client");
        var client = Directory.CreateDirectory(Path.Combine(home, "client")).FullName;
        var host = Directory.CreateDirectory(Path.Combine(home, "host")).FullName;
        File.WriteAllText(Path.Combine(client, "id_ed25519"), "PRIVATE_SENTINEL");
        File.WriteAllText(Path.Combine(client, "known_hosts"), "PRIVATE_SENTINEL");
        File.WriteAllText(Path.Combine(host, "approved_keys"), TestScope.Key(1));
        var key = Path.Combine(client, "work.box.key");
        var old = Path.Combine(host, "authorized_keys");
        File.WriteAllText(key, "PRIVATE_SENTINEL");
        File.WriteAllText(old, "PRIVATE_SENTINEL");
        var before = Snapshot(home);
        ProcessResult result;
        using (File.Open(key, FileMode.Open, FileAccess.Read, FileShare.None))
        using (File.Open(old, FileMode.Open, FileAccess.Read, FileShare.None))
            result = await scope.Run("client", "doctor");
        result.Exited(1);
        Assert.Contains("possible legacy", result.Output);
        Assert.Contains("client/work.box.key", result.Output);
        Assert.Contains("host/authorized_keys", result.Output);
        Assert.DoesNotContain("system SSH grant", result.Output);
        Assert.DoesNotContain("approved_keys", result.Output);
        Assert.DoesNotContain("id_ed25519", result.Output);
        Assert.DoesNotContain("known_hosts", result.Output);
        AssertRedacted(result);
        Assert.Equal(before, Snapshot(home));
    }

    [Fact]
    public async Task DoctorChecksForOldTunnelsWithoutAnyLocalState()
    {
        using var scope = new TestScope();
        var state = SimulationState.Load(scope.StatePath);
        state.Tunnels.Add(OldTunnel("old-host.usw2"));
        state.Tunnels.Add(OldTunnel("invalid\nid"));
        state.Save(scope.StatePath);
        var before = File.ReadAllBytes(scope.StatePath);

        var doctor = await scope.Run("new", "doctor");
        doctor.Exited(1);
        Assert.Contains("version-1 tunnel old-host.usw2", doctor.Output);
        Assert.Contains("devtunnel delete <tunnel-id>", doctor.Output);
        Assert.Contains("invalid ID", doctor.Output);
        Assert.DoesNotContain("invalid\nid", doctor.Output);
        AssertRedacted(doctor);
        Assert.Equal(new[] { "list" }, scope.Calls());
        Assert.Equal(before, File.ReadAllBytes(scope.StatePath));
        Assert.False(Directory.Exists(scope.Home("new")));
    }

    [Fact]
    public async Task DoctorDistinguishesOldServicesPairingsAndSystemGrantsFromCurrentState()
    {
        using var scope = new TestScope();
        scope.AddHost("new-host.usw2", TestScope.Key(1));
        var state = SimulationState.Load(scope.StatePath);
        state.Tunnels.Add(OldTunnel("old-host.usw2"));
        state.Save(scope.StatePath);
        var home = scope.Home("mixed");
        var dir = Directory.CreateDirectory(Path.Combine(home, "host")).FullName;
        File.WriteAllText(Path.Combine(dir, "service-dt-old.tunnel"), "old-host.usw2\n");
        File.WriteAllText(Path.Combine(dir, "service-dt-old.seed"), "PRIVATE_SENTINEL");
        File.WriteAllText(Path.Combine(dir, "service-dt-gone.tunnel"), "gone-host.usw2\n");
        File.WriteAllText(Path.Combine(dir, "service-v2-dt-current.tunnel"), "new-host.usw2\n");
        File.WriteAllText(Path.Combine(dir, "service-v2-dt-stale.tunnel"), "old-host.usw2\n");
        File.WriteAllText(Path.Combine(dir, "service-dt-invalid.tunnel"), "invalid\nPRIVATE_SENTINEL");
        File.WriteAllText(scope.Config("mixed"),
            "# >>> dtssh dt-old >>>\nHost dt-old\n    ProxyCommand dtssh proxy old-host.usw2 --port 2222\n# <<< dtssh dt-old <<<\n" +
            "# >>> dtssh malformed! >>>\nHost malformed!\n# <<< dtssh malformed! <<<\n");
        var ssh = Directory.CreateDirectory(Path.Combine(scope.Profile("mixed"), ".ssh")).FullName;
        File.WriteAllText(Path.Combine(ssh, "authorized_keys"),
            $"{TestScope.Key(2)} unrelated\n# {TestScope.Key(3)} dtssh-client-dt-old\n" +
            $"not-a-key dtssh-client-example\n{TestScope.Key(4)} dtssh-client-dt-old\n");
        var before = Snapshot(home);
        var account = File.ReadAllBytes(scope.StatePath);

        var doctor = await scope.Run("mixed", "doctor");
        doctor.Exited(1);
        Assert.Contains("legacy pairing dt-old", doctor.Output);
        Assert.Contains("service-dt-old.tunnel", doctor.Output);
        Assert.Contains("service-dt-gone.tunnel", doctor.Output);
        Assert.Contains("gone-host.usw2", doctor.Output);
        Assert.Contains("service-dt-old.seed", doctor.Output);
        Assert.Contains("dtssh service uninstall", doctor.Output);
        Assert.Contains("dtssh service install", doctor.Output);
        Assert.Contains("[ok] service tunnel new-host.usw2", doctor.Output);
        Assert.DoesNotContain("[ok] service tunnel old-host.usw2", doctor.Output);
        Assert.DoesNotContain("[ok] pairing dt-old", doctor.Output);
        Assert.DoesNotContain("malformed!", doctor.Output);
        Assert.Contains("possible", doctor.Output);
        Assert.Contains("authorized_keys:4", doctor.Output);
        Assert.Contains(SshPublicKey.Parse(TestScope.Key(4)).Fingerprint, doctor.Output);
        Assert.DoesNotContain(SshPublicKey.Parse(TestScope.Key(2)).Fingerprint, doctor.Output);
        Assert.DoesNotContain(SshPublicKey.Parse(TestScope.Key(3)).Fingerprint, doctor.Output);
        Assert.Contains("verify", doctor.Output, StringComparison.OrdinalIgnoreCase);
        AssertRedacted(doctor);
        Assert.Equal(before, Snapshot(home));
        Assert.Equal(account, File.ReadAllBytes(scope.StatePath));
        Assert.Equal(new[] { "list" }, scope.Calls());

        scope.FailOperations = "list";
        var offline = await scope.Run("mixed", "doctor");
        offline.Exited(1);
        Assert.Contains("service-dt-old.tunnel", offline.Output);
        Assert.Contains("authorized_keys:4", offline.Output);
        Assert.Contains("[--] not checked", offline.Output);
        Assert.DoesNotContain("is missing", offline.Output);
        AssertRedacted(offline);
        Assert.Equal(before, Snapshot(home));
    }

    [Fact]
    public async Task DoctorDoesNotRecommendCleanupOnAnUncertainList()
    {
        using var scope = new TestScope();
        var dir = Directory.CreateDirectory(Path.Combine(scope.Home("host"), "host")).FullName;
        File.WriteAllText(Path.Combine(dir, "service-v2-dt-test.tunnel"), "current.usw2\n");
        var before = Snapshot(scope.Home("host"));
        foreach (var reply in new[] { "", "null", "{}", "{\"tunnels\":[null]}", "{\"value\":[{\"tunnelId\":\"bad!\"}]}",
                     "{\"tunnels\":[],\"nextLink\":\"more\"}", "PRIVATE_SENTINEL\n{\"tunnels\":[]}" })
        {
            new SimulationState { ListReply = reply }.Save(scope.StatePath);
            var result = await scope.Run("host", "doctor");
            result.Exited(HostExit());
            Assert.Contains("[--]", result.Output);
            Assert.DoesNotContain("is missing", result.Output);
            Assert.DoesNotContain("Fix: delete", result.Output);
            AssertRedacted(result);
        }
        Assert.Equal(before, Snapshot(scope.Home("host")));
    }

    [Fact]
    public async Task DoctorDoesNotFlagCurrentStateOrUnrelatedGrants()
    {
        using var scope = new TestScope();
        scope.AddHost("new-host.usw2", TestScope.Key(1));
        var home = scope.Home("current");
        var dir = Directory.CreateDirectory(Path.Combine(home, "host")).FullName;
        File.WriteAllText(Path.Combine(dir, "service-v2-dt-test.tunnel"), "new-host.usw2\n");
        var ssh = Directory.CreateDirectory(Path.Combine(scope.Profile("current"), ".ssh")).FullName;
        File.WriteAllText(Path.Combine(ssh, "authorized_keys"),
            $"# {TestScope.Key(3)} dtssh-client-dt-old\n{TestScope.Key(4)} my other dtssh-client-dt-old\n");
        var before = Snapshot(home);
        var doctor = await scope.Run("current", "doctor");
        doctor.Exited(HostExit());
        Assert.Contains("[ok] service tunnel new-host.usw2", doctor.Output);
        Assert.DoesNotContain("legacy", doctor.Output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("version-1", doctor.Output);
        Assert.DoesNotContain("authorized_keys", doctor.Output);
        AssertRedacted(doctor);
        Assert.Equal(before, Snapshot(home));
    }

    private static SimulatedTunnel OldTunnel(string id) => new()
    {
        TunnelId = id,
        Labels = new[] { Discover.Label },
        Description = "{\"v\":1,\"a\":\"dt-old\",\"p\":2222,\"u\":\"user\",\"h\":\"" + TestScope.Key(3) +
            "\",\"k\":\"PRIVATE_SENTINEL\",\"c\":\"description-sentinel\"}",
    };

    private static void AssertRedacted(ProcessResult result)
    {
        var text = result.Output + result.Error;
        Assert.DoesNotContain("PRIVATE_SENTINEL", text);
        Assert.DoesNotContain("description-sentinel", text);
        foreach (byte n in new byte[] { 1, 2, 3, 4 })
            Assert.DoesNotContain(TestScope.Key(n).Split(' ')[1], text);
    }

    [Theory]
    [InlineData("{\"warning\":\"No tunnels found.\"}")]
    [InlineData("{\"tunnels\":[]}")]
    [InlineData("{\"value\":[]}")]
    [InlineData("[]")]
    public async Task DoctorNamesTheFileForAMissingServiceTunnel(string reply)
    {
        using var scope = new TestScope();
        var hostDir = Path.Combine(scope.Home("host"), "host");
        Directory.CreateDirectory(hostDir);
        var saved = Path.Combine(hostDir, "service-v2-dt-test.tunnel");
        File.WriteAllText(saved, "gone-tunnel.usw2\n");
        new SimulationState { ListReply = reply }.Save(scope.StatePath);

        var result = await scope.Run("host", "doctor");
        result.Exited(1);
        Assert.Contains("[!!] service tunnel gone-tunnel.usw2 is missing", result.Output);
        Assert.Contains($"Fix: delete {saved}", result.Output);
    }

    [Fact]
    public async Task DoctorCountsAMissingSshOnlyOnAMachineThatConnects()
    {
        using var scope = new TestScope();
        // Only ssh-keygen, which every role needs, and which doctor only looks for.
        var tools = Directory.CreateDirectory(Path.Combine(scope.Root, "tools without ssh")).FullName;
        File.WriteAllText(Path.Combine(tools, "ssh-keygen" + (OperatingSystem.IsWindows() ? ".exe" : "")), "");
        scope.SearchPath = tools;

        var fresh = await scope.Run("client", "doctor");
        fresh.Succeeded();
        Assert.Contains("[--] ssh: not found (needed only to connect)", fresh.Output);

        scope.UseRole("client");
        Directory.CreateDirectory(Paths.ClientDir());
        File.WriteAllText(KeyStore.ClientIdentityPath + ".pub", TestScope.Key(1) + "\n");
        var client = await scope.Run("client", "doctor");
        client.Exited(1);
        Assert.Contains("[!!] ssh: not found (needed only to connect)", client.Output);
    }

    [Fact]
    public async Task DoctorCountsAMissingSshdOnlyOnAHost()
    {
        using var scope = new TestScope();
        scope.UseRole("client");
        Directory.CreateDirectory(Paths.ClientDir());
        File.WriteAllText(KeyStore.ClientIdentityPath + ".pub", TestScope.Key(1) + "\n");
        scope.UseRole("host");
        Directory.CreateDirectory(Paths.HostDir());
        File.WriteAllText(HostAuthorizations.FilePath, TestScope.Key(2) + "\n");

        var client = await scope.Run("client", "doctor");
        var host = await scope.Run("host", "doctor");
        client.Succeeded();
        host.Exited(HostExit());
        Assert.Contains("approvals: 1 client", host.Output);
        if (HostExit() == 1)
        {
            Assert.Contains("[--] sshd:", client.Output);
            Assert.Contains("[!!] sshd:", host.Output);
        }
    }

    [Fact]
    public async Task DoctorCountsApprovalsItCantRead()
    {
        using var scope = new TestScope();
        scope.UseRole("host");
        Directory.CreateDirectory(Paths.HostDir());
        File.WriteAllText(HostAuthorizations.FilePath, "not a key\n");
        var result = await scope.Run("host", "doctor");
        result.Exited(1);
        Assert.Contains("approvals: [!!]", result.Output);
    }

    [Fact]
    public void DoctorTellsRolesApartFromSavedState()
    {
        using var scope = new TestScope();
        scope.UseRole("roles");
        Assert.Equal((false, false), DoctorCommand.Roles());
        var hostDir = Paths.HostDir();
        foreach (var (file, host) in new[]
        {
            (KeyStore.ClientIdentityPath, false),
            (KeyStore.ClientIdentityPath + ".pub", false),
            (EnrollmentCommands.RequestPath, false),
            (Path.Combine(hostDir, "ssh_host_ed25519_key"), true),
            (Path.Combine(hostDir, "ssh_host_ed25519_key.pub"), true),
            (HostAuthorizations.FilePath, true),
            (Path.Combine(hostDir, "service-v2-dt-test.tunnel"), true),
            (Path.Combine(hostDir, "service-dt-old.seed"), true),
        })
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file, "");
            Assert.Equal((!host, host), DoctorCommand.Roles());
            File.Delete(file);
        }
        Assert.Equal((false, false), DoctorCommand.Roles());
        File.WriteAllText(scope.Config("roles"),
            "# >>> dtssh dt-old >>>\nHost dt-old\n    ProxyCommand dtssh proxy old-host.usw2 --port 2222\n# <<< dtssh dt-old <<<\n");
        Assert.Equal((true, false), DoctorCommand.Roles());
    }

    // A machine with host state has a problem when sshd is missing, which only Linux and macOS
    // can be: Windows downloads a portable copy.
    private static int HostExit()
    {
        if (OperatingSystem.IsWindows()) return 0;
        try { Sshd.SshdPath(); return 0; }
        catch (DtsshException) { return 1; }
    }

    private static string SavedRequest(TestScope scope) =>
        Path.Combine(scope.Home("client"), "client", "enrollment-v2.tunnel");

    // Folders count too, so a command that must change nothing can't create an empty one unseen.
    private static List<string> Snapshot(string root) => Directory
        .EnumerateFileSystemEntries(root, "*", SearchOption.AllDirectories)
        .Order(StringComparer.Ordinal)
        .Select(f => Directory.Exists(f)
            ? f + Path.DirectorySeparatorChar
            : f + " " + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(f))))
        .ToList();
}
