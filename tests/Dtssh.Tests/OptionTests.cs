using System.Text.Json;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Json;
using Dtssh.Keys;
using Dtssh.Ssh;
using FakeDevtunnel;

namespace Dtssh.Tests;

// Mistyped options fail by name, before anything runs, and skipped hosts are named.
public sealed class OptionTests
{
    [Fact]
    public async Task ApproveAndPairNameAMistypedOption()
    {
        using var scope = new TestScope();
        var fingerprint = SshPublicKey.Parse(TestScope.Key(1)).Fingerprint;

        var approve = await scope.Run("host", "approve", "some-request.usw2", "--finger-print", fingerprint);
        approve.Failed();
        Assert.Contains("unknown option \"--finger-print\"", approve.Error);
        var missing = await scope.Run("host", "approve", "some-request.usw2");
        missing.Failed();
        Assert.Contains("approve requires --fingerprint SHA256:", missing.Error);

        var pair = await scope.Run("client", "pair", "some-host.usw2", "--hostkey", fingerprint);
        pair.Failed();
        Assert.Contains("unknown option \"--hostkey\"", pair.Error);
        var noKey = await scope.Run("client", "pair", "some-host.usw2");
        noKey.Failed();
        Assert.Contains("pair requires --host-key SHA256:", noKey.Error);
        var extra = await scope.Run("client", "pair", "some-host.usw2", "other-host.usw2", "--host-key", fingerprint);
        extra.Failed();
        Assert.Contains("unexpected argument \"other-host.usw2\"", extra.Error);

        Assert.False(File.Exists(scope.LogPath));
        Assert.False(Directory.Exists(scope.Home("host")));
        Assert.False(Directory.Exists(scope.Home("client")));
    }

    [Fact]
    public async Task HostRejectsAMistypedApprovalOption()
    {
        using var scope = new TestScope();
        // --system-sshd makes the host fail right after parsing even if the typo got through,
        // so a broken check can't start a real host here.
        var host = await scope.Run("host", "host", "--aproval", "manual", "--system-sshd");
        host.Failed();
        Assert.Contains("unknown option \"--aproval\"", host.Error);
        Assert.False(File.Exists(scope.LogPath));
        Assert.False(Directory.Exists(scope.Home("host")));

        var help = await scope.Run("host", "host", "--help");
        help.Succeeded();
        Assert.Contains("--approval MODE", help.Error);
    }

    [Fact]
    public async Task HostAcceptsNamesOfTheRunningAccount()
    {
        using var scope = new TestScope();
        var names = new List<string> { Environment.UserName };
        if (OperatingSystem.IsWindows())
        {
            names.Add(Environment.UserDomainName + "\\" + Environment.UserName);
            if (Environment.GetEnvironmentVariable("USERDNSDOMAIN") is { Length: > 0 } dns)
                names.Add(Environment.UserName + "@" + dns);
        }
        foreach (var name in names)
        {
            var result = await scope.Run("host", "host", "--user", name, "--tunnel", "bad..id");
            result.Failed();
            Assert.Contains("invalid tunnel ID", result.Error);
        }
        Assert.False(Directory.Exists(scope.Home("host")));
    }

    [Fact]
    public async Task HostAndServiceRejectAnotherAccount()
    {
        using var scope = new TestScope();
        var other = OperatingSystem.IsWindows() ? Environment.MachineName + "\\dtssh-other-account" : "dtssh-other-account";
        var rejected = OperatingSystem.IsWindows() ? $"cannot resolve --user {other}: "
            : $"--user {other} is not the account running dtssh ({HostAccount.Name()})";
        // If the check regresses, the invalid tunnel id fails next, so nothing starts or installs.
        var host = await scope.Run("host", "host", "--user", other, "--tunnel", "bad..id");
        host.Failed();
        Assert.Contains(rejected, host.Error);
        var service = await scope.Run("host", "service", "install", "--user", other, "--tunnel", "bad..id");
        service.Failed();
        Assert.Contains(rejected, service.Error);
        Assert.False(File.Exists(scope.LogPath));
        Assert.False(Directory.Exists(scope.Home("host")));
    }

    [Fact]
    public void StrictParsingAcceptsOnlyTheExpectedPositionals()
    {
        var f = Flags.ParseStrict(["req-1.usw2", "--fingerprint", "SHA256:x"], 1, ["fingerprint"]);
        Assert.Equal("req-1.usw2", f.Arg(0));
        Assert.Equal("SHA256:x", f.Str("fingerprint"));
        Assert.Equal("unexpected argument \"two\"",
            Assert.Throws<ArgumentException>(() => Flags.ParseStrict(["one", "two"], 1, ["fingerprint"])).Message);
        Assert.Equal("unexpected argument \"one\"",
            Assert.Throws<ArgumentException>(() => Flags.ParseStrict(["one"], ["fingerprint"])).Message);
    }

    [Fact]
    public async Task DiscoverNamesTheHostsItSkips()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1), "dt-new");
        var state = SimulationState.Load(scope.StatePath);
        void Add(string id, string description) => state.Tunnels.Add(new SimulatedTunnel
        {
            TunnelId = id, Description = description, Labels = new[] { Discover.Label }, HostConnections = 1,
        });
        // What upstream v0.2.3 publishes, seed included.
        Add("old-host.usw2", "{\"v\":1,\"a\":\"dt-old\",\"p\":2222,\"u\":\"bob\",\"h\":\"" + TestScope.Key(2) +
            "\",\"k\":\"c2VlZA\",\"c\":\"old-host\"}");
        // An alias that would put text on the user's terminal is never echoed.
        Add("tricky.usw2", "{\"v\":1,\"a\":\"dt-\\u001b[31mred\\nfake line\"}");
        Add("garbage.usw2", "not json at all");
        Add("bad_id!.usw2", "{\"v\":1,\"a\":\"dt-badid\"}");
        state.Save(scope.StatePath);

        var result = await scope.Run("client", "discover");
        result.Failed();
        Assert.Contains("skipped dt-old (tunnel old-host.usw2): it publishes seed-based version-1 metadata", result.Error);
        Assert.Contains("skipped tunnel tricky.usw2: it publishes seed-based version-1 metadata", result.Error);
        Assert.Contains("skipped tunnel garbage.usw2: its discovery metadata is invalid or unsupported", result.Error);
        Assert.Contains("skipped dt-badid (a tunnel with an invalid ID)", result.Error);
        Assert.DoesNotContain("\u001b", result.Error, StringComparison.Ordinal);
        Assert.DoesNotContain("fake line", result.Error);
        Assert.DoesNotContain("bad_id!", result.Error);
        Assert.DoesNotContain("c2VlZA", result.Error);
        Assert.Contains("dtssh doctor", result.Error);
        Assert.Contains("retire", result.Error);
        Assert.DoesNotContain(TestScope.Key(2).Split(' ')[1], result.Error);
        Assert.Contains("paired   dt-new", result.Output);
    }
}
