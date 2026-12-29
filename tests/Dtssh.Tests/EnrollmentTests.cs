using System.Text.Json;
using Dtssh.Auth;
using Dtssh.Commands;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Json;
using Dtssh.Keys;
using Dtssh.Ssh;
using FakeDevtunnel;

namespace Dtssh.Tests;

public sealed class EnrollmentTests
{
    [Fact]
    public async Task PublicRequestIsStableAndDoesNotAuthorizeItself()
    {
        using var scope = new TestScope();
        var first = await scope.Run("client", "request", "--name", "client one");
        first.Succeeded();
        var second = await scope.Run("client", "request", "--name", "renamed client");
        second.Succeeded();
        var record = Assert.Single(SimulationState.Load(scope.StatePath).Tunnels);
        var request = EnrollmentRequest.Decode(record.Description);
        Assert.Equal("renamed client", request.Name);
        Assert.Equal(new[] { EnrollmentRequest.Label }, record.Labels);
        var privateKey = Path.Combine(scope.Home("client"), "client", "id_ed25519");
        var publicKey = privateKey + ".pub";
        Assert.Equal(SshPublicKey.Parse(File.ReadAllText(publicKey).Trim()).Line, request.PublicKey);
        Assert.False(File.Exists(Path.Combine(scope.Home("client"), "host", "approved_keys")));
        Assert.False(File.Exists(scope.Config("client")));
        Assert.DoesNotContain("\"k\"", record.Description);
        Assert.DoesNotContain("PRIVATE KEY", File.ReadAllText(scope.StatePath));
        Assert.DoesNotContain("PRIVATE KEY", first.Output + first.Error);
        Assert.DoesNotContain("client one", first.Error);
        // `dtssh approve` also lifts a revoke, so the hint isn't for every host in manual mode.
        Assert.Contains("On each host in manual mode that should let this client log in, run:", first.Output);
        Assert.DoesNotContain("\"port\"", File.ReadAllText(scope.LogPath));
        Assert.Equal(record.TunnelId,
            File.ReadAllText(Path.Combine(scope.Home("client"), "client", "enrollment-v2.tunnel")).Trim());
    }

    [Fact]
    public async Task HostApprovalAndRevocationRemainLocalAndPerClient()
    {
        using var scope = new TestScope();
        (await scope.Run("client-a", "request", "--name", "client a")).Succeeded();
        (await scope.Run("client-b", "request", "--name", "client b")).Succeeded();
        var records = SimulationState.Load(scope.StatePath).Tunnels;
        Assert.Equal(2, records.Count);
        var a = SshPublicKey.Parse(EnrollmentRequest.Decode(records[0].Description).PublicKey);
        var b = SshPublicKey.Parse(EnrollmentRequest.Decode(records[1].Description).PublicKey);
        Assert.NotEqual(a.Fingerprint, b.Fingerprint);
        (await scope.Run("host", "requests")).Succeeded();
        var approvalPath = Path.Combine(scope.Home("host"), "host", "approved_keys");
        Assert.False(File.Exists(approvalPath));
        var mismatch = await scope.Run("host", "approve", records[0].TunnelId, "--fingerprint", b.Fingerprint);
        mismatch.Failed();
        Assert.Contains("fingerprint does not match; no key was approved or pinned", mismatch.Error);
        Assert.False(File.Exists(approvalPath));
        (await scope.Run("host", "approve", records[0].TunnelId, "--fingerprint", a.Fingerprint)).Succeeded();
        (await scope.Run("host", "approve", records[1].TunnelId, "--fingerprint", b.Fingerprint)).Succeeded();
        scope.UseRole("host");
        var before = File.ReadAllBytes(approvalPath);
        HostAuthorizations.Ensure();
        Assert.Equal(before, File.ReadAllBytes(approvalPath));
        (await scope.Run("host", "revoke", a.Fingerprint)).Succeeded();
        (await scope.Run("host", "requests")).Succeeded();
        HostAuthorizations.Ensure();
        Assert.Equal(b.Fingerprint, Assert.Single(HostAuthorizations.List()).Fingerprint);
        Assert.Equal(2, SimulationState.Load(scope.StatePath).Tunnels.Count);
    }

    [Fact]
    public async Task PairingRequiresVerifiedHostKeyBeforeCreatingClientState()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        (await scope.Run("client", "pair", "host-one.usw2")).Failed();
        Assert.False(File.Exists(scope.LogPath));
        var wrong = SshPublicKey.Parse(TestScope.Key(2)).Fingerprint;
        (await scope.Run("client", "pair", "host-one.usw2", "--host-key", wrong)).Failed();
        Assert.False(Directory.Exists(scope.Home("client")));
        var correct = SshPublicKey.Parse(TestScope.Key(1)).Fingerprint;
        (await scope.Run("client", "pair", "host-one.usw2", "--host-key", correct)).Succeeded();
        scope.UseRole("client");
        var entry = Assert.Single(SshConfigFile.List());
        Assert.Equal(2, entry.PairingVersion);
        Assert.Equal(TestScope.Key(1), SshConfigFile.PinnedKey(entry.Alias).key);
        Assert.True(File.Exists(KeyStore.ClientIdentityPath));
        HostKey.RequirePairing("host-one.usw2", 2222);
    }

    // A refusal can come after the CLI was installed, so it can't say that nothing was changed.
    [Theory]
    [InlineData("work.box", true, "--alias")]
    [InlineData("dt-test", false, "fingerprint does not match; no key was approved or pinned")]
    [InlineData("dt-test", true, null)]
    public async Task PairBootstrapsTheLookupToolButNotPairingStateBeforeConsent(string alias, bool rightKey, string? refusal)
    {
        using var scope = new TestScope();
        using var cli = scope.InProcess("client");
        const string id = "test-box.usw2";
        scope.AddHost(id, TestScope.Key(1), alias);
        var fingerprint = SshPublicKey.Parse(TestScope.Key(rightKey ? (byte)1 : (byte)2)).Fingerprint;
        var executable = DevtunnelCli.ManagedPath();
        Task<string> InstallFake(CancellationToken _)
        {
            Assert.Empty(scope.Calls());
            Directory.CreateDirectory(Paths.BinDir());
            File.Copy(TestScope.FakeCli(), executable);
            foreach (var extension in new[] { ".dll", ".deps.json", ".runtimeconfig.json" })
            {
                var file = Path.ChangeExtension(TestScope.FakeCli(), extension);
                File.Copy(file, Path.Combine(Paths.BinDir(), Path.GetFileName(file)));
            }
            return Task.FromResult(executable);
        }

        string[] args = [id, "--host-key", fingerprint];
        await Assert.ThrowsAsync<DtsshException>(() =>
            EnrollmentCommands.PairAsync([.. args, "--alias", "bad name"], InstallFake));
        Assert.False(Directory.Exists(scope.Home("client")));
        if (refusal is not null)
        {
            var rejected = await Assert.ThrowsAsync<DtsshException>(() => EnrollmentCommands.PairAsync(args, InstallFake));
            Assert.Contains(refusal, rejected.Message);
            Assert.False(Directory.Exists(Paths.ClientDir()));
            Assert.False(File.Exists(Paths.SshConfigPath()));
        }
        else
        {
            Assert.Equal(0, await EnrollmentCommands.PairAsync(args, InstallFake));
            Assert.Equal(alias, Assert.Single(SshConfigFile.List()).Alias);
            Assert.Equal(TestScope.Key(1), SshConfigFile.PinnedKey(alias).key);
        }
        Assert.True(File.Exists(executable));
        Assert.Equal(new[] { "show" }, scope.Calls());
    }

    [Fact]
    public async Task DiscoveryCannotReplaceAHostPin()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1));
        var first = SshPublicKey.Parse(TestScope.Key(1)).Fingerprint;
        (await scope.Run("client", "pair", "host-one.usw2", "--host-key", first)).Succeeded();
        scope.UseRole("client");
        var config = File.ReadAllBytes(Paths.SshConfigPath());
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());
        var identity = File.ReadAllBytes(KeyStore.ClientIdentityPath);
        var state = SimulationState.Load(scope.StatePath);
        state.Tunnels[0].Description = new Discover.Meta("dt-test", 2222, "testuser", TestScope.Key(2), "host").Encode();
        state.Save(scope.StatePath);
        var discovered = await scope.Run("client", "discover");
        discovered.Failed();
        Assert.Contains("NOT changed dt-test", discovered.Error);
        Assert.Contains("dtssh pair host-one.usw2 --host-key <fingerprint shown on the host> --replace", discovered.Error);
        Assert.Equal(config, File.ReadAllBytes(Paths.SshConfigPath()));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        Assert.Equal(identity, File.ReadAllBytes(KeyStore.ClientIdentityPath));
        var next = SshPublicKey.Parse(TestScope.Key(2)).Fingerprint;
        (await scope.Run("client", "pair", "host-one.usw2", "--host-key", next)).Failed();
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        (await scope.Run("client", "pair", "host-one.usw2", "--host-key", next, "--replace")).Succeeded();
        Assert.Equal(TestScope.Key(2), SshConfigFile.PinnedKey("dt-test").key);
        Assert.Equal(identity, File.ReadAllBytes(KeyStore.ClientIdentityPath));
    }

    [Theory]
    [InlineData("legacy")]
    [InlineData("alias")]
    [InlineData("user")]
    public async Task RejectedMetadataHasNoClientSideEffects(string kind)
    {
        using var scope = new TestScope();
        var meta = new PairingMeta
        {
            V = kind == "legacy" ? 1 : 2,
            Alias = kind == "alias" ? "../outside" : "dt-test",
            User = kind == "user" ? "first\nsecond" : "testuser",
            Port = 2222,
            HostPub = TestScope.Key(1),
        };
        var state = SimulationState.Load(scope.StatePath);
        state.Tunnels.Add(new SimulatedTunnel
        {
            TunnelId = "invalid-host.usw2",
            Description = JsonSerializer.Serialize(meta, AppJsonContext.Default.PairingMeta),
            Labels = new[] { Discover.Label },
        });
        state.Save(scope.StatePath);
        (await scope.Run("client", "pair", "invalid-host.usw2",
            "--host-key", SshPublicKey.Parse(TestScope.Key(1)).Fingerprint)).Failed();
        Assert.False(Directory.Exists(scope.Home("client")));
        var discovered = await scope.Run("client", "discover");
        discovered.Failed();
        Assert.Contains(kind switch
        {
            "legacy" => "skipped dt-test (tunnel invalid-host.usw2): it publishes seed-based version-1 metadata",
            "alias" => "skipped tunnel invalid-host.usw2: its discovery metadata is invalid or unsupported",
            _ => "skipped dt-test (tunnel invalid-host.usw2): its discovery metadata is invalid or unsupported",
        }, discovered.Error);
        Assert.DoesNotContain("../outside", discovered.Error);
        Assert.False(Directory.Exists(scope.Home("client")));
    }

    [Fact]
    public async Task LegacyProxyAndSystemModeFailBeforeServiceCalls()
    {
        using var scope = new TestScope();
        (await scope.Run("client", "proxy", "old-host.usw2")).Failed();
        (await scope.Run("host", "host", "--system-sshd")).Failed();
        (await scope.Run("host", "service", "install", "--system-sshd")).Failed();
        (await scope.Run("host", "host", "--port", "not-a-number")).Failed();
        Assert.False(File.Exists(scope.LogPath));
        Assert.False(Directory.Exists(scope.Home("host")));
    }

    [Fact]
    public async Task FingerprintsMatchOpenSshAndIncompleteKeysAreNotReplaced()
    {
        using var scope = new TestScope();
        var identity = await KeyStore.EnsureClientIdentityAsync();
        var parsed = SshPublicKey.Parse(identity.ReadPublicKey());
        var result = await TestScope.Execute(Proc.Which("ssh-keygen")!,
            new[] { "-l", "-E", "sha256", "-f", identity.PublicPath });
        result.Succeeded();
        Assert.Contains(parsed.Fingerprint, result.Output);
        var before = File.ReadAllBytes(identity.PrivatePath);
        File.Delete(identity.PublicPath);
        await Assert.ThrowsAsync<DtsshException>(() => KeyStore.EnsureClientIdentityAsync());
        Assert.Equal(before, File.ReadAllBytes(identity.PrivatePath));
    }

    [Fact]
    public async Task RemovingOneAliasKeepsTheClientIdentityAndOtherPairings()
    {
        using var scope = new TestScope();
        scope.AddHost("host-one.usw2", TestScope.Key(1), "dt-one");
        scope.AddHost("host-two.usw2", TestScope.Key(2), "dt-two");
        (await scope.Run("client", "pair", "host-one.usw2", "--host-key",
            SshPublicKey.Parse(TestScope.Key(1)).Fingerprint)).Succeeded();
        (await scope.Run("client", "pair", "host-two.usw2", "--host-key",
            SshPublicKey.Parse(TestScope.Key(2)).Fingerprint)).Succeeded();
        scope.UseRole("client");
        var before = File.ReadAllBytes(KeyStore.ClientIdentityPath);
        (await scope.Run("client", "remove", "../outside")).Failed();
        Assert.Equal(2, SshConfigFile.List().Count);
        (await scope.Run("client", "remove", "dt-one")).Succeeded();
        Assert.Equal(before, File.ReadAllBytes(KeyStore.ClientIdentityPath));
        Assert.Equal("dt-two", Assert.Single(SshConfigFile.List()).Alias);
        Assert.False(SshConfigFile.PinnedKey("dt-one").ok);
    }
}
