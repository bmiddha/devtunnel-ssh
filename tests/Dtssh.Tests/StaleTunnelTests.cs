using Dtssh.Auth;
using Dtssh.Commands;
using Dtssh.Discovery;
using Dtssh.Keys;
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
        Assert.Contains("already approved this client still allow it", result.Output);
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
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", TestScope.FakeCli());
            Environment.SetEnvironmentVariable("DTSSH_FAKE_STATE", scope.StatePath);
            Environment.SetEnvironmentVariable("DTSSH_FAKE_LOG", scope.LogPath);
            Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "");
            // Never let this in-process call reach a real devtunnel CLI.
            Assert.Equal(TestScope.FakeCli(), DevtunnelCli.Binary());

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
        after.Succeeded();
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
    public async Task DoctorNamesTheFileForAMissingServiceTunnel()
    {
        using var scope = new TestScope();
        var hostDir = Path.Combine(scope.Home("host"), "host");
        Directory.CreateDirectory(hostDir);
        var saved = Path.Combine(hostDir, "service-v2-dt-test.tunnel");
        File.WriteAllText(saved, "gone-tunnel.usw2\n");

        var result = await scope.Run("host", "doctor");
        result.Succeeded();
        Assert.Contains("[!!] service tunnel gone-tunnel.usw2 is missing", result.Output);
        Assert.Contains($"Fix: delete {saved}", result.Output);
    }

    private static string SavedRequest(TestScope scope) =>
        Path.Combine(scope.Home("client"), "client", "enrollment-v2.tunnel");

    private static List<string> Snapshot(string root) => Directory
        .EnumerateFiles(root, "*", SearchOption.AllDirectories)
        .Order(StringComparer.Ordinal)
        .Select(f => f + " " + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(f))))
        .ToList();
}
