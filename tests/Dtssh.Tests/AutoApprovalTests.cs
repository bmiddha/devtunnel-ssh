using System.Text.Json;
using Dtssh.Commands;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Json;
using Dtssh.Keys;
using FakeDevtunnel;

namespace Dtssh.Tests;

// Automatic approval trusts the requests on the account, but only valid ones, and never a
// key the host revoked.
public sealed class AutoApprovalTests
{
    [Fact]
    public async Task ValidRequestsAreApprovedOnce()
    {
        using var scope = new TestScope();
        (await scope.Run("client-a", "request", "--name", "client a")).Succeeded();
        (await scope.Run("client-b", "request", "--name", "client b")).Succeeded();
        var (a, b) = (RequestKey(scope, 0), RequestKey(scope, 1));
        using var cli = scope.InProcess("host");
        var log = new StringWriter();
        var approval = new AutoApproval(log);

        Assert.Equal(2, await approval.SyncOnceAsync());
        Assert.Equal(new[] { a.Fingerprint, b.Fingerprint }.Order(),
            HostAuthorizations.List().Select(k => k.Fingerprint).Order());
        Assert.Equal("client a", HostAuthorizations.List().Single(k => k.Fingerprint == a.Fingerprint).Comment);
        Assert.Contains($"automatically approved {a.Fingerprint} (client a)", log.ToString());

        var before = File.ReadAllBytes(HostAuthorizations.FilePath);
        Assert.Equal(0, await approval.SyncOnceAsync());
        Assert.Equal(before, File.ReadAllBytes(HostAuthorizations.FilePath));
        Assert.False(File.Exists(HostAuthorizations.RevokedPath));
        Assert.False(File.Exists(scope.Config("host")));
    }

    [Fact]
    public async Task InvalidRequestsAreSkippedAndNeverApproved()
    {
        using var scope = new TestScope();
        var bad = new (string Id, string Description)[]
        {
            ("not-json.usw2", "not json"),
            ("version-one.usw2", Request(1, "old client", TestScope.Key(3))),
            ("extra-field.usw2", Request(2, "client", TestScope.Key(4))[..^1] + ",\"k\":\"c2VlZA\"}"),
            ("rsa-key.usw2", Request(2, "client", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ")),
            ("private-key.usw2", Request(2, "client", "-----BEGIN OPENSSH PRIVATE KEY-----")),
            ("two-lines.usw2", Request(2, "first\nHost *", TestScope.Key(5))),
            ("bad_id!.usw2", Request(2, "client", TestScope.Key(6))),
        };
        var state = SimulationState.Load(scope.StatePath);
        foreach (var (id, description) in bad)
            state.Tunnels.Add(new SimulatedTunnel { TunnelId = id, Description = description, Labels = new[] { EnrollmentRequest.Label } });
        state.Save(scope.StatePath);
        (await scope.Run("client", "request", "--name", "good client")).Succeeded();
        var good = RequestKey(scope, bad.Length);
        using var cli = scope.InProcess("host");
        var log = new StringWriter();
        var approval = new AutoApproval(log);

        Assert.Equal(1, await approval.SyncOnceAsync());
        Assert.Equal(good.Fingerprint, Assert.Single(HostAuthorizations.List()).Fingerprint);
        var text = log.ToString();
        foreach (var (id, _) in bad.Where(b => b.Id != "bad_id!.usw2"))
            Assert.Contains($"skipped invalid request {id}:", text);
        Assert.Contains("skipped a request with an invalid tunnel ID", text);
        Assert.DoesNotContain("bad_id!", text);
        Assert.DoesNotContain("Host *", text);

        // Each skip is reported once, not on every pass.
        Assert.Equal(0, await approval.SyncOnceAsync());
        Assert.Equal(text, log.ToString());
        Assert.Single(HostAuthorizations.List());
    }

    [Fact]
    public async Task RevokedKeysStayOutUntilApprovedExplicitly()
    {
        using var scope = new TestScope();
        (await scope.Run("client-a", "request", "--name", "client a")).Succeeded();
        (await scope.Run("client-b", "request", "--name", "client b")).Succeeded();
        var (a, b) = (RequestKey(scope, 0), RequestKey(scope, 1));
        var requestA = SimulationState.Load(scope.StatePath).Tunnels[0].TunnelId;
        var log = new StringWriter();
        var approval = new AutoApproval(log);
        using (scope.InProcess("host")) Assert.Equal(2, await approval.SyncOnceAsync());

        var revoked = await scope.Run("host", "revoke", a.Fingerprint);
        revoked.Succeeded();
        Assert.Contains("new logins using that key are denied", revoked.Output);
        using (scope.InProcess("host"))
        {
            Assert.Equal(0, await approval.SyncOnceAsync());
            Assert.Equal(0, await approval.SyncOnceAsync());
            Assert.Equal(b.Fingerprint, Assert.Single(HostAuthorizations.List()).Fingerprint);
            Assert.Equal(a.Fingerprint, Assert.Single(HostAuthorizations.ListBlocked()).Fingerprint);
        }
        Assert.Single(log.ToString().Split('\n'), l => l.Contains($"({a.Fingerprint}): it was revoked on this host"));

        // A request can be stopped before its first approval, too.
        (await scope.Run("client-c", "request", "--name", "client c")).Succeeded();
        var c = RequestKey(scope, 2);
        var blocked = await scope.Run("host", "revoke", c.Fingerprint);
        blocked.Succeeded();
        Assert.Contains("wasn't approved on this host; it's now blocked", blocked.Output);
        (await scope.Run("host", "revoke", c.Fingerprint)).Succeeded();
        using (scope.InProcess("host"))
        {
            Assert.Equal(0, await approval.SyncOnceAsync());
            Assert.DoesNotContain(HostAuthorizations.List(), k => k.Fingerprint == c.Fingerprint);
        }

        // Only an explicit approval by fingerprint lifts a block.
        var approved = await scope.Run("host", "approve", requestA, "--fingerprint", a.Fingerprint);
        approved.Succeeded();
        Assert.Contains("block is lifted", approved.Output);
        var listed = await scope.Run("host", "approvals");
        listed.Succeeded();
        Assert.Contains($"{a.Fingerprint}  client a", listed.Output);
        Assert.Contains("Revoked", listed.Output);
        Assert.Contains(c.Fingerprint, listed.Output.Split("Revoked")[1]);
        using (scope.InProcess("host"))
        {
            Assert.Equal(0, await approval.SyncOnceAsync());
            Assert.Equal(new[] { a.Fingerprint, b.Fingerprint }.Order(),
                HostAuthorizations.List().Select(k => k.Fingerprint).Order());
            Assert.Equal(c.Fingerprint, Assert.Single(HostAuthorizations.ListBlocked()).Fingerprint);
        }
    }

    [Fact]
    public async Task TheLoopApprovesLaterRequestsAndSurvivesAFailedList()
    {
        using var scope = new TestScope();
        using var cli = scope.InProcess("host");
        Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "list");
        var log = new StringWriter();
        using var stop = new CancellationTokenSource();
        var loop = HostCommand.StartApprovals(
            HostCommand.Approval.Auto, TimeSpan.FromMilliseconds(100), stop.Token, TextWriter.Synchronized(log));
        try
        {
            await WaitFor(() => ListCalls(scope) >= 3);
            // Publish while list still fails: a failing list returns before reading the fake's
            // state, so the loop can't read it while the request is being written.
            (await scope.Run("client", "request", "--name", "late client")).Succeeded();
            var key = RequestKey(scope, 0);
            Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "");
            await WaitFor(() => HostAuthorizations.List().Any(k => k.Fingerprint == key.Fingerprint));
            stop.Cancel();
            await loop.WaitAsync(TimeSpan.FromSeconds(30));

            var lines = log.ToString().Split('\n');
            Assert.Single(lines, l => l.Contains("couldn't check for client requests: could not list tunnels"));
            Assert.Single(lines, l => l.Contains("automatic approval is working again"));
            Assert.Single(lines, l => l.Contains($"automatically approved {key.Fingerprint} (late client)"));
        }
        finally
        {
            stop.Cancel();
            await loop.WaitAsync(TimeSpan.FromSeconds(30));
        }
    }

    [Fact]
    public async Task ManualModeStartsNoApprovals()
    {
        using var scope = new TestScope();
        (await scope.Run("client", "request")).Succeeded();
        var calls = scope.Calls().Count;
        using var cli = scope.InProcess("host");
        using var stop = new CancellationTokenSource();
        var log = new StringWriter();

        var manual = HostCommand.StartApprovals(HostCommand.Approval.Manual, TimeSpan.FromMilliseconds(10), stop.Token, log);
        try
        {
            Assert.True(manual.IsCompleted);
            await Task.Delay(500);
            Assert.Equal(calls, scope.Calls().Count);
            Assert.False(File.Exists(HostAuthorizations.FilePath));
            Assert.Equal("", log.ToString());
        }
        finally
        {
            // If a loop did start, don't leave it running into the next test.
            stop.Cancel();
            await manual.WaitAsync(TimeSpan.FromSeconds(30));
        }

        Assert.Equal(HostCommand.Approval.Auto, HostCommand.ParseApproval(null));
        Assert.Equal(HostCommand.Approval.Auto, HostCommand.ParseApproval("auto"));
        Assert.Equal(HostCommand.Approval.Manual, HostCommand.ParseApproval("manual"));
        Assert.Throws<Auth.DtsshException>(() => HostCommand.ParseApproval(""));
        Assert.Throws<Auth.DtsshException>(() => HostCommand.ParseApproval("Manual"));
        Assert.Throws<Auth.DtsshException>(() => HostCommand.ParseApproval("off"));
    }

    [Fact]
    public async Task ApprovalModeIsCheckedBeforeAnyServiceCallAndKeptByTheService()
    {
        using var scope = new TestScope();
        (await scope.Run("host", "host", "--approval", "sometimes")).Failed();
        (await scope.Run("host", "service", "install", "--approval", "sometimes")).Failed();
        Assert.False(File.Exists(scope.LogPath));
        Assert.False(Directory.Exists(scope.Home("host")));

        // `--approval` with no value is an error, not the default. Checked through the flag
        // parser rather than by running host or service install, which would really start.
        foreach (var args in new[] { new[] { "--approval" }, new[] { "--approval=" }, new[] { "--port", "2299", "--approval" } })
        {
            Assert.Equal("--approval requires a value",
                Assert.Throws<ArgumentException>(() => HostOptions.Parse(args)).Message);
            Assert.Equal("--approval requires a value",
                Assert.Throws<ArgumentException>(() => ServiceInstallOptions.Parse(args)).Message);
        }

        Assert.Equal(new[] { "--persist", "--approval", "auto", "--port", "2222" },
            ServiceInstallOptions.Parse(Array.Empty<string>()).HostArgs);
        Assert.Equal(new[] { "--persist", "--approval", "manual", "--port", "2200", "--alias", "dt-box" },
            ServiceInstallOptions.Parse(new[] { "--alias", "dt-box", "--approval", "manual", "--port", "2200" }).HostArgs);
    }

    private static string Request(int version, string name, string key) => JsonSerializer.Serialize(
        new ClientRequestMeta { V = version, Name = name, PublicKey = key }, AppJsonContext.Default.ClientRequestMeta);

    private static SshPublicKey RequestKey(TestScope scope, int index) => SshPublicKey.Parse(
        EnrollmentRequest.Decode(SimulationState.Load(scope.StatePath).Tunnels[index].Description).PublicKey);

    // Reads the fake CLI's log while the loop may be writing to it.
    private static int ListCalls(TestScope scope)
    {
        try { return scope.Calls().Count(c => c == "list"); }
        catch (Exception e) when (e is IOException or JsonException) { return 0; }
    }

    private static async Task WaitFor(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "timed out waiting for the approval loop");
            await Task.Delay(50);
        }
    }
}
