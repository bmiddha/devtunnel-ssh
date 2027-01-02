using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Claims;
using System.Text;
using Dtssh.Auth;
using Dtssh.Commands;
using Dtssh.Connections;
using Microsoft.DevTunnels.Connections;
using Microsoft.DevTunnels.Connections.Messages;
using Microsoft.DevTunnels.Management;
using Microsoft.DevTunnels.Ssh;
using Microsoft.DevTunnels.Ssh.Messages;

namespace Dtssh.Tests;

// What a connected host does when its relay connection ends, against stand-ins for the relay and
// the devtunnel CLI.
public sealed class RelayHostTests
{
    private static Task<SshMessage> Ignore() => new TaskCompletionSource<SshMessage>().Task;
    private static Task<SshMessage> Refuse() => Task.FromResult<SshMessage>(new SessionRequestFailureMessage());

    // A host's calls until it's ready. It registers again once its connection has lasted, since another
    // host may have registered just before this one connected.
    private static readonly string[] Started = ["PUT old", "old 101", "tcpip-forward", "PUT old"];

    // What a host says when it can't reconnect, and then once it has.
    private const string Trying = "dtssh: couldn't reconnect to the relay, still trying: ", Back = "dtssh: reconnected to the relay.";

    // Each of these ends the DevTunnels SDK's own attempts, though the relay would take the host
    // again with a new token. The host connected with the token "old", and the CLI issues "new".
    [Theory]
    [InlineData(0, 401)] // the token expired, and the network wasn't back at the first attempt
    [InlineData(0, 0, 0, 503)]
    [InlineData(403)]
    [InlineData(500)]
    public async Task OnceTheSdkGivesUpTheHostConnectsWithANewToken(params int[] answers)
    {
        await using var run = await Run.StartAsync();
        RelayHost.AFewSeconds = TimeSpan.FromSeconds(2.5); // longer than these take
        var left = new Queue<int>(answers);
        run.Relay.Answer = _ => left.TryDequeue(out var status) ? status : 101;
        run.Relay.Drop();
        await run.ConnectedAsync(2);
        run.Stop.Cancel();
        await run.Ended;
        Assert.Equal([.. Started, .. answers.Select(a => "old " + a), "new 101", "tcpip-forward", "PUT new", "DELETE new"], run.Relay.Calls);
        Assert.Equal(["token"], run.Scope.Calls());
        Assert.Empty(run.Errors);
    }

    // That's the DevTunnels SDK's to retry, even for longer than the relay may take to answer.
    // It waits 0.1, 0.2, 0.4, 0.8 and 1.6 seconds here.
    [Fact]
    public async Task ALostNetworkIsWaitedOut()
    {
        await using var run = await Run.StartAsync();
        RelayHost.AnswerLimit = TimeSpan.FromSeconds(2.4);
        var failures = 5;
        run.Relay.Answer = _ => failures-- > 0 ? 0 : 101;
        run.Relay.Drop();
        await run.ConnectedAsync(2);
        Assert.Equal([.. Started, .. Enumerable.Repeat("old 0", 5), "old 101", "tcpip-forward", "PUT old"], run.Relay.Calls);
        Assert.Empty(run.Scope.Calls());
        await Until(() => run.Errors.Length > 1, "the host didn't say it was back");
        Assert.Equal(2, run.Errors.Length);
        Assert.StartsWith(Trying, run.Errors[0]);
        Assert.Equal(Back, run.Errors[1]);
    }

    // The DevTunnels SDK replaces a token that expired itself, if its first attempt gets through.
    [Fact]
    public async Task AnExpiredTokenIsReplaced()
    {
        await using var run = await Run.StartAsync();
        run.Relay.Answer = token => token == "new" ? 101 : 401;
        run.Relay.Drop();
        await run.ConnectedAsync(2);
        Assert.Equal([.. Started, "old 401", "new 101", "tcpip-forward", "PUT new"], run.Relay.Calls);
        Assert.Equal(["token"], run.Scope.Calls());
        await Task.Delay(200);
        Assert.Empty(run.Errors);
    }

    // After a 401 error, the DevTunnels SDK asks for a token itself, and the CLI's failure is its own. After
    // a 403 or 500 error, it gives up, so the CLI's failure has to be said as well.
    [Theory]
    [InlineData(401)]
    [InlineData(500, 403)]
    public async Task AHostKeepsAskingUntilTheCliIssuesAToken(params int[] answers)
    {
        await using var run = await Run.StartAsync();
        var tries = 0;
        run.Relay.Answer = token => token == "new" ? 101 : answers[tries++ % answers.Length];
        Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "token");
        run.Relay.Drop();
        await Until(() => run.Scope.Calls().Count >= 6, "the host stopped asking");
        // Each reason is said once, however often it happens. The first failure isn't, since a new token usually helps.
        var said = run.Errors;
        Assert.Equal(answers.Length == 1 ? 1 : 3, said.Length);
        Assert.Single(said, e => e.StartsWith(Trying + "could not get a host token for tunnel host-one.local: simulated failure: token Request ID:"));
        if (answers.Length > 1) Assert.StartsWith(Trying + "Forbidden (403).", said[0]);
        Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "");
        await run.ConnectedAsync(2);
        Assert.DoesNotContain("none 401", run.Relay.Calls); // the DevTunnels SDK never lost the token it had
        await Until(() => run.Errors.Last() == Back, "the host didn't say it was back");
        Assert.Equal([.. said, Back], run.Errors);
    }

    // The CLI fails once. When the DevTunnels SDK asks after that, it issues a token, which the relay refuses,
    // or it takes too long.
    [Theory]
    [InlineData(false, "Forbidden (403).")]
    [InlineData(true, "no new token from the devtunnel CLI in 0 seconds", "Forbidden (403).")]
    public async Task AnOldFailureOfTheCliIsForgotten(bool slow, params string[] reasons)
    {
        await using var run = await Run.StartAsync();
        Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "token");
        var answers = new Queue<int>([500, 401, 403]);
        run.Relay.Answer = _ =>
        {
            if (answers.Count == 2)
            {
                Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "");
                if (slow) Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", "token");
                if (slow) RelayHost.TokenWait = TimeSpan.FromMilliseconds(100);
            }
            return answers.TryDequeue(out var answer) ? answer : 101;
        };
        run.Relay.Drop();
        await Until(() => run.Errors.LastOrDefault() == Back, "the host didn't say it was back");
        Assert.Equal(reasons.Length + 1, run.Errors.Length);
        Assert.All(reasons.Zip(run.Errors), e => Assert.StartsWith(Trying + e.First, e.Second));
    }

    // As when the CLI's sign-in has run out: the relay may still take the current token.
    [Fact]
    public async Task WithNoNewTokenTheCurrentOneIsTriedAgain()
    {
        await using var run = await Run.StartAsync();
        var failures = 1;
        run.Relay.Answer = _ => failures-- > 0 ? 500 : 101;
        Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "token");
        run.Relay.Drop();
        await run.ConnectedAsync(2);
        Assert.Equal([.. Started, "old 500", "old 101", "tcpip-forward", "PUT old"], run.Relay.Calls);
    }

    // A new token can take minutes, if the CLI has to be downloaded again. Meanwhile, the relay may take the
    // current one, or refuse it, or the service may not register the host. That one request is for all of them.
    [Theory]
    [InlineData(101, 200, "old 101", "tcpip-forward", "PUT old")]
    [InlineData(401, 200, "old 401", "old 101", "tcpip-forward", "PUT old")]
    [InlineData(101, 500, "old 101", "tcpip-forward", "PUT old 500", "PUT old 500", "PUT old")]
    public async Task ATokenThatTakesLongHoldsNothingUp(int answer, int registered, params string[] calls)
    {
        await using var run = await Run.StartAsync();
        RelayHost.TokenWait = TimeSpan.FromMilliseconds(100);
        var answers = new Queue<int>([500, 500, answer]);
        run.Relay.Answer = _ => answers.TryDequeue(out var next) ? next : 101;
        var refusals = registered == 200 ? 0 : 2;
        run.Relay.Register = () => refusals-- > 0 ? registered : 200;
        Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", "token");
        run.Relay.Drop();
        await HostStartupTests.AppearsAsync(run.Scope.LogPath + ".held");
        await run.ConnectedAsync(2);
        await Task.Delay(500);
        Assert.Single(run.Scope.Calls());
        Assert.Equal([.. Started, "old 500", "old 500", .. calls], run.Relay.Calls);
        Assert.Equal(answer == 401, run.Errors.Contains(Trying + "no new token from the devtunnel CLI in 0 seconds"));
        File.WriteAllText(run.Scope.LogPath + ".go", "");
    }

    [Fact]
    public async Task ACliThatNeverAnswersIsAskedAgain()
    {
        await using var run = await Run.StartAsync();
        RelayHost.AnswerLimit = TimeSpan.FromSeconds(1);
        run.Relay.Answer = token => token == "new" ? 101 : 401;
        Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", "token");
        run.Relay.Drop();
        await Until(() => run.Errors.Length > 0, "the host is still waiting for the CLI");
        Assert.Equal(Trying + "the devtunnel CLI didn't issue a token in 1 seconds", run.Errors[0]);
        Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", "");
        RelayHost.AnswerLimit = run.AnswerLimit; // a working CLI may need longer on a slow runner
        await run.ConnectedAsync(2);
    }

    // Two hosts that both took the tunnel back would do so for as long as both ran. In a handshake, the
    // DevTunnels SDK takes this for a lost connection, and after one, for a connection that's been made.
    // A host that has only just connected mustn't have registered yet, or clients would expect its key.
    [Theory]
    [InlineData("connected")]
    [InlineData("handshake", "old 3")]
    [InlineData("port", "old 101", "tcpip-forward")]
    [InlineData("just connected", "old 101", "tcpip-forward")]
    public async Task AHostThatAnotherOneDisplacedStaysIdle(string during, params string[] calls)
    {
        await using var run = await Run.StartAsync();
        Task DisplaceAsync() => run.Relay.Session!.CloseAsync(SshDisconnectReason.TooManyConnections, "another host connected");
        var answers = new Queue<int>(during == "handshake" ? [StandInRelay.Displaced] : []);
        run.Relay.Answer = _ => answers.TryDequeue(out var answer) ? answer : 101;
        if (during == "port") run.Relay.Forward = () => { _ = DisplaceAsync(); return Ignore(); };
        if (during == "just connected")
        {
            RelayHost.AFewSeconds = TimeSpan.FromMinutes(1);
            var forward = run.Relay.Forward;
            run.Relay.Forward = () => { _ = Task.Delay(50).ContinueWith(_ => DisplaceAsync()); return forward(); };
        }
        if (during == "connected") await DisplaceAsync();
        else run.Relay.Drop();
        await Until(() => run.Errors.Length > 0, "the host didn't say it was displaced");
        await Task.Delay(1000);
        Assert.Equal([.. Started, .. calls], run.Relay.Calls);
        Assert.Empty(run.Scope.Calls());
        Assert.Equal(["dtssh: another host took over tunnel host-one.local, so clients can't reach this one. " +
            "To use this one again, stop the other host, then restart this one."], run.Errors);
        Assert.False(run.Ended.IsCompleted, "the host stopped");
    }

    // Another host may have registered its own key meanwhile. If the service can't take this one's yet,
    // the connection stays, since it usually works all the same. With a 403 error, the CLI fails as well.
    [Theory]
    [InlineData(200)]
    [InlineData(500)]
    [InlineData(403)]
    [InlineData(0)]
    public async Task AHostThatIsBackRegistersAsItDidAtFirst(int answer)
    {
        await using var run = await Run.StartAsync();
        if (answer == 0)
        {
            // Not before the host has connected, which can take a slow runner longer.
            var forward = run.Relay.Forward;
            run.Relay.Forward = () => { RelayHost.AnswerLimit = TimeSpan.FromMilliseconds(300); return forward(); };
        }
        if (answer == 403) Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "token");
        run.Relay.Register = () => run.Errors.Length == 0 ? answer : 200;
        run.Relay.Drop();
        if (answer != 200)
        {
            await Until(() => run.Errors.Length > 0, "the host didn't say what's wrong");
            RelayHost.AnswerLimit = run.AnswerLimit;
            Assert.StartsWith(Trying + "the Dev Tunnels service didn't register this host: " + (answer == 0 ? "no answer in 0 seconds" : ""), run.Errors[0]);
        }
        await run.ConnectedAsync(2);
        if (answer == 500) Assert.Equal("PUT new", run.Relay.Calls.Last());
        if (answer == 403) Assert.Contains("simulated failure: token", run.Errors[1]);
        Assert.DoesNotContain(run.Errors, e => e.Any(char.IsControl)); // the service's answer has one
        Assert.Contains("hostPublicKeys", run.Relay.Registrations.First());
        Assert.All(run.Relay.Registrations, r => Assert.Equal(run.Relay.Registrations.First(), r));
        if (answer == 200) return;
        await Until(() => run.Errors.Last() == Back, "the host didn't say it was back");
    }

    // Or it could replace the registration of the host that displaced it. That one can come while this one
    // waits for the service's answer, for its next try after a failure, or for the CLI before that.
    [Theory]
    [InlineData("answer", 500, 500, 0)]
    [InlineData("next try", 500)]
    [InlineData("CLI", 500)]
    public async Task AHostStopsRegisteringOnceItIsDisplaced(string waiting, params int[] answers)
    {
        await using var run = await Run.StartAsync();
        if (waiting == "next try") RelayHost.FirstWait = TimeSpan.FromMinutes(1);
        if (waiting == "CLI") Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", "token");
        var left = new Queue<int>(answers);
        run.Relay.Register = () => left.TryDequeue(out var answer) ? answer : 200;
        run.Relay.Drop();
        await Until(() => run.Relay.Calls.Contains((answers.Length == 1 ? "PUT old " : "PUT new ") + answers[^1]), "the host didn't register");
        if (waiting == "next try") await Task.Delay(200); // until it has seen the answer
        if (waiting == "CLI") await HostStartupTests.AppearsAsync(run.Scope.LogPath + ".held");
        await run.Relay.Session!.CloseAsync(SshDisconnectReason.TooManyConnections, "another host connected");
        await Until(() => run.Errors.LastOrDefault()?.Contains("another host took over") == true, "the host is still waiting to register");
        await Task.Delay(500);
        Assert.DoesNotContain(Back, run.Errors);
        Assert.Equal([.. Started, "old 101", "tcpip-forward",
            .. answers.Select((a, i) => (i == 0 ? "PUT old " : "PUT new ") + a)], run.Relay.Calls);
    }

    // The DevTunnels SDK reports each of these as Connected, though no client can get in. The relay does
    // it until the host complains: it drops the host before it accepts the port, or shortly after, refuses
    // the port, or never answers.
    [Theory]
    [InlineData("before", "the connection ended at once (ConnectionLost)")]
    [InlineData("after", "the connection ended at once (ConnectionLost)")]
    [InlineData("refuses", "the relay didn't accept the SSH port")]
    [InlineData("ignores", "the relay didn't answer in 0 seconds")]
    public async Task AConnectionNoClientCanUseIsReplaced(string relay, string reason)
    {
        await using var run = await Run.StartAsync();
        var forward = run.Relay.Forward;
        bool Spoilt() => run.Errors.Length == 0;
        if (relay == "ignores") RelayHost.AnswerLimit = TimeSpan.FromMilliseconds(300);
        var aFewSeconds = RelayHost.AFewSeconds;
        if (relay == "after") RelayHost.AFewSeconds = TimeSpan.FromMinutes(1);
        run.Relay.Forward = () =>
        {
            if (!Spoilt())
            {
                RelayHost.AFewSeconds = aFewSeconds;
                return forward();
            }
            if (relay == "refuses") return Refuse();
            if (relay == "ignores") return Ignore();
            if (relay == "before") run.Relay.Drop();
            else _ = Task.Delay(50).ContinueWith(_ => run.Relay.Drop());
            return relay == "before" ? Ignore() : forward();
        };
        run.Relay.Drop();
        await run.FailsThenReconnectsAsync(reason);
    }

    // The DevTunnels SDK would wait for as long as the relay keeps the connection open.
    [Theory]
    [InlineData(StandInRelay.NoAnswer)]
    [InlineData(StandInRelay.NoHandshake)]
    public async Task ARelayThatGoesQuietIsTriedAgain(int silence)
    {
        await using var run = await Run.StartAsync();
        RelayHost.AnswerLimit = TimeSpan.FromMilliseconds(300);
        run.Relay.Answer = _ => run.Errors.Length == 0 ? silence : 101;
        run.Relay.Drop();
        await run.FailsThenReconnectsAsync("the relay didn't answer in 0 seconds");
    }

    // It would exit otherwise, and a service manager would start it again, to take the tunnel back.
    [Fact]
    public async Task AHostDisplacedAsItStartsStaysIdleToo()
    {
        using var scope = new TestScope();
        using var cli = scope.InProcess("host");
        using var relay = new StandInRelay { Answer = _ => StandInRelay.Displaced };
        await using var mgmt = relay.Service();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using var host = await Relay.HostAsync(mgmt, StandInRelay.Tunnel("old"), "host-one.local", 2222, Relay.Trace(), stop.Token);
        Assert.True(host.Displaced); // so it doesn't say that it's ready for clients
        var idle = host.StayConnectedAsync(stop.Token);
        await Task.Delay(500);
        Assert.False(idle.IsCompleted, "the host stopped");
        Assert.Equal(["PUT old", "old 3"], relay.Calls);
        Assert.Empty(scope.Calls());
    }

    // It's connected, and registered once already, but another host may have registered since.
    [Fact]
    public async Task AHostThatCantRegisterAgainAsItStartsSaysSo()
    {
        var answers = new Queue<int>([200, 500, 500, 500]);
        await using var run = await Run.StartAsync(relay: r => r.Register = () => answers.TryDequeue(out var answer) ? answer : 200);
        Assert.Equal(["PUT old", "old 101", "tcpip-forward", "PUT old 500", "PUT new 500", "PUT new 500", "PUT new"], run.Relay.Calls);
        await Until(() => run.Errors.Length > 1, "the host didn't say it was registered");
        Assert.Equal(2, run.Errors.Length);
        Assert.StartsWith("dtssh: clients may not be able to connect, still trying: the Dev Tunnels service didn't register this host: ", run.Errors[0]);
        Assert.Equal("dtssh: the Dev Tunnels service registered this host.", run.Errors[1]);
    }

    [Fact]
    public async Task AHostWhoseFirstConnectionEndsAtOnceReconnectsToo()
    {
        await using var run = await Run.StartAsync(relay: r =>
        {
            var (forward, aFewSeconds) = (r.Forward, RelayHost.AFewSeconds);
            RelayHost.AFewSeconds = TimeSpan.FromMinutes(1);
            r.Forward = () =>
            {
                var failures = 1;
                r.Answer = _ => failures-- > 0 ? 500 : 101;
                r.Forward = () => { RelayHost.AFewSeconds = aFewSeconds; return forward(); };
                _ = Task.Delay(50).ContinueWith(_ => r.Drop());
                return forward();
            };
        });
        Assert.Equal(["PUT old", "old 101", "tcpip-forward", "new 500", "new 101", "tcpip-forward", "PUT new"], run.Relay.Calls);
        await Until(() => run.Errors.Length > 1, "the host didn't say it was back");
        Assert.StartsWith(Trying, run.Errors[0]);
        Assert.Equal(Back, run.Errors[1]);
    }

    [Fact]
    public async Task AHostDoesNotStartWithoutItsPort()
    {
        using var relay = new StandInRelay { Forward = Refuse };
        await using var mgmt = relay.Service();
        var error = await Assert.ThrowsAsync<DtsshException>(() => Relay.HostAsync(
            mgmt, StandInRelay.Tunnel("old"), "host-one.local", 2222, Relay.Trace(), default).WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.Equal("the relay didn't accept the SSH port", error.Message);
        Assert.Equal("DELETE old", relay.Calls.Last());
    }

    [Fact]
    public async Task ALogThatCantBeWrittenDoesNotEndTheHost()
    {
        await using var run = await Run.StartAsync();
        var log = new FullDisk();
        Console.SetError(log);
        var failures = 2;
        run.Relay.Answer = _ => failures-- > 0 ? 500 : 101;
        run.Relay.Drop();
        await Until(() => log.Lines == 2, "the host didn't say what was wrong, and then that it was back");
        run.Relay.Drop();
        await run.ConnectedAsync(3);
    }

    private sealed class FullDisk : StringWriter
    {
        private volatile int lines;
        public int Lines => lines;
        public override void WriteLine(string? value)
        {
            lines++;
            throw new IOException("There is not enough space on the disk");
        }
    }

    // A client whose connection to the host breaks asks that host to carry on with its session, which
    // only the object that had it can do. Here, the DevTunnels SDK gives up, or the connection goes silent.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnOpenSshSessionCarriesOn(bool silent)
    {
        using var sshd = new TcpListener(IPAddress.Loopback, 0);
        sshd.Start();
        var port = ((IPEndPoint)sshd.LocalEndpoint).Port;
        // One connection, which echoes.
        var echo = Task.Run(async () =>
        {
            using var client = await sshd.AcceptTcpClientAsync();
            sshd.Stop();
            await client.GetStream().CopyToAsync(client.GetStream());
        });
        await using var run = await Run.StartAsync(port, silent ? PingSoon : null);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        async Task<SshStream> OpenAsync() => new(await run.Relay.Session!.OpenChannelAsync(new PortRelayConnectRequestMessage
        {
            ChannelType = "forwarded-tcpip", Host = "127.0.0.1", Port = (uint)port, IsE2EEncryptionRequested = true,
        }, initialRequest: null).WaitAsync(limit.Token));
        await using var ssh = new SecureStream(await OpenAsync(), new SshClientCredentials("tunnel"), enableReconnect: true);
        ssh.Authenticating += (_, e) => e.AuthenticationTask = Task.FromResult<ClaimsPrincipal?>(new ClaimsPrincipal());
        var lost = new TaskCompletionSource();
        ssh.Disconnected += (_, _) => lost.TrySetResult();
        await ssh.ConnectAsync(limit.Token).WaitAsync(limit.Token);
        await EchoesAsync("before");

        var refusals = silent ? 0 : 1;
        run.Relay.Answer = _ => refusals-- > 0 ? 403 : 101;
        if (silent) run.Relay.GoSilent();
        else run.Relay.Drop();
        await run.ConnectedAsync(2);
        await lost.Task.WaitAsync(limit.Token);
        await ssh.ReconnectAsync(await OpenAsync(), limit.Token).WaitAsync(limit.Token);
        await EchoesAsync("after");

        async Task EchoesAsync(string text)
        {
            await ssh.WriteAsync(Encoding.ASCII.GetBytes(text));
            var back = new byte[text.Length];
            await ssh.ReadExactlyAsync(back).AsTask().WaitAsync(limit.Token);
            Assert.Equal(text, Encoding.ASCII.GetString(back));
        }
    }

    // Until not even a small request leaves the host. A transfer also stops when the relay doesn't let it send
    // more, but a request needs no leave, so then one of the host's writes is stuck.
    private static async Task IsStuckAsync(SshSession session)
    {
        for (var clock = Stopwatch.StartNew(); clock.Elapsed < TimeSpan.FromSeconds(3); await Task.Delay(50))
        {
            var sending = session.RequestAsync(new SessionRequestMessage { RequestType = "keepalive@openssh.com" });
            await Task.WhenAny(sending, Task.Delay(500));
            if (!sending.IsCompleted && !session.IsClosed) return;
        }
        Assert.Fail("the host can still send");
    }

    private static void PingSoon(StandInRelay relay) =>
        (RelayHost.PingAfter, RelayHost.PongLimit) = (TimeSpan.FromMilliseconds(200), TimeSpan.FromSeconds(4));

    // A connection can go silent without ending, and nothing else tells the host. During large transfers, one of
    // the host's own writes is stuck then, too, which the DevTunnels SDK's keep-alive never gets past.
    [Theory]
    [InlineData(0)]
    [InlineData(32)] // each can have 1 MB on its way, which is more than the system's buffers hold
    public async Task ASilentConnectionIsReplaced(int transfers)
    {
        using var sshd = new TcpListener(IPAddress.Loopback, 0);
        sshd.Start();
        var port = ((IPEndPoint)sshd.LocalEndpoint).Port;
        _ = Task.Run(async () =>
        {
            while (true)
            {
                var client = await sshd.AcceptTcpClientAsync();
                _ = Task.Run(async () =>
                {
                    using (client)
                        for (var some = new byte[65536]; ;) await client.GetStream().WriteAsync(some); // until it's closed
                });
            }
        });
        await using var run = await Run.StartAsync(port, PingSoon);
        for (var i = 0; i < transfers; i++)
        {
            var transfer = await run.Relay.Session!.OpenChannelAsync(new PortRelayConnectRequestMessage
            {
                ChannelType = "forwarded-tcpip", Host = "127.0.0.1", Port = (uint)port, IsE2EEncryptionRequested = false,
            }, initialRequest: null).WaitAsync(TimeSpan.FromSeconds(20));
            _ = new SshStream(transfer).CopyToAsync(Stream.Null);
        }
        await Task.Delay(transfers == 0 ? 5000 : 500); // it stays for as long as the relay answers
        Assert.Equal(Started, run.Relay.Calls);
        var session = (SshSession)typeof(TunnelRelayConnection)
            .GetProperty("SshSession", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(run.Host)!;
        run.Relay.GoSilent(stuck: transfers > 0);
        if (transfers > 0) await IsStuckAsync(session);
        await run.ConnectedAsync(2);
        Assert.Equal([.. Started, "old 101", "tcpip-forward", "PUT old"], run.Relay.Calls);
        Assert.Empty(run.Errors);
    }

    // RelayHost opens the connection itself, so an update of the DevTunnels SDK could change its request
    // without changing this one.
    [Fact]
    public async Task AHostConnectsAsTheDevTunnelsSdkDoes()
    {
        using var relay = new StandInRelay();
        await using var mgmt = relay.Service();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using (var sdk = new TunnelRelayTunnelHost(mgmt, Relay.Trace()))
            await sdk.ConnectAsync(StandInRelay.Tunnel("old"), new TunnelConnectionOptions { EnableReconnect = false }, limit.Token);
        await using (await Relay.HostAsync(mgmt, StandInRelay.Tunnel("old"), "host-one.local", 2222, Relay.Trace(), limit.Token)) { }
        Assert.Equal(2, relay.Requests.Count);
        Assert.Contains("tunnel old", relay.Requests.First());
        Assert.Equal(relay.Requests.First(), relay.Requests.Last());
    }

    // A stop ends the host at once, whatever it's doing, and it takes back its endpoint.
    [Theory]
    [InlineData("connected")]
    [InlineData("silent")]
    [InlineData("waiting")]
    [InlineData("connecting")]
    [InlineData("token")]
    [InlineData("SDK's token")]
    public async Task AStopEndsAHostThatIs(string doing)
    {
        Process? call = null;
        try
        {
            await using var run = await Run.StartAsync();
            if (doing == "waiting") RelayHost.FirstWait = TimeSpan.FromMinutes(1);
            if (doing == "connecting") run.Relay.Forward = Ignore;
            if (doing.EndsWith("token")) Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", "token");
            var failures = doing == "connecting" ? 2 : int.MaxValue;
            run.Relay.Answer = _ => failures-- <= 0 ? 101 : doing == "SDK's token" ? 401 : 500;
            if (doing == "silent") run.Relay.GoSilent();
            else if (doing != "connected") run.Relay.Drop();
            if (doing == "waiting") await Until(() => run.Relay.Calls.Contains("old 500") &&
                run.Host.ConnectionStatus == ConnectionStatus.Disconnected, "the host didn't connect again");
            if (doing == "connecting") await Until(() => run.Relay.Calls.Count(c => c == "tcpip-forward") == 2, "the host didn't connect again");
            if (doing.EndsWith("token"))
                call = Process.GetProcessById(int.Parse(await HostStartupTests.TextOfAsync(run.Scope.LogPath + ".held")));
            run.Stop.Cancel();
            await run.Ended.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(call is null || call.HasExited, "the CLI is still running");
            Assert.StartsWith("DELETE ", run.Relay.Calls.Last());
            Assert.Equal(doing == "connecting" ? 1 : 0, run.Errors.Length); // the second failure, but not the stop
        }
        finally
        {
            if (call is { HasExited: false }) call.Kill();
            call?.Dispose();
        }
    }

    // The relay refuses a host's very first token, so the DevTunnels SDK asks for another one.
    [Fact]
    public async Task AHostThatStartsWaitsForANewTokenHoweverLongItTakes()
    {
        using var scope = new TestScope();
        using var cli = scope.InProcess("host");
        Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", "token");
        Environment.SetEnvironmentVariable("DTSSH_FAKE_TOKEN", "new");
        using var relay = new StandInRelay { Answer = token => token == "new" ? 101 : 401 };
        await using var mgmt = relay.Service();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var tokenWait = RelayHost.TokenWait;
        RelayHost.TokenWait = TimeSpan.FromMilliseconds(50);
        try
        {
            var starting = Relay.HostAsync(mgmt, StandInRelay.Tunnel("old"), "host-one.local", 2222, Relay.Trace(), stop.Token);
            await HostStartupTests.AppearsAsync(scope.LogPath + ".held");
            await Task.Delay(300);
            File.WriteAllText(scope.LogPath + ".go", "");
            await using var host = await starting;
            Assert.Equal(["PUT old", "old 401", "new 101", "tcpip-forward"], relay.Calls);
        }
        finally { RelayHost.TokenWait = tokenWait; }
    }

    [Fact]
    public async Task AStopWhileAHostStartsEndsTheCliToo()
    {
        using var scope = new TestScope();
        using var cli = scope.InProcess("host");
        Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", "token");
        using var relay = new StandInRelay { Answer = _ => 401 };
        await using var mgmt = relay.Service();
        using var stop = new CancellationTokenSource();
        var host = Relay.HostAsync(mgmt, StandInRelay.Tunnel("old"), "host-one.local", 2222, Relay.Trace(), stop.Token);
        using var call = Process.GetProcessById(int.Parse(await HostStartupTests.TextOfAsync(scope.LogPath + ".held")));
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => host.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.True(call.HasExited, "the CLI is still running");
        Assert.Equal(["PUT old", "old 401", "DELETE old"], relay.Calls);
    }

    [Fact]
    public async Task EachFailureDoublesTheWait()
    {
        await using var run = await Run.StartAsync();
        RelayHost.FirstWait = TimeSpan.FromMilliseconds(200);
        var clock = Stopwatch.StartNew();
        var tries = new ConcurrentQueue<double>();
        run.Relay.Answer = _ =>
        {
            tries.Enqueue(clock.Elapsed.TotalMilliseconds);
            return 500;
        };
        run.Relay.Drop();
        await Until(() => tries.Count > 3, "the host stopped trying");
        // Timers can fire a little early, and a token takes a while on top.
        var at = tries.ToArray();
        Assert.InRange(at[1] - at[0], 180, double.MaxValue);
        Assert.InRange(at[2] - at[1], 380, double.MaxValue);
        Assert.InRange(at[3] - at[2], 780, double.MaxValue);
        Assert.Equal(60, RelayHost.NextWait(TimeSpan.FromSeconds(32)).TotalSeconds);
        Assert.Equal(60, RelayHost.NextWait(TimeSpan.FromSeconds(60)).TotalSeconds);
    }

    private static async Task Until(Func<bool> done, string otherwise)
    {
        for (var clock = Stopwatch.StartNew(); !done(); await Task.Delay(20))
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20), otherwise);
    }

    // A connected host, run as `dtssh host` runs it once it's ready. Its CLI issues the token "new".
    private sealed class Run : IAsyncDisposable
    {
        private readonly TextWriter console = Console.Error;
        private readonly StringWriter errors = new();
        private readonly TextWriter log;
        private readonly TimeSpan firstWait = RelayHost.FirstWait, aFewSeconds = RelayHost.AFewSeconds, tokenWait = RelayHost.TokenWait,
            pingAfter = RelayHost.PingAfter, pongLimit = RelayHost.PongLimit;
        private readonly IDisposable cli;
        private readonly TunnelManagementClient service;

        private Run()
        {
            cli = Scope.InProcess("host");
            service = Relay.Service();
            Environment.SetEnvironmentVariable("DTSSH_FAKE_TOKEN", "new");
            RelayHost.FirstWait = TimeSpan.FromMilliseconds(20);
            RelayHost.AFewSeconds = TimeSpan.FromMilliseconds(100);
            Console.SetError(log = TextWriter.Synchronized(errors));
        }

        public static async Task<Run> StartAsync(int port = 2222, Action<StandInRelay>? relay = null)
        {
            var run = new Run();
            relay?.Invoke(run.Relay);
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            try
            {
                run.Host = await Connections.Relay.HostAsync(run.service, StandInRelay.Tunnel("old", port), "host-one.local",
                    port, Connections.Relay.Trace(), limit.Token);
                run.Ended = HostShutdown.WaitForShutdownAsync((_, stop) => run.Host.StayConnectedAndDisposeAsync(stop), run.Stop);
                await Until(() => run.Relay.Calls.Count > 3 && run.Ready, "the host didn't register again");
                return run;
            }
            catch { await run.DisposeAsync(); throw; }
        }

        public TimeSpan AnswerLimit { get; } = RelayHost.AnswerLimit;
        public TestScope Scope { get; } = new();
        public StandInRelay Relay { get; } = new();
        public RelayHost Host { get; private set; } = null!;
        public CancellationTokenSource Stop { get; } = new();
        public Task Ended { get; private set; } = Task.CompletedTask;
        public string[] Errors
        {
            get
            {
                lock (log) // which each of its methods takes
                    return errors.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            }
        }

        // Until the host's nth connection is ready for clients, which takes a registration of its own.
        public Task ConnectedAsync(int nth) =>
            Until(() => Relay.Calls.Count(c => c == "tcpip-forward") == nth && Ready, $"connection {nth} didn't come");
        private bool Ready => Relay.Calls.Last() is "PUT old" or "PUT new";

        // Whatever limit the failures needed, a slow runner can take longer over the connection after them. The
        // CLI can miss that limit too.
        public async Task FailsThenReconnectsAsync(string reason)
        {
            await Until(() => Errors.Length > 0, "the host didn't say what's wrong");
            RelayHost.AnswerLimit = AnswerLimit;
            await Until(() => Errors.Last() == Back, "the host didn't say it was back");
            Assert.Equal([Trying + reason, Back], Errors.Where(e => !e.StartsWith(Trying + "the devtunnel CLI didn't issue a token in")));
        }

        public async ValueTask DisposeAsync()
        {
            Stop.Cancel();
            try { await Ended.WaitAsync(TimeSpan.FromSeconds(20)); }
            finally
            {
                Console.SetError(console);
                (RelayHost.FirstWait, RelayHost.AFewSeconds, RelayHost.AnswerLimit, RelayHost.TokenWait) =
                    (firstWait, aFewSeconds, AnswerLimit, tokenWait);
                (RelayHost.PingAfter, RelayHost.PongLimit) = (pingAfter, pongLimit);
                await service.DisposeAsync();
                Relay.Dispose();
                cli.Dispose();
                Scope.Dispose();
                Stop.Dispose();
            }
        }
    }
}
