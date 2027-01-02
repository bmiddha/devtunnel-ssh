using System.Diagnostics;
using Dtssh.Auth;
using Dtssh.Infra;
using Microsoft.DevTunnels.Connections;
using Microsoft.DevTunnels.Contracts;
using Microsoft.DevTunnels.Management;
using Microsoft.DevTunnels.Ssh;
using Microsoft.DevTunnels.Ssh.Messages;
using Microsoft.DevTunnels.Ssh.Tcp;

namespace Dtssh.Connections;

// Hosts a tunnel, and connects to the relay again whenever that connection ends. The DevTunnels SDK
// can do so itself, but it can give up for good, as on a single server error or a token that expired,
// and nothing says when: its status is Disconnected between attempts too. ConnectAsync makes the same
// attempts, and throws when it gives up. Keep calling it on this one object, which holds what open
// SSH sessions need to carry on.
internal sealed class RelayHost : TunnelRelayTunnelHost
{
    private readonly Tunnel tunnel;
    private readonly string tunnelId;
    // Completes when the latest connection ends, with the reason.
    private Task<SshDisconnectReason> ended = Task.FromResult(SshDisconnectReason.None);
    // Another host has taken the tunnel over. This one then leaves it alone, or the two would keep
    // taking it from each other.
    private volatile bool displaced;
    public bool Displaced => displaced;
    // While connecting: cancels the try unless HeardFromRelay starts its time over.
    private volatile CancellationTokenSource? quiet;
    // Since the connection ended, and what the host has said about it.
    private readonly Stopwatch offline = new();
    private readonly HashSet<string> reported = [];
    // The latest request for a new token, and why it failed, if it did. It can outlast the try or the
    // registration that wanted it.
    private Task renewal = Task.CompletedTask;
    private volatile string? noToken;

    public RelayHost(ITunnelManagementClient mgmt, Tunnel tunnel, string tunnelId, TraceSource trace) : base(mgmt, trace)
    {
        (this.tunnel, this.tunnelId) = (tunnel, tunnelId);
        StreamFactory = new PingingStreamFactory(ConnectionId);
        RetryingTunnelConnection += (_, e) =>
        {
            e.Retry = !displaced && quiet is not { IsCancellationRequested: true };
            if (!e.Retry) return;
            HeardFromRelay();
            // A lost network, if it takes a while. After a 401 error, the DevTunnels SDK gets a new token first.
            if (offline.Elapsed > AFewSeconds && e.Exception is not UnauthorizedAccessException) Report(Reason(e.Exception));
        };
    }

    // The wait after a first failure. Tests change this and the five below.
    internal static TimeSpan FirstWait { get; set; } = TimeSpan.FromSeconds(1);

    // How long a connection has to last to count, and an outage to be worth a word.
    internal static TimeSpan AFewSeconds { get; set; } = TimeSpan.FromSeconds(5);

    // How long the relay may take to answer, or the CLI to issue a token, so that neither can keep a
    // host offline for good. It has to be longer than the DevTunnels SDK's waits between attempts,
    // which are at most 12.8 seconds. (See `TunnelRelayConnection.RetryMaxDelayMs` in the DevTunnels SDK.)
    internal static TimeSpan AnswerLimit { get; set; } = TimeSpan.FromSeconds(45);

    // How long to wait for a new token before trying the current one again. It has to be longer than
    // AnswerLimit, so that a CLI that never answers is stopped first.
    internal static TimeSpan TokenWait { get; set; } = TimeSpan.FromSeconds(60);

    // How long the relay may be silent before .NET pings it, and how long it may then take to answer. Together,
    // they have to stay well below the 2 minutes that ssh waits before it ends an open session.
    internal static TimeSpan PingAfter { get; set; } = TimeSpan.FromSeconds(30);
    internal static TimeSpan PongLimit { get; set; } = TimeSpan.FromSeconds(45);

    internal static TimeSpan NextWait(TimeSpan wait) => TimeSpan.FromSeconds(Math.Min(wait.TotalSeconds * 2, 60));

    protected override void SubscribeSessionEvents(SshClientSession session)
    {
        base.SubscribeSessionEvents(session);
        HeardFromRelay();
        var closed = new TaskCompletionSource<SshDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        session.Closed += (_, e) =>
        {
            if (e.Reason == SshDisconnectReason.TooManyConnections) displaced = true;
            closed.TrySetResult(e.Reason);
        };
        ended = closed.Task;
    }

    // An attempt failed, or the relay took the host.
    private void HeardFromRelay() => quiet?.CancelAfter(AnswerLimit);

    // Retries a lost network until ct, and throws once the DevTunnels SDK gives up, or if the relay
    // goes quiet or doesn't accept the port. The connection may have ended again by the time it returns,
    // or never been made if another host displaced this one: StayConnectedAsync handles both.
    public async Task ConnectAsync(CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(AnswerLimit);
        var connect = ConnectAsync(tunnel, new TunnelConnectionOptions { EnableReconnect = false }, limit.Token);
        quiet = limit;
        try { await connect.WaitAsync(limit.Token).ConfigureAwait(false); }
        catch when (limit.IsCancellationRequested)
        {
            // While the relay accepts the port, the DevTunnels SDK ignores the token. Ending the session ends that
            // wait. Then let the DevTunnels SDK finish: two tries at once would get in each other's way, and on a
            // stop, it may still be registering this host, which disposing it has to undo. Closing a WebSocket can
            // take it 30 seconds.
            await CloseSessionAsync().ConfigureAwait(false);
            await connect.WaitAsync(TimeSpan.FromSeconds(60), ct).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            if (ct.IsCancellationRequested)
                await connect.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            ct.ThrowIfCancellationRequested();
            if (displaced) return;
            throw new DtsshException($"the relay didn't answer in {AnswerLimit.TotalSeconds:0} seconds");
        }
        catch when (displaced) { return; }
        finally { quiet = null; }

        // If the relay refuses the port, the DevTunnels SDK doesn't say so, and no client can get in.
        // (With the relay's older protocol, each client's session asks for the port instead.)
        var accepted = ConnectionProtocol != WebSocketSubProtocolV2 ||
            SshSession?.GetService<PortForwardingService>() is { LocalForwardedPorts.Count: > 0 };
        if (accepted || ended.IsCompleted) return;
        await CloseSessionAsync().ConfigureAwait(false);
        throw new DtsshException("the relay didn't accept the SSH port");
    }

    // Runs until ct, starting with the connection that ConnectAsync has made.
    public async Task StayConnectedAsync(CancellationToken ct)
    {
        var wait = FirstWait;
        for (var failure = await SettleAsync(ct).ConfigureAwait(false); !displaced; failure = await TryAsync(ct).ConfigureAwait(false))
        {
            if (failure is null)
            {
                await ServeAsync(ct).ConfigureAwait(false);
                wait = FirstWait;
                continue;
            }
            offline.Start();
            if (wait > FirstWait) Report(failure); // after the first, a new token usually helps
            await Task.Delay(wait, ct).ConfigureAwait(false);
            await RenewTokenAsync(ct).ConfigureAwait(false);
            wait = NextWait(wait);
        }
        Log.Info($"another host took over tunnel {tunnelId}, so clients can't reach this one. " +
            "To use this one again, stop the other host, then restart this one.");
        await Task.Delay(Timeout.Infinite, ct).ConfigureAwait(false);
    }

    // The DevTunnels SDK has cancelled DisposeToken by now, which ends a request for a token, and the CLI.
    protected override async Task DisposeConnectionAsync()
    {
        await renewal.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await base.DisposeConnectionAsync().ConfigureAwait(false);
    }

    // Returns why this host isn't connected, or null if it is, or if another one has displaced it.
    private async Task<string?> TryAsync(CancellationToken ct)
    {
        if (displaced) return null;
        try
        {
            await ConnectAsync(ct).ConfigureAwait(false);
            return await SettleAsync(ct).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            ct.ThrowIfCancellationRequested();
            return Reason(e);
        }
    }

    // A connection has to last a few seconds, since the relay can drop a host that it has just taken. If it
    // was lost as it was made, the DevTunnels SDK says Connected, and never finds out.
    private async Task<string?> SettleAsync(CancellationToken ct)
    {
        await Task.WhenAny(ended, Task.Delay(AFewSeconds, ct)).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        return ended.IsCompleted ? $"the connection ended at once ({await ended.ConfigureAwait(false)})" : null;
    }

    // Registers this host, then waits for its connection to end. Once it has, this host may have been
    // displaced, and mustn't register anymore.
    private async Task ServeAsync(CancellationToken ct)
    {
        using (var over = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            var registering = RegisterAsync(over.Token);
            if (await Task.WhenAny(registering, ended).ConfigureAwait(false) == ended) over.Cancel();
            await registering.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            ct.ThrowIfCancellationRequested();
        }
        if (!ended.IsCompleted)
        {
            if (reported.Count > 0) Log.Info(offline.IsRunning ? "reconnected to the relay." : "the Dev Tunnels service registered this host.");
            offline.Reset();
            reported.Clear();
        }
        await ended.WaitAsync(ct).ConfigureAwait(false);
        offline.Restart();
        noToken = null;
    }

    // The DevTunnels SDK registers a host with the service only once, just before it first connects. Another
    // host may register after that, and clients would then expect that one's key. So this does it again, until
    // it works. It's only for a connection that has lasted: if two hosts connect at the same time, one of
    // them is displaced, and the one that stays registers last.
    private async Task RegisterAsync(CancellationToken ct)
    {
        var endpoint = new TunnelRelayTunnelEndpoint
        {
            HostId = ConnectionId,
            Id = ConnectionId + "-relay",
            HostPublicKeys = [HostPrivateKey.GetPublicKeyBytes(HostPrivateKey.KeyAlgorithmName).ToBase64()],
        };
        for (var wait = FirstWait; ; wait = NextWait(wait))
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(AnswerLimit);
            try
            {
                await ManagementClient!.UpdateTunnelEndpointAsync(tunnel, endpoint, options: null, limit.Token).ConfigureAwait(false);
                return;
            }
            catch (Exception e)
            {
                ct.ThrowIfCancellationRequested();
                var problem = limit.IsCancellationRequested ? $"no answer in {AnswerLimit.TotalSeconds:0} seconds" : Reason(e);
                if (wait > FirstWait) Report("the Dev Tunnels service didn't register this host: " + problem);
            }
            await Task.Delay(wait, ct).ConfigureAwait(false);
            await RenewTokenAsync(ct).ConfigureAwait(false);
        }
    }

    private static string Reason(Exception e) =>
        DevtunnelCli.OneLine((e.InnerException is DtsshException or HttpRequestException ? e.InnerException : e).Message);

    // Says each reason once per outage, and with it, why there's no new token. The same one can come with
    // a new request ID each time. A host that has only just started is connected, and the DevTunnels SDK has
    // registered it, so clients can usually connect, unless another host registered in between.
    private void Report(string reason)
    {
        var problem = offline.IsRunning ? "couldn't reconnect to the relay" : "clients may not be able to connect";
        foreach (var why in new[] { reason, noToken })
            if (why is not null && reported.Add(why.Split("Request ID:")[0])) Log.Info($"{problem}, still trying: {why}");
    }

    // The current token may still do, as after a server error, if the CLI can't issue a new one, or takes
    // long. That can be minutes, if it has to be downloaded again.
    private async Task RenewTokenAsync(CancellationToken ct)
    {
        await Task.WhenAny(NewTokenAsync(), Task.Delay(TokenWait, ct)).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
    }

    // The DevTunnels SDK asks for a token too, if the relay refuses the current one at its first attempt.
    // A host that's only starting has no next try, so it waits for the token for as long as that takes.
    protected override async Task<bool> OnRefreshingTunnelAccessTokenAsync(CancellationToken cancellation)
    {
        quiet?.CancelAfter(Timeout.InfiniteTimeSpan); // this has limits of its own
        try { await (offline.IsRunning ? RenewTokenAsync(cancellation) : NewTokenAsync().WaitAsync(cancellation)).ConfigureAwait(false); }
        finally { HeardFromRelay(); }
        return renewal.IsCompleted && noToken is null ? true
            : throw new DtsshException(noToken ?? $"no new token from the devtunnel CLI in {TokenWait.TotalSeconds:0} seconds");
    }

    // One request at a time.
    private Task NewTokenAsync() => renewal.IsCompleted ? renewal = RequestTokenAsync(DisposeToken) : renewal;

    private async Task RequestTokenAsync(CancellationToken ct)
    {
        Log.Debugf("relay: getting a new token for tunnel {0}", tunnelId);
        noToken = null;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            await DevtunnelCli.EnsureBinaryAsync(ct).ConfigureAwait(false);
            limit.CancelAfter(AnswerLimit);
            accessToken = await DevtunnelCli.IssueTokenAsync(tunnelId, TunnelAccessScope, limit.Token).ConfigureAwait(false);
            // For its calls to the service, such as the one that takes back the endpoint on a stop.
            tunnel.AccessTokens = new Dictionary<string, string> { [TunnelAccessScope] = accessToken };
        }
        catch (Exception e)
        {
            ct.ThrowIfCancellationRequested();
            noToken = limit.IsCancellationRequested
                ? $"the devtunnel CLI didn't issue a token in {AnswerLimit.TotalSeconds:0} seconds" : Reason(e);
        }
    }

    // Connects to the relay as the DevTunnels SDK does, but ends a connection that goes silent, as when a laptop
    // wakes up or a router restarts. The host would only find out once the system gives up on the connection,
    // and on Linux, that can take 16 minutes. (The SDK has a keep-alive too, but it only goes on once its
    // request has been sent, so it misses a network that's lost during large transfers.)
    private sealed class PingingStreamFactory(string hostId) : ITunnelRelayStreamFactory
    {
        public async Task<(Stream Stream, string SubProtocol)> CreateRelayStreamAsync(
            Uri relayUri, string? accessToken, string[] subprotocols, TraceSource trace, CancellationToken cancellation)
        {
            var stream = await WebSocketStream.ConnectToWebSocketAsync(relayUri, options =>
            {
                foreach (var subprotocol in subprotocols) options.AddSubProtocol(subprotocol);
                options.SetRequestHeader("Authorization", "tunnel " + accessToken);
                options.SetRequestHeader(HostIdHeaderName, hostId);
                (options.KeepAliveInterval, options.KeepAliveTimeout) = (PingAfter, PongLimit);
            }, trace, cancellation).ConfigureAwait(false);
            return (stream, stream.SubProtocol);
        }
    }
}
