using System.Net.Sockets;
using Microsoft.DevTunnels.Connections;
using Dtssh.Auth;
using Dtssh.Connections;
using Dtssh.Infra;

namespace Dtssh.Commands;

// OpenSSH ProxyCommand: bridges ssh's stdio to the host's sshd through the tunnel.
internal static class ProxyCommand
{
    private const string StaleTunnelHint =
        "If the host moved to a new tunnel, run `dtssh discover`; it moves this alias if the host key is " +
        "unchanged. If the key changed too, check it on the host (`dtssh host-key`), then run " +
        "`dtssh pair <new-tunnel-id> --host-key <fingerprint shown on the host> --alias <alias> --replace`. " +
        "`dtssh doctor` shows which saved tunnels still exist.";

    public static async Task<int> RunAsync(string[] args)
    {
        var f = Flags.Parse(args);
        var tunnelId = f.Arg(0);
        var port = f.Int("port", 2222);
        var direct = f.Str("direct", Environment.GetEnvironmentVariable("DTSSH_DIRECT") ?? "");

        if (!string.IsNullOrEmpty(direct))
        {
            Log.Debugf("proxy: direct bridge to {0}", direct);
            return await DirectBridgeAsync(direct).ConfigureAwait(false);
        }

        if (string.IsNullOrEmpty(tunnelId))
        {
            Console.Error.WriteLine("usage: dtssh proxy <tunnel-id> [--port N]");
            return 2;
        }

        using var stdin = Console.OpenStandardInput();
        using var stdout = Console.OpenStandardOutput();
        return await TunnelBridgeAsync(tunnelId, port, stdin, stdout).ConfigureAwait(false);
    }

    private static async Task<int> TunnelBridgeAsync(
        string tunnelId, int port, Stream stdin, Stream stdout)
    {
        using var parent = ParentExitMonitor.Start();
        Discovery.HostKey.RequirePairing(tunnelId, port);
        // A first download can take longer than setup may; only ssh exiting cancels it.
        try { await DevtunnelCli.EnsureBinaryAsync(parent.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (parent.Token.IsCancellationRequested) { return 0; }
        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using var setupCts = CancellationTokenSource.CreateLinkedTokenSource(
            parent.Token,
            timeoutCts.Token);
        var ct = setupCts.Token;

        try
        {
            var trace = Relay.Trace();
            var mgmt = Relay.ManagementClient();
            Microsoft.DevTunnels.Contracts.Tunnel tunnel;
            try
            {
                var token = await DevtunnelCli.IssueTokenAsync(tunnelId, "connect", ct).ConfigureAwait(false);
                tunnel = await Relay.FetchTunnelAsync(mgmt, tunnelId, token, "connect", ct).ConfigureAwait(false);
            }
            catch (DtsshException e)
            {
                throw new DtsshException(e.Message + "\n" + StaleTunnelHint);
            }

            await using var client = new TunnelRelayTunnelClient(mgmt, trace)
            {
                // The port is streamed straight into ssh's stdio.
                AcceptLocalConnectionsForForwardedPorts = false,
            };
            client.RefreshingTunnelAccessToken += (_, e) => Relay.OnRefreshToken(e, tunnelId);

            var options = new TunnelConnectionOptions { EnableReconnect = true, EnableRetry = true };
            Log.Debugf("proxy: connecting tunnel {0} port {1}", tunnelId, port);
            await client.ConnectAsync(tunnel, options, ct).ConfigureAwait(false);
            await client.WaitForForwardedPortAsync(port, ct).ConfigureAwait(false);

            // Null doesn't say why: the host may have stopped forwarding the port or failed to
            // reach its sshd, or the session may have closed.
            var stream = await client.ConnectToForwardedPortAsync(port, ct).ConfigureAwait(false)
                ?? throw new DtsshException(
                    $"could not connect to port {port} on tunnel {tunnelId}; check that the host is running, then retry");

            Log.Debugf("proxy: bridging stdio to forwarded port {0}", port);
            await using (stream)
            {
                await PumpAsync(stdin, stdout, stream, parent.Token).ConfigureAwait(false);
            }
            return 0;
        }
        catch (OperationCanceledException) when (parent.Token.IsCancellationRequested)
        {
            return 0;
        }
        catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
        {
            throw new DtsshException(
                $"timed out after 60 seconds connecting to tunnel {tunnelId} port {port}");
        }
    }

    private static async Task<int> DirectBridgeAsync(string hostPort)
    {
        var (host, port) = ParseHostPort(hostPort);
        using var tcp = new TcpClient();
        await ConnectWithRetryAsync(tcp, host, port, TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        using var net = tcp.GetStream();
        using var stdin = Console.OpenStandardInput();
        using var stdout = Console.OpenStandardOutput();
        await PumpAsync(stdin, stdout, net).ConfigureAwait(false);
        return 0;
    }

    // Once either direction ends, cancel the other and close the forwarded stream before the
    // relay client is disposed; otherwise the host can keep its forwarded socket open.
    private static async Task PumpAsync(
        Stream stdin,
        Stream stdout,
        Stream remote,
        CancellationToken cancellationToken = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var up = stdin.CopyToAsync(remote, cts.Token);
        var down = remote.CopyToAsync(stdout, cts.Token);
        var completed = await Task.WhenAny(up, down).ConfigureAwait(false);

        try
        {
            await completed.ConfigureAwait(false);
        }
        finally
        {
            await cts.CancelAsync().ConfigureAwait(false);
            await remote.DisposeAsync().ConfigureAwait(false);
            // Expected here: the cancelled pump, disposal ending a blocked read or write, and console
            // handles that ignore cancellation (disposing the relay client ends those).
            try
            {
                await Task.WhenAll(up, down)
                    .WaitAsync(TimeSpan.FromSeconds(2))
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
            catch (TimeoutException) { }
        }
    }

    private static async Task ConnectWithRetryAsync(TcpClient tcp, string host, int port, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        Exception? last = null;
        while (DateTime.UtcNow < deadline)
        {
            try { await tcp.ConnectAsync(host, port).ConfigureAwait(false); return; }
            catch (SocketException ex) { last = ex; await Task.Delay(200).ConfigureAwait(false); }
        }
        throw new DtsshException($"connect to {host}:{port}: {last?.Message}");
    }

    private static (string host, int port) ParseHostPort(string hostPort)
    {
        var i = hostPort.LastIndexOf(':');
        if (i < 0 || !int.TryParse(hostPort[(i + 1)..], out var port))
            throw new DtsshException($"invalid --direct address {hostPort} (want host:port)");
        return (hostPort[..i].Trim('[', ']'), port);
    }
}
