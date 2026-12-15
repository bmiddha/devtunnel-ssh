using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Dtssh.Auth;

namespace Dtssh.Ssh;

// The SDK forwards tunnel connections to "localhost" (::1, then 127.0.0.1), so whatever
// answers there gets clients' SSH sessions.
internal static class SshdProbe
{
    // Throws if another process already listens on the loopback port, on either address.
    public static void EnsurePortFree(int port, string? pidFile = null)
    {
        foreach (var address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
        {
            var reason = BindError(address, port);
            if (reason is null) continue;
            var endpoint = new IPEndPoint(address, port);
            var hint = LeftoverPid(pidFile) is { } pid
                ? $" (a dedicated sshd from an earlier `dtssh host` may still be running as pid {pid})"
                : "";
            throw new DtsshException(reason == SocketError.AddressAlreadyInUse
                ? $"{endpoint} is already in use{hint}; stop whatever is listening there or pick another --port"
                : $"can't listen on {endpoint} ({reason}); pick another --port");
        }
    }

    // Allows a just-stopped sshd `grace` to release the port.
    public static async Task WaitPortFreeAsync(
        int port, string? pidFile, TimeSpan grace, CancellationToken ct = default)
    {
        var clock = Stopwatch.StartNew();
        while (true)
        {
            try { EnsurePortFree(port, pidFile); return; }
            catch (DtsshException) when (clock.Elapsed < grace) { }
            await Task.Delay(Min(PollInterval, grace - clock.Elapsed), ct).ConfigureAwait(false);
        }
    }

    // Why the address can't be bound, or null if it can (or doesn't exist on this machine).
    private static SocketError? BindError(IPAddress address, int port)
    {
        var v6 = address.AddressFamily == AddressFamily.InterNetworkV6;
        if (v6 && !Socket.OSSupportsIPv6) return null;
        try
        {
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(address, port));
            socket.Listen(1);
            return null;
        }
        catch (SocketException e) when (v6 && e.SocketErrorCode is not (SocketError.AddressAlreadyInUse or SocketError.AccessDenied))
        {
            // No IPv6 loopback here: sshd can't listen on it either, and the SDK falls back to IPv4.
            return null;
        }
        catch (SocketException e)
        {
            return e.SocketErrorCode;
        }
    }

    private static string? LeftoverPid(string? pidFile)
    {
        try
        {
            if (pidFile is null || !File.Exists(pidFile)) return null;
            var text = File.ReadAllText(pidFile).Trim();
            return int.TryParse(text, out var pid) && pid > 0 ? pid.ToString() : null;
        }
        catch { return null; }
    }

    // Null when ready, otherwise why not. Ready means our sshd itself listens on every
    // loopback address the relay may use (no other process can then hold that address and
    // port) and answers with an SSH banner. `child` exits when sshd does; `listenerPid` is sshd.
    public static Task<string?> WaitReadyAsync(
        Process child, int port, TimeSpan timeout, CancellationToken ct = default) =>
        WaitReadyAsync(child, child.Id, port, timeout, ct);

    public static async Task<string?> WaitReadyAsync(
        Process child, int listenerPid, int port, TimeSpan timeout, CancellationToken ct = default)
    {
        var clock = Stopwatch.StartNew();
        var addresses = LoopbackAddresses();
        while (true)
        {
            if (child.HasExited) return $"it exited with code {child.ExitCode}";
            var attempt = Min(ProbeTimeout, timeout - clock.Elapsed);
            var why = await NotListeningAsync(listenerPid, port, addresses, ct).ConfigureAwait(false)
                ?? await ProbeAsync(IPAddress.Loopback, port, attempt, ct).ConfigureAwait(false);
            if (why is null)
                return child.HasExited ? $"it exited with code {child.ExitCode}" : null;
            if (clock.Elapsed >= timeout) return why;
            await Task.Delay(Min(PollInterval, timeout - clock.Elapsed), ct).ConfigureAwait(false);
        }
    }

    // 127.0.0.1, and ::1 where this machine has it.
    internal static IReadOnlyList<IPAddress> LoopbackAddresses()
    {
        var result = new List<IPAddress> { IPAddress.Loopback };
        if (!Socket.OSSupportsIPv6) return result;
        try
        {
            using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
            result.Add(IPAddress.IPv6Loopback);
        }
        catch (SocketException) { }
        return result;
    }

    private static async Task<string?> NotListeningAsync(
        int pid, int port, IReadOnlyList<IPAddress> addresses, CancellationToken ct)
    {
        var held = await Listeners.OfAsync(pid, ct).ConfigureAwait(false);
        if (held is null) return $"can't tell which process listens on port {port}";
        foreach (var address in addresses)
        {
            var endpoint = new IPEndPoint(address, port);
            if (!held.Contains(endpoint)) return $"it isn't listening on {endpoint}";
        }
        return null;
    }

    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(150);
    private const int MaxPreamble = 1024;

    private static TimeSpan Min(TimeSpan a, TimeSpan b) =>
        b <= TimeSpan.Zero ? TimeSpan.Zero : a < b ? a : b;

    // Null for an SSH-2 server (RFC 4253 §4.2), otherwise why not.
    internal static async Task<string?> ProbeAsync(
        IPAddress address, int port, TimeSpan timeout, CancellationToken ct = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout > TimeSpan.Zero ? timeout : TimeSpan.FromMilliseconds(1));
        try
        {
            using var tcp = new TcpClient(address.AddressFamily);
            await tcp.ConnectAsync(address, port, cts.Token).ConfigureAwait(false);
            var stream = tcp.GetStream();
            var buffer = new byte[256];
            var line = new StringBuilder();
            var total = 0;
            while (total < MaxPreamble)
            {
                var n = await stream.ReadAsync(buffer, cts.Token).ConfigureAwait(false);
                if (n == 0) return "the connection closed without an SSH banner";
                for (var i = 0; i < n && total < MaxPreamble; i++, total++)
                {
                    if (buffer[i] != (byte)'\n') { line.Append((char)buffer[i]); continue; }
                    var text = line.ToString().TrimEnd('\r');
                    line.Clear();
                    if (!text.StartsWith("SSH-", StringComparison.Ordinal)) continue;
                    return text.StartsWith("SSH-2.0-", StringComparison.Ordinal) ||
                           text.StartsWith("SSH-1.99-", StringComparison.Ordinal)
                        ? null
                        : "the server there doesn't speak SSH-2";
                }
            }
            return "no SSH banner in the first bytes";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return "no SSH banner in time";
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
        {
            return "nothing is listening";
        }
        catch (Exception e) when (e is SocketException or IOException)
        {
            return e.Message;
        }
    }
}
