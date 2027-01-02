using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.DevTunnels.Connections;
using Microsoft.DevTunnels.Contracts;
using Microsoft.DevTunnels.Management;
using Microsoft.DevTunnels.Ssh;
using Microsoft.DevTunnels.Ssh.Messages;
using Microsoft.DevTunnels.Ssh.Tcp;
using WebSocketStream = Microsoft.DevTunnels.Connections.WebSocketStream;

namespace Dtssh.Tests;

// The Dev Tunnels service and its relay on loopback, as far as a host uses them: the endpoint it
// registers, then the WebSocket that carries its SSH session.
internal sealed class StandInRelay : IDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly ConcurrentBag<TcpClient> clients = [];
    private readonly string url;
    private volatile TcpClient? live;
    private volatile Line? line;
    private volatile SshServerSession? session;

    public StandInRelay()
    {
        listener.Start();
        url = $"127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/";
        _ = AcceptAsync();
    }

    // What hosts sent, in order: "PUT <token>" and "DELETE <token>" for the endpoint, "<token> <answer>"
    // for each try to connect, and the type of each SSH request.
    public ConcurrentQueue<string> Calls { get; } = new();

    // The body of each PUT, and the status it gets, or 0 for no answer.
    public ConcurrentQueue<string> Registrations { get; } = new();
    public Func<int> Register { get; set; } = () => 200;

    // What each host sent to open its WebSocket, without the key, which is random.
    public ConcurrentQueue<string> Requests { get; } = new();

    // The HTTP status for a host with this token: 101 connects it, and 0 breaks off partway through an
    // answer, as a failing network does. (.NET itself tries again if there was no answer at all.)
    // NoAnswer never gives one. NoHandshake connects the host, but then only names its SSH version, and
    // Displaced goes on to say that another host has connected.
    public Func<string, int> Answer { get; set; } = _ => 101;
    public const int NoAnswer = 1, NoHandshake = 2, Displaced = 3;

    // The answer once a connected host asks for its port to be forwarded.
    public Func<Task<SshMessage>> Forward { get; set; } =
        () => Task.FromResult<SshMessage>(new PortForwardSuccessMessage());

    // The latest host's.
    public SshServerSession? Session => session;

    public TunnelManagementClient Service() => new(new ProductInfoHeaderValue("test", "1"),
        () => Task.FromResult<AuthenticationHeaderValue?>(null), new Uri("http://" + url), null,
        ManagementApiVersions.Version20230927Preview);

    public static Tunnel Tunnel(string token, int port = 2222) => new()
    {
        TunnelId = "host-one", ClusterId = "local", Ports = [new TunnelPort { PortNumber = (ushort)port }],
        AccessTokens = new Dictionary<string, string> { [TunnelAccessScopes.Host] = token },
    };

    // Ends the latest host's connection as a lost network does, without a word.
    public void Drop()
    {
        live!.LingerState = new LingerOption(true, 0);
        live.Close();
    }

    // From now on, nothing that the latest host sends arrives, though its connection stays open. If it's stuck,
    // nothing takes it from the host either, so once the system's buffers are full, the host's writes wait.
    public void GoSilent(bool stuck = false) => (line!.Stuck, line.Silent) = (stuck, true);

    public void Dispose()
    {
        listener.Stop();
        foreach (var client in clients) client.Dispose();
    }

    private async Task AcceptAsync()
    {
        while (true)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(); }
            catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException) { return; }
            clients.Add(client);
            _ = Task.Run(async () =>
            {
                try { await ServeAsync(client); }
                catch (Exception e) when (e is IOException or ObjectDisposedException) { } // the host or Drop closed it
            });
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        var stream = new Line(client.Client);
        var lines = (await ReadToAsync("\r\n\r\n")).Split("\r\n");
        string? Header(string name) => lines.FirstOrDefault(
            l => l.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim();

        var token = Header("Authorization")?.Split(' ')[^1] ?? "none";
        if (Header("Sec-WebSocket-Key") is not { } key)
        {
            var method = lines[0].Split(' ')[0];
            if (method == "PUT") Registrations.Enqueue(await ReadChunksAsync());
            var answer = method == "PUT" ? Register() : 200;
            Calls.Enqueue($"{method} {token}{(answer == 200 ? "" : " " + answer)}");
            if (answer == 0) await stream.CopyToAsync(Stream.Null);
            else await ReplyAsync(answer + " An\u001bswer", method == "PUT"
                ? $$"""{"id":"relay","hostId":"test","connectionMode":"TunnelRelay","hostRelayUri":"ws://{{url}}relay"}""" : "true");
            return;
        }
        var status = Answer(token);
        Calls.Enqueue($"{token} {status}");
        Requests.Enqueue(string.Join('\n', lines.Where(l => !l.StartsWith("Sec-WebSocket-Key", StringComparison.OrdinalIgnoreCase))));
        if (status == 0)
        {
            await stream.WriteAsync("HTTP/1.1 "u8.ToArray());
            client.Close();
        }
        else if (status == NoAnswer) await stream.CopyToAsync(Stream.Null);
        else if (status is 101 or NoHandshake or Displaced) await ConnectAsync();
        else await ReplyAsync(status + " Refused", "");

        async Task<string> ReadToAsync(string end)
        {
            var text = "";
            for (var one = new byte[1]; !text.EndsWith(end, StringComparison.Ordinal); text += (char)one[0])
                await stream.ReadExactlyAsync(one);
            return text;
        }

        // .NET sends JSON in chunks, each after a line with its size in hex. An empty one is the last.
        async Task<string> ReadChunksAsync()
        {
            for (var body = ""; ;)
            {
                var chunk = new byte[Convert.ToInt32((await ReadToAsync("\r\n")).Trim(), 16)];
                await stream.ReadExactlyAsync(chunk);
                await ReadToAsync("\r\n");
                if (chunk.Length == 0) return body;
                body += Encoding.UTF8.GetString(chunk);
            }
        }

        async Task ReplyAsync(string answer, string body)
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {answer}\r\nContent-Type: application/json\r\n" +
                $"Content-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"));
            client.Client.Shutdown(SocketShutdown.Send);
            await stream.CopyToAsync(Stream.Null); // until the host closes
        }

        async Task ConnectAsync()
        {
            const string protocol = TunnelRelayConnection.HostWebSocketSubProtocolV2;
            var accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
                $"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {protocol}\r\n\r\n"));
            var socket = WebSocket.CreateFromStream(stream, isServer: true, protocol, Timeout.InfiniteTimeSpan);
            if (status != 101)
            {
                // SSH_MSG_DISCONNECT with SSH_DISCONNECT_TOO_MANY_CONNECTIONS, no text, and 6 bytes of padding
                byte[] disconnect = [0, 0, 0, 20, 6, 1, 0, 0, 0, 12, .. new byte[14]];
                await socket.SendAsync((byte[])[.. "SSH-2.0-relay\r\n"u8, .. status == Displaced ? disconnect : []],
                    WebSocketMessageType.Binary, endOfMessage: true, default);
                if (status == Displaced) client.Client.Shutdown(SocketShutdown.Send);
                await stream.CopyToAsync(Stream.Null);
                return;
            }
            var config = new SshSessionConfiguration();
            config.KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.None);
            var server = new SshServerSession(config, new TraceSource("relay"));
            server.Request += (_, e) =>
            {
                Calls.Enqueue(e.RequestType);
                e.ResponseTask = Forward();
            };
            (live, line, session) = (client, stream, server);
            await server.ConnectAsync(new WebSocketStream(socket, null));
        }
    }

    private sealed class Line(Socket socket) : NetworkStream(socket, ownsSocket: true)
    {
        public volatile bool Silent, Stuck;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            while (true)
            {
                var read = await base.ReadAsync(buffer, ct);
                if (!Silent || read == 0) return read;
                while (Stuck && Socket.Connected) await Task.Delay(20, ct);
            }
        }
    }
}
