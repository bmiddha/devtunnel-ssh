using System.Net;
using System.Net.Sockets;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Dtssh.Commands;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;

namespace FakeDevtunnel;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows() && args is ["--signal-test", var binary, "2" or "15", .. var server] && server.Length is 0 or 2)
            return SignalTestAsync(binary, int.Parse(args[2]), server).GetAwaiter().GetResult();
        // Stands in for `sshd -t -f <config>` too: DTSSH_FAKE_SSHD=new accepts any config, old
        // rejects PerSourcePenaltyExemptList as sshd before OpenSSH 9.8 does, broken rejects all.
        var sshd = Environment.GetEnvironmentVariable("DTSSH_FAKE_SSHD");
        if (sshd == "listen" && args is ["-D", "-e", "-f", var settings])
        {
            Hold("sshd");
            return Listen(settings);
        }
        if (!string.IsNullOrEmpty(sshd) && args is ["-t", "-f", var config])
        {
            var text = File.ReadAllText(config);
            if (sshd == "broken") return Fail($"{config}: line 1: Bad configuration option: Nonsense");
            if (sshd == "old" && text.Contains("PerSourcePenaltyExemptList"))
                return Fail($"{config}: line 23: Bad configuration option: PerSourcePenaltyExemptList\n" +
                    $"{config}: terminating, 1 bad configuration options");
            Hold("config-test");
            return 0;
        }
        // And for the host's ssh-keygen: -t writes a key pair, private key first, and -y prints the
        // public key.
        if (sshd == "listen" && args is ["-t", "ed25519", .., "-f", var key])
        {
            File.WriteAllText(key, "fake private key\n");
            Hold("keygen");
            File.WriteAllText(key + ".pub", PublicKey + "\n");
            return 0;
        }
        if (sshd == "listen" && args is ["-y", ..])
        {
            Console.WriteLine(PublicKey);
            return 0;
        }

        if (!OperatingSystem.IsWindows() && args is ["--tree-test", var marker, var mode])
        {
            var group = setsid();
            if (group <= 1 || group != Environment.ProcessId) return Fail("could not isolate test group");
            File.WriteAllText(marker, group.ToString());
            const string respawn = """
                /bin/sleep 60 & worker=$!
                echo ready > "$0.ready"
                wait "$worker"
                echo restarting > "$0.escaped"
                /bin/sleep 60 & wait
                """;
            // Each wrapper exits on EOF from the root, orphaning its worker if still running.
            const string orphan = """
                mkfifo "$0.pipe" || exit 1
                for n in 1 2 3 4; do
                    (
                        /bin/sleep 60 &
                        echo ready >> "$0.ready"
                        read line
                        echo orphaned > "$0.escaped"
                    ) < "$0.pipe" &
                done
                exec 3>"$0.pipe"
                wait
                """;
            // Raw string literals keep the source file's line endings; CRLF from a Windows checkout or archive breaks /bin/sh.
            var script = (mode == "respawn" ? respawn : orphan).ReplaceLineEndings("\n");
            return execv("/bin/sh", ["sh", "-c", script, marker, null]);
        }

        // The two processes LeaveBehind starts. The first exits, so nothing leads from the call to the
        // second, which has the call's output open until <log>.end appears, or for a minute.
        if (args is ["--leave-behind", var callLog])
        {
            using var left = Process.Start(Environment.ProcessPath!, ["--left-behind", callLog]);
            while (!left.HasExited && !File.Exists($"{callLog}.left-{left.Id}")) Thread.Sleep(10);
            return 0;
        }
        if (args is ["--left-behind", var leftLog])
        {
            using var running = File.Create($"{leftLog}.left-{Environment.ProcessId}", 1, FileOptions.DeleteOnClose);
            for (var i = 0; i < 1200 && !File.Exists(leftLog + ".end"); i++) Thread.Sleep(50);
            // On Windows, stdout ends here, well before stderr, so dtssh has to wait for both. Elsewhere
            // .NET's runtime keeps a copy of each open for as long as the process runs.
            WriteAndClose(OperatingSystem.IsWindows() ? GetStdHandle(-11) : 1, "last words\n");
            Thread.Sleep(300);
            WriteAndClose(OperatingSystem.IsWindows() ? GetStdHandle(-12) : 2, "last error\n");
            return 0;
        }

        var path = Environment.GetEnvironmentVariable("DTSSH_FAKE_STATE");
        var log = Environment.GetEnvironmentVariable("DTSSH_FAKE_LOG");
        if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(log) || args.Length == 0)
            return Fail("fake service is not configured");
        AppendLog(log, JsonSerializer.Serialize(args, FakeJson.Default.StringArray) + "\n");
        LeaveBehind(args[0], log);
        // Lets tests make chosen operations fail, as when signed out or offline. The service gives each of
        // its errors an ID of its own.
        if ((Environment.GetEnvironmentVariable("DTSSH_FAKE_FAIL") ?? "").Split(',').Contains(args[0]))
            return Fail("simulated failure: " + args[0] + (args[0] == "token" ? $"\nRequest ID: {Guid.NewGuid()}" : ""));
        var state = SimulationState.Load(path);
        var id = args.Length > 1 ? args[1] : "";
        var tunnel = state.Tunnels.FirstOrDefault(t => t.TunnelId == id);
        switch (args[0])
        {
            case "delete":
                if (args is not ["delete", _, "-f"]) return Fail("confirmation required");
                if (tunnel is null) return Fail("test resource not found");
                state.Tunnels.Remove(tunnel);
                state.Save(path);
                return 0;
            case "create":
                tunnel = new SimulatedTunnel
                {
                    TunnelId = $"test-{state.NextId++}.usw2",
                    Description = Option(args, "--description"),
                    Labels = args.Select((a, i) => (a, i)).Where(x => x.a == "--labels")
                        .Select(x => args[x.i + 1]).ToArray(),
                };
                state.Tunnels.Add(tunnel);
                state.Save(path);
                break;
            case "show":
                if (tunnel is null) return Fail("test resource not found");
                break;
            case "update":
                if (tunnel is null) return Fail("test resource not found");
                tunnel.Description = Option(args, "--description");
                state.Save(path);
                break;
            case "list":
                if (state.ListReply is not null)
                {
                    Console.WriteLine(state.ListReply);
                    return 0;
                }
                var label = Option(args, "--labels");
                Console.WriteLine(JsonSerializer.Serialize(
                    new TunnelList { Tunnels = state.Tunnels.Where(t => t.Labels.Contains(label)).ToArray() },
                    FakeJson.Default.TunnelList));
                return 0;
            case "port":
                return 0;
            // Refused unless a test asks for it, since a host with a token goes on to the real service.
            case "token" when Environment.GetEnvironmentVariable("DTSSH_FAKE_TOKEN") is { Length: > 0 } token:
                Hold("token");
                Console.WriteLine($$"""{"tunnelId":"{{id}}","token":"{{token}}"}""");
                return 0;
            default:
                Hold(args[0]);
                return Fail("fake service refuses this operation: " + args[0]);
        }
        // The service has done its part; the caller hasn't heard yet.
        Hold(args[0]);
        // One write that fills a reader's buffer and has no final newline, neither of which dtssh may
        // take as a sign of more to come.
        using (var output = Console.OpenStandardOutput())
            output.Write(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(
                new TunnelEnvelope { Tunnel = tunnel }, FakeJson.Default.TunnelEnvelope).PadRight(4096)));
        return 0;
    }

    private static readonly string PublicKey = "ssh-ed25519 " + Convert.ToBase64String(
        [0, 0, 0, 11, .. "ssh-ed25519"u8, 0, 0, 0, 32, .. new byte[32]]);

    // DTSSH_FAKE_HOLD names a call that writes its process ID to <log>.held, then waits for <log>.go,
    // so a test can stop dtssh in the middle of it.
    private static void Hold(string call)
    {
        if (Environment.GetEnvironmentVariable("DTSSH_FAKE_HOLD") != call) return;
        var log = Environment.GetEnvironmentVariable("DTSSH_FAKE_LOG");
        File.WriteAllText(log + ".pid", Environment.ProcessId.ToString());
        File.Move(log + ".pid", log + ".held", overwrite: true);
        for (var i = 0; i < 1200 && !File.Exists(log + ".go"); i++) Thread.Sleep(50);
    }

    // DTSSH_FAKE_LEAVE names the calls that leave a process behind with their output open, as a
    // script that starts a daemon does. Each such process has a file, <log>.left-*, while it runs.
    private static void LeaveBehind(string call, string log)
    {
        if (!(Environment.GetEnvironmentVariable("DTSSH_FAKE_LEAVE") ?? "").Split(',').Contains(call)) return;
        using var parent = Process.Start(Environment.ProcessPath!, ["--leave-behind", log]);
        parent.WaitForExit();
    }

    // Not through Console, which can't close them.
    private static void WriteAndClose(nint handle, string text)
    {
        try
        {
            using var stream = new FileStream(new SafeFileHandle(handle, ownsHandle: true), FileAccess.Write, bufferSize: 0);
            stream.Write(Encoding.UTF8.GetBytes(text));
        }
        catch (IOException) { } // dtssh may have stopped reading
    }

    [DllImport("kernel32.dll")]
    private static extern nint GetStdHandle(int handle);

    [DllImport("libc")]
    private static extern int setsid();

    [DllImport("libc")]
    private static extern int execv(string path, string?[] argv);

    [DllImport("libc")]
    private static extern int kill(int pid, int signal);

    // With [sshd, config], runs that real sshd and signals once stdin says "go", so the
    // test can open a session first.
    private static async Task<int> SignalTestAsync(string binary, int signal, string[] sshd)
    {
        var group = setsid();
        if (group <= 1 || group != Environment.ProcessId) return Fail("could not isolate test group");
        string[] command = sshd is [var path, var config]
            ? ["__supervise", "--", path, "-D", "-e", "-f", config]
            : ["__supervise", "--", "/bin/sleep", "30"];
        using var supervisor = Process.Start(new ProcessStartInfo(binary, command)
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, UseShellExecute = false,
        })!;
        Console.WriteLine(supervisor.Id);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(sshd.Length == 0 ? 12 : 45));
        try
        {
            var ready = await supervisor.StandardOutput.ReadLineAsync(timeout.Token);
            if (ready?.Split(' ') is not ["started", var pid]) return Fail("supervisor: " + ready);
            using var listener = Process.GetProcessById(int.Parse(pid));
            if (sshd.Length != 0)
            {
                Console.WriteLine("ready");
                if (await Console.In.ReadLineAsync(timeout.Token) != "go") return Fail("test did not say go");
            }
            using var lifetime = new CancellationTokenSource();
            using var watch = HostShutdown.CancelOnExit(supervisor, lifetime);
            using var relay = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
            var stopped = await HostShutdown.WaitForShutdownAsync(async (done, _) =>
            {
                if (kill(-group, signal) != 0) throw new IOException("could not signal test group");
                await done.WaitAsync(timeout.Token);
                await Task.Delay(150, timeout.Token);
                if (listener.HasExited) throw new IOException("listener received the terminal signal");
                // Simulate the child exiting while relay cleanup is still in flight.
                supervisor.StandardInput.Close();
                await supervisor.WaitForExitAsync(timeout.Token);
                lifetime.Token.ThrowIfCancellationRequested();
            }, relay);
            return stopped && lifetime.IsCancellationRequested && listener.HasExited ? 0 : Fail("unclean shutdown");
        }
        finally
        {
            supervisor.StandardInput.Close();
            try { await supervisor.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(6)); }
            catch (TimeoutException)
            {
                // The supervisor isolated its own group with setsid, outside the fixture's.
                if (supervisor.Id > 1) kill(-supervisor.Id, 9);
                if (!supervisor.HasExited) supervisor.Kill();
                throw;
            }
        }
    }

    private static int Listen(string settings)
    {
        // A bare port, or the config dtssh writes.
        var port = int.Parse(File.ReadLines(settings).First(l => !l.StartsWith('#')).Replace("Port ", ""));
        using var v4 = new TcpListener(IPAddress.Loopback, port);
        using var v6 = Socket.OSSupportsIPv6 ? new TcpListener(IPAddress.IPv6Loopback, port) : null;
        v4.Start();
        try { v6?.Start(); }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressNotAvailable) { }
        using (var client = v4.AcceptTcpClient())
            client.GetStream().Write("SSH-2.0-test\r\n"u8);
        for (var i = 0; i < 600 && File.Exists(settings); i++) Thread.Sleep(50);
        return 0;
    }

    // A host's approval loop and a client command can call the fake at the same moment.
    private static void AppendLog(string path, string line)
    {
        for (var attempt = 1; ; attempt++)
        {
            try { File.AppendAllText(path, line); return; }
            catch (IOException) when (attempt < 50) { Thread.Sleep(20); }
        }
    }

    private static string Option(string[] args, string option)
    {
        var index = Array.IndexOf(args, option);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : "";
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}

public sealed class SimulationState
{
    public string? ListReply { get; set; }
    public int NextId { get; set; } = 1;
    public List<SimulatedTunnel> Tunnels { get; set; } = new();

    public void Save(string path) =>
        File.WriteAllText(path, JsonSerializer.Serialize(this, FakeJson.Default.SimulationState));

    public static SimulationState Load(string path) =>
        JsonSerializer.Deserialize(File.ReadAllText(path), FakeJson.Default.SimulationState)
        ?? throw new InvalidDataException("missing fake state");
}

public sealed class SimulatedTunnel
{
    public string TunnelId { get; set; } = "";
    public string Description { get; set; } = "";
    public string[] Labels { get; set; } = Array.Empty<string>();
    public int HostConnections { get; set; }
}

public sealed class TunnelEnvelope
{
    public SimulatedTunnel? Tunnel { get; set; }
}

public sealed class TunnelList
{
    public SimulatedTunnel[] Tunnels { get; set; } = Array.Empty<SimulatedTunnel>();
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(SimulationState))]
[JsonSerializable(typeof(TunnelEnvelope))]
[JsonSerializable(typeof(TunnelList))]
[JsonSerializable(typeof(string[]))]
public partial class FakeJson : JsonSerializerContext { }
