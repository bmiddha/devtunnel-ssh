using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Text;
using Dtssh.Auth;
using Dtssh.Commands;
using Dtssh.Connections;
using Dtssh.Infra;
using Dtssh.Service;
using Dtssh.Ssh;
using FakeDevtunnel;
using Microsoft.DevTunnels.Contracts;
using Microsoft.DevTunnels.Management;
using Microsoft.DevTunnels.Ssh;
using Microsoft.DevTunnels.Ssh.Algorithms;
using Microsoft.DevTunnels.Ssh.Messages;

namespace Dtssh.Tests;

// A stop while `dtssh host` is still starting, against stand-ins for the devtunnel CLI, sshd,
// ssh-keygen and the relay.
public sealed class HostStartupTests
{
    // Stops the host while one call runs. The stop kills that call, unless a kill could leave half
    // of what it makes: a key pair with one file, or a tunnel whose ID dtssh never got.
    [Theory]
    [InlineData("keygen", true)]
    [InlineData("config-test", false)]
    [InlineData("sshd", false)]
    [InlineData("create", true, "create", "delete")]
    [InlineData("create", false, "create")] // doesn't answer, so it's killed once its grace is over
    [InlineData("token", false, "create", "port", "token")]
    public async Task AStopCancelsAHostThatIsStillStarting(string held, bool finishes, params string[] calls)
    {
        using var scope = new TestScope();
        using var cli = scope.InProcess("host");
        using var openSsh = FakeOpenSsh(scope, held);
        using var stop = new CancellationTokenSource();
        var port = FreePort();
        var (original, grace) = (Console.Error, DevtunnelCli.CreateGrace);
        var errors = new StringWriter();
        Console.SetError(TextWriter.Synchronized(errors));
        if (!finishes) DevtunnelCli.CreateGrace = TimeSpan.FromSeconds(1);
        Process? call = null;
        var host = HostCommand.RunAsync(HostArgs(port), stop.Token);
        try
        {
            call = Process.GetProcessById(int.Parse(await TextOfAsync(scope.LogPath + ".held")));
            stop.Cancel();
            if (finishes)
            {
                Assert.False(call.WaitForExit(500), "the stop killed " + held);
                File.WriteAllText(scope.LogPath + ".go", "");
            }
            var code = await host.WaitAsync(TimeSpan.FromSeconds(20));
            Assert.True(code == 0, $"exit={code}\n{errors}");
            Assert.EndsWith("dtssh: tunnel host stopped.", errors.ToString().TrimEnd());
            Assert.True(call.WaitForExit(5000), held + " is still running");
            Assert.Equal(calls, scope.Calls());
            // The fake makes the tunnel before it answers, as the service does.
            Assert.Equal(calls.Contains("create") && !calls.Contains("delete") ? 1 : 0, SimulationState.Load(scope.StatePath).Tunnels.Count);
            Assert.Equal(calls.Contains("delete"), errors.ToString().Contains("dtssh: deleting unfinished tunnel test-1.usw2"));
            var key = Path.Combine(Paths.HostDir(), "ssh_host_ed25519_key");
            Assert.True(File.Exists(key) && File.Exists(key + ".pub"), "half a host key was left");
            await SshdProbe.WaitPortFreeAsync(port, null, TimeSpan.FromSeconds(5));
        }
        finally
        {
            // A host that ignored the stop fails once its call is killed, so it can't outlive the test.
            stop.Cancel();
            if (call is { HasExited: false }) call.Kill();
            await Task.WhenAny(host, Task.Delay(TimeSpan.FromSeconds(20)));
            call?.Dispose();
            DevtunnelCli.CreateGrace = grace;
            Console.SetError(original);
        }
    }

    [Fact]
    public async Task AnErrorAfterAStopIsStillThatStop() =>
        Assert.StartsWith("dtssh: tunnel host stopped: ", await StoppedHostAsync("--alias", "not an alias"));

    // A key or a tunnel gets time to finish once it's begun, so neither may begin after a stop.
    [Fact]
    public async Task NothingIsMadeAfterAStop()
    {
        using var scope = new TestScope();
        using var cli = scope.InProcess("host");
        using var openSsh = FakeOpenSsh(scope, hold: "");
        Assert.EndsWith("dtssh: tunnel host stopped.", await StoppedHostAsync(HostArgs(FreePort())));
        Assert.False(File.Exists(Path.Combine(Paths.HostDir(), "ssh_host_ed25519_key")), "a stopped host made a key");
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            DevtunnelCli.CreateAsync(2222, null, ["dtssh"], "test", new CancellationToken(true)));
        Assert.Empty(scope.Calls());
    }

    // Runs a host whose stop came before it started, and returns what it logged.
    private static async Task<string> StoppedHostAsync(params string[] args)
    {
        var original = Console.Error;
        var errors = new StringWriter();
        Console.SetError(errors);
        try { Assert.Equal(0, await HostCommand.RunAsync(args, new CancellationToken(true))); }
        finally { Console.SetError(original); }
        return errors.ToString().Trim();
    }

    // The whole path a Windows service's stop takes: the task's conhost ends, and its launcher asks
    // the host to stop. OpenSSH's download is the longest step of a first start; another process
    // holding its install lock keeps the host waiting there, with no network.
    [Theory]
    [InlineData("openssh")]
    [InlineData("sshd")]
    public async Task EndingTheWindowsTaskStopsAHostThatIsStillStarting(string at)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        using var cli = scope.InProcess("host");
        Paths.EnsureDir(Paths.BinDir());
        using IDisposable openSsh = at == "sshd" ? FakeOpenSsh(scope, at) : new FileStream(
            Path.Combine(Paths.BinDir(), "openssh-install.lock"), FileMode.Create, FileAccess.ReadWrite, FileShare.None);
        var log = Path.Combine(scope.Root, "task.log");
        var port = FreePort();
        var data = ServiceTask.Encode(["DTSSH_HOME=" + scope.Home("host")], HostArgs(port), log);
        // cmd.exe stands in for conhost: ending it leaves the launcher running.
        using var task = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /s /c \"\"{TestScope.Binary()}\" {ServiceTask.Verb} {data}\"")
            { UseShellExecute = false, CreateNoWindow = true })!;
        Process? launcher = null, sshd = null;
        try
        {
            var owner = await TextOfAsync(Path.Combine(scope.Home("host"), "service", "host.pid"));
            launcher = Process.GetProcessById(int.Parse(owner.Split(' ')[0]));
            _ = launcher.SafeHandle; // keeps its exit code readable
            if (at == "sshd") sshd = Process.GetProcessById(int.Parse(await TextOfAsync(scope.LogPath + ".held")));
            else await AppearsAsync(Path.Combine(Paths.HostDir(), $"sshd-{port}.lock")); // taken just before it looks for OpenSSH
            Assert.False(launcher.HasExited, "the host didn't wait");
            task.Kill();
            // Well inside the launcher's 15 seconds of grace, after which it kills the host.
            Assert.True(launcher.WaitForExit(10000), "the host kept starting:\n" + ReadShared(log));
            var text = ReadShared(log);
            Assert.True(launcher.ExitCode == 0, $"exit={launcher.ExitCode}\n{text}");
            Assert.Contains("dtssh: service task ended; stopping the host", text);
            Assert.EndsWith("dtssh: tunnel host stopped.", text.TrimEnd());
            Assert.True(sshd is null || sshd.WaitForExit(5000), "sshd is still running");
            Assert.Empty(scope.Calls());
        }
        finally
        {
            foreach (var p in new[] { task, launcher, sshd })
                if (p is { HasExited: false }) { p.Kill(entireProcessTree: true); p.WaitForExit(); }
            launcher?.Dispose();
            sshd?.Dispose();
        }
    }

    // The relay's answer to the host's port is the connect's last step, and the SDK waits for it
    // without the token. This service and relay, on loopback, never give one.
    [Fact]
    public async Task AStopEndsAConnectTheRelayNeverFinishes()
    {
        var url = $"127.0.0.1:{FreePort()}/";
        using var http = new HttpListener { Prefixes = { "http://" + url } };
        http.Start();
        var calls = new ConcurrentQueue<string>();
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var serving = ServeAsync();
        await using var mgmt = new TunnelManagementClient(new ProductInfoHeaderValue("test", "1"),
            () => Task.FromResult<AuthenticationHeaderValue?>(null), new Uri("http://" + url), null, ManagementApiVersions.Version20230927Preview);
        var tunnel = new Tunnel
        {
            TunnelId = "host-one", ClusterId = "local", Ports = [new TunnelPort { PortNumber = 2222 }],
            AccessTokens = new Dictionary<string, string> { [TunnelAccessScopes.Host] = "a.b.c" },
        };
        using var stop = new CancellationTokenSource();
        var connect = Relay.HostAsync(mgmt, tunnel, "host-one.local", 2222, Relay.Trace(), stop.Token);
        await waiting.Task.WaitAsync(TimeSpan.FromSeconds(20));
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connect.WaitAsync(TimeSpan.FromSeconds(10)));
        // The stopped host also takes back the endpoint it registered.
        Assert.Equal(["PUT", "tcpip-forward", "DELETE"], calls);
        http.Stop();
        await serving.WaitAsync(TimeSpan.FromSeconds(10));

        async Task ServeAsync()
        {
            SshServerSession? relay = null;
            try
            {
                while (true)
                {
                    var context = await http.GetContextAsync();
                    if (context.Request.IsWebSocketRequest)
                    {
                        var socket = (await context.AcceptWebSocketAsync("tunnel-relay-host-v2-dev")).WebSocket;
                        var config = new SshSessionConfiguration();
                        config.KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.None);
                        relay = new SshServerSession(config, new TraceSource("relay"));
                        relay.Request += (_, e) =>
                        {
                            calls.Enqueue(e.RequestType);
                            e.ResponseTask = new TaskCompletionSource<SshMessage>().Task;
                            waiting.TrySetResult();
                        };
                        _ = relay.ConnectAsync(WebSocketStream.Create(socket, WebSocketMessageType.Binary, ownsWebSocket: true));
                        continue;
                    }
                    calls.Enqueue(context.Request.HttpMethod);
                    context.Response.ContentType = "application/json";
                    await context.Response.OutputStream.WriteAsync(Encoding.UTF8.GetBytes(context.Request.HttpMethod == "PUT"
                        ? $$"""{"id":"relay","hostId":"test","connectionMode":"TunnelRelay","hostRelayUri":"ws://{{url}}relay"}""" : "true"));
                    context.Response.Close();
                }
            }
            catch (Exception e) when (e is HttpListenerException or ObjectDisposedException) { } // http has stopped
            finally { relay?.Dispose(); }
        }
    }

    private static string[] HostArgs(int port) => ["--port", port.ToString(), "--alias", "dt-test", "--approval", "manual"];

    private static int FreePort()
    {
        using var socket = new TcpListener(IPAddress.Loopback, 0);
        socket.Start();
        return ((IPEndPoint)socket.LocalEndpoint).Port;
    }

    // Puts the fake where the host looks for sshd and ssh-keygen: its portable OpenSSH on Windows,
    // PATH elsewhere. The call that hold names waits for <log>.go, or until it's killed.
    private static IDisposable FakeOpenSsh(TestScope scope, string hold)
    {
        var names = new[] { "DTSSH_FAKE_SSHD", "DTSSH_FAKE_HOLD", "PATH" };
        var old = names.ToDictionary(n => n, Environment.GetEnvironmentVariable);
        var tools = Path.GetDirectoryName(scope.CliPath)!;
        var folder = tools;
        if (OperatingSystem.IsWindows())
        {
            folder = Path.Combine(PortableSshdInstaller.InstallDir(),
                RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "OpenSSH-ARM64" : "OpenSSH-Win64");
            Directory.CreateDirectory(folder);
            foreach (var file in Directory.GetFiles(tools)) File.Copy(file, Path.Combine(folder, Path.GetFileName(file)));
        }
        else Environment.SetEnvironmentVariable("PATH", tools + Path.PathSeparator + old["PATH"]);
        foreach (var name in new[] { "sshd", "ssh-keygen", "sftp-server" })
            File.Copy(scope.CliPath, Path.Combine(folder, name + Path.GetExtension(scope.CliPath)));
        Assert.True(!OperatingSystem.IsWindows() || PortableSshdInstaller.Installed() is not null, "the host would download OpenSSH");
        Environment.SetEnvironmentVariable("DTSSH_FAKE_SSHD", "listen");
        Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", hold);
        ChildLifetime.SupervisorPath = TestScope.Binary();
        return new Restore(() =>
        {
            ChildLifetime.SupervisorPath = null;
            foreach (var (name, value) in old) Environment.SetEnvironmentVariable(name, value);
        });
    }

    private sealed class Restore(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    internal static async Task AppearsAsync(string path)
    {
        for (var clock = Stopwatch.StartNew(); !File.Exists(path); await Task.Delay(20))
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20), "nothing made " + path);
    }

    // For a file that appears whole.
    private static async Task<string> TextOfAsync(string path)
    {
        await AppearsAsync(path);
        return ReadShared(path);
    }

    // The whole file, shared with whoever is still writing or renaming it.
    private static string ReadShared(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return new StreamReader(stream).ReadToEnd();
    }
}
