using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Dtssh.Commands;
using Dtssh.Infra;
using Dtssh.Ssh;

namespace Dtssh.Tests;

public sealed class SshdReadyTests
{
    [Theory]
    [InlineData(2)]
    [InlineData(15)]
    public async Task UnixGroupSignalStopsHostingCleanly(int signal)
    {
        if (OperatingSystem.IsWindows()) return;
        using var child = Process.Start(new ProcessStartInfo(TestScope.FakeCli(),
            ["--signal-test", TestScope.Binary(), signal.ToString()])
            { UseShellExecute = false, RedirectStandardError = true })!;
        var errors = child.StandardError.ReadToEndAsync();
        await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(25));
        Assert.True(child.ExitCode == 0, await errors);
    }

    [Fact]
    public async Task AnUnrelatedListenerCannotMakeAnotherProcessReady()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var child = Process.Start(new ProcessStartInfo(TestScope.Binary(), "--version")
            { UseShellExecute = false })!;
        await child.WaitForExitAsync();
        var reason = await SshdProbe.WaitReadyAsync(child, port, TimeSpan.FromSeconds(1));
        Assert.Contains("exited", reason);
        using var here = Process.GetCurrentProcess();
        reason = await SshdProbe.WaitReadyAsync(here, child.Id, port, TimeSpan.Zero);
        Assert.NotNull(reason);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task HostingAndTheDedicatedListenerStopTogether(bool listenerExits)
    {
        using var scope = new TestScope();
        using var socket = new TcpListener(IPAddress.Loopback, 0);
        socket.Start();
        var port = ((IPEndPoint)socket.LocalEndpoint).Port;
        socket.Stop();
        var settings = Path.Combine(scope.Root, "listener");
        File.WriteAllText(settings, port.ToString());
        var config = new Sshd
        {
            Port = port, ConfigOut = settings, BinaryPath = TestScope.FakeCli(),
            Environment = new Dictionary<string, string> { ["DTSSH_FAKE_SSHD"] = "listen" },
        };
        ChildLifetime.SupervisorPath = TestScope.Binary();
        try
        {
            using (var child = await config.StartAsync())
            {
                Assert.False(child.Process.HasExited);
                if (listenerExits)
                {
                    using var lifetime = new CancellationTokenSource();
                    using var watch = HostShutdown.CancelOnExit(child.Process, lifetime);
                    var hosting = HostShutdown.WaitForShutdownAsync(
                        (_, ct) => Task.Delay(Timeout.Infinite, ct), lifetime);
                    Assert.False(hosting.IsCompleted);
                    File.Delete(settings);
                    Assert.False(await hosting.WaitAsync(TimeSpan.FromSeconds(15)));
                    Assert.True(lifetime.IsCancellationRequested);
                }
            }
            await SshdProbe.WaitPortFreeAsync(port, null, TimeSpan.FromSeconds(5));
        }
        finally { ChildLifetime.SupervisorPath = null; }
    }
}
