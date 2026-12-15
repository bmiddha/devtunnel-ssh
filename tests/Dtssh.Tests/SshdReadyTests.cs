using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Dtssh.Commands;
using Dtssh.Infra;
using Dtssh.Ssh;

namespace Dtssh.Tests;

public sealed class SshdReadyTests
{
    [DllImport("libc")]
    private static extern int kill(int pid, int signal);

    [Theory]
    [InlineData(2)]
    [InlineData(15)]
    public async Task UnixGroupSignalStopsHostingCleanly(int signal)
    {
        if (OperatingSystem.IsWindows()) return;
        using var child = Process.Start(new ProcessStartInfo(TestScope.FakeCli(),
            ["--signal-test", TestScope.Binary(), signal.ToString()])
            { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true })!;
        var errors = child.StandardError.ReadToEndAsync();
        var group = child.StandardOutput.ReadLineAsync();
        try
        {
            // An orphaned supervisor can keep stderr open even after the fixture exits.
            await Task.WhenAll(child.WaitForExitAsync(), errors, group).WaitAsync(TimeSpan.FromSeconds(25));
        }
        catch (TimeoutException)
        {
            if (group.IsCompletedSuccessfully && int.TryParse(await group, out var pid) && pid > 1)
                kill(-pid, 9);
            if (!child.HasExited) child.Kill();
            throw;
        }
        Assert.True(child.ExitCode == 0, await errors);
    }

    [Fact]
    public async Task UnixSupervisorStopsTheWholeListenerTree()
    {
        if (OperatingSystem.IsWindows()) return;
        using var supervisor = Process.Start(new ProcessStartInfo(TestScope.Binary(),
            ["__supervise", "--ps", "--", "/bin/sh", "-c", "/bin/sleep 60 & echo ready >&2; wait"])
        {
            UseShellExecute = false, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        })!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            Assert.Equal("ready", await supervisor.StandardError.ReadLineAsync().WaitAsync(timeout.Token));
            supervisor.StandardInput.Close();
            await supervisor.WaitForExitAsync(timeout.Token);
            // The grandchild inherits stderr. EOF proves it didn't survive its parent.
            Assert.Empty(await supervisor.StandardError.ReadToEndAsync().WaitAsync(timeout.Token));
            Assert.Equal(0, supervisor.ExitCode);
        }
        finally
        {
            if (!supervisor.HasExited || timeout.IsCancellationRequested)
            {
                if (supervisor.Id > 1) kill(-supervisor.Id, 9);
                if (!supervisor.HasExited) supervisor.Kill();
            }
        }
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
