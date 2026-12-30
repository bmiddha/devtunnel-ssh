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

    [DllImport("libc")]
    private static extern uint getuid();

    // Needs passwordless sudo, so it runs only with DTSSH_TEST_SUDO=1 (CI sets it).
    [Fact]
    public async Task UnixSupervisorReachesProcessesBelowAnotherUsersProcess()
    {
        if (OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("DTSSH_TEST_SUDO") != "1") return;
        var dir = Path.Combine(Path.GetTempPath(), "dtssh-uid-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var marker = Path.Combine(dir, "pid");
        // root's sudo runs a shell as this user again, which records its pid and becomes sleep.
        var script = $"/usr/bin/sudo -n /usr/bin/sudo -n -u '#{getuid()}' /bin/sh -c 'echo $$ > \"$0\"; exec /bin/sleep 60' " +
            $"'{marker}' & echo ready >&2; wait";
        using var supervisor = Process.Start(new ProcessStartInfo(TestScope.Binary(),
            ["__supervise", "--poll", "--", "/bin/sh", "-c", script])
        {
            UseShellExecute = false, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        })!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var pid = 0;
        try
        {
            Assert.Equal("ready", await supervisor.StandardError.ReadLineAsync().WaitAsync(timeout.Token));
            while (!(File.Exists(marker) && int.TryParse(File.ReadAllText(marker).Trim(), out pid)))
                await Task.Delay(50, timeout.Token);
            supervisor.StandardInput.Close();
            await supervisor.WaitForExitAsync(timeout.Token);
            // sudo stops itself when its command is stopped, so the killed sleep may stay a zombie.
            while (await RunningAsync(pid)) await Task.Delay(50, timeout.Token);
        }
        finally
        {
            if (timeout.IsCancellationRequested && pid > 1) kill(pid, 9);
            if (!supervisor.HasExited)
            {
                kill(-supervisor.Id, 9);
                supervisor.Kill();
            }
            // "[e]xec" matches the root sudo processes but not this command's own arguments.
            await Proc.RunAsync("/usr/bin/sudo", ["-n", "pkill", "-9", "-f", "[e]xec /bin/sleep 60 " + marker]);
            Directory.Delete(dir, recursive: true);
        }
    }

    private static async Task<bool> RunningAsync(int pid) => kill(pid, 0) == 0 &&
        (await Proc.RunAsync("/bin/ps", ["-o", "stat=", "-p", pid.ToString()])).Stdout.Trim() is { Length: > 0 } stat &&
        stat[0] != 'Z';

    private static async Task<string[]> RunningInGroupAsync(int group)
    {
        var ps = await Proc.RunAsync("/bin/ps", ["-A", "-o", "pgid=", "-o", "stat=", "-o", "command="]);
        Assert.True(ps.Ok, ps.Stderr);
        return ps.Stdout.Split('\n', StringSplitOptions.TrimEntries).Where(l =>
            l.Split(' ', StringSplitOptions.RemoveEmptyEntries) is [var pgid, var stat, ..] && pgid == group.ToString() && stat[0] != 'Z').ToArray();
    }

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

    [Theory]
    [InlineData("respawn", 1)]
    [InlineData("orphan", 4)]
    public async Task CancellingARunDoesNotLeaveWorkers(string mode, int workers)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS()) return;
        using var scope = new TestScope();
        var marker = Path.Combine(scope.Root, "group");
        using var cancel = new CancellationTokenSource();
        var run = Proc.RunAsync(TestScope.FakeCli(), ["--tree-test", marker, mode], cancel.Token);
        var group = 0;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while (!File.Exists(marker) || !int.TryParse(File.ReadAllText(marker), out group) ||
                !File.Exists(marker + ".ready") || File.ReadAllLines(marker + ".ready").Length != workers)
            {
                if (run.IsCompleted) Assert.Fail((await run).Stderr);
                await Task.Delay(50, timeout.Token);
            }
            Assert.True(group > 1);
            Assert.NotEmpty(await RunningInGroupAsync(group));
            await cancel.CancelAsync().WaitAsync(TimeSpan.FromSeconds(5));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run.WaitAsync(TimeSpan.FromSeconds(15)));
            // A cancelled run doesn't wait for what it started, so look for survivors.
            Assert.Empty(await RunningInGroupAsync(group));
            group = 0; // nothing left to clean up
            Assert.False(File.Exists(marker + ".escaped"), "a parent ran during shutdown");
        }
        finally
        {
            if (group > 1) kill(-group, 9);
            else if (!run.IsCompleted) await cancel.CancelAsync().WaitAsync(TimeSpan.FromSeconds(5));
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
