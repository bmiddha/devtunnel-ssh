using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Dtssh.Infra;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Tests;

// Ctrl+C (or SIGTERM) on a host running the real dedicated sshd with an open SSH session.
// The relay needs a tunnel, so the fixture stands in for `dtssh host` around it, as in
// UnixGroupSignalStopsHostingCleanly. Runs only with DTSSH_TEST_REAL_SSHD=1 (needs sshd and ssh).
public sealed class RealSshdShutdownTests
{
    [DllImport("libc")]
    private static extern int kill(int pid, int signal);

    [Theory]
    [InlineData(2)]
    [InlineData(15)]
    public async Task SignalEndsSshdAndItsSessions(int signal)
    {
        if (OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("DTSSH_TEST_REAL_SSHD") != "1") return;
        using var scope = new TestScope();
        using var socket = new TcpListener(IPAddress.Loopback, 0);
        socket.Start();
        var port = ((IPEndPoint)socket.LocalEndpoint).Port;
        socket.Stop();
        Paths.EnsureAll();
        var config = await Sshd.PrepareAsync(port);
        await config.ValidateAsync();
        var key = Path.Combine(scope.Root, "client");
        var generated = await Proc.RunAsync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", key]);
        Assert.True(generated.Ok, generated.Stderr);
        var pub = SshPublicKey.Parse(File.ReadAllText(key + ".pub").Trim());
        Assert.True(HostAuthorizations.Approve(pub.Line, pub.Fingerprint, "shutdown test"));

        using var fixture = Process.Start(new ProcessStartInfo(TestScope.FakeCli(),
            ["--signal-test", TestScope.Binary(), signal.ToString(), config.BinaryPath, config.ConfigOut])
        {
            UseShellExecute = false, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        })!;
        var errors = fixture.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        Process? ssh = null;
        int supervisor = 0, session = 0;
        var step = "start the supervisor";
        try
        {
            supervisor = int.Parse(await fixture.StandardOutput.ReadLineAsync(timeout.Token) ?? "0");
            Assert.Equal("ready", await fixture.StandardOutput.ReadLineAsync(timeout.Token));
            step = "reach sshd";
            while (!await AcceptsAsync(port)) await Task.Delay(100, timeout.Token);
            step = "open a session";
            ssh = Process.Start(new ProcessStartInfo("ssh", [
                "-F", "none", "-i", key, "-p", port.ToString(), "-l", Environment.UserName,
                "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=" + Path.Combine(scope.Root, "known_hosts"), "-o", "LogLevel=ERROR",
                "127.0.0.1", "echo $$; exec sleep 60"])
            {
                UseShellExecute = false, RedirectStandardInput = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
            })!;
            var line = await ssh.StandardOutput.ReadLineAsync(timeout.Token);
            if (!int.TryParse(line, out session) || session <= 1)
                Assert.Fail("no session: " + line + await ssh.StandardError.ReadToEndAsync(timeout.Token));

            step = "stop hosting";
            await fixture.StandardInput.WriteLineAsync("go");
            await fixture.StandardInput.FlushAsync();
            await fixture.WaitForExitAsync(timeout.Token);
            // sshd's descendants share the fixture's stderr, so EOF also means they are gone.
            step = $"end sshd (fixture exit {fixture.ExitCode})";
            var log = await errors.WaitAsync(timeout.Token);
            Assert.True(fixture.ExitCode == 0, log);
            step = "end the client";
            await ssh.WaitForExitAsync(timeout.Token);
            step = "end the session";
            while (await RunningAsync(session)) await Task.Delay(50, timeout.Token);
            Assert.False(await AcceptsAsync(port), "sshd still listens");
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
            using var diagnostic = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            string details;
            try
            {
                var ps = await Proc.RunAsync("/bin/ps", ["-A", "-o", "pid,ppid,pgid,stat,command"], diagnostic.Token)
                    .WaitAsync(diagnostic.Token);
                details = ps.Ok ? string.Join('\n', ps.Stdout.Split('\n').Where(l =>
                    l.Contains("sshd") || l.Contains("__supervise") || l.Contains("FakeDevtunnel") || l.Contains("sleep 60")))
                    : ps.Stderr;
            }
            catch (OperationCanceledException) when (diagnostic.IsCancellationRequested) { details = "ps timed out"; }
            Assert.Fail($"timed out waiting to {step} (supervisor {supervisor}, session {session})\n{details}");
        }
        finally
        {
            if (!fixture.HasExited || timeout.IsCancellationRequested)
            {
                if (session > 1) kill(session, 9);
                if (supervisor > 1) kill(-supervisor, 9);
                if (!fixture.HasExited) fixture.Kill();
            }
            if (ssh is { HasExited: false }) ssh.Kill();
            ssh?.Dispose();
        }
    }

    private static async Task<bool> AcceptsAsync(int port)
    {
        using var client = new TcpClient();
        try { await client.ConnectAsync(IPAddress.Loopback, port); return true; }
        catch (SocketException) { return false; }
    }

    // A killed process can stay a zombie briefly; that's gone too.
    private static async Task<bool> RunningAsync(int pid) => kill(pid, 0) == 0 &&
        (await Proc.RunAsync("/bin/ps", ["-o", "stat=", "-p", pid.ToString()])).Stdout.Trim() is { Length: > 0 } stat &&
        stat[0] != 'Z';
}
