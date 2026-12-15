using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Dtssh.Infra;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Tests;

// Logs in through the real dedicated sshd. Runs only with DTSSH_TEST_REAL_SSHD=1: it needs
// sshd and ssh (on Windows it downloads portable OpenSSH). DTSSH_TEST_REAL_SSHD_OTHER names
// another existing, unlocked account.
public sealed class RealSshdTests
{
    [Fact]
    public async Task OnlyTheHostingAccountCanLogIn()
    {
        if (Environment.GetEnvironmentVariable("DTSSH_TEST_REAL_SSHD") != "1") return;
        using var scope = new TestScope();
        using var socket = new TcpListener(IPAddress.Loopback, 0);
        socket.Start();
        var port = ((IPEndPoint)socket.LocalEndpoint).Port;
        socket.Stop();
        Paths.EnsureAll();
        var config = await Sshd.PrepareAsync(port);
        await config.ValidateAsync();
        var tools = OperatingSystem.IsWindows() ? Path.GetDirectoryName(config.BinaryPath)! : null;
        string Tool(string name) => tools is null ? name : Path.Combine(tools, name + ".exe");

        var key = Path.Combine(scope.Root, "client");
        var generated = await Proc.RunAsync(Tool("ssh-keygen"), ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", key]);
        Assert.True(generated.Ok, generated.Stderr);
        var pub = SshPublicKey.Parse(File.ReadAllText(key + ".pub").Trim());
        Assert.True(HostAuthorizations.Approve(pub.Line, pub.Fingerprint, "real sshd test"));

        var user = Environment.UserName;
        string[] accepted = OperatingSystem.IsWindows()
            ? [user, user.ToUpperInvariant(), Environment.UserDomainName + "\\" + user]
            : [user];
        var other = Environment.GetEnvironmentVariable("DTSSH_TEST_REAL_SSHD_OTHER") is { Length: > 0 } named ? named
            : OperatingSystem.IsWindows() ? "guest" : "nobody";

        var log = new StringWriter();
        var stderr = Console.Error;
        Console.SetError(TextWriter.Synchronized(log));
        ChildLifetime.SupervisorPath = TestScope.Binary();
        try
        {
            using var sshd = await config.StartAsync();
            foreach (var login in accepted)
            {
                var r = await LoginAsync(Tool("ssh"), key, scope.Root, port, login);
                Assert.True(r.Ok && r.Stdout.Contains("dtssh-ok"), $"{login}: exit {r.ExitCode} {r.Stderr}\n{log}");
            }
            var denied = await LoginAsync(Tool("ssh"), key, scope.Root, port, other);
            Assert.False(denied.Ok, $"{other} logged in");
        }
        finally
        {
            ChildLifetime.SupervisorPath = null;
            Console.SetError(stderr);
        }
        Assert.Contains($"User {other} from 127.0.0.1 not allowed because not listed in AllowUsers", log.ToString());
    }

    private static async Task<ProcResult> LoginAsync(string ssh, string key, string root, int port, string login)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        return await Proc.RunAsync(ssh, [
            "-F", "none", "-i", key, "-p", port.ToString(), "-l", login,
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=" + Path.Combine(root, "known_hosts"), "-o", "LogLevel=ERROR",
            "127.0.0.1", "echo dtssh-ok"], timeout.Token);
    }
}
