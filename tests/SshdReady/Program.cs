using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Dtssh.Auth;
using Dtssh.Commands;
using Dtssh.Infra;
using Dtssh.Keys;
using Dtssh.Ssh;

// sshd readiness, port conflicts, and sshd lifetime. Offline: this program plays sshd. One
// check also runs a real sshd if one is installed (or the portable one is cached).
internal static class Checks
{
    private const string Banner = "SSH-2.0-OpenSSH_9.6 stand-in\r\n";

    private static string root = "";

    private static async Task<int> Main(string[] args)
    {
        if (OperatingSystem.IsWindows()) SetErrorMode(3);
        if (args.Length != 0) return await HelperAsync(args);

        root = Path.Combine(Path.GetTempPath(), "dtssh-sshdready-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(root);
            Environment.SetEnvironmentVariable("DTSSH_HOME", Path.Combine(root, "data"));
            Environment.SetEnvironmentVariable("DTSSH_DEBUG", null);
            return await RunChecksAsync();
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"FAIL harness: {e}");
            return 1;
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    private static async Task<int> RunChecksAsync()
    {
        var checks = new List<(string Name, Func<Task> Run)>
        {
            ("probe-accepts-ssh2-banner", async () =>
            {
                var port = FreePort();
                using (Listen(IPAddress.Loopback, port, Banner))
                    Same(await SshdProbe.ProbeAsync(IPAddress.Loopback, port, Second), null);
                // RFC 4253 lets a server send other lines first.
                using (Listen(IPAddress.Loopback, port, "please wait\r\n" + Banner))
                    Same(await SshdProbe.ProbeAsync(IPAddress.Loopback, port, Second), null);
            }),
            ("probe-rejects-other-servers", async () =>
            {
                var port = FreePort();
                // Windows retries a refused loopback connect for ~2s before reporting it.
                Same(await SshdProbe.ProbeAsync(IPAddress.Loopback, port, TimeSpan.FromSeconds(10)), "nothing is listening");
                using (Listen(IPAddress.Loopback, port, "HTTP/1.1 400 Bad Request\r\n\r\n"))
                    Same(await SshdProbe.ProbeAsync(IPAddress.Loopback, port, Second),
                        "the connection closed without an SSH banner");
                using (Listen(IPAddress.Loopback, port, null))
                    Same(await SshdProbe.ProbeAsync(IPAddress.Loopback, port, Second), "no SSH banner in time");
                using (Listen(IPAddress.Loopback, port, "SSH-1.5-old\r\n"))
                    Same(await SshdProbe.ProbeAsync(IPAddress.Loopback, port, Second),
                        "the server there doesn't speak SSH-2");
                using (Listen(IPAddress.Loopback, port, new string('x', 4096)))
                    Same(await SshdProbe.ProbeAsync(IPAddress.Loopback, port, Second),
                        "no SSH banner in the first bytes");
            }),
            ("dead-child-with-impostor-never-ready", async () =>
            {
                var port = FreePort();
                using var impostor = Listen(IPAddress.Loopback, port, Banner);
                using var child = StartSelf("--exit", "7");
                await child.WaitForExitAsync();
                Same(await SshdProbe.WaitReadyAsync(child, port, TimeSpan.FromSeconds(2)), "it exited with code 7");
            }),
            ("live-child-with-non-ssh-listener-not-ready", async () =>
            {
                var port = FreePort();
                using var other = Listen(IPAddress.Loopback, port, "220 smtp ready\r\n");
                using var child = StartSelf("--sleep");
                try
                {
                    var clock = Stopwatch.StartNew();
                    var why = await SshdProbe.WaitReadyAsync(child, port, TimeSpan.FromSeconds(1.5));
                    Ensure(why is not null, "a non-SSH listener was taken for sshd");
                    Ensure(clock.Elapsed >= TimeSpan.FromSeconds(1.4), $"gave up after {clock.Elapsed}");
                }
                finally { Kill(child); }
            }),
            ("child-exit-during-wait-returns-early", async () =>
            {
                var port = FreePort();
                using var child = StartSelf("--exit-after", "400", "3");
                var clock = Stopwatch.StartNew();
                Same(await SshdProbe.WaitReadyAsync(child, port, TimeSpan.FromSeconds(20)), "it exited with code 3");
                Ensure(clock.Elapsed < TimeSpan.FromSeconds(10), $"took {clock.Elapsed}");
            }),
            ("live-child-with-banner-ready", async () =>
            {
                var port = FreePort();
                using var server = Listen(IPAddress.Loopback, port, Banner);
                using var child = StartSelf("--sleep");
                try { Same(await SshdProbe.WaitReadyAsync(child, port, TimeSpan.FromSeconds(5)), null); }
                finally { Kill(child); }
            }),
            ("port-check-refuses-held-ipv4", () =>
            {
                var port = FreePort();
                using var held = Listen(IPAddress.Loopback, port, Banner);
                var pidFile = Path.Combine(root, "sshd.pid");
                File.WriteAllText(pidFile, "4242\n");
                var e = Throws(() => SshdProbe.EnsurePortFree(port, pidFile));
                Same(e.Message,
                    $"127.0.0.1:{port} is already in use (a dedicated sshd from an earlier `dtssh host` may still be running as pid 4242); " +
                    "stop whatever is listening there or pick another --port");
                e = Throws(() => SshdProbe.EnsurePortFree(port, Path.Combine(root, "missing.pid")));
                Same(e.Message, $"127.0.0.1:{port} is already in use; stop whatever is listening there or pick another --port");
                return Task.CompletedTask;
            }),
            ("port-check-refuses-held-ipv6", () =>
            {
                if (!Ipv6Loopback()) { Console.WriteLine("  (no IPv6 loopback here; checked the skip path)"); SshdProbe.EnsurePortFree(FreePort()); return Task.CompletedTask; }
                var port = FreePort();
                using var held = Listen(IPAddress.IPv6Loopback, port, Banner);
                var e = Throws(() => SshdProbe.EnsurePortFree(port));
                Same(e.Message, $"[::1]:{port} is already in use; stop whatever is listening there or pick another --port");
                return Task.CompletedTask;
            }),
            ("port-check-passes-free-port", () =>
            {
                var port = FreePort();
                SshdProbe.EnsurePortFree(port);
                // The check itself must leave the port free for sshd.
                SshdProbe.EnsurePortFree(port);
                using var after = Listen(IPAddress.Loopback, port, Banner);
                return Task.CompletedTask;
            }),
            ("port-check-ignores-closed-connections", async () =>
            {
                // TIME_WAIT connections from an earlier sshd mustn't block a quick restart.
                var port = FreePort();
                var listener = new TcpListener(IPAddress.Loopback, port);
                listener.Start();
                using (var client = new TcpClient())
                {
                    await client.ConnectAsync(IPAddress.Loopback, port);
                    using (var accepted = await listener.AcceptTcpClientAsync()) { }
                    Ensure(await client.GetStream().ReadAsync(new byte[1]) == 0, "server didn't close first");
                }
                listener.Stop();
                await Task.Delay(100);
                SshdProbe.EnsurePortFree(port);
            }),
            ("start-refuses-held-port-without-spawning", async () =>
            {
                var (sshd, marker) = FakeSshd("banner");
                using var impostor = Listen(IPAddress.Loopback, sshd.Port, Banner);
                var e = await ThrowsAsync(() => sshd.StartAsync());
                Ensure(e.Message.StartsWith($"127.0.0.1:{sshd.Port} is already in use", StringComparison.Ordinal), e.Message);
                await Task.Delay(300);
                Ensure(!File.Exists(marker), "sshd was started anyway");
            }),
            ("start-waits-for-port-released-during-restart", async () =>
            {
                var (sshd, marker) = FakeSshd("banner");
                var previous = Listen(IPAddress.Loopback, sshd.Port, Banner);
                _ = Task.Delay(500).ContinueWith(_ => previous.Dispose());
                using var running = await sshd.StartAsync();
                Same(File.ReadAllText(marker).Trim(), running.Process.Id.ToString());
            }),
            ("start-ready-with-own-sshd", async () =>
            {
                var (sshd, marker) = FakeSshd("banner");
                using (var running = await sshd.StartAsync())
                {
                    Ensure(!running.Process.HasExited, "sshd isn't running");
                    Same(File.ReadAllText(marker).Trim(), running.Process.Id.ToString());
                    Same(await SshdProbe.ProbeAsync(IPAddress.Loopback, sshd.Port, Second), null);
                    // While it runs, a second host on the same port is refused.
                    Throws(() => SshdProbe.EnsurePortFree(sshd.Port));
                }
                await WaitGoneAsync(int.Parse(File.ReadAllText(marker).Trim()));
                // A killed process can look gone a moment before the kernel closes its sockets.
                await SshdProbe.WaitPortFreeAsync(sshd.Port, null, TimeSpan.FromSeconds(5));
            }),
            ("start-fails-when-sshd-exits", async () =>
            {
                var (sshd, _) = FakeSshd("exit");
                var clock = Stopwatch.StartNew();
                var e = await ThrowsAsync(() => sshd.StartAsync());
                Same(e.Message, $"dedicated sshd did not start on 127.0.0.1:{sshd.Port}: it exited with code 255");
                Ensure(clock.Elapsed < Sshd.ReadyTimeout, $"took {clock.Elapsed}");
            }),
            ("start-fails-without-banner-and-stops-sshd", async () =>
            {
                var (sshd, marker) = FakeSshd("silent");
                var saved = Sshd.ReadyTimeout;
                Sshd.ReadyTimeout = TimeSpan.FromSeconds(1.5);
                try
                {
                    var e = await ThrowsAsync(() => sshd.StartAsync());
                    Same(e.Message, $"dedicated sshd did not start on 127.0.0.1:{sshd.Port}: no SSH banner in time");
                }
                finally { Sshd.ReadyTimeout = saved; }
                await WaitGoneAsync(int.Parse(File.ReadAllText(marker).Trim()));
            }),
            ("host-stops-when-sshd-exits", async () =>
            {
                var (sshd, _) = FakeSshd("banner", exitAfterMs: 1500);
                using var running = await sshd.StartAsync();
                using var cts = new CancellationTokenSource();
                var clock = Stopwatch.StartNew();
                var hosting = HostShutdown.WaitForShutdownAsync(
                    static (stop, ct) => Task.WhenAny(stop, Task.Delay(Timeout.Infinite, ct)), cts, running.Process);
                await Task.WhenAny(hosting, Task.Delay(800));
                Ensure(!hosting.IsCompleted, "hosting ended while sshd was running");
                var stopping = await hosting.WaitAsync(TimeSpan.FromSeconds(10));
                Ensure(!stopping, "sshd's exit was taken for a clean stop");
                Ensure(running.Process.HasExited, "hosting ended before sshd exited");
                Ensure(clock.Elapsed >= TimeSpan.FromSeconds(1.4), $"ended after {clock.Elapsed}");
            }),
            ("host-without-sshd-waits-for-relay", async () =>
            {
                using var cts = new CancellationTokenSource();
                var stopping = await HostShutdown.WaitForShutdownAsync(
                    static (_, _) => Task.Delay(200), cts, dependency: null).WaitAsync(TimeSpan.FromSeconds(10));
                Ensure(!stopping, "relay completion was taken for a clean stop");
            }),
        };

        // dtssh ending, however it ends, takes sshd with it.
        foreach (var how in OperatingSystem.IsWindows() ? new[] { "terminate" } : new[] { "TERM", "HUP" })
            checks.Add(($"sshd-dies-with-dtssh-{how.ToLowerInvariant()}", () => TiedChildDiesAsync(how)));

        checks.Add(("real-sshd", RealSshdAsync));

        var failed = 0;
        foreach (var (name, run) in checks)
        {
            try
            {
                await run();
                Console.WriteLine($"PASS {name}");
            }
            catch (Exception e)
            {
                failed++;
                Console.WriteLine($"FAIL {name}: {e.Message}");
            }
        }
        Console.WriteLine($"{checks.Count - failed} passed; {failed} failed; {checks.Count} total");
        return failed == 0 ? 0 : 1;
    }

    // A stand-in dtssh (this program) starts a fake sshd and is then ended.
    private static async Task TiedChildDiesAsync(string how)
    {
        using var host = StartSelf("--tie", root);
        var line = await host.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20))
            ?? throw new InvalidOperationException("the stand-in host printed nothing");
        var pid = int.Parse(line.Trim());
        try
        {
            Ensure(Alive(pid), "the sshd stand-in isn't running");
            if (how == "terminate") host.Kill(entireProcessTree: false);
            else
            {
                using var kill = Process.Start("kill", ["-" + how, host.Id.ToString()])!;
                await kill.WaitForExitAsync();
            }
            await host.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            await WaitGoneAsync(pid);
        }
        finally
        {
            if (Alive(pid)) try { Process.GetProcessById(pid).Kill(); } catch { }
        }
    }

    // DTSSH_TEST_SSHD_HOME: dtssh home holding portable OpenSSH; DTSSH_TEST_SSHD_FETCH=1
    // downloads it first. Unset in CI.
    private static async Task RealSshdAsync()
    {
        var home = Environment.GetEnvironmentVariable("DTSSH_TEST_SSHD_HOME");
        var saved = Environment.GetEnvironmentVariable("DTSSH_HOME");
        if (!string.IsNullOrEmpty(home)) Environment.SetEnvironmentVariable("DTSSH_HOME", home);
        try { await RealSshdCoreAsync(); }
        finally { Environment.SetEnvironmentVariable("DTSSH_HOME", saved); }
    }

    private static async Task RealSshdCoreAsync()
    {
        string? binary = null;
        if (OperatingSystem.IsWindows())
        {
            if (Environment.GetEnvironmentVariable("DTSSH_TEST_SSHD_FETCH") == "1")
                await PortableSshdInstaller.EnsureAsync();
            binary = PortableSshdInstaller.Installed()?.SshdPath;
        }
        else try { binary = Sshd.SshdPath(); } catch (DtsshException) { }
        if (binary is null)
        {
            Console.WriteLine("  (no sshd installed; only the stand-ins ran)");
            return;
        }
        var key = Ed25519Identity.Generate("dtssh-sshdready");
        var cfg = await Sshd.PrepareAsync(FreePort(), key.PublicLine);
        await cfg.ValidateAsync();
        int pid;
        using (var running = await cfg.StartAsync())
        {
            pid = running.Process.Id;
            Same(await SshdProbe.ProbeAsync(IPAddress.Loopback, cfg.Port, Second), null);
            if (Ipv6Loopback()) Same(await SshdProbe.ProbeAsync(IPAddress.IPv6Loopback, cfg.Port, Second), null);
            Throws(() => SshdProbe.EnsurePortFree(cfg.Port, cfg.PidFile));
        }
        await WaitGoneAsync(pid);
        SshdProbe.EnsurePortFree(cfg.Port);
        Console.WriteLine($"  (real sshd: {binary})");
    }

    // --- child modes ---

    private static async Task<int> HelperAsync(string[] args)
    {
        switch (args)
        {
            case ["--exit", var code]: return int.Parse(code);
            case ["--exit-after", var ms, var code]:
                await Task.Delay(int.Parse(ms));
                return int.Parse(code);
            case ["--sleep"]:
                await Task.Delay(Timeout.Infinite);
                return 0;
            case ["--tie", var dir]:
            {
                // Starts a fake sshd the way `dtssh host` does, then waits to be ended.
                root = dir;
                var (sshd, _) = FakeSshd("banner");
                var running = await sshd.StartAsync();
                Console.Out.WriteLine(running.Process.Id);
                Console.Out.Flush();
                await Task.Delay(Timeout.Infinite);
                return 0;
            }
            // The sshd command line: -D -e -f <config>; the "config" says how to behave.
            case ["-D", "-e", "-f", var config]:
                return await FakeSshdAsync(config);
            default:
                return 2;
        }
    }

    private static async Task<int> FakeSshdAsync(string config)
    {
        var settings = File.ReadAllLines(config)
            .Select(l => l.Split('=', 2)).ToDictionary(p => p[0], p => p[1]);
        File.WriteAllText(settings["marker"], Environment.ProcessId + "\n");
        var port = int.Parse(settings["port"]);
        switch (settings["mode"])
        {
            case "exit":
                return 255;
            case "silent":
            {
                var listener = new TcpListener(IPAddress.Loopback, port);
                listener.Start();
                var held = new List<TcpClient>();
                while (true) held.Add(await listener.AcceptTcpClientAsync());
            }
            default:
            {
                var listener = new TcpListener(IPAddress.Loopback, port);
                listener.Start();
                if (int.TryParse(settings.GetValueOrDefault("exitAfter"), out var ms) && ms > 0)
                    _ = Task.Delay(ms).ContinueWith(_ => Environment.Exit(0));
                while (true)
                {
                    using var client = await listener.AcceptTcpClientAsync();
                    await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes(Banner));
                }
            }
        }
    }

    // --- helpers ---

    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    private static (Sshd Sshd, string Marker) FakeSshd(string mode, int exitAfterMs = 0)
    {
        var dir = Path.Combine(root, "fake-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var port = FreePort();
        var config = Path.Combine(dir, "sshd_config");
        var marker = Path.Combine(dir, "started");
        File.WriteAllText(config, $"mode={mode}\nport={port}\nmarker={marker}\nexitAfter={exitAfterMs}\n");
        return (new Sshd
        {
            Port = port,
            ConfigOut = config,
            BinaryPath = AppHost(),
            PidFile = Path.Combine(dir, "sshd.pid"),
        }, marker);
    }

    private static int FreePort()
    {
        for (var attempt = 0; ; attempt++)
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            var port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            try { SshdProbe.EnsurePortFree(port); return port; }
            catch (DtsshException) when (attempt < 20) { }
        }
    }

    private static bool Ipv6Loopback()
    {
        if (!Socket.OSSupportsIPv6) return false;
        try
        {
            using var s = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
            s.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
            return true;
        }
        catch (SocketException) { return false; }
    }

    // A loopback server that sends `reply` to each connection (null: says nothing).
    private static IDisposable Listen(IPAddress address, int port, string? reply)
    {
        var listener = new TcpListener(address, port);
        listener.Start();
        var held = new List<TcpClient>();
        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    var client = await listener.AcceptTcpClientAsync();
                    lock (held) held.Add(client);
                    if (reply is null) continue;
                    await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes(reply));
                    if (!reply.StartsWith("SSH-", StringComparison.Ordinal) && !reply.Contains("\nSSH-") && !reply.StartsWith("220"))
                        client.Client.Shutdown(SocketShutdown.Send);
                }
            }
            catch { /* stopped */ }
        });
        return new Stop(() =>
        {
            listener.Stop();
            lock (held) foreach (var c in held) c.Dispose();
        });
    }

    private sealed class Stop(Action stop) : IDisposable
    {
        public void Dispose() => stop();
    }

    private static Process StartSelf(params string[] args)
    {
        var psi = new ProcessStartInfo(AppHost())
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        return Process.Start(psi) ?? throw new InvalidOperationException("child did not start");
    }

    private static string AppHost()
    {
        var path = Path.Combine(AppContext.BaseDirectory,
            typeof(Checks).Assembly.GetName().Name + (OperatingSystem.IsWindows() ? ".exe" : ""));
        return File.Exists(path) ? path : throw new FileNotFoundException("The harness's apphost is missing", path);
    }

    private static void Kill(Process p)
    {
        try { if (!p.HasExited) p.Kill(entireProcessTree: true); } catch { }
    }

    private static bool Alive(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            if (p.HasExited) return false;
            // A killed child that hasn't been reaped yet is a zombie, not a running sshd.
            if (OperatingSystem.IsLinux() && File.Exists($"/proc/{pid}/stat"))
            {
                var stat = File.ReadAllText($"/proc/{pid}/stat");
                var state = stat[(stat.LastIndexOf(')') + 2)..].Split(' ')[0];
                if (state is "Z" or "X") return false;
            }
            return true;
        }
        catch (ArgumentException) { return false; }
        catch (InvalidOperationException) { return false; }
        catch (IOException) { return false; }
    }

    private static async Task WaitGoneAsync(int pid)
    {
        var clock = Stopwatch.StartNew();
        while (Alive(pid))
        {
            if (clock.Elapsed > TimeSpan.FromSeconds(10)) throw new InvalidOperationException($"pid {pid} is still running");
            await Task.Delay(100);
        }
    }

    private static DtsshException Throws(Action action)
    {
        try { action(); }
        catch (DtsshException e) { return e; }
        throw new InvalidOperationException("expected a DtsshException");
    }

    private static async Task<DtsshException> ThrowsAsync(Func<Task> action)
    {
        try { await action(); }
        catch (DtsshException e) { return e; }
        throw new InvalidOperationException("expected a DtsshException");
    }

    private static void Same(string? actual, string? expected)
    {
        if (actual != expected) throw new InvalidOperationException($"expected \"{expected}\", got \"{actual}\"");
    }

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern uint SetErrorMode(uint mode);
}
