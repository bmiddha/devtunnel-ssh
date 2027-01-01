using System.Buffers.Binary;
using System.Diagnostics;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Keys;
using Dtssh.Ssh;
using FakeDevtunnel;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Dtssh.Tests;

internal sealed class TestScope : IDisposable
{
    private readonly string? oldHome = Environment.GetEnvironmentVariable("DTSSH_HOME");
    private readonly string? oldConfig = Environment.GetEnvironmentVariable("DTSSH_SSH_CONFIG");
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "dtssh-tests-" + Guid.NewGuid().ToString("N"));
    public string StatePath => Path.Combine(Root, "service.json");
    public string LogPath => Path.Combine(Root, "calls.jsonl");
    public string CliPath => Path.Combine(Root, "tools", Path.GetFileName(FakeCli()));

    public TestScope()
    {
        Directory.CreateDirectory(Root);
        // Tests expect a private root whatever the umask or group.
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(Root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        // Build trees may be writable by other users. Run the fake from a private fixture.
        var tools = Path.GetDirectoryName(CliPath)!;
        PrivateFiles.EnsureDirectory(tools);
        foreach (var file in Directory.GetFiles(Path.GetDirectoryName(FakeCli())!, "FakeDevtunnel*"))
        {
            var copy = Path.Combine(tools, Path.GetFileName(file));
            File.Copy(file, copy);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(copy, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        }
        new SimulationState().Save(StatePath);
        UseRole("unit");
    }

    public string Home(string role) => Path.Combine(Root, role);
    public string Profile(string role) => Path.Combine(Home(role), "profile");
    public string Config(string role) => Path.Combine(Home(role), "ssh config");

    public void UseRole(string role)
    {
        Environment.SetEnvironmentVariable("DTSSH_HOME", Home(role));
        Environment.SetEnvironmentVariable("DTSSH_SSH_CONFIG", Config(role));
    }

    public SshConfigFile.Entry Entry(string alias = "dt-test", string? hostKey = null) => new()
    {
        Alias = alias,
        User = @"DOMAIN\user",
        Port = 2222,
        TunnelId = "sample-tunnel.usw2",
        IdentityFile = KeyStore.ClientIdentityPath,
        HostPublicKey = hostKey ?? Key(1),
        DtsshBin = Path.Combine(Root, "directory with spaces", "dtssh"),
    };

    public static string Key(byte value)
    {
        var blob = new byte[51];
        BinaryPrimitives.WriteUInt32BigEndian(blob, 11);
        "ssh-ed25519"u8.CopyTo(blob.AsSpan(4));
        BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(15), 32);
        blob.AsSpan(19).Fill(value);
        return "ssh-ed25519 " + Convert.ToBase64String(blob);
    }

    public void AddHost(string id, string key, string alias = "dt-test")
    {
        var state = SimulationState.Load(StatePath);
        state.Tunnels.Add(new SimulatedTunnel
        {
            TunnelId = id,
            Description = new Discover.Meta(alias, 2222, "testuser", key, "test-host").Encode(),
            Labels = new[] { Discover.Label },
            HostConnections = 1,
        });
        state.Save(StatePath);
    }

    public async Task<ProcessResult> Run(string role, params string[] args)
    {
        Assert.True(File.Exists(Binary()), "Missing dtssh build: " + Binary());
        Assert.True(File.Exists(FakeCli()), "Missing fake CLI build: " + FakeCli());
        var environment = new Dictionary<string, string>
        {
            ["DTSSH_HOME"] = Home(role),
            ["DTSSH_SSH_CONFIG"] = Config(role),
            ["DTSSH_SSH_AUTHORIZED_KEYS"] = Path.Combine(Profile(role), ".ssh", "authorized_keys"),
            [OperatingSystem.IsWindows() ? "USERPROFILE" : "HOME"] = Home(role),
            ["DTSSH_DEVTUNNEL"] = CliPath,
            ["DTSSH_FAKE_STATE"] = StatePath,
            ["DTSSH_FAKE_LOG"] = LogPath,
            ["DTSSH_FAKE_FAIL"] = FailOperations,
            ["DTSSH_DEBUG"] = "1",
            ["DTSSH_DIRECT"] = "",
        };
        if (SearchPath is not null) environment["PATH"] = SearchPath;
        return await Execute(Binary(), args, environment);
    }

    // Comma-separated fake CLI operations that should fail, such as "list".
    public string FailOperations { get; set; } = "";

    // PATH for dtssh, to hide a tool such as ssh; null keeps the test runner's.
    public string? SearchPath { get; set; }

    public void RemoveTunnel(string id)
    {
        var state = SimulationState.Load(StatePath);
        Assert.Equal(1, state.Tunnels.RemoveAll(t => t.TunnelId == id));
        state.Save(StatePath);
    }

    // The fake CLI's calls so far, by operation name. It may be logging another.
    public List<string> Calls() => File.Exists(LogPath)
        ? HostStartupTests.ReadShared(LogPath).Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => System.Text.Json.JsonDocument.Parse(l).RootElement[0].GetString()!).ToList()
        : new List<string>();

    // Points in-process dtssh code at the fake CLI, as a child dtssh gets from Run, for code
    // that only runs inside a long-lived process (such as the host's automatic approval).
    // Restores the environment when disposed.
    public IDisposable InProcess(string role)
    {
        var names = new[] { "DTSSH_DEVTUNNEL", "DTSSH_FAKE_STATE", "DTSSH_FAKE_LOG", "DTSSH_FAKE_FAIL", "DTSSH_FAKE_HOLD", "DTSSH_FAKE_TOKEN" };
        var old = names.ToDictionary(n => n, Environment.GetEnvironmentVariable);
        UseRole(role);
        Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", CliPath);
        Environment.SetEnvironmentVariable("DTSSH_FAKE_STATE", StatePath);
        Environment.SetEnvironmentVariable("DTSSH_FAKE_LOG", LogPath);
        Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "");
        // Never let an in-process call reach a real devtunnel CLI.
        Assert.Equal(CliPath, Auth.DevtunnelCli.Binary());
        return new Restore(() =>
        {
            foreach (var (name, value) in old) Environment.SetEnvironmentVariable(name, value);
        });
    }

    private sealed class Restore(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    private static string Configuration => new DirectoryInfo(AppContext.BaseDirectory).Parent!.Name;
    private static string Extension => OperatingSystem.IsWindows() ? ".exe" : "";

    internal static string Binary() => Environment.GetEnvironmentVariable("DTSSH_TEST_BINARY") ??
        Path.Combine(Repository(), "bin", Configuration, "net10.0", "dtssh" + Extension);

    public static string FakeCli() => Path.Combine(Repository(), "tests", "FakeDevtunnel", "bin", Configuration,
        "net10.0", "FakeDevtunnel" + Extension);

    public static async Task<ProcessResult> Execute(
        string binary, IReadOnlyList<string> args, IReadOnlyDictionary<string, string>? environment = null)
    {
        var start = new ProcessStartInfo(binary)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        if (environment is not null)
            foreach (var pair in environment) start.Environment[pair.Key] = pair.Value;
        using var process = Process.Start(start) ?? throw new InvalidOperationException("process did not start");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try { await process.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            throw;
        }
        return new ProcessResult(process.ExitCode, await stdout, await stderr);
    }

    internal static string Repository()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
            if (File.Exists(Path.Combine(directory.FullName, "Dtssh.csproj"))) return directory.FullName;
        throw new DirectoryNotFoundException("test repository not found");
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("DTSSH_HOME", oldHome);
        Environment.SetEnvironmentVariable("DTSSH_SSH_CONFIG", oldConfig);
        // Windows can briefly keep the CLI or an sshd DLL mapped after shutdown.
        for (var attempt = 0; ; attempt++)
        {
            try { Directory.Delete(Root, recursive: true); break; }
            catch (Exception e) when (OperatingSystem.IsWindows() && attempt < 8 &&
                (e is UnauthorizedAccessException || e is IOException && (e.HResult & 0xffff) == 32))
            { Thread.Sleep(50); }
        }
    }
}

internal sealed record ProcessResult(int Code, string Output, string Error)
{
    public void Succeeded() => Assert.True(Code == 0, $"exit={Code}\nstdout:\n{Output}\nstderr:\n{Error}");
    public void Failed() => Assert.True(Code != 0, $"unexpected success:\n{Output}\n{Error}");
    public void Exited(int code) => Assert.True(Code == code, $"exit={Code}, expected {code}\nstdout:\n{Output}\nstderr:\n{Error}");
}
