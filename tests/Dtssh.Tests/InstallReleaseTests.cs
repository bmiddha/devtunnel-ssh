using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Dtssh.Tests;

// scripts/install-release.ps1 on Windows, installing a release served on loopback. The fake CLI
// stands in for dtssh.exe, with the files it needs already in the install folder.
public sealed class InstallReleaseTests
{
    [Theory]
    [InlineData("powershell.exe")] // Windows PowerShell 5.1
    [InlineData("pwsh.exe")]
    public async Task AnUpgradeReplacesARunningDtsshInOneStep(string shell)
    {
        if (!OperatingSystem.IsWindows() || !IsOnPath(shell)) return;
        using var release = new Release();
        (await release.InstallAsync("one", shell)).Succeeded();
        Assert.Equal("one", release.Installed());
        File.SetAttributes(release.Dtssh, FileAttributes.ReadOnly); // which Windows wouldn't replace
        var host = await release.StartHostAsync();
        var upgrading = release.InstallAsync("two", shell);
        var missing = await CountMissingAsync(release.Dtssh, upgrading);
        var upgrade = await upgrading;
        upgrade.Succeeded();
        Assert.Equal("two", release.Installed());
        Assert.True(missing == 0, "for a moment there was no dtssh.exe");
        // The running host keeps its file under another name until it exits and dtssh is installed again.
        const string note = "running dtssh processes keep the previous version until they restart";
        Assert.Contains(note, upgrade.Output);
        var next = await release.InstallAsync("three", shell);
        next.Succeeded();
        Assert.Contains(note, next.Output);
        Assert.False(host.HasExited, "an upgrade ended the host");
        Assert.NotEmpty(release.Leftovers(".old"));
        host.Kill();
        host.WaitForExit();
        var last = await release.InstallAsync("four", shell);
        last.Succeeded();
        Assert.Equal("four", release.Installed());
        Assert.DoesNotContain(note, last.Output);
        Assert.Empty(release.Leftovers());
    }

    // Kills an upgrade right before each statement of the swap in turn, with dtssh running each time.
    [Fact]
    public async Task AKilledUpgradeLeavesAWholeDtssh()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var release = new Release();
        (await release.InstallAsync("0")).Succeeded();
        var (installed, kept, replaced) = ("0", 0, 0);
        for (var statement = 1; ; statement++)
        {
            Assert.True(statement < 50, "every upgrade was killed");
            var host = await release.StartHostAsync();
            var version = statement.ToString();
            var upgrade = await release.InstallAsync(version, setup: Release.AtStatement(statement,
                "Write-Host 'Checksum OK.'", "Get-ChildItem -LiteralPath $dest", "[Diagnostics.Process]::GetCurrentProcess().Kill()"));
            host.Kill();
            host.WaitForExit();
            var now = release.Installed();
            Assert.True(now == installed || now == version, $"killed at statement {statement}, it left version {now}, not {installed} or {version}");
            if (upgrade.Code == 0) break;
            upgrade.Exited(-1);
            if (now == version) replaced++; else kept++;
            installed = now;
        }
        Assert.True(kept > 0 && replaced > 0, $"{kept} kills came before the swap and {replaced} after it");
        // The next install clears up after them, but leaves a recent .new, which another install may
        // need, and other files.
        File.WriteAllText(release.Dtssh + ".mine.old", "");
        string[] keep = [release.Leftovers(".new").First(), release.Dtssh + ".mine.old"];
        foreach (var file in release.Leftovers().Where(f => f != keep[0])) File.SetCreationTimeUtc(file, DateTime.UtcNow.AddHours(-2));
        (await release.InstallAsync("last")).Succeeded();
        Assert.Equal("last", release.Installed());
        Assert.Equal(keep.Order(), release.Leftovers());
    }

    // The other upgrade finishes, and a host starts from it, just as this one is about to replace dtssh.exe.
    [Theory]
    [InlineData("powershell.exe")]
    [InlineData("pwsh.exe")]
    public async Task AnUpgradeCanReplaceWhatAnotherJustInstalled(string shell)
    {
        if (!OperatingSystem.IsWindows() || !IsOnPath(shell)) return;
        using var release = new Release();
        (await release.InstallAsync("one")).Succeeded();
        var first = await release.StartHostAsync();
        const string replace = "& $replace";
        var slow = release.InstallAsync("two", shell, Release.AtStatement(1, replace, replace, Release.Hold("slow")));
        await release.HeldAsync("slow");
        (await release.InstallAsync("three")).Succeeded();
        Assert.Equal("three", release.Installed());
        var second = await release.StartHostAsync();
        release.Go();
        (await slow).Succeeded();
        Assert.Equal("two", release.Installed());
        Assert.False(first.HasExited || second.HasExited, "an upgrade ended a host");
    }

    // In PowerShell 7, Remove-Item can throw when another process deletes the file first.
    [Fact]
    public async Task UpgradesCanClearUpAtTheSameTime()
    {
        if (!OperatingSystem.IsWindows() || !IsOnPath("pwsh.exe")) return;
        using var release = new Release();
        (await release.InstallAsync("one")).Succeeded();
        for (var i = 0; i < 1000; i++) File.WriteAllText($"{release.Dtssh}.{Guid.NewGuid():N}.old", "");
        const string clearUp = "Get-ChildItem -LiteralPath $dest";
        string[] names = ["left", "right"];
        var upgrades = names.Select(n => release.InstallAsync("two", "pwsh.exe", Release.AtStatement(1, clearUp, clearUp, Release.Hold(n)))).ToArray();
        foreach (var name in names) await release.HeldAsync(name);
        release.Go();
        foreach (var upgrade in await Task.WhenAll(upgrades)) upgrade.Succeeded();
        Assert.Equal("two", release.Installed());
        Assert.Empty(release.Leftovers());
    }

    // The .new's path is over Windows' limit of 259 characters here, though dtssh.exe's isn't. .NET's
    // File.Move copes with that, and Visual Basic's MoveFile doesn't.
    [Fact]
    public async Task AnInstallWorksInALongFolder()
    {
        if (!OperatingSystem.IsWindows() || !IsOnPath("pwsh.exe")) return;
        using var release = new Release(folderLength: 220);
        (await release.InstallAsync("one", "pwsh.exe")).Succeeded();
        Assert.Equal("one", release.Installed());
    }

    // Windows refuses to replace a file that's open, as it does a running one on a FAT drive or a network share.
    [Theory]
    [InlineData("powershell.exe")]
    [InlineData("pwsh.exe")]
    public async Task AnUpgradeThatCannotReplaceDtsshLeavesItAlone(string shell)
    {
        if (!OperatingSystem.IsWindows() || !IsOnPath(shell)) return;
        using var release = new Release();
        (await release.InstallAsync("one")).Succeeded();
        ProcessResult upgrade;
        using (new FileStream(release.Dtssh, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            upgrade = await release.InstallAsync("two", shell);
        upgrade.Exited(1);
        Assert.Contains("Could not replace", upgrade.Error);
        Assert.Equal("one", release.Installed());
        Assert.Empty(release.Leftovers());
    }

    private static bool IsOnPath(string program) =>
        Environment.GetEnvironmentVariable("PATH")!.Split(';').Any(folder => File.Exists(Path.Combine(folder, program)));

    // Lists the folder again and again, since File.Exists would open the file, which Windows then
    // refuses to replace. One thread can miss a gap of a few microseconds.
    private static async Task<int> CountMissingAsync(string path, Task until) =>
        (await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Factory.StartNew(() =>
        {
            var missing = 0;
            while (!until.IsCompleted)
                if (!Directory.EnumerateFiles(Path.GetDirectoryName(path)!, Path.GetFileName(path)).Any()) missing++;
            return missing;
        }, TaskCreationOptions.LongRunning)))).Sum();

    private sealed class Release : IDisposable
    {
        private static readonly string Script = Path.Combine(TestScope.Repository(), "scripts", "install-release.ps1");
        private readonly TestScope scope = new();
        private readonly TcpListener server = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource stop = new();
        private readonly List<Process> hosts = [];
        private readonly List<Task> installs = [];
        private readonly List<Task> answers = [];
        private readonly Task serving;
        private byte[] exe = [];

        public string Root => scope.Root;
        public string Folder { get; }
        public string Dtssh => Path.Combine(Folder, "dtssh.exe");

        public Release(int folderLength = 0)
        {
            // PowerShell can take brackets as a pattern.
            Folder = Path.Combine(Root, "a folder [with brackets]").PadRight(folderLength, 'x');
            Directory.CreateDirectory(Folder);
            foreach (var file in Directory.GetFiles(Path.GetDirectoryName(scope.CliPath)!))
                File.Copy(file, Path.Combine(Folder, Path.GetFileName(file)));
            server.Start();
            serving = ServeAsync();
        }

        // Releases a version, the fake CLI with that text after it, and installs it: with the README's
        // command, or after setup, from the script. Relative to a folder other than the process's own.
        public Task<ProcessResult> InstallAsync(string version, string shell = "powershell.exe", string? setup = null)
        {
            exe = [.. File.ReadAllBytes(scope.CliPath), .. Encoding.ASCII.GetBytes(version)];
            var command = "Set-Location -LiteralPath $env:DTSSH_TEST_ROOT; " +
                (setup is null ? "irm $env:BASE_URL/install-release.ps1 | iex" : setup + "; & $env:DTSSH_TEST_SCRIPT");
            var install = TestScope.Execute(shell, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command], new Dictionary<string, string>
            {
                ["BASE_URL"] = $"http://{server.LocalEndpoint}",
                ["PREFIX"] = Path.GetFileName(Folder),
                ["RID"] = "win-x64",
                ["TEMP"] = Root, // a killed installer leaves its download there
                ["TMP"] = Root,
                ["DTSSH_TEST_ROOT"] = Root,
                ["DTSSH_TEST_SCRIPT"] = Script,
                // Tests run from PowerShell 7 would otherwise hand its modules to Windows PowerShell.
                ["PSModulePath"] = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "Modules"),
            });
            installs.Add(install);
            return install;
        }

        // Setup that takes an action right before the nth statement run from one line to another.
        public static string AtStatement(int n, string from, string to, string action) =>
            $"Set-PSBreakpoint -Script $env:DTSSH_TEST_SCRIPT -Line ({Line(from)}..{Line(to)}) -Action {{ if (++$global:statement -eq {n}) {{ {action} }} }} | Out-Null";

        // An action that waits for Go, and the wait until the installer has reached it.
        public static string Hold(string name) =>
            $"New-Item \"$env:DTSSH_TEST_ROOT\\{name}\" | Out-Null; while (-not (Test-Path -LiteralPath \"$env:DTSSH_TEST_ROOT\\go\")) {{ Start-Sleep -Milliseconds 20 }}";
        public Task HeldAsync(string name) => HostStartupTests.AppearsAsync(Path.Combine(Root, name));
        public void Go() => File.WriteAllText(Path.Combine(Root, "go"), "");

        private static int Line(string text)
        {
            var lines = File.ReadAllLines(Script);
            Assert.Single(lines, l => l.Contains(text));
            return Array.FindIndex(lines, l => l.Contains(text)) + 1;
        }

        // The version in dtssh.exe, which has to be there, and whole.
        public string Installed()
        {
            var (bytes, cli) = (File.ReadAllBytes(Dtssh), File.ReadAllBytes(scope.CliPath));
            Assert.True(bytes.AsSpan().StartsWith(cli), "dtssh.exe isn't whole");
            return Encoding.ASCII.GetString(bytes.AsSpan(cli.Length));
        }

        public string[] Leftovers(string extension = "") =>
            Directory.GetFiles(Folder).Where(f => f.StartsWith(Dtssh + ".") && f.EndsWith(extension)).Order().ToArray();

        // Runs the installed dtssh.exe until something ends it, or the test does.
        public async Task<Process> StartHostAsync()
        {
            var log = Path.Combine(Root, "host-" + hosts.Count);
            var start = new ProcessStartInfo(Dtssh, "host") { UseShellExecute = false, CreateNoWindow = true };
            start.Environment["DTSSH_FAKE_STATE"] = scope.StatePath;
            start.Environment["DTSSH_FAKE_LOG"] = log;
            start.Environment["DTSSH_FAKE_HOLD"] = "host";
            var host = Process.Start(start)!;
            hosts.Add(host);
            await HostStartupTests.AppearsAsync(log + ".held");
            return host;
        }

        // Plain sockets, since a download from HttpListener sometimes never finished, in CI and on two VMs.
        private async Task ServeAsync()
        {
            while (!stop.IsCancellationRequested)
            {
                try { answers.Add(AnswerAsync(await server.AcceptTcpClientAsync(stop.Token))); }
                catch (Exception e) when (e is SocketException or OperationCanceledException) { } // a client that left again, or stop
            }
        }

        private async Task AnswerAsync(TcpClient client)
        {
            using var _ = client;
            try
            {
                var stream = client.GetStream();
                using var request = new StreamReader(stream);
                var path = (await request.ReadLineAsync(stop.Token))?.Split(' ').ElementAtOrDefault(1);
                while (!string.IsNullOrEmpty(await request.ReadLineAsync(stop.Token))) { }
                byte[] body = path switch
                {
                    "/install-release.ps1" => File.ReadAllBytes(Script),
                    "/dtssh-win-x64.exe" => exe,
                    "/SHA256SUMS.txt" => Encoding.ASCII.GetBytes(Convert.ToHexString(SHA256.HashData(exe)) + "  dtssh-win-x64.exe\n"),
                    _ => [],
                };
                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n" +
                    $"Content-Length: {body.Length}\r\nConnection: close\r\n\r\n"), stop.Token);
                await stream.WriteAsync(body, stop.Token);
            }
            catch (Exception e) when (e is IOException or OperationCanceledException) { } // the client left, or stop
        }

        public void Dispose()
        {
            // A test that failed can leave an installer waiting for Go.
            Go();
            try { Task.WaitAll([.. installs]); } catch (AggregateException) { }
            foreach (var host in hosts)
                using (host) { host.Kill(); host.WaitForExit(); }
            stop.Cancel();
            serving.Wait();
            Task.WaitAll([.. answers]);
            server.Stop();
            if (File.Exists(Dtssh)) File.SetAttributes(Dtssh, FileAttributes.Normal); // or it can't be deleted
            scope.Dispose();
        }
    }
}
