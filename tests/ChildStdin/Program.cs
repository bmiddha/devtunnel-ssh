using System.Diagnostics;
using System.Reflection;
using Dtssh.Infra;

// Under `dtssh proxy`, dtssh's stdin is ssh's connection. The processes dtssh runs through
// Proc.RunAsync, such as the devtunnel CLI, must get none of it. This program plays three
// parts: the checks; a parent standing in for `dtssh proxy`, whose stdin holds ssh's first
// bytes and stays open, as ssh keeps it; and the child the parent runs, which counts the
// bytes on its stdin. No Dev Tunnel, SSH server or sign-in is needed.
internal static class Program
{
    private const string SshBanner = "SSH-2.0-OpenSSH_9.9\r\n";

    private static async Task<int> Main(string[] args)
    {
        switch (args)
        {
            case ["--count-stdin"]:
                Console.WriteLine(CountStdin());
                return 0;
            case ["--parent"]:
                return await RunParentAsync();
            case []:
                break;
            default:
                return 2;
        }

        var checks = new List<(string Name, Func<Task> Run)>
        {
            // The control: the counter sees bytes that are there.
            ("counter-reads-stdin", async () =>
            {
                var output = await RunSelfAsync("--count-stdin", keepStdinOpen: false);
                Ensure(output == SshBanner.Length.ToString(), $"counted \"{output}\"");
            }),
            ("child-gets-empty-stdin", async () =>
            {
                var output = await RunSelfAsync("--parent", keepStdinOpen: true);
                Ensure(output == $"child read 0 bytes; parent kept {SshBanner.Length}", output);
            }),
        };

        var failures = 0;
        foreach (var (name, run) in checks)
        {
            try { await run(); Console.WriteLine($"PASS {name}"); }
            catch (Exception e) { failures++; Console.Error.WriteLine($"FAIL {name}: {e.Message}"); }
        }
        Console.WriteLine($"{checks.Count - failures} passed; {failures} failed; {checks.Count} total");
        return failures == 0 ? 0 : 1;
    }

    // Reads stdin to its end. Given the parent's own stdin, which stays open, this waits until
    // the parent gives up on it.
    private static long CountStdin()
    {
        using var input = Console.OpenStandardInput();
        var buffer = new byte[4096];
        long total = 0;
        int read;
        while ((read = input.Read(buffer)) > 0) total += read;
        return total;
    }

    // Runs the counting child through Proc.RunAsync, then checks that ssh's bytes are still on
    // its own stdin for the SSH session.
    private static async Task<int> RunParentAsync()
    {
        var (file, prefix) = Self();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        ProcResult child;
        try { child = await Proc.RunAsync(file, [.. prefix, "--count-stdin"], timeout.Token); }
        catch (OperationCanceledException)
        {
            Console.WriteLine("the child was still reading the parent's stdin after 10 seconds");
            return 0;
        }
        using var input = Console.OpenStandardInput();
        var kept = input.Read(new byte[4096]);
        Console.WriteLine($"child read {child.StdoutTrim} bytes; parent kept {kept}");
        return 0;
    }

    // Starts this program with ssh's banner on its stdin, and returns what it printed.
    private static async Task<string> RunSelfAsync(string mode, bool keepStdinOpen)
    {
        var (file, prefix) = Self();
        var start = new ProcessStartInfo(file)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var arg in prefix) start.ArgumentList.Add(arg);
        start.ArgumentList.Add(mode);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Process did not start");
        await process.StandardInput.WriteAsync(SshBanner);
        await process.StandardInput.FlushAsync();
        if (!keepStdinOpen) process.StandardInput.Close();
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try { await process.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            throw new TimeoutException($"{mode} did not finish");
        }
        // ssh closes its end only once the proxy is done with it.
        process.StandardInput.Close();
        var errors = (await stderr).Trim();
        Ensure(process.ExitCode == 0 && errors.Length == 0, $"{mode}: exit={process.ExitCode}, stderr={errors}");
        return (await stdout).Trim();
    }

    private static (string File, string[] Prefix) Self()
    {
        var path = Environment.ProcessPath ?? throw new InvalidOperationException("Process path is unavailable");
        return Path.GetFileNameWithoutExtension(path).Equals("dotnet", StringComparison.OrdinalIgnoreCase)
            ? (path, [Assembly.GetExecutingAssembly().Location])
            : (path, []);
    }

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
