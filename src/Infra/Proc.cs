using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;

namespace Dtssh.Infra;

// Result of running an external process.
internal readonly record struct ProcResult(int ExitCode, string Stdout, string Stderr)
{
    public bool Ok => ExitCode == 0;
    public string StdoutTrim => Stdout.Trim();
    public string StderrTrim => Stderr.Trim();
}

internal static class Proc
{
    // How long output may stay open once its process has exited. What the process wrote is read
    // within moments, so output still open after this is most likely held by something the process
    // started, such as a daemon. Tests change it.
    internal static TimeSpan DrainLimit { get; set; } = TimeSpan.FromSeconds(5);

    // The programs already warned about: a host lists requests every minute, into a log that
    // nothing rotates.
    private static readonly ConcurrentDictionary<string, bool> LeftOpen = new();

    // Runs an executable with an empty stdin, capturing stdout/stderr. Never throws on
    // non-zero exit. Once cancelled, it doesn't start, or is killed after `grace`. Anything it
    // leaves running delays the result by DrainLimit at most.
    public static async Task<ProcResult> RunAsync(
        string file, IReadOnlyList<string> args, CancellationToken ct = default, TimeSpan grace = default)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = OperatingSystem.IsWindows(),
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        Log.Debugf("exec: {0} ({1} arguments; values omitted)", file, args.Count);
        using var p = new Process { StartInfo = psi };
        ct.ThrowIfCancellationRequested();
        p.Start();
        // Give the child an empty stdin rather than ours: under `dtssh proxy`, ours is ssh's
        // connection, and a child that read it would take bytes meant for the SSH session.
        // Nothing run through here needs input; RunInteractiveAsync is for commands that do.
        p.StandardInput.Close();
        // Not BeginOutputReadLine: with it, WaitForExitAsync waits for the output to end too, and
        // an unfinished last line isn't passed on until then.
        using var stdout = new Capture(p.StandardOutput);
        using var stderr = new Capture(p.StandardError);
        try
        {
            try { await p.WaitForExitAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (grace != TimeSpan.Zero)
            {
                using var late = new CancellationTokenSource(grace);
                await p.WaitForExitAsync(late.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            TryKillTree(p);
            await p.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }
        // Then wait for the output to end, within the limit. A cancel ends this wait too, except for
        // a call with a grace: its caller needs the result, such as a new tunnel's ID.
        try
        {
            await Task.WhenAll(stdout.Ended, stderr.Ended)
                .WaitAsync(DrainLimit, grace == TimeSpan.Zero ? ct : CancellationToken.None).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // Go on with what was read. All the process wrote was in the pipe before it exited.
            WarnLeftOpen(file);
        }
        return new ProcResult(p.ExitCode, stdout.Text, stderr.Text);
    }

    private static void WarnLeftOpen(string file)
    {
        if (!LeftOpen.TryAdd(file, true)) return;
        try
        {
            Console.Error.WriteLine($"dtssh: warning: {Path.GetFileName(file)} exited, but its output is still open, " +
                $"probably in something it started; dtssh went on after {DrainLimit.TotalSeconds:0} seconds");
        }
        catch (IOException) { } // a full log mustn't cost the caller its result
    }

    // Reads a stream until it ends or this is disposed, even in the middle of a read.
    private sealed class Capture : IDisposable
    {
        private readonly StreamReader stream;
        private readonly MemoryStream bytes = new();
        private readonly CancellationTokenSource stop = new();

        public Capture(StreamReader stream)
        {
            this.stream = stream;
            // On the pool, or a stream that always has more would keep the caller until it ran dry.
            Ended = Task.Run(ReadAsync);
        }

        public Task Ended { get; }

        // What came so far, line by line. Any line ending counts, and each line gets the platform's.
        public string Text
        {
            get
            {
                string text;
                lock (bytes) text = stream.CurrentEncoding.GetString(bytes.GetBuffer(), 0, (int)bytes.Length);
                var lines = new StringBuilder();
                for (var reader = new StringReader(text); reader.ReadLine() is { } line;) lines.AppendLine(line);
                return lines.ToString();
            }
        }

        public void Dispose()
        {
            // Closing the stream alone doesn't end a read on Windows.
            stop.Cancel();
            stream.Dispose();
        }

        private async Task ReadAsync()
        {
            var buffer = new byte[4096];
            try
            {
                // Not through the StreamReader: after a read that fills its buffer, it can wait for the
                // next one before it returns any of it.
                int count;
                while ((count = await stream.BaseStream.ReadAsync(buffer, stop.Token).ConfigureAwait(false)) > 0)
                    lock (bytes) bytes.Write(buffer, 0, count);
            }
            // A broken pipe has ended, and once this is disposed, any error is just the read stopping.
            catch (Exception e) when (e is IOException || stop.IsCancellationRequested) { }
        }
    }

    // Runs an executable with inherited stdio (for interactive flows like login).
    public static async Task<int> RunInteractiveAsync(
        string file, IReadOnlyList<string> args, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = false };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = new Process { StartInfo = psi };
        p.Start();
        try
        {
            await p.WaitForExitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            TryKillTree(p);
            await p.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }
        return p.ExitCode;
    }

    private static void TryKillTree(Process process)
    {
        try
        {
            if (!process.HasExited)
                ChildLifetime.KillTree(process);
        }
        catch (InvalidOperationException)
        {
            // The process exited between the HasExited check and Kill.
        }
    }

    // Spawns a long-running child process, streaming its stderr to our stderr with
    // a prefix (used for the dedicated sshd). The returned Process is owned by the
    // caller, which must kill it on shutdown.
    public static Process Spawn(
        string file,
        IReadOnlyList<string> args,
        string stderrPrefix,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = OperatingSystem.IsWindows(),
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        if (environment is not null)
            foreach (var (key, value) in environment)
                psi.Environment[key] = value;

        Log.Debugf("spawn: {0} ({1} arguments; values omitted)", file, args.Count);
        var p = new Process { StartInfo = psi };
        p.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is not null) Console.Error.WriteLine(stderrPrefix + e.Data);
        };
        p.Start();
        p.BeginErrorReadLine();
        return p;
    }

    // Resolves an executable name against PATH (adding platform extensions on
    // Windows), mirroring exec.LookPath. Returns null if not found.
    public static string? Which(string name)
    {
        if (name.Contains(Path.DirectorySeparatorChar) || name.Contains('/'))
            return File.Exists(name) ? name : null;

        var pathVar = Environment.GetEnvironmentVariable("PATH") ?? "";
        var dirs = pathVar.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);
        var exts = OperatingSystem.IsWindows()
            ? (Environment.GetEnvironmentVariable("PATHEXT") ?? ".EXE;.CMD;.BAT")
                .Split(';', StringSplitOptions.RemoveEmptyEntries)
            : new[] { "" };

        foreach (var dir in dirs)
        {
            foreach (var ext in exts)
            {
                var candidate = Path.Combine(dir, name + ext);
                if (File.Exists(candidate)) return candidate;
            }
        }
        return null;
    }
}
