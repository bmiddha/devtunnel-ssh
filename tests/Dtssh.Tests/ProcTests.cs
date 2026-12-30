using System.Diagnostics;
using Dtssh.Auth;
using Dtssh.Infra;
using FakeDevtunnel;

namespace Dtssh.Tests;

// Runs of a CLI that exits and leaves a process behind, which still has the CLI's output open. It
// isn't the CLI's child by then, so killing the CLI's tree doesn't reach it either. Each function
// called here runs the CLI once: one that went on to a second call after its test had timed out
// would find this user's own CLI.
public sealed class ProcTests : IAsyncLifetime
{
    private readonly TestScope scope = new();
    private readonly IDisposable cli;
    private readonly TimeSpan limit = Proc.DrainLimit;
    private readonly TextWriter original = Console.Error;
    private readonly StringWriter errors = new();
    private Task run = Task.CompletedTask;

    public ProcTests()
    {
        cli = scope.InProcess("unit");
        Console.SetError(TextWriter.Synchronized(errors));
    }

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        // Lets whatever is still running end by itself.
        File.WriteAllText(scope.LogPath + ".go", "");
        File.WriteAllText(scope.LogPath + ".end", "");
        await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(10)));
        for (var clock = Stopwatch.StartNew(); LeftBehind() > 0 && clock.Elapsed < TimeSpan.FromSeconds(10);)
            await Task.Delay(20);
        Console.SetError(original);
        Proc.DrainLimit = limit;
        Environment.SetEnvironmentVariable("DTSSH_FAKE_LEAVE", null);
        Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", null);
        cli.Dispose();
        scope.Dispose();
    }

    // The reply to create is the only place a new tunnel's ID appears.
    [Fact]
    public async Task ACallReturnsItsReplyWithoutWaitingForWhatItLeftBehind()
    {
        Environment.SetEnvironmentVariable("DTSSH_FAKE_LEAVE", "create,delete");
        Proc.DrainLimit = TimeSpan.FromSeconds(1);
        var create = DevtunnelCli.CreateRecordAsync(["dtssh"], "test");
        run = create;
        Assert.Equal("test-1.usw2", await create.WaitAsync(TimeSpan.FromSeconds(20)));
        run = DevtunnelCli.DeleteAsync("test-1.usw2");
        await run.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.Equal(["create", "delete"], scope.Calls());
        Assert.Equal(2, LeftBehind());
        // Said once, though both calls waited.
        Assert.Equal($"dtssh: warning: {Path.GetFileName(scope.CliPath)} exited, but its output is still open, " +
            "probably in something it started; dtssh went on after 1 seconds", Assert.Single(Warnings()));
    }

    [Fact]
    public async Task AWarningThatCannotBeWrittenCostsNothingElse()
    {
        Environment.SetEnvironmentVariable("DTSSH_FAKE_LEAVE", "create");
        Proc.DrainLimit = TimeSpan.FromMilliseconds(500);
        var log = new FullLog();
        Console.SetError(log);
        var create = DevtunnelCli.CreateRecordAsync(["dtssh"], "test");
        run = create;
        Assert.Equal("test-1.usw2", await create.WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.Equal(1, log.Refused);
    }

    private sealed class FullLog : StringWriter
    {
        public int Refused { get; private set; }

        public override void WriteLine(string? value)
        {
            if (value?.StartsWith("dtssh: warning:", StringComparison.Ordinal) != true) return;
            Refused++;
            throw new IOException("the disk is full");
        }
    }

    // A host makes such a call every minute. Only Windows keeps a thread on each read.
    [Fact]
    public async Task ACallLeavesNoThreadReadingWhatItLeftBehind()
    {
        Environment.SetEnvironmentVariable("DTSSH_FAKE_LEAVE", "show");
        Proc.DrainLimit = TimeSpan.FromMilliseconds(500);
        var before = BusyThreads();
        for (var i = 0; i < 5; i++)
        {
            var call = Proc.RunAsync(scope.CliPath, ["show", "gone.usw2"]);
            run = call;
            await call.WaitAsync(TimeSpan.FromSeconds(20));
        }
        for (var clock = Stopwatch.StartNew(); BusyThreads() > before + 2; await Task.Delay(20))
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"{BusyThreads()} threads are busy; before, {before} were");
        Assert.Equal(5, LeftBehind());
    }

    private static int BusyThreads()
    {
        ThreadPool.GetMaxThreads(out var most, out _);
        ThreadPool.GetAvailableThreads(out var available, out _);
        return most - available;
    }

    [Fact]
    public async Task AnyLineEndingEndsALine()
    {
        new SimulationState { ListReply = "one\rtwo\r\nthree\nfour" }.Save(scope.StatePath);
        var call = Proc.RunAsync(scope.CliPath, ["list"]);
        run = call;
        Assert.Equal(string.Join(Environment.NewLine, "one", "two", "three", "four", ""), (await call.WaitAsync(TimeSpan.FromSeconds(20))).Stdout);
    }

    [Fact]
    public async Task AFailedCallStillSaysWhy()
    {
        Environment.SetEnvironmentVariable("DTSSH_FAKE_LEAVE", "show");
        Proc.DrainLimit = TimeSpan.FromSeconds(1);
        var show = DevtunnelCli.ShowRequiredAsync("gone.usw2");
        run = show;
        var e = await Assert.ThrowsAsync<DtsshException>(() => show.WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.Contains("test resource not found", e.Message);
        Assert.Equal(1, LeftBehind());
    }

    [Fact]
    public async Task OutputThatEndsWithinTheLimitIsReadToItsEnd()
    {
        Proc.DrainLimit = TimeSpan.FromSeconds(30);
        var (call, create) = await HeldCreateAsync(default, default);
        Finish(create);
        await Task.Delay(300);
        Assert.False(call.IsCompleted, "it didn't wait for the rest of the output");
        File.WriteAllText(scope.LogPath + ".end", "");
        var result = await call.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(result.Ok);
        Assert.Contains("test-1.usw2", result.Stdout);
        Assert.EndsWith("last words", result.StdoutTrim);
        Assert.Equal("last error", result.StderrTrim);
        Assert.Empty(Warnings());
    }

    [Theory]
    [InlineData(false)] // while create runs, so it's killed
    [InlineData(true)] // once create has exited, so there's nothing to kill
    public async Task ACancelledCallDoesNotWaitForWhatItLeftBehind(bool finished)
    {
        Proc.DrainLimit = Timeout.InfiniteTimeSpan;
        using var cancel = new CancellationTokenSource();
        var (call, create) = await HeldCreateAsync(cancel.Token, default);
        if (finished) Finish(create);
        await Task.Delay(300);
        Assert.False(call.IsCompleted);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.True(create.WaitForExit(5000), "create is still running");
        Assert.Equal(1, LeftBehind());
    }

    // A tunnel or a key that's been made is no use without the result.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ACancelledCallWithAGraceStillReturnsItsReply(bool finished)
    {
        Proc.DrainLimit = TimeSpan.FromSeconds(2);
        using var cancel = new CancellationTokenSource();
        var (call, create) = await HeldCreateAsync(cancel.Token, Timeout.InfiniteTimeSpan);
        if (finished) Finish(create);
        await Task.Delay(300);
        cancel.Cancel();
        if (!finished) Finish(create);
        var result = await call.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(result.Ok);
        Assert.Contains("test-1.usw2", result.Stdout);
        Assert.Equal(1, LeftBehind());
    }

    // Starts a create that leaves a process behind, and returns once it has, with create still running.
    private async Task<(Task<ProcResult> Call, Process Create)> HeldCreateAsync(CancellationToken ct, TimeSpan grace)
    {
        Environment.SetEnvironmentVariable("DTSSH_FAKE_LEAVE", "create");
        Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", "create");
        var call = Proc.RunAsync(scope.CliPath, ["create", "-j"], ct, grace);
        run = call;
        for (var clock = Stopwatch.StartNew(); !File.Exists(scope.LogPath + ".held"); await Task.Delay(20))
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20) && !call.IsCompleted, "create didn't start");
        return (call, Process.GetProcessById(int.Parse(ReadShared(scope.LogPath + ".held"))));
    }

    private void Finish(Process create)
    {
        File.WriteAllText(scope.LogPath + ".go", "");
        Assert.True(create.WaitForExit(10000), "create didn't finish");
    }

    // Without what DTSSH_DEBUG adds.
    private string[] Warnings() => errors.ToString().Split('\n', StringSplitOptions.TrimEntries)
        .Where(l => l.StartsWith("dtssh: warning:", StringComparison.Ordinal)).ToArray();

    // How many of the processes left behind are still running.
    private int LeftBehind() => Directory.GetFiles(scope.Root, Path.GetFileName(scope.LogPath) + ".left-*").Length;

    // Shared with whoever is still writing or renaming it.
    private static string ReadShared(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return new StreamReader(stream).ReadToEnd();
    }
}
