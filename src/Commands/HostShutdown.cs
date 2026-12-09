using System.Diagnostics;

namespace Dtssh.Commands;

internal static class HostShutdown
{
    // A stop signal reaches sshd and dtssh together; this much lag still counts as a clean stop.
    internal static TimeSpan ExitGrace { get; set; } = TimeSpan.FromSeconds(1);

    // Also returns, without stopping, once `dependency` (sshd) exits.
    internal static Task<bool> WaitForShutdownAsync(
        Func<Task, CancellationToken, Task> wait, CancellationTokenSource cts, Process? dependency)
    {
        if (dependency is null) return WaitForShutdownAsync(wait, cts);
        var exited = dependency.WaitForExitAsync();
        return WaitForShutdownAsync((stop, ct) => wait(StopOrExitAsync(stop, exited), ct), cts);
    }

    private static async Task StopOrExitAsync(Task stop, Task exited)
    {
        if (await Task.WhenAny(stop, exited).ConfigureAwait(false) == exited)
            await Task.WhenAny(stop, Task.Delay(ExitGrace)).ConfigureAwait(false);
    }

    internal static async Task<bool> WaitForShutdownAsync(
        Func<Task, CancellationToken, Task> wait, CancellationTokenSource cts)
    {
        var signalLock = new object();
        var closed = false;
        var stopping = false;
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnSignal(object? _, EventArgs __)
        {
            lock (signalLock)
            {
                if (closed || stopping) return;
                stopping = true;
                Console.Error.WriteLine("\ndtssh: tunnel host stopped.");
                cts.Cancel();
                done.TrySetResult();
            }
        }
        ConsoleCancelEventHandler onCancelKeyPress = (s, e) => { e.Cancel = true; OnSignal(s, e); };

        try
        {
            Console.CancelKeyPress += onCancelKeyPress;
            AppDomain.CurrentDomain.ProcessExit += OnSignal;

            try { await wait(done.Task, cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { }
        }
        finally
        {
            // Unsubscribing cannot recall a callback that is already in flight.
            lock (signalLock) closed = true;
            Console.CancelKeyPress -= onCancelKeyPress;
            AppDomain.CurrentDomain.ProcessExit -= OnSignal;
        }
        return stopping;
    }
}
