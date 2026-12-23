using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Dtssh.Commands;

internal static class HostShutdown
{
    private static readonly CancellationTokenSource requested = new();

    // Cancelled by RequestStop, so that a host that is still starting stops too.
    internal static CancellationToken StopRequested => requested.Token;

    // Cancels `cts` once `dependency` exits; dispose to stop watching.
    internal static IDisposable CancelOnExit(Process dependency, CancellationTokenSource cts)
    {
        void OnExit(object? _, EventArgs __)
        {
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
        }
        dependency.Exited += OnExit;
        dependency.EnableRaisingEvents = true;
        if (dependency.HasExited) OnExit(null, EventArgs.Empty);
        return new Unsubscribe(() => dependency.Exited -= OnExit);
    }

    private sealed class Unsubscribe(Action action) : IDisposable
    {
        public void Dispose() => action();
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

        using var term = OperatingSystem.IsWindows() ? null :
            PosixSignalRegistration.Create(PosixSignal.SIGTERM, context =>
            {
                context.Cancel = true;
                OnSignal(null, EventArgs.Empty);
            });
        try
        {
            Console.CancelKeyPress += onCancelKeyPress;
            AppDomain.CurrentDomain.ProcessExit += OnSignal;
            using var external = requested.Token.Register(() => OnSignal(null, EventArgs.Empty));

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

    // Stops a host, ready or still starting, from outside the console (a Windows task's conhost exiting).
    internal static void RequestStop() => requested.Cancel();
}
