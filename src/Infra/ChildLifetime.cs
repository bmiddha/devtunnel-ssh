using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Dtssh.Infra;

// Kills a child (the dedicated sshd) when dtssh ends, however it ends. On Windows this uses
// a kill-on-close job object; elsewhere, signal handlers (.NET 10 skips finally blocks on
// SIGTERM, SIGHUP, SIGINT and SIGQUIT).
internal static class ChildLifetime
{
    public static IDisposable Tie(Process child) =>
        OperatingSystem.IsWindows() ? JobTie.Create(child) : new SignalTie(child);

    private static void KillTree(Process child)
    {
        try { if (!child.HasExited) child.Kill(entireProcessTree: true); }
        catch { /* already gone */ }
    }

    private sealed class SignalTie : IDisposable
    {
        private static readonly PosixSignal[] Signals =
            [PosixSignal.SIGTERM, PosixSignal.SIGHUP, PosixSignal.SIGINT, PosixSignal.SIGQUIT];

        private readonly Process child;
        private readonly List<PosixSignalRegistration> registrations = [];

        public SignalTie(Process child)
        {
            this.child = child;
            AppDomain.CurrentDomain.ProcessExit += OnExit;
            foreach (var s in Signals)
            {
                try { registrations.Add(PosixSignalRegistration.Create(s, _ => KillTree(child))); }
                catch (PlatformNotSupportedException) { }
            }
        }

        private void OnExit(object? sender, EventArgs e) => KillTree(child);

        public void Dispose()
        {
            AppDomain.CurrentDomain.ProcessExit -= OnExit;
            foreach (var r in registrations) r.Dispose();
            registrations.Clear();
        }
    }

    private sealed class JobTie : IDisposable
    {
        private const int JobObjectExtendedLimitInformation = 9;
        private const uint KillOnJobClose = 0x2000;
        // Lets sshd start session processes outside the job if it asks to; by default they stay in.
        private const uint BreakawayOk = 0x800;

        private IntPtr job;

        private JobTie(IntPtr job) => this.job = job;

        public static IDisposable Create(Process child)
        {
            var job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero);
            if (job == IntPtr.Zero)
            {
                Log.Debugf("job object: create failed ({0})", Marshal.GetLastWin32Error());
                return new JobTie(IntPtr.Zero);
            }
            var info = new ExtendedLimitInformation();
            info.Basic.LimitFlags = KillOnJobClose | BreakawayOk;
            if (SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref info, (uint)Marshal.SizeOf<ExtendedLimitInformation>()) == 0 ||
                AssignProcessToJobObject(job, child.Handle) == 0)
            {
                Log.Debugf("job object: could not tie pid {0} ({1})", child.Id, Marshal.GetLastWin32Error());
                CloseHandle(job);
                return new JobTie(IntPtr.Zero);
            }
            return new JobTie(job);
        }

        // Closing the last handle kills whatever is still in the job.
        public void Dispose()
        {
            var j = Interlocked.Exchange(ref job, IntPtr.Zero);
            if (j != IntPtr.Zero) CloseHandle(j);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimitInformation
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IoCounters
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimitInformation
        {
            public BasicLimitInformation Basic;
            public IoCounters Io;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateJobObjectW(IntPtr attributes, IntPtr name);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int SetInformationJobObject(
            IntPtr job, int infoClass, ref ExtendedLimitInformation info, uint length);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int AssignProcessToJobObject(IntPtr job, IntPtr process);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int CloseHandle(IntPtr handle);
    }
}
