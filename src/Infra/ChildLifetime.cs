using System.Buffers.Binary;
using System.Collections;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Dtssh.Auth;
using Microsoft.Win32.SafeHandles;

namespace Dtssh.Infra;

// A started sshd and everything it starts. Dispose, or dtssh ending however it ends, stops
// them all.
internal abstract class ContainedProcess : IDisposable
{
    // Exits when sshd does, with its exit code.
    public abstract Process Process { get; }

    public abstract int ListenerPid { get; }

    public abstract void Dispose();
}

// Starts sshd already contained; there is no moment it runs unowned.
// Windows: sshd is created inside a kill-on-close job.
// Elsewhere: `dtssh __supervise` starts sshd and, once sshd exits or dtssh's end of the
// supervisor's stdin closes, stops and kills every process descended from it. On Linux the
// supervisor is a child subreaper, so orphaned sessions stay its descendants. Other systems
// sample the process table each second; a process orphaned between samples can escape.
// Processes that deliberately leave (job breakaway, other services) aren't contained.
internal static class ChildLifetime
{
    internal const string SuperviseVerb = "__supervise";

    // Tests run inside testhost, not the dtssh executable.
    internal static string? SupervisorPath { get; set; }

    private static readonly TimeSpan ReportTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan SampleInterval = TimeSpan.FromSeconds(1);

    private static readonly PosixSignal[] Signals =
        [PosixSignal.SIGTERM, PosixSignal.SIGHUP, PosixSignal.SIGINT, PosixSignal.SIGQUIT];

    public static async Task<ContainedProcess> StartAsync(
        string file, IReadOnlyList<string> args, string stderrPrefix,
        IReadOnlyDictionary<string, string>? environment, CancellationToken ct = default)
    {
        Log.Debugf("spawn: {0} ({1} arguments; values omitted)", file, args.Count);
        return OperatingSystem.IsWindows()
            ? JobProcess.Start(file, args, stderrPrefix, environment)
            : await Supervised.StartAsync(file, args, stderrPrefix, environment, ct).ConfigureAwait(false);
    }

    // `dtssh __supervise [--poll] [--ps] -- <file> <args...>`: runs sshd and outlives it only
    // to clean up. --poll samples descendants instead of reaping; --ps replaces /proc on Linux.
    public static int Supervise(string[] args)
    {
        var poll = !OperatingSystem.IsLinux();
        var ps = !OperatingSystem.IsLinux();
        var at = 0;
        for (; at < args.Length && args[at] != "--"; at++)
        {
            switch (args[at])
            {
                case "--poll": poll = true; break;
                case "--ps": poll = ps = true; break;
                default: return 2;
            }
        }
        if (at + 1 >= args.Length || OperatingSystem.IsWindows()) return 2;

        // Signals sent to dtssh's process group are dtssh's to handle; this ends when dtssh does.
        if (Posix.setsid() < 0)
        {
            Console.Out.WriteLine("failed could not isolate sshd from terminal signals");
            return 1;
        }
        var ignored = new List<PosixSignalRegistration>();
        foreach (var signal in Signals)
        {
            try { ignored.Add(PosixSignalRegistration.Create(signal, c => c.Cancel = true)); }
            catch (PlatformNotSupportedException) { }
        }
        var reaper = !poll && Posix.prctl(Posix.PrSetChildSubreaper, 1, 0, 0, 0) == 0;
        var closed = Task.Run(() =>
        {
            try
            {
                using var stdin = Console.OpenStandardInput();
                var buffer = new byte[64];
                while (stdin.Read(buffer) > 0) { }
            }
            catch (IOException) { }
        });

        var psi = new ProcessStartInfo(args[at + 1])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        foreach (var a in args.AsSpan(at + 2)) psi.ArgumentList.Add(a);
        using var sshd = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var exited = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        sshd.Exited += (_, _) => exited.TrySetResult();
        sshd.OutputDataReceived += (_, e) =>
        {
            if (e.Data is not null) Console.Error.WriteLine(e.Data);
        };
        try { sshd.Start(); }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException)
        {
            Console.Out.WriteLine("failed " + e.Message.ReplaceLineEndings(" "));
            return 127;
        }
        var table = new ProcessTable(ps);
        var self = Environment.ProcessId;
        var tracked = new Dictionary<int, string>();
        try
        {
            sshd.StandardInput.Close();
            sshd.BeginOutputReadLine();
            Console.Out.WriteLine("started " + sshd.Id.ToString(CultureInfo.InvariantCulture));
            Console.Out.Flush();

            var clock = Stopwatch.StartNew();
            var sampled = -SampleInterval;
            while (Task.WaitAny([closed, exited.Task], 250) < 0)
            {
                if (clock.Elapsed - sampled < SampleInterval) continue;
                sampled = clock.Elapsed;
                if (reaper) Reap(table, self, sshd.Id);
                else Track(table.Read(), self, tracked);
            }
            return exited.Task.IsCompleted ? sshd.ExitCode : 0;
        }
        finally
        {
            try { KillAll(table, self, tracked, reaper, sshd.Id); }
            finally
            {
                // Even when process enumeration failed, we still own the direct child.
                try { if (!sshd.HasExited) sshd.Kill(); }
                catch (InvalidOperationException) when (sshd.HasExited) { }
                GC.KeepAlive(ignored);
            }
        }
    }

    internal static void KillTree(Process process)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
        {
            process.Kill(entireProcessTree: true);
            return;
        }
        var pid = process.Id;
        var table = new ProcessTable(false);
        if (pid <= 1 || pid == Environment.ProcessId) throw new InvalidOperationException("invalid tree root");
        try
        {
            if (!table.Read([pid]).TryGetValue(pid, out var root) || root.Zombie || process.HasExited) return;
            KillAll(table, pid, [], false, -1, root.Start);
        }
        finally
        {
            if (!process.HasExited) process.Kill();
        }
    }

    private static void KillAll(ProcessTable table, int self, Dictionary<int, string> tracked, bool reaper,
        int listener, string? rootStart = null)
    {
        var frozen = new Dictionary<int, string>();
        try
        {
            // Freeze the parent before its workers, but don't close its pipes until they're frozen too.
            if (rootStart is not null)
            {
                if (Posix.kill(self, Posix.SigStop) != 0)
                {
                    var error = Marshal.GetLastPInvokeError();
                    if (error == Posix.Esrch) return;
                    throw new Win32Exception(error, "could not stop the process tree");
                }
                frozen[self] = rootStart;
                var wait = Stopwatch.StartNew();
                while (true)
                {
                    if (!table.Read([self]).TryGetValue(self, out var root) || root.Start != rootStart || root.Zombie)
                        return;
                    if (root.Stopped) break;
                    if (wait.Elapsed >= StopTimeout) throw new Win32Exception("process did not stop");
                    Thread.Sleep(1);
                }
            }
            for (var round = 0; round < 64; round++)
            {
                var fresh = 0;
                var snapshot = table.Read();
                if (rootStart is not null && (!snapshot.TryGetValue(self, out var current) || current.Start != rootStart))
                    break;
                foreach (var (pid, entry) in Targets(snapshot, self, tracked))
                {
                    if (entry.Zombie || frozen.ContainsKey(pid)) continue;
                    if (Posix.kill(pid, Posix.SigStop) != 0) continue;
                    frozen[pid] = entry.Start;
                    fresh++;
                }
                if (fresh == 0) break;
            }
        }
        finally
        {
            Dictionary<int, ProcessTable.Entry>? now = null;
            try { now = table.Read(frozen.Keys); }
            finally
            {
                foreach (var (pid, start) in frozen)
                {
                    // Release rather than kill an unverified or reused pid.
                    var ours = now != null && now.TryGetValue(pid, out var entry) && entry.Start == start;
                    Posix.kill(pid, ours ? Posix.SigKill : Posix.SigCont);
                }
            }
        }
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < StopTimeout)
        {
            if (reaper) Reap(table, self, listener);
            var now = table.Read(frozen.Keys);
            if (!frozen.Any(f => now.TryGetValue(f.Key, out var e) && e.Start == f.Value && !e.Zombie)) return;
            Thread.Sleep(50);
        }
    }

    private static Dictionary<int, ProcessTable.Entry> Targets(
        Dictionary<int, ProcessTable.Entry> table, int self, Dictionary<int, string> tracked)
    {
        var children = new Dictionary<int, List<int>>();
        foreach (var (pid, entry) in table)
        {
            if (!children.TryGetValue(entry.Ppid, out var list)) children[entry.Ppid] = list = [];
            list.Add(pid);
        }
        var result = new Dictionary<int, ProcessTable.Entry>();
        var queue = new Queue<int>();
        queue.Enqueue(self);
        foreach (var (pid, start) in tracked)
        {
            if (table.TryGetValue(pid, out var entry) && entry.Start == start && result.TryAdd(pid, entry))
                queue.Enqueue(pid);
        }
        while (queue.TryDequeue(out var parent))
        {
            if (!children.TryGetValue(parent, out var kids)) continue;
            foreach (var kid in kids)
                if (kid != self && result.TryAdd(kid, table[kid])) queue.Enqueue(kid);
        }
        return result;
    }

    // Remembers descendants so ones later orphaned to init are still found.
    private static void Track(Dictionary<int, ProcessTable.Entry> table, int self, Dictionary<int, string> tracked)
    {
        foreach (var (pid, start) in tracked.ToList())
            if (!table.TryGetValue(pid, out var entry) || entry.Start != start || entry.Zombie) tracked.Remove(pid);
        foreach (var (pid, entry) in Targets(table, self, tracked))
            if (!entry.Zombie) tracked[pid] = entry.Start;
    }

    // Collects orphans that exited under the subreaper. The runtime reaps sshd itself.
    private static void Reap(ProcessTable table, int self, int listener)
    {
        List<int> children = [];
        try
        {
            foreach (var task in Directory.EnumerateDirectories("/proc/self/task"))
                foreach (var t in File.ReadAllText(Path.Combine(task, "children")).Split(' ', StringSplitOptions.RemoveEmptyEntries))
                    if (int.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out var pid)) children.Add(pid);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            children = table.Read().Where(p => p.Value.Ppid == self).Select(p => p.Key).ToList();
        }
        foreach (var pid in children)
            if (pid != listener) Posix.waitpid(pid, out _, Posix.WNoHang);
    }

    private sealed class ProcessTable(bool ps)
    {
        internal readonly record struct Entry(int Ppid, string Start, bool Zombie, bool Stopped = false);

        // macOS can look up known pids directly, without another system-wide snapshot.
        public Dictionary<int, Entry> Read(IEnumerable<int>? knownPids = null) => OperatingSystem.IsMacOS()
            ? Darwin.Read(knownPids) : ps ? ReadPs() : ReadProc();

        private static Dictionary<int, Entry> ReadProc()
        {
            var result = new Dictionary<int, Entry>();
            foreach (var dir in Directory.EnumerateDirectories("/proc"))
            {
                if (!int.TryParse(Path.GetFileName(dir), NumberStyles.None, CultureInfo.InvariantCulture, out var pid)) continue;
                string stat;
                try { stat = File.ReadAllText(dir + "/stat"); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
                // Fields after the command name: state, ppid, ... starttime is the 20th.
                var fields = stat[(stat.LastIndexOf(')') + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length < 20 || !int.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out var ppid)) continue;
                result[pid] = new Entry(ppid, fields[19], fields[0] is "Z" or "X", fields[0] is "T" or "t");
            }
            return result;
        }

        // On macOS the runtime's SIGCHLD handler can hold the process-start lock until a
        // stopped child exits. Never spawn ps (even for --ps) between SIGSTOP and SIGKILL.
        // sysctl, unlike libproc, also reports other users' processes, so a walk passes
        // through them to this user's processes below.
        private static class Darwin
        {
            private const int CtlKern = 1, KernProc = 14, KernProcAll = 0, KernProcPid = 1;
            private const int Stopped = 4, Zombie = 5, Eintr = 4, Enomem = 12;

            // sys/sysctl.h: struct kinfo_proc (Darwin arm64 and x86_64): kp_proc.p_starttime,
            // p_stat and p_pid, then kp_eproc (at 296).e_ppid.
            private const int Size = 648, StartSeconds = 0, StartMicroseconds = 8, Stat = 36, Pid = 40, Ppid = 560;

            [DllImport("libc", SetLastError = true)]
            private static extern int sysctl(int[] name, uint length, [Out] byte[]? old, ref nuint oldLength, IntPtr value, nuint valueLength);

            internal static Dictionary<int, Entry> Read(IEnumerable<int>? pids)
            {
                var result = new Dictionary<int, Entry>();
                if (pids is null)
                {
                    var all = Query([CtlKern, KernProc, KernProcAll], 0);
                    for (var at = 0; at + Size <= all.Length; at += Size) Add(result, all.AsSpan(at, Size));
                    return result;
                }
                foreach (var pid in pids)
                {
                    // An empty reply means it exited.
                    if (pid > 1 && Query([CtlKern, KernProc, KernProcPid, pid], Size) is { Length: Size } one) Add(result, one);
                }
                return result;
            }

            private static void Add(Dictionary<int, Entry> result, ReadOnlySpan<byte> info)
            {
                var pid = BinaryPrimitives.ReadInt32LittleEndian(info[Pid..]);
                if (pid <= 1) return;
                result[pid] = new(BinaryPrimitives.ReadInt32LittleEndian(info[Ppid..]),
                    $"{BinaryPrimitives.ReadInt64LittleEndian(info[StartSeconds..])}:{BinaryPrimitives.ReadInt32LittleEndian(info[StartMicroseconds..])}",
                    info[Stat] == Zombie, info[Stat] == Stopped);
            }

            // length 0 asks sysctl for the size first.
            private static byte[] Query(int[] name, nuint length)
            {
                while (true)
                {
                    if (length == 0)
                    {
                        if (sysctl(name, (uint)name.Length, null, ref length, IntPtr.Zero, 0) != 0)
                        {
                            if (Marshal.GetLastPInvokeError() == Eintr) { length = 0; continue; }
                            throw new Win32Exception(Marshal.GetLastPInvokeError(), "could not list processes");
                        }
                        length += 16 * Size; // room for processes started since
                    }
                    var buffer = new byte[checked((int)length)];
                    if (sysctl(name, (uint)name.Length, buffer, ref length, IntPtr.Zero, 0) == 0)
                        return buffer.AsSpan(0, (int)length).ToArray();
                    var error = Marshal.GetLastPInvokeError();
                    if (error == Enomem) length = (nuint)buffer.Length * 2;
                    else if (error == Eintr) length = (nuint)buffer.Length;
                    else throw new Win32Exception(error, "could not list processes");
                }
            }
        }

        private static Dictionary<int, Entry> ReadPs()
        {
            var result = new Dictionary<int, Entry>();
            var psi = new ProcessStartInfo(File.Exists("/bin/ps") ? "/bin/ps" : "ps", ["-A", "-o", "pid=,ppid=,stat=,lstart="])
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
            };
            psi.Environment["LC_ALL"] = "C";
            using var p = Process.Start(psi) ?? throw new InvalidOperationException("ps did not start");
            var text = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            if (p.ExitCode != 0) throw new IOException($"ps exited with code {p.ExitCode}");
            foreach (var line in text.Split('\n'))
            {
                var t = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (t.Length < 4 || !int.TryParse(t[0], NumberStyles.None, CultureInfo.InvariantCulture, out var pid) || pid == p.Id
                    || !int.TryParse(t[1], NumberStyles.None, CultureInfo.InvariantCulture, out var ppid)) continue;
                result[pid] = new Entry(ppid, string.Join(' ', t[3..]), t[2].StartsWith('Z'));
            }
            return result;
        }
    }

    // dtssh's side of `__supervise`; `Process` is the supervisor, which exits with sshd's code.
    private sealed class Supervised : ContainedProcess
    {
        private readonly Process supervisor;
        private readonly int listener;
        private int disposed;

        private Supervised(Process supervisor, int listener)
        {
            this.supervisor = supervisor;
            this.listener = listener;
        }

        public override Process Process => supervisor;
        public override int ListenerPid => listener;

        public static async Task<ContainedProcess> StartAsync(
            string file, IReadOnlyList<string> args, string prefix,
            IReadOnlyDictionary<string, string>? environment, CancellationToken ct)
        {
            var psi = new ProcessStartInfo(SupervisorPath ?? Cli.SelfPath())
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            psi.ArgumentList.Add(SuperviseVerb);
            psi.ArgumentList.Add("--");
            psi.ArgumentList.Add(file);
            foreach (var a in args) psi.ArgumentList.Add(a);
            if (environment is not null)
                foreach (var (key, value) in environment) psi.Environment[key] = value;
            var supervisor = new Process { StartInfo = psi };
            supervisor.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is not null) Console.Error.WriteLine(prefix + e.Data);
            };
            try { supervisor.Start(); }
            catch (Exception e) when (e is Win32Exception or InvalidOperationException)
            {
                supervisor.Dispose();
                throw new DtsshException($"could not start sshd's supervisor: {e.Message}");
            }
            supervisor.BeginErrorReadLine();
            string? line;
            try
            {
                line = await supervisor.StandardOutput.ReadLineAsync(ct).AsTask()
                    .WaitAsync(ReportTimeout, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                Stop(supervisor);
                throw;
            }
            catch (Exception e) when (e is TimeoutException or IOException) { line = null; }
            if (line?.Split(' ', 2) is ["started", var p]
                && int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var pid))
                return new Supervised(supervisor, pid);
            Stop(supervisor);
            throw new DtsshException(line is not null && line.StartsWith("failed ", StringComparison.Ordinal)
                ? $"could not start sshd: {line["failed ".Length..]}"
                : "could not start sshd's supervisor: it did not report ready");
        }

        public override void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) == 0) Stop(supervisor);
        }

        // Closing its stdin tells the supervisor to stop everything; killing it is the fallback.
        private static void Stop(Process supervisor)
        {
            try { supervisor.StandardInput.Close(); } catch { /* gone */ }
            try
            {
                if (!supervisor.WaitForExit(StopTimeout))
                {
                    KillTree(supervisor);
                    supervisor.WaitForExit(1000);
                }
            }
            catch (InvalidOperationException) when (supervisor.HasExited) { }
            catch (Exception e) when (e is Win32Exception or AggregateException)
            {
                Log.Debugf("could not stop sshd's supervisor: {0}", e.Message);
            }
            finally { supervisor.Dispose(); }
        }
    }

    private static class Posix
    {
        internal const int PrSetChildSubreaper = 36;
        internal const int Esrch = 3;
        internal const int WNoHang = 1;
        internal const int SigKill = 9;
        internal static int SigStop => OperatingSystem.IsLinux() ? 19 : 17;
        internal static int SigCont => OperatingSystem.IsLinux() ? 18 : 19;

        [DllImport("libc", SetLastError = true)]
        internal static extern int setsid();

        [DllImport("libc", SetLastError = true)]
        internal static extern int prctl(int option, ulong arg2, ulong arg3, ulong arg4, ulong arg5);

        [DllImport("libc", SetLastError = true)]
        internal static extern int kill(int pid, int signal);

        [DllImport("libc", SetLastError = true)]
        internal static extern int waitpid(int pid, out int status, int options);
    }

    // sshd created suspended inside a kill-on-close job, so it never runs outside it.
    private sealed class JobProcess : ContainedProcess
    {
        private const int JobObjectExtendedLimitInformation = 9;
        private const uint KillOnJobClose = 0x2000;
        // Lets a session process leave the job if it asks to; by default they stay in.
        private const uint BreakawayOk = 0x800;
        private const uint CreateSuspended = 0x4;
        private const uint CreateUnicodeEnvironment = 0x400;
        private const uint ExtendedStartupInfoPresent = 0x80000;
        private const uint CreateNoWindow = 0x8000000;
        private const int StartfUseStdHandles = 0x100;
        private static readonly IntPtr AttributeHandleList = 0x20002;
        private static readonly IntPtr AttributeJobList = 0x2000D;

        private readonly Process process;
        private IntPtr job;

        private JobProcess(IntPtr job, Process process)
        {
            this.job = job;
            this.process = process;
        }

        public override Process Process => process;
        public override int ListenerPid => process.Id;

        public static ContainedProcess Start(
            string file, IReadOnlyList<string> args, string prefix, IReadOnlyDictionary<string, string>? environment)
        {
            var job = CreateJob();
            IntPtr read = 0, write = 0, nul = -1, attributes = 0, values = 0, app = 0, command = 0, block = 0;
            var info = default(ProcessInformation);
            try
            {
                var inherit = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), InheritHandle = 1 };
                if (CreatePipe(out read, out write, ref inherit, 0) == 0 || SetHandleInformation(read, 1, 0) == 0)
                    throw Failure("could not create sshd's output pipe");
                app = Marshal.StringToHGlobalUni("NUL");
                nul = CreateFileW(app, 0x80000000, 3, ref inherit, 3, 0, 0);
                if (nul == -1) throw Failure("could not open NUL for sshd");
                Marshal.FreeHGlobal(app);
                app = 0;

                // Exactly two attributes: the job to start in, and the only handles to inherit.
                IntPtr size = 0;
                InitializeProcThreadAttributeList(0, 2, 0, ref size);
                attributes = Marshal.AllocHGlobal(size);
                if (InitializeProcThreadAttributeList(attributes, 2, 0, ref size) == 0)
                {
                    Marshal.FreeHGlobal(attributes);
                    attributes = 0;
                    throw Failure("could not prepare sshd's start");
                }
                values = Marshal.AllocHGlobal(3 * IntPtr.Size);
                Marshal.WriteIntPtr(values, 0, job);
                Marshal.WriteIntPtr(values, IntPtr.Size, nul);
                Marshal.WriteIntPtr(values, 2 * IntPtr.Size, write);
                if (UpdateProcThreadAttribute(attributes, 0, AttributeJobList, values, IntPtr.Size, 0, 0) == 0
                    || UpdateProcThreadAttribute(attributes, 0, AttributeHandleList, values + IntPtr.Size, 2 * IntPtr.Size, 0, 0) == 0)
                    throw Failure("could not prepare sshd's start");

                var startup = new StartupInfoEx
                {
                    Size = Marshal.SizeOf<StartupInfoEx>(),
                    Flags = StartfUseStdHandles,
                    StdInput = nul,
                    StdOutput = write,
                    StdError = write,
                    AttributeList = attributes,
                };
                var full = Path.GetFullPath(file);
                app = Marshal.StringToHGlobalUni(full);
                command = Marshal.StringToHGlobalUni(CommandLine(full, args));
                if (environment is not null) block = Marshal.StringToHGlobalUni(EnvironmentBlock(environment));
                if (CreateProcessW(app, command, 0, 0, 1,
                        CreateSuspended | CreateUnicodeEnvironment | ExtendedStartupInfoPresent | CreateNoWindow,
                        block, 0, ref startup, out info) == 0)
                    throw Failure("could not start sshd");

                Process process;
                try
                {
                    process = Process.GetProcessById(info.ProcessId);
                    _ = process.Handle;
                }
                catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception)
                {
                    throw new DtsshException($"could not start sshd: {e.Message}");
                }
                if (ResumeThread(info.Thread) == uint.MaxValue)
                {
                    var e = Failure("could not start sshd");
                    process.Dispose();
                    throw e;
                }
                CloseHandle(write);
                write = 0;
                Pump(read, prefix);
                read = 0;
                var started = new JobProcess(job, process);
                job = 0;
                return started;
            }
            finally
            {
                if (info.Thread != 0) CloseHandle(info.Thread);
                if (info.Process != 0) CloseHandle(info.Process);
                if (attributes != 0)
                {
                    DeleteProcThreadAttributeList(attributes);
                    Marshal.FreeHGlobal(attributes);
                }
                foreach (var h in new[] { read, write }) if (h != 0) CloseHandle(h);
                if (nul != -1) CloseHandle(nul);
                foreach (var m in new[] { values, app, command, block }) if (m != 0) Marshal.FreeHGlobal(m);
                // Still set only on failure: closing it kills anything already in it.
                if (job != 0) CloseHandle(job);
            }
        }

        public override void Dispose()
        {
            var j = Interlocked.Exchange(ref job, 0);
            if (j == 0) return;
            TerminateJobObject(j, 1);
            CloseHandle(j);
            process.Dispose();
        }

        private static IntPtr CreateJob()
        {
            var job = CreateJobObjectW(0, 0);
            if (job == 0) throw Failure("could not create a job object for sshd");
            var limits = new ExtendedLimitInformation();
            limits.Basic.LimitFlags = KillOnJobClose | BreakawayOk;
            if (SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref limits, (uint)Marshal.SizeOf<ExtendedLimitInformation>()) != 0)
                return job;
            var e = Failure("could not create a job object for sshd");
            CloseHandle(job);
            throw e;
        }

        private static DtsshException Failure(string what) =>
            new($"{what}: {new Win32Exception(Marshal.GetLastWin32Error()).Message}");

        private static void Pump(IntPtr read, string prefix)
        {
            var reader = new StreamReader(new FileStream(new SafeFileHandle(read, ownsHandle: true), FileAccess.Read, 4096, false));
            new Thread(() =>
            {
                try
                {
                    using (reader)
                        while (reader.ReadLine() is { } line) Console.Error.WriteLine(prefix + line);
                }
                catch (IOException) { }
            }) { IsBackground = true, Name = "sshd output" }.Start();
        }

        // The command line the C runtime splits back into `args`.
        internal static string CommandLine(string file, IReadOnlyList<string> args)
        {
            var sb = new StringBuilder().Append('"').Append(file).Append('"');
            foreach (var arg in args)
            {
                sb.Append(' ');
                if (arg.Length != 0 && !arg.Any(c => char.IsWhiteSpace(c) || c == '"'))
                {
                    sb.Append(arg);
                    continue;
                }
                sb.Append('"');
                var slashes = 0;
                foreach (var c in arg)
                {
                    if (c == '\\')
                    {
                        slashes++;
                        continue;
                    }
                    sb.Append('\\', c == '"' ? slashes * 2 + 1 : slashes).Append(c);
                    slashes = 0;
                }
                sb.Append('\\', slashes * 2).Append('"');
            }
            return sb.ToString();
        }

        private static string EnvironmentBlock(IReadOnlyDictionary<string, string> overrides)
        {
            var vars = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry e in Environment.GetEnvironmentVariables())
                vars[(string)e.Key] = (string?)e.Value ?? "";
            foreach (var (key, value) in overrides) vars[key] = value;
            var sb = new StringBuilder();
            foreach (var (key, value) in vars) sb.Append(key).Append('=').Append(value).Append('\0');
            return sb.ToString();
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int Length;
            public IntPtr Descriptor;
            public int InheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfoEx
        {
            public int Size;
            public IntPtr Reserved, Desktop, Title;
            public int X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
            public short ShowWindow, Reserved2Size;
            public IntPtr Reserved2, StdInput, StdOutput, StdError;
            public IntPtr AttributeList;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation
        {
            public IntPtr Process;
            public IntPtr Thread;
            public int ProcessId;
            public int ThreadId;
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
        private static extern int TerminateJobObject(IntPtr job, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int CreatePipe(out IntPtr read, out IntPtr write, ref SecurityAttributes attributes, int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int SetHandleInformation(IntPtr handle, int mask, int flags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateFileW(
            IntPtr name, uint access, uint share, ref SecurityAttributes attributes, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int UpdateProcThreadAttribute(
            IntPtr list, uint flags, IntPtr attribute, IntPtr value, IntPtr size, IntPtr previous, IntPtr returnSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern void DeleteProcThreadAttributeList(IntPtr list);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int CreateProcessW(
            IntPtr application, IntPtr commandLine, IntPtr processAttributes, IntPtr threadAttributes, int inheritHandles,
            uint flags, IntPtr environment, IntPtr directory, ref StartupInfoEx startup, out ProcessInformation info);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr thread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int CloseHandle(IntPtr handle);
    }
}
