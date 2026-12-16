using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Dtssh.Auth;
using Dtssh.Infra;

namespace Dtssh.Service;

// schtasks /Query /XML passes through the OEM code page. Read IRegisteredTask::Xml as a
// BSTR instead. These four COM calls use the taskschd.h ABI without a reflection-based RCW.
internal static class RegisteredTask
{
    public static string? ReadXml(string name)
    {
        var init = CoInitializeEx(0, 0);
        if (init != unchecked((int)0x80010106)) Check(init); // RPC_E_CHANGED_MODE: already initialized
        nint service = 0, folder = 0, task = 0, xml = 0;
        try
        {
            Guid cls = new("0f87369f-a4e5-4cfc-bd3e-73e6154572dd"), iid = new("2faba4c7-4da9-4013-9697-20cc3fd40f85");
            Check(CoCreateInstance(in cls, 0, 1, in iid, out service));
            Check(Method<Connect>(service, 10)(service, default, default, default, default)); // ITaskService::Connect
            Check(Method<Lookup>(service, 7)(service, "\\", out folder)); // ITaskService::GetFolder
            var hr = Method<Lookup>(folder, 13)(folder, name, out task); // ITaskFolder::GetTask
            if (hr == unchecked((int)0x80070002)) return null; // Only a missing task is safe to replace.
            Check(hr);
            Check(Method<GetXml>(task, 20)(task, out xml)); // IRegisteredTask::get_Xml
            return Marshal.PtrToStringBSTR(xml);
        }
        finally
        {
            if (xml != 0) Marshal.FreeBSTR(xml);
            if (task != 0) Marshal.Release(task);
            if (folder != 0) Marshal.Release(folder);
            if (service != 0) Marshal.Release(service);
            if (init >= 0) CoUninitialize();
        }
    }

    private static void Check(int hr)
    {
        if (hr < 0) throw new DtsshException($"cannot read the Windows task: {Marshal.GetPInvokeErrorMessage(hr)} (0x{hr:X8})");
    }

    private static T Method<T>(nint obj, int slot) where T : Delegate =>
        Marshal.GetDelegateForFunctionPointer<T>(Marshal.ReadIntPtr(Marshal.ReadIntPtr(obj), slot * IntPtr.Size));

    [StructLayout(LayoutKind.Sequential)]
    private struct EmptyVariant { public long Header; public nint Value, RecordInfo; }
    private delegate int Connect(nint service, EmptyVariant server, EmptyVariant user, EmptyVariant domain, EmptyVariant password);
    private delegate int Lookup(nint obj, [MarshalAs(UnmanagedType.BStr)] string path, out nint result);
    private delegate int GetXml(nint task, out nint xml);

    [DllImport("ole32.dll")] private static extern int CoInitializeEx(nint reserved, uint flags);
    [DllImport("ole32.dll")] private static extern void CoUninitialize();
    [DllImport("ole32.dll")] private static extern int CoCreateInstance(in Guid cls, nint outer, uint context, in Guid iid, out nint result);
}

// The service host and everything it starts share a kill-on-close job, so the host can end
// them all at once. Nested jobs keep sshd's own job; breakaway stays allowed as there.
internal static class HostJob
{
    private const uint KillOnJobClose = 0x2000;
    private const uint BreakawayOk = 0x800;

    public static IntPtr Join(TextWriter log)
    {
        var job = TaskNative.CreateJobObjectW(0, 0);
        if (job != 0)
        {
            var limits = new TaskNative.ExtendedLimitInformation();
            limits.Basic.LimitFlags = KillOnJobClose | BreakawayOk;
            if (TaskNative.SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf<TaskNative.ExtendedLimitInformation>()) != 0
                && TaskNative.AssignProcessToJobObject(job, TaskNative.GetCurrentProcess()) != 0)
                return job;
        }
        var error = TaskNative.LastError();
        if (job != 0) TaskNative.CloseHandle(job);
        log.WriteLine($"dtssh: warning: could not put the host in a job ({error}); only the host is killed if it ignores a stop");
        return 0;
    }

    // Ends the job, this process included; falls back to killing only this process.
    public static void EndAll(IntPtr job, TextWriter log)
    {
        try
        {
            if (job != 0 && TaskNative.TerminateJobObject(job, 1) == 0)
                log.WriteLine($"dtssh: could not end the host's job: {TaskNative.LastError()}");
            using var self = Process.GetCurrentProcess();
            self.Kill();
        }
        catch (Exception e)
        {
            log.WriteLine($"dtssh: could not kill the host: {e.Message}");
            Environment.FailFast("dtssh: the service host did not stop in time");
        }
    }
}

// Older tasks ran the host under cmd.exe, directly or inside `conhost --headless`. Ending the
// task ends only the launcher, so find its tree by exact command line and owner, then end it.
internal static class LegacyTask
{
    internal const string FromSsh = "replacing the existing service host from an SSH session isn't supported; run this from a local session";
    internal const string RunAgain = "sign out or restart Windows, then run this again";

    public static void End(string? conhostArgs, string cmdArgs, Action? beforeInstallStop = null, string advice = RunAgain)
    {
        var processes = Snapshot();
        var self = Environment.ProcessId;
        var user = OwnerSid(TaskNative.GetCurrentProcess());
        var roots = processes.Where(p =>
            (conhostArgs is not null && Named(p, "conhost.exe") && Arguments(p.Pid) == conhostArgs
                // conhost rebuilds cmd's command line without the inner quotes.
                || Named(p, "cmd.exe") && Arguments(p.Pid)?.Replace("\"", "") == cmdArgs.Replace("\"", ""))
            && Owned(p.Pid, user)).Select(p => p.Pid).ToList();
        // Descendants by parent ID; a child older than its parent belongs to a reused ID.
        var tree = new List<(int Pid, DateTime Start)>();
        var queue = new Queue<int>();
        foreach (var root in roots)
            if (StartTime(root) is { } start) { tree.Add((root, start)); queue.Enqueue(root); }
        while (queue.TryDequeue(out var parent))
        {
            var parentStart = tree.First(t => t.Pid == parent).Start;
            foreach (var child in processes.Where(p => p.Parent == parent && tree.All(t => t.Pid != p.Pid)))
            {
                if (StartTime(child.Pid) is not { } start || start < parentStart) continue;
                tree.Add((child.Pid, start));
                queue.Enqueue(child.Pid);
            }
        }

        if (beforeInstallStop is not null)
        {
            if (tree.Any(t => t.Pid == self)) throw new DtsshException(FromSsh);
            beforeInstallStop();
        }
        if (tree.Count == 0) return;
        Console.Error.WriteLine("dtssh: ending the old service host");
        var survivors = new List<int>();
        foreach (var (pid, start) in tree.Where(t => t.Pid != self))
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                if (p.StartTime != start) continue;
                p.Kill();
                if (!p.WaitForExit(5000)) survivors.Add(pid);
            }
            catch (ArgumentException) { }
            catch (Exception e) when (e is InvalidOperationException or Win32Exception)
            {
                if (StartTime(pid) == start) survivors.Add(pid);
            }
        }
        if (survivors.Count > 0)
            throw new DtsshException($"the old service host is still running (process {string.Join(", ", survivors)}); {advice}");
    }

    // SSH sets SSH_CONNECTION and SSH_CLIENT; otherwise look for an sshd ancestor.
    internal static bool InSshSession()
    {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SSH_CONNECTION")) ||
            !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SSH_CLIENT")))
            return true;
        var entries = new Dictionary<int, Entry>();
        foreach (var p in Snapshot()) entries.TryAdd(p.Pid, p);
        return HasSshdAncestor(Environment.ProcessId,
            pid => entries.TryGetValue(pid, out var e) ? (e.Parent, e.Name) : null, StartTime);
    }

    // A parent that started after the newest readable start time below it holds a reused ID.
    // One whose start time is unreadable (another user's or elevated) still counts and the walk
    // goes on through it; only a readable time can prove reuse, so the last one keeps bounding.
    internal static bool HasSshdAncestor(int self, Func<int, (int Parent, string Name)?> entry, Func<int, DateTime?> startTime)
    {
        if (startTime(self) is not { } bound) return false;
        var pid = self;
        for (var depth = 0; depth < 64 && entry(pid) is { } e; depth++)
        {
            var parentStart = startTime(e.Parent);
            if (e.Parent == 0 || e.Parent == pid || parentStart > bound || entry(e.Parent) is not { } parent)
                return false;
            if (parent.Name.Equals("sshd.exe", StringComparison.OrdinalIgnoreCase) ||
                parent.Name.Equals("sshd-session.exe", StringComparison.OrdinalIgnoreCase))
                return true;
            pid = e.Parent;
            if (parentStart is { } s) bound = s;
        }
        return false;
    }

    private static bool Named(Entry p, string name) => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase);

    private static DateTime? StartTime(int pid)
    {
        try { using var p = Process.GetProcessById(pid); return p.StartTime; }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception) { return null; }
    }

    private static bool Owned(int pid, byte[]? user)
    {
        if (user is null) return false;
        var h = TaskNative.OpenProcess(TaskNative.QueryLimitedInformation, 0, pid);
        if (h == 0) return false;
        try { return OwnerSid(h) is { } sid && sid.AsSpan().SequenceEqual(user); }
        finally { TaskNative.CloseHandle(h); }
    }

    private static byte[]? OwnerSid(IntPtr process)
    {
        if (TaskNative.OpenProcessToken(process, 8, out var token) == 0) return null;
        var buffer = IntPtr.Zero;
        try
        {
            TaskNative.GetTokenInformation(token, 1, 0, 0, out var length);
            buffer = Marshal.AllocHGlobal(length);
            if (TaskNative.GetTokenInformation(token, 1, buffer, length, out _) == 0) return null;
            var sid = Marshal.ReadIntPtr(buffer);
            var bytes = new byte[TaskNative.GetLengthSid(sid)];
            Marshal.Copy(sid, bytes, 0, bytes.Length);
            return bytes;
        }
        finally
        {
            if (buffer != 0) Marshal.FreeHGlobal(buffer);
            TaskNative.CloseHandle(token);
        }
    }

    // The command line after the program name, or null if unreadable.
    internal static string? Arguments(int pid)
    {
        var h = TaskNative.OpenProcess(TaskNative.QueryLimitedInformation, 0, pid);
        if (h == 0) return null;
        var buffer = IntPtr.Zero;
        try
        {
            TaskNative.NtQueryInformationProcess(h, 60, 0, 0, out var length);
            if (length == 0) return null;
            buffer = Marshal.AllocHGlobal((int)length);
            if (TaskNative.NtQueryInformationProcess(h, 60, buffer, length, out _) != 0) return null;
            var chars = Marshal.ReadInt16(buffer) / 2;
            var line = Marshal.PtrToStringUni(Marshal.ReadIntPtr(buffer, IntPtr.Size), chars).TrimStart();
            var end = line.StartsWith('"') ? line.IndexOf('"', 1) + 1 : line.IndexOfAny([' ', '\t']);
            return end <= 0 ? "" : line[end..].Trim();
        }
        finally
        {
            if (buffer != 0) Marshal.FreeHGlobal(buffer);
            TaskNative.CloseHandle(h);
        }
    }

    private readonly record struct Entry(int Pid, int Parent, string Name);

    private static List<Entry> Snapshot()
    {
        var snapshot = TaskNative.CreateToolhelp32Snapshot(2, 0);
        if (snapshot == -1) throw new DtsshException($"could not list processes: {TaskNative.LastError()}");
        try
        {
            var list = new List<Entry>();
            var entry = new TaskNative.ProcessEntry { Size = Marshal.SizeOf<TaskNative.ProcessEntry>() };
            for (var ok = TaskNative.Process32FirstW(snapshot, ref entry); ok != 0; ok = TaskNative.Process32NextW(snapshot, ref entry))
                list.Add(new Entry(entry.ProcessId, entry.ParentProcessId, entry.ExeFile.ToString()));
            return list;
        }
        finally { TaskNative.CloseHandle(snapshot); }
    }
}

internal static class TaskNative
{
    internal const uint QueryLimitedInformation = 0x1000;

    internal static string LastError() => new Win32Exception(Marshal.GetLastWin32Error()).Message;

    [StructLayout(LayoutKind.Sequential)]
    internal struct BasicLimitInformation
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
    internal struct ExtendedLimitInformation
    {
        public BasicLimitInformation Basic;
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
        public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ProcessEntry
    {
        public int Size;
        public int Usage;
        public int ProcessId;
        public IntPtr DefaultHeapId;
        public int ModuleId;
        public int Threads;
        public int ParentProcessId;
        public int PriorityClassBase;
        public int Flags;
        public ExeName ExeFile;
    }

    [System.Runtime.CompilerServices.InlineArray(260)]
    internal struct ExeName
    {
        private ushort first;

        public override string ToString()
        {
            ReadOnlySpan<char> chars = MemoryMarshal.Cast<ushort, char>(this);
            var end = chars.IndexOf('\0');
            return new string(end < 0 ? chars : chars[..end]);
        }
    }

    [DllImport("kernel32.dll")]
    internal static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr CreateJobObjectW(IntPtr attributes, IntPtr name);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern int SetInformationJobObject(IntPtr job, int infoClass, ref ExtendedLimitInformation info, uint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern int AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern int TerminateJobObject(IntPtr job, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern int CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr OpenProcess(uint access, int inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr CreateToolhelp32Snapshot(uint flags, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern int Process32FirstW(IntPtr snapshot, ref ProcessEntry entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern int Process32NextW(IntPtr snapshot, ref ProcessEntry entry);

    [DllImport("advapi32.dll", SetLastError = true)]
    internal static extern int OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    internal static extern int GetTokenInformation(IntPtr token, int infoClass, IntPtr info, int length, out int returned);

    [DllImport("advapi32.dll")]
    internal static extern int GetLengthSid(IntPtr sid);

    [DllImport("ntdll.dll")]
    internal static extern int NtQueryInformationProcess(IntPtr process, int infoClass, IntPtr info, uint length, out uint returned);
}
