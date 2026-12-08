using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Dtssh.Auth;
using Dtssh.Infra;

namespace Dtssh.Ssh;

// Lines `--system-sshd` adds to ~/.ssh/authorized_keys are tagged "dtssh-managed:<alias>" and
// recorded in a private ledger with their owning process. dtssh removes only those lines, and
// only while unchanged.
internal static class SystemAuthorizedKeys
{
    private const string TagPrefix = "dtssh-managed:";
    // dtssh 0.2.4 and earlier appended the bare public line, commented "dtssh-client-<alias>".
    private const string LegacyPrefix = "dtssh-client-";

    public static string FilePath() => Path.Combine(Paths.Home(), ".ssh", "authorized_keys");
    private static string LedgerPath() => Path.Combine(Paths.HostDir(), "system-authorized-keys");
    private static string LockPath() => LedgerPath() + ".lock";

    // One ledger line: "<pid> <start-ticks> <host|service> <alias> <type> <base64>".
    internal sealed record Entry(int Pid, long Started, bool Persist, string Alias, string Type, string Key)
    {
        public string Tagged => $"{Type} {Key} {TagPrefix}{Alias}";
        public string Legacy => $"{Type} {Key} {LegacyPrefix}{Alias}";
        public bool SameKey(Entry o) => Type == o.Type && Key == o.Key;
        public override string ToString() => $"{Pid} {Started} {(Persist ? "service" : "host")} {Alias} {Type} {Key}";

        public static Entry? Parse(string line)
        {
            var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length != 6 || !int.TryParse(f[0], out var pid) || !long.TryParse(f[1], out var started)
                || f[2] is not ("host" or "service") || !SshSyntax.IsAlias(f[3])
                || !SshSyntax.TryCanonicalHostKey(f[4] + " " + f[5], out _))
                return null;
            return new Entry(pid, started, f[2] == "service", f[3], f[4], f[5]);
        }
    }

    // Removes stale entries first. A key already present on a line dtssh didn't write isn't
    // added again, and that line is never removed.
    public static Grant Authorize(string alias, string publicLine, bool persist)
    {
        if (!SshSyntax.IsAlias(alias))
            throw new DtsshException($"invalid alias \"{SshSyntax.Printable(alias)}\"");
        if (!SshSyntax.TryCanonicalHostKey(publicLine, out var key))
            throw new DtsshException("invalid public key");
        var parts = key.Split(' ');
        var me = new Entry(Environment.ProcessId, CurrentStart(), persist, alias, parts[0], parts[1]);

        using (Lock())
        {
            var ledger = Load();
            var stale = ledger.Where(e => !Alive(e)).ToList();
            var kept = ledger.Except(stale).Append(me).ToList();
            // Record ownership first so a crash can't leave an untracked line.
            Save(kept);
            RemoveLines(stale.Where(e => !kept.Any(e.SameKey)).ToList());
            if (!HasKey(me)) Append(me.Tagged);
            WarnLegacy(kept);
        }
        return new Grant(me);
    }

    // Removes lines owned by exited hosts (and the service's, with includeService). Returns
    // the number removed.
    public static int RemoveStale(bool includeService = false, TimeSpan wait = default)
    {
        if (!File.Exists(LedgerPath())) return 0;
        using (Lock())
        {
            var ledger = Load();
            if (wait > TimeSpan.Zero)
            {
                var deadline = DateTime.UtcNow + wait;
                foreach (var e in ledger.Where(e => e.Persist))
                    while (Alive(e) && DateTime.UtcNow < deadline) Thread.Sleep(100);
            }
            var gone = ledger.Where(e => (includeService && e.Persist) || !Alive(e)).ToList();
            if (gone.Count == 0) return 0;
            var kept = ledger.Except(gone).ToList();
            var removed = RemoveLines(gone.Where(e => !kept.Any(e.SameKey)).ToList());
            Save(kept);
            return removed;
        }
    }

    // Best-effort RemoveStale for callers that must not fail because of it.
    public static void TryRemoveStale(bool includeService = false, TimeSpan wait = default)
    {
        try
        {
            var n = RemoveStale(includeService, wait);
            if (n > 0) Console.Error.WriteLine($"dtssh: removed {n} stale dtssh key(s) from {FilePath()}");
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"dtssh: warning: could not clean up dtssh keys in {FilePath()}: {e.Message}");
        }
    }

    private static void Revoke(Entry me)
    {
        try
        {
            using (Lock())
            {
                var ledger = Load();
                var kept = ledger.Where(e => e != me).ToList();
                if (!kept.Any(e => e.SameKey(me) && Alive(e))) RemoveLines([me]);
                Save(kept);
            }
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"dtssh: warning: could not remove the dtssh key from {FilePath()}: {e.Message}");
        }
    }

    // Removes the key on Dispose or a terminating signal (.NET 10 skips ProcessExit and
    // finally blocks on SIGTERM, SIGHUP, SIGINT and SIGQUIT).
    internal sealed class Grant : IDisposable
    {
        private static readonly PosixSignal[] Signals =
            [PosixSignal.SIGTERM, PosixSignal.SIGHUP, PosixSignal.SIGINT, PosixSignal.SIGQUIT];

        private readonly Entry entry;
        private readonly object gate = new();
        private readonly List<PosixSignalRegistration> registrations = [];
        private bool done;

        internal Grant(Entry entry)
        {
            this.entry = entry;
            AppDomain.CurrentDomain.ProcessExit += OnExit;
            foreach (var s in Signals)
            {
                try { registrations.Add(PosixSignalRegistration.Create(s, OnSignal)); }
                catch (PlatformNotSupportedException) { }
            }
        }

        private void OnExit(object? sender, EventArgs e) => Release();
        private void OnSignal(PosixSignalContext context) => Release();

        public void Dispose()
        {
            Release();
            foreach (var r in registrations) r.Dispose();
        }

        private void Release()
        {
            // An exit while this runs waits for it, so the file is never left half-written.
            lock (gate)
            {
                if (done) return;
                done = true;
                AppDomain.CurrentDomain.ProcessExit -= OnExit;
                Revoke(entry);
            }
        }
    }

    private static bool HasKey(Entry me)
    {
        var path = FilePath();
        if (!File.Exists(path)) return false;
        foreach (var raw in File.ReadAllLines(path))
        {
            var f = raw.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            for (var i = 0; i + 1 < f.Length; i++)
                if (f[i] == me.Type && f[i + 1] == me.Key) return true;
        }
        return false;
    }

    // Older dtssh lines missing from the ledger can't be proven ours, so they stay.
    private static void WarnLegacy(IReadOnlyList<Entry> ledger)
    {
        var path = FilePath();
        if (!File.Exists(path)) return;
        var owned = ledger.Select(e => e.Legacy).ToHashSet(StringComparer.Ordinal);
        var n = File.ReadAllLines(path).Select(l => l.Trim())
            .Count(l => l.Split(' ') is [_, _, var c] && c.StartsWith(LegacyPrefix, StringComparison.Ordinal) && !owned.Contains(l));
        if (n > 0)
            Console.Error.WriteLine(
                $"dtssh: note: {path} has {n} key(s) added by an older dtssh (comment {LegacyPrefix}*); remove them if unused");
    }

    // Keeps every other byte, including line endings and a missing final newline.
    private static int RemoveLines(IReadOnlyList<Entry> entries)
    {
        var path = FilePath();
        if (entries.Count == 0 || !File.Exists(path)) return 0;
        var targets = entries.SelectMany(e => new[] { e.Tagged, e.Legacy }).ToHashSet(StringComparer.Ordinal);
        var bytes = File.ReadAllBytes(path);
        using var kept = new MemoryStream(bytes.Length);
        var removed = 0;
        for (var start = 0; start < bytes.Length;)
        {
            var nl = Array.IndexOf(bytes, (byte)'\n', start);
            var end = nl < 0 ? bytes.Length : nl + 1;
            if (targets.Contains(Encoding.UTF8.GetString(bytes, start, end - start).Trim())) removed++;
            else kept.Write(bytes, start, end - start);
            start = end;
        }
        if (removed > 0) Replace(path, kept.ToArray());
        return removed;
    }

    private static void Append(string line)
    {
        var path = FilePath();
        var dir = Path.GetDirectoryName(path)!;
        if (!Directory.Exists(dir))
        {
            if (OperatingSystem.IsWindows()) Directory.CreateDirectory(dir);
            else Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        var options = new FileStreamOptions { Mode = FileMode.Append, Access = FileAccess.Write, Share = FileShare.Read };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        // Don't glue the key onto a last line that has no newline.
        var text = EndsWithNewline(path) ? line + "\n" : "\n" + line + "\n";
        using (var fs = new FileStream(path, options))
            fs.Write(Encoding.UTF8.GetBytes(text));
        if (!OperatingSystem.IsWindows())
            try { File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { }
    }

    private static bool EndsWithNewline(string path)
    {
        if (!File.Exists(path)) return true;
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        if (fs.Length == 0) return true;
        fs.Seek(-1, SeekOrigin.End);
        return fs.ReadByte() == '\n';
    }

    // Atomic replace that keeps permissions and follows a symlinked file.
    private static void Replace(string path, byte[] contents)
    {
        var target = File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path;
        var temp = Path.Combine(Path.GetDirectoryName(target)!, "." + Path.GetFileName(target) + "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var fs = new FileStream(temp, options)) fs.Write(contents);
            if (OperatingSystem.IsWindows())
            {
                File.Replace(temp, target, destinationBackupFileName: null, ignoreMetadataErrors: true);
            }
            else
            {
                File.SetUnixFileMode(temp, File.GetUnixFileMode(target));
                File.Move(temp, target, overwrite: true);
            }
        }
        finally { try { File.Delete(temp); } catch { } }
    }

    private static List<Entry> Load()
    {
        var path = LedgerPath();
        if (!File.Exists(path)) return [];
        return File.ReadAllLines(path).Select(Entry.Parse).OfType<Entry>().Distinct().ToList();
    }

    private static void Save(IReadOnlyList<Entry> entries)
    {
        var path = LedgerPath();
        if (entries.Count == 0) { File.Delete(path); return; }
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var fs = new FileStream(temp, options))
                fs.Write(Encoding.UTF8.GetBytes(string.Concat(entries.Select(e => e + "\n"))));
            File.Move(temp, path, overwrite: true);
        }
        finally { try { File.Delete(temp); } catch { } }
    }

    // Serializes dtssh processes that edit the ledger and authorized_keys.
    private static FileStream Lock()
    {
        Paths.EnsureDir(Paths.HostDir());
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (true)
        {
            try { return new FileStream(LockPath(), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException) when (DateTime.UtcNow < deadline) { Thread.Sleep(50); }
        }
    }

    private static long CurrentStart()
    {
        using var p = Process.GetCurrentProcess();
        return p.StartTime.ToUniversalTime().Ticks;
    }

    // Same pid and start time, so a reused pid doesn't count. Unreadable start time: alive.
    internal static bool Alive(Entry e)
    {
        if (e.Pid <= 0) return false;
        try
        {
            using var p = Process.GetProcessById(e.Pid);
            if (p.HasExited) return false;
            long started;
            try { started = p.StartTime.ToUniversalTime().Ticks; }
            catch { return true; }
            return Math.Abs(started - e.Started) <= 2 * TimeSpan.TicksPerSecond;
        }
        catch (ArgumentException) { return false; }
        catch (InvalidOperationException) { return false; }
        catch { return true; }
    }
}
