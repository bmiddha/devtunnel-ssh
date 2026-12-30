using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Dtssh.Infra;

// XDG directories on Linux/macOS. Under DTSSH_HOME or on Windows (%LOCALAPPDATA%), every
// category shares one root. Existing state depends on these layouts; keep them stable.
internal static class Paths
{
    private static (string root, bool ok) SingleRoot()
    {
        var env = Environment.GetEnvironmentVariable("DTSSH_HOME");
        if (!string.IsNullOrEmpty(env)) return (env, true);

        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            var la = Environment.GetEnvironmentVariable("LOCALAPPDATA");
            if (!string.IsNullOrEmpty(la)) return (Path.Combine(la, "dtssh"), true);
            return (Path.Combine(Home(), "AppData", "Local", "dtssh"), true);
        }
        return ("", false);
    }

    private static string XdgRoot(string xdgVar, string fallbackRel)
    {
        var (root, ok) = SingleRoot();
        if (ok) return root;
        var xdg = Environment.GetEnvironmentVariable(xdgVar);
        if (!string.IsNullOrEmpty(xdg)) return Path.Combine(xdg, "dtssh");
        return Path.Combine(Home(), fallbackRel, "dtssh");
    }

    private static string Home()
    {
        var h = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return string.IsNullOrEmpty(h) ? "." : h;
    }

    public static string DataRoot() => XdgRoot("XDG_DATA_HOME", Path.Combine(".local", "share"));
    public static string StateRoot() => XdgRoot("XDG_STATE_HOME", Path.Combine(".local", "state"));
    public static string CacheRoot() => XdgRoot("XDG_CACHE_HOME", ".cache");

    public static string HostDir() => Path.Combine(DataRoot(), "host");
    public static string ClientDir() => Path.Combine(DataRoot(), "client");
    public static string ForwardsDir() => Path.Combine(StateRoot(), "forwards");
    public static string LogsDir() => Path.Combine(StateRoot(), "logs");
    public static string BinDir() => Path.Combine(CacheRoot(), "bin");

    public static string SshConfigPath()
    {
        var path = Environment.GetEnvironmentVariable("DTSSH_SSH_CONFIG");
        return string.IsNullOrEmpty(path) ? Path.Combine(Home(), ".ssh", "config") : Path.GetFullPath(path);
    }

    // Owner-only permissions on Unix; Windows directories keep their inherited ACL.
    public static void EnsureDir(string dir)
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            Directory.CreateDirectory(dir);
        }
        else
        {
            var missing = new Stack<string>();
            for (var d = new DirectoryInfo(dir); d is not null && !d.Exists; d = d.Parent)
                missing.Push(d.FullName);
            foreach (var path in missing)
                Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    public static void EnsureAll()
    {
        MigrateLegacy();
        foreach (var d in new[] { HostDir(), ClientDir(), ForwardsDir(), LogsDir() })
            EnsureDir(d);
    }

    // dir is a real directory only this user can modify (plus SYSTEM and Administrators
    // on Windows). On Unix no ancestor may let other users swap it out, unless sticky.
    internal static bool IsPrivateDir(string dir)
    {
        if (OperatingSystem.IsWindows()) return WindowsPrivateDirProblem(dir) is null;
        try
        {
            var info = new DirectoryInfo(Path.GetFullPath(dir));
            if (!info.Exists || info.LinkTarget is not null || info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                return false;
            return UnixOwnerOnlyWrites(info.FullName) && SafeAncestors(info.Parent, 0);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return false;
        }
    }

    // Whether EnsureDir(dir) would yield a private dir, checked without creating it.
    internal static bool CanMakePrivateDir(string dir)
    {
        if (OperatingSystem.IsWindows()) return WindowsMakePrivateDirProblem(dir) is null;
        var info = new DirectoryInfo(Path.GetFullPath(dir));
        if (info.Exists || info.LinkTarget is not null) return IsPrivateDir(info.FullName);
        var p = info.Parent;
        while (p is not null && !p.Exists && p.LinkTarget is null) p = p.Parent;
        if (p is null) return false;
        try
        {
            return SafeAncestors(p, 0);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return false;
        }
    }

    [UnsupportedOSPlatform("windows")]
    private static bool SafeAncestors(DirectoryInfo? p, int depth)
    {
        for (; p is not null; p = p.Parent)
        {
            if (++depth > 64) return false;
            // A link's owner can replace it, even in a sticky dir.
            if (p.LinkTarget is not null)
                return TrustedLink(p.FullName) && p.ResolveLinkTarget(returnFinalTarget: false) is { } next
                    && SafeAncestors(p.Parent, depth) && SafeAncestors(new DirectoryInfo(next.FullName), depth);
            if (!UnixOwnerOnlyWrites(p.FullName, ancestor: true)) return false;
        }
        return true;
    }

    internal static bool TrustedLink(string path) =>
        OperatingSystem.IsWindows() || UnixOwner(path) is { } owner && Trusted(owner.User);

    [UnsupportedOSPlatform("windows")]
    internal static bool UnixOwnerOnlyWrites(string path, bool ancestor = false)
    {
        if (UnixOwner(path) is not { } owner || !Trusted(owner.User)) return false;
        var mode = File.GetUnixFileMode(path);
        if (ancestor && mode.HasFlag(UnixFileMode.StickyBit)) return true;
        if (mode.HasFlag(UnixFileMode.OtherWrite)) return false;
        if (!mode.HasFlag(UnixFileMode.GroupWrite)) return true;
        // The group bits are the ACL mask on Linux; don't accept an extended grant.
        return OperatingSystem.IsLinux() && !HasExtendedAcl(path) &&
            owner.Group == GetEffectiveGroupId() && PrivateGroup.Value;
    }

    [UnsupportedOSPlatform("windows")]
    internal static bool HasExtendedAcl(string path) =>
        GetXattr(path, "system.posix_acl_access", IntPtr.Zero, 0) >= 0 ||
        Marshal.GetLastPInvokeError() is not (61 or 95); // ENODATA or ENOTSUP mean none

    // Whether this user's primary group is theirs alone (a user private group, as with
    // umask 002). Local users must pass both the files and NSS; others NSS alone.
    private static readonly Lazy<bool> PrivateGroup = new(() =>
    {
        var uid = GetEffectiveUserId();
        var gid = GetEffectiveGroupId();
        try
        {
            var passwd = File.ReadAllLines("/etc/passwd");
            if (passwd.Any(line => line.Split(':') is [_, _, var id, ..] && id == uid.ToString()) &&
                !IsPrivateGroup(uid.ToString(), gid.ToString(), passwd, File.ReadLines("/etc/group")))
                return false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
        return LookupUser(uid) is { } user && LookupGroup(gid) is { } group &&
            IsUserPrivateGroup(user.Name, user.Gid, group.Name, gid, group.Members);
    });

    internal static bool IsPrivateGroup(string user, string group, IEnumerable<string> passwd, IEnumerable<string> groupFile)
    {
        var accounts = passwd.Select(line => line.Split(':'))
            .Where(fields => fields.Length >= 4 && fields[3] == group).ToArray();
        var groups = groupFile.Select(line => line.Split(':'))
            .Where(fields => fields.Length >= 4 && fields[2] == group).ToArray();
        return accounts.Length == 1 && accounts[0][2] == user && groups.Length == 1 &&
            groups[0][3].Split(',', StringSplitOptions.RemoveEmptyEntries).All(member => member == accounts[0][0]);
    }

    // pam_umask's usergroups rule: the primary group is named for the user and has no other members.
    internal static bool IsUserPrivateGroup(string user, uint userGid, string group, uint gid, IReadOnlyList<string> members) =>
        user == group && userGid == gid && members.All(member => member == user);

    [StructLayout(LayoutKind.Sequential)]
    private struct PasswdEntry
    {
        public IntPtr Name, Password;
        public uint Uid, Gid;
        public IntPtr Gecos, Dir, Shell;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct GroupEntry
    {
        public IntPtr Name, Password;
        public uint Gid;
        public IntPtr Members;
    }

    [DllImport("libc", EntryPoint = "getpwuid_r")]
    private static extern int GetPasswd(uint uid, out PasswdEntry entry, IntPtr buffer, nuint size, out IntPtr result);

    [DllImport("libc", EntryPoint = "getgrgid_r")]
    private static extern int GetGroup(uint gid, out GroupEntry entry, IntPtr buffer, nuint size, out IntPtr result);

    internal static (string Name, uint Gid)? LookupUser(uint uid) => WithBuffer<(string, uint)>((buffer, size) =>
    {
        var rc = GetPasswd(uid, out var e, buffer, size, out var found);
        if (rc != 0 || found == IntPtr.Zero || Marshal.PtrToStringUTF8(e.Name) is not { } name) return (rc, null);
        return (rc, (name, e.Gid));
    });

    internal static (string Name, string[] Members)? LookupGroup(uint gid) => WithBuffer<(string, string[])>((buffer, size) =>
    {
        var rc = GetGroup(gid, out var e, buffer, size, out var found);
        if (rc != 0 || found == IntPtr.Zero || Marshal.PtrToStringUTF8(e.Name) is not { } name) return (rc, null);
        var members = new List<string>();
        for (var i = 0; e.Members != IntPtr.Zero; i++)
        {
            var member = Marshal.ReadIntPtr(e.Members, i * IntPtr.Size);
            if (member == IntPtr.Zero) break;
            members.Add(Marshal.PtrToStringUTF8(member) ?? "");
        }
        return (rc, (name, members.ToArray()));
    });

    // Calls an NSS *_r function, growing its buffer on ERANGE. Any other failure is unknown.
    private static T? WithBuffer<T>(Func<IntPtr, nuint, (int Code, T? Value)> call) where T : struct
    {
        for (nuint size = 4096; size <= 1 << 20; size *= 2)
        {
            var buffer = Marshal.AllocHGlobal((nint)size);
            try
            {
                var (code, value) = call(buffer, size);
                if (code != 34) return value;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        return null;
    }

    // Under umask 002, v0.3.0 could leave cache/bin or its parent group-writable.
    // The O_* flag values used below are those of Linux x64 and arm64.
    [SupportedOSPlatformGuard("linux")]
    internal static bool CanRepairManagedBin =>
        OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture is Architecture.X64 or Architecture.Arm64;

    [UnsupportedOSPlatform("windows")]
    internal static bool RepairManagedBin()
    {
        if (!CanRepairManagedBin) return false;
        var root = CacheRoot();
        if (!Path.IsPathFullyQualified(root) || !Directory.Exists(root) || !SafeAncestors(new DirectoryInfo(root).Parent, 0))
            return false;
        var arm = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;
        var flags = 0x80000 | (arm ? 0x4000 | 0x8000 : 0x10000 | 0x20000); // O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW
        var parent = OpenAt(-100, root, flags, 0); // AT_FDCWD
        if (parent < 0) return false;
        var bin = -1;
        const int groupWrite = 0x10, sharedSearch = 0x9;
        try
        {
            if (Mode(parent) is not { } pm || !OpenBin()) return false;
            var bm = bin < 0 ? 0 : Mode(bin);
            if (bm is null || ((pm | bm.Value) & groupWrite) == 0) return false;
            UnlinkCopy();
            if ((pm & groupWrite) != 0)
            {
                // Removing search blocks further renames, but the write bit still marks the
                // directory untrusted to concurrent lookups. Reopen bin after sealing its parent.
                Chmod(parent, pm & ~sharedSearch);
                if (!OpenBin()) return false;
                bm = bin < 0 ? 0 : Mode(bin);
                if (bm is null) return false;
            }
            if ((bm.Value & groupWrite) != 0) Chmod(bin, bm.Value & ~sharedSearch);
            // Nothing planted before the directories were sealed can survive, including a lock
            // that is a link or belongs to someone else.
            UnlinkCopy(withLock: true);
            if ((bm.Value & groupWrite) != 0) Chmod(bin, bm.Value & ~groupWrite);
            if ((pm & groupWrite) != 0) Chmod(parent, pm & ~groupWrite);
            UnlinkCopy(withLock: true);
            return true;
        }
        finally { if (bin >= 0) Close(bin); Close(parent); }

        bool OpenBin()
        {
            if (bin >= 0) Close(bin);
            bin = OpenAt(parent, "bin", flags, 0);
            return bin >= 0 || Marshal.GetLastPInvokeError() == 2; // ENOENT is a normal first install.
        }

        static int? Mode(int fd) => FileStat(fd) is { } st && st.Uid == GetEffectiveUserId() &&
            (st.Mode & 0xF002) == 0x4000 ? st.Mode & 0xFFF : null; // owned directory, not other-writable

        static void Chmod(int fd, int mode)
        {
            if (FChmod(fd, (uint)mode) != 0)
                throw new IOException("cannot restrict the devtunnel cache: " + Marshal.GetLastPInvokeErrorMessage());
        }

        void UnlinkCopy(bool withLock = false)
        {
            foreach (var name in withLock ? new[] { "devtunnel", "devtunnel.lock" } : ["devtunnel"])
                if (bin >= 0 && UnlinkAt(bin, name, 0) != 0 && Marshal.GetLastPInvokeError() != 2)
                    throw new IOException($"cannot remove the old managed {name}: " + Marshal.GetLastPInvokeErrorMessage());
        }
    }

    // Owner, mode and link count of path itself, not of a link's target; null if missing or unreadable.
    [UnsupportedOSPlatform("windows")]
    internal static (uint Uid, int Mode, uint Links)? LStat(string path)
    {
        if (OperatingSystem.IsMacOS())
            return (RuntimeInformation.ProcessArchitecture == Architecture.X64 ? MacStatIntel(path, out var m) : MacStatArm(path, out m)) == 0
                ? (m.Uid, m.Mode, m.Links) : null;
        const uint wanted = 0x1 | 0x2 | 0x4 | 0x8; // STATX_TYPE | STATX_MODE | STATX_NLINK | STATX_UID
        try
        {
            return Stat(-100, path, 0x100, wanted, out var st) == 0 && (st.Mask & wanted) == wanted ? (st.Uid, st.Mode, st.Links) : null;
        }
        catch (EntryPointNotFoundException) { return null; }
    }

    private static (uint Uid, ushort Mode)? FileStat(int fd)
    {
        const uint wanted = 0x1 | 0x2 | 0x8; // STATX_TYPE | STATX_MODE | STATX_UID
        try
        {
            return Stat(fd, "", 0x1000, wanted, out var st) == 0 && (st.Mask & wanted) == wanted ? (st.Uid, st.Mode) : null;
        }
        catch (EntryPointNotFoundException) { return null; }
    }

    [DllImport("libc", EntryPoint = "openat", SetLastError = true)]
    private static extern int OpenAt(int dir, string path, int flags, uint mode);

    [DllImport("libc", EntryPoint = "fchmod", SetLastError = true)]
    private static extern int FChmod(int fd, uint mode);

    [DllImport("libc", EntryPoint = "unlinkat", SetLastError = true)]
    private static extern int UnlinkAt(int fd, string name, int flags);

    [DllImport("libc", EntryPoint = "close")]
    private static extern int Close(int fd);

    [UnsupportedOSPlatform("windows")]
    internal static uint? OwnerId(string path) => UnixOwner(path)?.User;

    internal static uint CurrentUserId() => GetEffectiveUserId();

    // Only suggest fixing the outermost writable directory if its parents, including
    // any link targets, prevent others from replacing it.
    [UnsupportedOSPlatform("windows")]
    internal static string? UnsafeAncestor(string dir)
    {
        var leaf = Path.GetFullPath(dir);
        var chain = new List<DirectoryInfo>();
        for (var d = new DirectoryInfo(leaf); d is not null; d = d.Parent)
            if (d.Exists) chain.Add(d);
        chain.Reverse();
        try
        {
            var bad = chain.FirstOrDefault(d => d.LinkTarget is null &&
                !UnixOwnerOnlyWrites(d.FullName, ancestor: d.FullName != leaf));
            return bad is not null && SafeAncestors(bad.Parent, 0) ? bad.FullName : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException) { return null; }
    }

    // macOS ACLs can grant writes the mode hides. Recheck them on any inode or metadata change.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (ulong Inode, long Sec, long Nsec)> MacAcls = new();

    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct DarwinStat
    {
        [FieldOffset(4)] public ushort Mode;
        [FieldOffset(6)] public ushort Links;
        [FieldOffset(8)] public ulong Inode;
        [FieldOffset(16)] public uint Uid;
        [FieldOffset(20)] public uint Gid;
        [FieldOffset(64)] public long ChangeSeconds;
        [FieldOffset(72)] public long ChangeNanos;
    }

    [DllImport("libc", EntryPoint = "lstat$INODE64")]
    private static extern int MacStatIntel(string path, out DarwinStat result);

    [DllImport("libc", EntryPoint = "lstat")]
    private static extern int MacStatArm(string path, out DarwinStat result);

    private static string ReadMacAcl(string path)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            var result = Proc.RunAsync("/bin/ls", ["-led", "--", path], timeout.Token).GetAwaiter().GetResult();
            return result.Ok ? result.Stdout : "?";
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or OperationCanceledException)
        {
            return "?";
        }
    }

    private static readonly HashSet<string> WriteRights =
    [
        "write", "append", "add_file", "add_subdirectory", "delete", "delete_child",
        "writeattr", "writeextattr", "writesecurity", "chown",
    ];

    // Whether an `ls -le` listing has an entry letting anyone but user or root write.
    // Unreadable listings and unrecognised entries count as grants.
    internal static bool GrantsForeignWrite(string listing, string user)
    {
        var lines = listing.Split('\n');
        if (lines[0].Length == 0 || lines[0] == "?") return true;
        foreach (var line in lines.Skip(1))
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(line, @"^\s*\d+:")) continue;
            var m = System.Text.RegularExpressions.Regex.Match(line,
                @"^\s*\d+:\s+(\S+)\s+(?:inherited\s+)?(allow|deny)\s+(\S+)\s*$");
            if (!m.Success) return true;
            if (m.Groups[2].Value == "deny" || m.Groups[1].Value is var who && (who == "user:" + user || who == "user:root"))
                continue;
            if (m.Groups[3].Value.Split(',').Any(WriteRights.Contains)) return true;
        }
        return false;
    }

    private static bool Trusted(uint uid) => uid == 0 || uid == GetEffectiveUserId();

    // statx has the same layout on Linux x64 and arm64. Don't spawn stat per path component.
    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct Statx
    {
        [FieldOffset(0)] public uint Mask;
        [FieldOffset(16)] public uint Links;
        [FieldOffset(20)] public uint Uid;
        [FieldOffset(24)] public uint Gid;
        [FieldOffset(28)] public ushort Mode;
    }

    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int Stat(int dir, string path, int flags, uint mask, out Statx result);

    [DllImport("libc", EntryPoint = "getxattr", SetLastError = true)]
    private static extern nint GetXattr(string path, string name, IntPtr value, nuint size);

    [DllImport("libc", EntryPoint = "getegid")]
    private static extern uint GetEffectiveGroupId();

    private static (uint User, uint Group)? UnixOwner(string path)
    {
        if (OperatingSystem.IsMacOS())
        {
            var code = RuntimeInformation.ProcessArchitecture == Architecture.X64
                ? MacStatIntel(path, out var st) : MacStatArm(path, out st);
            if (code != 0) return null;
            var stamp = (st.Inode, st.ChangeSeconds, st.ChangeNanos);
            if (!MacAcls.TryGetValue(path, out var cached) || cached != stamp)
            {
                if (GrantsForeignWrite(ReadMacAcl(path), Environment.UserName)) return null;
                MacAcls[path] = stamp;
            }
            return (st.Uid, st.Gid);
        }
        if (OperatingSystem.IsLinux())
        {
            const uint uidAndGid = 0x18;
            try
            {
                var rc = Stat(-100, path, 0x100, uidAndGid, out var st);
                if (rc < 0 && Marshal.GetLastPInvokeError() == 2) return null;
                if (rc == 0 && (st.Mask & uidAndGid) == uidAndGid)
                    return (st.Uid, st.Gid);
            }
            catch (EntryPointNotFoundException) { /* Older libc: use stat below. */ }
        }
        if (!File.Exists("/usr/bin/stat"))
            throw new Auth.DtsshException("cannot verify devtunnel ownership: install /usr/bin/stat");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        string[] args = ["-c", "%u:%g", "--", path];
        try
        {
            var result = Proc.RunAsync("/usr/bin/stat", args, timeout.Token).GetAwaiter().GetResult();
            return result.Ok && result.StdoutTrim.Split(':') is [var uid, var gid] &&
                uint.TryParse(uid, out var owner) && uint.TryParse(gid, out var group) ? (owner, group) : null;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or OperationCanceledException)
        {
            return null;
        }
    }

    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint GetEffectiveUserId();

    // Why dir isn't a private directory, or null if it is. The reason names the directory, and
    // the account and right, or the owner, that would let someone else replace it.
    // includeInheritOnly also checks what new files or folders inside dir would inherit, for
    // callers that create files there (the managed CLI and its lock).
    [SupportedOSPlatform("windows")]
    internal static string? WindowsPrivateDirProblem(string dir, bool includeInheritOnly = false)
    {
        try
        {
            var info = DosDevices.OpenDirectory(dir);
            if (WindowsAttributes(info.FullName) is not { } attributes) return $"{info.FullName} doesn't exist";
            if (!attributes.HasFlag(FileAttributes.Directory)) return $"{info.FullName} isn't a directory";
            if (info.LinkTarget is not null || attributes.HasFlag(FileAttributes.ReparsePoint))
                return $"{info.FullName} is a link or other reparse point";
            return WindowsWriter(info, ancestor: false, includeInheritOnly) ?? WindowsAncestorProblem(info);
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return $"can't check {dir}: {e.Message}";
        }
    }

    // Why EnsureDir(dir) wouldn't yield a private directory, or null. A new directory gets its
    // parent's inheritable entries, so those count too.
    [SupportedOSPlatform("windows")]
    internal static string? WindowsMakePrivateDirProblem(string dir)
    {
        try
        {
            var info = DosDevices.OpenDirectory(dir);
            if (WindowsAttributes(info.FullName) is not null || info.LinkTarget is not null) return WindowsPrivateDirProblem(info.FullName);
            var p = DosDevices.LiteralParent(info);
            FileAttributes? attributes = null;
            for (; p is not null; p = DosDevices.LiteralParent(p))
            {
                try { if ((attributes = WindowsAttributes(p.FullName)) is not null || p.LinkTarget is not null) break; }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return $"can't check {p.FullName}: {e.Message}"; }
            }
            if (p is null) return $"no parent of {info.FullName} exists";
            // Keep the attributes from the read that found p: if p vanishes in between, a second
            // read reports every attribute set. A link found without them is still a link.
            if (attributes is not { } a) return $"{p.FullName} is a link or other reparse point";
            if (!a.HasFlag(FileAttributes.Directory)) return $"{p.FullName} isn't a directory";
            if (a.HasFlag(FileAttributes.ReparsePoint)) return $"{p.FullName} is a link or other reparse point";
            return WindowsWriter(p, ancestor: false, includeInheritOnly: true) ?? WindowsAncestorProblem(p);
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return $"can't check {dir}: {e.Message}";
        }
    }

    // DirectoryInfo.Exists is false for a path whose attributes can't be read as well as a missing
    // one, so read them instead: null means missing, and an access error reaches the caller's catch.
    [SupportedOSPlatform("windows")]
    private static FileAttributes? WindowsAttributes(string path)
    {
        try { return File.GetAttributes(path); }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return null; }
    }

    // Why a folder above dir isn't safe, or null: it checks the folders above dir, not dir itself,
    // which the callers check first. It starts from dir rather than its Parent, since a subst root
    // such as Q:\ has no Parent, and ParentProblem steps from it into the folder it maps (#64). Like
    // WindowsWriter, it names a folder whose attributes can't be read, not the one asked about.
    [SupportedOSPlatform("windows")]
    internal static string? WindowsAncestorProblem(DirectoryInfo dir)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (DirectoryInfo? info = dir; ;)
        {
            if (DosDevices.ParentProblem(info, seen, out info) is { } problem) return problem;
            if (info is null) return null;
            try
            {
                var attributes = File.GetAttributes(info.FullName);
                if (!attributes.HasFlag(FileAttributes.Directory)) return $"{info.FullName} isn't a directory";
                if (attributes.HasFlag(FileAttributes.ReparsePoint)) return $"{info.FullName} is a link or other reparse point";
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return $"can't check {info.FullName}: {e.Message}"; }
            if (WindowsWriter(info, ancestor: true) is { } why) return why;
        }
    }

    // Lets a test give a directory a stand-in ACL, such as a data drive's for this drive's real
    // root, and run the whole check against it. A null hook, or a null result, reads the real ACL.
    // AsyncLocal keeps it to the test that set it, so tests running in parallel never see it.
    [SupportedOSPlatform("windows")]
    internal static readonly AsyncLocal<Func<DirectoryInfo, DirectorySecurity?>?> TestAcl = new();

    // A directory whose ACL can't be read is named here, not left to a caller that knows only the
    // directory it was asked about.
    [SupportedOSPlatform("windows")]
    private static string? WindowsWriter(DirectoryInfo dir, bool ancestor, bool includeInheritOnly = false)
    {
        DirectorySecurity acl;
        try { acl = TestAcl.Value?.Invoke(dir) ?? dir.GetAccessControl(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
        {
            return $"can't check {dir.FullName}: {e.Message}";
        }
        return UntrustedAccess(acl, WindowsWriteRights(ancestor, dir.Parent is null && IsLocalVolumeRoot(dir.FullName)),
            dir.FullName, includeInheritOnly);
    }

    private const int GenericAll = 0x10000000, GenericWrite = 0x40000000;

    // Rights that let someone replace or redirect a path. Others may add entries to an ancestor,
    // but not remove or rename them, delete or rename the ancestor, or change its ACL or owner.
    // A local volume's root can't be deleted or renamed, so DELETE there is inert, and data
    // drives grant it to Authenticated Users (#60).
    [SupportedOSPlatform("windows")]
    internal static int WindowsWriteRights(bool ancestor, bool volumeRoot = false)
    {
        var rights = (int)(FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions
            | FileSystemRights.TakeOwnership) | GenericAll;
        if (!volumeRoot) rights |= (int)FileSystemRights.Delete;
        if (!ancestor) rights |= (int)(FileSystemRights.WriteData | FileSystemRights.AppendData) | GenericWrite;
        return rights;
    }

    // Why someone besides this user, SYSTEM, Administrators or TrustedInstaller could change
    // path: its owner, or an allow entry granting any of rights. Null if nobody else can. Deny
    // entries aren't weighed against it, so the message says what the entry allows, not what the
    // account can do. includeInheritOnly also counts what new folders or files in path would
    // inherit, named for them. Neither is a volume's root, so DELETE counts in what they inherit
    // even when rights omit it: only an entry that applies to path alone keeps a root's exemption.
    // FILE_DELETE_CHILD means nothing on a file, which has no children, so it counts only on folders.
    //
    // Walks the raw DACL: GetAccessRules drops object ACEs, so an AccessAllowedObject entry with
    // no GUID passes it, yet grants write on NTFS and ReFS. Any allow ACE that isn't a plain
    // CommonAce is rejected for untrusted SIDs (fail closed).
    [SupportedOSPlatform("windows")]
    internal static string? UntrustedAccess(FileSystemSecurity acl, int rights, string path, bool includeInheritOnly = false)
    {
        const int deleteChild = (int)FileSystemRights.DeleteSubdirectoriesAndFiles;
        var folder = acl is DirectorySecurity;
        if (!folder) rights &= ~deleteChild;
        using var identity = WindowsIdentity.GetCurrent();
        var me = identity.User;
        var raw = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
        if (raw.DiscretionaryAcl is null) return $"{path} has no access control list";
        bool Trusted(SecurityIdentifier? s) => s is not null
            && (s == me || s.IsWellKnown(WellKnownSidType.LocalSystemSid)
                || s.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)
                || s.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" // TrustedInstaller
                || s.Value is "S-1-3-0" or "S-1-3-4"); // CREATOR OWNER, OWNER RIGHTS
        var owner = acl.GetOwner(typeof(SecurityIdentifier));
        if (owner is not SecurityIdentifier ownerSid || !Trusted(ownerSid))
            return owner is null ? $"{path} has no owner" : $"{path} is owned by {AccountName(owner)}";
        foreach (GenericAce ace in raw.DiscretionaryAcl)
        {
            // Only allow entries matter.  Deny entries don't make a path trusted (the message
            // says what the entry allows, not what the account can do), and audit/alarm/label
            // entries don't grant access.  CommonAce covers both plain and callback (conditional)
            // allow entries: a callback CommonAce has IsCallback and AceType AccessAllowedCallback,
            // but keeps AceQualifier.AccessAllowed.  GetAccessRules projects both, so both were
            // already evaluated by mask; the mask is a safe over-approximation, since the condition
            // can only restrict, never expand, what the mask allows.
            if (ace is not CommonAce { AceQualifier: AceQualifier.AccessAllowed } ca)
            {
                // GetAccessRules drops ObjectAce entries entirely.  An AccessAllowedObject entry
                // with no GUID grants full access on NTFS and ReFS.  Fail closed for untrusted
                // SIDs on any allow ACE type that isn't a CommonAce.
                if (ace is ObjectAce { AceQualifier: AceQualifier.AccessAllowed } oa)
                {
                    if (!Trusted(oa.SecurityIdentifier))
                        return $"a non-standard access entry for {AccountName(oa.SecurityIdentifier)} on {path}";
                }
                else if (IsAllowAceType(ace.AceType))
                {
                    // CustomAce or future types: no SID available, fail closed.
                    if (ace is not KnownAce ka || !Trusted(ka.SecurityIdentifier))
                        return $"a non-standard access entry on {path}";
                }
                continue;
            }
            if (Trusted(ca.SecurityIdentifier)) continue;
            var entry = ca.AccessMask;
            var inheritOnly = ca.AceFlags.HasFlag(AceFlags.InheritOnly);
            var own = inheritOnly ? 0 : entry & rights;
            if (own != 0) return $"an entry allows {AccountName(ca.SecurityIdentifier)} {RightNames(own, folder)} on {path}";
            if (!includeInheritOnly || (!inheritOnly && (ca.AceFlags & (AceFlags.ContainerInherit | AceFlags.ObjectInherit)) == 0))
                continue;
            var toFolders = ca.AceFlags.HasFlag(AceFlags.ContainerInherit);
            // An object-inheritable entry that doesn't propagate reaches only files made directly in path.
            if (!toFolders && ca.AceFlags.HasFlag(AceFlags.NoPropagateInherit)) continue;
            var inherited = entry & (rights | (int)FileSystemRights.Delete) & (toFolders ? ~0 : ~deleteChild);
            if (inherited != 0)
                return $"an entry allows {AccountName(ca.SecurityIdentifier)} {RightNames(inherited, toFolders)} on new {(toFolders ? "folders" : "files")} in {path}";
        }
        return null;
    }

    // Allow-type ACE types that GetAccessRules might not project; CommonAce.AccessAllowed (0x00)
    // is handled by its own branch.
    [SupportedOSPlatform("windows")]
    private static bool IsAllowAceType(AceType type) => type is AceType.AccessAllowed
        or AceType.AccessAllowedObject or AceType.AccessAllowedCallback
        or AceType.AccessAllowedCallbackObject or AceType.AccessAllowedCompound;

    [SupportedOSPlatform("windows")]
    private static string AccountName(IdentityReference id)
    {
        try { return id.Translate(typeof(NTAccount)).Value; }
        catch (SystemException) { return id.Value; }
    }

    // A folder's names for the bits a file calls write and append: adding files and subfolders.
    private static readonly (int Bit, string File, string Folder)[] RightLabels =
    [
        (0x2, "FILE_WRITE_DATA", "FILE_ADD_FILE"), (0x4, "FILE_APPEND_DATA", "FILE_ADD_SUBDIRECTORY"),
        (0x40, "FILE_DELETE_CHILD", "FILE_DELETE_CHILD"), (0x10000, "DELETE", "DELETE"), (0x40000, "WRITE_DAC", "WRITE_DAC"),
        (0x80000, "WRITE_OWNER", "WRITE_OWNER"), (GenericWrite, "GENERIC_WRITE", "GENERIC_WRITE"), (GenericAll, "GENERIC_ALL", "GENERIC_ALL"),
    ];

    private static string RightNames(int rights, bool folder) =>
        string.Join(", ", RightLabels.Where(r => (rights & r.Bit) != 0).Select(r => folder ? r.Folder : r.File));

    // A local volume's root can't be deleted or renamed. Check the final path, not Parent alone:
    // a subst drive's root is an ordinary folder, which its real path can rename.
    [SupportedOSPlatform("windows")]
    internal static bool IsLocalVolumeRoot(string path)
    {
        // GetDriveType needs the final separator too, and takes a root in any spelling, where
        // DriveInfo takes only a drive letter.
        var root = DosDevices.WithFinalSeparator(path);
        if (GetDriveType(root) is not (2 /* DRIVE_REMOVABLE */ or 3 /* DRIVE_FIXED */)) return false;
        using var handle = DosDevices.OpenVolumeRoot(root);
        return handle is not null;
    }

    [DllImport("kernel32.dll", EntryPoint = "GetDriveTypeW", CharSet = CharSet.Unicode)]
    private static extern uint GetDriveType(string root);

    // A protected ACL granting only the current user access.
    [SupportedOSPlatform("windows")]
    internal static FileSecurity OwnerOnlyFileSecurity()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var me = identity.User!;
        var s = new FileSecurity();
        s.SetOwner(me);
        s.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        s.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, AccessControlType.Allow));
        return s;
    }

    internal static FileStream CreatePrivateFile(string path)
    {
        if (OperatingSystem.IsWindows())
            return new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write | FileSystemRights.Synchronize,
                FileShare.None, 4096, FileOptions.None, OwnerOnlyFileSecurity());
        return new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
        });
    }

    // Moves a legacy ~/.dtssh into the XDG roots. Best-effort, XDG mode only.
    private static void MigrateLegacy()
    {
        if (SingleRoot().ok) return;
        var legacy = Path.Combine(Home(), ".dtssh");
        if (!Directory.Exists(legacy)) return;

        foreach (var (sub, dest) in new[]
        {
            ("host", HostDir()), ("client", ClientDir()),
            ("forwards", ForwardsDir()), ("logs", LogsDir()), ("bin", BinDir()),
        })
        {
            var src = Path.Combine(legacy, sub);
            if (!Directory.Exists(src) || Directory.Exists(dest)) continue;
            try
            {
                var parent = Path.GetDirectoryName(dest);
                if (parent is not null) EnsureDir(parent);
                Directory.Move(src, dest);
            }
            catch { /* best-effort */ }
        }
        try
        {
            if (Directory.Exists(legacy) && !Directory.EnumerateFileSystemEntries(legacy).Any())
                Directory.Delete(legacy);
        }
        catch { /* best-effort */ }
    }
}
