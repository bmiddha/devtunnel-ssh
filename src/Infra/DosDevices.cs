using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using Microsoft.Win32.SafeHandles;

namespace Dtssh.Infra;

// Resolves Windows DosDevices aliases (subst drives and DefineDosDevice mappings) one hop
// at a time so directory trust walks continue through a mapped root's backing parents (#64).
internal static class DosDevices
{
    internal enum RootKind { DosDevice, Unc, Unsupported }

    [SupportedOSPlatform("windows")]
    internal static Func<string, string?> LookupDevice { get; set; } = QueryDevice;

    [SupportedOSPlatform("windows")]
    internal static DirectoryInfo OpenDirectory(string dir)
    {
        // Expanding via a dummy child matches Win32 resolution of a file inside dir: an interior
        // trailing space stays intact (and an 8.3 short name can expand to a trailing space or
        // period) before WrapLiteralPath keeps it under '\\?\' so ACL reads don't trim it.
        var expanded = Path.GetDirectoryName(Path.GetFullPath(Path.Combine(dir, "x"))) ?? Path.GetFullPath(dir);
        return new DirectoryInfo(WrapLiteralPath(expanded));
    }

    [SupportedOSPlatform("windows")]
    internal static DirectoryInfo? LiteralParent(DirectoryInfo dir) =>
        dir.Parent is { } next ? new DirectoryInfo(WrapLiteralPath(next.FullName)) : null;

    internal static string WrapLiteralPath(string fullPath) =>
        fullPath is [.., ' ' or '.'] || fullPath.StartsWith(@"\\.\", StringComparison.Ordinal)
            ? ToExtendedPath(fullPath) : fullPath;

    // Steps to dir's parent, crossing a subst or DefineDosDevice root into its backing target.
    // Returns null when parent is valid (including null at a real volume or UNC root), or a
    // reason string when the root loops, cannot be resolved, or points at a raw device subpath.
    [SupportedOSPlatform("windows")]
    internal static string? ParentProblem(DirectoryInfo dir, HashSet<string> seenDevices, out DirectoryInfo? parent)
    {
        if (LiteralParent(dir) is { } next)
        {
            parent = next;
            return null;
        }

        parent = null;
        var root = dir.FullName;
        switch (ClassifyRoot(root, out var device))
        {
            case RootKind.Unc:
                return LookupDevice("UNC") is { } unc && unc.Equals(@"\Device\Mup", StringComparison.OrdinalIgnoreCase)
                    ? null : $"can't check {root}: unsupported UNC mapping";
            case RootKind.Unsupported:
                return $"can't check {root}: unsupported root";
        }

        if (seenDevices.Count >= 32 || !seenDevices.Add(device!))
            return $"{root} loops through drive mappings";

        // QueryDosDeviceW gives the raw DosDevices target before filesystem reparse points.
        // Do not replace this with GetFinalPathNameByHandle alone: that resolves junctions and
        // directory symlinks in one jump, skipping untrusted parents above the link.
        if (LookupDevice(device!) is not { } target)
            return $"can't resolve {root}";

        try
        {
            // Reject explicit \GLOBAL??\ targets: Windows resolves them in the global namespace,
            // whereas subsequent path and QueryDosDeviceW hops check logon-local shadows first.
            if (target.StartsWith(@"\GLOBAL??\", StringComparison.OrdinalIgnoreCase))
                return $"can't check {root}: unsupported global mapping {target}";

            if (IsAliasPrefix(target))
            {
                if (ParseAliasTarget(target) is not { } mapped)
                    return $"can't check {root}: unsupported mapping {target}";
                parent = new DirectoryInfo(mapped);
                return null;
            }
            if (!target.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
                return $"can't check {root}: unsupported mapping {target}";

            if (device!.Length == 2 && device[1] == ':' && new DriveInfo(device + @"\").DriveType == DriveType.Network)
                return null;

            return IsVolumeRoot(root, target) ? null : $"can't check {root}: not a volume root";
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or SecurityException)
        {
            parent = null;
            return $"can't check {root}: {e.Message}";
        }
    }

    internal static RootKind ClassifyRoot(string fullPath, out string? device)
    {
        device = null;
        if (fullPath.Length is 2 or 3 && char.IsAsciiLetter(fullPath[0]) && fullPath[1] == ':'
            && (fullPath.Length == 2 || fullPath[2] == '\\'))
        {
            device = fullPath[..2];
            return RootKind.DosDevice;
        }

        if (fullPath.StartsWith(@"\\?\", StringComparison.Ordinal)
            || fullPath.StartsWith(@"\\.\", StringComparison.Ordinal)
            || fullPath.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            var rest = fullPath[4..].TrimEnd('\\');
            if (rest.Length == 0 || rest.Contains('/')) return RootKind.Unsupported;
            if (rest.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase))
            {
                var unc = rest[4..].Split('\\');
                return unc.Length == 2 && unc[0].Length > 0 && unc[1].Length > 0
                    ? RootKind.Unc : RootKind.Unsupported;
            }
            if (rest.Contains('\\') || rest.Equals("GLOBALROOT", StringComparison.OrdinalIgnoreCase))
                return RootKind.Unsupported;
            device = rest;
            return RootKind.DosDevice;
        }

        if (fullPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var unc = fullPath[2..].TrimEnd('\\').Split('\\');
            return unc.Length == 2 && unc[0].Length > 0 && unc[1].Length > 0
                ? RootKind.Unc : RootKind.Unsupported;
        }

        return RootKind.Unsupported;
    }

    private static string ToExtendedPath(string fullPath) =>
        fullPath.StartsWith(@"\\?\", StringComparison.Ordinal)
        || fullPath.StartsWith(@"\??\", StringComparison.Ordinal) ? fullPath
        : fullPath.StartsWith(@"\\.\", StringComparison.Ordinal) ? @"\\?\" + fullPath[4..]
        : fullPath.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + fullPath[2..]
        : @"\\?\" + fullPath;

    internal static bool IsAliasPrefix(string target) =>
        target.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase);

    internal static string? ParseAliasTarget(string target)
    {
        if (!IsAliasPrefix(target)) return null;
        var rest = target[4..];
        if (rest.Length == 0 || rest[0] == '\\' || rest.Contains('/')) return null;
        rest = rest.TrimEnd('\\');
        if (rest.Length == 0) return null;

        // Raw DefineDosDevice targets can embed '.' or '..' segments that Path.GetFullPath
        // would collapse, or trailing spaces/periods that Win32 trims when reading an
        // ancestor's ACL (inspecting a sibling directory instead of the real NT component).
        var parts = rest.Split('\\');
        if (parts.Any(InvalidTargetSegment)) return null;
        if (parts[0].Equals("GLOBALROOT", StringComparison.OrdinalIgnoreCase)) return null;

        // Keep mapped Win32 and UNC paths under '\\?\' so DirectoryInfo and GetAccessControl
        // neither expand 8.3 short names (such as SIB~1 -> 'sib ') nor trim trailing spaces.
        if (parts[0].Equals("UNC", StringComparison.OrdinalIgnoreCase))
            return parts.Length >= 3 && !parts.Skip(1).Any(p => p.Contains(':')) ? @"\\?\UNC\" + rest[4..] : null;

        var driveLetter = parts[0].Length == 2 && char.IsAsciiLetter(parts[0][0]) && parts[0][1] == ':';
        if ((driveLetter ? parts.Skip(1) : parts).Any(p => p.Contains(':'))) return null;
        return parts.Length == 1 ? @"\\?\" + parts[0] + @"\" : @"\\?\" + rest;
    }

    // Trailing '.' also covers '.' and '..' segments.
    private static bool InvalidTargetSegment(string part) =>
        part.Length == 0 || part[^1] is ' ' or '.'
        || part.Any(c => char.IsControl(c) || c is '?' or '*' or '"' or '<' or '>' or '|');

    [SupportedOSPlatform("windows")]
    internal static string? QueryDevice(string device)
    {
        for (var size = 1024; size <= 65536; size *= 2)
        {
            var buffer = new char[size];
            var chars = QueryDosDevice(device, buffer, (uint)buffer.Length);
            if (chars != 0)
            {
                // MULTI_SZ: the first null-terminated entry is the active mapping; any
                // later entries are shadowed prior definitions on the stack.
                var end = Array.IndexOf(buffer, '\0', 0, (int)chars);
                var active = new string(buffer, 0, end >= 0 ? end : (int)chars);
                return active.Length > 0 ? active : null;
            }
            if (Marshal.GetLastPInvokeError() != 122 /* ERROR_INSUFFICIENT_BUFFER */)
                return null;
        }
        return null;
    }

    // A volume's root can come in any spelling, D:\, \\?\D:\, \\.\D:\ or a volume GUID path
    // (\\?\Volume{...}\), and without its final separator, which this adds as a backslash. Without
    // it, \\?\D: and \\.\D: name the volume device itself, not its root folder, and
    // GetFinalPathNameByHandle fails there with ERROR_INVALID_FUNCTION.
    internal static string WithFinalSeparator(string path) => Path.EndsInDirectorySeparator(path) ? path : path + '\\';

    // Opens path's root folder if it's a volume's root, whose final path within the volume is just
    // '\'; otherwise null. FILE_FLAG_OPEN_REPARSE_POINT opens a junction itself: followed to a
    // volume's root, it would pass as that root.
    [SupportedOSPlatform("windows")]
    internal static SafeFileHandle? OpenVolumeRoot(string path)
    {
        var handle = CreateFile(WithFinalSeparator(path), 0x80 /* FILE_READ_ATTRIBUTES */, 7 /* share all */, IntPtr.Zero,
            3 /* OPEN_EXISTING */, 0x02200000 /* FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT */, IntPtr.Zero);
        var isRoot = false;
        try
        {
            if (handle.IsInvalid) return null;
            var none = new char[4];
            isRoot = GetFinalPathNameByHandle(handle, none, (uint)none.Length, 4 /* VOLUME_NAME_NONE */) == 1
                && none[0] == '\\';
            return isRoot ? handle : null;
        }
        finally
        {
            // A root's handle goes to the caller; close any other, even if the check throws.
            if (!isRoot) handle.Dispose();
        }
    }

    [SupportedOSPlatform("windows")]
    internal static bool IsVolumeRoot(string path, string deviceTarget)
    {
        // VOLUME_NAME_NT must match deviceTarget + '\' so any raw filesystem subpath or
        // redirected target fails closed (while nested volume names whose NT path matches pass).
        using var handle = OpenVolumeRoot(path);
        if (handle is null) return false;
        var expectedNt = deviceTarget.TrimEnd('\\') + @"\";
        var nt = new char[expectedNt.Length + 2];
        var ntLen = GetFinalPathNameByHandle(handle, nt, (uint)nt.Length, 2 /* VOLUME_NAME_NT */);
        return ntLen == expectedNt.Length
            && nt.AsSpan(0, (int)ntLen).Equals(expectedNt, StringComparison.OrdinalIgnoreCase);
    }

    [DllImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string? deviceName, [Out] char[] targetPath, uint max);

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle file,
        [Out] char[] path, uint size, uint flags);
}
