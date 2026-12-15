using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Dtssh.Auth;

namespace Dtssh.Infra;

internal static class PrivateFiles
{
    public static void EnsureDirectory(string path)
    {
        RejectLink(path);
        if (OperatingSystem.IsWindows())
        {
            var directory = new DirectoryInfo(path);
            if (directory.Exists) CheckOwner(directory.GetAccessControl(AccessControlSections.Owner));
            var security = DirectorySecurity();
            directory.Create(security);
            directory.SetAccessControl(security);
        }
        else
        {
            const UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            // CreateDirectory(path, mode) gives missing parents the umask default, so create them first.
            Paths.EnsureDir(path);
            File.SetUnixFileMode(path, mode);
        }
    }

    public static string ReadAllText(string path)
    {
        RejectLink(path);
        return File.ReadAllText(path);
    }

    public static void Restrict(string path)
    {
        RejectLink(path);
        if (OperatingSystem.IsWindows())
        {
            CheckOwner(new FileInfo(path).GetAccessControl(AccessControlSections.Owner));
            new FileInfo(path).SetAccessControl(FileSecurity());
        }
        else
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    public static FileStream Lock(string path)
    {
        EnsureDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        RejectLink(path);
        return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
    }

    public static void WriteAllText(string path, string contents, bool protectDirectory = true) =>
        WriteAllBytes(path, Encoding.UTF8.GetBytes(contents), protectDirectory);

    public static void WriteAllBytes(string path, byte[] contents, bool protectDirectory = true)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path))!;
        if (protectDirectory || !Directory.Exists(directory))
            EnsureDirectory(directory);
        else
            RejectLink(directory);
        RejectLink(path);

        var temporary = Path.Combine(directory, ".dtssh-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
            };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var stream = OperatingSystem.IsWindows()
                ? new FileInfo(temporary).Create(FileMode.CreateNew, FileSystemRights.Write,
                    FileShare.None, 4096, FileOptions.None, FileSecurity())
                : new FileStream(temporary, options))
            {
                stream.Write(contents);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    public static void RejectLink(string path)
    {
        if (IsLink(path))
            throw new DtsshException("refusing to use a symbolic link or reparse point for dtssh state");
    }

    public static bool IsLink(string path)
    {
        try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier Owner()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User ?? throw new DtsshException("could not determine the current Windows user");
    }

    [SupportedOSPlatform("windows")]
    private static void CheckOwner(FileSystemSecurity security)
    {
        var owner = security.GetOwner(typeof(SecurityIdentifier));
        if (!Equals(owner, Owner()) &&
            !Equals(owner, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)) &&
            !Equals(owner, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)))
            throw new DtsshException("dtssh state is owned by another Windows user; refusing to change its permissions");
    }

    [SupportedOSPlatform("windows")]
    private static FileSecurity FileSecurity()
    {
        var owner = Owner();
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[]
        {
            owner,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
        })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        return security;
    }

    [SupportedOSPlatform("windows")]
    private static DirectorySecurity DirectorySecurity()
    {
        var owner = Owner();
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[]
        {
            owner,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
        })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        return security;
    }
}
