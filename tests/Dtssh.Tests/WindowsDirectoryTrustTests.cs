using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Dtssh.Auth;
using Dtssh.Infra;

namespace Dtssh.Tests;

// Which Windows directories may hold the devtunnel CLI, and what dtssh says when one can't (#60).
public sealed class WindowsDirectoryTrustTests
{
    // DACLs read from real roots with (Get-Acl ...).Sddl: a data drive's, as Dev Drives and
    // Format-Volume's NTFS volumes have it, and a default system drive's.
    private const string DataDriveDacl = "D:(A;OICIIO;SDGXGWGR;;;AU)(A;;0x1301bf;;;AU)(A;OICIIO;GA;;;SY)(A;;FA;;;SY)"
        + "(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)";
    private const string SystemDriveAces = "(A;;LC;;;AU)(A;OICIIO;SDGXGWGR;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        + "(A;OICI;0x1200a9;;;BU)";
    private const string SystemDriveDacl = "D:PAI" + SystemDriveAces;
    private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    [Fact]
    public void DeleteOnALocalVolumeRootDoesNotCount()
    {
        if (!OperatingSystem.IsWindows()) return;
        var root = Acl("O:BAG:SY" + DataDriveDacl);
        Assert.Null(Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: true, volumeRoot: true), @"D:\"));
        // Anywhere else, DELETE lets others move the directory away and make their own in its place.
        Assert.Equal($@"an entry allows {Name(WellKnownSidType.AuthenticatedUserSid)} DELETE on D:\",
            Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: true), @"D:\"));
    }

    [Theory]
    [InlineData("0x40", "FILE_DELETE_CHILD")]
    [InlineData("0x40000", "WRITE_DAC")]
    [InlineData("0x80000", "WRITE_OWNER")]
    [InlineData("GA", "GENERIC_ALL")]
    public void ALocalVolumeRootStillRefusesRightsThatReplaceItsEntries(string right, string label)
    {
        if (!OperatingSystem.IsWindows()) return;
        var root = Acl($"O:BAG:SY{DataDriveDacl}(A;;{right};;;WD)");
        Assert.Equal($@"an entry allows {Name(WellKnownSidType.WorldSid)} {label} on D:\",
            Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: true, volumeRoot: true), @"D:\"));
    }

    [Fact]
    public void AVolumeRootOwnedByNetworkServiceIsRefused()
    {
        if (!OperatingSystem.IsWindows()) return;
        // Format-Volume and the Xbox app leave NTFS data drives owned by NETWORK SERVICE, and an
        // owner can rewrite the ACL.
        var root = Acl("O:NSG:NS" + DataDriveDacl);
        Assert.Equal($@"E:\ is owned by {Name(WellKnownSidType.NetworkServiceSid)}",
            Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: true, volumeRoot: true), @"E:\"));
    }

    // A deny entry doesn't make a path trusted: an allow entry granting these rights refuses it
    // anyway, so the message says what the entry allows, not what the account can still do. The
    // two name different rights, so reading the deny as an allow would change the message.
    [Fact]
    public void AnAllowEntryCountsEvenBehindADeny()
    {
        if (!OperatingSystem.IsWindows()) return;
        var dir = Acl("O:BAG:SYD:(D;;0x40;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x40040;;;WD)");
        Assert.Equal($@"an entry allows {Name(WellKnownSidType.WorldSid)} FILE_DELETE_CHILD, WRITE_DAC on D:\x",
            Paths.UntrustedAccess(dir, Paths.WindowsWriteRights(ancestor: true), @"D:\x"));
    }

    [Fact]
    public void ADefaultSystemDriveRootPassesAsAnAncestor()
    {
        if (!OperatingSystem.IsWindows()) return;
        var root = Acl($"O:{TrustedInstaller}G:{TrustedInstaller}{SystemDriveDacl}");
        Assert.Null(Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: true), @"C:\"));
        Assert.Null(Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: true, volumeRoot: true), @"C:\"));
    }

    // A directory made directly in a data drive's root inherits what the root grants it, so the
    // root's own write rights and its inheritable ones each count, on their own. On a folder, the
    // bits a file calls write and append mean adding files and adding subfolders.
    [Theory]
    [InlineData("(A;;0x1301bf;;;AU)", @"FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY on D:\")]
    [InlineData("(A;OICIIO;SDGXGWGR;;;AU)", @"DELETE, GENERIC_WRITE on new folders in D:\")]
    public void ARootStillCountsWritesWhenItWouldHoldTheNewDirectory(string entry, string expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        var root = Acl($"O:BAG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){entry}");
        Assert.Equal($"an entry allows {Name(WellKnownSidType.AuthenticatedUserSid)} {expected}",
            Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: false, volumeRoot: true), @"D:\",
                includeInheritOnly: true));
    }

    // New folders and files get the root's inheritable entries, and DELETE isn't inert on them.
    // What applies to the root itself is named for the root.
    [Theory]
    [InlineData("CIIO", "SD", "DELETE", @"new folders in D:\")]
    [InlineData("CI", "SD", "DELETE", @"new folders in D:\")]
    [InlineData("CI", "0x10040", "FILE_DELETE_CHILD", @"D:\")]
    [InlineData("OIIO", "GW", "GENERIC_WRITE", @"new files in D:\")]
    [InlineData("OIIO", "SD", "DELETE", @"new files in D:\")]
    [InlineData("OI", "SD", "DELETE", @"new files in D:\")]
    [InlineData("OIIO", "0x4", "FILE_APPEND_DATA", @"new files in D:\")]
    public void ARootsInheritableEntriesCountForTheNewDirectory(string flags, string right, string label, string target)
    {
        if (!OperatingSystem.IsWindows()) return;
        var root = Acl($"O:BAG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;{flags};{right};;;AU)");
        Assert.Equal($"an entry allows {Name(WellKnownSidType.AuthenticatedUserSid)} {label} on {target}",
            Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: false, volumeRoot: true), @"D:\",
                includeInheritOnly: true));
    }

    // A no-propagate entry reaches only what's made directly in the root: the new folder gets a
    // container-inheritable one, but no file under it gets an object-inheritable one.
    [Theory]
    [InlineData("CINPIO", @"new folders in D:\")]
    [InlineData("OINPIO", null)]
    public void ANoPropagateEntryCountsOnlyIfTheNewFolderGetsIt(string flags, string? target)
    {
        if (!OperatingSystem.IsWindows()) return;
        var root = Acl($"O:BAG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;{flags};SD;;;AU)");
        Assert.Equal(target is null ? null : $"an entry allows {Name(WellKnownSidType.AuthenticatedUserSid)} DELETE on {target}",
            Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: false, volumeRoot: true), @"D:\",
                includeInheritOnly: true));
    }

    // FILE_DELETE_CHILD means nothing on a file, which has no children, so it counts only where it
    // reaches folders.
    [Theory]
    [InlineData("OIIO", null)]
    [InlineData("CIIO", @"FILE_DELETE_CHILD on new folders in D:\")]
    public void DeleteChildCountsOnlyOnFolders(string flags, string? expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        var root = Acl($"O:BAG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;{flags};0x40;;;AU)");
        Assert.Equal(expected is null ? null : $"an entry allows {Name(WellKnownSidType.AuthenticatedUserSid)} {expected}",
            Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: false, volumeRoot: true), @"D:\",
                includeInheritOnly: true));
    }

    // On a file, the write and append bits keep their file names.
    [Fact]
    public void AFilesOwnWriteRightsKeepTheirFileNames()
    {
        if (!OperatingSystem.IsWindows()) return;
        var file = new FileSecurity();
        file.SetSecurityDescriptorSddlForm("O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x6;;;AU)");
        Assert.Equal($@"an entry allows {Name(WellKnownSidType.AuthenticatedUserSid)} FILE_WRITE_DATA, FILE_APPEND_DATA on C:\tools\devtunnel.exe",
            Paths.UntrustedAccess(file, Paths.WindowsWriteRights(ancestor: false), @"C:\tools\devtunnel.exe"));
    }

    [Fact]
    public void ARootsOwnDeleteStillDoesNotCountForTheNewDirectory()
    {
        if (!OperatingSystem.IsWindows()) return;
        var root = Acl("O:BAG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;SD;;;AU)");
        Assert.Null(Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: false, volumeRoot: true), @"D:\",
            includeInheritOnly: true));
    }

    [Fact]
    public void ARootsInheritableDeleteStillDoesNotCountAsAnAncestor()
    {
        if (!OperatingSystem.IsWindows()) return;
        // The folders below carry what they inherited in their own ACLs, and those are checked.
        var root = Acl("O:BAG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CI;SD;;;AU)");
        Assert.Null(Paths.UntrustedAccess(root, Paths.WindowsWriteRights(ancestor: true, volumeRoot: true), @"D:\"));
    }

    [Fact]
    public void OnlyARealLocalVolumeRootCounts()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var root = Path.GetPathRoot(Environment.SystemDirectory)!;
        Assert.True(Paths.IsLocalVolumeRoot(root));
        // The extended-length, device and volume GUID spellings of the same root, which a path can
        // arrive in. DriveInfo rejects all three.
        Assert.True(Paths.IsLocalVolumeRoot(@"\\?\" + root));
        Assert.True(Paths.IsLocalVolumeRoot(@"\\.\" + root));
        Assert.True(Paths.IsLocalVolumeRoot(VolumeGuidPath(root)));
        // DirectoryInfo keeps such a root without its final backslash, and \\.\C: alone names the
        // volume itself, not its root folder.
        Assert.True(Paths.IsLocalVolumeRoot(VolumeGuidPath(root).TrimEnd('\\')));
        Assert.True(Paths.IsLocalVolumeRoot(@"\\.\" + root.TrimEnd('\\')));
        Assert.False(Paths.IsLocalVolumeRoot(scope.Root));
        Assert.False(Paths.IsLocalVolumeRoot(@"\\localhost\C$\"));
    }

    // A junction is a link to another folder, so it's refused, and named as one.
    [Fact]
    public void AJunctionIsNamedAsALink()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var target = Directory.CreateDirectory(Path.Combine(scope.Root, "target")).FullName;
        var junction = Path.Combine(scope.Root, "junction");
        MakeJunction(junction, target);
        try
        {
            Assert.Equal($"{junction} is a link or other reparse point", Paths.WindowsPrivateDirProblem(junction));
        }
        finally
        {
            // On windows-2022, a recursive delete failed on the junction, so remove the junction alone.
            Directory.Delete(junction);
        }
    }

    // The tests above check a root's rights and IsLocalVolumeRoot apart. This runs the whole check
    // with this drive's real root given a data drive's ACL, so a caller that stopped treating a real
    // root as one would refuse data drives again (#60), in each spelling a path can arrive in. The
    // other folders above dir get stand-ins only trusted accounts can change, so this machine's own
    // profile folders don't matter.
    [Theory]
    [InlineData("letter")]
    [InlineData("extended")]
    [InlineData("device")]
    [InlineData("volume")]
    public void APrivateFolderOnADataDrivePassesTheWholeCheck(string spelling)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        // The fixture goes under %TEMP%, whose drive has to be a real local volume. The system drive
        // always is, since Windows starts from one, so skip a %TEMP% on another drive, such as a
        // network or subst one. OnlyARealLocalVolumeRootCounts still checks the system drive's root.
        var letter = Path.GetPathRoot(scope.Root)!;
        if (!string.Equals(letter, Path.GetPathRoot(Environment.SystemDirectory), StringComparison.OrdinalIgnoreCase)) return;
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var made = Directory.CreateDirectory(Path.Combine(scope.Root, "private")).FullName;
        SetDacl(made, $"D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        var root = spelling switch
        {
            "extended" => @"\\?\" + letter,
            "device" => @"\\.\" + letter,
            "volume" => VolumeGuidPath(letter),
            _ => letter,
        };
        var dir = root + made[letter.Length..];
        Assert.Equal(root, new DirectoryInfo(dir).Root.FullName);
        Assert.True(Paths.IsLocalVolumeRoot(root));
        // The walk reads a \\.\ path as \\?\, as DosDevices.OpenDirectory does, so the stand-ins and
        // the names in the messages use its spelling.
        var walked = DosDevices.OpenDirectory(dir);
        var holder = DosDevices.LiteralParent(walked)!.FullName;
        var top = walked.Root.FullName;
        var dataDrive = Acl("O:BAG:SY" + DataDriveDacl);
        var trusted = Acl("O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        Func<DirectoryInfo, DirectorySecurity?> At(string path, DirectorySecurity acl) =>
            d => d.FullName == walked.FullName ? null : d.FullName == path ? acl : trusted;
        try
        {
            Paths.TestAcl.Value = At(top, dataDrive);
            Assert.Null(Paths.WindowsPrivateDirProblem(dir));
            Assert.Null(Paths.WindowsMakePrivateDirProblem(Path.Combine(dir, "bin")));
            // The same ACL on an ordinary folder is refused, so the check really read the stand-ins.
            Paths.TestAcl.Value = At(holder, dataDrive);
            Assert.Equal($"an entry allows {Name(WellKnownSidType.AuthenticatedUserSid)} DELETE on {holder}",
                Paths.WindowsPrivateDirProblem(dir));
            // And the real root is still checked: only its own DELETE is exempt.
            Paths.TestAcl.Value = At(top, Acl($"O:BAG:SY{DataDriveDacl}(A;;0x40;;;WD)"));
            Assert.Equal($"an entry allows {Name(WellKnownSidType.WorldSid)} FILE_DELETE_CHILD on {top}",
                Paths.WindowsPrivateDirProblem(dir));
        }
        finally
        {
            Paths.TestAcl.Value = null;
        }
    }

    [Fact]
    public void ASubstDrivesRootIsNotAVolumeRoot()
    {
        if (!OperatingSystem.IsWindows()) return;
        // A subst drive's root is an ordinary folder, which its real path can rename.
        using var scope = new TestScope();
        var letter = MapDrive(scope.Root);
        try
        {
            var root = $@"{letter}:\";
            Assert.True(Directory.Exists(root));
            Assert.Null(new DirectoryInfo(root).Parent);
            Assert.False(Paths.IsLocalVolumeRoot(root));
        }
        finally
        {
            Unmap(letter);
        }
    }

    // A subst drive onto a junction to a volume's root reaches that root when the junction is
    // followed, but the junction itself is an ordinary entry, which someone could replace.
    [Fact]
    public void ASubstDriveOntoAJunctionToARootIsNotARoot()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var junction = Path.Combine(scope.Root, "to-root");
        MakeJunction(junction, Path.GetPathRoot(Environment.SystemDirectory)!);
        try
        {
            var letter = MapDrive(junction);
            try
            {
                Assert.False(Paths.IsLocalVolumeRoot($@"{letter}:\"));
            }
            finally
            {
                Unmap(letter);
            }
        }
        finally
        {
            // Removes the junction alone, never what it points to.
            Directory.Delete(junction);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ASubstDrivesRootCountsDeleteLikeAnyFolder(bool othersMayDelete)
    {
        if (!OperatingSystem.IsWindows()) return;
        // X:\ has no parent, but DELETE lets others move its folder away through the real path.
        using var scope = new TestScope();
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var folder = Directory.CreateDirectory(Path.Combine(scope.Root, "subst-root")).FullName;
        SetDacl(folder, $"D:P{SystemDriveAces}(A;OICI;FA;;;{me})" + (othersMayDelete ? "(A;;0x10000;;;AU)" : ""));
        var prot = Directory.CreateDirectory(Path.Combine(folder, "prot")).FullName;
        SetDacl(prot, $"D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(prot, "tools")).FullName, "devtunnel.exe"), "fixture");
        var letter = MapDrive(folder);
        // The walk goes on behind the drive, up to C:\, through folders this test doesn't control, so
        // they get stand-ins only trusted accounts can change. The mapped folder keeps its real ACL.
        var behind = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var p = Directory.GetParent(folder); p is not null; p = p.Parent) behind.Add(p.FullName.TrimEnd('\\'));
        var trustedAcl = Acl("O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        static string Plain(string path) => (path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path).TrimEnd('\\');
        try
        {
            Paths.TestAcl.Value = d => behind.Contains(Plain(d.FullName)) ? trustedAcl : null;
            var cli = $@"{letter}:\prot\tools\devtunnel.exe";
            var trusted = DevtunnelCli.TrustedBinary(cli, out var problem);
            if (othersMayDelete)
            {
                Assert.Null(trusted);
                Assert.Equal($@"an entry allows {Name(WellKnownSidType.AuthenticatedUserSid)} DELETE on {letter}:\", problem);
            }
            else
            {
                Assert.Null(problem);
                Assert.Equal(cli, trusted);
            }
        }
        finally
        {
            Paths.TestAcl.Value = null;
            Unmap(letter);
        }
    }

    [Fact]
    public void DevtunnelOverrideSaysWhoCanChangeItsDirectory()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var path = DevtunnelCli.ManagedPath();
        PrivateFiles.WriteAllText(path, "fixture");
        var bin = AllowEveryoneToWrite(Paths.BinDir());
        var previous = Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL");
        try
        {
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", path);
            var e = Assert.Throws<DtsshException>(() => DevtunnelCli.Binary());
            Assert.Equal("DTSSH_DEVTUNNEL must be an absolute path to a trusted executable in a private directory: "
                + $"an entry allows {Name(WellKnownSidType.WorldSid)} FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY on {bin}", e.Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", previous);
        }
    }

    [Fact]
    public void NoTrustedCliSaysWhyItRefusedTheOneItFound()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var path = DevtunnelCli.ManagedPath();
        PrivateFiles.WriteAllText(path, "fixture");
        var bin = AllowEveryoneToWrite(Paths.BinDir());
        var (searchPath, binary) = (Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        try
        {
            Environment.SetEnvironmentVariable("PATH", scope.Root);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            // GetFolderPath ignores USERPROFILE, so the default locations are this user's real ones.
            var e = Assert.Throws<DtsshException>(() => DevtunnelCli.Binary(includeDefaults: false));
            Assert.StartsWith($"no trusted devtunnel CLI found ({path}: an entry allows {Name(WellKnownSidType.WorldSid)} "
                + $"FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY on {bin}); run `dtssh login`", e.Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", searchPath);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
    }

    // Unreadable PATH entries, such as offline shares, each give a "can't check" reason, but the
    // managed CLI's reason comes first: it's the one `dtssh login` installs.
    [Fact]
    public void TheManagedClisReasonComesBeforeUnreadablePathEntries()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var path = DevtunnelCli.ManagedPath();
        PrivateFiles.WriteAllText(path, "fixture");
        var bin = AllowEveryoneToWrite(Paths.BinDir());
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var entries = new List<string>();
        for (var i = 0; i < 3; i++)
        {
            var dir = Directory.CreateDirectory(Path.Combine(scope.Root, $"unreadable{i}")).FullName;
            File.WriteAllText(Path.Combine(dir, "devtunnel.exe"), "fixture");
            // As in ACliWhoseAclCantBeReadSaysSo: the file runs, but its ACL can't be read.
            SetFileDacl(Path.Combine(dir, "devtunnel.exe"), $"D:P(A;;0x1000a1;;;OW)(A;;0x1000a1;;;{me})");
            entries.Add(dir);
        }
        var (searchPath, binary) = (Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        try
        {
            Environment.SetEnvironmentVariable("PATH", string.Join(Path.PathSeparator, entries));
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            var e = Assert.Throws<DtsshException>(() => DevtunnelCli.Binary(includeDefaults: false));
            Assert.StartsWith($"no trusted devtunnel CLI found ({path}: an entry allows {Name(WellKnownSidType.WorldSid)} "
                + $"FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY on {bin}; ", e.Message);
            // The other slots still go to PATH entries, in lookup order.
            var first = Path.Combine(entries[0], "devtunnel.exe");
            Assert.Contains($"; {first}: can't check {first}: ", e.Message);
            // Then the second, and no more: the third PATH entry's reason doesn't fit.
            var second = Path.Combine(entries[1], "devtunnel.exe");
            Assert.True(e.Message.IndexOf($"; {second}: ", StringComparison.Ordinal)
                > e.Message.IndexOf($"; {first}: ", StringComparison.Ordinal));
            Assert.DoesNotContain(Path.Combine(entries[2], "devtunnel.exe"), e.Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", searchPath);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
            // Each folder's delete-child right still allows this.
            foreach (var dir in entries) File.Delete(Path.Combine(dir, "devtunnel.exe"));
        }
    }

    // A folder can be case-sensitive (fsutil file setCaseSensitiveInfo, the flag WSL uses), and then
    // bin and BIN in it are different folders. The managed CLI's reason still comes first, the other
    // folder keeps its own, and a path listed twice as written is shown once. Where the flag can't
    // be set, as on ReFS (fsutil still exits 0), bin and BIN are one folder spelled two ways, and the
    // message is the same: each reason names its path as written.
    [Fact]
    public void ACaseVariantOfTheManagedFolderKeepsItsOwnReason()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var home = Directory.CreateDirectory(Path.Combine(scope.Root, "case-sensitive")).FullName;
        Run("fsutil.exe", "file", "setCaseSensitiveInfo", home, "enable");
        var (dtsshHome, searchPath, binary) = (Environment.GetEnvironmentVariable("DTSSH_HOME"),
            Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        try
        {
            Environment.SetEnvironmentVariable("DTSSH_HOME", home);
            var path = DevtunnelCli.ManagedPath();
            PrivateFiles.WriteAllText(path, "fixture");
            var bin = AllowEveryoneToWrite(Paths.BinDir());
            var other = AllowEveryoneToWrite(Directory.CreateDirectory(Path.Combine(home, "BIN")).FullName);
            var copy = Path.Combine(other, "devtunnel.exe");
            File.WriteAllText(copy, "fixture");
            // PATH lists BIN, then bin as written, so the managed copy is also found through PATH.
            Environment.SetEnvironmentVariable("PATH", string.Join(Path.PathSeparator, other, bin));
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            var e = Assert.Throws<DtsshException>(() => DevtunnelCli.Binary(includeDefaults: false));
            var everyone = Name(WellKnownSidType.WorldSid);
            Assert.StartsWith($"no trusted devtunnel CLI found ({path}: an entry allows {everyone} FILE_ADD_FILE, "
                + $"FILE_ADD_SUBDIRECTORY on {bin}; {copy}: an entry allows {everyone} FILE_ADD_FILE, "
                + $"FILE_ADD_SUBDIRECTORY on {other}); run `dtssh login`", e.Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable("DTSSH_HOME", dtsshHome);
            Environment.SetEnvironmentVariable("PATH", searchPath);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
    }

    // The reasons come from the scan that decided, not a second one, so a folder that changes in
    // between can't make the message disagree with the outcome.
    [Fact]
    public void TheReasonsComeFromTheScanThatDecided()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var path = DevtunnelCli.ManagedPath();
        PrivateFiles.WriteAllText(path, "fixture");
        var bin = Path.GetDirectoryName(path)!;
        var everyoneWrites = Acl("O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x6;;;WD)");
        var reads = 0;
        var (searchPath, binary) = (Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        try
        {
            Environment.SetEnvironmentVariable("PATH", scope.Root);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            // bin reads as writable by Everyone the first time only.
            Paths.TestAcl.Value = d => d.FullName == bin && ++reads == 1 ? everyoneWrites : null;
            var e = Assert.Throws<DtsshException>(() => DevtunnelCli.Binary(includeDefaults: false));
            Assert.StartsWith($"no trusted devtunnel CLI found ({path}: an entry allows {Name(WellKnownSidType.WorldSid)} "
                + $"FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY on {bin}); run `dtssh login`", e.Message);
            Assert.Equal(1, reads);
        }
        finally
        {
            Paths.TestAcl.Value = null;
            Environment.SetEnvironmentVariable("PATH", searchPath);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
    }

    // A folder where dtssh's own copy belongs is named, and dtssh stops before downloading, since
    // the download couldn't replace it.
    [Fact]
    public async Task AFolderWhereTheManagedCliBelongsIsNamed()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var path = DevtunnelCli.ManagedPath();
        Directory.CreateDirectory(path);
        var (searchPath, binary) = (Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        try
        {
            Environment.SetEnvironmentVariable("PATH", scope.Root);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            var e = Assert.Throws<DtsshException>(() => DevtunnelCli.Binary(includeDefaults: false));
            Assert.StartsWith($"no trusted devtunnel CLI found ({path}: {path} is a directory); run `dtssh login`", e.Message);
            var d = await Assert.ThrowsAsync<DtsshException>(() =>
                DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("must not download"),
                    replace: false));
            Assert.Equal($"cannot install devtunnel at {path}: it's a directory; remove it or set DTSSH_DEVTUNNEL to a "
                + "trusted executable", d.Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", searchPath);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
    }

    [Fact]
    public void ACliWhoseAclCantBeReadSaysSo()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var exe = Path.Combine(Directory.CreateDirectory(Path.Combine(scope.Root, "unreadable")).FullName, "devtunnel.exe");
        File.WriteAllText(exe, "fixture");
        // OWNER RIGHTS replaces the owner's implicit READ_CONTROL, so the file runs but its ACL can't be read.
        SetFileDacl(exe, $"D:P(A;;0x1000a1;;;OW)(A;;0x1000a1;;;{WindowsIdentity.GetCurrent().User!.Value})");
        try
        {
            Assert.Null(DevtunnelCli.TrustedBinary(exe, out var problem));
            Assert.StartsWith($"can't check {exe}: ", problem);
        }
        finally
        {
            File.Delete(exe); // The folder's delete-child right still allows this.
        }
    }

    // A link's target is checked too, so a target that can't be read is the one named.
    [Fact]
    public void ALinkedCliThatCantBeReadNamesTheTarget()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var target = Path.Combine(Directory.CreateDirectory(Path.Combine(scope.Root, "target")).FullName, "devtunnel.exe");
        File.WriteAllText(target, "fixture");
        var link = Path.Combine(Directory.CreateDirectory(Path.Combine(scope.Root, "link")).FullName, "devtunnel.exe");
        // Without Developer Mode or the symbolic link privilege, there's nothing to test.
        try { File.CreateSymbolicLink(link, target); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return; }
        SetFileDacl(target, $"D:P(A;;0x1000a1;;;OW)(A;;0x1000a1;;;{WindowsIdentity.GetCurrent().User!.Value})");
        try
        {
            Assert.Null(DevtunnelCli.TrustedBinary(link, out var problem));
            Assert.StartsWith($"can't check {target}: ", problem);
        }
        finally
        {
            File.Delete(target); // The folder's delete-child right still allows this.
        }
    }

    // On a file, FILE_DELETE_CHILD grants nothing, so an entry with only that right is harmless.
    [Fact]
    public void ACliWhoseAclGrantsOnlyDeleteChildIsTrusted()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var exe = Path.Combine(Directory.CreateDirectory(Path.Combine(scope.Root, "cli")).FullName, "devtunnel.exe");
        File.WriteAllText(exe, "fixture");
        SetFileDacl(exe, $"D:P(A;;FA;;;{me})(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x40;;;WD)");
        Assert.Equal(exe, DevtunnelCli.TrustedBinary(exe, out var problem));
        Assert.Null(problem);
    }

    [Fact]
    public void ACliThatCantBeReadSaysSoInsteadOfLookingMissing()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var dir = Directory.CreateDirectory(Path.Combine(scope.Root, "unlisted")).FullName;
        var exe = Path.Combine(dir, "devtunnel.exe");
        File.WriteAllText(exe, "fixture");
        var me = WindowsIdentity.GetCurrent().User!.Value;
        // Execute only on the file, and no listing of its folder, so File.Exists says false.
        SetFileDacl(exe, $"D:P(A;;0x100020;;;{me})");
        SetDacl(dir, $"D:P(A;;0x100060;;;{me})");
        try
        {
            Assert.False(File.Exists(exe));
            Assert.Null(DevtunnelCli.TrustedBinary(exe, out var problem));
            Assert.StartsWith($"can't check {exe}: ", problem);
            Assert.Null(DevtunnelCli.TrustedBinary(Path.Combine(dir, "missing.exe"), out var missing));
            Assert.Null(missing);
        }
        finally
        {
            // I own both, so I can still rewrite their ACLs to clean up.
            SetDacl(dir, $"D:P(A;OICI;FA;;;{me})");
            SetFileDacl(exe, $"D:P(A;;FA;;;{me})");
        }
    }

    [Fact]
    public void AnAncestorWhoseAclCantBeReadIsNamed()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var parent = Directory.CreateDirectory(Path.Combine(scope.Root, "unreadable-parent")).FullName;
        var child = Directory.CreateDirectory(Path.Combine(parent, "child")).FullName;
        SetDacl(child, $"D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        // OWNER RIGHTS takes away the owner's READ_CONTROL, so the parent's ACL can't be read.
        SetDacl(parent, $"D:P(A;;0x1000e1;;;OW)(A;;0x1000e1;;;{me})");
        try
        {
            Assert.StartsWith($"can't check {parent}: ", Paths.WindowsPrivateDirProblem(child));
        }
        finally
        {
            // The parent's ACL can't be rewritten now, but the scope's folder can still delete it.
            Directory.Delete(child);
            Directory.Delete(parent);
        }
    }

    // .NET maps some native ACL failures to InvalidOperationException, so any failure to read an
    // ACL names the folder it was reading, not the one asked about.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AnAncestorWhoseAclReadFailsInAnyWayIsNamed(bool argument)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var parent = Directory.CreateDirectory(Path.Combine(scope.Root, "failing-parent")).FullName;
        var child = Directory.CreateDirectory(Path.Combine(parent, "child")).FullName;
        SetDacl(child, $"D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        Exception failure = argument ? new ArgumentException("stand-in ACL failure") : new InvalidOperationException("stand-in ACL failure");
        try
        {
            Paths.TestAcl.Value = d => string.Equals(d.FullName.TrimEnd('\\'), parent, StringComparison.OrdinalIgnoreCase) ? throw failure : null;
            Assert.Equal($"can't check {parent}: stand-in ACL failure", Paths.WindowsPrivateDirProblem(child));
        }
        finally
        {
            Paths.TestAcl.Value = null;
        }
    }

    [Fact]
    public void ADirectoryThatCantBeReadSaysSoInsteadOfLookingMissing()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var parent = Directory.CreateDirectory(Path.Combine(scope.Root, "unlisted")).FullName;
        var child = Directory.CreateDirectory(Path.Combine(parent, "home")).FullName;
        var me = WindowsIdentity.GetCurrent().User!.Value;
        // Traverse only on the folder, and no listing of its parent, so DirectoryInfo.Exists says false.
        SetDacl(child, $"D:P(A;;0x100020;;;{me})");
        SetDacl(parent, $"D:P(A;;0x100060;;;{me})");
        try
        {
            Assert.False(new DirectoryInfo(child).Exists);
            Assert.StartsWith($"can't check {child}: ", Paths.WindowsPrivateDirProblem(child));
            Assert.StartsWith($"can't check {child}: ", Paths.WindowsMakePrivateDirProblem(child));
            var missing = Path.Combine(parent, "missing");
            Assert.Equal($"{missing} doesn't exist", Paths.WindowsPrivateDirProblem(missing));
        }
        finally
        {
            // I own both, so I can still rewrite their ACLs to clean up.
            SetDacl(parent, $"D:P(A;OICI;FA;;;{me})");
            SetDacl(child, $"D:P(A;OICI;FA;;;{me})");
        }
    }

    [Fact]
    public void AFileIsNotADirectory()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var file = Path.Combine(Directory.CreateDirectory(Path.Combine(scope.Root, "files")).FullName, "file");
        File.WriteAllText(file, "fixture");
        Assert.Equal($"{file} isn't a directory", Paths.WindowsPrivateDirProblem(file));
        Assert.Equal($"{file} isn't a directory", Paths.WindowsMakePrivateDirProblem(file));
        Assert.Equal($"{file} isn't a directory", Paths.WindowsMakePrivateDirProblem(Path.Combine(file, "sub")));
    }

    [Fact]
    public void AnAncestorWhoseAttributesCantBeReadIsNamed()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var outer = Directory.CreateDirectory(Path.Combine(scope.Root, "unlisted")).FullName;
        var middle = Directory.CreateDirectory(Path.Combine(outer, "unreadable")).FullName;
        var inner = Directory.CreateDirectory(Path.Combine(middle, "private")).FullName;
        SetDacl(inner, $"D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        // Traverse only on the middle folder, and no listing of the outer one, so the middle
        // folder's attributes can't be read while the private folder below it can.
        SetDacl(middle, $"D:P(A;;0x100020;;;{me})");
        SetDacl(outer, $"D:P(A;;0x100060;;;{me})");
        try
        {
            Assert.True(new DirectoryInfo(inner).Exists);
            Assert.False(new DirectoryInfo(middle).Exists);
            Assert.StartsWith($"can't check {middle}: ", Paths.WindowsPrivateDirProblem(inner));
            Assert.StartsWith($"can't check {middle}: ", Paths.WindowsMakePrivateDirProblem(Path.Combine(middle, "new")));
        }
        finally
        {
            // I own all three, so I can still rewrite their ACLs to clean up.
            SetDacl(outer, $"D:P(A;OICI;FA;;;{me})");
            SetDacl(middle, $"D:P(A;OICI;FA;;;{me})");
        }
    }

    [Fact]
    public async Task UnsafeBinDirectorySaysWhoCanChangeIt()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        Directory.CreateDirectory(Paths.BinDir());
        var bin = AllowEveryoneToWrite(Paths.BinDir());
        var (searchPath, binary) = (Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        try
        {
            Environment.SetEnvironmentVariable("PATH", scope.Root);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            var e = await Assert.ThrowsAsync<DtsshException>(() =>
                DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("must not download")));
            Assert.Equal($"cannot install devtunnel in {Paths.BinDir()}: an entry allows {Name(WellKnownSidType.WorldSid)} FILE_ADD_FILE, "
                + $"FILE_ADD_SUBDIRECTORY on {bin}; set DTSSH_HOME to a private directory or DTSSH_DEVTUNNEL to a trusted executable",
                e.Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", searchPath);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
    }

    // A missing bin would get what its parent's inheritable entries grant, so the installer refuses
    // before making it.
    [Fact]
    public async Task AMissingBinsInheritedRightsStopTheInstaller()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var home = Directory.CreateDirectory(Paths.CacheRoot()).FullName;
        SetDacl(home, $"D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;GW;;;WD)");
        var e = await Assert.ThrowsAsync<DtsshException>(() =>
            DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("must not download")));
        Assert.Equal($"cannot install devtunnel in {Paths.BinDir()}: an entry allows {Name(WellKnownSidType.WorldSid)} "
            + $"GENERIC_WRITE on new folders in {home}; set DTSSH_HOME to a private directory or DTSSH_DEVTUNNEL to a "
            + "trusted executable", e.Message);
        Assert.False(Directory.Exists(Paths.BinDir()));
    }

    // The installer gives the reason it decided on, not one worked out again afterwards.
    [Fact]
    public async Task TheInstallerGivesTheReasonItDecidedOn()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var home = Directory.CreateDirectory(Paths.CacheRoot()).FullName;
        SetDacl(home, $"D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        var passesWritesOn = Acl("O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;GW;;;WD)");
        var reads = 0;
        try
        {
            // home reads as passing writes on to new folders the first time only.
            Paths.TestAcl.Value = d => d.FullName == home && ++reads == 1 ? passesWritesOn : null;
            var e = await Assert.ThrowsAsync<DtsshException>(() =>
                DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("must not download")));
            Assert.Equal($"cannot install devtunnel in {Paths.BinDir()}: an entry allows {Name(WellKnownSidType.WorldSid)} "
                + $"GENERIC_WRITE on new folders in {home}; set DTSSH_HOME to a private directory or DTSSH_DEVTUNNEL to a "
                + "trusted executable", e.Message);
            Assert.Equal(1, reads);
        }
        finally
        {
            Paths.TestAcl.Value = null;
        }
    }

    // bin is checked again once it's made, and the reason comes from that check: looking again
    // could find nothing wrong, or something else.
    [Fact]
    public async Task TheCheckAfterMakingBinNamesItsReason()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var bin = Path.GetFullPath(Paths.BinDir());
        var everyoneWrites = Acl("O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x6;;;WD)");
        try
        {
            // bin reads as writable by Everyone the first time it's checked, as if someone changed
            // it in between, and as private afterwards, so only that first check's reason names it.
            var reads = 0;
            Paths.TestAcl.Value = d => d.FullName == bin && reads++ == 0 ? everyoneWrites : null;
            var e = await Assert.ThrowsAsync<DtsshException>(() =>
                DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("must not download")));
            Assert.Equal($"cannot install devtunnel in {Paths.BinDir()}: an entry allows {Name(WellKnownSidType.WorldSid)} "
                + $"FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY on {bin}; set DTSSH_HOME to a private directory or DTSSH_DEVTUNNEL to a "
                + "trusted executable", e.Message);
        }
        finally
        {
            Paths.TestAcl.Value = null;
        }
    }

    // DTSSH_HOME is used as written, so a relative one gives a relative bin, which dtssh won't
    // install into, and says why.
    [Fact]
    public async Task ARelativeBinIsNamed()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var home = Environment.GetEnvironmentVariable("DTSSH_HOME");
        try
        {
            Environment.SetEnvironmentVariable("DTSSH_HOME", "relative");
            var bin = Paths.BinDir();
            Assert.False(Path.IsPathFullyQualified(bin));
            var e = await Assert.ThrowsAsync<DtsshException>(() =>
                DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("must not download")));
            Assert.Equal($"cannot install devtunnel in {bin}: {bin} isn't an absolute path; set DTSSH_HOME to a private "
                + "directory or DTSSH_DEVTUNNEL to a trusted executable", e.Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable("DTSSH_HOME", home);
        }
    }

    // --- Raw object ACE tests: SDDL normalizes OA with no GUID to plain A, so these must be
    // built in binary form to prove the bypass and the fix (#3). ---

    // A no-GUID AccessAllowedObject ACE grants full access on NTFS and ReFS but is invisible to
    // GetAccessRules.  UntrustedAccess must reject it.
    [Fact]
    public void AnObjectAceWithNoGuidForAnUntrustedSidIsRejected()
    {
        if (!OperatingSystem.IsWindows()) return;
        var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var acl = AclWithObjectAce(everyone, ObjectAceFlags.None, Guid.Empty, (int)FileSystemRights.FullControl);
        Assert.Equal($"a non-standard access entry for {Name(WellKnownSidType.WorldSid)} on D:\\x",
            Paths.UntrustedAccess(acl, Paths.WindowsWriteRights(ancestor: true), @"D:\x"));
    }

    // An ObjectAce with a GUID (object-type present) is also invisible to GetAccessRules and must
    // be rejected for untrusted SIDs.
    [Fact]
    public void AnObjectAceWithAGuidForAnUntrustedSidIsRejected()
    {
        if (!OperatingSystem.IsWindows()) return;
        var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var acl = AclWithObjectAce(everyone, ObjectAceFlags.ObjectAceTypePresent,
            Guid.NewGuid(), (int)FileSystemRights.FullControl);
        Assert.Equal($"a non-standard access entry for {Name(WellKnownSidType.WorldSid)} on D:\\x",
            Paths.UntrustedAccess(acl, Paths.WindowsWriteRights(ancestor: true), @"D:\x"));
    }

    // A trusted SID's ObjectAce is harmless and should not trigger a rejection.
    [Fact]
    public void AnObjectAceForATrustedSidIsAccepted()
    {
        if (!OperatingSystem.IsWindows()) return;
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var acl = AclWithObjectAce(system, ObjectAceFlags.None, Guid.Empty, (int)FileSystemRights.FullControl);
        Assert.Null(Paths.UntrustedAccess(acl, Paths.WindowsWriteRights(ancestor: true), @"D:\x"));
    }

    // A CommonAce (plain allow) next to an ObjectAce: the CommonAce is checked normally, the
    // ObjectAce for an untrusted SID is rejected.
    [Fact]
    public void ACommonAcePlusAnUntrustedObjectAceIsRejected()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var identity = WindowsIdentity.GetCurrent();
        var me = identity.User!;
        var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var dacl = new RawAcl(4, 3);
        dacl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed,
            (int)FileSystemRights.FullControl, me, false, null));
        dacl.InsertAce(1, new CommonAce(AceFlags.ObjectInherit | AceFlags.ContainerInherit,
            AceQualifier.AccessAllowed, (int)FileSystemRights.FullControl,
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), false, null));
        dacl.InsertAce(2, new ObjectAce(AceFlags.None, AceQualifier.AccessAllowed,
            (int)FileSystemRights.FullControl, everyone, ObjectAceFlags.None, Guid.Empty, Guid.Empty, false, null));
        var acl = DirAclFromRaw(me, dacl);
        Assert.Equal($"a non-standard access entry for {Name(WellKnownSidType.WorldSid)} on D:\\x",
            Paths.UntrustedAccess(acl, Paths.WindowsWriteRights(ancestor: true), @"D:\x"));
    }

    // A deny ObjectAce doesn't grant access and should be ignored.
    [Fact]
    public void ADenyObjectAceIsIgnored()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var identity = WindowsIdentity.GetCurrent();
        var me = identity.User!;
        var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var dacl = new RawAcl(4, 2);
        dacl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed,
            (int)FileSystemRights.FullControl, me, false, null));
        dacl.InsertAce(1, new ObjectAce(AceFlags.None, AceQualifier.AccessDenied,
            (int)FileSystemRights.FullControl, everyone, ObjectAceFlags.None, Guid.Empty, Guid.Empty, false, null));
        var acl = DirAclFromRaw(me, dacl);
        Assert.Null(Paths.UntrustedAccess(acl, Paths.WindowsWriteRights(ancestor: true), @"D:\x"));
    }

    // An existing private directory checked with includeInheritOnly catches inherit-only entries
    // that would let others write to new files, as DownloadAsync does for the bin directory.
    [Fact]
    public void AnExistingPrivateDirRefusesInheritableWrites()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var dir = Directory.CreateDirectory(Path.Combine(scope.Root, "bin")).FullName;
        // A protected ACL with the user's own access plus an inherit-only entry granting
        // Authenticated Users full control, which new files and folders inside would inherit.
        SetDacl(dir, $"D:PAI(A;;FA;;;{CurrentSid()})(A;OICIIO;FA;;;AU)");
        // Without includeInheritOnly the directory itself passes (IO entries don't apply to it).
        Assert.Null(Paths.WindowsPrivateDirProblem(dir));
        // With includeInheritOnly the inheritable entries are caught.
        var problem = Paths.WindowsPrivateDirProblem(dir, includeInheritOnly: true);
        Assert.Contains(Name(WellKnownSidType.AuthenticatedUserSid), problem);
        Assert.Contains("new folders in", problem);
    }

    // DownloadAsync passes includeInheritOnly: true on its post-creation check, so a bin
    // directory with inheritable writes is refused before the lock or the downloader runs.
    [Fact]
    public async Task DownloadRefusesAnExistingBinWithInheritableWrites()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var dir = Paths.BinDir();
        Directory.CreateDirectory(dir);
        SetDacl(dir, $"D:PAI(A;;FA;;;{CurrentSid()})(A;OICIIO;FA;;;AU)");
        var e = await Assert.ThrowsAsync<DtsshException>(() =>
            DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("must not download")));
        Assert.Contains(Name(WellKnownSidType.AuthenticatedUserSid), e.Message);
    }

    // Builds a DirectorySecurity from a RawAcl with an ObjectAce for the given SID, alongside the
    // base entries that every test needs (owner as current user, plus SYSTEM and Administrators).
    // The ACE is built in binary form: SDDL normalizes a no-GUID OA into a plain A.
    [SupportedOSPlatform("windows")]
    private static DirectorySecurity AclWithObjectAce(SecurityIdentifier sid, ObjectAceFlags flags,
        Guid objectType, int accessMask)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var me = identity.User!;
        var dacl = new RawAcl(4, 3);
        dacl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed,
            (int)FileSystemRights.FullControl, me, false, null));
        dacl.InsertAce(1, new CommonAce(AceFlags.ObjectInherit | AceFlags.ContainerInherit,
            AceQualifier.AccessAllowed, (int)FileSystemRights.FullControl,
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), false, null));
        dacl.InsertAce(2, new ObjectAce(AceFlags.None, AceQualifier.AccessAllowed,
            accessMask, sid, flags, objectType, Guid.Empty, false, null));
        return DirAclFromRaw(me, dacl);
    }

    [SupportedOSPlatform("windows")]
    private static DirectorySecurity DirAclFromRaw(SecurityIdentifier owner, RawAcl dacl)
    {
        var sd = new RawSecurityDescriptor(
            ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected,
            owner, null, null, dacl);
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        var acl = new DirectorySecurity();
        acl.SetSecurityDescriptorBinaryForm(bytes, AccessControlSections.Access | AccessControlSections.Owner);
        return acl;
    }

    [SupportedOSPlatform("windows")]
    private static string CurrentSid()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User!.Value;
    }

    // A drive's root as its volume GUID path, such as \\?\Volume{...}\.
    [SupportedOSPlatform("windows")]
    private static string VolumeGuidPath(string root)
    {
        var name = new char[64];
        Assert.True(GetVolumeNameForVolumeMountPoint(root, name, (uint)name.Length), $"no volume GUID path for {root}");
        return new string(name).TrimEnd('\0');
    }

    [DllImport("kernel32.dll", EntryPoint = "GetVolumeNameForVolumeMountPointW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPoint(string mountPoint, char[] name, uint length);

    [SupportedOSPlatform("windows")]
    private static DirectorySecurity Acl(string sddl)
    {
        var acl = new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm(sddl);
        return acl;
    }

    [SupportedOSPlatform("windows")]
    private static string Name(WellKnownSidType type) =>
        new SecurityIdentifier(type, null).Translate(typeof(NTAccount)).Value;

    [SupportedOSPlatform("windows")]
    private static string AllowEveryoneToWrite(string dir)
    {
        var info = new DirectoryInfo(dir);
        var acl = info.GetAccessControl();
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
            FileSystemRights.Write, AccessControlType.Allow));
        info.SetAccessControl(acl);
        return info.FullName;
    }

    // mklink is built into cmd, which splits an unquoted path at characters such as &, so the paths
    // are quoted in the command line itself: a Windows path can't contain a quote.
    private static void MakeJunction(string junction, string target)
    {
        var start = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{target}\"")
            { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        using var p = Process.Start(start)!;
        var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, $"mklink failed: {output}");
    }

    private static int Run(string program, params string[] args)
    {
        var start = new ProcessStartInfo(program) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) start.ArgumentList.Add(a);
        using var p = Process.Start(start)!;
        p.StandardOutput.ReadToEnd();
        p.StandardError.ReadToEnd();
        p.WaitForExit();
        return p.ExitCode;
    }

    // subst drive letters belong to the logon session, so a test run in another worktree can take
    // the same free letter at the same moment: try the next one when subst fails.
    private static char MapDrive(string target)
    {
        foreach (var letter in "ZYXWVUTSRQPONMLKJ")
        {
            if (DriveInfo.GetDrives().Any(d => char.ToUpperInvariant(d.Name[0]) == letter)) continue;
            if (Run("subst.exe", $"{letter}:", target) == 0) return letter;
        }
        throw new InvalidOperationException($"no free drive letter for {target}");
    }

    private static void Unmap(char letter) => Assert.Equal(0, Run("subst.exe", $"{letter}:", "/d"));

    [SupportedOSPlatform("windows")]
    private static void SetDacl(string dir, string sddl)
    {
        var acl = new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm(sddl, AccessControlSections.Access);
        new DirectoryInfo(dir).SetAccessControl(acl);
    }

    [SupportedOSPlatform("windows")]
    private static void SetFileDacl(string file, string sddl)
    {
        var acl = new FileSecurity();
        acl.SetSecurityDescriptorSddlForm(sddl, AccessControlSections.Access);
        new FileInfo(file).SetAccessControl(acl);
    }
}
