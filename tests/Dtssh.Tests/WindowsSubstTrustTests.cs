using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Dtssh.Auth;
using Microsoft.Win32.SafeHandles;
using Dtssh.Infra;

namespace Dtssh.Tests;

// Windows DosDevices / subst ancestor walking (#64).
public sealed class WindowsSubstTrustTests
{
    [Theory]
    [InlineData(@"C:\", "DosDevice", "C:")]
    [InlineData(@"q:", "DosDevice", "q:")]
    [InlineData(@"\\?\Q:\", "DosDevice", "Q:")]
    [InlineData(@"\\.\Q:\", "DosDevice", "Q:")]
    [InlineData(@"\??\Q:\", "DosDevice", "Q:")]
    [InlineData(@"\\?\MyAlias\", "DosDevice", "MyAlias")]
    [InlineData(@"\\?\Volume{32cd6cae-9c01-4a6e-be61-c790ee29c1dc}\", "DosDevice", "Volume{32cd6cae-9c01-4a6e-be61-c790ee29c1dc}")]
    [InlineData(@"\\server\share", "Unc", null)]
    [InlineData(@"\\?\UNC\server\share\", "Unc", null)]
    [InlineData(@"\\.\unc\server\share", "Unc", null)]
    [InlineData(@"\??\UNC\server\share", "Unc", null)]
    [InlineData(@"\\?\GLOBALROOT\", "Unsupported", null)]
    [InlineData(@"\\.\globalroot", "Unsupported", null)]
    [InlineData(@"\\?\Q:\sub", "Unsupported", null)]
    [InlineData(@"\\server", "Unsupported", null)]
    [InlineData(@"\\?\UNC\server", "Unsupported", null)]
    [InlineData(@"relative", "Unsupported", null)]
    public void ClassifyRootSeparatesDosDevicesUncAndUnsupportedRoots(
        string root, string expectedKind, string? expectedDevice)
    {
        Assert.Equal(Enum.Parse<DosDevices.RootKind>(expectedKind), DosDevices.ClassifyRoot(root, out var device));
        Assert.Equal(expectedDevice, device);
    }

    [Theory]
    [InlineData(@"\??\C:\shared\folder", @"\\?\C:\shared\folder")]
    [InlineData(@"\??\C:", @"\\?\C:\")]
    [InlineData(@"\??\C:\", @"\\?\C:\")]
    [InlineData(@"\GLOBAL??\D:\work\bin", null)]
    [InlineData(@"\global??\d:", null)]
    [InlineData(@"\??\UNC\server\share\tools", @"\\?\UNC\server\share\tools")]
    [InlineData(@"\??\unc\server\share", @"\\?\UNC\server\share")]
    [InlineData(@"\??\MyAlias\tools", @"\\?\MyAlias\tools")]
    [InlineData(@"\??\MyAlias", @"\\?\MyAlias\")]
    [InlineData(@"\??\Volume{32cd6cae-9c01-4a6e-be61-c790ee29c1dc}\sub", @"\\?\Volume{32cd6cae-9c01-4a6e-be61-c790ee29c1dc}\sub")]
    [InlineData(@"\Device\HarddiskVolume3", null)]
    [InlineData(@"\??\", null)]
    [InlineData(@"\GLOBAL??\", null)]
    [InlineData(@"\??\\C:\folder", null)]
    [InlineData(@"\??\C:relative", null)]
    [InlineData(@"\??\C:\a\..\b", null)]
    [InlineData(@"\??\C:\a\.\b", null)]
    [InlineData(@"\??\C:\a\\b", null)]
    [InlineData(@"\??\C:\a/b", null)]
    [InlineData(@"\??\C:\untrusted \folder", null)]
    [InlineData(@"\??\C:\untrusted.\folder", null)]
    [InlineData(@"\??\C:\dir:stream", null)]
    [InlineData(@"\??\UNC\server", null)]
    [InlineData(@"\??\UNC\server\share:stream", null)]
    [InlineData(@"\??\GLOBALROOT\Device\HarddiskVolume3\sub", null)]
    [InlineData(@"\??\globalroot", null)]
    public void ParseAliasTargetTranslatesSafeMappingsAndRejectsTricks(string target, string? expected)
    {
        Assert.Equal(target.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase), DosDevices.IsAliasPrefix(target));
        Assert.Equal(expected, DosDevices.ParseAliasTarget(target));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SubstDriveMatchesRealPathForCliLookup(bool untrustedBackingParent)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var ws = TrustedWorkspace.Create();
        var (_, folder, exe) = MakeBackingTree(ws.Root, untrustedBackingParent);
        using var subst = SubstDrive.Map(folder);

        var substExe = $@"{subst.Letter}:\tools\devtunnel.exe";
        var extendedExe = $@"\\?\{subst.Letter}:\tools\devtunnel.exe";
        var deviceExe = $@"\\.\{subst.Letter}:\tools\devtunnel.exe";
        Assert.Equal(!untrustedBackingParent, Paths.IsPrivateDir($@"\??\{subst.Letter}:\tools"));

        if (untrustedBackingParent)
        {
            Assert.Null(DevtunnelCli.TrustedBinary(exe));
            Assert.Null(DevtunnelCli.TrustedBinary(substExe));
            Assert.Null(DevtunnelCli.TrustedBinary(extendedExe));
            Assert.Null(DevtunnelCli.TrustedBinary(deviceExe));

            using var env = EnvOverride("DTSSH_DEVTUNNEL", substExe);
            Assert.Throws<DtsshException>(() => DevtunnelCli.Binary());
        }
        else
        {
            Assert.Equal(exe, DevtunnelCli.TrustedBinary(exe));
            Assert.Equal(substExe, DevtunnelCli.TrustedBinary(substExe));
            Assert.Equal(extendedExe, DevtunnelCli.TrustedBinary(extendedExe));
            Assert.Equal(deviceExe, DevtunnelCli.TrustedBinary(deviceExe));

            using var env = EnvOverride("DTSSH_DEVTUNNEL", substExe);
            Assert.Equal(substExe, DevtunnelCli.Binary());
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SubstDriveRootItselfWalksBackingParents(bool untrustedBackingParent)
    {
        if (!OperatingSystem.IsWindows()) return;
        // DirectoryInfo(@"Q:\").Parent is already null, so both IsPrivateDir(@"Q:\") and
        // CanMakePrivateDir(@"Q:\bin") must resolve Q: rather than starting at Q:\.Parent.
        using var ws = TrustedWorkspace.Create();
        var (_, folder, _) = MakeBackingTree(ws.Root, untrustedBackingParent);
        var rootExe = Path.Combine(folder, "devtunnel.exe");
        File.WriteAllText(rootExe, "fixture");
        using var subst = SubstDrive.Map(folder);

        var substRoot = $@"{subst.Letter}:\";
        Assert.Null(new DirectoryInfo(substRoot).Parent);
        Assert.Equal(!untrustedBackingParent, Paths.IsPrivateDir(substRoot));
        Assert.Equal(!untrustedBackingParent, Paths.IsPrivateDir($"{subst.Letter}:/"));
        Assert.Equal(!untrustedBackingParent, Paths.IsPrivateDir($@"{subst.Letter}:\tools\.."));
        Assert.Equal(!untrustedBackingParent, Paths.CanMakePrivateDir($@"{subst.Letter}:\new-home\bin"));
        Assert.Equal(untrustedBackingParent ? null : $@"{subst.Letter}:\devtunnel.exe",
            DevtunnelCli.TrustedBinary($@"{subst.Letter}:\devtunnel.exe"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ChainedSubstDrivesWalkEveryHop(bool untrustedOuterParent)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var ws = TrustedWorkspace.Create();
        var (_, middle, _) = MakeBackingTree(ws.Root, untrustedOuterParent);
        var inner = CreatePrivateSubdir(middle, "inner");
        var tools = CreatePrivateSubdir(inner, "tools");
        File.WriteAllText(Path.Combine(tools, "devtunnel.exe"), "fixture");

        using var first = SubstDrive.Map(middle);
        using var second = SubstDrive.Map($@"{first.Letter}:\inner");
        var chainedExe = $@"{second.Letter}:\tools\devtunnel.exe";
        Assert.Equal(untrustedOuterParent ? null : chainedExe, DevtunnelCli.TrustedBinary(chainedExe));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SubstThroughAJunctionIsRefused(bool untrustedJunctionParent)
    {
        if (!OperatingSystem.IsWindows()) return;
        // GetFinalPathNameByHandle jumps straight to the junction's private target, missing
        // both the junction reparse point and an untrusted parent that can replace it.
        using var ws = TrustedWorkspace.Create();
        var privateTarget = CreatePrivateSubdir(ws.Root, "private-target");
        var sub = CreatePrivateSubdir(privateTarget, "sub");
        var tools = CreatePrivateSubdir(sub, "tools");
        var realExe = Path.Combine(tools, "devtunnel.exe");
        File.WriteAllText(realExe, "fixture");

        var holderSddl = PrivateSddl() + (untrustedJunctionParent ? "(A;;0x100040;;;WD)" : "");
        var holder = CreateDirectoryWithDacl(Path.Combine(ws.Root, "holder"), holderSddl);
        var junction = CreateJunction(Path.Combine(holder, "junc"), privateTarget);
        try
        {
            using var subst = SubstDrive.Map(Path.Combine(junction, "sub"));
            Assert.Equal(realExe, DevtunnelCli.TrustedBinary(realExe));
            Assert.Null(DevtunnelCli.TrustedBinary(Path.Combine(junction, "sub", "tools", "devtunnel.exe")));
            Assert.Null(DevtunnelCli.TrustedBinary($@"{subst.Letter}:\tools\devtunnel.exe"));
        }
        finally
        {
            // Non-recursive Delete calls RemoveDirectoryW directly; recursive Delete calls
            // DeleteVolumeMountPointW first, which fails with ERROR_INVALID_PARAMETER on
            // directory junctions when running elevated on Windows Server 2022.
            if (Directory.Exists(junction)) Directory.Delete(junction);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CustomDosDeviceAliasWalksBackingParents(bool untrustedBackingParent)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var ws = TrustedWorkspace.Create();
        var (_, folder, _) = MakeBackingTree(ws.Root, untrustedBackingParent);
        var alias = "DtsshSubstTest_" + Guid.NewGuid().ToString("N")[..12];
        using var custom = RawDosDevice.Define(0, alias, folder);
        var aliasExe = $@"\\?\{alias}\tools\devtunnel.exe";
        Assert.Equal(untrustedBackingParent ? null : aliasExe, DevtunnelCli.TrustedBinary(aliasExe));
    }

    [Fact]
    public void GlobalNamespaceAndTrailingSpaceRawTargetsAreRefused()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var ws = TrustedWorkspace.Create();
        var (_, privateFolder, _) = MakeBackingTree(Path.Combine(ws.Root, "priv"), untrustedBackingParent: false);
        var realPrivateFolder = FinalDosPath(privateFolder);

        // Explicit \GLOBAL??\ targets bypass logon-local shadows when opened by the kernel.
        var globalLetter = FreeDriveLetter();
        using (RawDosDevice.Define(1 /* DDD_RAW_TARGET_PATH */, $"{globalLetter}:", @"\GLOBAL??\" + realPrivateFolder))
        {
            Assert.True(File.Exists($@"{globalLetter}:\tools\devtunnel.exe"));
            Assert.Null(DevtunnelCli.TrustedBinary($@"{globalLetter}:\tools\devtunnel.exe"));
        }

        // Win32 ACL reads trim a trailing space on a final component, reading a private sibling
        // instead of the real directory if raw NT targets or 8.3 expansions aren't kept literal.
        var trustedSibling = CreatePrivateSubdir(ws.Root, "sib");
        var trustedDotSibling = CreatePrivateSubdir(ws.Root, "sibling_name");
        _ = (trustedSibling, trustedDotSibling);

        // Unconditional helper checks for trailing spaces, trailing periods and '\\.\' paths,
        // independent of whether the test volume generates 8.3 short-name aliases.
        var plainSib = Path.Combine(ws.Root, "sib");
        var plainSpaced = Path.Combine(ws.Root, "sib ");
        var plainDotted = Path.Combine(ws.Root, "sibling_name.");
        Assert.Equal(plainSib, DosDevices.WrapLiteralPath(plainSib));
        Assert.Equal(@"\\?\" + plainSpaced, DosDevices.WrapLiteralPath(plainSpaced));
        Assert.Equal(@"\\?\" + plainDotted, DosDevices.WrapLiteralPath(plainDotted));
        Assert.Equal(@"\\?\" + plainSib, DosDevices.WrapLiteralPath(@"\\.\" + plainSib));
        Assert.Equal(@"\\?\" + plainDotted, DosDevices.WrapLiteralPath(@"\\?\" + plainDotted));
        Assert.Equal(plainSib, DosDevices.OpenDirectory(plainSib).FullName);
        Assert.Equal(@"\\?\" + plainSpaced, DosDevices.OpenDirectory(plainSpaced).FullName);
        Assert.Equal(@"\\?\" + plainSib, DosDevices.OpenDirectory(@"\\.\" + plainSib).FullName);
        Assert.Equal(plainSib, DosDevices.LiteralParent(new DirectoryInfo(Path.Combine(plainSib, "folder")))?.FullName);
        Assert.Equal(@"\\?\" + plainSpaced, DosDevices.LiteralParent(new DirectoryInfo(Path.Combine(plainSpaced, "folder")))?.FullName);
        Assert.Equal(@"\\?\" + plainSib, DosDevices.LiteralParent(new DirectoryInfo(Path.Combine(@"\\.\" + plainSib, "folder")))?.FullName);

        var spacedDir = @"\\?\" + plainSpaced;
        var spacedFolder = Path.Combine(spacedDir, "folder");
        var spacedTools = Path.Combine(spacedFolder, "tools");
        var dottedDir = @"\\?\" + plainDotted;
        var dottedFolder = Path.Combine(dottedDir, "folder");
        var dottedTools = Path.Combine(dottedFolder, "tools");
        Assert.Equal(dottedDir, DosDevices.OpenDirectory(dottedDir).FullName);
        Assert.Equal(dottedDir, DosDevices.LiteralParent(new DirectoryInfo(dottedFolder))?.FullName);
        try
        {
            Directory.CreateDirectory(spacedTools);
            Directory.CreateDirectory(dottedTools);
            // Grant Everyone FILE_WRITE_DATA + FILE_DELETE_CHILD so both leaf and ancestor checks must refuse it.
            foreach (var (dir, folder, tools) in new[] { (spacedDir, spacedFolder, spacedTools), (dottedDir, dottedFolder, dottedTools) })
            {
                SetDacl(dir, PrivateSddl() + "(A;;0x100042;;;WD)");
                SetDacl(folder, PrivateSddl());
                SetDacl(tools, PrivateSddl());
                File.WriteAllText(Path.Combine(dir, "devtunnel.exe"), "fixture");
                File.WriteAllText(Path.Combine(tools, "devtunnel.exe"), "fixture");
            }

            // Unconditional live filesystem checks on interior/leaf trailing spaces and '\\.\' paths (no 8.3 needed):
            var dotDeviceSpacedExe = @"\\.\" + Path.Combine(plainSpaced, "folder", "tools", "devtunnel.exe");
            Assert.True(File.Exists(Path.Combine(plainSpaced, "devtunnel.exe")));
            Assert.True(File.Exists(Path.Combine(plainSpaced, "folder", "tools", "devtunnel.exe")));
            Assert.True(File.Exists(dotDeviceSpacedExe));
            Assert.False(Paths.IsPrivateDir(plainSpaced));
            Assert.Null(DevtunnelCli.TrustedBinary(Path.Combine(plainSpaced, "devtunnel.exe")));
            Assert.Null(DevtunnelCli.TrustedBinary(Path.Combine(plainSpaced, "folder", "tools", "devtunnel.exe")));
            Assert.Null(DevtunnelCli.TrustedBinary(dotDeviceSpacedExe));
            Assert.False(Paths.CanMakePrivateDir(Path.Combine(plainSpaced, "new-home", "bin")));

            var spacedLetter = FreeDriveLetter();
            using (RawDosDevice.Define(1, $"{spacedLetter}:", @"\??\" + Path.Combine(ws.Root, "sib ", "folder")))
            {
                Assert.True(File.Exists($@"{spacedLetter}:\tools\devtunnel.exe"));
                Assert.Null(DevtunnelCli.TrustedBinary($@"{spacedLetter}:\tools\devtunnel.exe"));
            }

            foreach (var (weirdDir, tail, checkBelowRoot) in new[] { (spacedDir, ' ', true), (dottedDir, '.', false) })
            {
                if (ShortPath(weirdDir) is { } shortWeird && !shortWeird.EndsWith(tail))
                {
                    var win32Short = shortWeird.StartsWith(@"\\?\", StringComparison.Ordinal) ? shortWeird[4..] : shortWeird;
                    using (var shortSubst = SubstDrive.Map(Path.Combine(win32Short, "folder")))
                    {
                        Assert.True(File.Exists($@"{shortSubst.Letter}:\tools\devtunnel.exe"));
                        Assert.Null(DevtunnelCli.TrustedBinary($@"{shortSubst.Letter}:\tools\devtunnel.exe"));
                    }
                    if (checkBelowRoot)
                    {
                        using var rootSubst = SubstDrive.Map(ws.Root);
                        var shortName = Path.GetFileName(win32Short);
                        var belowShortExe = Path.Combine($@"{rootSubst.Letter}:\", shortName, "folder", "tools", "devtunnel.exe");
                        var dotDeviceShortExe = Path.Combine($@"\\.\{rootSubst.Letter}:\", shortName, "folder", "tools", "devtunnel.exe");
                        var leafShortExe = Path.Combine($@"{rootSubst.Letter}:\", shortName, "devtunnel.exe");
                        Assert.True(File.Exists(belowShortExe));
                        Assert.True(File.Exists(dotDeviceShortExe));
                        Assert.True(File.Exists(leafShortExe));
                        Assert.Null(DevtunnelCli.TrustedBinary(belowShortExe));
                        Assert.Null(DevtunnelCli.TrustedBinary(dotDeviceShortExe));
                        Assert.Null(DevtunnelCli.TrustedBinary(leafShortExe));
                        Assert.False(Paths.CanMakePrivateDir(Path.Combine($@"{rootSubst.Letter}:\", shortName, "new-home", "bin")));
                    }
                }
            }
        }
        finally
        {
            if (Directory.Exists(spacedDir)) Directory.Delete(spacedDir, recursive: true);
            if (Directory.Exists(dottedDir)) Directory.Delete(dottedDir, recursive: true);
        }
    }

    [Fact]
    public void CyclicAndRawSubpathDosDeviceMappingsAreRefused()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var ws = TrustedWorkspace.Create();
        var (shared, folder, _) = MakeBackingTree(ws.Root, untrustedBackingParent: true);
        var (_, privateFolder, _) = MakeBackingTree(Path.Combine(ws.Root, "priv"), untrustedBackingParent: false);

        var first = FreeDriveLetter();
        var second = FreeDriveLetter(exclude: first);
        using (RawDosDevice.Define(1, $"{first}:", $@"\??\{second}:\sub"))
        using (RawDosDevice.Define(1, $"{second}:", $@"\??\{first}:\sub"))
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Assert.Null(DosDevices.ParentProblem(new DirectoryInfo($@"{first}:\"), seen, out var hop1));
            Assert.NotNull(hop1);
            Assert.Null(DosDevices.ParentProblem(hop1!.Parent!, seen, out var hop2));
            Assert.NotNull(hop2);
            Assert.Contains("loops", DosDevices.ParentProblem(hop2!.Parent!, seen, out _));
            Assert.False(Paths.IsPrivateDir($@"{first}:\"));
        }

        // A raw \Device\HarddiskVolumeN\... target skips \??\ and is never a volume root,
        // even when its final component is a junction pointing back to the volume's root.
        var realFolder = FinalDosPath(privateFolder);
        var volumeRoot = Path.GetPathRoot(realFolder)!;
        var volumeDevice = DosDevices.QueryDevice(realFolder[..2]);
        Assert.NotNull(volumeDevice);
        Assert.True(DosDevices.IsVolumeRoot(volumeRoot, volumeDevice!));
        Assert.True(DosDevices.IsVolumeRoot(volumeRoot, volumeDevice + @"\"));
        Assert.False(DosDevices.IsVolumeRoot(volumeRoot, volumeDevice + @"\sub"));
        var rawLetter = FreeDriveLetter();
        using (RawDosDevice.Define(1, $"{rawLetter}:", volumeDevice + realFolder[2..]))
        {
            Assert.True(Directory.Exists($@"{rawLetter}:\tools"));
            Assert.False(Paths.IsPrivateDir($@"{rawLetter}:\tools"));
        }

        var juncToRoot = CreateJunction(Path.Combine(shared, "junc-root"), volumeRoot);
        try
        {
            var rawJuncTarget = volumeDevice + FinalDosPath(shared)[2..] + @"\junc-root";
            var juncLetter = FreeDriveLetter();
            using (RawDosDevice.Define(1, $"{juncLetter}:", rawJuncTarget))
            {
                var privateTools = Path.Combine(privateFolder, "tools");
                var mappedTools = Path.Combine($@"{juncLetter}:\", realFolder[3..], "tools");
                Assert.True(Paths.IsPrivateDir(privateTools));
                Assert.True(Directory.Exists($@"{juncLetter}:\"));
                Assert.True(Directory.Exists(mappedTools));
                Assert.False(DosDevices.IsVolumeRoot($@"{juncLetter}:\", volumeDevice!));
                Assert.False(DosDevices.IsVolumeRoot($@"{juncLetter}:\", rawJuncTarget));
                Assert.Contains("not a volume root",
                    DosDevices.ParentProblem(new DirectoryInfo($@"{juncLetter}:\"), new(StringComparer.OrdinalIgnoreCase), out _));
                Assert.False(Paths.IsPrivateDir($@"{juncLetter}:\"));
                Assert.False(Paths.IsPrivateDir(mappedTools));
            }
        }
        finally
        {
            if (Directory.Exists(juncToRoot)) Directory.Delete(juncToRoot);
        }
        var nonDeviceLetter = FreeDriveLetter();
        using (RawDosDevice.Define(1, $"{nonDeviceLetter}:", @"\BaseNamedObjects"))
        {
            Assert.Contains("unsupported mapping",
                DosDevices.ParentProblem(new DirectoryInfo($@"{nonDeviceLetter}:\"), new(StringComparer.OrdinalIgnoreCase), out _));
        }
    }

    [Fact]
    public void ShadowedUncDeviceIsRefused()
    {
        if (!OperatingSystem.IsWindows()) return;
        // Live OS redefinition of "UNC" redirects UNC paths across the logon session (and \GLOBAL??
        // under SYSTEM), so require its own disposable-runner opt-in (DTSSH_TEST_UNC_SHADOW=1) under
        // a non-SYSTEM token; always verify WindowsAncestorProblem and ParentProblem in-process.
        using var ws = TrustedWorkspace.Create();
        var (shared, _, _) = MakeBackingTree(ws.Root, untrustedBackingParent: true);

        var shareRoot = new DirectoryInfo(@"\\server\share");
        var extendedShareRoot = new DirectoryInfo(@"\\?\UNC\server\share");
        Assert.Null(Paths.WindowsAncestorProblem(shareRoot));
        Assert.Null(Paths.WindowsAncestorProblem(extendedShareRoot));

        var original = DosDevices.LookupDevice;
        using var identity = WindowsIdentity.GetCurrent();
        if (Environment.GetEnvironmentVariable("DTSSH_TEST_UNC_SHADOW") == "1" && !identity.IsSystem)
        {
            if (RawDosDevice.TryDefine(0, "UNC", ws.Root, out var liveUnc, out var defineError))
            {
                using (liveUnc)
                try
                {
                    var shadowedUncExe = @"\\shared\folder\tools\devtunnel.exe";
                    Assert.True(File.Exists(shadowedUncExe));

                    // Positive control: without the \Device\Mup check, the private leaf and
                    // share root pass and hide the untrusted parent above the local folder.
                    DosDevices.LookupDevice = name =>
                        name.Equals("UNC", StringComparison.OrdinalIgnoreCase) ? @"\Device\Mup" : original(name);
                    Assert.Equal(shadowedUncExe, DevtunnelCli.TrustedBinary(shadowedUncExe));

                    string? observedUnc = null;
                    DosDevices.LookupDevice = name =>
                    {
                        var value = original(name);
                        if (name.Equals("UNC", StringComparison.OrdinalIgnoreCase)) observedUnc = value;
                        return value;
                    };
                    Assert.Null(DevtunnelCli.TrustedBinary(shadowedUncExe));
                    Assert.NotNull(observedUnc);
                    Assert.StartsWith(@"\??\", observedUnc, StringComparison.OrdinalIgnoreCase);
                }
                finally
                {
                    DosDevices.LookupDevice = original;
                }
            }
            else
            {
                Assert.Contains(defineError, new[] { 5 /* ERROR_ACCESS_DENIED */, 1314 /* ERROR_PRIVILEGE_NOT_HELD */ });
            }
        }
        try
        {
            foreach (var shadow in new string?[] { @"\??\" + shared, @"\Device\HarddiskVolume1", null })
            {
                DosDevices.LookupDevice = name =>
                    name.Equals("UNC", StringComparison.OrdinalIgnoreCase) ? shadow : original(name);
                Assert.Equal(@"can't check \\server\share: unsupported UNC mapping",
                    DosDevices.ParentProblem(shareRoot, new(StringComparer.OrdinalIgnoreCase), out _));
                Assert.NotNull(Paths.WindowsAncestorProblem(shareRoot));
                Assert.NotNull(Paths.WindowsAncestorProblem(extendedShareRoot));
            }
        }
        finally
        {
            DosDevices.LookupDevice = original;
        }
    }

    [Fact]
    public void StackedDosDeviceMappingChecksActiveTopTarget()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var ws = TrustedWorkspace.Create();
        var (_, privateFolder, _) = MakeBackingTree(Path.Combine(ws.Root, "priv"), untrustedBackingParent: false);
        var (_, untrustedFolder, _) = MakeBackingTree(Path.Combine(ws.Root, "shared"), untrustedBackingParent: true);
        var letter = FreeDriveLetter();
        using (RawDosDevice.Define(0, $"{letter}:", privateFolder))
        {
            Assert.True(Paths.IsPrivateDir($@"{letter}:\tools"));
            using (RawDosDevice.Define(0, $"{letter}:", untrustedFolder))
            {
                // The newer definition sits first in QueryDosDeviceW's MULTI_SZ buffer.
                Assert.False(Paths.IsPrivateDir($@"{letter}:\tools"));
            }
            Assert.True(Paths.IsPrivateDir($@"{letter}:\tools"));
        }
    }

    [SupportedOSPlatform("windows")]
    private static (string Shared, string Folder, string Exe) MakeBackingTree(string baseDir, bool untrustedBackingParent)
    {
        Directory.CreateDirectory(baseDir);
        SetDacl(baseDir, PrivateSddl());
        var sharedSddl = PrivateSddl() + (untrustedBackingParent ? "(A;;0x100040;;;WD)" : "");
        var shared = CreateDirectoryWithDacl(Path.Combine(baseDir, "shared"), sharedSddl);
        var folder = CreatePrivateSubdir(shared, "folder");
        var tools = CreatePrivateSubdir(folder, "tools");
        var exe = Path.Combine(tools, "devtunnel.exe");
        File.WriteAllText(exe, "fixture");
        return (shared, folder, exe);
    }

    [SupportedOSPlatform("windows")]
    private static string CreatePrivateSubdir(string parent, string name) =>
        CreateDirectoryWithDacl(Path.Combine(parent, name), PrivateSddl());

    [SupportedOSPlatform("windows")]
    private static string CreateDirectoryWithDacl(string path, string sddl)
    {
        var full = Directory.CreateDirectory(path).FullName;
        SetDacl(full, sddl);
        return full;
    }

    [SupportedOSPlatform("windows")]
    private static string PrivateSddl()
    {
        var me = WindowsIdentity.GetCurrent().User!.Value;
        return $"D:PAI(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    }

    [SupportedOSPlatform("windows")]
    private static void SetDacl(string dir, string sddl)
    {
        var acl = new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm(sddl, AccessControlSections.Access);
        new DirectoryInfo(dir).SetAccessControl(acl);
    }

    [SupportedOSPlatform("windows")]
    private static string CreateJunction(string linkPath, string targetPath)
    {
        var fullLink = Directory.CreateDirectory(linkPath).FullName;
        var fullTarget = Path.GetFullPath(targetPath);
        var subBytes = Encoding.Unicode.GetBytes(@"\??\" + fullTarget);
        var printBytes = Encoding.Unicode.GetBytes(fullTarget);
        var dataLength = 8 + subBytes.Length + 2 + printBytes.Length + 2;
        var buffer = new byte[8 + dataLength];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(0, 4), 0xA0000003u /* IO_REPARSE_TAG_MOUNT_POINT */);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(4, 2), (ushort)dataLength);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(8, 2), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(10, 2), (ushort)subBytes.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(12, 2), (ushort)(subBytes.Length + 2));
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(14, 2), (ushort)printBytes.Length);
        subBytes.CopyTo(buffer.AsSpan(16));
        printBytes.CopyTo(buffer.AsSpan(16 + subBytes.Length + 2));

        using var handle = CreateFile(fullLink, 0x40000000u /* GENERIC_WRITE */, 0, IntPtr.Zero,
            3u /* OPEN_EXISTING */, 0x02200000u /* FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT */, IntPtr.Zero);
        Assert.False(handle.IsInvalid, $"CreateFile({fullLink}) failed: {Marshal.GetLastPInvokeError()}");
        Assert.True(DeviceIoControl(handle, 0x000900A4u /* FSCTL_SET_REPARSE_POINT */, buffer, (uint)buffer.Length,
            IntPtr.Zero, 0, out _, IntPtr.Zero), $"FSCTL_SET_REPARSE_POINT failed: {Marshal.GetLastPInvokeError()}");
        return fullLink;
    }

    private static string? ShortPath(string path)
    {
        var buffer = new char[1024];
        var chars = GetShortPathName(path, buffer, (uint)buffer.Length);
        return chars > 0 && chars < buffer.Length ? new string(buffer, 0, (int)chars) : null;
    }
    [SupportedOSPlatform("windows")]
    private static string FinalDosPath(string path)
    {
        using var handle = CreateFile(path, 0x80u /* FILE_READ_ATTRIBUTES */, 7u, IntPtr.Zero,
            3u /* OPEN_EXISTING */, 0x02000000u /* FILE_FLAG_BACKUP_SEMANTICS */, IntPtr.Zero);
        Assert.False(handle.IsInvalid, $"CreateFile({path}) failed: {Marshal.GetLastPInvokeError()}");
        var buffer = new char[1024];
        var chars = GetFinalPathNameByHandle(handle, buffer, (uint)buffer.Length, 0u /* VOLUME_NAME_DOS */);
        Assert.True(chars > 0 && chars < buffer.Length, $"GetFinalPathNameByHandle({path}) failed: {Marshal.GetLastPInvokeError()}");
        var full = new string(buffer, 0, (int)chars);
        return full.StartsWith(@"\\?\", StringComparison.Ordinal) ? full[4..] : full;
    }

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, [Out] char[] path, uint size, uint flags);


    [DllImport("kernel32.dll", EntryPoint = "GetShortPathNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathName(string longPath, [Out] char[] shortPath, uint bufferLength);

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint ioControlCode,
        byte[] inBuffer, uint inBufferSize, IntPtr outBuffer, uint outBufferSize,
        out uint bytesReturned, IntPtr overlapped);

    private static char FreeDriveLetter(char? exclude = null)
    {
        var used = DriveInfo.GetDrives().Select(d => char.ToUpperInvariant(d.Name[0])).ToHashSet();
        if (exclude is { } skip) used.Add(char.ToUpperInvariant(skip));
        foreach (var letter in "ZYXWVUTSRQPONMLKJIHGFED")
            if (!used.Contains(letter)) return letter;
        throw new InvalidOperationException("No free Windows drive letter available for subst test.");
    }

    private static int Run(string program, params string[] args)
    {
        var start = new ProcessStartInfo(program)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) start.ArgumentList.Add(a);
        using var p = Process.Start(start)!;
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        _ = (stdout, stderr);
        return p.ExitCode;
    }

    private static IDisposable EnvOverride(string key, string? value)
    {
        var previous = Environment.GetEnvironmentVariable(key);
        Environment.SetEnvironmentVariable(key, value);
        return new ActionOnDispose(() => Environment.SetEnvironmentVariable(key, previous));
    }

    private sealed class ActionOnDispose(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    // Serializes logon-session DosDevices mutations across concurrent test processes and picks
    // a scratch root whose existing ancestor chain already satisfies Paths.IsPrivateDir.
    private sealed class TrustedWorkspace : IDisposable
    {
        private readonly Mutex mutex;
        private readonly TestScope scope;
        private readonly string? fallbackDir;
        public string Root { get; }

        private TrustedWorkspace(Mutex mutex, TestScope scope, string root, string? fallbackDir) =>
            (this.mutex, this.scope, Root, this.fallbackDir) = (mutex, scope, root, fallbackDir);

        [SupportedOSPlatform("windows")]
        public static TrustedWorkspace Create()
        {
            var mutex = new Mutex(false, @"Local\DtsshSubstTestDriveLock");
            var acquired = false;
            try
            {
                try { acquired = mutex.WaitOne(TimeSpan.FromMinutes(2)); }
                catch (AbandonedMutexException) { acquired = true; }
                if (!acquired) throw new TimeoutException("Timed out waiting for Local\\DtsshSubstTestDriveLock.");

                var scope = new TestScope();
                try
                {
                    var probe = CreatePrivateSubdir(scope.Root, "ancestry-check");
                    if (IsTrustedLocalRoot(probe))
                        return new TrustedWorkspace(mutex, scope, scope.Root, null);

                    var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                    if (!string.IsNullOrEmpty(localAppData))
                    {
                        var alt = Path.Combine(localAppData, "dtssh-subst-tests-" + Guid.NewGuid().ToString("N"));
                        CreateDirectoryWithDacl(alt, PrivateSddl());
                        if (IsTrustedLocalRoot(alt))
                            return new TrustedWorkspace(mutex, scope, alt, alt);
                        Directory.Delete(alt, recursive: true);
                    }
                    throw new InvalidOperationException($"Neither {scope.Root} nor LocalApplicationData is a local volume path with private Windows ancestors.");
                }
                catch
                {
                    scope.Dispose();
                    throw;
                }
            }
            catch
            {
                if (acquired) mutex.ReleaseMutex();
                mutex.Dispose();
                throw;
            }
        }

        [SupportedOSPlatform("windows")]
        private static bool IsTrustedLocalRoot(string dir) =>
            Paths.IsPrivateDir(dir) && FinalDosPath(dir) is var real
            && real.Length >= 3 && char.IsAsciiLetter(real[0]) && real[1] == ':' && real[2] == '\\';

        public void Dispose()
        {
            try
            {
                if (fallbackDir is not null && Directory.Exists(fallbackDir))
                    Directory.Delete(fallbackDir, recursive: true);
                scope.Dispose();
            }
            finally
            {
                mutex.ReleaseMutex();
                mutex.Dispose();
            }
        }
    }

    private sealed class SubstDrive : IDisposable
    {
        private static string SubstExe => Path.Combine(Environment.SystemDirectory, "subst.exe");
        private readonly string target;
        public char Letter { get; }

        private SubstDrive(char letter, string target) => (Letter, this.target) = (letter, target);

        public static SubstDrive Map(string target)
        {
            var used = DriveInfo.GetDrives().Select(d => char.ToUpperInvariant(d.Name[0])).ToHashSet();
            foreach (var letter in "ZYXWVUTSRQPONMLKJIHGFED".Where(c => !used.Contains(c)))
            {
                if (Run(SubstExe, $"{letter}:", target) == 0)
                    return new SubstDrive(letter, target);
            }
            throw new InvalidOperationException($"subst.exe could not map any free drive letter to {target}");
        }

        public void Dispose() => RawDosDevice.RemoveDosTarget($"{Letter}:", target);
    }

    private sealed class RawDosDevice : IDisposable
    {
        private readonly uint removeFlags;
        private readonly string name;
        private readonly string target;

        private RawDosDevice(uint removeFlags, string name, string target) =>
            (this.removeFlags, this.name, this.target) = (removeFlags, name, target);

        public static RawDosDevice Define(uint flags, string name, string target)
        {
            Assert.True(DefineDosDevice(flags, name, target),
                $"DefineDosDevice({name} -> {target}) failed: {Marshal.GetLastPInvokeError()}");
            return new RawDosDevice(flags | 2u /* DDD_REMOVE_DEFINITION */ | 4u /* DDD_EXACT_MATCH_ON_REMOVE */, name, target);
        }

        public static bool TryDefine(uint flags, string name, string target, out RawDosDevice? device, out int error)
        {
            if (DefineDosDevice(flags, name, target))
            {
                device = new RawDosDevice(flags | 2u /* DDD_REMOVE_DEFINITION */ | 4u /* DDD_EXACT_MATCH_ON_REMOVE */, name, target);
                error = 0;
                return true;
            }
            device = null;
            error = Marshal.GetLastPInvokeError();
            return false;
        }

        public void Dispose() => Remove(removeFlags, name, target);

        public static void RemoveDosTarget(string name, string dosTarget) =>
            Remove(2u /* DDD_REMOVE_DEFINITION */ | 4u /* DDD_EXACT_MATCH_ON_REMOVE */, name, dosTarget);

        private static void Remove(uint flags, string name, string target)
        {
            if (!DefineDosDevice(flags, name, target))
                throw new InvalidOperationException($"DefineDosDevice remove({name}) failed: {Marshal.GetLastPInvokeError()}");
        }
        [DllImport("kernel32.dll", EntryPoint = "DefineDosDeviceW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool DefineDosDevice(uint flags, string deviceName, string? targetPath);
    }
}
