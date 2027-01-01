using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Ssh;

namespace Dtssh.Tests;

public sealed class PrivateFileTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FailedConfigWriteRestoresPins(bool replace)
    {
        using var scope = new TestScope();
        var config = Paths.SshConfigPath();
        var pins = SshConfigFile.KnownHostsPath();
        if (replace)
        {
            scope.Entry().Install();
            scope.Entry("dt-other").Install();
            File.WriteAllBytes(pins, [0xef, 0xbb, 0xbf, .. File.ReadAllBytes(pins), 0x0d, 0x0a]);
            File.Delete(config);
        }
        var before = File.Exists(pins) ? File.ReadAllBytes(pins) : null;
        Directory.CreateDirectory(config);
        var error = Record.Exception(() => scope.Entry(hostKey: TestScope.Key(2)).Install(replace));
        Assert.True(error is IOException or UnauthorizedAccessException, error?.ToString());
        Assert.Equal(before, File.Exists(pins) ? File.ReadAllBytes(pins) : null);
    }

    [Fact]
    public void GroupWriteRequiresASolePrimaryUserAndNoOtherMembers()
    {
        string[] users = ["one:x:10:20:"];
        Assert.True(Paths.IsPrivateGroup("10", "20", users, ["one:x:20:"]));
        Assert.False(Paths.IsPrivateGroup("10", "20", users, ["one:x:20:two"]));
        Assert.False(Paths.IsPrivateGroup("10", "20", [.. users, "two:x:11:20:"], ["one:x:20:"]));
        Assert.False(Paths.IsPrivateGroup("10", "20", users, []));
    }

    [Fact]
    public void NssPrivateGroupFollowsPamUmaskUsergroups()
    {
        Assert.True(Paths.IsUserPrivateGroup("ann", 20, "ann", 20, []));
        Assert.True(Paths.IsUserPrivateGroup("ann", 20, "ann", 20, ["ann"]));
        Assert.False(Paths.IsUserPrivateGroup("ann", 20, "ann", 20, ["ann", "bob"]));
        Assert.False(Paths.IsUserPrivateGroup("ann", 20, "staff", 20, []));
        Assert.False(Paths.IsUserPrivateGroup("ann", 21, "ann", 20, []));
    }

    [Fact]
    public void NssLookupsMatchTheSystem()
    {
        if (!OperatingSystem.IsLinux()) return;
        static (int Code, string Text) Id(string flag)
        {
            using var p = Process.Start(new ProcessStartInfo("id", flag) { RedirectStandardOutput = true, RedirectStandardError = true })!;
            var text = p.StandardOutput.ReadToEnd().Trim();
            p.WaitForExit();
            return (p.ExitCode, text);
        }
        var uid = uint.Parse(Id("-u").Text);
        var gid = uint.Parse(Id("-g").Text);
        Assert.Null(Paths.LookupUser(4_000_000_000));
        // A uid NSS can't name has no lookup, so its group write is never trusted.
        if (Id("-un") is not (0, var name))
        {
            Assert.Null(Paths.LookupUser(uid));
            return;
        }
        Assert.Equal((name, gid), Paths.LookupUser(uid));
        if (Id("-gn") is (0, var group)) Assert.Equal(group, Paths.LookupGroup(gid)?.Name);
        else Assert.Null(Paths.LookupGroup(gid));
    }

    [Fact]
    public void LinuxExtendedAclGrantIsRejected()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var scope = new TestScope();
        var dir = scope.Home("acl");
        Directory.CreateDirectory(dir);
        File.SetUnixFileMode(dir, (UnixFileMode)0x1ed); // 0755
        Assert.False(Paths.HasExtendedAcl(dir));
        // POSIX ACL v2: owner rwx, nobody rwx, group r-x, mask rwx, other r-x.
        var acl = new List<byte>(BitConverter.GetBytes(2u));
        foreach (var (tag, perm, id) in new (ushort, ushort, uint)[]
            { (0x01, 7, uint.MaxValue), (0x02, 7, 65534), (0x04, 5, uint.MaxValue), (0x10, 7, uint.MaxValue), (0x20, 5, uint.MaxValue) })
            acl.AddRange([.. BitConverter.GetBytes(tag), .. BitConverter.GetBytes(perm), .. BitConverter.GetBytes(id)]);
        Assert.Equal(0, SetXattr(dir, "system.posix_acl_access", [.. acl], (nuint)acl.Count, 0));
        Assert.True(File.GetUnixFileMode(dir).HasFlag(UnixFileMode.GroupWrite));
        Assert.True(Paths.HasExtendedAcl(dir));
        Assert.False(Paths.UnixOwnerOnlyWrites(dir));
    }

    [DllImport("libc", EntryPoint = "setxattr", SetLastError = true)]
    private static extern int SetXattr(string path, string name, byte[] value, nuint size, int flags);

    [DllImport("libc", EntryPoint = "umask")]
    private static extern uint Umask(uint mask);

    [Fact]
    public void PrivateDirectoryParentsArePrivateUnderUmask002()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var leaf = Path.Combine(scope.Root, "a", "b", "c");
        var old = Umask(0x2);
        try { PrivateFiles.EnsureDirectory(leaf); }
        finally { Umask(old); }
        for (var d = leaf; d != scope.Root; d = Path.GetDirectoryName(d)!)
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(d));
    }

    [Fact]
    public void RepairStopsAtOtherWrite()
    {
        if (!Paths.CanRepairManagedBin) return;
        using var scope = new TestScope();
        const UnixFileMode mode775 = (UnixFileMode)0x1fd, mode777 = (UnixFileMode)0x1ff, mode755 = (UnixFileMode)0x1ed;
        var home = Paths.CacheRoot();
        Directory.CreateDirectory(Paths.BinDir());
        foreach (var path in new[] { home, Paths.BinDir() }) File.SetUnixFileMode(path, mode775);
        Assert.True(Paths.RepairManagedBin());
        foreach (var path in new[] { home, Paths.BinDir() }) Assert.Equal(mode755, File.GetUnixFileMode(path));
        Assert.False(Paths.RepairManagedBin());

        // Others could already swap what lies below an other-writable directory.
        File.SetUnixFileMode(home, mode777);
        File.SetUnixFileMode(Paths.BinDir(), mode775);
        Assert.False(Paths.RepairManagedBin());
        Assert.Equal(mode775, File.GetUnixFileMode(Paths.BinDir()));

        // Nothing is repaired under an unsafe parent.
        File.SetUnixFileMode(home, mode775);
        File.SetUnixFileMode(scope.Root, mode777);
        try { Assert.False(Paths.RepairManagedBin()); }
        finally { File.SetUnixFileMode(scope.Root, (UnixFileMode)0x1c0); }
        Assert.Equal(mode775, File.GetUnixFileMode(home));
    }

    [Fact]
    public async Task RepairNeverUnlinksThroughASymlinkedBin()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var scope = new TestScope();
        var root = Paths.CacheRoot();
        Directory.CreateDirectory(root);
        SetAcl(root, 7);
        var outside = scope.Home("outside");
        PrivateFiles.EnsureDirectory(outside);
        Directory.CreateSymbolicLink(Paths.BinDir(), outside);
        var target = Path.Combine(outside, "devtunnel");
        File.WriteAllText(target, "not managed by dtssh");
        var (path, binary) = (Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        try
        {
            Environment.SetEnvironmentVariable("PATH", "");
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            await Assert.ThrowsAsync<DtsshException>(() => DevtunnelCli.EnsureBinaryAsync(default,
                (_, _, _) => throw new InvalidOperationException("downloaded through a link")));
            Assert.Equal("not managed by dtssh", File.ReadAllText(target));
            Assert.True(File.GetUnixFileMode(root).HasFlag(UnixFileMode.GroupWrite));
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", path);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
    }

    [Fact]
    public async Task FirstInstallWithMissingCacheParents()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var scope = new TestScope();
        scope.UseRole(Path.Combine("missing", "home"));
        var (path, binary) = (Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        try
        {
            Environment.SetEnvironmentVariable("PATH", "");
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            Assert.Null(Paths.OwnerId(Paths.CacheRoot()));
            Assert.False(Paths.RepairManagedBin());
            Assert.False(Directory.Exists(Paths.CacheRoot()));
            var cli = new FakeDownload(scope);
            Assert.Equal(DevtunnelCli.ManagedPath(), await DevtunnelCli.EnsureBinaryAsync(default, cli.Copy, cli.Sha256));
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", path);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
    }

    // rename(2) replaces a symlink at the managed path without following it, so a symlink to a
    // folder there is replaced, as it was before #61. Only Windows, which can't move a file over a
    // folder or a junction, refuses one before downloading.
    [Fact]
    public async Task ASymlinkToAFolderAtTheManagedPathIsReplaced()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var folder = Directory.CreateDirectory(Path.Combine(scope.Root, "elsewhere")).FullName;
        Paths.EnsureDir(Paths.BinDir());
        var managed = DevtunnelCli.ManagedPath();
        File.CreateSymbolicLink(managed, folder);
        var cli = new FakeDownload(scope);
        Assert.Equal(managed, await DevtunnelCli.DownloadAsync(download: cli.Copy, replace: false, expectedSha256: cli.Sha256));
        Assert.True(File.Exists(managed));
        Assert.Null(new FileInfo(managed).LinkTarget);
        Assert.Empty(Directory.EnumerateFileSystemEntries(folder));
    }

    [Fact]
    public async Task RepairDeletesTheOldCopyBeforeTrustingTheChain()
    {
        if (!Paths.CanRepairManagedBin) return;
        using var scope = new TestScope();
        var home = Paths.CacheRoot();
        Directory.CreateDirectory(Paths.BinDir());
        var managed = DevtunnelCli.ManagedPath();
        File.WriteAllText(managed, "possibly replaced");
        File.SetUnixFileMode(managed, (UnixFileMode)0x1c0);
        File.SetUnixFileMode(Paths.BinDir(), (UnixFileMode)0x1c0);
        // A group-write grant to another user: untrusted until repair lowers the ACL mask.
        File.SetUnixFileMode(home, (UnixFileMode)0x1fd);
        SetAcl(home, 7);
        var (path, binary) = (Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        try
        {
            Environment.SetEnvironmentVariable("PATH", "");
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            Assert.Null(DevtunnelCli.Resolve());
            await Assert.ThrowsAsync<DtsshException>(() =>
                DevtunnelCli.EnsureBinaryAsync(default, (_, _, _) => throw new IOException("offline")));
            Assert.True(Paths.IsPrivateDir(Paths.BinDir()));
            Assert.False(File.Exists(managed));
            Assert.Null(DevtunnelCli.Resolve());
            var cli = new FakeDownload(scope);
            Assert.Equal(managed, await DevtunnelCli.EnsureBinaryAsync(default, cli.Copy, cli.Sha256));
            Assert.Equal(File.ReadAllBytes(scope.CliPath), File.ReadAllBytes(managed));
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", path);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
    }

    [Fact]
    public async Task DownloadLockFailsFastUnlessContended()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var lockPath = scope.Home("loop.lock");
        File.CreateSymbolicLink(lockPath, lockPath); // ELOOP: an I/O error that isn't contention
        var gate = DevtunnelCli.LockAsync(lockPath, default);
        Assert.Same(gate, await Task.WhenAny(gate, Task.Delay(TimeSpan.FromSeconds(10))));
        var e = await Assert.ThrowsAnyAsync<IOException>(() => gate);
        Assert.False(DevtunnelCli.Contended(e));
    }

    [Fact]
    public async Task PlantedDownloadLockIsReplacedNotFollowed()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        Paths.EnsureDir(Paths.BinDir());
        var lockPath = Path.Combine(Paths.BinDir(), "devtunnel.lock");
        var created = scope.Home("created-by-lock");
        var cli = new FakeDownload(scope);
        Task Download() => DevtunnelCli.DownloadAsync(download: cli.Copy, expectedSha256: cli.Sha256);
        async Task DownloadWhileHeld(string held)
        {
            await using var holder = new FileStream(held, FileMode.Open, FileAccess.Read, FileShare.None);
            var download = Download();
            Assert.Same(download, await Task.WhenAny(download, Task.Delay(TimeSpan.FromSeconds(30))));
            await download;
        }

        File.CreateSymbolicLink(lockPath, created);
        await Download();
        Assert.False(File.Exists(created));
        Assert.True(KeptLock(lockPath));

        if (Paths.CanRepairManagedBin)
        {
            // The repair removes a planted lock once the chain is sealed.
            File.Delete(lockPath);
            File.CreateSymbolicLink(lockPath, created);
            File.SetUnixFileMode(Paths.CacheRoot(), (UnixFileMode)0x1fd);
            Assert.True(Paths.RepairManagedBin());
            Assert.Null(Paths.LStat(lockPath));
            Assert.False(File.Exists(created));
        }

        // A hard link to one of our files, held locked by whoever planted it: replaced, not waited
        // on, and the original is left alone. (Private here so only the link count gives it away.)
        var mine = scope.Home("notes");
        File.WriteAllText(mine, "mine");
        File.SetUnixFileMode(mine, (UnixFileMode)0x180);
        File.Delete(lockPath);
        Assert.Equal(0, Link(mine, lockPath));
        await DownloadWhileHeld(mine);
        Assert.True(KeptLock(lockPath));
        Assert.Equal("mine", File.ReadAllText(mine));
        Assert.Equal(1u, Paths.LStat(mine)?.Links);

        // Our own single-link file, but one others can open and hold locked.
        File.Delete(lockPath);
        File.WriteAllText(lockPath, "");
        File.SetUnixFileMode(lockPath, (UnixFileMode)0x1b4);
        await DownloadWhileHeld(lockPath);
        Assert.True(KeptLock(lockPath));

        // Another user's file, as a group member could leave it.
        File.Delete(lockPath);
        File.WriteAllText(lockPath, "");
        File.SetUnixFileMode(lockPath, (UnixFileMode)0x180);
        if (Chown(lockPath, 4343))
        {
            Assert.False(KeptLock(lockPath));
            await Download();
            Assert.True(KeptLock(lockPath));
        }
    }

    // The only lock entry the download keeps: our own private regular file with a single link.
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static bool KeptLock(string path) => Paths.LStat(path) is { } st &&
        (st.Mode & 0xF000) == 0x8000 && (st.Mode & 0x1FF) == 0x180 && st.Links == 1 && st.Uid == Paths.CurrentUserId();

    [DllImport("libc", EntryPoint = "link", SetLastError = true)]
    private static extern int Link(string existing, string created);

    // Best effort: needs passwordless sudo.
    private static bool Chown(string path, int uid)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("sudo", ["-n", "chown", uid.ToString(), path])
                { RedirectStandardError = true, RedirectStandardOutput = true });
            p!.WaitForExit();
            return p.ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception) { return false; }
    }

    private static void SetAcl(string dir, ushort namedUserPerm)
    {
        // POSIX ACL v2: owner rwx, nobody <perm>, group r-x, mask rwx, other r-x.
        var acl = new List<byte>(BitConverter.GetBytes(2u));
        foreach (var (tag, perm, id) in new (ushort, ushort, uint)[]
            { (0x01, 7, uint.MaxValue), (0x02, namedUserPerm, 65534), (0x04, 5, uint.MaxValue), (0x10, 7, uint.MaxValue), (0x20, 5, uint.MaxValue) })
            acl.AddRange([.. BitConverter.GetBytes(tag), .. BitConverter.GetBytes(perm), .. BitConverter.GetBytes(id)]);
        Assert.Equal(0, SetXattr(dir, "system.posix_acl_access", [.. acl], (nuint)acl.Count, 0));
    }

    [Fact]
    public async Task Umask002UpgradeReplacesAnUntrustedManagedCopy()
    {
        if (!Paths.CanRepairManagedBin) return; // See UnrepairedManagedCopyIsNeverTrusted.
        using var scope = new TestScope();
        // dtssh 0.3.0's layout under umask 002, inside a private home.
        File.SetUnixFileMode(scope.Root, (UnixFileMode)0x1c0);
        Directory.CreateDirectory(Paths.BinDir());
        var managed = DevtunnelCli.ManagedPath();
        File.WriteAllText(managed, "possibly replaced");
        File.SetUnixFileMode(managed, (UnixFileMode)0x1ed);
        File.SetUnixFileMode(Paths.BinDir(), (UnixFileMode)0x1c0);
        File.SetUnixFileMode(Paths.CacheRoot(), (UnixFileMode)0x1fd);
        // A user private group makes the group bit harmless, so the copy stays trusted.
        var trusted = DevtunnelCli.TrustedBinary(managed) is not null;
        var (path, binary) = (Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        var cli = new FakeDownload(scope);
        try
        {
            Environment.SetEnvironmentVariable("PATH", "");
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            Assert.Equal(managed, await DevtunnelCli.EnsureBinaryAsync(default, cli.Copy, cli.Sha256));
            Assert.Equal(managed, await DevtunnelCli.EnsureBinaryAsync(default, cli.Copy, cli.Sha256));
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", path);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
        Assert.Equal(trusted ? 0 : 1, cli.Calls);
        if (!trusted)
        {
            Assert.False(File.GetUnixFileMode(Paths.CacheRoot()).HasFlag(UnixFileMode.GroupWrite));
            Assert.Equal(File.ReadAllBytes(scope.CliPath), File.ReadAllBytes(managed));
        }
    }

    // Without the repair (other systems, or a directory anyone can write), dtssh refuses, and the
    // advice it gives must not leave the old copy to be trusted once the directory is fixed.
    [Theory]
    [InlineData(0x1fd, 0x1c0)] // 0775, as dtssh 0.3.0 left it under umask 002
    [InlineData(0x1ff, 0x1ff)] // both writable by everyone
    [InlineData(0x1c0, 0x1ff)] // only bin is unsafe
    public async Task UnrepairedManagedCopyIsNeverTrusted(int rootMode, int binMode)
    {
        if (OperatingSystem.IsWindows()) return;
        if (rootMode == 0x1fd && Paths.CanRepairManagedBin) return;
        using var scope = new TestScope();
        var root = Paths.CacheRoot();
        var bin = Paths.BinDir();
        Directory.CreateDirectory(bin);
        var other = Path.Combine(bin, "unrelated");
        File.WriteAllText(other, "keep");
        var managed = DevtunnelCli.ManagedPath();
        File.WriteAllText(managed, "#!/bin/sh\n: > \"$0.ran\"\n");
        File.SetUnixFileMode(managed, (UnixFileMode)0x1ed);
        File.SetUnixFileMode(bin, (UnixFileMode)binMode);
        File.SetUnixFileMode(root, (UnixFileMode)rootMode);
        if (rootMode == 0x1fd && OperatingSystem.IsLinux() && Paths.UnixOwnerOnlyWrites(root)) return;
        var (path, binary) = (Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL"));
        var cli = new FakeDownload(scope);
        try
        {
            Environment.SetEnvironmentVariable("PATH", "");
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            var e = await Assert.ThrowsAsync<DtsshException>(() => DevtunnelCli.EnsureBinaryAsync(default, cli.Copy, cli.Sha256));
            Assert.Contains($"other users can modify {(rootMode == 0x1c0 ? bin : root)}; run `", e.Message);
            Assert.Contains("chmod go-w", e.Message);
            Assert.Contains("rm -f \"$d/bin/devtunnel\"", e.Message);
            Assert.EndsWith("or set DTSSH_DEVTUNNEL to a trusted executable", e.Message);
            Assert.Equal(0, cli.Calls);
            Assert.Null(DevtunnelCli.TrustedBinary(managed));
            Assert.Null(DevtunnelCli.Resolve());
            Assert.True(File.Exists(managed));

            // Doing exactly what the message says leads to a fresh copy.
            RunAdvice(e.Message);
            Assert.False(File.Exists(managed));
            Assert.Equal("keep", File.ReadAllText(other));
            Assert.Equal(managed, await DevtunnelCli.EnsureBinaryAsync(default, cli.Copy, cli.Sha256));
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", path);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
        Assert.Equal(1, cli.Calls);
        Assert.Equal(File.ReadAllBytes(scope.CliPath), File.ReadAllBytes(managed));
        Assert.False(File.Exists(managed + ".ran"));
    }

    // Runs the command a refusal tells the user to run, as they would.
    private static void RunAdvice(string message, string? workingDirectory = null)
    {
        var info = new ProcessStartInfo("/bin/sh", ["-c", message.Split('`')[1]]);
        if (workingDirectory is not null) info.WorkingDirectory = workingDirectory;
        info.Environment["PATH"] = "/usr/bin:/bin";
        using var sh = Process.Start(info)!;
        sh.WaitForExit();
        Assert.Equal(0, sh.ExitCode);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ManagedCopyAdviceNeverFollowsALinkedBin(bool replaceAfterWarning)
    {
        if (OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var root = Paths.CacheRoot();
        var elsewhere = scope.Home("elsewhere");
        PrivateFiles.EnsureDirectory(elsewhere);
        File.SetUnixFileMode(elsewhere, (UnixFileMode)0x1fd);
        var kept = Path.Combine(elsewhere, Path.GetFileName(DevtunnelCli.ManagedPath()));
        File.WriteAllText(kept, "not dtssh's");
        Directory.CreateDirectory(root);
        var bin = Paths.BinDir();
        if (replaceAfterWarning) Directory.CreateDirectory(bin);
        else Directory.CreateSymbolicLink(bin, elsewhere);
        File.SetUnixFileMode(root, (UnixFileMode)0x1ff);
        var e = await Assert.ThrowsAsync<DtsshException>(() =>
            DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("downloaded")));
        if (replaceAfterWarning)
        {
            Directory.Delete(bin);
            Directory.CreateSymbolicLink(bin, elsewhere);
        }
        RunAdvice(e.Message);
        Assert.Equal("not dtssh's", File.ReadAllText(kept));
        Assert.Equal((UnixFileMode)0x1fd, File.GetUnixFileMode(elsewhere));
        Assert.Null(Paths.LStat(bin));
    }

    [Fact]
    public async Task AdviceRequiresTrustedParentsBehindLinks()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        var shared = scope.Home("shared");
        var target = Path.Combine(shared, "parent");
        Paths.EnsureDir(target);
        Directory.CreateSymbolicLink(scope.Home("link"), target);
        scope.UseRole(Path.Combine("link", "cache"));
        Paths.EnsureDir(Paths.BinDir());
        File.SetUnixFileMode(Paths.CacheRoot(), (UnixFileMode)0x1ff);
        File.SetUnixFileMode(shared, (UnixFileMode)0x1ff);

        var error = await Refusal();
        Assert.DoesNotContain("chmod", error.Message);
        Assert.DoesNotContain("rm -f", error.Message);
        Assert.Contains("set DTSSH_HOME to a private directory or DTSSH_DEVTUNNEL to a trusted executable", error.Message);

        File.SetUnixFileMode(shared, (UnixFileMode)0x1c0);
        Assert.Contains("chmod go-w", (await Refusal()).Message);

        static Task<DtsshException> Refusal() => Assert.ThrowsAsync<DtsshException>(() =>
            DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("downloaded")));
    }

    [Fact]
    public async Task AdviceQuotesRelativePathsAndWorksFromAnotherDirectory()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        scope.UseRole("it's a $(dir)");
        var root = Paths.CacheRoot();
        Directory.CreateDirectory(Paths.BinDir());
        var managed = DevtunnelCli.ManagedPath();
        File.WriteAllText(managed, "stale");
        Environment.SetEnvironmentVariable("DTSSH_HOME", Path.GetRelativePath(Environment.CurrentDirectory, root));
        File.SetUnixFileMode(root, (UnixFileMode)0x1ff);
        var e = await Assert.ThrowsAsync<DtsshException>(() =>
            DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("downloaded")));
        RunAdvice(e.Message, scope.Root);
        Assert.Equal((UnixFileMode)0x1ed, File.GetUnixFileMode(root));
        Assert.False(File.Exists(managed));
    }

    [Fact]
    public async Task UnsafeInstallNamesTheDirectoryToFix()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scope = new TestScope();
        File.SetUnixFileMode(scope.Root, (UnixFileMode)0x1ff);
        try
        {
            var e = await Assert.ThrowsAsync<DtsshException>(() =>
                DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new InvalidOperationException("downloaded")));
            Assert.Contains($"other users can modify {scope.Root}; run `chmod go-w {scope.Root}`", e.Message);
        }
        finally { File.SetUnixFileMode(scope.Root, (UnixFileMode)0x1c0); }
    }

    [Fact]
    public async Task ConcurrentFirstUseDownloadsOnce()
    {
        using var scope = new TestScope();
        var cli = new FakeDownload(scope);
        async Task Download(string url, Stream stream, CancellationToken ct)
        {
            await Task.Delay(500, ct);
            await cli.Copy(url, stream, ct);
        }
        var first = DevtunnelCli.DownloadAsync(download: Download, replace: false, expectedSha256: cli.Sha256);
        var second = DevtunnelCli.DownloadAsync(download: Download, replace: false, expectedSha256: cli.Sha256);
        Assert.All(await Task.WhenAll(first, second), p => Assert.Equal(DevtunnelCli.ManagedPath(), p));
        Assert.Equal(1, cli.Calls);
    }

    [Fact]
    public async Task ACliThatHangsOnItsFirstRunIsInstalledAllTheSame()
    {
        using var scope = new TestScope();
        using var inProcess = scope.InProcess("host");
        var cli = new FakeDownload(scope);
        // A real CLI is one file, but the fake one needs those beside it.
        PrivateFiles.EnsureDirectory(Paths.BinDir());
        foreach (var file in Directory.GetFiles(Path.GetDirectoryName(scope.CliPath)!))
            if (file != scope.CliPath) File.Copy(file, Path.Combine(Paths.BinDir(), Path.GetFileName(file)));
        Environment.SetEnvironmentVariable("DTSSH_FAKE_HOLD", "--version");
        var limit = DevtunnelCli.FirstRunLimit;
        DevtunnelCli.FirstRunLimit = TimeSpan.FromSeconds(5);
        var install = DevtunnelCli.DownloadAsync(download: cli.Copy, expectedSha256: cli.Sha256);
        try
        {
            await HostStartupTests.AppearsAsync(scope.LogPath + ".held");
            Assert.Equal(DevtunnelCli.ManagedPath(), await install.WaitAsync(TimeSpan.FromSeconds(20)));
        }
        finally
        {
            DevtunnelCli.FirstRunLimit = limit;
            File.WriteAllText(scope.LogPath + ".go", ""); // ends the CLI if the limit didn't
            await Task.WhenAny(install);
        }
    }

    private sealed class FakeDownload
    {
        private readonly byte[] _bytes;
        public string Sha256 { get; }
        public int Calls;

        public FakeDownload(TestScope scope)
        {
            _bytes = File.ReadAllBytes(scope.CliPath);
            if (OperatingSystem.IsMacOS())
            {
                using var stream = new MemoryStream();
                using (var zip = new System.IO.Compression.ZipArchive(stream, System.IO.Compression.ZipArchiveMode.Create))
                using (var entry = zip.CreateEntry("devtunnel").Open())
                    entry.Write(_bytes);
                _bytes = stream.ToArray();
            }
            Sha256 = Convert.ToHexString(SHA256.HashData(_bytes));
        }

        public Task Copy(string url, Stream stream, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            return stream.WriteAsync(_bytes, ct).AsTask();
        }
    }

    [Fact]
    public void PrivateInstallThroughALinkChecksTheTarget()
    {
        using var scope = new TestScope();
        var link = Path.Combine(scope.Root, "bin", Path.GetFileName(DevtunnelCli.ManagedPath()));
        Paths.EnsureDir(Path.GetDirectoryName(link)!);
        try { File.CreateSymbolicLink(link, scope.CliPath); }
        catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows()) { return; }
        Assert.Equal(scope.CliPath, DevtunnelCli.TrustedBinary(link));
        if (OperatingSystem.IsWindows()) return;
        File.SetUnixFileMode(scope.CliPath, File.GetUnixFileMode(scope.CliPath) | UnixFileMode.OtherWrite);
        Assert.Null(DevtunnelCli.TrustedBinary(link));
    }

    [Fact]
    public void SharedPathCannotProvideTheOnlyCli()
    {
        using var scope = new TestScope();
        using var cli = scope.InProcess("shared-path");
        var shared = scope.Home("shared");
        PrivateFiles.EnsureDirectory(shared);
        var file = Path.Combine(shared, Path.GetFileName(DevtunnelCli.ManagedPath()));
        foreach (var source in Directory.GetFiles(Path.GetDirectoryName(scope.CliPath)!))
            File.Copy(source, Path.Combine(shared, Path.GetFileName(source)));
        File.Move(Path.Combine(shared, Path.GetFileName(scope.CliPath)), file);
        Assert.Equal(file, DevtunnelCli.TrustedBinary(file));
        if (OperatingSystem.IsWindows())
        {
            var dir = new DirectoryInfo(shared);
            var acl = dir.GetAccessControl();
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                FileSystemRights.Write, AccessControlType.Allow));
            dir.SetAccessControl(acl);
        }
        else File.SetUnixFileMode(shared, File.GetUnixFileMode(shared) | UnixFileMode.OtherWrite | UnixFileMode.StickyBit);
        var path = Environment.GetEnvironmentVariable("PATH");
        var binary = Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL");
        try
        {
            Environment.SetEnvironmentVariable("PATH", shared);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", null);
            Assert.Null(DevtunnelCli.Resolve(includeDefaults: false));
            Assert.Empty(scope.Calls());
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", path);
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", binary);
        }
    }

    [Fact]
    public async Task DownloadStagesPrivatelyAndDoesNotClobberAnExistingCopyOnFailure()
    {
        using var scope = new TestScope();
        var managed = DevtunnelCli.ManagedPath();
        var dir = Paths.BinDir();
        await Assert.ThrowsAsync<DtsshException>(() => DevtunnelCli.DownloadAsync(download: (_, stream, _) =>
        {
            var temp = Assert.Single(Directory.GetFiles(dir, "devtunnel-dl-*"));
            Assert.Throws<IOException>(() => Paths.CreatePrivateFile(temp));
            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(temp));
                Assert.False(File.GetUnixFileMode(Paths.CacheRoot()).HasFlag(UnixFileMode.GroupWrite));
            }
            throw new IOException("offline");
        }));
        Assert.Equal(["devtunnel.lock"], Directory.GetFiles(dir).Select(Path.GetFileName));
        foreach (var ext in new[] { ".dll", ".deps.json", ".runtimeconfig.json" })
        {
            var source = Path.ChangeExtension(scope.CliPath, ext);
            File.Copy(source, Path.Combine(dir, Path.GetFileName(source)));
        }
        var cli = new FakeDownload(scope);
        await DevtunnelCli.DownloadAsync(download: cli.Copy, expectedSha256: cli.Sha256);
        Assert.Equal(managed, DevtunnelCli.TrustedBinary(managed));
        await Assert.ThrowsAsync<DtsshException>(() =>
            DevtunnelCli.DownloadAsync(download: (_, _, _) => throw new IOException("offline")));
        Assert.Equal(File.ReadAllBytes(scope.CliPath), File.ReadAllBytes(managed));
        Assert.Empty(Directory.GetFiles(dir, "devtunnel-dl-*"));
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("empty")]
    [InlineData("mismatch")]
    [InlineData("interrupted")]
    [InlineData("timeout")]
    public async Task FailedDownloadNeverReplacesManagedCli(string failure)
    {
        using var scope = new TestScope();
        var managed = DevtunnelCli.ManagedPath();
        PrivateFiles.WriteAllText(managed, "original");
        var error = await Assert.ThrowsAsync<DtsshException>(() => DevtunnelCli.DownloadAsync(download: (url, stream, _) =>
        {
            Assert.StartsWith("https://tunnelsassetsprod.blob.core.windows.net/cli/", url);
            if (failure == "missing") throw new HttpRequestException("404");
            if (failure != "empty") stream.Write("incomplete"u8);
            if (failure == "interrupted") throw new IOException("connection closed");
            if (failure == "timeout") throw new TaskCanceledException("timeout");
            return Task.CompletedTask;
        }));
        if (failure is "empty" or "mismatch") Assert.Contains("SHA-256 mismatch", error.Message);
        Assert.Contains("install it from https://aka.ms/devtunnels or set DTSSH_DEVTUNNEL", error.Message);
        Assert.Equal("original", File.ReadAllText(managed));
        Assert.Empty(Directory.GetFiles(Paths.BinDir(), "devtunnel-dl-*"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RefusesWritableExecutableOrDirectoryEvenAfterSuccessfulLookup(bool directory)
    {
        using var scope = new TestScope();
        var path = DevtunnelCli.ManagedPath();
        PrivateFiles.WriteAllText(path, "fixture");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, File.GetUnixFileMode(path) | UnixFileMode.UserExecute);
        var previous = Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL");
        try
        {
            Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", path);
            Assert.Equal(path, DevtunnelCli.Binary());
            var target = directory ? Paths.BinDir() : path;
            if (OperatingSystem.IsWindows())
            {
                var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                var rule = new FileSystemAccessRule(everyone, FileSystemRights.Write, AccessControlType.Allow);
                if (directory)
                {
                    var info = new DirectoryInfo(target);
                    var acl = info.GetAccessControl();
                    acl.AddAccessRule(rule);
                    info.SetAccessControl(acl);
                }
                else
                {
                    var info = new FileInfo(target);
                    var acl = info.GetAccessControl();
                    acl.AddAccessRule(rule);
                    info.SetAccessControl(acl);
                }
            }
            else File.SetUnixFileMode(target, File.GetUnixFileMode(target) | UnixFileMode.OtherWrite);
            Assert.Null(DevtunnelCli.TrustedBinary(path));
            await Assert.ThrowsAsync<DtsshException>(() => DevtunnelCli.EnsureBinaryAsync());
        }
        finally { Environment.SetEnvironmentVariable("DTSSH_DEVTUNNEL", previous); }
    }

    [Fact]
    public void AtomicWritesPreserveContentsAndEnforceOwnerOnlyAccess()
    {
        using var scope = new TestScope();
        var path = Path.Combine(scope.Home("state"), "approval-data");
        PrivateFiles.WriteAllText(path, "before");
        PrivateFiles.WriteAllText(path, "after");
        PrivateFiles.Restrict(path);
        Assert.Equal("after", PrivateFiles.ReadAllText(path));
        Assert.Single(Directory.GetFiles(Path.GetDirectoryName(path)!));
        if (OperatingSystem.IsWindows())
        {
            using var identity = WindowsIdentity.GetCurrent();
            var allowed = new[]
            {
                identity.User!,
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            };
            var security = new FileInfo(path).GetAccessControl();
            Assert.True(security.AreAccessRulesProtected);
            var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
            Assert.Equal(3, rules.Count);
            foreach (var rule in rules)
            {
                Assert.False(rule.IsInherited);
                Assert.Equal(AccessControlType.Allow, rule.AccessControlType);
                Assert.Contains(rule.IdentityReference, allowed);
                Assert.Equal(FileSystemRights.FullControl, rule.FileSystemRights);
            }
        }
        else
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
                File.GetUnixFileMode(Path.GetDirectoryName(path)!));
        }
    }
}
