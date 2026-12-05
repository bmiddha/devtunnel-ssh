using System.Security.AccessControl;
using System.Security.Principal;
using Dtssh.Infra;

namespace Dtssh.Tests;

public sealed class PrivateFileTests
{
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
