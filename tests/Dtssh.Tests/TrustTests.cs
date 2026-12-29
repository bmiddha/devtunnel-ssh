using Dtssh.Auth;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Tests;

public sealed class TrustTests
{
    [Fact]
    public void StartupDoesNotImportLegacyKeysOrOverwriteApprovals()
    {
        using var scope = new TestScope();
        Directory.CreateDirectory(Paths.HostDir());
        File.WriteAllText(Path.Combine(Paths.HostDir(), "authorized_keys"), TestScope.Key(9) + "\n");
        HostAuthorizations.Ensure();
        Assert.Empty(HostAuthorizations.List());
        var key = SshPublicKey.Parse(TestScope.Key(1));
        Assert.True(HostAuthorizations.Approve(key.Line, key.Fingerprint, "client one"));
        var before = File.ReadAllBytes(HostAuthorizations.FilePath);
        HostAuthorizations.Ensure();
        Assert.Equal(before, File.ReadAllBytes(HostAuthorizations.FilePath));
        Assert.Single(HostAuthorizations.List());
    }

    [Fact]
    public void DedicatedConfigurationUsesThePersistentAllowlistAndLoopback()
    {
        using var scope = new TestScope();
        var config = new Sshd
        {
            Port = 2222,
            HostKey = Path.Combine(Paths.HostDir(), "ssh_host_ed25519_key"),
            AuthKeys = HostAuthorizations.FilePath,
            PidFile = Path.Combine(Paths.HostDir(), "sshd.pid"),
        }.RenderConfig();
        Assert.Contains($"AuthorizedKeysFile \"{HostAuthorizations.FilePath.Replace('\\', '/')}\"\n", config);
        Assert.Contains("ListenAddress 127.0.0.1\nListenAddress ::1\n", config);
        Assert.Contains("PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n", config);
        Assert.Contains("\nPerSourcePenaltyExemptList 127.0.0.1,::1\n", config);
        Assert.Contains($"\nPermitRootLogin no\nAllowUsers {HostAccount.Name().Replace('@', '?')}\n", config);
        Assert.DoesNotContain("authorized_keys", config);
    }

    [Theory]
    [InlineData("redmond\\erin", "redmond\\erin")]
    [InlineData("erin@corp.example", "erin?corp.example")]
    public void AllowUsersDoesNotTreatTheDomainAsAHostPattern(string account, string pattern)
    {
        var dir = Path.GetTempPath();
        var config = new Sshd
        {
            Port = 2222, HostKey = Path.Combine(dir, "k"), AuthKeys = Path.Combine(dir, "a"),
            PidFile = Path.Combine(dir, "p"), Account = account,
        };
        var text = config.RenderConfig();
        Assert.Contains($"\nAllowUsers {pattern}\n", text);
        Assert.DoesNotContain("\nMatch User ", text);
    }

    [Theory]
    [InlineData("ERIN", "REDMOND", "BOX", true, "redmond\\erin")]
    [InlineData("\u00c5sa", "BOX", "BOX", true, "\u00c5sa")]
    [InlineData("Erin", "BOX", "box", true, "erin")]
    [InlineData("Erin", "ERIN", "ERIN", true, "erin")]
    [InlineData("Erin", "", "BOX", false, "Erin")]
    public void HostAccountIsNamedAsSshdNamesIt(string user, string domain, string machine, bool windows, string name)
    {
        Assert.Equal(name, HostAccount.Name(user, domain, machine, windows));
        if (windows) Assert.True(HostAccount.MatchesWindowsName(name, user, domain, null));
        Assert.Throws<DtsshException>(() => HostAccount.Name("erin smith", domain, machine, windows));
    }

    [Theory]
    [InlineData("eRIN", "ERIN", null, true)]
    [InlineData("erin\\ERIN", "ERIN", null, true)]
    [InlineData("ERIN", "REDMOND", "corp.example", true)]
    [InlineData("REDMOND\\erin", "REDMOND", null, true)]
    [InlineData("erin@CORP.example", "REDMOND", "corp.example", true)]
    [InlineData("erin@other.example", "REDMOND", "corp.example", false)]
    [InlineData("erin@", "REDMOND", null, false)]
    [InlineData("other\\erin", "REDMOND", null, false)]
    public void WindowsAccountNamesRecognizedWithoutLookup(string login, string domain, string? dnsDomain, bool known)
    {
        Assert.Equal(known, HostAccount.MatchesWindowsName(login, "Erin", domain, dnsDomain));
    }

    [Theory]
    [InlineData("new", true)]
    [InlineData("old", false)]
    public async Task LoopbackIsExemptFromPenaltiesWhereSshdSupportsIt(string sshd, bool exempt)
    {
        using var scope = new TestScope();
        var old = Environment.GetEnvironmentVariable("DTSSH_FAKE_SSHD");
        try
        {
            Environment.SetEnvironmentVariable("DTSSH_FAKE_SSHD", sshd);
            var config = new Sshd
            {
                Port = 2222,
                HostKey = Path.Combine(Paths.HostDir(), "ssh_host_ed25519_key"),
                AuthKeys = HostAuthorizations.FilePath,
                PidFile = Path.Combine(Paths.HostDir(), "sshd.pid"),
                ConfigOut = Path.Combine(Paths.HostDir(), "sshd_config"),
                BinaryPath = TestScope.FakeCli(),
            };
            PrivateFiles.WriteAllText(config.ConfigOut, config.RenderConfig());
            await config.ValidateAsync();
            Assert.Equal(exempt, config.ExemptLoopbackFromPenalties);
            var written = File.ReadAllText(config.ConfigOut);
            Assert.Equal(exempt, written.Contains("PerSourcePenaltyExemptList"));
            Assert.Contains("LoginGraceTime 30\n", written);

            // Any other error still fails, and isn't retried without the exemption.
            Environment.SetEnvironmentVariable("DTSSH_FAKE_SSHD", "broken");
            var broken = new Sshd { Port = 2222, ConfigOut = config.ConfigOut, BinaryPath = TestScope.FakeCli() };
            var error = await Assert.ThrowsAsync<DtsshException>(() => broken.ValidateAsync());
            Assert.Contains("Bad configuration option: Nonsense", error.Message);
            Assert.True(broken.ExemptLoopbackFromPenalties);
        }
        finally
        {
            Environment.SetEnvironmentVariable("DTSSH_FAKE_SSHD", old);
        }
    }

    [Fact]
    public void ApprovalRequiresExactFingerprintAndRevocationIsPerKey()
    {
        using var scope = new TestScope();
        var a = SshPublicKey.Parse(TestScope.Key(1));
        var b = SshPublicKey.Parse(TestScope.Key(2));
        Assert.Throws<DtsshException>(() => HostAuthorizations.Approve(a.Line, b.Fingerprint, "client"));
        Assert.False(File.Exists(HostAuthorizations.FilePath));
        Assert.True(HostAuthorizations.Approve(a.Line, a.Fingerprint, "client a"));
        Assert.True(HostAuthorizations.Approve(b.Line, b.Fingerprint, "client b"));
        Assert.False(HostAuthorizations.Approve(a.Line, a.Fingerprint, "client a"));
        Assert.True(HostAuthorizations.Revoke(a.Fingerprint));
        HostAuthorizations.Ensure();
        Assert.Equal(b.Fingerprint, Assert.Single(HostAuthorizations.List()).Fingerprint);
        Assert.False(HostAuthorizations.Revoke(a.Fingerprint));
    }

    [Fact]
    public void ConcurrentApprovalCannotReplaceTheAllowlist()
    {
        using var scope = new TestScope();
        var key = SshPublicKey.Parse(TestScope.Key(1));
        HostAuthorizations.Approve(key.Line, key.Fingerprint, "client one");
        var before = File.ReadAllBytes(HostAuthorizations.FilePath);
        using var gate = PrivateFiles.Lock(Path.Combine(Paths.HostDir(), "approved_keys.lock"));
        Assert.Throws<IOException>(() => HostAuthorizations.Revoke(key.Fingerprint));
        Assert.Equal(before, File.ReadAllBytes(HostAuthorizations.FilePath));
    }

    [Fact]
    public void InvalidRenderingDoesNotWriteConfigOrPins()
    {
        using var scope = new TestScope();
        var entry = scope.Entry();
        foreach (var invalid in new[]
        {
            entry with { Alias = "../outside" },
            entry with { User = "first\nsecond" },
            entry with { Port = 65536 },
            entry with { HostPublicKey = "" },
            entry with { TunnelId = "invalid tunnel" },
            entry with { IdentityFile = "relative.key" },
            entry with { DtsshBin = Path.Combine(scope.Root, "bad%name") },
        })
            Assert.Throws<DtsshException>(() => invalid.Install());
        Assert.False(File.Exists(Paths.SshConfigPath()));
        Assert.False(File.Exists(SshConfigFile.KnownHostsPath()));
    }

    [Fact]
    public void AnUpdateExpectingAPinLeavesAPinThatChangedMeanwhile()
    {
        using var scope = new TestScope();
        scope.Entry().Install();
        // What discover compared, then a `pair --replace` that ran before discover wrote.
        var expected = SshConfigFile.PinnedKey("dt-test").key;
        scope.Entry(hostKey: TestScope.Key(2)).Install(replace: true);
        var config = File.ReadAllText(Paths.SshConfigPath());
        var pins = File.ReadAllText(SshConfigFile.KnownHostsPath());

        var moved = scope.Entry() with { TunnelId = "moved-tunnel.usw2" };
        // discover may have changed other aliases in the same run, so the error speaks only for this one.
        var error = Assert.Throws<DtsshException>(() => moved.Install(replace: true, expectedPin: expected));
        Assert.Contains("this alias's pinned host key changed while dtssh was updating it, so dtssh left it alone", error.Message);
        Assert.Equal(config, File.ReadAllText(Paths.SshConfigPath()));
        Assert.Equal(pins, File.ReadAllText(SshConfigFile.KnownHostsPath()));
        Assert.Equal(TestScope.Key(2), SshConfigFile.PinnedKey("dt-test").key);

        // With the pin it expects, the same update goes through.
        (scope.Entry(hostKey: TestScope.Key(2)) with { TunnelId = "moved-tunnel.usw2" })
            .Install(replace: true, expectedPin: TestScope.Key(2));
        Assert.Equal("moved-tunnel.usw2", Assert.Single(SshConfigFile.List()).TunnelId);
    }

    [Fact]
    public void AutomaticUpdateCannotDropAClusterAddedAfterDiscovery()
    {
        using var scope = new TestScope();
        var bare = scope.Entry() with { TunnelId = "sample-tunnel" };
        bare.Install();
        var expected = SshConfigFile.PinnedKey(bare.Alias).key;
        scope.Entry().Install(replace: true);
        var config = File.ReadAllBytes(Paths.SshConfigPath());
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());

        Assert.Throws<DtsshException>(() => bare.Install(replace: true, expectedPin: expected));
        Assert.Equal(config, File.ReadAllBytes(Paths.SshConfigPath()));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
    }

    [Fact]
    public void AutomaticUpdateCannotUndoAMoveMadeMeanwhile()
    {
        using var scope = new TestScope();
        var entry = scope.Entry();
        entry.Install();
        var pin = SshConfigFile.PinnedKey(entry.Alias).key;
        (entry with { TunnelId = "moved.usw2" }).Install(replace: true, expectedPin: pin, expectedTunnel: entry.TunnelId);
        var config = File.ReadAllBytes(Paths.SshConfigPath());
        var pins = File.ReadAllBytes(SshConfigFile.KnownHostsPath());

        var error = Assert.Throws<DtsshException>(() =>
            (entry with { Port = 2200 }).Install(replace: true, expectedPin: pin, expectedTunnel: entry.TunnelId));
        Assert.Contains("this alias's pairing changed while dtssh was updating it, so dtssh left it alone", error.Message);
        Assert.Equal(config, File.ReadAllBytes(Paths.SshConfigPath()));
        Assert.Equal(pins, File.ReadAllBytes(SshConfigFile.KnownHostsPath()));
        Assert.Equal("moved.usw2", Assert.Single(SshConfigFile.List()).TunnelId);
    }

    [Fact]
    public void ReplacingTrustIsExplicitAndOrdinaryInstallIsIdempotent()
    {
        using var scope = new TestScope();
        var entry = scope.Entry();
        Directory.CreateDirectory(Path.GetDirectoryName(Paths.SshConfigPath())!);
        const string manual = "Host manual\n    User kept\n";
        File.WriteAllText(Paths.SshConfigPath(), manual);
        entry.Install();
        var config = File.ReadAllText(Paths.SshConfigPath());
        var pins = File.ReadAllText(SshConfigFile.KnownHostsPath());
        entry.Install();
        Assert.Equal(config, File.ReadAllText(Paths.SshConfigPath()));
        Assert.Equal(pins, File.ReadAllText(SshConfigFile.KnownHostsPath()));
        var parsed = Assert.Single(SshConfigFile.List());
        Assert.Equal(entry.User, parsed.User);
        Assert.True(SshConfigFile.SamePath(entry.IdentityFile, parsed.IdentityFile));
        Assert.Equal(2, parsed.PairingVersion);
        HostKey.RequirePairing(entry.TunnelId, entry.Port);

        var changed = entry with { HostPublicKey = TestScope.Key(2) };
        Assert.Throws<DtsshException>(() => changed.Install());
        Assert.Equal(config, File.ReadAllText(Paths.SshConfigPath()));
        Assert.Equal(pins, File.ReadAllText(SshConfigFile.KnownHostsPath()));
        changed.Install(replace: true);
        Assert.Equal(TestScope.Key(2), SshConfigFile.PinnedKey(entry.Alias).key);
        SshConfigFile.Remove(entry.Alias);
        Assert.Equal(manual, File.ReadAllText(Paths.SshConfigPath()));
    }

    [Fact]
    public void MalformedManagedBlockDoesNotDiscardUnrelatedConfiguration()
    {
        using var scope = new TestScope();
        Directory.CreateDirectory(Path.GetDirectoryName(Paths.SshConfigPath())!);
        const string original = "# >>> dtssh dt-test >>>\nHost dt-test\nHost manual\n    User kept\n";
        File.WriteAllText(Paths.SshConfigPath(), original);
        Assert.Throws<DtsshException>(() => scope.Entry().Install(replace: true));
        Assert.Equal(original, File.ReadAllText(Paths.SshConfigPath()));
        Assert.False(File.Exists(SshConfigFile.KnownHostsPath()));

        // Removing an alias whose block starts again before it ends leaves everything alone too.
        const string twice = "# >>> dtssh dt-test >>>\nHost dt-test\n" + original;
        File.WriteAllText(Paths.SshConfigPath(), twice);
        var error = Assert.Throws<DtsshException>(() => SshConfigFile.Remove("dt-test"));
        Assert.Contains("duplicate or malformed managed SSH block for this alias, so dtssh left it alone", error.Message);
        Assert.Equal(twice, File.ReadAllText(Paths.SshConfigPath()));
    }

    [Fact]
    public void LegacyPairingCannotUseTheNewProxy()
    {
        using var scope = new TestScope();
        var entry = scope.Entry();
        entry.Install();
        File.WriteAllText(Paths.SshConfigPath(),
            File.ReadAllText(Paths.SshConfigPath()).Replace("# dtssh pairing-version: 2\n", ""));
        Assert.Throws<DtsshException>(() => HostKey.RequirePairing(entry.TunnelId, entry.Port));
    }

    [Fact]
    public async Task OpenSshParsesPathsWithSpacesAndUsesVerifiedSettingsFirst()
    {
        using var scope = new TestScope();
        Directory.CreateDirectory(Path.GetDirectoryName(Paths.SshConfigPath())!);
        File.WriteAllText(Paths.SshConfigPath(), "Host *\n    User old-default\n    StrictHostKeyChecking no\n");
        var entry = scope.Entry();
        entry.Install();
        var result = await TestScope.Execute(Proc.Which("ssh") ?? throw new InvalidOperationException("ssh is required"),
            new[] { "-G", "-F", Paths.SshConfigPath(), entry.Alias });
        result.Succeeded();
        Assert.Contains("user domain\\user", result.Output.ToLowerInvariant());
        Assert.Contains("stricthostkeychecking true", result.Output.ToLowerInvariant());
        string Value(string keyword) => Assert.Single(result.Output.Split('\n'),
            l => l.StartsWith(keyword + " ", StringComparison.Ordinal)).TrimEnd('\r')[(keyword.Length + 1)..];
        Assert.Equal(Value("userknownhostsfile"), Value("globalknownhostsfile"));
        Assert.Contains("hostkeyalgorithms ssh-ed25519", result.Output);
        Assert.DoesNotContain("user old-default", result.Output);
        Assert.Contains("directory with spaces", result.Output);
    }

    [Fact]
    public void LinkedSshConfigIsReadButNotReplaced()
    {
        using var scope = new TestScope();
        var entry = scope.Entry();
        entry.Install();
        var config = Paths.SshConfigPath();
        var target = config + ".target";
        File.Move(config, target);
        if (!TryCreateLink(() => File.CreateSymbolicLink(config, target))) return;
        var contents = File.ReadAllText(target);
        var pins = File.ReadAllText(SshConfigFile.KnownHostsPath());

        HostKey.RequirePairing(entry.TunnelId, entry.Port);
        Assert.Single(SshConfigFile.List());
        foreach (var write in new Action[]
        {
            () => (entry with { Alias = "dt-other" }).Install(),
            () => SshConfigFile.Remove(entry.Alias),
        })
            Assert.Contains("DTSSH_SSH_CONFIG", Assert.Throws<DtsshException>(write).Message);

        Assert.True(PrivateFiles.IsLink(config));
        Assert.Equal(contents, File.ReadAllText(target));
        Assert.Equal(pins, File.ReadAllText(SshConfigFile.KnownHostsPath()));
    }

    [Fact]
    public void LinkedSshDirectoryIsNotWrittenThrough()
    {
        using var scope = new TestScope();
        var real = Path.Combine(scope.Root, "real-ssh");
        var link = Path.Combine(scope.Root, "linked-ssh");
        Directory.CreateDirectory(real);
        if (!TryCreateLink(() => Directory.CreateSymbolicLink(link, real))) return;
        Environment.SetEnvironmentVariable("DTSSH_SSH_CONFIG", Path.Combine(link, "config"));

        var error = Assert.Throws<DtsshException>(() => scope.Entry().Install());
        Assert.Contains("DTSSH_SSH_CONFIG", error.Message);
        Assert.Empty(Directory.EnumerateFileSystemEntries(real));
        Assert.False(File.Exists(SshConfigFile.KnownHostsPath()));
    }

    // Windows creates symlinks only with Developer Mode or elevation. xUnit 2 can't skip
    // at run time, so the link tests above pass without checking anything there.
    private static bool TryCreateLink(Action create)
    {
        try
        {
            create();
            return true;
        }
        catch (Exception e) when (OperatingSystem.IsWindows() && e is UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }

    // OpenSSH rejects an unknown keyword anywhere in ~/.ssh/config, so a keyword that older
    // clients lack breaks every ssh command there. Check release notes before adding one.
    private static readonly string[] PortableClientKeywords =
    {
        "Host", "User", "IdentityFile", "IdentitiesOnly", "ProxyCommand", "HostKeyAlias",
        "UserKnownHostsFile", "GlobalKnownHostsFile", "StrictHostKeyChecking",
        "HostKeyAlgorithms", "VerifyHostKeyDNS", "UpdateHostKeys", "CanonicalizeHostname",
        "ServerAliveInterval",
    };

    [Fact]
    public void ClientBlockSuitsOlderOpenSshClients()
    {
        using var scope = new TestScope();
        var lines = scope.Entry().Block().Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim()).Where(l => !l.StartsWith('#')).ToList();
        foreach (var line in lines)
            Assert.Contains(line.Split(' ', 2)[0], PortableClientKeywords);

        // Before OpenSSH 8.5, "none" here is a file name relative to the working directory.
        foreach (var keyword in new[] { "UserKnownHostsFile", "GlobalKnownHostsFile" })
        {
            var value = Assert.Single(lines, l => l.StartsWith(keyword + " ", StringComparison.Ordinal))
                [(keyword.Length + 1)..].Trim('"');
            Assert.True(Path.IsPathFullyQualified(value), $"{keyword} must be an absolute path: {value}");
        }
    }
}
