using System.Text.Json;
using Dtssh.Auth;
using Dtssh.Discovery;
using Dtssh.Json;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Tests;

public sealed class MetadataTests
{
    private static PairingMeta Valid() => new()
    {
        V = 2, Alias = "dt-host", Port = 2222, User = @"DOMAIN\user",
        HostPub = TestScope.Key(1), CreatedBy = "test-host",
    };

    private static string Encode(PairingMeta meta) =>
        JsonSerializer.Serialize(meta, AppJsonContext.Default.PairingMeta);

    [Fact]
    public void PublicMetadataRoundTripsWithoutSeed()
    {
        var source = new Discover.Meta("dt-host", 2222, @"DOMAIN\user", TestScope.Key(1), "test-host");
        var json = source.Encode();
        Assert.DoesNotContain("\"k\"", json);
        Assert.DoesNotContain("seed", json, StringComparison.OrdinalIgnoreCase);
        Assert.True(Discover.Meta.TryDecode(json, out var result));
        Assert.Equal(source, result);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(-1)]
    public void RejectsOtherVersions(int version)
    {
        var meta = Valid();
        meta.V = version;
        Assert.False(Discover.Meta.TryDecode(Encode(meta), out _));
    }

    [Fact]
    public void RejectsSeedFieldEvenWithVersionTwo()
    {
        var json = Encode(Valid());
        Assert.False(Discover.Meta.TryDecode(json[..^1] + ",\"k\":\"synthetic-only\"}", out _));
        Assert.False(Discover.Meta.TryDecode(json[..^1] + ",\"k\":null}", out _));
    }

    [Theory]
    [InlineData("../outside")]
    [InlineData("a\\b")]
    [InlineData("*")]
    [InlineData("a,b")]
    [InlineData("a b")]
    [InlineData("a\nb")]
    [InlineData("a\rb")]
    [InlineData("a\tb")]
    [InlineData("CON")]
    [InlineData("lpt1.txt")]
    [InlineData("trailing.")]
    [InlineData("-option")]
    public void RejectsInvalidAliases(string alias)
    {
        var meta = Valid();
        meta.Alias = alias;
        Assert.False(Discover.Meta.TryDecode(Encode(meta), out _));
        Assert.Throws<DtsshException>(() => SshInput.Alias(alias));
    }

    [Theory]
    [InlineData("")]
    [InlineData("line1\nline2")]
    [InlineData("line1\rline2")]
    [InlineData("two users")]
    [InlineData("user\tvalue")]
    public void RejectsInvalidUsers(string user)
    {
        var meta = Valid();
        meta.User = user;
        Assert.False(Discover.Meta.TryDecode(Encode(meta), out _));
    }

    [Theory]
    [InlineData("user")]
    [InlineData("domain\\user")]
    [InlineData("user@example.test")]
    [InlineData("service$")]
    public void SupportsNormalUserForms(string user)
    {
        var meta = Valid();
        meta.User = user;
        Assert.True(Discover.Meta.TryDecode(Encode(meta), out _));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public void RejectsOutOfRangePorts(int port)
    {
        var meta = Valid();
        meta.Port = port;
        Assert.False(Discover.Meta.TryDecode(Encode(meta), out _));
    }

    [Fact]
    public void ValidatesWireKeyRatherThanBase64Alone()
    {
        Assert.Throws<DtsshException>(() => SshPublicKey.Parse("ssh-ed25519 " + Convert.ToBase64String(new byte[51])));
        Assert.Throws<DtsshException>(() => SshPublicKey.Parse(TestScope.Key(1) + "\nsecond line"));
        Assert.Throws<DtsshException>(() => SshPublicKey.Parse("options " + TestScope.Key(1)));
        Assert.Throws<DtsshException>(() => SshPublicKey.Parse("ssh-rsa AAAA"));
        var a = SshPublicKey.Parse(TestScope.Key(1));
        var b = SshPublicKey.Parse(TestScope.Key(2));
        Assert.Equal(50, a.Fingerprint.Length);
        Assert.NotEqual(a.Fingerprint, b.Fingerprint);
        a.RequireFingerprint(a.Fingerprint);
        Assert.Throws<DtsshException>(() => a.RequireFingerprint(b.Fingerprint));
        Assert.Throws<DtsshException>(() => a.RequireFingerprint(a.Fingerprint[..^1]));
    }

    [Fact]
    public void RequestCarriesOnlyValidatedPublicData()
    {
        var request = new EnrollmentRequest("client one", TestScope.Key(1));
        Assert.Equal(request, EnrollmentRequest.Decode(request.Encode()));
        var json = request.Encode();
        Assert.Throws<DtsshException>(() => EnrollmentRequest.Decode(json[..^1] + ",\"seed\":\"synthetic\"}"));
        Assert.Throws<DtsshException>(() => new EnrollmentRequest("first\nsecond", TestScope.Key(1)).Encode());
        Assert.Throws<DtsshException>(() => new EnrollmentRequest("first\u202Esecond", TestScope.Key(1)).Encode());
        Assert.Throws<DtsshException>(() => new EnrollmentRequest("client", "not a public key").Encode());
    }

    [Fact]
    public void OversizedMetadataIsRejected()
    {
        Assert.False(Discover.Meta.TryDecode(new string(' ', 401) + Encode(Valid()), out _));
        Assert.Throws<DtsshException>(() => EnrollmentRequest.Decode(new string('x', 401)));
    }
}
