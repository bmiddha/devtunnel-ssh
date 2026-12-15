using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dtssh.Infra;
using Dtssh.Json;
using Dtssh.Ssh;

namespace Dtssh.Auth;

// Thin bridge over the Microsoft `devtunnel` CLI. dtssh keeps using the CLI for
// interactive login and short-lived tunnel management/token issuance, while the
// long-lived host/client connections run in-process on the DevTunnels SDK.
internal static class DevtunnelCli
{
    public static string Binary() => Resolve() ?? throw new DtsshException(
        "trusted devtunnel CLI not found; run `dtssh login` (auto-downloads it), " +
        "install from https://aka.ms/devtunnels/download, or set DTSSH_DEVTUNNEL");

    internal static string? Resolve(bool includeDefaults = true)
    {
        var env = Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL");
        if (!string.IsNullOrEmpty(env))
            return TrustedBinary(env) ?? throw new DtsshException(
                "DTSSH_DEVTUNNEL must be an absolute path to a trusted executable in a private directory");

        return Candidates(includeDefaults).Select(TrustedBinary).FirstOrDefault(path => path is not null);
    }

    internal static string? TrustedBinary(string path)
    {
        if (!Path.IsPathFullyQualified(path) || !File.Exists(path)) return null;
        try
        {
            var file = new FileInfo(path);
            for (var depth = 0; file.Attributes.HasFlag(FileAttributes.ReparsePoint); depth++)
            {
                if (depth >= 32 || file.DirectoryName is not { } parent || !Paths.IsPrivateDir(parent) ||
                    !Paths.TrustedLink(file.FullName) || file.ResolveLinkTarget(false) is not FileInfo target)
                    return null;
                file = target;
            }
            if (!file.Exists || file.DirectoryName is not { } dir) return null;
            if (!Paths.IsPrivateDir(dir)) return null;
            if (OperatingSystem.IsWindows())
                return file.Extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) &&
                    Paths.OwnerOnlyWrites(file.GetAccessControl()) ? file.FullName : null;
            const UnixFileMode execute = UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute;
            if ((file.UnixFileMode & execute) == 0 || !Paths.UnixOwnerOnlyWrites(file.FullName)) return null;
            return file.FullName;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static string ManagedPath()
    {
        var name = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "devtunnel.exe" : "devtunnel";
        return Path.Combine(Paths.BinDir(), name);
    }

    // Pin the downloaded bytes (the entire archive on macOS), not the mutable latest links.
    private const string CliVersion = "1.0.2214+1f0bfebb14";
    private static readonly Dictionary<string, (string Asset, string Sha256)> Downloads = new()
    {
        ["windows/x64"] = ("devtunnel.exe", "BBE17882BED44487A9404D04FA12AE46DDAEBE5F51B634D6B57B8BE98CC2842A"),
        ["osx/arm64"] = ("osx-arm64-devtunnel-zip", "1BE7018494BD448C6DCB43CB51B26E9024A26551D4FC1C9A4E1900B82F9759CC"),
        ["osx/x64"] = ("osx-x64-devtunnel-zip", "958F7969A056A41A396479597F686042047C824BC6D5F3923F9130604463BD5D"),
        ["linux/x64"] = ("linux-x64-devtunnel", "CD6E57213281B8FA41962E827E0068E0292601A3BF622250A774FC5956904B0A"),
        ["linux/arm64"] = ("linux-arm64-devtunnel", "DEE0AC5E3867906D0E995F1F316B565F7052AD251983ED27F5D31A08A5270F5E"),
    };

    private static string PlatformKey()
    {
        var os = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "windows"
            : RuntimeInformation.IsOSPlatform(OSPlatform.OSX) ? "osx"
            : "linux";
        var arch = RuntimeInformation.OSArchitecture switch
        {
            Architecture.X64 => "x64",
            Architecture.Arm64 => "arm64",
            _ => RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(),
        };
        return os + "/" + arch;
    }

    // Resolves the devtunnel CLI, auto-downloading the official build into dtssh's
    // managed bin dir if it is not already available. Progress is written to
    // stderr. Used by login/host/discover/service so first-time setup needs no
    // manual CLI install.
    public static Task<string> EnsureBinaryAsync(CancellationToken ct = default) => EnsureBinaryAsync(ct, null);

    internal static async Task<string> EnsureBinaryAsync(CancellationToken ct,
        Func<string, Stream, CancellationToken, Task>? download, string? expectedSha256 = null)
    {
        if (Resolve() is { } found) return found;
        // dtssh 0.3.0 under umask 002 left its directories group-writable. Make them private,
        // deleting the managed copy first: one others could have replaced must never become trusted.
        if (Paths.CanRepairManagedBin) Paths.RepairManagedBin();
        return await DownloadAsync(ct, download, replace: false, expectedSha256).ConfigureAwait(false);
    }

    // Fetches the official devtunnel CLI for the current platform into dtssh's managed bin
    // dir and returns its path. Without replace, a trusted copy installed meanwhile is kept.
    internal static async Task<string> DownloadAsync(CancellationToken ct = default,
        Func<string, Stream, CancellationToken, Task>? download = null, bool replace = true, string? expectedSha256 = null)
    {
        var key = PlatformKey();
        // Microsoft ships only the x64 CLI for Windows; ARM64 runs it under emulation.
        if (!Downloads.TryGetValue(key == "windows/arm64" ? "windows/x64" : key, out var build))
            throw new DtsshException(
                $"no devtunnel CLI download available for {key}; install manually from " +
                "https://aka.ms/devtunnels/download or set DTSSH_DEVTUNNEL");

        var url = $"https://tunnelsassetsprod.blob.core.windows.net/cli/{CliVersion}/{build.Asset}";
        var dir = Paths.BinDir();
        if (!Path.IsPathFullyQualified(dir) || !Paths.CanMakePrivateDir(dir)) throw UnsafeBinDir();
        Paths.EnsureDir(dir);
        if (!Paths.IsPrivateDir(dir)) throw UnsafeBinDir();
        var dest = ManagedPath();
        var lockPath = Path.Combine(dir, "devtunnel.lock");
        // Others could plant the lock while bin was group-writable. bin is private now, so
        // nothing can replace the entry between this check and the open.
        if (!OperatingSystem.IsWindows()) RemovePlantedLock(lockPath);

        // One download at a time: Windows can't replace a devtunnel.exe another process runs.
        await using var gate = await LockAsync(lockPath, ct).ConfigureAwait(false);
        if (!replace && TrustedBinary(dest) is { } ready) return ready;
        Console.Error.WriteLine($"dtssh: no trusted devtunnel CLI found — downloading official build for {key}...");
        Log.Debugf("download: fetching devtunnel CLI from {0} -> {1}", url, dest);

        var tmp = Path.Combine(dir, "devtunnel-dl-" + Guid.NewGuid().ToString("N"));
        var staged = tmp + ".bin";
        try
        {
            await using (var file = Paths.CreatePrivateFile(tmp))
                await (download ?? FetchAsync)(url, file, ct).ConfigureAwait(false);

            await using (var input = File.OpenRead(tmp))
            {
                var actual = Convert.ToHexString(await SHA256.HashDataAsync(input, ct).ConfigureAwait(false));
                var expected = download is not null && expectedSha256 is not null ? expectedSha256 : build.Sha256;
                if (actual != expected)
                    throw new InvalidDataException($"SHA-256 mismatch for {build.Asset} (expected {expected}, got {actual})");
            }

            // macOS ships the CLI inside a zip; everything else is a raw executable.
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                ExtractZipBinary(tmp, staged);
            else
                File.Move(tmp, staged);

            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(staged, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            File.Move(staged, dest, overwrite: true);
            if (TrustedBinary(dest) is null) throw UnsafeBinDir();

            // Freshly downloaded devtunnel prints a one-time first-run notice to
            // stdout, which would corrupt the first `-j` parse. Warm it up once
            // (discarding output) so real commands see clean JSON.
            try { await Proc.RunAsync(dest, new[] { "--version" }, ct).ConfigureAwait(false); } catch { }
        }
        catch (Exception e) when (e is HttpRequestException or IOException or InvalidDataException ||
                                  e is OperationCanceledException && !ct.IsCancellationRequested)
        {
            throw new DtsshException($"could not install devtunnel {CliVersion}: {e.Message}; " +
                "install devtunnel manually from https://aka.ms/devtunnels/download or set DTSSH_DEVTUNNEL to a trusted executable");
        }
        finally
        {
            foreach (var path in new[] { tmp, staged })
            {
                try { File.Delete(path); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                { Console.Error.WriteLine($"dtssh: could not remove temporary download: {e.Message}"); }
            }
        }

        Console.Error.WriteLine($"dtssh: devtunnel CLI installed at {dest}");
        return dest;

        DtsshException UnsafeBinDir()
        {
            if (OperatingSystem.IsWindows())
                return new($"cannot install devtunnel in {dir}; check directory ownership and write permissions or set DTSSH_DEVTUNNEL to a trusted executable");
            const string alternatives = "set DTSSH_HOME to a private directory or DTSSH_DEVTUNNEL to a trusted executable";
            if (Paths.UnsafeAncestor(dir) is not { } bad)
                return new($"cannot install devtunnel in {dir}; {alternatives}");
            var owner = Paths.OwnerId(bad);
            if (owner != Paths.CurrentUserId())
                return new($"cannot install devtunnel in {dir}: other users can modify {bad} (owned by uid {owner?.ToString() ?? "unknown"}); {alternatives}");
            var bin = Path.GetFullPath(dir);
            var root = Path.GetDirectoryName(bin)!;
            string fix;
            if (bad == root || bad == bin)
            {
                // Check bin at recovery time, after its parent is private. DTSSH_HOME may be
                // the user's home, so never remove a whole directory or follow a replaced bin.
                var sealRoot = bad == root ? "chmod go-w \"$d\" && " : "";
                fix = $"(d={ShellQuote(root)} && {sealRoot}if [ -L \"$d/bin\" ]; then rm -f \"$d/bin\"; " +
                    "elif [ -d \"$d/bin\" ]; then chmod go-w \"$d/bin\" && rm -f \"$d/bin/devtunnel\"; fi)";
            }
            else fix = "chmod go-w " + ShellQuote(bad);
            return new($"cannot install devtunnel in {dir}: other users can modify {bad}; run `{fix}` or set DTSSH_DEVTUNNEL to a trusted executable");
        }
    }

    private static string ShellQuote(string path) =>
        path.Length > 0 && path.All(c => char.IsAsciiLetterOrDigit(c) || "/._-+,:@%".Contains(c)) ? path : "'" + path.Replace("'", @"'\''") + "'";

    // Waits only while another process holds the lock; any other failure is reported at once.
    internal static async Task<FileStream> LockAsync(string path, CancellationToken ct)
    {
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        var waited = false;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            try
            {
                var stream = new FileStream(path, options);
                // The create mode is subject to umask; RemovePlantedLock keeps nothing but 0600.
                if (!OperatingSystem.IsWindows())
                {
                    try { File.SetUnixFileMode(stream.SafeFileHandle, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
                    catch { stream.Dispose(); throw; }
                }
                return stream;
            }
            catch (IOException e) when (Contended(e))
            {
                if (clock.Elapsed > TimeSpan.FromMinutes(10))
                    throw new DtsshException($"timed out waiting for another devtunnel download ({path})");
                if (!waited) Console.Error.WriteLine("dtssh: waiting for another devtunnel download to finish...");
                waited = true;
                await Task.Delay(250, ct).ConfigureAwait(false);
            }
        }
    }

    // Windows: sharing or lock violation. Unix: .NET reports flock's EWOULDBLOCK as the HResult.
    internal static bool Contended(IOException e) => e.GetType() == typeof(IOException) &&
        (OperatingSystem.IsWindows() ? (e.HResult & 0xFFFF) is 32 or 33 : e.HResult == (OperatingSystem.IsMacOS() ? 35 : 11));

    // Keeps only the private, single-link file LockAsync creates. Anything else could be another
    // user's file, a link, or a hard link to one of ours that someone else holds locked.
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static void RemovePlantedLock(string path)
    {
        if (Paths.LStat(path) is not { } st || (st.Mode & 0xF000) == 0x8000 && st.Uid == Paths.CurrentUserId() &&
            (st.Mode & 0x3F) == 0 && st.Links == 1)
            return;
        Log.Debugf("download: removing untrusted lock entry {0}", path);
        File.Delete(path); // unlink: never follows a link
    }

    private static async Task FetchAsync(string url, Stream file, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(10));
        using var http = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        await using var stream = await http.GetStreamAsync(url, timeout.Token).ConfigureAwait(false);
        await stream.CopyToAsync(file, timeout.Token).ConfigureAwait(false);
    }

    private static void ExtractZipBinary(string zipPath, string dest)
    {
        using var zip = ZipFile.OpenRead(zipPath);
        var entry = zip.Entries.FirstOrDefault(e =>
            Path.GetFileName(e.FullName) == "devtunnel" && !e.FullName.EndsWith('/'))
            ?? throw new InvalidDataException("devtunnel binary not found inside downloaded zip");
        using var src = entry.Open();
        using var outFile = Paths.CreatePrivateFile(dest);
        src.CopyTo(outFile);
    }

    private static IEnumerable<string> Candidates(bool includeDefaults)
    {
        var name = OperatingSystem.IsWindows() ? "devtunnel.exe" : "devtunnel";
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
            if (Path.IsPathFullyQualified(dir)) yield return Path.Combine(dir, name);
        yield return ManagedPath();
        if (!includeDefaults) yield break;
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "bin", name);
        if (!OperatingSystem.IsWindows()) yield return "/usr/local/bin/devtunnel";
    }

    // Runs `devtunnel user login` interactively, passing extra flags through.
    // Auto-downloads the CLI first if it's not already installed.
    public static async Task<int> LoginAsync(IReadOnlyList<string> extraArgs, CancellationToken ct = default)
    {
        var bin = await EnsureBinaryAsync(ct).ConfigureAwait(false);
        var args = new List<string> { "user", "login" };
        args.AddRange(extraArgs);
        return await Proc.RunInteractiveAsync(bin, args, ct).ConfigureAwait(false);
    }

    // Issues a tunnel access token with the given scope ("host" or "connect").
    public static async Task<string> IssueTokenAsync(string tunnelId, string scope, CancellationToken ct = default)
    {
        SshInput.TunnelId(tunnelId);
        var binary = await EnsureBinaryAsync(ct).ConfigureAwait(false);
        var r = await Proc.RunAsync(binary, new[] { "token", tunnelId, "--scopes", scope, "-j" }, ct)
            .ConfigureAwait(false);
        if (!r.Ok)
            throw new DtsshException($"issue {scope} token for {tunnelId}{Detail(r)}");

        try
        {
            if (ParseToken(r.Stdout) is { } token) return token;
        }
        catch (JsonException)
        {
            if (ParseSkippingText(r.Stdout, ParseToken) is { } token) return token;
        }

        var bare = r.StdoutTrim;
        if (bare.Length > 0 && !bare.Any(char.IsWhiteSpace)) return bare;
        throw new DtsshException($"could not parse {scope} token for {tunnelId}");
    }

    private static string? ParseToken(string json) =>
        JsonSerializer.Deserialize(json, AppJsonContext.Default.DevtunnelTokenResult)?.Token is { Length: > 0 } token
            ? token
            : null;

    // `devtunnel show <id> -j` -> tunnel, or null if it doesn't exist / not owned.
    public static async Task<CliTunnel?> ShowAsync(string tunnelId, CancellationToken ct = default)
    {
        SshInput.TunnelId(tunnelId);
        var r = await Proc.RunAsync(Binary(), new[] { "show", tunnelId, "-j" }, ct).ConfigureAwait(false);
        if (!r.Ok) return null;
        try { return ParseShow(r.Stdout); }
        catch (JsonException) { return ParseSkippingText(r.Stdout, ParseShow); }
    }

    private static CliTunnel? ParseShow(string json) =>
        JsonSerializer.Deserialize(json, AppJsonContext.Default.CliShowResult)?.Tunnel;

    public static async Task<bool> ExistsAsync(string tunnelId, CancellationToken ct = default)
        => tunnelId.Length > 0 && await ShowAsync(tunnelId, ct).ConfigureAwait(false) is not null;

    public static async Task<CliTunnel> ShowRequiredAsync(
        string tunnelId, CancellationToken ct = default, string? binary = null)
    {
        SshInput.TunnelId(tunnelId);
        var r = await Proc.RunAsync(binary ?? Binary(), new[] { "show", tunnelId, "-j" }, ct).ConfigureAwait(false);
        if (!r.Ok) throw new DtsshException($"devtunnel show failed for {tunnelId}{Detail(r)}; check your account and connection");
        var tunnel = ParseTunnel(r.Stdout) ?? ParseSkippingText(r.Stdout, ParseTunnel, redact: true)
            ?? throw new DtsshException($"could not parse tunnel details for {tunnelId}");
        SshInput.TunnelId(FullId(tunnel));
        return tunnel;
    }
    public static async Task DeleteAsync(string tunnelId, CancellationToken ct = default)
    {
        SshInput.TunnelId(tunnelId);
        var r = await Proc.RunAsync(Binary(), new[] { "delete", tunnelId, "-f" }, ct).ConfigureAwait(false);
        if (!r.Ok) throw new DtsshException($"devtunnel delete {tunnelId}{Detail(r)}");
    }

    // Lists tunnels carrying the given label, decoding the terse `-j` output.
    public static async Task<IReadOnlyList<CliTunnel>> ListByLabelAsync(string label, CancellationToken ct = default)
    {
        var listing = await ListWithStatusAsync(label, ct).ConfigureAwait(false);
        if (!listing.Complete)
            throw new DtsshException("incomplete devtunnel list reply; retry before relying on the results");
        return listing.Tunnels;
    }

    internal sealed record Listing(IReadOnlyList<CliTunnel> Tunnels, bool Complete)
    {
        public bool ConfirmsMissing(string id)
        {
            if (!Complete) return false;
            foreach (var tunnel in Tunnels)
            {
                var listed = FullId(tunnel);
                try { SshInput.TunnelId(listed); }
                catch (DtsshException) { return false; }
                // A bare name could refer to that name in any cluster.
                if (listed.Equals(id, StringComparison.OrdinalIgnoreCase) ||
                    listed.StartsWith(id + ".", StringComparison.OrdinalIgnoreCase) ||
                    id.StartsWith(listed + ".", StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            return true;
        }
    }

    internal static async Task<Listing> ListWithStatusAsync(string label, CancellationToken ct)
    {
        var r = await Proc.RunAsync(Binary(),
            new[] { "list", "--labels", label, "-j" }, ct).ConfigureAwait(false);
        if (!r.Ok)
            throw new DtsshException($"devtunnel list failed{Detail(r)} (are you logged in? run `dtssh login`)");
        var trimmed = r.StdoutTrim;
        if (trimmed.Length == 0) return new Listing([], false);
        // A normal first-run banner precedes a whole reply, not a recovered fragment.
        var start = trimmed.IndexOfAny(['{', '[']);
        if (start > 0 && trimmed.StartsWith("Welcome to dev tunnels!", StringComparison.Ordinal) &&
            trimmed[..start].TrimEnd().EndsWith("https://aka.ms/devtunnels/docs", StringComparison.Ordinal))
        {
            WarnSkipped(trimmed[..start].Split('\n'), redact: true);
            trimmed = trimmed[start..];
        }
        try { return ParseList(trimmed); }
        catch (JsonException)
        {
            var reply = ParseSkippingText(trimmed, ParseList, redact: true)
                ?? throw new DtsshException("parse devtunnel list output: invalid JSON");
            // A recovered fragment can confirm a match, never an absence.
            return reply with { Complete = false };
        }
    }

    private static Listing ParseList(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var complete = true;
        if (root.ValueKind == JsonValueKind.Object)
        {
            var fields = root.EnumerateObject().ToArray();
            if (fields.Length == 1 && root.TryGetProperty("warning", out var warning) &&
                warning.ValueKind == JsonValueKind.String && warning.ValueEquals("No tunnels found."))
                return new Listing([], true);
            if ((!root.TryGetProperty("tunnels", out var items) || items.ValueKind == JsonValueKind.Null) &&
                !root.TryGetProperty("value", out items))
                return new Listing([], false);
            complete = fields.Count(p => p.Name is "tunnels" or "value") == 1 &&
                fields.All(p => p.Name is "tunnels" or "value" || (p.Name == "nextLink" && p.Value.ValueKind == JsonValueKind.Null));
            root = items;
        }
        if (root.ValueKind == JsonValueKind.Null) return new Listing([], false);
        if (root.ValueKind != JsonValueKind.Array) throw new JsonException();
        var tunnels = new List<CliTunnel>();
        foreach (var item in root.EnumerateArray())
        {
            CliTunnel? tunnel;
            try { tunnel = item.Deserialize(AppJsonContext.Default.CliTunnel); }
            catch (JsonException) { complete = false; continue; }
            if (tunnel is null) { complete = false; continue; }
            if (string.IsNullOrWhiteSpace(tunnel.TunnelId)) complete = false;
            tunnels.Add(tunnel);
        }
        return new Listing(tunnels, complete);
    }

    // True only when the account's list succeeds without the tunnel. A failed list (not
    // signed in, offline) proves nothing, so it never counts as missing.
    public static async Task<bool> IsConfirmedMissingAsync(
        string tunnelId, string label, CancellationToken ct = default)
    {
        Listing listing;
        try { listing = await ListWithStatusAsync(label, ct).ConfigureAwait(false); }
        catch (DtsshException) { return false; }
        return listing.ConfirmsMissing(tunnelId);
    }

    // Creates a new tunnel with the given port, labels and description, returning
    // its full id (name.cluster). Tunnel creation needs a user token, so it goes
    // through the CLI; hosting then runs in-process on the SDK.
    public static async Task<string> CreateAsync(
        int port, string? expiration, IReadOnlyList<string> labels,
        string? description, CancellationToken ct = default)
    {
        SshInput.Port(port);
        var id = await CreateRecordAsync(labels, description, expiration, ct).ConfigureAwait(false);
        try
        {
            await PortCreateAsync(id, port, ct).ConfigureAwait(false);
            return id;
        }
        catch
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try { await DeleteAsync(id, cleanup.Token).ConfigureAwait(false); }
            catch (Exception e) when (e is DtsshException or OperationCanceledException or IOException or System.ComponentModel.Win32Exception)
            {
                Console.Error.WriteLine($"dtssh: could not delete the new tunnel; check `devtunnel delete {id}`");
            }
            throw;
        }
    }

    // A request record has no ports, listener or private authentication material.
    public static async Task<string> CreateRecordAsync(
        IReadOnlyList<string> labels, string? description, string? expiration = null,
        CancellationToken ct = default)
    {
        var args = new List<string> { "create", "-j" };
        if (!string.IsNullOrEmpty(expiration)) { args.Add("--expiration"); args.Add(expiration!); }
        foreach (var l in labels) if (!string.IsNullOrEmpty(l)) { args.Add("--labels"); args.Add(l); }
        if (!string.IsNullOrEmpty(description)) { args.Add("--description"); args.Add(description!); }

        var r = await Proc.RunAsync(Binary(), args, ct).ConfigureAwait(false);
        if (!r.Ok) throw new DtsshException($"devtunnel create{Detail(r)}");
        var t = ParseTunnel(r.Stdout) ?? ParseSkippingText(r.Stdout, ParseTunnel)
            ?? throw new DtsshException("could not parse created tunnel id");
        var id = FullId(t);
        SshInput.TunnelId(id);
        return id;
    }

    public static async Task UpdateDescriptionAsync(
        string tunnelId, string description, CancellationToken ct = default)
    {
        SshInput.TunnelId(tunnelId);
        var result = await Proc.RunAsync(Binary(),
            new[] { "update", tunnelId, "--description", description, "-j" }, ct).ConfigureAwait(false);
        if (!result.Ok) throw new DtsshException($"devtunnel update failed{Detail(result)}");
    }

    // Adds a TCP port to an existing tunnel.
    public static async Task PortCreateAsync(string tunnelId, int port, CancellationToken ct = default)
    {
        SshInput.TunnelId(tunnelId);
        SshInput.Port(port);
        var r = await Proc.RunAsync(Binary(),
            new[] { "port", "create", tunnelId, "-p", port.ToString(), "--protocol", "auto" }, ct)
            .ConfigureAwait(false);
        if (!r.Ok) throw new DtsshException($"devtunnel port create {tunnelId} :{port}{Detail(r)}");
    }

    // The full tunnel id, joining name + cluster when the CLI reports them apart.
    public static string FullId(CliTunnel t)
    {
        var id = t.TunnelId ?? "";
        if (!string.IsNullOrEmpty(t.ClusterId) && !id.Contains('.'))
            id += "." + t.ClusterId;
        return id;
    }

    private static CliTunnel? ParseTunnel(string json)
    {
        try
        {
            var show = JsonSerializer.Deserialize(json, AppJsonContext.Default.CliShowResult);
            if (show?.Tunnel is not null) return show.Tunnel;
        }
        catch (JsonException) { }
        try { return JsonSerializer.Deserialize(json, AppJsonContext.Default.CliTunnel); }
        catch (JsonException) { return null; }
    }

    // The devtunnel CLI prints its first-run banner ("Welcome to dev tunnels!", its version
    // and license links) on stdout before a -j reply whenever its settings file is missing or
    // from another CLI version; deleting the tunnel the CLI last used deletes that file. So
    // when a reply doesn't parse as a whole, read a single JSON value starting at each line
    // that opens an object or array, until one parses, and warn about the lines skipped
    // before and after it. The warning never quotes the JSON, which in a token reply is an
    // access token.
    private static T? ParseSkippingText<T>(string stdout, Func<string, T?> parse, bool redact = false) where T : class
    {
        var lines = stdout.Split('\n');
        for (var start = 0; start < lines.Length; start++)
        {
            var first = lines[start].TrimStart();
            if (!first.StartsWith('{') && !first.StartsWith('[')) continue;
            var text = Encoding.UTF8.GetBytes(string.Join('\n', lines[start..]));
            T? parsed;
            int end;
            try
            {
                // Reads only the value that opens here, whatever follows it.
                var reader = new Utf8JsonReader(text);
                reader.Read();
                reader.Skip();
                end = (int)reader.BytesConsumed;
                parsed = parse(Encoding.UTF8.GetString(text, 0, end));
            }
            catch (JsonException) { continue; }
            if (parsed is null) continue;

            var after = Encoding.UTF8.GetString(text, end, text.Length - end).Split('\n');
            WarnSkipped(lines[..start].Concat(after), redact);
            return parsed;
        }
        return null;
    }

    private static void WarnSkipped(IEnumerable<string> lines, bool redact)
    {
        var skipped = lines.Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
        if (skipped.Count > 0)
            Console.Error.WriteLine(
                $"dtssh: warning: skipped {skipped.Count} {(skipped.Count == 1 ? "line" : "lines")} " +
                "that devtunnel printed with its JSON reply" +
                (redact && skipped[0] != "Welcome to dev tunnels!" ? "" : $", starting \"{skipped[0]}\""));
    }

    // What the CLI said about a failed call, such as the service's rate limit, as ": <text>", or
    // "" when it said nothing. The text comes from the CLI and the service rather than from dtssh,
    // so it's kept to one line without control or format characters, and cut to 500 characters.
    // That limit is arbitrary: the CLI's errors run to about 50 characters, such as
    // "Tunnel not found: <id>", and 500 leaves room for longer ones while keeping a crash's
    // stack trace from flooding a host's log.
    internal static string Detail(ProcResult r)
    {
        const int max = 500;
        var text = new StringBuilder();
        foreach (var c in r.Stderr)
        {
            if (char.IsWhiteSpace(c) || char.GetUnicodeCategory(c) is UnicodeCategory.Control or UnicodeCategory.Format)
            {
                if (text.Length > 0 && text[^1] != ' ') text.Append(' ');
            }
            else text.Append(c);
        }
        var line = text.ToString().TrimEnd();
        if (line.Length > max) line = line[..(char.IsHighSurrogate(line[max - 1]) ? max - 1 : max)] + "...";
        return line.Length == 0 ? "" : ": " + line;
    }
}

// Domain error whose message is shown to the user (without a stack trace).
internal sealed class DtsshException : Exception
{
    public DtsshException(string message) : base(message) { }
}
