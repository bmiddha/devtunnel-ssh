using System.IO.Compression;
using System.Runtime.InteropServices;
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
    private static string? cached;

    // Resolves the devtunnel executable, honouring DTSSH_DEVTUNNEL.
    public static string Binary()
    {
        if (cached is not null) return cached;

        var env = Environment.GetEnvironmentVariable("DTSSH_DEVTUNNEL");
        if (!string.IsNullOrEmpty(env)) return cached = env;

        var onPath = Which("devtunnel");
        if (onPath is not null) return cached = onPath;

        foreach (var c in DefaultLocations())
            if (File.Exists(c)) return cached = c;

        throw new DtsshException(
            "devtunnel CLI not found; run `dtssh login` (auto-downloads it), " +
            "install from https://aka.ms/devtunnels/download, or set DTSSH_DEVTUNNEL");
    }

    public static string ManagedPath()
    {
        var name = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "devtunnel.exe" : "devtunnel";
        return Path.Combine(Paths.BinDir(), name);
    }

    // Official Microsoft Dev Tunnels CLI direct-download aka.ms links, keyed by
    // "os/arch". macOS variants are zip archives; the rest are raw executables.
    private static readonly Dictionary<string, string> DownloadUrls = new()
    {
        ["windows/x64"] = "https://aka.ms/TunnelsCliDownload/win-x64",
        // Microsoft does not publish a native Windows ARM64 CLI; use the x64
        // build through Windows' built-in x64 emulation.
        ["windows/arm64"] = "https://aka.ms/TunnelsCliDownload/win-x64",
        ["osx/arm64"] = "https://aka.ms/TunnelsCliDownload/osx-arm64-zip",
        ["osx/x64"] = "https://aka.ms/TunnelsCliDownload/osx-x64-zip",
        ["linux/x64"] = "https://aka.ms/TunnelsCliDownload/linux-x64",
        ["linux/arm64"] = "https://aka.ms/TunnelsCliDownload/linux-arm64",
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
    public static async Task<string> EnsureBinaryAsync(CancellationToken ct = default)
    {
        try { return Binary(); }
        catch (DtsshException) { return await DownloadAsync(ct).ConfigureAwait(false); }
    }

    // Fetches the official devtunnel CLI for the current platform into dtssh's
    // managed bin dir and returns its path, replacing any existing copy.
    public static async Task<string> DownloadAsync(CancellationToken ct = default)
    {
        var key = PlatformKey();
        if (!DownloadUrls.TryGetValue(key, out var url))
            throw new DtsshException(
                $"no devtunnel CLI download available for {key}; install manually from " +
                "https://aka.ms/devtunnels/download or set DTSSH_DEVTUNNEL");

        Paths.EnsureDir(Paths.BinDir());
        var dest = ManagedPath();
        Console.Error.WriteLine($"dtssh: devtunnel CLI not found — downloading official build for {key}...");
        Log.Debugf("download: fetching devtunnel CLI from {0} -> {1}", url, dest);

        var tmp = Path.Combine(Paths.BinDir(), "devtunnel-dl-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) })
            await using (var stream = await http.GetStreamAsync(url, ct).ConfigureAwait(false))
            await using (var file = File.Create(tmp))
                await stream.CopyToAsync(file, ct).ConfigureAwait(false);

            // macOS ships the CLI inside a zip; everything else is a raw executable.
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                ExtractZipBinary(tmp, dest);
            else
                File.Copy(tmp, dest, overwrite: true);

            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                try { File.SetUnixFileMode(dest, (UnixFileMode)0b111_101_101); } catch { }

            // Freshly downloaded devtunnel prints a one-time first-run notice to
            // stdout, which would corrupt the first `-j` parse. Warm it up once
            // (discarding output) so real commands see clean JSON.
            cached = dest;
            try { await Proc.RunAsync(dest, new[] { "--version" }, ct).ConfigureAwait(false); } catch { }
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        }

        cached = dest;
        Console.Error.WriteLine($"dtssh: devtunnel CLI installed at {dest}");
        return dest;
    }

    private static void ExtractZipBinary(string zipPath, string dest)
    {
        using var zip = ZipFile.OpenRead(zipPath);
        var entry = zip.Entries.FirstOrDefault(e =>
            Path.GetFileName(e.FullName) == "devtunnel" && !e.FullName.EndsWith('/'))
            ?? throw new DtsshException("devtunnel binary not found inside downloaded zip");
        using var src = entry.Open();
        using var outFile = File.Create(dest);
        src.CopyTo(outFile);
    }

    private static IEnumerable<string> DefaultLocations()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        yield return ManagedPath();
        yield return Path.Combine(home, "bin", "devtunnel");
        yield return "/usr/local/bin/devtunnel";
    }

    private static string? Which(string exe)
    {
        var path = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrEmpty(path)) return null;
        var isWin = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
        var names = isWin ? new[] { exe + ".exe", exe + ".cmd", exe } : new[] { exe };
        foreach (var dir in path.Split(Path.PathSeparator))
        {
            if (string.IsNullOrEmpty(dir)) continue;
            foreach (var n in names)
            {
                var full = Path.Combine(dir, n);
                if (File.Exists(full)) return full;
            }
        }
        return null;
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
        var r = await Proc.RunAsync(Binary(), new[] { "token", tunnelId, "--scopes", scope, "-j" }, ct)
            .ConfigureAwait(false);
        if (!r.Ok)
            throw new DtsshException($"issue {scope} token for {tunnelId}: {r.StderrTrim}");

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
        if (!r.Ok) throw new DtsshException($"devtunnel show failed for {tunnelId}; check your account and connection");
        var tunnel = ParseTunnel(r.Stdout) ?? ParseSkippingText(r.Stdout, ParseTunnel, redact: true)
            ?? throw new DtsshException($"could not parse tunnel details for {tunnelId}");
        SshInput.TunnelId(FullId(tunnel));
        return tunnel;
    }
    public static async Task DeleteAsync(string tunnelId, CancellationToken ct = default)
    {
        SshInput.TunnelId(tunnelId);
        var r = await Proc.RunAsync(Binary(), new[] { "delete", tunnelId }, ct).ConfigureAwait(false);
        if (!r.Ok) throw new DtsshException($"devtunnel delete {tunnelId}: {r.StderrTrim}");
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
            throw new DtsshException("devtunnel list failed (are you logged in? run `dtssh login`)");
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
        await PortCreateAsync(id, port, ct).ConfigureAwait(false);
        return id;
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
        if (!r.Ok) throw new DtsshException($"devtunnel create: {r.StderrTrim}");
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
        if (!result.Ok) throw new DtsshException($"devtunnel update failed: {result.StderrTrim}");
    }

    // Adds a TCP port to an existing tunnel.
    public static async Task PortCreateAsync(string tunnelId, int port, CancellationToken ct = default)
    {
        SshInput.TunnelId(tunnelId);
        SshInput.Port(port);
        var r = await Proc.RunAsync(Binary(),
            new[] { "port", "create", tunnelId, "-p", port.ToString(), "--protocol", "auto" }, ct)
            .ConfigureAwait(false);
        if (!r.Ok) throw new DtsshException($"devtunnel port create {tunnelId} :{port}: {r.StderrTrim}");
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
}

// Domain error whose message is shown to the user (without a stack trace).
internal sealed class DtsshException : Exception
{
    public DtsshException(string message) : base(message) { }
}
