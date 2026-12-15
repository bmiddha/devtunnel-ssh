using System.Text.Json;
using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Json;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Discovery;

// Discovery is public information, not an enrollment or host-trust decision.
internal static class Discover
{
    public const string Label = "dtssh";

    // Compact, description-embedded pairing metadata (400-char description cap).
    public sealed record Meta(
        string Alias, int Port, string User, string HostPub, string CreatedBy)
    {
        public void Validate()
        {
            SshInput.Alias(Alias);
            SshInput.Port(Port);
            SshInput.User(User);
            _ = SshPublicKey.Parse(HostPub);
            if (CreatedBy.Length > 0) SshInput.Name(CreatedBy);
        }

        public string Encode()
        {
            Validate();
            var j = new PairingMeta
            {
                V = 2,
                Alias = Alias,
                Port = Port,
                User = User,
                HostPub = SshPublicKey.Parse(HostPub).Line,
                CreatedBy = string.IsNullOrEmpty(CreatedBy) ? null : CreatedBy,
            };
            var s = JsonSerializer.Serialize(j, AppJsonContext.Default.PairingMeta);
            if (s.Length > 400)
                throw new DtsshException(
                    $"discovery metadata is {s.Length} characters, exceeds the 400-character tunnel description limit");
            return s;
        }

        public static bool TryDecode(string? desc, out Meta meta)
        {
            meta = default!;
            if (desc is null || desc.Length > 400) return false;
            desc = desc.Trim();
            if (!desc.StartsWith('{')) return false;
            PairingMeta? m;
            try { m = JsonSerializer.Deserialize(desc, AppJsonContext.Default.PairingMeta); }
            catch (JsonException) { return false; }
            if (m is null || m.V != 2) return false;
            var candidate = new Meta(m.Alias ?? "", m.Port, m.User ?? "", m.HostPub ?? "", m.CreatedBy ?? "");
            try { candidate.Validate(); }
            catch (DtsshException) { return false; }
            meta = candidate with { HostPub = SshPublicKey.Parse(candidate.HostPub).Line };
            return true;
        }
    }

    // A skipped tunnel still supplies evidence about an existing route, never a pairing.
    public record ListedTunnel(string TunnelId, int? HostConnections);

    public sealed record Host(string TunnelId, Meta Meta, int? HostConnections) : ListedTunnel(TunnelId, HostConnections)
    {
        public bool Live => HostConnections > 0;

        // The unique token of the tunnel id (e.g. "clp92jc" from
        // "swift-book-clp92jc.usw2"), used to disambiguate shared aliases.
        public string ShortId()
        {
            var id = TunnelId;
            var dot = id.IndexOf('.');
            if (dot >= 0) id = id[..dot];
            var dash = id.LastIndexOf('-');
            return dash >= 0 ? id[(dash + 1)..] : id;
        }
    }

    // A discovered host with the final, collision-free alias to install.
    public sealed record Resolved(string Alias, Host Host, bool Ambiguous, bool Unconfirmed);

    // Enumerates dtssh-labelled tunnels and decodes their pairing metadata.
    public static async Task<(List<ListedTunnel> tunnels, int skipped, bool complete)> ListAsync(CancellationToken ct = default)
    {
        var listing = await DevtunnelCli.ListWithStatusAsync(Label, ct).ConfigureAwait(false);
        var complete = listing.Complete;
        var tunnels = new List<ListedTunnel>();
        var skipped = 0;
        foreach (var t in listing.Tunnels)
        {
            var eligible = Meta.TryDecode(t.Description, out var m);
            if (!eligible)
            {
                if (string.IsNullOrWhiteSpace(t.Description)) complete = false;
                Console.Error.WriteLine(Skipped(t));
                skipped++;
            }
            var id = DevtunnelCli.FullId(t);
            try { SshInput.TunnelId(id); }
            catch (DtsshException)
            {
                if (eligible)
                {
                    Console.Error.WriteLine("dtssh: skipped a host with an invalid tunnel ID.");
                    complete = false;
                }
                continue;
            }
            if (t.HostConnections < 0) complete = false;
            tunnels.Add(eligible ? new Host(id, m, t.HostConnections) : new ListedTunnel(id, t.HostConnections));
        }
        Log.Debugf("discover: found {0} dtssh host(s)", tunnels.OfType<Host>().Count());
        return (tunnels, skipped, complete);
    }

    // Diagnostics only. Never deserialize a legacy key or accept it for pairing.
    internal static (bool Legacy, bool HasSeed, string? Alias) Inspect(string? description)
    {
        if (description is not { Length: <= 400 }) return default;
        try
        {
            using var doc = JsonDocument.Parse(description);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return default;
            var legacy = root.TryGetProperty("v", out var v) && v.ValueKind == JsonValueKind.Number &&
                v.TryGetInt32(out var version) && version == 1;
            var hasSeed = root.TryGetProperty("k", out var k) && k.ValueKind == JsonValueKind.String && !k.ValueEquals("");
            string? alias = null;
            if (root.TryGetProperty("a", out var a) && a.ValueKind == JsonValueKind.String)
            {
                alias = a.GetString();
                try { SshInput.Alias(alias ?? ""); } catch (DtsshException) { alias = null; }
                if (hasSeed && k.ValueEquals(alias)) alias = null;
            }
            return (legacy, hasSeed, alias);
        }
        catch (JsonException) { return default; }
    }

    internal static string Skipped(CliTunnel t)
    {
        string? shownId = DevtunnelCli.FullId(t);
        try { SshInput.TunnelId(shownId); } catch (DtsshException) { shownId = null; }
        if (shownId is not null && string.IsNullOrWhiteSpace(t.Description))
            return $"dtssh: tunnel {shownId} has no description. Retry shortly. If it's a leftover, run `devtunnel delete {shownId}`.";
        var (legacy, _, alias) = Inspect(t.Description);
        var which = (alias, shownId) switch
        {
            (not null, not null) => $"{alias} (tunnel {shownId})",
            (null, not null) => $"tunnel {shownId}",
            (not null, null) => $"{alias} (a tunnel with an invalid ID)",
            _ => "a tunnel with an invalid ID",
        };
        return legacy
            ? $"dtssh: skipped {which}: it publishes seed-based version-1 metadata. Run `dtssh doctor` on the host, retire the old tunnel and re-pair."
            : $"dtssh: skipped {which}: its discovery metadata is invalid or unsupported; only seed-free version 2 is accepted.";
    }

    // Fetching metadata does not authorize a key or update a trusted pin.
    public static async Task<(Meta meta, bool ok)> FetchAsync(string tunnelId, CancellationToken ct = default)
    {
        var t = await DevtunnelCli.ShowRequiredAsync(tunnelId, ct).ConfigureAwait(false);
        return Meta.TryDecode(t.Description, out var m) ? (m, true) : (default!, false);
    }

    // Deduplicates discovered hosts by alias so one alias maps to one tunnel.
    // A live tunnel supersedes zero-count siblings, but a missing count is
    // not zero. Without a clear choice, keep the list for diagnostics only.
    public static (List<Resolved> resolved, bool complete) Resolve(IReadOnlyList<Host> hosts)
    {
        var (byAlias, order) = GroupByAlias(hosts);
        var resolved = new List<Resolved>();
        var complete = true;
        foreach (var a in order)
        {
            var group = byAlias[a];
            if (group.Count > 1 && group.Any(h => h.HostConnections is null))
            {
                Console.Error.WriteLine($"dtssh: cannot choose a tunnel for {a}: missing host connection count.");
                complete = false;
                continue;
            }
            var live = group.Where(h => h.Live).ToList();
            var candidates = live;
            var unconfirmed = false;
            if (live.Count == 0) { candidates = group; unconfirmed = true; }

            if (candidates.Count == 1)
            {
                resolved.Add(new Resolved(a, candidates[0], false, unconfirmed));
                continue;
            }
            foreach (var h in candidates)
                resolved.Add(new Resolved(a + "-" + h.ShortId(), h, true, unconfirmed));
        }
        return (resolved, complete);
    }

    // Returns tunnels that are definitively dead leftovers (offline duplicates of
    // a confirmed-live alias) and therefore safe to delete. Never returns a tunnel
    // from an alias group with no live member (the count may just be lagging).
    public static List<Host> Stale(IReadOnlyList<Host> hosts)
    {
        var (byAlias, order) = GroupByAlias(hosts);
        var stale = new List<Host>();
        foreach (var a in order)
        {
            var group = byAlias[a];
            if (!group.Any(h => h.Live)) continue;
            stale.AddRange(group.Where(h => h.HostConnections == 0));
        }
        return stale;
    }

    private static (Dictionary<string, List<Host>>, List<string>) GroupByAlias(IReadOnlyList<Host> hosts)
    {
        var byAlias = new Dictionary<string, List<Host>>(StringComparer.OrdinalIgnoreCase);
        var order = new List<string>();
        foreach (var h in hosts)
        {
            var a = h.Meta.Alias;
            if (!byAlias.TryGetValue(a, out var list))
            {
                list = new List<Host>();
                byAlias[a] = list;
                order.Add(a);
            }
            list.Add(h);
        }
        return (byAlias, order);
    }
}
