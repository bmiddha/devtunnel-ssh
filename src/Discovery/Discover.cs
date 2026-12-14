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

    // A discovered, connectable dtssh tunnel.
    public sealed record Host(string TunnelId, Meta Meta, int HostConnections)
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
    public static async Task<(List<Host> hosts, int skipped)> ListAsync(CancellationToken ct = default)
    {
        var tuns = await DevtunnelCli.ListByLabelAsync(Label, ct).ConfigureAwait(false);
        var hosts = new List<Host>();
        var skipped = 0;
        foreach (var t in tuns)
        {
            if (string.IsNullOrWhiteSpace(t.Description))
                throw new DtsshException("incomplete devtunnel list reply: missing host metadata; retry discovery");
            if (!Meta.TryDecode(t.Description, out var m))
            {
                Console.Error.WriteLine(Skipped(t));
                skipped++;
                continue;
            }
            var id = DevtunnelCli.FullId(t);
            SshInput.TunnelId(id);
            hosts.Add(new Host(id, m, t.HostConnections));
        }
        Log.Debugf("discover: found {0} dtssh host(s)", hosts.Count);
        return (hosts, skipped);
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
    // The service's hostConnections count lags a few seconds after a host
    // connects, so a live tunnel may still report zero. Resolve never hides a
    // candidate outright: confirmed-live tunnels drop their zero-count siblings;
    // if no candidate is confirmed live, all are wired up but flagged Unconfirmed.
    public static List<Resolved> Resolve(IReadOnlyList<Host> hosts)
    {
        var (byAlias, order) = GroupByAlias(hosts);
        var resolved = new List<Resolved>();
        foreach (var a in order)
        {
            var group = byAlias[a];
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
        return resolved;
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
            stale.AddRange(group.Where(h => !h.Live));
        }
        return stale;
    }

    private static (Dictionary<string, List<Host>>, List<string>) GroupByAlias(IReadOnlyList<Host> hosts)
    {
        var byAlias = new Dictionary<string, List<Host>>();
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
