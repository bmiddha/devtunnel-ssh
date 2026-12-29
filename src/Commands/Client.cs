using Dtssh.Auth;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Commands;

// `discover` pins the host key the account publishes on first pairing and never changes a pin;
// `pair --host-key` is the stricter path.

internal static class DiscoverCommand
{
    public static async Task<int> RunAsync(string[] args)
    {
        var f = Flags.Parse(args, "q", "prune", "clean", "list");
        if (args.Any(a => a is "-h" or "--help" or "help")) { Usage(); return 0; }
        var quiet = f.Bool("q", false);
        var prune = f.Bool("prune", false);
        var clean = f.Bool("clean", false);
        var listOnly = f.Bool("list", false);
        var ct = CancellationToken.None;
        if (prune || clean)
            throw new DtsshException("--prune and --clean are no longer supported; remove an alias with `dtssh remove <alias>`, " +
                "or delete a tunnel you don't need with `devtunnel delete <tunnel-id>`.\n" +
                "If `devtunnel` isn't on your PATH, `dtssh doctor` shows where it is.");
        var name = f.Str("name", Cli.Hostname());
        if (!listOnly) SshInput.Name(name);
        _ = await DevtunnelCli.EnsureBinaryAsync(ct).ConfigureAwait(false);

        // List and validate before creating a key or request.
        var (listed, skipped, complete) = await Discover.ListAsync(ct).ConfigureAwait(false);
        var hosts = listed.OfType<Discover.Host>().ToList();
        var (resolved, countsKnown) = Discover.Resolve(hosts);
        if (!complete || !countsKnown)
        {
            Console.Error.WriteLine("dtssh: incomplete host list; no pairings changed. Retry discovery.");
            if (listOnly)
            {
                foreach (var host in hosts)
                {
                    if (quiet) Console.WriteLine(host.Meta.Alias);
                    else PrintHost("available", host.Meta.Alias, host);
                }
            }
            return 1;
        }
        if (hosts.Count == 0)
        {
            Console.WriteLine("dtssh: no discoverable hosts found on this devtunnel account.");
            Console.WriteLine("       On a host, run `dtssh host` to publish one.");
            return skipped == 0 ? 0 : 1;
        }

        var plan = Plan(listed, resolved);
        if (listOnly) return List(plan, quiet, skipped);
        return await SetUpAsync(plan, name, quiet, skipped, ct).ConfigureAwait(false);
    }

    internal enum Step { SetUp, Offline, Wait, Conflict, Unknown }

    // Target: the saved pairing to update (null: new). Reason: why not, if not.
    // R.Alias is the alias it has or would get; R.Ambiguous whether that alias is suffixed.
    internal sealed record Planned(Discover.Resolved R, Step Step, SshConfigFile.ManagedEntry? Target,
        string Reason, string[] RequiresMoves);

    // Decides each listed host's step from one read of the saved pairings, taken before any write,
    // so setup and --list agree regardless of list order:
    //  - A host updates the pairing saved for its own tunnel.
    //  - Otherwise it claims the pairing saved under its published alias, but only if setup would
    //    accept its key for it, no other listed tunnel not shown offline may still use it, and no
    //    other unpaired host could also move into it. Only the transferred binding is released;
    //    an offline tunnel may still have another saved name.
    //  - An unpaired host gets its published alias if no saved pairing has that name and no other
    //    host competes for it (hosts paired under a name not derived from it don't compete);
    //    otherwise the alias suffixed with its tunnel ID.
    //  - Each alias gets at most one tunnel: a new name a saved pairing already has, or one several
    //    tunnels would get, is refused for all of them before anything is written.
    //  - An ID without its cluster never stands in for a saved one with a cluster.
    internal static List<Planned> Plan(IReadOnlyList<Discover.ListedTunnel> listed, IReadOnlyList<Discover.Resolved> resolved)
    {
        const StringComparison ic = StringComparison.OrdinalIgnoreCase;
        var entries = SshConfigFile.List();
        var savedNames = entries.Select(e => e.Alias).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var remaining = entries.ToList();
        var transfers = new List<SshConfigFile.ManagedEntry>();
        var n = resolved.Count;

        static string Name(string id) => id.Split('.')[0];
        static bool Bare(string id) => !id.Contains('.');
        // Same tunnel, or possibly: one ID lacks the cluster the other has.
        static bool SameTunnel(string saved, string listed) => saved.Equals(listed, ic) ||
            ((Bare(saved) || Bare(listed)) && Name(saved).Equals(Name(listed), ic));
        static bool Uncertain(string saved, string listed) => !Bare(saved) && Bare(listed);
        static bool SameName(Discover.Host a, Discover.Host b) => a.Meta.Alias.Equals(b.Meta.Alias, ic);
        static string Suffixed(Discover.Host h) => h.Meta.Alias + "-" + h.ShortId();
        SshConfigFile.ManagedEntry? Bound(string id) =>
            remaining.FirstOrDefault(e => e.TunnelId.Equals(id, ic)) ??
            remaining.FirstOrDefault(e => SameTunnel(e.TunnelId, id));

        // Dry-run setup so claims use setup's own checks. Pins are read only for the pairings
        // consulted, so an unreadable saved block doesn't stop discovery of other hosts.
        var outcomes = new Dictionary<(string, string), (SetUp? outcome, string? error)>();
        (SetUp? outcome, string? error) DryRun(Discover.Resolved r, SshConfigFile.ManagedEntry? e)
        {
            var key = (r.Host.TunnelId, e is null ? "new " + r.Alias : e.Alias);
            if (!outcomes.TryGetValue(key, out var result))
            {
                try { result = (SetUpHost(r, e, dryRun: true), null); }
                catch (DtsshException ex) { result = (null, ex.Message); }
                outcomes[key] = result;
            }
            return result;
        }
        bool CanMove(Discover.Resolved r, SshConfigFile.ManagedEntry e) =>
            DryRun(r, e).outcome?.Result is SetUpResult.Moved or SetUpResult.Upgraded;
        string? Refused(Discover.Resolved r, SshConfigFile.ManagedEntry? e) => DryRun(r, e) switch
        {
            (null, var error) => $"dtssh: skipped {r.Alias} (tunnel {r.Host.TunnelId}): {error}",
            (var outcome, _) => Refusal(outcome!, r),
        };

        // Another listed tunnel, not shown offline, that may still use pairing e; or a listed ID
        // that, missing its cluster, may be its tunnel. The latter wins regardless of order.
        (Discover.ListedTunnel? holder, Discover.ListedTunnel? incomplete) Holder(SshConfigFile.ManagedEntry e, Discover.Host h)
        {
            if (Bare(h.TunnelId) && !Bare(e.TunnelId)) return (null, h);
            Discover.ListedTunnel? holder = null;
            foreach (var other in listed)
            {
                if (ReferenceEquals(other, h) || !SameTunnel(e.TunnelId, other.TunnelId)) continue;
                if (Uncertain(e.TunnelId, other.TunnelId)) return (null, other);
                if (other.HostConnections != 0) holder ??= other;
            }
            return (holder, null);
        }

        // Resolve marks an alias whose tunnels are all offline; those are only reported.
        bool Offline(int i) => resolved[i].Ambiguous && resolved[i].Unconfirmed;
        SshConfigFile.ManagedEntry? Own(int i) => Bound(resolved[i].Host.TunnelId);
        IEnumerable<int> Others(int i) => Enumerable.Range(0, n)
            .Where(j => j != i && !Offline(j) && SameName(resolved[j].Host, resolved[i].Host));
        // Competitors for host i's published alias: unpaired hosts, or hosts paired under that
        // alias or their suffixed form of it.
        bool Contested(int i) => Others(i).Any(j => Own(j) is not { } o ||
            o.Alias.Equals(resolved[j].Host.Meta.Alias, ic) || o.Alias.Equals(Suffixed(resolved[j].Host), ic));

        Planned As(int i, string alias, Step step, SshConfigFile.ManagedEntry? target, string reason = "", bool suffixed = false) =>
            new(resolved[i] with { Alias = alias, Ambiguous = suffixed }, step, target, reason,
                transfers.Where(t => SameTunnel(t.TunnelId, resolved[i].Host.TunnelId)).Select(t => t.Alias).ToArray());
        Planned Unknown(int i, Discover.ListedTunnel incomplete, SshConfigFile.ManagedEntry saved) =>
            As(i, saved.Alias, Step.Unknown, saved,
                $"dtssh: incomplete tunnel ID {incomplete.TunnelId} for {saved.Alias}: missing cluster, so it may be " +
                $"tunnel {saved.TunnelId}; no pairings changed. Retry discovery.");
        Planned StillListed(int i, SshConfigFile.ManagedEntry saved, Discover.ListedTunnel holder)
        {
            var id = resolved[i].Host.TunnelId;
            return As(i, saved.Alias, Step.Conflict, saved,
                $"dtssh: NOT changed {saved.Alias}: tunnel {id} publishes it, but its tunnel {holder.TunnelId} is still listed " +
                $"and not shown offline. To use tunnel {id}, check its fingerprint on the host (dtssh host-key), then run:\n" +
                $"           dtssh pair {id} --host-key <fingerprint shown on the host> --alias dt-<name>");
        }
        Planned Fresh(int i)
        {
            var h = resolved[i].Host;
            return savedNames.Contains(h.Meta.Alias) || Contested(i)
                ? As(i, Suffixed(h), Step.SetUp, null, suffixed: true)
                : As(i, h.Meta.Alias, Step.SetUp, null);
        }

        Planned Decide(int i)
        {
            var r = resolved[i];
            var h = r.Host;
            var id = h.TunnelId;
            if (Offline(i))
            {
                var paired = remaining.FirstOrDefault(e => e.TunnelId.Equals(id, ic));
                return As(i, paired?.Alias ?? h.Meta.Alias, Step.Offline, paired);
            }
            if (Own(i) is { } own)
                return Uncertain(own.TunnelId, id)
                    ? Unknown(i, h, own)
                    : As(i, own.Alias, Step.SetUp, own, suffixed: own.Alias.Equals(Suffixed(h), ic));
            var saved = entries.FirstOrDefault(e => e.Alias.Equals(h.Meta.Alias, ic));
            if (saved is null) return Fresh(i);
            var claim = r with { Alias = saved.Alias, Ambiguous = false };
            // A different host in a collision gets a fresh name instead of replacing the
            // qualified route, so a distinct bare ID suffices.
            var result = DryRun(claim, saved).outcome?.Result;
            if (result is (SetUpResult.KeyChanged or SetUpResult.Unverified) && Contested(i))
                return Fresh(i);
            var (holder, incomplete) = Holder(saved, h);
            if (incomplete is not null) return Unknown(i, incomplete, saved);
            if (result is not (SetUpResult.Moved or SetUpResult.Upgraded))
            {
                if (holder is not null) return StillListed(i, saved, holder);
                return As(i, saved.Alias, Step.Conflict, saved,
                    Refused(claim, saved) ?? $"dtssh: NOT changed {saved.Alias}: tunnel {id} can't take it over.");
            }
            if (holder is not null)
                return holder is Discover.Host current && SameName(current, h)
                    ? As(i, saved.Alias, Step.Wait, saved,
                        $"dtssh: not yet {saved.Alias}: tunnel {id} has the host key pinned for it, and its tunnel " +
                        $"{holder.TunnelId} is still listed and not shown offline. If the host just moved to a new tunnel, " +
                        "run `dtssh discover` again in a moment.")
                    : StillListed(i, saved, holder);
            var rivals = Others(i).Count(j => Own(j) is null && CanMove(resolved[j] with { Alias = saved.Alias, Ambiguous = false }, saved));
            return rivals == 0
                ? As(i, saved.Alias, Step.SetUp, saved)
                : As(i, saved.Alias, Step.Wait, saved,
                    $"dtssh: not yet {saved.Alias}: {rivals + 1} live tunnels publish the host key pinned for it. Once only " +
                    "one is left, run `dtssh discover` again.");
        }

        // Schedule transfers before the rows they free; re-evaluate those rows against the
        // remaining bindings and apply them only after the transfers succeed.
        var plan = new List<Planned>();
        var pending = Enumerable.Range(0, n).ToList();
        while (pending.Count > 0)
        {
            var batch = pending.Select(i => (i, p: Decide(i))).ToList();
            var moves = batch.Where(x => x.p.Step == Step.SetUp && x.p.Target is { } target &&
                !SameTunnel(target.TunnelId, x.p.R.Host.TunnelId)).ToList();
            if (moves.Count == 0)
            {
                plan.AddRange(batch.Select(x => x.p));
                break;
            }
            foreach (var (i, p) in moves)
            {
                plan.Add(p);
                pending.Remove(i);
                remaining.Remove(p.Target!);
                transfers.Add(p.Target!);
            }
        }

        // Decide setup's refusals here so --list shows them and they don't take a name.
        for (var i = 0; i < n; i++)
            if (plan[i] is { Step: Step.SetUp } p && Refused(p.R, p.Target) is { } refusal)
                plan[i] = p with { Step = Step.Conflict, Reason = refusal };

        // One tunnel per alias, so setup never picks one by list order.
        for (var i = 0; i < n; i++)
            if (plan[i] is { Step: Step.SetUp, Target: null } p && savedNames.Contains(p.R.Alias))
                plan[i] = p with
                {
                    Step = Step.Conflict,
                    Reason = $"dtssh: NOT set up {p.R.Alias} (tunnel {p.R.Host.TunnelId}): a saved pairing already has " +
                        "that name. To set this host up, check its fingerprint on the host (dtssh host-key), then run:\n" +
                        $"           dtssh pair {p.R.Host.TunnelId} --host-key <fingerprint shown on the host> --alias dt-<name>",
                };
        foreach (var group in Enumerable.Range(0, n).Where(i => plan[i].Step == Step.SetUp)
                     .GroupBy(i => plan[i].R.Alias, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).ToList())
        {
            var reason = $"dtssh: NOT set up {group.Key}: tunnels {string.Join(", ", group.Select(i => plan[i].R.Host.TunnelId))} " +
                "would each get that name. To set one up, check its fingerprint on the host (dtssh host-key), then run:\n" +
                "           dtssh pair <tunnel-id> --host-key <fingerprint shown on the host> --alias dt-<name>";
            foreach (var i in group) plan[i] = plan[i] with { Step = Step.Conflict, Reason = reason };
        }
        return plan;
    }

    private static void PrintHost(string verb, string alias, Discover.Host host, string notes = "") =>
        Console.WriteLine($"dtssh: {verb,-9} {alias,-24} ({host.Meta.User}@ tunnel {host.TunnelId}){notes}");

    private static (string verb, string? reason) Preview(Planned p) => p.Step switch
    {
        Step.SetUp => ("available", null),
        Step.Offline => ("offline", null),
        Step.Wait => ("waiting", p.Reason),
        Step.Unknown => ("unknown", p.Reason),
        _ => ("refused", p.Reason),
    };

    private static int List(List<Planned> plan, bool quiet, int skipped)
    {
        var problems = 0;
        var reported = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in plan)
        {
            var (verb, reason) = Preview(p);
            if (!quiet) PrintHost(verb, p.R.Alias, p.R.Host, Notes(p.R));
            else if (p.Step == Step.SetUp || (p.Step == Step.Offline && p.Target is not null)) Console.WriteLine(p.R.Alias);
            if (reason is null) continue;
            problems++;
            if (reported.Add(reason)) Console.Error.WriteLine(reason);
        }
        if (!quiet && problems == 0)
            Console.WriteLine("\nTo set these up, run `dtssh discover` without --list. To check a host's key yourself" +
                "\ninstead, get its fingerprint on the host (dtssh host-key), then run:" +
                "\n    dtssh pair <tunnel-id> --host-key SHA256:... --alias <chosen-name>");
        return skipped + problems == 0 ? 0 : 1;
    }

    internal static async Task<int> SetUpAsync(
        List<Planned> plan, string name, bool quiet, int problems, CancellationToken ct)
    {
        var unknown = plan.Where(p => p.Step == Step.Unknown).Select(p => p.Reason).Distinct().ToList();
        if (unknown.Count > 0)
        {
            foreach (var reason in unknown) Console.Error.WriteLine(reason);
            return 1;
        }
        var client = await KeyStore.EnsureClientIdentityAsync(ct).ConfigureAwait(false);
        var clientKey = SshPublicKey.Parse(client.ReadPublicKey());

        var usable = new List<Discover.Resolved>();
        var pinnedNow = false;
        var offlineReported = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var reported = new HashSet<string>(StringComparer.Ordinal);
        var moved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in plan)
        {
            var r = p.R;
            var id = r.Host.TunnelId;
            var hostKey = SshPublicKey.Parse(r.Host.Meta.HostPub).Fingerprint;
            // No tunnel for this alias shows a host connection: the host just moved tunnels (the
            // count lags by seconds) or these are stale. Pairing would pin a guess under a suffixed
            // alias that later runs keep, so report the alias once and skip; not a failure.
            if (p.Step == Step.Offline)
            {
                if (offlineReported.Add(r.Host.Meta.Alias) && ReportOffline(r.Host.Meta.Alias, plan, quiet) is { } ready)
                    usable.Add(ready);
                continue;
            }
            if (p.Step is Step.Wait or Step.Conflict)
            {
                problems++;
                if (reported.Add(p.Reason)) Console.Error.WriteLine(p.Reason);
                continue;
            }
            if (p.RequiresMoves.FirstOrDefault(a => !moved.Contains(a)) is { } retained)
            {
                problems++;
                Console.Error.WriteLine($"dtssh: skipped tunnel {id}: {retained} did not move; retry discovery.");
                continue;
            }
            SetUp outcome;
            try { outcome = SetUpHost(r, p.Target); }
            catch (DtsshException e)
            {
                problems++;
                Console.Error.WriteLine($"dtssh: skipped {r.Alias} (tunnel {id}): {e.Message}");
                continue;
            }
            var alias = outcome.Alias;
            if (outcome.Result is SetUpResult.Moved or SetUpResult.Upgraded) moved.Add(alias);
            var succeeded = outcome.Result is SetUpResult.Paired or SetUpResult.Ready or SetUpResult.Moved or SetUpResult.Upgraded;
            if (succeeded) usable.Add(r with { Alias = alias });
            switch (outcome.Result)
            {
                case SetUpResult.Paired:
                    pinnedNow = true;
                    if (!quiet) Console.WriteLine($"dtssh: paired   {alias,-24} ({r.Host.Meta.User}@ tunnel {id}), host key {hostKey}{Notes(r)}");
                    break;
                case SetUpResult.Ready:
                    if (!quiet) Console.WriteLine($"dtssh: ready    {alias,-24} (already paired){Notes(r)}");
                    break;
                case SetUpResult.Moved:
                    if (!quiet) Console.WriteLine($"dtssh: updated  {alias,-24} now uses tunnel {id} (same host key){Notes(r)}");
                    break;
                case SetUpResult.Upgraded:
                    if (!quiet) Console.WriteLine($"dtssh: updated  {alias,-24} from an older dtssh: now uses tunnel {id} and this client's own key (same host key){Notes(r)}");
                    break;
                default:
                    problems++;
                    Console.Error.WriteLine(Refusal(outcome, r));
                    break;
            }
            if (quiet && succeeded) Console.WriteLine(alias);
        }

        // Publish after pairing: if the account can't take the request, the pairings still help
        // with hosts that already approved this key.
        EnrollmentCommands.PublishedRequest? request = null;
        try
        {
            request = await EnrollmentCommands.PublishRequestAsync(name, clientKey, forceNew: false, skipUnchanged: true, ct)
                .ConfigureAwait(false);
        }
        catch (DtsshException e)
        {
            problems++;
            Console.Error.WriteLine($"dtssh: couldn't publish this client's request, so hosts can't approve it yet: {e.Message}");
        }
        if (quiet) return problems == 0 ? 0 : 1;

        Console.WriteLine();
        if (request?.Replaced is not null)
            Console.WriteLine($"dtssh: saved request {request.Replaced} is no longer on your devtunnel account (it expired or was deleted).");
        if (request is not null && request.Changed)
            Console.WriteLine(request.Created
                ? $"dtssh: published request {request.Id} for this client's public key."
                : $"dtssh: updated request {request.Id} for this client's public key.");
        Console.WriteLine($"Client fingerprint: {clientKey.Fingerprint}");
        if (request is not null)
        {
            Console.WriteLine("Hosts in automatic mode (the default) let this client log in within about a minute.");
            Console.WriteLine("On each host in manual mode that should let this client log in, run:");
            Console.WriteLine($"    dtssh approve {request.Id} --fingerprint {clientKey.Fingerprint}");
        }
        if (pinnedNow)
            Console.WriteLine("New host keys were pinned as your devtunnel account published them. To check one,\n" +
                "compare it with `dtssh host-key` on that host.");
        var hint = usable.FirstOrDefault(r => !r.Unconfirmed && !r.Ambiguous) ?? usable.FirstOrDefault();
        if (hint is not null) Console.WriteLine($"\nConnect with:  ssh {hint.Alias}");
        return problems == 0 ? 0 : 1;
    }

    internal enum SetUpResult { Paired, Ready, Moved, Upgraded, KeyChanged, Unverified, NotDtsshAlias }

    internal sealed record SetUp(SetUpResult Result, string Alias);

    private static string? Refusal(SetUp outcome, Discover.Resolved r)
    {
        var id = r.Host.TunnelId;
        var alias = outcome.Alias;
        return outcome.Result switch
        {
            SetUpResult.KeyChanged =>
                $"dtssh: NOT changed {alias}: tunnel {id} publishes host key {SshPublicKey.Parse(r.Host.Meta.HostPub).Fingerprint}, not the key pinned for it.\n" +
                "       If that host's key really changed, check its fingerprint on the host (dtssh host-key), then run:\n" +
                $"           dtssh pair {id} --host-key <fingerprint shown on the host>{AliasOption(r, alias)} --replace",
            SetUpResult.Unverified =>
                $"dtssh: NOT changed {alias}: it has no pinned host key to compare with.\n" +
                "       Check the host's fingerprint on the host (dtssh host-key), then run:\n" +
                $"           dtssh pair {id} --host-key <fingerprint shown on the host>{AliasOption(r, alias)} --replace",
            SetUpResult.NotDtsshAlias =>
                $"dtssh: skipped {alias} (tunnel {id}): discover sets up only aliases that start with dt- and\n" +
                "       contain no dots. To use this host, check its fingerprint on the host (dtssh host-key),\n" +
                "       then run:\n" +
                $"           dtssh pair {id} --host-key <fingerprint shown on the host> --alias dt-<name>",
            _ => null,
        };
    }

    // A new alias pins the published host key. An existing pairing is only re-routed: with the
    // pinned key unchanged, tunnel, port and user may follow the host, since ssh still checks the
    // same pin. Never pin a different key here, even when the alias matches: anyone who can manage
    // the account writes metadata. Replacing a key needs `dtssh pair --host-key ... --replace`.
    internal static SetUp SetUpHost(Discover.Resolved r, SshConfigFile.ManagedEntry? existing, bool dryRun = false)
    {
        var host = r.Host;
        var entry = new SshConfigFile.Entry
        {
            Alias = existing?.Alias ?? r.Alias,
            User = host.Meta.User,
            Port = host.Meta.Port,
            TunnelId = host.TunnelId,
            IdentityFile = KeyStore.ClientIdentityPath,
            HostPublicKey = host.Meta.HostPub,
            DtsshBin = Cli.SelfPath(),
        };
        entry.Validate();
        if (existing is null)
        {
            if (!IsDtsshAlias(entry.Alias))
                return new SetUp(SetUpResult.NotDtsshAlias, entry.Alias);
            entry.Install(replace: false, dryRun: dryRun);
            return new SetUp(SetUpResult.Paired, entry.Alias);
        }

        var (pinnedKey, pinned) = SshConfigFile.PinnedKey(existing.Alias);
        if (!pinned)
            return new SetUp(SetUpResult.Unverified, existing.Alias);
        if (!SshConfigFile.SameHostKey(pinnedKey, host.Meta.HostPub))
            return new SetUp(SetUpResult.KeyChanged, existing.Alias);
        // Seed-based (0.2.x) pairings share the known_hosts file, so with the same pinned key
        // they upgrade to this client's key and the new tunnel.
        var legacy = existing.PairingVersion != 2 || !existing.Pinned;
        if (!legacy && existing.TunnelId == host.TunnelId && existing.Port == host.Meta.Port &&
            existing.User == host.Meta.User && existing.IdentityFile.Length > 0 &&
            SshConfigFile.SamePath(existing.IdentityFile, KeyStore.ClientIdentityPath))
            return new SetUp(SetUpResult.Ready, existing.Alias);
        entry.Install(replace: true, expectedPin: pinnedKey, expectedTunnel: existing.TunnelId, dryRun: dryRun);
        return new SetUp(legacy ? SetUpResult.Upgraded : SetUpResult.Moved, existing.Alias);
    }

    // Aliases come from account-writable metadata and dtssh's blocks come first in the SSH config
    // with their own pin file, so an alias like github.com or an IP would silently route that
    // destination through someone's tunnel. Don't widen this to what SshInput.Alias accepts;
    // other names need an explicit `dtssh pair --alias`.
    internal static bool IsDtsshAlias(string alias) =>
        alias.Length > 3 && alias.StartsWith("dt-", StringComparison.OrdinalIgnoreCase) &&
        alias[3..].All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    // Returns the existing pairing for one of the alias's offline tunnels, if any, so the caller
    // counts it as set up.
    private static Discover.Resolved? ReportOffline(string alias, List<Planned> plan, bool quiet)
    {
        var group = plan.Where(x => x.Step == Step.Offline &&
            x.R.Host.Meta.Alias.Equals(alias, StringComparison.OrdinalIgnoreCase)).ToList();
        foreach (var candidate in group)
        {
            if (candidate.Target is not { } paired) continue;
            if (quiet) Console.WriteLine(paired.Alias);
            else Console.WriteLine($"dtssh: ready    {paired.Alias,-24} (already paired; none of the {group.Count} tunnels for {alias} is online)");
            return candidate.R with { Alias = paired.Alias };
        }
        if (!quiet)
            Console.WriteLine(
                $"dtssh: offline  {alias,-24} none of its {group.Count} tunnels is online ({string.Join(", ", group.Select(g => g.R.Host.TunnelId))}).\n" +
                "       If its host just started, run `dtssh discover` again in a moment. Otherwise they're left\n" +
                "       over from earlier runs; remove the ones you don't need with `devtunnel delete <tunnel-id>`.");
        return null;
    }

    private static string Notes(Discover.Resolved r)
    {
        var note = "";
        if (r.Ambiguous) note = "  (alias in use; suffixed with the tunnel ID)";
        else if (!r.Alias.Equals(r.Host.Meta.Alias, StringComparison.OrdinalIgnoreCase))
            note = $"  (published as {r.Host.Meta.Alias})";
        if (r.Unconfirmed) note += "  (host not confirmed online; connecting fails if it's offline)";
        return note;
    }

    private static string AliasOption(Discover.Resolved r, string alias) =>
        IsDtsshAlias(alias) && alias.Equals(r.Host.Meta.Alias, StringComparison.OrdinalIgnoreCase)
            ? "" : $" --alias {alias}";

    private static void Usage() => Console.Error.Write(
"""
dtssh discover — set up `ssh <alias>` for the hosts on your devtunnel account

USAGE:
    dtssh discover [--name NAME] [-q]
    dtssh discover --list [-q]

Run on a client. For each dtssh host on your devtunnel account, adds an alias
to your SSH config and pins the host key the host published. Also creates this
client's key if needed and publishes its public key as a request (see
`dtssh request`); the private key stays on this machine. Hosts in automatic
mode (the default) approve the request within about a minute; a host started
with --approval manual needs `dtssh approve`. Downloads the devtunnel CLI if
missing.

Run it again at any time. It pairs new hosts and, when a host moves to a new
tunnel with the same key, moves the alias once the old tunnel is gone or
offline. Aliases set up by older, seed-based dtssh versions move to this
client's key the same way. It never changes a pinned key: if a host's key
changes, it leaves the alias alone until you check the fingerprint on the host
and run `dtssh pair --replace`. If several new hosts would get the same alias,
it sets up none of them. If the host list is incomplete, it changes no pairings
and publishes no request.

Discovery trusts your devtunnel account for each host's first key. It sets up
only aliases that start with dt- and contain no dots, so a host can't take
over a name such as github.com; use `dtssh pair --alias` for other names. To
check each host's fingerprint yourself, use --list and `dtssh pair --host-key`.

OPTIONS:
    --name NAME   name hosts see on this client's request (default: this
                  computer's host name)
    --list        list the hosts, the alias each has or would get, and why
                  any would be skipped, without pairing or publishing a request
    -q            print only the aliases

""");
}

internal static class ListCommand
{
    public static Task<int> RunAsync(string[] args)
    {
        var f = Flags.Parse(args, "q");
        if (args.Any(a => a is "-h" or "--help" or "help"))
        {
            Console.Error.Write("usage: dtssh list [-q]\nLists the SSH aliases dtssh manages; -q prints only the aliases.\n");
            return Task.FromResult(0);
        }
        var quiet = f.Bool("q", false);
        var entries = SshConfigFile.List();
        if (entries.Count == 0)
        {
            if (!quiet) Console.WriteLine("dtssh: no managed aliases. Run `dtssh discover` to set up the hosts on your devtunnel account.");
            return Task.FromResult(0);
        }
        if (quiet)
        {
            foreach (var e in entries) Console.WriteLine(e.Alias);
            return Task.FromResult(0);
        }
        Console.WriteLine($"{"ALIAS",-24} {"USER",-16} {"TUNNEL",-26} {"PORT",-7} PINNED");
        foreach (var e in entries)
            Console.WriteLine($"{e.Alias,-24} {e.User,-16} {e.TunnelId,-26} {e.Port,-7} {(e.Pinned ? "yes" : "no")}");
        return Task.FromResult(0);
    }
}

internal static class RemoveCommand
{
    public static Task<int> RunAsync(string[] args)
    {
        if (args.Length < 1 || args[0] is "-h" or "--help")
        {
            Console.Error.WriteLine("usage: dtssh remove <alias>");
            return Task.FromResult(2);
        }
        var alias = args[0];
        SshInput.Alias(alias);
        SshConfigFile.Remove(alias);
        Console.WriteLine($"dtssh: removed alias {alias}; this client's key was kept.");
        return Task.FromResult(0);
    }
}

internal static class ConnectCommand
{
    public static Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: dtssh connect <alias> [ssh args...]");
            return Task.FromResult(2);
        }
        var ssh = Proc.Which("ssh") ?? throw new DtsshException("ssh not found in PATH");
        // NativeAOT has no execve wrapper; run ssh with inherited stdio and forward its exit code.
        return Proc.RunInteractiveAsync(ssh, args);
    }
}

internal static class ConfigCommand
{
    public static Task<int> RunAsync(string[] args)
    {
        var f = Flags.Parse(args);
        var tunnelId = f.Arg(0);
        if (string.IsNullOrEmpty(tunnelId) || args.Any(a => a is "-h" or "--help"))
        {
            Console.Error.WriteLine("usage: dtssh config <tunnel-id> [--alias NAME]\nPrints the ssh_config block of an existing verified pairing. Use `dtssh pair` to create or change one.");
            return Task.FromResult(string.IsNullOrEmpty(tunnelId) ? 2 : 0);
        }
        SshInput.TunnelId(tunnelId);
        if (f.Has("port") || f.Has("user"))
            throw new DtsshException("config can't change a pairing; use `dtssh pair`");
        var matches = SshConfigFile.List().Where(e => e.TunnelId == tunnelId &&
            (!f.Has("alias") || e.Alias.Equals(f.Str("alias"), StringComparison.OrdinalIgnoreCase))).ToList();
        if (matches.Count != 1 || matches[0].PairingVersion != 2 || !matches[0].Pinned)
            throw new DtsshException("no single verified pairing for this tunnel (pass --alias if it has several); create one with `dtssh pair`");
        var match = matches[0];
        var (hostKey, pinned) = SshConfigFile.PinnedKey(match.Alias);
        if (!pinned) throw new DtsshException(
            $"the pinned host key for {match.Alias} is missing; get the fingerprint on the host (`dtssh host-key`), " +
            $"then run `dtssh pair {tunnelId} --host-key <fingerprint> --alias {match.Alias} --replace`");
        var entry = new SshConfigFile.Entry
        {
            Alias = match.Alias,
            User = match.User,
            Port = match.Port,
            TunnelId = tunnelId,
            IdentityFile = match.IdentityFile,
            HostPublicKey = hostKey,
            DtsshBin = Cli.SelfPath(),
        };
        Console.Write(entry.Block());
        return Task.FromResult(0);
    }
}

internal static class DoctorCommand
{
    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Any(a => a is "-h" or "--help" or "help"))
        {
            Console.WriteLine("""
                USAGE: dtssh doctor

                Checks local tools, saved pairings, service files and possible legacy
                SSH grants, and lists tunnels on the signed-in account if the devtunnel
                CLI is installed. Makes no changes. Exits 1 if it finds a problem
                ([!!]). A missing ssh is a problem only on a machine that connects,
                and a missing sshd only on a host.
                """);
            return 0;
        }

        Console.WriteLine("dtssh doctor:");
        problems = 0;
        var roles = Roles();

        string? devtunnel = null;
        try { devtunnel = DevtunnelCli.Binary(); Console.WriteLine($"{Ok}devtunnel: {devtunnel}"); }
        catch (Exception e) { Problem($"devtunnel: {e.Message}"); }

        Report("ssh", roles.Client, "needed only to connect");
        Report("ssh-keygen");

        try { Console.WriteLine($"{Ok}sshd: {Sshd.SshdPath()}"); }
        catch (Exception) when (OperatingSystem.IsWindows())
        {
            Console.WriteLine($"{Ok}sshd: portable OpenSSH (downloaded on first host start)");
        }
        catch (Exception e) { Missing($"sshd: {e.Message} (needed only on the host)", roles.Host); }

        Console.WriteLine($"  data dir:  {Paths.DataRoot()}");
        Console.WriteLine($"  state dir: {Paths.StateRoot()}");
        Console.WriteLine($"  cache dir: {Paths.CacheRoot()}");

        var saved = ShowLocalState();
        CheckLegacyFiles();
        CheckSystemGrants();
        await CheckSavedTunnelsAsync(saved, devtunnel is not null).ConfigureAwait(false);
        return problems > 0 ? 1 : 0;
    }

    private const string Ok = "  [ok] ";
    private const string Bad = "  [!!] ";

    // The [!!] lines so far: doctor exits 1 if there are any.
    private static int problems;

    private static void Problem(string text)
    {
        problems++;
        Console.WriteLine(Bad + text);
    }

    // A missing tool is a problem only where one of this machine's roles needs it.
    private static void Missing(string text, bool needed)
    {
        if (needed) Problem(text);
        else Console.WriteLine($"  [--] {text}");
    }

    private static void Report(string tool, bool needed = true, string? use = null)
    {
        var path = Proc.Which(tool);
        if (path is not null) Console.WriteLine($"{Ok}{tool}: {path}");
        else Missing(use is null ? $"{tool}: not found" : $"{tool}: not found ({use})", needed);
    }

    // Whether this machine connects or hosts, from what it has saved: a client key, request or
    // pairing, or a host key, approvals or a service file.
    internal static (bool Client, bool Host) Roles()
    {
        bool pairings;
        try { pairings = SshConfigFile.List().Count > 0; }
        catch (Exception) { pairings = false; }
        var client = pairings || File.Exists(KeyStore.ClientIdentityPath) ||
            File.Exists(KeyStore.ClientIdentityPath + ".pub") || File.Exists(EnrollmentCommands.RequestPath);
        var hostDir = Paths.HostDir();
        var hostKey = Path.Combine(hostDir, "ssh_host_ed25519_key");
        var host = File.Exists(hostKey) || File.Exists(hostKey + ".pub") || File.Exists(HostAuthorizations.FilePath) ||
            (Directory.Exists(hostDir) && Directory.EnumerateFiles(hostDir, "service-*").Any());
        return (client, host);
    }

    // A tunnel ID this machine relies on, its label, and how to fix it if it's gone.
    private sealed record SavedTunnel(string Id, string Label, string What, string Fix);

    // Reads only: doctor must not create keys, locks or directories.
    private static List<SavedTunnel> ShowLocalState()
    {
        var saved = new List<SavedTunnel>();

        Console.WriteLine("\nThis client:");
        Console.WriteLine($"  key:       {Fingerprint(KeyStore.ClientIdentityPath + ".pub", "none yet (dtssh request or dtssh identity creates one)")}");
        var request = ReadId(EnrollmentCommands.RequestPath);
        Console.WriteLine($"  request:   {request ?? "none"}");
        if (request is not null)
            saved.Add(new SavedTunnel(request, EnrollmentRequest.Label, $"request {request}",
                "run `dtssh request` to publish a new one; hosts where this client is approved don't need to approve it again"));
        try
        {
            var pairings = SshConfigFile.List();
            if (pairings.Count == 0) Console.WriteLine("  pairings:  none");
            foreach (var p in pairings)
            {
                try
                {
                    SshInput.Alias(p.Alias);
                    if (p.TunnelId.Length > 0) SshInput.TunnelId(p.TunnelId);
                }
                catch (DtsshException)
                {
                    Problem("Invalid managed alias or tunnel ID; review your SSH config.");
                    continue;
                }
                if (p.PairingVersion != 2)
                {
                    Problem($"legacy pairing {p.Alias} (tunnel {(p.TunnelId.Length > 0 ? p.TunnelId : "unknown")}); " +
                        "after the host upgrades, run `dtssh discover` or verify the host fingerprint and re-pair with --replace.");
                    continue;
                }
                Console.WriteLine($"  pairing:   {p.Alias} -> {(p.TunnelId.Length > 0 ? p.TunnelId : "(no tunnel)")}");
                if (p.TunnelId.Length > 0)
                    saved.Add(new SavedTunnel(p.TunnelId, Discover.Label, $"pairing {p.Alias} (tunnel {p.TunnelId})",
                        $"verify the account and host, then run `dtssh discover` or `dtssh pair <new-tunnel-id> --host-key <verified-fingerprint> --alias {p.Alias} --replace`; for a retired host, `dtssh remove {p.Alias}`"));
            }
        }
        catch (Exception e) { Console.WriteLine($"  pairings:  could not read {Paths.SshConfigPath()}: {e.Message}"); }

        Console.WriteLine("\nThis host:");
        var hostDir = Paths.HostDir();
        Console.WriteLine($"  key:       {Fingerprint(Path.Combine(hostDir, "ssh_host_ed25519_key.pub"), "none yet (dtssh host creates one)")}");
        Console.WriteLine($"  approvals: {Approvals()}");
        var services = Directory.Exists(hostDir)
            ? Directory.EnumerateFiles(hostDir, "service-*").Order(StringComparer.Ordinal)
            : Enumerable.Empty<string>();
        var legacy = false;
        var found = false;
        foreach (var file in services)
        {
            var name = Path.GetFileName(file);
            var extension = Path.GetExtension(name);
            if (extension is not (".tunnel" or ".seed")) continue;
            var current = extension == ".tunnel" && name.StartsWith("service-v2-", StringComparison.Ordinal);
            var stem = name["service-".Length..^extension.Length];
            // Older services used a sanitized filename, not a validated SSH alias.
            if (current ? !ValidAlias(stem["v2-".Length..]) : Cli.SanitizeAlias(stem) != stem)
            {
                Problem("Invalid saved service filename; review the host directory.");
                continue;
            }
            found = true;
            if (!current)
            {
                legacy = true;
                var suffix = extension == ".seed" ? "" : $" (tunnel {ReadId(file) ?? "unreadable"})";
                Problem($"obsolete service file host/{name}{suffix}");
                continue;
            }
            var id = ReadId(file);
            if (id is null)
            {
                Problem($"Unreadable service reference host/{name}; verify the saved tunnel ID.");
                continue;
            }
            Console.WriteLine($"  service:   {id}, saved in {file}");
            saved.Add(new SavedTunnel(id, Discover.Label, $"service tunnel {id}",
                $"delete {file} only after confirming the account and that the stopped service no longer needs it; restart and re-pair"));
        }
        if (!found) Console.WriteLine("  service:   no saved service tunnel");
        if (legacy)
            Console.WriteLine("       Verify the old service, run `dtssh service uninstall`, then `dtssh service install` with the new build and no old --tunnel. Remove only confirmed obsolete files.");
        return saved;
    }

    private static bool ValidAlias(string alias)
    {
        try { SshInput.Alias(alias); return true; }
        catch (DtsshException) { return false; }
    }

    private static void CheckLegacyFiles()
    {
        var found = File.Exists(Path.Combine(Paths.HostDir(), "authorized_keys"));
        if (found)
            Problem("possible legacy dedicated host file: host/authorized_keys (not used by version 2).");
        try
        {
            foreach (var file in Directory.EnumerateFiles(Paths.ClientDir(), "*.key").Order(StringComparer.Ordinal))
            {
                found = true;
                var name = ValidAlias(Path.GetFileNameWithoutExtension(file)) ? Path.GetFileName(file) : "<alias>.key";
                Problem($"possible legacy client key: client/{name}");
            }
        }
        catch (DirectoryNotFoundException) { }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Console.WriteLine("  [--] Could not list old client keys; review client/*.key manually.");
        }
        if (found)
            Console.WriteLine("       Verify ownership and use. Remove only confirmed obsolete files.");
    }

    private static void CheckSystemGrants()
    {
        var file = Environment.GetEnvironmentVariable("DTSSH_SSH_AUTHORIZED_KEYS");
        if (string.IsNullOrEmpty(file))
        {
            // Old grants went to the OS profile, regardless of DTSSH_HOME and USERPROFILE.
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            file = Path.Combine(profile, ".ssh", "authorized_keys");
        }
        if (!Path.IsPathFullyQualified(file))
        {
            Console.WriteLine("  [--] Cannot locate ~/.ssh/authorized_keys; review it manually.");
            return;
        }
        try
        {
            PrivateFiles.RejectLink(file);
            var number = 0;
            var found = false;
            foreach (var line in File.ReadLines(file))
            {
                number++;
                if (!line.Contains("dtssh-client-", StringComparison.Ordinal)) continue;
                SshPublicKey key;
                try { key = SshPublicKey.Parse(line.Replace('\t', ' ')); }
                catch (DtsshException) { continue; }
                if (!key.Comment.StartsWith("dtssh-client-", StringComparison.Ordinal)) continue;
                found = true;
                Problem($"possible legacy system SSH grant {file}:{number} {key.Fingerprint}");
            }
            if (found)
                Console.WriteLine("       A comment is not proof. Verify each fingerprint against your records; remove only confirmed obsolete lines. Deleting a tunnel does not revoke SSH access.");
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or DtsshException)
        {
            Console.WriteLine("  [--] Could not check ~/.ssh/authorized_keys; review possible old --system-sshd grants manually.");
        }
    }

    private static async Task CheckSavedTunnelsAsync(List<SavedTunnel> saved, bool haveCli)
    {
        Console.WriteLine("\nTunnels on the signed-in devtunnel account:");
        if (!haveCli) { Console.WriteLine("  [--] not checked: the devtunnel CLI wasn't found"); return; }
        Console.WriteLine("  checking (each devtunnel call can take several seconds)...");

        // A list call can take ~10 s (emulated x64 CLI on Windows ARM64), so each gets its own limit.
        const int seconds = 45;
        var missing = false;
        var legacy = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var label in saved.Select(s => s.Label).Prepend(Discover.Label).Distinct())
        {
            DevtunnelCli.Listing listing;
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
                listing = await DevtunnelCli.ListWithStatusAsync(label, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is DtsshException or OperationCanceledException or System.ComponentModel.Win32Exception)
            {
                Console.WriteLine($"  [--] not checked: could not list {label} tunnels. Check your connection and `dtssh login`.");
                continue;
            }
            var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var unknown = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var tunnel in listing.Tunnels)
            {
                var id = DevtunnelCli.FullId(tunnel);
                present.Add(id);
                if (label != Discover.Label || Discover.Meta.TryDecode(tunnel.Description, out _)) continue;
                var (old, hasSeed, _) = Discover.Inspect(tunnel.Description);
                if (old) legacy.Add(id);
                else unknown.Add(id);
                try { SshInput.TunnelId(id); } catch (DtsshException) { id = "(invalid ID)"; }
                if (old)
                    Problem($"version-1 tunnel {id}: " +
                        (hasSeed ? "contains a shared SSH seed." : "obsolete pairing format."));
                else
                    Console.WriteLine($"  [--] tunnel {id}: unknown version; missing or unsupported host metadata.");
            }
            if (!listing.Complete)
                Console.WriteLine($"  [--] Incomplete {label} listing; cannot confirm missing tunnels.");
            else if (label == Discover.Label && legacy.Count == 0 && unknown.Count == 0 && saved.Count == 0)
                Console.WriteLine("  [ok] No version-1 tunnels found.");
            foreach (var s in saved.Where(s => s.Label == label))
            {
                if (label == Discover.Label && legacy.Contains(s.Id))
                {
                    Problem($"{s.What} points to an obsolete tunnel.");
                    Console.WriteLine($"       After upgrading: {s.Fix}.");
                }
                else if (unknown.Contains(s.Id))
                    Console.WriteLine($"  [--] Cannot verify {s.What} without current host metadata.");
                else if (present.Contains(s.Id))
                    Console.WriteLine($"  [ok] {s.What}");
                else if (listing.ConfirmsMissing(s.Id))
                {
                    missing = true;
                    Problem($"{s.What} is missing");
                    Console.WriteLine($"       Fix: {s.Fix}.");
                }
                else
                    Console.WriteLine($"  [--] Cannot confirm {s.What}; check the full tunnel ID and cluster.");
            }
        }
        if (legacy.Count > 0)
            Console.WriteLine("       Stop old hosts and services. Verify each tunnel ID before retiring it with `devtunnel delete <tunnel-id>`. Start a fresh host and re-pair.");
        if (missing)
            Console.WriteLine("  A missing tunnel has expired or been deleted, or belongs to a different devtunnel account.");
    }

    private static string Fingerprint(string publicKeyPath, string none)
    {
        if (!File.Exists(publicKeyPath)) return none;
        try { return SshPublicKey.Parse(PrivateFiles.ReadAllText(publicKeyPath).Trim()).Fingerprint; }
        catch (Exception e) { return $"unreadable ({e.Message})"; }
    }

    private static string? ReadId(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            var id = PrivateFiles.ReadAllText(path).Trim();
            SshInput.TunnelId(id);
            return id;
        }
        catch (Exception) { return null; }
    }

    // Counts lines the way dtssh host reads them, so a bad line shows up here first.
    private static string Approvals()
    {
        if (!File.Exists(HostAuthorizations.FilePath)) return "none";
        try
        {
            var count = 0;
            foreach (var line in PrivateFiles.ReadAllText(HostAuthorizations.FilePath).Split('\n'))
            {
                var trimmed = line.TrimEnd('\r');
                if (trimmed.Length == 0) continue;
                _ = SshPublicKey.Parse(trimmed);
                count++;
            }
            return count == 1 ? "1 client" : $"{count} clients";
        }
        catch (Exception e)
        {
            problems++;
            return $"[!!] {HostAuthorizations.FilePath} has a line dtssh can't read ({e.Message}); dtssh host won't start until it's fixed";
        }
    }
}
