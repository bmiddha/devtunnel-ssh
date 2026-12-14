using Dtssh.Auth;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Json;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Commands;

internal static class EnrollmentCommands
{
    internal static string RequestPath => Path.Combine(Paths.ClientDir(), "enrollment-v2.tunnel");

    public static async Task<int> RequestAsync(string[] args)
    {
        if (Help(args, """
            dtssh request — ask hosts to let this client log in

            USAGE:
                dtssh request [--name NAME] [--new]

            Publishes this client's public key on your devtunnel account, so hosts
            can approve it. The private key never leaves this machine.
            `dtssh discover` does this too, as part of setting up every host.

            Hosts in automatic mode (the default) approve requests on their own
            account within about a minute. A host started with --approval manual
            approves nothing by itself: it decides, with `dtssh approve`.

            Running it again updates the same request, for example to rename it.
            If that request has expired or been deleted, it publishes a new one
            for the same key; hosts that approved this client still allow it.

            OPTIONS:
                --name NAME   label that hosts see in `dtssh requests` (default:
                              this computer's host name). Hosts approve by
                              fingerprint, so the name is only a hint.
                --new         publish a new request even if the saved one still
                              exists

            Prints the request ID, this client's fingerprint and the exact
            `dtssh approve` command for hosts in manual mode.
            """)) return 0;
        var flags = Flags.Parse(args, "new");
        var name = flags.Str("name", Cli.Hostname());
        SshInput.Name(name);
        var pair = await KeyStore.EnsureClientIdentityAsync().ConfigureAwait(false);
        var key = SshPublicKey.Parse(pair.ReadPublicKey());
        _ = new EnrollmentRequest(name, key.Line).Encode();
        _ = await DevtunnelCli.EnsureBinaryAsync().ConfigureAwait(false);
        var published = await PublishRequestAsync(name, key, flags.Bool("new", false), skipUnchanged: false)
            .ConfigureAwait(false);
        var id = published.Id;
        if (published.Replaced is not null)
            Console.WriteLine($"dtssh: saved request {published.Replaced} is no longer on your devtunnel account (it expired or was deleted).");
        Console.WriteLine(published.Created
            ? $"dtssh: published request {id} for this client."
            : $"dtssh: updated request {id} for this client.");
        Console.WriteLine($"Client fingerprint: {key.Fingerprint}");
        Console.WriteLine("Hosts in automatic mode (the default) let this client log in within about a minute.");
        Console.WriteLine(published.Replaced is null
            ? "On each host started with --approval manual that should let this client log in, run:"
            : "Hosts that already approved this client still allow it. On any other host started with --approval manual, run:");
        Console.WriteLine($"    dtssh approve {id} --fingerprint {key.Fingerprint}");
        return 0;
    }

    internal sealed record PublishedRequest(string Id, string? Replaced, bool Created, bool Changed);

    // Publishes this client's public-key request, or updates the saved one. A saved record is
    // replaced only when the account's own list confirms it's gone, not after any failure:
    // the CLI may just be signed out or offline. With skipUnchanged, a saved record that
    // already says the same thing is left alone, saving a slow devtunnel call.
    internal static async Task<PublishedRequest> PublishRequestAsync(
        string name, SshPublicKey key, bool forceNew, bool skipUnchanged, CancellationToken ct = default)
    {
        var description = new EnrollmentRequest(name, key.Line).Encode();
        using var gate = PrivateFiles.Lock(RequestPath + ".lock");

        string? replaced = null;
        if (!forceNew && File.Exists(RequestPath))
        {
            var id = PrivateFiles.ReadAllText(RequestPath).Trim();
            CliTunnel? saved = null;
            DtsshException? unreadable = null;
            try { saved = await DevtunnelCli.ShowRequiredAsync(id, ct).ConfigureAwait(false); }
            catch (DtsshException e) { unreadable = e; }
            if (saved is not null)
            {
                var previous = DecodeRequest(saved);
                if (previous.PublicKey != key.Line)
                    throw new DtsshException("saved request no longer matches this client's key; review it before creating a replacement with `dtssh request --new`");
                if (skipUnchanged && saved.Description == description)
                    return new PublishedRequest(id, null, Created: false, Changed: false);
                await DevtunnelCli.UpdateDescriptionAsync(id, description, ct).ConfigureAwait(false);
                return new PublishedRequest(id, null, Created: false, Changed: true);
            }
            if (!await DevtunnelCli.IsConfirmedMissingAsync(id, EnrollmentRequest.Label, ct).ConfigureAwait(false))
                throw new DtsshException(
                    $"{unreadable!.Message}\nIf saved request {id} has expired or been deleted, publish a new one with `dtssh request --new`.");
            replaced = id;
        }

        var created = await DevtunnelCli.CreateRecordAsync(new[] { EnrollmentRequest.Label }, description, ct: ct)
            .ConfigureAwait(false);
        PrivateFiles.WriteAllText(RequestPath, created + "\n");
        return new PublishedRequest(created, replaced, Created: true, Changed: true);
    }

    public static async Task<int> RequestsAsync(string[] args)
    {
        if (Help(args, """
            dtssh requests — list clients asking to log in

            USAGE:
                dtssh requests

            Run on a host. Lists every client request on your devtunnel account,
            one per line: REQUEST-ID  FINGERPRINT  NAME. Listing approves nothing,
            and clients that are already approved are listed too (see
            `dtssh approvals`). A host in automatic mode approves each of these
            within about a minute, except keys revoked on it.

            Anyone who can use your devtunnel account can publish a request, with
            any name. Before approving one by hand, check its fingerprint against
            the one shown on the client itself.
            """)) return 0;
        _ = await DevtunnelCli.EnsureBinaryAsync().ConfigureAwait(false);
        var tunnels = await DevtunnelCli.ListByLabelAsync(EnrollmentRequest.Label).ConfigureAwait(false);
        var invalid = false;
        foreach (var tunnel in tunnels)
        {
            try
            {
                var id = DevtunnelCli.FullId(tunnel);
                SshInput.TunnelId(id);
                var request = EnrollmentRequest.Decode(tunnel.Description);
                Console.WriteLine($"{id}  {SshPublicKey.Parse(request.PublicKey).Fingerprint}  {request.Name}");
            }
            catch (DtsshException e)
            {
                invalid = true;
                Console.Error.WriteLine($"dtssh: skipped an invalid public-key request: {e.Message}");
            }
        }
        if (tunnels.Count == 0) Console.WriteLine("dtssh: no public-key requests found.");
        return invalid ? 1 : 0;
    }

    public static async Task<int> ApproveAsync(string[] args)
    {
        if (Help(args, """
            dtssh approve — let a client log in to this host

            USAGE:
                dtssh approve <request-id> --fingerprint SHA256:...

            Adds the client's public key to this host's approved keys. Get the
            fingerprint from the client's own screen: `dtssh request` prints it
            with the request ID, and `dtssh identity` prints it too. dtssh checks
            that the request's key has exactly that fingerprint, so a renamed or
            swapped request can't be approved by mistake.

            New SSH logins from that client work right away, without restarting
            the host. Undo it with `dtssh revoke`. Approving a client that was
            revoked also lets automatic approval include it again.
            """)) return 0;
        var flags = Flags.ParseStrict(args, 1, ["fingerprint"]);
        var id = flags.Arg(0) ?? throw new DtsshException("approve requires a request id");
        SshInput.TunnelId(id);
        if (!flags.Has("fingerprint"))
            throw new DtsshException("approve requires --fingerprint SHA256:..., the fingerprint shown on the client");
        var fingerprint = flags.Str("fingerprint");
        SshPublicKey.ValidateFingerprint(fingerprint);
        _ = await DevtunnelCli.EnsureBinaryAsync().ConfigureAwait(false);
        var request = await ReadRequestAsync(id).ConfigureAwait(false);
        var added = HostAuthorizations.Approve(request.PublicKey, fingerprint, request.Name, out var unblocked);
        Console.WriteLine($"dtssh: {fingerprint} {(added ? "approved on this host" : "already approved on this host")}.");
        if (unblocked) Console.WriteLine("dtssh: it was revoked before; that block is lifted.");
        return 0;
    }

    public static Task<int> ApprovalsAsync(string[] args)
    {
        if (Help(args, """
            dtssh approvals — list clients approved on this host

            USAGE:
                dtssh approvals

            Lists each approved key, one per line: FINGERPRINT  NAME. The name is
            the one its request had when it was approved. To remove one, pass its
            fingerprint to `dtssh revoke`. Revoked keys are listed after them:
            automatic approval never adds those back.
            """)) return Task.FromResult(0);
        var keys = HostAuthorizations.List();
        foreach (var key in keys) Console.WriteLine($"{key.Fingerprint}  {key.Comment}");
        if (keys.Count == 0) Console.WriteLine("dtssh: no client keys approved on this host.");
        var blocked = HostAuthorizations.ListBlocked();
        if (blocked.Count > 0)
        {
            Console.WriteLine("\nRevoked (automatic approval skips these; `dtssh approve` allows one again):");
            foreach (var block in blocked) Console.WriteLine($"{block.Fingerprint}  {block.Name}");
        }
        return Task.FromResult(0);
    }

    public static Task<int> RevokeAsync(string[] args)
    {
        if (Help(args, """
            dtssh revoke — stop a client logging in to this host

            USAGE:
                dtssh revoke SHA256:...

            Removes one approved key from this host, by its fingerprint (see
            `dtssh approvals`). New logins with that key fail right away; SSH
            sessions already open stay open. Revoke it on every host that approved
            it: deleting the client's request revokes nothing.

            The key also stays blocked from automatic approval, even though its
            request is still on the account. That works for a request that hasn't
            been approved yet too (see `dtssh requests`). To allow the key again,
            approve it explicitly with `dtssh approve`.
            """)) return Task.FromResult(0);
        if (args.Length != 1) throw new DtsshException("revoke requires exactly one fingerprint");
        var removed = HostAuthorizations.Revoke(args[0], out var newlyBlocked);
        if (removed)
            Console.WriteLine($"dtssh: revoked {args[0]}; new logins using that key are denied. Existing sessions are unchanged.");
        else if (newlyBlocked)
            Console.WriteLine($"dtssh: {args[0]} wasn't approved on this host; it's now blocked from automatic approval.");
        else
            Console.WriteLine($"dtssh: {args[0]} was already revoked on this host.");
        return Task.FromResult(0);
    }

    public static async Task<int> IdentityAsync(string[] args)
    {
        if (Help(args, """
            dtssh identity — show this client's SSH key

            USAGE:
                dtssh identity

            Prints this client's public key and fingerprint, creating the key the
            first time. The private key stays on this machine. Hosts check this
            fingerprint before approving the client.
            """)) return 0;
        var pair = await KeyStore.EnsureClientIdentityAsync().ConfigureAwait(false);
        var key = SshPublicKey.Parse(pair.ReadPublicKey());
        Console.WriteLine(key.Line);
        Console.WriteLine(key.Fingerprint);
        return 0;
    }

    public static async Task<int> HostKeyAsync(string[] args)
    {
        if (Help(args, """
            dtssh host-key — show this host's fingerprint

            USAGE:
                dtssh host-key

            Run on the host. Prints the fingerprint of the key that this host's SSH
            server uses, creating the key the first time. `dtssh host` prints it too.

            Clients need it for `dtssh pair --host-key`. Read it here, at the
            host's own screen or over a connection you already trust, not from
            anything the devtunnel account supplies.
            """)) return 0;
        var pair = await KeyStore.EnsureHostKeyAsync().ConfigureAwait(false);
        Console.WriteLine(SshPublicKey.Parse(pair.ReadPublicKey()).Fingerprint);
        return 0;
    }

    public static async Task<int> PairAsync(string[] args, Func<CancellationToken, Task<string>>? ensureCli = null)
    {
        if (Help(args, """
            dtssh pair — set up `ssh <alias>` for one host

            USAGE:
                dtssh pair <tunnel-id> --host-key SHA256:... [--alias NAME] [--replace]

            Checks the host key published for that tunnel against the fingerprint
            you give, then adds an alias to your SSH config and pins the key.
            Lookup installs the devtunnel CLI if missing. No SSH state is written
            before name and fingerprint checks. This is the stricter alternative to
            `dtssh discover`, which pins the key your devtunnel account publishes.

            Get the tunnel ID from `dtssh discover --list` or the host's
            `dtssh host` output. Get the fingerprint on the host itself, from
            `dtssh host` or `dtssh host-key`. Pairing doesn't let you log in by
            itself: the host must also approve this client, automatically once
            `dtssh request` has published its key, or with `dtssh approve` on a
            host started with --approval manual.

            OPTIONS:
                --host-key FP   the host's fingerprint, read on the host (required)
                --alias NAME    choose the SSH name; required unless the host suggests
                                dt- followed by letters, digits, '-' or '_'
                --replace       replace this alias's existing pairing, such as after
                                the host's key or tunnel changed; check the new
                                fingerprint on the host first
            """)) return 0;
        var flags = Flags.ParseStrict(args, 1, ["host-key", "alias"], "replace");
        var id = flags.Arg(0) ?? throw new DtsshException("pair requires a tunnel id");
        SshInput.TunnelId(id);
        if (!flags.Has("host-key"))
            throw new DtsshException("pair requires --host-key SHA256:..., the fingerprint shown on the host");
        var expected = flags.Str("host-key");
        SshPublicKey.ValidateFingerprint(expected);
        if (flags.Has("alias")) SshInput.Alias(flags.Str("alias"));
        var binary = await (ensureCli ?? DevtunnelCli.EnsureBinaryAsync)(default).ConfigureAwait(false);
        var tunnel = await DevtunnelCli.ShowRequiredAsync(id, binary: binary).ConfigureAwait(false);
        if (tunnel.Labels?.Contains(Discover.Label) != true ||
            !Discover.Meta.TryDecode(tunnel.Description, out var meta))
            throw new DtsshException("pair requires valid, seed-free version-2 host metadata; legacy pairing is not supported");
        SshPublicKey.Parse(meta.HostPub).RequireFingerprint(expected);
        if (!flags.Has("alias") && !DiscoverCommand.IsDtsshAlias(meta.Alias))
            throw new DtsshException("choose an SSH name with --alias NAME; only dt- names without dots can be used by default");
        var entry = new SshConfigFile.Entry
        {
            Alias = flags.Str("alias", meta.Alias),
            User = meta.User,
            Port = meta.Port,
            TunnelId = DevtunnelCli.FullId(tunnel),
            IdentityFile = KeyStore.ClientIdentityPath,
            HostPublicKey = meta.HostPub,
            DtsshBin = Cli.SelfPath(),
        };
        entry.Validate();
        var client = await KeyStore.EnsureClientIdentityAsync().ConfigureAwait(false);
        entry.Install(flags.Bool("replace", false));
        Console.WriteLine($"dtssh: paired {entry.Alias} with verified host {expected}.");
        Console.WriteLine($"Client fingerprint: {SshPublicKey.Parse(client.ReadPublicKey()).Fingerprint}");
        Console.WriteLine("The host must also approve this client before SSH login is possible:");
        Console.WriteLine("automatically once `dtssh request` has published it, or with `dtssh approve`");
        Console.WriteLine("on a host started with --approval manual.");
        return 0;
    }

    private static async Task<EnrollmentRequest> ReadRequestAsync(string id) =>
        DecodeRequest(await DevtunnelCli.ShowRequiredAsync(id).ConfigureAwait(false));

    private static EnrollmentRequest DecodeRequest(CliTunnel tunnel)
    {
        if (tunnel.Labels?.Contains(EnrollmentRequest.Label) != true)
            throw new DtsshException("the tunnel is not a version-2 public-key request");
        return EnrollmentRequest.Decode(tunnel.Description);
    }

    private static bool Help(string[] args, string text)
    {
        if (!args.Any(a => a is "-h" or "--help" or "help")) return false;
        Console.WriteLine(text);
        return true;
    }
}
