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
            dtssh request — publish this client's public key for hosts to approve

            USAGE:
                dtssh request [--name NAME] [--new]

            Publishes this client's public key on your devtunnel account as a
            request; the private key stays on this machine. `dtssh discover` does
            this too. Hosts in automatic mode (the default) approve it within about
            a minute; a host started with --approval manual needs `dtssh approve`.

            Running it again updates the same request. If that request has expired
            or been deleted, it publishes a new one for the same key; hosts where
            this client is approved don't need to approve it again.

            OPTIONS:
                --name NAME   name hosts see in `dtssh requests` (default: this
                              computer's host name); hosts approve by fingerprint
                --new         publish a new request even if the saved one exists

            Prints the request ID, this client's fingerprint and the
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
        // Not on every host in manual mode: `dtssh approve` also lifts a revoke.
        Console.WriteLine(published.Replaced is null
            ? "On each host in manual mode that should let this client log in, run:"
            : "Hosts where this client is still approved don't need to approve it again.\n" +
              "On any other host in manual mode that should let this client log in, run:");
        Console.WriteLine($"    dtssh approve {id} --fingerprint {key.Fingerprint}");
        return 0;
    }

    internal sealed record PublishedRequest(string Id, string? Replaced, bool Created, bool Changed);

    // The saved request is replaced only when the account's list confirms it's gone; other
    // failures may just mean the CLI is signed out or offline. skipUnchanged avoids a slow
    // devtunnel update when the description already matches.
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
            dtssh requests — list client requests

            USAGE:
                dtssh requests

            Run on a host. Lists the client requests on your devtunnel account, one
            per line: REQUEST-ID  FINGERPRINT  NAME. Approved clients are listed too
            (see `dtssh approvals`); listing approves nothing. A host in automatic
            mode approves each request within about a minute, except revoked keys.

            Anyone who can use your devtunnel account can publish a request, with
            any name. Before approving one by hand, check its fingerprint on the
            client itself.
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
                Console.Error.WriteLine($"dtssh: skipped an invalid request: {e.Message}");
            }
        }
        if (tunnels.Count == 0) Console.WriteLine("dtssh: no requests found.");
        return invalid ? 1 : 0;
    }

    public static async Task<int> ApproveAsync(string[] args)
    {
        if (Help(args, """
            dtssh approve — approve a client on this host

            USAGE:
                dtssh approve <request-id> --fingerprint SHA256:...

            Run on a host. Adds the request's public key to this host's approved
            keys if it has exactly that fingerprint, so a renamed or swapped
            request can't be approved by mistake. Read the fingerprint on the
            client itself: `dtssh request` and `dtssh identity` print it.

            New logins from that client work right away, without restarting the
            host. Approving a revoked key also lets automatic approval include it
            again. Undo with `dtssh revoke`.
            """)) return 0;
        var flags = Flags.ParseStrict(args, 1, ["fingerprint"]);
        var id = flags.Arg(0) ?? throw new DtsshException("approve requires a request ID");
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

            Lists approved keys, one per line: FINGERPRINT  NAME, where NAME is the
            request's name when it was approved. Revoked keys follow; automatic
            approval never adds them back. To remove a key, pass its fingerprint
            to `dtssh revoke`.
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
            dtssh revoke — revoke a client on this host

            USAGE:
                dtssh revoke SHA256:...

            Run on a host. Removes an approved key by its fingerprint (see
            `dtssh approvals`) and blocks it from automatic approval, even while
            its request stays on the account. This also works for a request that
            isn't approved yet (see `dtssh requests`). New logins with the key fail
            right away; open SSH sessions stay open.

            Deleting the client's request revokes nothing: revoke the key on every
            host that approved it. `dtssh approve` allows it again.
            """)) return Task.FromResult(0);
        if (args.Length != 1) throw new DtsshException("revoke requires exactly one fingerprint");
        var removed = HostAuthorizations.Revoke(args[0], out var newlyBlocked);
        if (removed)
            Console.WriteLine($"dtssh: revoked {args[0]}; new logins using that key are denied, open sessions stay open.");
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
            first time. The private key stays on this machine. Hosts that approve
            clients manually check this fingerprint.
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
            dtssh host-key — print this host's fingerprint

            USAGE:
                dtssh host-key

            Run on the host. Prints the fingerprint of this host's SSH server key,
            creating the key the first time. `dtssh host` prints it too.

            Clients pass it to `dtssh pair --host-key`. Read it on the host or over
            a connection you already trust, not from the devtunnel account.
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

            Run on a client. Checks that the host key published for the tunnel has
            the fingerprint you give, then adds an alias to your SSH config and pins
            the key. No SSH state changes until the name and fingerprint check out.
            Unlike `dtssh discover`, it doesn't trust the key your devtunnel account
            publishes. Downloads the devtunnel CLI if missing.

            Get the tunnel ID from `dtssh discover --list` or the host's
            `dtssh host` output, and the fingerprint on the host from `dtssh host`
            or `dtssh host-key`. The host must also approve this client:
            automatically once `dtssh request` has published its key, or with
            `dtssh approve` on a host started with --approval manual.

            OPTIONS:
                --host-key FP   the host's fingerprint, read on the host (required)
                --alias NAME    SSH name; required unless the host publishes dt-
                                followed by letters, digits, '-' or '_'
                --replace       replace this alias's existing pairing, such as after
                                the host's key or tunnel changed; check the new
                                fingerprint on the host first
            """)) return 0;
        var flags = Flags.ParseStrict(args, 1, ["host-key", "alias"], "replace");
        var id = flags.Arg(0) ?? throw new DtsshException("pair requires a tunnel ID");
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
            throw new DtsshException("the tunnel has no valid version-2 host metadata; seed-based pairing is not supported");
        SshPublicKey.Parse(meta.HostPub).RequireFingerprint(expected);
        if (!flags.Has("alias") && !DiscoverCommand.IsDtsshAlias(meta.Alias))
            throw new DtsshException("choose an SSH name with --alias NAME; the host's published name isn't dt- followed by letters, digits, '-' or '_'");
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
        Console.WriteLine("The host must also approve this client: automatically once `dtssh request`");
        Console.WriteLine("has published its key, or with `dtssh approve` on a host started with");
        Console.WriteLine("--approval manual.");
        return 0;
    }

    private static async Task<EnrollmentRequest> ReadRequestAsync(string id) =>
        DecodeRequest(await DevtunnelCli.ShowRequiredAsync(id).ConfigureAwait(false));

    private static EnrollmentRequest DecodeRequest(CliTunnel tunnel)
    {
        if (tunnel.Labels?.Contains(EnrollmentRequest.Label) != true)
            throw new DtsshException("the tunnel is not a version-2 request");
        return EnrollmentRequest.Decode(tunnel.Description);
    }

    private static bool Help(string[] args, string text)
    {
        if (!args.Any(a => a is "-h" or "--help" or "help")) return false;
        Console.WriteLine(text);
        return true;
    }
}
