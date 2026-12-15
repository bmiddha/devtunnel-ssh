# Copilot instructions for dtssh

`dtssh` makes `ssh <alias>` work through a Microsoft Dev Tunnel
without publishing private keys: clients publish only public keys, which hosts
approve automatically or explicitly. It's a single **.NET 10 NativeAOT** CLI
(single self-contained binary).

## Project layout
- `Dtssh.csproj` — `<Version>` (line ~16) is the **single source of truth** for the
  version; a `SetGitRevision` MSBuild target appends the git short SHA to
  `InformationalVersion`. `PublishAot=true`.
- `src/Program.cs` — entry point + command dispatch; `Program.Version` reads
  `AssemblyInformationalVersionAttribute`.
- `src/Commands/` — `login`, `host`, `proxy`, `discover`/client, `service`.
- `src/` also: `Connections/` (Dev Tunnels SDK in-process host+client),
  `Keys/`, `Ssh/`, `Discovery/`, `Service/`, `Wsl/`, `Json/`, `Auth/`, `Infra/`.
- `scripts/install-release.{sh,ps1}` — the only installers (download from GitHub
  Releases + checksum). The `.ps1` is cross-platform (PS 5.1 + PS 7 on any OS).
- `.github/workflows/` — `build.yml` (reusable matrix build), `release.yml`
  (dispatch: git-cliff version bump → opens a `chore(release)` PR),
  `release-publish.yml` (on release-PR merge: tag → build → publish),
  `conventional.yml` (PR check).
- `README.md` is for users: install, getting started, everyday tasks and
  migration. Reference material lives in `docs/`: `trust.md`, `service.md`,
  `upgrading.md`, `troubleshooting.md`, `commands.md`, `how-it-works.md` and
  `development.md`. Don't name a page `docs/security.md`: GitHub treats it as
  the repository's security policy.
  Keep the README short and link to `docs/`. Release notes link to the README
  anchor `#migration-from-seed-based-pairing`, so keep that heading.
- Update the README or `docs/` page that covers a behavior when you change it,
  along with the command's `--help` text.

## NativeAOT rules (important)
- All JSON must go through the source-gen `DtsshSerializerContext` (`src/Json/`);
  no reflection-based serialization.
- The Dev Tunnels SDK isn't AOT-safe by default: its JSON options are patched with
  a source-gen context, `.config/TrimmerRoots.xml` preserves the SSH assemblies, and
  polymorphic tunnel-endpoint types are explicitly registered. Don't remove these.
- Expect IL2104/IL3053 trim/AOT warnings from the SDK — those are known, not errors.
- Build/publish: `dotnet publish -c Release -r <rid> -p:PublishAot=true`.

## Conventions
- **Commits: Conventional Commits**, enforced on PRs. Types map to emoji
  changelog groups (via `.config/cliff.toml`):
  `feat:` 🚀, `fix:` 🐛, `perf:` ⚡, `refactor:` 🚜, `docs:` 📚, `test:` 🧪,
  `ci:`/`build:` 👷, `style:` 🎨, `chore:`/`revert:` ⚙️. The repo does **not**
  squash-merge — each commit feeds the git-cliff changelog
  (`.config/cliff.toml` → `CHANGELOG.md`). Make normal per-change commits and push
  non-force; do not rewrite history.
- End commit messages with the `Co-authored-by: Copilot <...>` trailer.
- Bump releases via the `release` workflow, never by hand-editing versions in code.
- Validate workflow changes with `actionlint`.

## Design notes
- Client private keys stay on their client. Version-2 discovery and enrollment
  metadata carry only public data. Reject older metadata; do not restore seed-based pairing.
- Keys reach `host/approved_keys` only through the host's approval mode: automatic
  approval of the devtunnel account's own requests (the default, which trusts the
  account for ease of use), or explicit local approval by fingerprint. Do not
  import legacy `authorized_keys` or reset approvals on startup.
- `sshd` binds to loopback; only its configured port may be forwarded. Only the
  dedicated server is supported; `--system-sshd` is rejected.
- `pair --host-key` verifies a host fingerprint read outside tunnel metadata;
  automatic pairing may instead pin the key the account publishes. Either way,
  pins never self-heal from metadata; replacement needs an explicit re-pair.
- Tests use a local fake devtunnel CLI and isolated `DTSSH_HOME` plus
  `DTSSH_SSH_CONFIG`. Do not test against ordinary SSH state or live resources.
- The `devtunnel` CLI is used only for login/tunnel-create/token issuance and is
  auto-downloaded; tunnel host+client connections run in-process via the SDK.
