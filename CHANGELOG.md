# Changelog

All notable changes to this project are documented here. This file is generated
from [Conventional Commits](https://www.conventionalcommits.org) by
[git-cliff](https://git-cliff.org).
## [0.4.3] ([compare](https://github.com/bmiddha/devtunnel-ssh/compare/v0.4.2...v0.4.3)) - 2027-01-02

### 🐛 Bug Fixes

- *(cli)* Don't quote what devtunnel prints around a token reply ([788985b](https://github.com/bmiddha/devtunnel-ssh/commit/788985b5ae518371c9cb4bc4eed3ff0b7ed7b0d6))
- *(host)* Keep reconnecting after the Dev Tunnels SDK gives up ([c6775ae](https://github.com/bmiddha/devtunnel-ssh/commit/c6775aeb3bc5c1ab6fcd27f6b7728dae412e135d))


## [0.4.2] ([compare](https://github.com/bmiddha/devtunnel-ssh/compare/v0.4.1...v0.4.2)) - 2026-12-31

### 🐛 Bug Fixes

- *(service)* Finish a Linux uninstall before stopping the host ([953bbc6](https://github.com/bmiddha/devtunnel-ssh/commit/953bbc64043e39260f88e1b63508958e14202bf7))
- *(host)* Let a stop cancel a host that is still starting ([db5aa9e](https://github.com/bmiddha/devtunnel-ssh/commit/db5aa9e48c0385f13bf41052a54c88cf69a8a3a0))
- *(cli)* Clarify approval, discovery and connection messages ([f9d2691](https://github.com/bmiddha/devtunnel-ssh/commit/f9d269101c60f1dbddf40d2570fc01a16f2c947c))
- *(cli)* Don't hang when devtunnel leaves a process running ([9e05f03](https://github.com/bmiddha/devtunnel-ssh/commit/9e05f03c9a32d404b3ecfc7d5296e8d163e940fd))
- *(cli)* Walk the raw DACL and check inheritable entries in private directories ([0a4b8de](https://github.com/bmiddha/devtunnel-ssh/commit/0a4b8de87db358baa0e3137a6cc40bb52b7f5c95))
- *(installer)* Replace dtssh.exe in one step on Windows ([cebfa13](https://github.com/bmiddha/devtunnel-ssh/commit/cebfa13b61526bd7a0ac118660a0c7dcc0c1eef6))

### 🚜 Refactor

- *(cli)* Share one volume-root probe between Windows trust checks ([5b70f48](https://github.com/bmiddha/devtunnel-ssh/commit/5b70f48daa202b7ada59cba1aa2ec6d8300cc3a8))

### 📚 Documentation

- Clarify approval, upgrading, testing and the quickstart ([2b0330c](https://github.com/bmiddha/devtunnel-ssh/commit/2b0330c5b8f22528c4ece1fa4d7246610e2ad525))


## [0.4.1] ([compare](https://github.com/bmiddha/devtunnel-ssh/compare/v0.4.0...v0.4.1)) - 2026-12-18

### 🐛 Bug Fixes

- *(service)* Restart a running Linux host on reinstall ([27a8968](https://github.com/bmiddha/devtunnel-ssh/commit/27a8968b5ccdf973641918f8cecd717fc2d86456))
- *(service)* Reach the systemd user manager from dtssh SSH sessions ([5c8541b](https://github.com/bmiddha/devtunnel-ssh/commit/5c8541b379ab58d1007380f2c19c32ae7e26f958))
- *(service)* Check that systemd answers before rewriting the unit ([5c4ca21](https://github.com/bmiddha/devtunnel-ssh/commit/5c4ca21a283ae7b0bdf50d08150e7e842c72e569))
- *(service)* Register the WSL launcher before restarting the host ([9d906f2](https://github.com/bmiddha/devtunnel-ssh/commit/9d906f2c355cde8fa298b9434e664c4a0e5eae61))
- *(service)* Let a standard user install the Windows service ([ab21b0c](https://github.com/bmiddha/devtunnel-ssh/commit/ab21b0ce0cdd4e0f2c10638143bef9a669cc4bcf))
- *(host)* Retry moving a just-extracted portable OpenSSH into place ([d4aaed2](https://github.com/bmiddha/devtunnel-ssh/commit/d4aaed2013ef28fe55bd5442d5f27bc7a2590890))
- *(service)* Refuse a Windows task command line too long to start ([9bbe22b](https://github.com/bmiddha/devtunnel-ssh/commit/9bbe22b38d2375e1aae33f517ea94aedab06a27a))
- *(service)* Register a new Windows task before ending the old host ([33e5767](https://github.com/bmiddha/devtunnel-ssh/commit/33e57675c0094ecbcc0c4ac4609fc4206159a6af))
- *(service)* Don't let a new Windows host overwrite the old one's log ([b0c9d64](https://github.com/bmiddha/devtunnel-ssh/commit/b0c9d648c9e2dc6e84a74826295d6917bd53158f))
- *(service)* Don't start a Windows host after its task has ended ([221186b](https://github.com/bmiddha/devtunnel-ssh/commit/221186bb5dd6df2791923c4c261b1b75887c0e02))
- *(service)* Keep a Windows host's lock where service stop looks ([6f71b80](https://github.com/bmiddha/devtunnel-ssh/commit/6f71b80f456c0262912bcfd1218b4ceb7d02474f))
- *(service)* Restart a Windows host that exits ([df30acc](https://github.com/bmiddha/devtunnel-ssh/commit/df30accea3391aa3ea0f7ac31e5300a07c41c5f4))
- *(host)* Dispose the relay's management client after each run ([a015f10](https://github.com/bmiddha/devtunnel-ssh/commit/a015f1035e80e464b644fab88133d077e78eeba9))
- *(cli)* Check backing parent folders of Windows subst drives ([ef3745f](https://github.com/bmiddha/devtunnel-ssh/commit/ef3745f6f314de335ab5b3c6065cdcb027883d50))
- *(cli)* Accept data drive roots and name what makes a CLI untrusted ([8c33219](https://github.com/bmiddha/devtunnel-ssh/commit/8c332194470ff42a02be82c17fdd49e29c279f62))

### 🧪 Testing

- *(service)* Keep the legacy fixtures' processes pinned ([b53ac23](https://github.com/bmiddha/devtunnel-ssh/commit/b53ac2319f9a212d5b28c5ca851236ec032402d9))
- *(service)* End the replacement-failure test's fixtures with Stop ([2b4a0a0](https://github.com/bmiddha/devtunnel-ssh/commit/2b4a0a046afbf605a82e0c2864c2fe95110330ef))

### 👷 CI & Build

- Add a test step for the Task Scheduler smoke as a standard user ([1a045f9](https://github.com/bmiddha/devtunnel-ssh/commit/1a045f9bac21ff31810e88882d4017b2ad7aab41))
- Keep LF line endings in shell scripts and /bin/sh test fixtures ([b07bbb8](https://github.com/bmiddha/devtunnel-ssh/commit/b07bbb898703901b3ccae8cdb3864d9888d6760c))

### ⚙️ Miscellaneous

- Define code and release owners ([d5f90df](https://github.com/bmiddha/devtunnel-ssh/commit/d5f90df6b63250eba6b0e021e51df7121f4fea4f))


## [0.4.0] ([compare](https://github.com/bmiddha/devtunnel-ssh/compare/v0.3.0...v0.4.0)) - 2026-12-16

### 🚀 Features

- *(cli)* Make doctor exit 1 when it finds a problem ([e860437](https://github.com/bmiddha/devtunnel-ssh/commit/e860437e2d5a05682723bd417a15630e17d054cf))

### 🐛 Bug Fixes

- *(cli)* Refer to earlier dtssh versions in help ([40f7b96](https://github.com/bmiddha/devtunnel-ssh/commit/40f7b969dc8985296ebb823328df7ffb41460116))
- *(build)* Pin the .NET 10 SDK so NativeAOT embeds runtime 10.0.16 ([b760c90](https://github.com/bmiddha/devtunnel-ssh/commit/b760c90a87af10a385a741df83a7168db0961082))
- *(deps)* Update Microsoft.DevTunnels to 1.3.85 ([d42aab6](https://github.com/bmiddha/devtunnel-ssh/commit/d42aab6dd25940c87ae1b56897bc2b623f64819a))
- *(cli)* Verify devtunnel locations and roll back failed pairing writes ([d47834a](https://github.com/bmiddha/devtunnel-ssh/commit/d47834afa010beedfc5d4532ae6fad1f75fba799))
- *(service)* Unload stopped launch agents and use a fixed Windows launcher ([deffe76](https://github.com/bmiddha/devtunnel-ssh/commit/deffe76c9381a027e496341e457683c598787f2c))
- *(host)* Tie relay lifetime to sshd and verify reused tunnel access ([2e06ee5](https://github.com/bmiddha/devtunnel-ssh/commit/2e06ee5aee68b9493398e4c6661017e844602172))
- *(host)* Avoid the macOS process-start lock during supervisor shutdown ([0a0c527](https://github.com/bmiddha/devtunnel-ssh/commit/0a0c527566904d8f1d045f5f4db687d0531d4ad4))
- *(cli)* Say why a devtunnel call failed ([767f2f9](https://github.com/bmiddha/devtunnel-ssh/commit/767f2f96107ae196fd73934a510d8035218d019b))
- *(cli)* Check for a linked bin after chmod in the repair advice ([de2476d](https://github.com/bmiddha/devtunnel-ssh/commit/de2476d8d5b0eba36009453a1090b3d695ee6d4c))
- *(cli)* Verify pinned devtunnel downloads before installation ([06688b8](https://github.com/bmiddha/devtunnel-ssh/commit/06688b872b66b56f854c3310114e3d1f52f9a4eb))
- *(cli)* Tighten help text, errors and status messages ([8741a52](https://github.com/bmiddha/devtunnel-ssh/commit/8741a520a6849d0c3666317cb18e64d65808b422))
- *(host)* Follow process trees through other users' processes on macOS ([9f3bbcd](https://github.com/bmiddha/devtunnel-ssh/commit/9f3bbcd1a2ea42d48a37a080998d0f382799958e))
- *(cli)* Say what failed in devtunnel CLI errors ([04afa4a](https://github.com/bmiddha/devtunnel-ssh/commit/04afa4a9aa7bd8a9e443d3fcd5175c905d73cd35))
- *(installer)* Show the supported Windows host command ([387bbba](https://github.com/bmiddha/devtunnel-ssh/commit/387bbba6928fdae4f07960c2d0e518c6e94f5148))
- *(installer)* Replace dtssh while a Windows host is running ([c8eb1c4](https://github.com/bmiddha/devtunnel-ssh/commit/c8eb1c400a9c9a61350bc00a61f0faa6b8478580))
- Correct devtunnel installation link ([93118e8](https://github.com/bmiddha/devtunnel-ssh/commit/93118e873af3eaee2aa387933b2b1b6774ab7a58))
- *(host)* Restrict dedicated SSH logins to the hosting account ([e026350](https://github.com/bmiddha/devtunnel-ssh/commit/e0263504cd265220a51208342f344ee488686cda))
- *(unix)* Prevent orphaned workers from hanging command cancellation ([be12ee6](https://github.com/bmiddha/devtunnel-ssh/commit/be12ee65063262902815ecafe221f224f701260b))
- *(install)* Keep the PowerShell install going when doctor reports a problem ([e96f686](https://github.com/bmiddha/devtunnel-ssh/commit/e96f686e46a1ba1c8205ca79700766f467dad283))

### 🚜 Refactor

- Remove dead code and comments that narrate the code ([c55c8f6](https://github.com/bmiddha/devtunnel-ssh/commit/c55c8f6ba1e4990e146260853f77bde38d5c9811))
- Drop comments that narrate the devtunnel CLI wrapper ([72a5510](https://github.com/bmiddha/devtunnel-ssh/commit/72a5510101fd5c45f3dcf8fc7baf81ae3e4a7feb))

### 📚 Documentation

- Restore release installation instructions ([866bd9a](https://github.com/bmiddha/devtunnel-ssh/commit/866bd9ad37640b4b511390b3d267c00e168dd337))
- Rewrite the README for users and move reference material to docs/ ([33d9478](https://github.com/bmiddha/devtunnel-ssh/commit/33d94781b159f0273d9d071d170bb761124ad967))
- Describe the README and docs/ layout in the Copilot instructions ([a4c8db2](https://github.com/bmiddha/devtunnel-ssh/commit/a4c8db2cfe5ff2f248ee68ea2135fdeb2ba914fa))

### 🧪 Testing

- Count folders in no-change snapshots ([1fc5cff](https://github.com/bmiddha/devtunnel-ssh/commit/1fc5cff4da41153468d131ac2c64897f49946998))

### 👷 CI & Build

- Validate release inputs, pin actions and run xUnit tests ([a03c819](https://github.com/bmiddha/devtunnel-ssh/commit/a03c819bfdd9972c37cbf583e0f725037469c402))
- Attest release assets and require installer checksums ([311adee](https://github.com/bmiddha/devtunnel-ssh/commit/311adeed53e8abd9f027a3a7e931dfb80e516c71))
- Use the release app client ID to mint tokens ([3da4894](https://github.com/bmiddha/devtunnel-ssh/commit/3da48947f65a51fbf54bfc4e9a8bf7d5eaf41f59))
- Run the offline regression programs on every OS ([2af6db3](https://github.com/bmiddha/devtunnel-ssh/commit/2af6db37254776bc91bf88df28cc51252401ebbc))
- Lock application and test restores with the pinned SDK ([98545b7](https://github.com/bmiddha/devtunnel-ssh/commit/98545b76b89ca219c6daaff6c173e871a435ff14))
- Run real sshd, launchd and Task Scheduler checks ([42c05ae](https://github.com/bmiddha/devtunnel-ssh/commit/42c05ae71a14169b629bb2b1448753ba8c147874))

### ⚙️ Miscellaneous

- Tidy comments and service help copy ([81e2624](https://github.com/bmiddha/devtunnel-ssh/commit/81e2624be091dd63ac1e5c073ec711555438d735))


## [0.3.0] ([compare](https://github.com/bmiddha/devtunnel-ssh/compare/v0.2.4...v0.3.0)) - 2026-12-15

### 🚀 Features

- Approve the account's own requests and set up hosts in one step ([59304d8](https://github.com/bmiddha/devtunnel-ssh/commit/59304d8052c485921ffdd03d2aad851df0bacab3))

### 🐛 Bug Fixes

- Require host approval and pinned keys for SSH enrollment ([b6eb15e](https://github.com/bmiddha/devtunnel-ssh/commit/b6eb15efbfff43d89e0be2f82f598e3fa4f09cac))
- Recover from saved tunnels that expired or were deleted ([e5f9e31](https://github.com/bmiddha/devtunnel-ssh/commit/e5f9e314ccc51e46bd6fb60ed8495db844143b23))
- *(pair)* Require an explicit name outside the discovery namespace ([a1ca527](https://github.com/bmiddha/devtunnel-ssh/commit/a1ca527d9502426f36facfca61369210fa65d821))
- *(doctor)* Identify obsolete pairing state without changing it ([662b6ea](https://github.com/bmiddha/devtunnel-ssh/commit/662b6eab04e59a9e3b2811a19ae53d861450788e))
- *(discovery)* Keep uncertain lists from changing saved pairings ([bf0335d](https://github.com/bmiddha/devtunnel-ssh/commit/bf0335dfc0fdf59dd6bb2264e81f612c1a567a5c))
- *(pair)* Bootstrap the tunnel CLI before looking up a host ([034fc9c](https://github.com/bmiddha/devtunnel-ssh/commit/034fc9c1080c9c92a68cdfee9863cc8c3e48750b))
- *(discovery)* Preserve saved routes on partial host listings ([98fe78d](https://github.com/bmiddha/devtunnel-ssh/commit/98fe78d61de1f68530712e2fd2fca371b5fdd528))
- *(discovery)* Plan pairing updates from one snapshot ([2acf5b3](https://github.com/bmiddha/devtunnel-ssh/commit/2acf5b38e7782eea8b92af7a2236619257573431))
- *(discovery)* Let an offline tunnel's pairing follow its host ([7c7772e](https://github.com/bmiddha/devtunnel-ssh/commit/7c7772e4acf4a5a1170ec8f0d4f17a1ea3b77432))
- *(discovery)* Give each alias one tunnel and keep refused claims from releasing pairings ([0c2fe36](https://github.com/bmiddha/devtunnel-ssh/commit/0c2fe36b429a09b4fbf66fec87d9f9c99483b077))
- *(discovery)* Preserve listed holders and apply moves before reassignment ([dcc138e](https://github.com/bmiddha/devtunnel-ssh/commit/dcc138ec86956f8cbd075c6eec73c04b89db3d7d))
- *(discovery)* Explain how to handle tunnels without descriptions ([a048608](https://github.com/bmiddha/devtunnel-ssh/commit/a048608532e53a7a2486d8e162c6ce4cff369670))


## [0.2.4] ([compare](https://github.com/bmiddha/devtunnel-ssh/compare/v0.2.3...v0.2.4)) - 2026-12-03

### 🐛 Bug Fixes

- Skip the devtunnel CLI's welcome banner in JSON replies ([36a909b](https://github.com/bmiddha/devtunnel-ssh/commit/36a909b9befdd663371452200c5002bbf001450f))
- Give the processes dtssh runs an empty stdin ([c03cf31](https://github.com/bmiddha/devtunnel-ssh/commit/c03cf31ad3974743dd748a376786d99b615c0e89))
- *(host)* Reject unknown options ([bb6ffc5](https://github.com/bmiddha/devtunnel-ssh/commit/bb6ffc5792aeb64675e569be2f700dee3bdf819f))

### 👷 CI & Build

- Notify and label released PRs as the release bot ([472e103](https://github.com/bmiddha/devtunnel-ssh/commit/472e1034947b15576cd7d0e21463394d1a6d98f1))


## [0.2.3] ([compare](https://github.com/bmiddha/devtunnel-ssh/compare/v0.2.2...v0.2.3)) - 2026-10-31

### 🐛 Bug Fixes

- Clean up host shutdown handlers ([36167d7](https://github.com/bmiddha/devtunnel-ssh/commit/36167d7e3251d78c91af92c0da51fc0875ee4ef0))
- *(service)* Preserve tunnel ID parameter and fix task description encoding ([ea87b7e](https://github.com/bmiddha/devtunnel-ssh/commit/ea87b7e52185f157a31cdf66d236eba368ea6821))


## [0.2.2] ([compare](https://github.com/bmiddha/devtunnel-ssh/compare/v0.2.1...v0.2.2)) - 2026-09-15

### 🐛 Bug Fixes

- Reap proxy sessions and hide Windows services ([2f0a200](https://github.com/bmiddha/devtunnel-ssh/commit/2f0a200c48967d662c5487618cdc55f550214246))
- *(proxy)* Bound setup and reap cancelled helpers ([590a679](https://github.com/bmiddha/devtunnel-ssh/commit/590a67966f7539b281b4b31c5f4259a4556a6087))
- *(proxy)* Stop when the SSH parent exits ([692fea7](https://github.com/bmiddha/devtunnel-ssh/commit/692fea79bcde11108a27b5753d933dabfbafd379))


## [0.2.1] ([compare](https://github.com/bmiddha/devtunnel-ssh/compare/v0.2.0...v0.2.1)) - 2026-09-01

### 🐛 Bug Fixes

- *(proxy)* Close leaked relay sessions ([d1c3f3c](https://github.com/bmiddha/devtunnel-ssh/commit/d1c3f3cb71b5fd79883995d8d07f96f033e2105b))


## [0.2.0] ([compare](https://github.com/bmiddha/devtunnel-ssh/compare/v0.1.0...v0.2.0)) - 2026-08-04

### 🚀 Features

- *(host)* Download portable OpenSSH on Windows ([3246aa3](https://github.com/bmiddha/devtunnel-ssh/commit/3246aa3167dbea7ca1212a8de25959dab0948b61))

### 🐛 Bug Fixes

- *(installers)* Resolve "latest" via the releases API (incl. pre-releases) ([ae1d5eb](https://github.com/bmiddha/devtunnel-ssh/commit/ae1d5eb623870c0ff5f2af2c002390d33e7b6087))
- *(host)* Suppress Windows SSH session consoles ([d239ac7](https://github.com/bmiddha/devtunnel-ssh/commit/d239ac7c4c41dec60e37e705b01e4f76194442e6))

### 👷 CI & Build

- Push the release tag with the App token ([fdbea88](https://github.com/bmiddha/devtunnel-ssh/commit/fdbea883f7be3e413b3ffcf94cfc48a87632b2b0))

### ⚙️ Miscellaneous

- Bump the nuget group with 1 update ([e67aaa5](https://github.com/bmiddha/devtunnel-ssh/commit/e67aaa555c67ba746011fe60cb67e43a8cd70298))


## [0.1.0] - 2026-07-11

### Dtssh

- Seamless SSH over Microsoft Dev Tunnels ([11d73c8](https://github.com/bmiddha/devtunnel-ssh/commit/11d73c8d1120a387c489ef849877cb909068d2c0))


<!-- generated by git-cliff -->
