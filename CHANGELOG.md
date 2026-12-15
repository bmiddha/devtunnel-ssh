# Changelog

All notable changes to this project are documented here. This file is generated
from [Conventional Commits](https://www.conventionalcommits.org) by
[git-cliff](https://git-cliff.org).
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
