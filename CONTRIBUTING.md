# Contributing

Thanks for your interest. Bug reports, fixes and ideas are welcome.

## Before you start

- **Security issues:** don't open an issue; see [SECURITY.md](SECURITY.md).
- **Bugs:** open an issue with the macOS version, the AgentBroker version, what you did,
  what happened and what you expected. Never include real passwords or databases; use a
  test database.
- **Features:** open an issue first to discuss it, so the work fits before you write it.

## Building and testing

See [Building](README.md#building) in the README. In short:

```sh
swift test                        # the core library: file format, crypto, agent protocol, tokens
tools/set-team.sh YOURTEAMID      # once, for signed builds (AutoFill, Touch ID)
cd App && xcodegen generate && xcodebuild -project AgentBroker.xcodeproj -scheme AgentBroker build
```

The Xcode project is generated from `App/project.yml`: edit that, not the `.xcodeproj`.

## Pull requests

- Keep each pull request to one change, with a clear description of what and why.
- Add or update tests for anything in the core library, and make sure `swift test` passes.
- Database compatibility matters: changes to reading or writing `.psafe3` must keep files
  opening in Password Safe on Windows (the README's Verification section explains the
  cross-checks).
- Anything that touches secrets, approvals, tokens or the access log gets extra scrutiny:
  explain the security impact in the pull request.
- Use British English in the interface and docs.
- By contributing you agree your work is released under the [Artistic License 2.0](LICENSE).
