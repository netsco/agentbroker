# Releasing

Signed with Developer ID (team `5KJQP43K75`) and notarised. The notary credentials live in the
login keychain as the `agentbroker-notary` profile; set it up once with:

    xcrun notarytool store-credentials agentbroker-notary --apple-id YOU --team-id 5KJQP43K75

(app-specific password from appleid.apple.com).

## Steps

0. If the release changes agent access (the bridge, approvals, git helper, proxy, SSH agent),
   install the build (`tools/install.sh`) and run `tools/e2e-credentials.sh`: all checks must
   pass. It's the only test of the app side (sockets, prompts, signing) and runs against local
   targets only; you approve its prompts.
1. Bump `MARKETING_VERSION` and `CURRENT_PROJECT_VERSION` in `App/project.yml`; commit and push.
2. Wait for the `tests` workflow to go green for that commit (`gh run watch`).
3. `zsh tools/release.sh 5KJQP43K75`
   - Preflight: clean tree, HEAD pushed, `swift test`, `tools/check-prefs.py`, CI green for HEAD.
     If GitHub has no macOS runner free and the run was cancelled, rerun it (`gh run rerun`);
     use `--force` only as a last resort.
   - Then archive, Developer ID export, notarise, staple and zip into `App/build-dist/`
     (`AgentBroker-X.zip` plus `.sha256`).
4. Write notes to `.scratch/release-notes-X.md`, then
   `gh release create vX App/build-dist/AgentBroker-X.zip App/build-dist/AgentBroker-X.zip.sha256 --title "AgentBroker X" --notes-file .scratch/release-notes-X.md`
   The in-app updater takes the first `.zip` asset of the latest release.
5. `tools/install.sh App/build-dist/export/AgentBroker.app` to run the notarised build yourself.

## Screenshots

`tools/screenshots.sh` retakes `docs/screenshots/light` and `dark` (list: `docs/SCREENSHOTS.md`).

## Browser extension key

The Chrome extension's ID comes from the public `key` in `Browser/extension/manifest.json`.
The matching private key (only needed to pack a `.crx`) is kept outside the repo at
`~/.config/agentbroker/chrome-extension-key.pem`.
