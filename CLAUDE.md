# AgentBroker

Native macOS Password Safe app with AI-agent access. Code map and conventions: `docs/AGENTS-BRIEF.md`.

- **Build and install** to /Applications: `tools/install.sh` (Release build, quits the running app, registers AutoFill, reopens). Pass an `.app` path to install an existing build.
- **Check** before committing: `swift test` and `python3 tools/check-prefs.py`. CI also builds the app unsigned.
- **Release**: `docs/RELEASING.md`. `tools/release.sh` refuses to run unless the tree is clean, pushed and green on CI.
- **Screenshots**: `tools/screenshots.sh`, never the inner `tools/shots/run.sh`: the wrapper keeps real database paths out of the images and restores the prefs.
- `App/AgentBroker.xcodeproj` is generated: edit `App/project.yml`, then `cd App && xcodegen generate`.
- Signed builds need `DEVELOPMENT_TEAM=5KJQP43K75` (`project.yml` leaves it empty for contributors).
