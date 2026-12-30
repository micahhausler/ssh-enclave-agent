---
name: release
description: Cut an ssh-enclave-agent release - bump Version.swift, tag, publish a source-only GitHub release, and update the Homebrew formula. Use when I say "release", "cut a release", "ship vX.Y.Z", or "tag vX.Y.Z".
---

# Release ssh-enclave-agent

A release is a `vX.Y.Z` tag on `main`, a GitHub release, and a Homebrew formula that builds that release from source.
`scripts/release.sh` does the tag, release, and formula PR; this skill wraps it with the version bump and the checks around it.

The release carries no binaries, only `ssh-enclave-agent-X.Y.Z.tar.gz` (`git archive` of the tagged commit, which the formula builds), `BUILD-INFO.txt` (commit, toolchain versions, and the sha256 of the `scripts/build.sh` binary), and their `SHA256SUMS`.
Releases are cut from a Mac and published as me, never from CI.

## Steps

1. **Pick the version.**
   Use the version I gave; otherwise show the latest tag (`git tag --sort=-v:refname | head -1`) and the commits since it, propose the next semver, and wait for my answer.

2. **Bump `Sources/EnclaveAgent/Version.swift`.**
   Skip this when `main` already says the version.
   Otherwise, on `main` in the main checkout, matching `origin/main` with a clean tree, set `enclaveAgentVersion` to the version, run `swift build` and `swift test`, and commit `ssh-enclave-agent: version X.Y.Z`.
   Version bumps go straight to `main`, not through a PR.
   Show me the commit's `git show --stat`, push `main` after my yes, and wait for the `test` run on that commit to pass.

3. **Dry run.**
   In the main checkout, `git checkout main` and `git pull --ff-only`, then run `scripts/release.sh --dry-run X.Y.Z`.
   It must finish with no warnings.
   Show me the `BUILD-INFO.txt` and `SHA256SUMS` it printed and the last lines of its output.

4. **Release.**
   After my yes, run `scripts/release.sh X.Y.Z`.
   It pushes the tag as me, creates the release, checks the uploaded source tarball's sha256, and opens the formula PR through gh-bot, which may ask for the bot key's passphrase.
   Report the release URL and the formula PR URL.
   Ask me to approve the formula PR; it merges itself once CI passes, or I merge it by hand where auto-merge is off.
   If it fails after pushing the tag, stop and report what exists (tag, release, assets, formula branch); don't delete a pushed tag or release without my say-so.

5. **Verify the formula.**
   After I say the formula PR is merged, run these and show the output:

   ```
   brew update
   brew upgrade ssh-enclave-agent
   brew test ssh-enclave-agent
   ssh-enclave-agent --version
   ```

   Then restart the agent with `launchctl kickstart -k gui/$(id -u)/com.micahhausler.ssh-enclave-agent`, after asking me.
   On a Mac without the tap, `brew tap micahhausler/ssh-enclave-agent https://github.com/micahhausler/ssh-enclave-agent`, `brew trust micahhausler/ssh-enclave-agent`, and `brew install ssh-enclave-agent` replace `brew upgrade`.
   Then remove the local branches this release made.
