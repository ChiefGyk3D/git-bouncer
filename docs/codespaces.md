# Checking a repo in a GitHub Codespace

For machines without Docker or Podman. git-bouncer can run its pat-down in a throwaway [GitHub Codespace](https://docs.github.com/en/codespaces) instead.

## Setup

1. Install the GitHub CLI (`gh`) and sign in: `gh auth login`.
2. Give it the Codespaces permission: `gh auth refresh -h github.com -s codespace`.
3. Check: `bouncer doctor` lists `codespace` as ready.

Then run git-bouncer as usual. With no local engine it asks *"No Docker or Podman here, but you're signed in to GitHub. Check the repo in a throwaway GitHub Codespace instead?"*; the default answer is no. To skip the question, pass `--runtime codespace`.

## What it costs

A Codespace uses your account's [Codespaces allowance](https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-codespaces/about-billing-for-github-codespaces). Personal accounts get a free monthly amount, which a check (a few minutes on the smallest machine) uses a little of. Past that, it costs money if you've set a spending limit above zero.

## What happens

1. A Codespace is created from **git-bouncer's own repository**, `ylove/git-bouncer`, with its pinned `.devcontainer/sandbox/devcontainer.json`: a digest-pinned image (Node 24, git, curl) with one digest-pinned feature, the SSH server `gh codespace ssh` needs, and no other features, mounts or lifecycle commands. It is never created from the repo being checked, whose own `devcontainer.json` could run commands at creation.
2. osv-scanner is downloaded inside the Codespace and checked against the same SHA-256 the sandbox image pins.
3. The scanner (from your installed git-bouncer, not from GitHub) is copied in over the same ssh session, as a small shell script that writes each file from base64.
4. The scan runs with `gh codespace ssh`, started with an empty environment (`env -i`: PATH, HOME and a locale), and the nonce that frames its report goes in on stdin.
5. The Codespace is deleted. If git-bouncer is interrupted it deletes it on the way out; if it crashes, the next run sweeps git-bouncer Codespaces older than two hours. Each one also stops after ten idle minutes and is removed an hour after that. If a delete fails, git-bouncer prints the `gh codespace delete` command to run yourself.

## How this sandbox differs from Docker or Podman

The scanner runs directly in the Codespace VM instead of inside the hardened container. Nothing from the scanned repo is executed in either case, so this only matters if the scanner itself were exploited. The VM holds a Codespace token scoped to `ylove/git-bouncer` (read-only unless you maintain that repo); the scanner and everything it starts are kept from it, but an exploited scanner process could read it from the VM. See [THREAT_MODEL.md](../THREAT_MODEL.md) (T9). When you have Docker or Podman, that is the better sandbox.

## For maintainers

`BOUNCER_CODESPACE_BRANCH=<branch>` creates the Codespace from another branch of `ylove/git-bouncer` (to test a change to the sandbox devcontainer). It can't point at another repository.
