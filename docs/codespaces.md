# Checking a repo in a GitHub Codespace

For machines without Docker or Podman. git-bouncer can run its pat-down in a throwaway [GitHub Codespace](https://docs.github.com/en/codespaces) instead.

## Setup

1. Install the GitHub CLI (`gh`) and sign in: `gh auth login`.
2. Give it the Codespaces permission: `gh auth refresh -h github.com -s codespace`. (The permission stays on your `gh` login until you remove it: `gh auth refresh -h github.com -r codespace`.)
3. Check: `bouncer doctor` lists `codespace` as ready.

Then run git-bouncer as usual. With no local engine it asks *"No Docker or Podman here, but you're signed in to GitHub. Check the repo in a throwaway GitHub Codespace instead?"*; the default answer is no. To skip the question, pass `--runtime codespace`.

## What it costs

A Codespace uses your account's [Codespaces allowance](https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-codespaces/about-billing-for-github-codespaces). Personal accounts get a free monthly amount, which a check (a few minutes on the smallest machine) uses a little of. Past that, it costs money if you've set a spending limit above zero.

## What happens

1. A Codespace is created from **git-bouncer's own repository**, `ylove/git-bouncer`, with its pinned `.devcontainer/sandbox/devcontainer.json`: a digest-pinned image (Node 24, git, curl) with one digest-pinned feature, the SSH server `gh codespace ssh` needs, and no other features, mounts or lifecycle commands. It is never created from the repo being checked, whose own `devcontainer.json` could run commands at creation. Before creating it, git-bouncer fetches that file from GitHub and checks it is byte for byte the one your installed version was released with; if it isn't (the repo changed, or your git-bouncer is old), no Codespace is created.
2. osv-scanner is downloaded inside the Codespace and checked against the same SHA-256 the sandbox image pins.
3. The scanner (from your installed git-bouncer, not from GitHub) is copied in over the same ssh session, as a small shell script that writes each file from base64.
4. The scan runs with `gh codespace ssh`, started with an empty environment (`env -i`: PATH, HOME and a locale), and the nonce that frames its report goes in on stdin. Every ssh session turns off agent, X11 and port forwarding (`-a -x -o ClearAllForwardings=yes`), even if your `~/.ssh/config` turns them on, so your SSH keys are never reachable from the Codespace.
5. The Codespace is deleted. Each run gives its Codespace a unique name (`git-bouncer sandbox` plus a run ID), so an interrupt deletes it on the way out even during the minute `gh codespace create` takes. If git-bouncer crashes, the next run deletes git-bouncer Codespaces that have stopped; a running one (another scan, or one you kept with `--keep`) is never touched. Each one also stops after ten idle minutes and is removed an hour after that. If a delete fails, git-bouncer prints the `gh codespace delete` command to run yourself.

## How this sandbox differs from Docker or Podman

The scanner runs directly in the Codespace VM instead of inside the hardened container. Nothing from the scanned repo is executed in either case, so this only matters if the scanner itself were exploited. The VM holds a Codespace token scoped to `ylove/git-bouncer` (read-only for you, since people who can push to that repo aren't offered this runtime); the scanner and everything it starts are kept from it, but an exploited scanner process could read it from the VM. Codespaces also applies your own account settings to every Codespace: if you've set up a [dotfiles repository](https://docs.github.com/en/codespaces/setting-your-user-preferences/personalizing-github-codespaces-for-your-account#dotfiles) it is installed into the VM, and any [Codespaces secrets](https://docs.github.com/en/codespaces/managing-your-codespaces/managing-your-account-specific-secrets-for-github-codespaces) you've granted to `ylove/git-bouncer` are in it, so don't grant it any. See [THREAT_MODEL.md](../THREAT_MODEL.md) (T9). When you have Docker or Podman, that is the better sandbox.

## For maintainers

`BOUNCER_CODESPACE_BRANCH=<branch>` creates the Codespace from another branch of `ylove/git-bouncer` (to test a change to the sandbox devcontainer). It takes a plain branch name only (no `refs/...` path or commit ID, so not a pull request's head from a fork), and the config on that branch must still match the one your checkout has. It can't point at another repository.

People who can push to `ylove/git-bouncer` are not offered this runtime: a Codespace created from the repo would hold a token that can change it, within reach of an exploited scanner. To test the runtime anyway (on repos you trust), set `BOUNCER_CODESPACE_ALLOW_MAINTAINER=1`.
