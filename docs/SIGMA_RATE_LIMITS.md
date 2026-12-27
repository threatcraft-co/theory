# Sigma rules: local copy, no rate limits

THEORY searches a local copy of the [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)
repository instead of calling the GitHub API. So there are no rate limits, no
GitHub token is needed, and it works offline once downloaded.

## Download it

`./setup.sh` or `theory setup` offers to. Otherwise THEORY downloads it the first
time you use `--sources sigma`, `theory coverage`, `theory test-rules` or
`theory save-rule`. It takes a minute or two and about 65 MB, and needs git.

If that fails, download it yourself from the THEORY folder:

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma.git .cache/sigma-repo
```

## Keep it up to date

```bash
theory --update-bundles
```

This fetches the latest version and resets the copy to match it, so do not keep
your own rules in that folder. See [SCHEDULED_UPDATES.md](SCHEDULED_UPDATES.md)
to run it on a schedule.

## What it is used for

- **Dossiers** (`--sources sigma`) list rules whose ATT&CK tag matches one of the actor's techniques, most severe first, up to 10 for each technique. A match means that a rule exists, not that it works.
- **Rule testing** (`theory coverage`, `theory test-rules`, `theory save-rule`) also uses the recorded attack logs in the copy's `regression_data` folder. See [Do the rules fire?](../README.md#do-the-rules-fire)

## Details

| | |
|---|---|
| Location | `.cache/sigma-repo/` in the THEORY folder, or in the per-user cache folder when THEORY runs from elsewhere. `THEORY_HOME` overrides both |
| Download | Shallow git clone, about 65 MB |
| Update | `git fetch`, then `git reset --hard` to the latest version |
| Licence | Rules are under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). THEORY does not ship them |
