# Scheduled Bundle Updates

THEORY keeps some data on your machine: the ATT&CK bundle, the MISP Galaxy actor
list, the CISA KEV catalog, and the Sigma and YARA rules. Refresh it with
`theory --update-bundles` at any time, or automate that with launchd (macOS) or
cron (Linux).

This refreshes data only. It does not update THEORY itself, and it does not
create dossiers.

## What `--update-bundles` does

- Downloads the latest MITRE ATT&CK bundle, MISP Galaxy actor list and CISA KEV catalog. Each file is checked before it replaces the old one, so a failed download leaves the old copy in place.
- Updates the SigmaHQ rules, and the recorded attacks that come with them, to the latest version.
- Updates the YARA rules to the latest version.
- Leaves all other caches alone. They expire by themselves.

The Sigma and YARA rules are updated only if they were downloaded before. To
download them, run `theory setup` once.

The Sigma and YARA folders are reset to match the originals, so keep your own
rules somewhere else.

**Run it from the THEORY folder.** THEORY keeps its data in the folder you run
it from if that is the THEORY folder, and in a per-user folder otherwise. The
examples below set the folder for that reason. If you use `THEORY_HOME`, set it
in the job as well.

## macOS — launchd (recommended)

Create a plist file at `~/Library/LaunchAgents/co.threatcraft.theory.update.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>co.threatcraft.theory.update</string>

    <key>ProgramArguments</key>
    <array>
        <string>/path/to/your/venv/bin/theory</string>
        <string>--update-bundles</string>
    </array>

    <key>WorkingDirectory</key>
    <string>/path/to/theory</string>

    <key>StartCalendarInterval</key>
    <dict>
        <key>Weekday</key>
        <integer>1</integer>
        <key>Hour</key>
        <integer>6</integer>
        <key>Minute</key>
        <integer>0</integer>
    </dict>

    <key>StandardOutPath</key>
    <string>/tmp/theory-update.log</string>

    <key>StandardErrorPath</key>
    <string>/tmp/theory-update.log</string>

    <key>RunAtLoad</key>
    <false/>
</dict>
</plist>
```

Replace `/path/to/your/venv` and `/path/to/theory` with your actual paths:

```bash
# Find your venv theory path (with the virtual environment active)
which theory

# Find your theory directory
pwd  # run from inside the theory folder
```

Then load it:

```bash
launchctl load ~/Library/LaunchAgents/co.threatcraft.theory.update.plist

# Verify it loaded
launchctl list | grep threatcraft

# Run it immediately to test
launchctl start co.threatcraft.theory.update

# Check the log
tail -f /tmp/theory-update.log

# To unload/disable
launchctl unload ~/Library/LaunchAgents/co.threatcraft.theory.update.plist
```

This runs every Monday at 6:00 AM. Adjust `Weekday` (0=Sunday, 1=Monday…6=Saturday)
and `Hour` to your preference.

## Linux — cron

```bash
# Open your crontab
crontab -e

# Add this line (runs every Monday at 6:00 AM)
0 6 * * 1 cd /path/to/theory && /path/to/venv/bin/theory --update-bundles >> /tmp/theory-update.log 2>&1
```

## How often should I update?

| Data | Recommended | Why |
|---|---|---|
| Sigma rules | Weekly | New rules are added often |
| CISA KEV | Weekly | CISA adds entries through the week. Dossiers also refresh it when the copy is over 24 hours old |
| YARA rules | Monthly | Changes rarely |
| MISP Galaxy | Monthly | Dossiers also refresh it when the copy is over 7 days old |
| ATT&CK bundle | Monthly | MITRE releases new versions a few times a year |

Weekly is a good default for all of them. `theory setup --check` shows any data
that is more than 30 days old.
