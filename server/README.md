# THEORY web page: `theory serve`

A local web page for THEORY. It creates dossiers with the same code as the command line, shows past ones, and manages API keys and people.

```bash
theory serve                     # http://127.0.0.1:8088, opens your browser
theory serve --port 9000         # another port
theory serve --no-open           # do not open the browser
theory serve --reload            # for development: restart when the code changes
```

`./setup.sh` and `requirements/app.lock` include everything it needs. With a plain install, add the extra: `pip install -e ".[serve]"`.

Command line only for now: the graph queries (`--ioc`, `--technique`, `--cve`, `--attack-type`), `theory ask`, `theory diff`, `--watch`, `--detection-path`, draft Sigma rules, and `theory coverage`, `test-rules` and `save-rule`.

## Pages

| Page | What it does | Who can open it |
|---|---|---|
| Query | Choose an actor, sources and formats, and create a dossier | Analyst, Admin |
| History | Open or download past dossiers | Everyone |
| Settings | API keys, people and recent activity | Admin |
| Account | Change your own password | Everyone, when sign-in is on |

**Sources.** The page starts with the default sources, the ones you saved a key for, and the rule libraries you downloaded. Sources that pass indicators on to a third party, and the AI vendor source, are left for you to choose.

**Formats.** "All Formats" makes the dossier, JSON, STIX, CSV, Navigator and HTML files. It does not include the playbook or the executive summary, so choose those one at a time. Choosing more than one format gives you all of "All Formats".

**When a dossier finishes,** the page names any source that failed or was skipped.

## Sign-in and roles

With no accounts, the link that `theory serve` prints gives full access to whoever opens it, until you stop the server. Add an account and everyone has to sign in instead:

```bash
theory users add ada --role admin      # the first account must be an admin
theory users add bob --role analyst
```

| Role | Can |
|---|---|
| Viewer | Read dossiers |
| Analyst | Also create dossiers |
| Admin | Also manage API keys, settings and people, and see the activity log |

Everyone sees the same dossiers. Accounts, sessions and the activity log are in `output/theory.db`. After several wrong passwords in a row, THEORY makes that address wait before the next try. Single sign-on and GitHub sign-in are planned, not built.

## Where it listens

The server listens on `127.0.0.1` and refuses requests addressed to any other name. It does not serve HTTPS. `--host` can bind another address, but only together with `--expose-api-keys`, and requests that use another host name are still refused. To reach THEORY from elsewhere, use a tunnel as described next.

"Local" describes the server, not every request. The sources you choose are still queried over the internet: see [Where your data goes](../README.md#where-your-data-goes).

## A public address

`theory serve --public-url https://theory.example.com` accepts requests for that one address as well. It is made for [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/). THEORY still listens only on `127.0.0.1`, where `cloudflared` reaches it, and it refuses to start unless sign-in is on.

1. Add yourself with `theory users add NAME --role admin`.
2. Put a Cloudflare Access application in front of the address, limited to the people you name. Do this before the address goes live.
3. Point the tunnel's route at `http://127.0.0.1:8088`, and turn on "Protect with Access" for it, so `cloudflared` refuses anything that did not pass Access. THEORY does not check the Access token itself.
4. Leave the tunnel's HTTP Host Header setting empty. THEORY needs to see the public name.
5. Start THEORY with `--public-url` and your address.

Use a named tunnel. Quick tunnels do not carry server-sent events, so live progress would not work.

The machine has to stay awake and keep both `theory serve` and `cloudflared` running.

## API keys

Keys saved on the Settings page go into the system keychain, or into `.env` where there is none. The page shows only a masked value. `theory keys` manages the same keys from the command line.

## How it works

| File | Job |
|---|---|
| `cli_serve.py` | The `theory serve` command, and its refusals to start unsafely |
| `app.py` | FastAPI routes for sources, dossiers, history and settings, and the security headers |
| `auth.py` | Who is asking, and what they may do |
| `public.py` | The one public address for `--public-url` |
| `pipeline.py` | Calls `theory._cli.run()`, the function the command line uses, and reports progress |
| `static/index.html` | The whole page in one file, with no build step |
| `static/brand.svg`, `static/fonts/` | Logo and text font, served locally. Nothing is loaded from other sites |

- **A new API route is refused** until it has an entry in `PERMISSIONS` in `auth.py`.
- **Progress** arrives as server-sent events. Collection counts as one step, so the page shows that it is running, not how far along it is.
- **Accounts** are stored by `theory/accounts.py`, outside this folder.

The checks on each request are described in [SECURITY.md](../SECURITY.md#security-practices-in-theory).

## Troubleshooting

**"missing or invalid session token".** Open the full link that `theory serve` printed, including the part after `#`. It changes every time the server starts.

**"Invalid host header".** Open `http://127.0.0.1:8088`, or start the server with `--public-url` if you use a tunnel.

**"theory serve requires extra dependencies", or a source is always skipped.** Run `theory setup --check` to see what is missing, then `theory setup` to fix it.

**A dossier has few techniques.** The ATT&CK data may be missing. Run `theory --update-bundles`.

**"No data found for actor".** Check the name with `theory --list-actors`, then try the same actor on the command line, which prints the reason for each source: `theory --actor APT28`.

**A dossier does not show up in History.** History reads `output/dossiers/` in the THEORY folder, or the per-user data folder if you started `theory serve` from somewhere else. Start both from the same folder, or set `THEORY_HOME`.

**Forgotten admin password.** On the machine THEORY runs on, run `theory users password NAME`.
