# YARA Sentinel Automaton — Setup & Operations Guide

This is the detailed walkthrough. For a quick overview see `README.md`.

## What this project actually does

1. **Collect** (`sentinel/collector.py`) — polls MalwareBazaar's
   `recent_detections` endpoint for samples that have been seen recently
   *and* already attributed to a malware family. Downloads each as its
   original AES-encrypted zip (password `infected`) into `quarantine/`.
2. **Generate** (`sentinel/generator.py`) — for each quarantined sample,
   decrypts it into a throwaway temp directory, runs
   [yarGen](https://github.com/Neo23x0/yarGen) against it to draft a YARA
   rule, and lets the temp directory (and the decrypted binary in it) be
   destroyed automatically.
3. **QA gate** (`sentinel/qa.py`) — every draft rule must pass three checks
   before it's eligible to publish:
   - Compiles cleanly (`yara-python` syntax check)
   - Matches the sample it was generated from (sanity check against the
     still-quarantined original)
   - Does **not** match anything in your local goodware corpus
     (`work/goodware_corpus/`) — this check is skipped with a loud warning
     if that folder is empty
4. **Publish** (`sentinel/publisher.py`) — commits the rules that survived
   QA to a dated branch (`sentinel/rules-<timestamp>`) in
   `rules/auto-generated/` and opens a pull request. **It never pushes to
   main/master directly.**

Important correction to the original naming: **yara-forge** (YARAHQ) is a
curation tool — it standardizes and packages *existing* public YARA rules,
it doesn't generate rules from samples. The actual generation engine here is
**yarGen**. yara-forge isn't used in this pipeline.

## Why this needs care, not just `pip install`

This pipeline downloads real, live, currently-circulating malware samples.
They are never executed — only statically parsed for strings/opcodes — but
antivirus products (Windows Defender included) will detect and quarantine
them the moment they're decrypted to disk, because that's their job. During
initial testing on a bare Windows host, Defender's real-time protection
deleted decrypted samples out from under the pipeline mid-run.

**Recommended: run this inside a VM or container**, not directly on your
daily-use machine. A disposable environment means:
- AV quarantine behavior doesn't fight the pipeline
- If something in the analysis path fails, the blast radius is a throwaway
  VM, not your host
- You can freely add antivirus exclusions inside the VM without weakening
  your host's real protection

If you must run on bare metal, the alternative is a narrow AV exclusion
scoped to `quarantine/` and your OS temp directory — but that's a real
reduction in host protection and should be a deliberate, informed choice,
not a default.

## Prerequisites

- Python 3.10+ (project developed/tested against 3.13)
- Git
- ~1.5GB free disk (yarGen's goodware database is ~800MB)
- A free MalwareBazaar Auth-Key: https://auth.abuse.ch/
- A GitHub fine-grained Personal Access Token scoped to **only** the target
  rules repo, with `Contents: Read and write` and `Pull requests: Read and
  write` permissions

## Step-by-step setup

### 1. Install Python dependencies

```powershell
pip install -r requirements.txt
```

### 2. Vendor yarGen and download its goodware database

```powershell
python scripts/setup_yargen.py
```

This clones `Neo23x0/yarGen` into `work/yargen/src` and downloads ~800MB of
goodware string/opcode databases used to filter out non-distinctive strings.
It only needs to run once. The download is large — if it's interrupted,
just re-run the script (yarGen's `--update` step will redo any missing
files; it does not resume partial files, so a mid-download interruption
means re-downloading those specific files, not the whole set).

### 3. Configure secrets

```powershell
copy .env.example .env
```

Edit `.env` and fill in:

| Variable | Where to get it |
|---|---|
| `MB_AUTH_KEY` | https://auth.abuse.ch/ (free) |
| `GITHUB_REPO` | `owner/repo` of your target rules repository |
| `GITHUB_TOKEN` | GitHub → Settings → Developer settings → Fine-grained tokens, scoped to just that repo |

**Never commit `.env`.** It's already in `.gitignore`. Double-check with
`git status` before any commit if you're ever unsure.

### 4. (Strongly recommended) Seed the goodware corpus

Copy a handful of known-clean binaries relevant to your environment (stock
Windows system binaries, your standard browser/Office install, etc.) into:

```
work/goodware_corpus/
```

Without this, the false-positive check in the QA gate is skipped, and every
rule ships with one fewer safety net. There's no bundled corpus — you
supply it, since "goodware" is specific to what you don't want false
positives against.

### 5. Dry run

```powershell
python run_pipeline.py --dry-run
```

This runs collection → generation → QA and prints which rules would be
published, without touching GitHub at all. Good first thing to run, and
good to keep running periodically to sanity-check behavior without
generating PRs.

### 6. Full run (publishes a PR)

```powershell
python run_pipeline.py
```

On success, this prints a pull request URL. The PR:
- targets your repo's default branch
- is never auto-merged
- includes a table of every rule's source family, sha256, and first-seen
  timestamp
- should be reviewed by a human (pair this with a branch protection rule
  requiring review before merge)

## Scheduling

There's no built-in scheduler. Wire `run_pipeline.py` into whatever your
platform prefers:

- **Windows Task Scheduler**: run `python run_pipeline.py` on an hourly
  trigger, working directory set to the project root
- **cron** (if running inside a Linux VM/container):
  `0 * * * * cd /path/to/project && python run_pipeline.py >> pipeline.log 2>&1`
- **GitHub Actions**: possible, but remember the pipeline downloads and
  decrypts live malware — don't run this stage on GitHub-hosted runners
  without understanding their acceptable use policy implications. Self-hosted
  runners in an isolated VM are the safer fit.

Match your schedule interval to `LOOKBACK_HOURS` in `.env` so you don't miss
or double-process detections between runs.

## Configuration reference (`.env`)

| Variable | Default | Purpose |
|---|---|---|
| `MB_AUTH_KEY` | *(required)* | MalwareBazaar API key |
| `LOOKBACK_HOURS` | `2` | How far back to query `recent_detections` (max 168 per API) |
| `MAX_SAMPLES_PER_RUN` | `25` | Hard cap on downloads per run — protects disk space and your MalwareBazaar daily download quota |
| `REQUIRE_SIGNATURE` | `true` | Only process samples MalwareBazaar has already attributed to a known family. Turning this off means generating rules for completely unclassified samples — much noisier, not recommended |
| `GITHUB_REPO` | *(required to publish)* | `owner/repo` target for PRs |
| `GITHUB_TOKEN` | *(required to publish)* | Fine-grained PAT, repo-scoped |
| `GITHUB_ACTOR_NAME` / `GITHUB_ACTOR_EMAIL` | `yara-sentinel-bot` / noreply address | Git commit author identity used for automated commits |

## State and cleanup

| Path | Contents | Persistence |
|---|---|---|
| `.state/seen_hashes.json` | Dedup ledger of every sha256 already processed | Persists across runs by design — delete it to force reprocessing |
| `quarantine/*.zip` | Encrypted samples in flight | Cleaned up automatically after the QA stage completes each run |
| `work/yargen/src/` | Vendored yarGen + its databases | Persists — this is your one-time ~800MB download, don't delete casually |
| `work/repo/` | Local clone of your target rules repo | Reused across publish runs; safe to delete, will be re-cloned |
| `work/goodware_corpus/` | Your clean-file corpus for FP screening | You manage this — not auto-populated |

If you ever want a clean-slate re-run (e.g. testing), it's safe to delete
`.state/seen_hashes.json` and anything in `quarantine/`. Never delete
`work/yargen/src/dbs/` unless you intend to re-download ~800MB.

## Troubleshooting

**"MB_AUTH_KEY is not set"** — `.env` is missing or the key wasn't copied
in. Check `.env` exists (not just `.env.example`) and the pipeline is run
from the project root.

**"yarGen is not set up"** — run `python scripts/setup_yargen.py` first.

**`yara.Error: could not open file ...` during QA's self-match check** —
almost always antivirus real-time protection deleting the decrypted sample
out of the temp directory the instant it's written. This is the exact
scenario described above under "Why this needs care" — run inside a VM, or
knowingly add a scoped AV exclusion for your temp directory and
`quarantine/`.

**PR creation fails with 403/404** — check the PAT is scoped to the correct
repo and has both `Contents` and `Pull requests` write permissions, and that
`GITHUB_REPO` in `.env` matches exactly (`owner/repo`, no `.git` suffix, no
URL).

**Goodware FP check always skipped** — `work/goodware_corpus/` is empty.
Populate it (see step 4 above).
