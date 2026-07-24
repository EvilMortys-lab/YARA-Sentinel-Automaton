# YARA Sentinel Automaton

Autonomous pipeline: scrapes fresh, family-attributed malware samples from
[MalwareBazaar](https://bazaar.abuse.ch/), generates draft YARA rules with
[yarGen](https://github.com/Neo23x0/yarGen), screens them through a quality
gate, and opens a pull request against a GitHub rules repository.

**New here? Read [GUIDE.md](GUIDE.md)** for the full setup walkthrough,
scheduling options, configuration reference, and troubleshooting. This
README is the short version.

> **Note on scope**: yara-forge (YARAHQ) is a *curation* tool that packages
> existing public YARA rules — it does not generate rules from samples. Rule
> *generation* here is done by yarGen. See the design discussion in the
> project history if you want yara-forge folded in as a secondary QA/scoring
> pass on top of this pipeline.

## Safety model

- Samples are **never executed**. They're statically parsed for strings only.
- Downloaded samples stay in their original AES-encrypted zip
  (`quarantine/*.zip`, password `infected`). They're decrypted only into an
  ephemeral temp dir for the moment yarGen or the QA self-match check needs
  them, and the encrypted zip itself is deleted only after the QA gate has
  finished with it (not right after generation — the QA stage needs the
  original to re-verify each rule).
- Every generated rule must pass three checks before it's eligible to publish:
  1. Compiles cleanly (`yara-python` syntax check)
  2. Actually matches the sample it was generated from (sanity check)
  3. Does **not** match anything in your local goodware corpus (FP check —
     skipped with a loud warning if you haven't populated one yet)
- Publishing **never pushes to main/master**. It creates a dated branch and
  opens a PR. Merging is a human decision (pair with branch protection rules
  on the target repo).

## Setup

```
pip install -r requirements.txt
python scripts/setup_yargen.py    # one-time: vendors yarGen + downloads its ~900MB goodware DB
copy .env.example .env            # then fill in MB_AUTH_KEY, GITHUB_REPO, GITHUB_TOKEN
```

Get a free MalwareBazaar Auth-Key at https://auth.abuse.ch/.

`GITHUB_TOKEN` should be a fine-grained PAT scoped to just the target repo,
with `contents: write` and `pull_requests: write` permissions. Never commit
`.env`.

### Populate the goodware corpus (strongly recommended)

Drop known-clean binaries relevant to your environment (e.g. your standard
Windows/Office/browser install) into `work/goodware_corpus/`. Without this,
the false-positive check is skipped and rules ship with much weaker
guarantees.

## Running

```
python run_pipeline.py --dry-run   # collect + generate + QA, no publish
python run_pipeline.py             # full pipeline, opens a PR for surviving rules
```

Typical cadence: run on a schedule (cron / GitHub Actions / Task Scheduler)
every 1-2 hours, matching `LOOKBACK_HOURS` in `.env`.

## Pipeline stages

| Stage | Module | What it does |
|---|---|---|
| Collect | `sentinel/collector.py` | Queries `recent_detections`, downloads new family-attributed samples into `quarantine/` |
| Generate | `sentinel/generator.py` | Decrypts each sample in isolation, runs yarGen, captures the draft rule |
| QA | `sentinel/qa.py` | Syntax, self-match, and goodware FP checks; quarantine is cleaned up once this stage finishes |
| Publish | `sentinel/publisher.py` | Commits passing rules to `rules/auto-generated/`, pushes a branch, opens a PR |

## Verified status

This pipeline has been run end-to-end (dry-run mode) against live
MalwareBazaar data: it collected 8 fresh samples (7 Mirai, 1 Havoc),
generated draft rules for all of them with yarGen, and ran them through
the QA gate. See [GUIDE.md](GUIDE.md#troubleshooting) for a real caveat
encountered during testing — antivirus real-time protection can interfere
with the self-match QA check on a bare host, which is why running this
inside a VM or container is the recommended setup, not an optional
nice-to-have.

## Configuration (`.env`)

| Variable | Purpose |
|---|---|
| `MB_AUTH_KEY` | MalwareBazaar API key |
| `LOOKBACK_HOURS` | How far back to query for recent detections (max 168) |
| `MAX_SAMPLES_PER_RUN` | Cap on downloads per run (protects disk + API quota) |
| `REQUIRE_SIGNATURE` | Only process samples MalwareBazaar has attributed to a family (recommended: true) |
| `GITHUB_REPO` | `owner/repo` to publish rules to |
| `GITHUB_TOKEN` | PAT with contents+PR write on that repo only |
| `GITHUB_ACTOR_NAME` / `GITHUB_ACTOR_EMAIL` | Commit author identity |

## State

- `.state/seen_hashes.json` — dedupe ledger so the same sample isn't reprocessed
- `quarantine/` — encrypted samples in flight (auto-cleaned after generation)
- `work/repo/` — local clone of the target rules repo
- `work/yargen/src/` — vendored yarGen + its goodware databases
