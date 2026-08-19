# WAF custom rules → custom rulesets

Interactively move selected Cloudflare **WAF custom rules** out of the zone (or
account) entry point and into organized **custom rulesets**, for better
management.

## How Cloudflare organizes WAF custom rules

All your custom rules live in one **entry point ruleset** for the
`http_request_firewall_custom` phase. You organize them by creating separate
**custom rulesets** and "deploying" each one with an `execute` rule inside the
entry point.

- **Zone-level** custom rulesets: available on **all plans** (this script's default).
- **Account-level** custom rulesets: **Enterprise** only, reusable across zones.

## What the script does

1. Pulls the current custom rules (entry point) and existing custom rulesets.
2. Interactively asks which rules go into which ruleset (existing or a new one).
3. Prints a **dry run** and asks for confirmation.
4. On confirm:
   - creates/populates the target ruleset(s) with copies of the rules,
   - deploys each ruleset via an `execute` rule in the entry point,
   - **disables** the original rules (kept as a backup) — or deletes them if you pass `--originals delete`.

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt
```

## Configuration (`.env`)

Create an API token with **Zone → WAF → Edit** (and **Account Rulesets → Edit**
for account scope). Copy the example env file and fill it in:

```bash
cp .env.example .env
# then edit .env
```

Minimal `.env`:

```dotenv
CLOUDFLARE_API_TOKEN=xxxxxxxx
CLOUDFLARE_ZONE_ID=xxxxxxxx        # or set CLOUDFLARE_ZONE_NAME=example.com
```

The script loads `.env` from the current directory automatically (use
`--env-file path/to/.env` for a different location). Real environment variables
take precedence over values in `.env`. `.env` is git-ignored.

## Usage

```bash
# Zone scope (default), interactive with dry-run + confirmation:
python waf_rules_to_rulesets.py

# Resolve the zone by name instead of ID:
python waf_rules_to_rulesets.py --zone-name example.com

# Account scope (Enterprise):
python waf_rules_to_rulesets.py --scope account --account-id <ACCOUNT_ID>

# Delete originals instead of disabling them:
python waf_rules_to_rulesets.py --originals delete

# Skip the confirmation prompt (careful!):
python waf_rules_to_rulesets.py --yes
```

### Selecting rules

When prompted, enter rule numbers as:

- `1,3,5` — individual rules
- `2-4` — a range
- `all` — every listed rule

Then pick an existing ruleset by number, or `n` to create a new one. You can add
multiple mappings in one run.

## Notes & safety

- The script never touches `execute` rules already present in the entry point
  (those are existing ruleset deployments).
- Copied rules are recreated in the target ruleset (they get new IDs); read-only
  fields are stripped automatically.
- Always review the dry-run output before typing `yes`.
- Test on a non-production zone first if possible.
