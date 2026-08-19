#!/usr/bin/env python3
"""
Move selected Cloudflare WAF *custom rules* into WAF *custom rulesets*.

What it does
------------
1. Pulls the current custom rules from the zone (or account) entry point ruleset
   for the ``http_request_firewall_custom`` phase.
2. Pulls the existing custom rulesets in the same phase/scope.
3. Interactively asks which rules you want to move into which ruleset
   (an existing one, or a brand new one you name on the fly).
4. Shows a dry-run of everything it will do and asks for confirmation.
5. On confirmation:
     * creates/populates the target custom ruleset(s) with copies of the rules,
     * deploys each target ruleset by adding an ``execute`` rule to the entry
       point (if not already deployed),
     * disables (enabled=false) the original rules in the entry point so they
       are kept as a backup.

Cloudflare concepts (why it works this way)
-------------------------------------------
All zone custom rules live in a single "entry point" ruleset for the
``http_request_firewall_custom`` phase. You cannot nest them directly; instead
you create separate custom rulesets and "deploy" each one by adding a rule with
``action: execute`` to the entry point. Zone-level custom rulesets are available
on all plans; account-level custom rulesets require Enterprise.

Auth / config
-------------
Configuration is read from a ``.env`` file in the working directory (or the path
given with ``--env-file``). Real environment variables take precedence over the
``.env`` file. See ``.env.example`` for all keys. Minimal ``.env``:

    CLOUDFLARE_API_TOKEN=xxxxxxxx
    CLOUDFLARE_ZONE_ID=xxxxxxxx          # zone scope (default)
    # or resolve by name:      CLOUDFLARE_ZONE_NAME=example.com
    # for account scope:       CLOUDFLARE_ACCOUNT_ID=xxxxxxxx

Usage
-----
    python waf_rules_to_rulesets.py                 # zone scope, interactive
    python waf_rules_to_rulesets.py --scope account --account-id <id>
    python waf_rules_to_rulesets.py --zone-name example.com
    python waf_rules_to_rulesets.py --originals delete   # delete instead of disable
    python waf_rules_to_rulesets.py --yes                # skip confirmation (danger)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

try:
    import requests
except ImportError:  # pragma: no cover
    sys.exit(
        "The 'requests' package is required. Install it with:\n"
        "    pip install -r requirements.txt\n"
        "or\n"
        "    pip install requests"
    )


def load_dotenv(path: str = ".env") -> None:
    """Load KEY=VALUE pairs from a .env file into os.environ.

    Uses python-dotenv if available; otherwise falls back to a small built-in
    parser. Existing environment variables always take precedence.
    """
    try:
        from dotenv import load_dotenv as _load_dotenv  # type: ignore
        _load_dotenv(dotenv_path=path, override=False)
        return
    except ImportError:
        pass

    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.lower().startswith("export "):
                line = line[len("export "):].lstrip()
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


API_BASE = "https://api.cloudflare.com/client/v4"
PHASE = "http_request_firewall_custom"

# Fields that are writable when copying a rule into another ruleset.
# (Read-only/server-managed fields such as id, version, last_updated, ref,
#  categories are intentionally dropped.)
COPYABLE_FIELDS = (
    "action",
    "expression",
    "description",
    "enabled",
    "action_parameters",
    "ratelimit",
    "logging",
    "exposed_credential_check",
)


# --------------------------------------------------------------------------- #
# API client
# --------------------------------------------------------------------------- #
class CloudflareError(RuntimeError):
    pass


class CloudflareClient:
    def __init__(self, token: str):
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            }
        )

    def _request(self, method: str, path: str, **kwargs) -> Dict[str, Any]:
        url = f"{API_BASE}{path}"
        resp = self.session.request(method, url, **kwargs)
        try:
            body = resp.json()
        except ValueError:
            raise CloudflareError(
                f"{method} {path} -> HTTP {resp.status_code}, non-JSON response:\n{resp.text[:500]}"
            )
        if not body.get("success", False):
            errors = body.get("errors") or []
            pretty = json.dumps(errors, indent=2)
            raise CloudflareError(
                f"{method} {path} -> HTTP {resp.status_code}\nErrors: {pretty}"
            )
        return body

    def get(self, path: str, params: Optional[dict] = None) -> Dict[str, Any]:
        return self._request("GET", path, params=params)

    def post(self, path: str, payload: dict) -> Dict[str, Any]:
        return self._request("POST", path, data=json.dumps(payload))

    def put(self, path: str, payload: dict) -> Dict[str, Any]:
        return self._request("PUT", path, data=json.dumps(payload))

    def patch(self, path: str, payload: dict) -> Dict[str, Any]:
        return self._request("PATCH", path, data=json.dumps(payload))

    def delete(self, path: str) -> Dict[str, Any]:
        return self._request("DELETE", path)


# --------------------------------------------------------------------------- #
# Scope helpers
# --------------------------------------------------------------------------- #
class Scope:
    def __init__(self, kind: str, ident: str):
        assert kind in ("zone", "account")
        self.kind = kind
        self.ident = ident

    @property
    def prefix(self) -> str:
        return f"/{self.kind}s/{self.ident}"  # /zones/<id> or /accounts/<id>

    @property
    def entrypoint_path(self) -> str:
        return f"{self.prefix}/rulesets/phases/{PHASE}/entrypoint"

    def __str__(self) -> str:
        return f"{self.kind}:{self.ident}"


def resolve_zone_id(client: CloudflareClient, zone_name: str) -> str:
    body = client.get("/zones", params={"name": zone_name})
    results = body.get("result") or []
    if not results:
        raise CloudflareError(f"No zone found with name '{zone_name}'.")
    return results[0]["id"]


# --------------------------------------------------------------------------- #
# Fetching
# --------------------------------------------------------------------------- #
def fetch_entrypoint(client: CloudflareClient, scope: Scope) -> Dict[str, Any]:
    """Return the phase entry point ruleset (with its rules)."""
    body = client.get(scope.entrypoint_path)
    return body["result"]


def fetch_custom_rulesets(client: CloudflareClient, scope: Scope) -> List[Dict[str, Any]]:
    """Return custom rulesets in the target phase/scope (handles pagination)."""
    all_rulesets: List[Dict[str, Any]] = []
    page = 1
    per_page = 50  # Cloudflare max for this endpoint
    while True:
        body = client.get(
            f"{scope.prefix}/rulesets",
            params={"per_page": per_page, "page": page},
        )
        results = body.get("result") or []
        all_rulesets.extend(results)

        info = body.get("result_info") or {}
        total_pages = info.get("total_pages")
        if total_pages is not None:
            if page >= total_pages:
                break
        elif len(results) < per_page:
            break
        page += 1

    return [
        rs
        for rs in all_rulesets
        if rs.get("kind") == "custom" and rs.get("phase") == PHASE
    ]


def fetch_ruleset(client: CloudflareClient, scope: Scope, ruleset_id: str) -> Dict[str, Any]:
    body = client.get(f"{scope.prefix}/rulesets/{ruleset_id}")
    return body["result"]


# --------------------------------------------------------------------------- #
# Rule helpers
# --------------------------------------------------------------------------- #
def copy_rule(rule: Dict[str, Any]) -> Dict[str, Any]:
    """Produce a clean, writable copy of a rule for a *different* ruleset."""
    out: Dict[str, Any] = {}
    for field in COPYABLE_FIELDS:
        if field in rule and rule[field] is not None:
            out[field] = rule[field]
    # Default enabled True if the source didn't specify.
    out.setdefault("enabled", True)
    return out


def is_execute_rule_for(rule: Dict[str, Any], ruleset_id: str) -> bool:
    return (
        rule.get("action") == "execute"
        and (rule.get("action_parameters") or {}).get("id") == ruleset_id
    )


def is_movable_rule(rule: Dict[str, Any]) -> bool:
    """We only move real custom rules, not 'execute' deployment rules."""
    return rule.get("action") != "execute"


# --------------------------------------------------------------------------- #
# Interactive selection
# --------------------------------------------------------------------------- #
def _print_rules_table(rules: List[Dict[str, Any]]) -> None:
    print("\nCurrent custom rules in the entry point:")
    print("-" * 78)
    for i, r in enumerate(rules, 1):
        state = "on " if r.get("enabled", True) else "OFF"
        desc = r.get("description") or "(no description)"
        expr = (r.get("expression") or "").replace("\n", " ")
        if len(expr) > 60:
            expr = expr[:57] + "..."
        print(f"[{i:>2}] ({state}) {desc}")
        print(f"      action={r.get('action')}  expr={expr}")
    print("-" * 78)


def _print_rulesets(rulesets: List[Dict[str, Any]]) -> None:
    if not rulesets:
        print("\nNo existing custom rulesets found.")
        return
    print("\nExisting custom rulesets:")
    for i, rs in enumerate(rulesets, 1):
        print(f"  [{i}] {rs.get('name')}  (id={rs.get('id')})")


def _parse_indices(raw: str, count: int) -> List[int]:
    """Parse '1,3,5' or '1-3,6' or 'all' into 0-based indices."""
    raw = raw.strip().lower()
    if raw in ("all", "*"):
        return list(range(count))
    chosen: List[int] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            for n in range(int(lo), int(hi) + 1):
                chosen.append(n - 1)
        else:
            chosen.append(int(part) - 1)
    # validate + dedupe preserving order
    seen = set()
    result = []
    for idx in chosen:
        if idx < 0 or idx >= count:
            raise ValueError(f"index {idx + 1} out of range 1..{count}")
        if idx not in seen:
            seen.add(idx)
            result.append(idx)
    return result


class TargetRuleset:
    """A planned target: either an existing ruleset or a new one to create."""

    def __init__(self, *, existing: Optional[Dict[str, Any]] = None,
                 new_name: Optional[str] = None, new_desc: str = ""):
        self.existing = existing
        self.new_name = new_name
        self.new_desc = new_desc
        self.rule_indices: List[int] = []  # indices into the entry-point rules list

    @property
    def display_name(self) -> str:
        return self.existing["name"] if self.existing else self.new_name  # type: ignore

    @property
    def is_new(self) -> bool:
        return self.existing is None

    def key(self) -> str:
        return f"existing:{self.existing['id']}" if self.existing else f"new:{self.new_name}"


def build_plan(
    entry_rules: List[Dict[str, Any]],
    rulesets: List[Dict[str, Any]],
) -> List[TargetRuleset]:
    """Interactively build the mapping of rules -> target rulesets."""
    movable = [r for r in entry_rules if is_movable_rule(r)]
    if not movable:
        print("No movable custom rules found in the entry point. Nothing to do.")
        return []

    targets: Dict[str, TargetRuleset] = {}

    while True:
        _print_rules_table(movable)
        raw = input(
            "\nEnter rule numbers to move (e.g. 1,3,5 or 2-4 or 'all'), "
            "or press Enter to finish: "
        ).strip()
        if not raw:
            break
        try:
            indices = _parse_indices(raw, len(movable))
        except ValueError as exc:
            print(f"  ! {exc}")
            continue
        if not indices:
            continue

        _print_rulesets(rulesets)
        choice = input(
            "Target ruleset: enter an existing number, or 'n' to create a new one: "
        ).strip().lower()

        target: Optional[TargetRuleset] = None
        if choice == "n":
            name = input("  New ruleset name: ").strip()
            if not name:
                print("  ! Name is required; skipping.")
                continue
            desc = input("  New ruleset description (optional): ").strip()
            target = TargetRuleset(new_name=name, new_desc=desc)
            targets.setdefault(target.key(), target)
            target = targets[target.key()]
        else:
            try:
                rs_idx = int(choice) - 1
                if rs_idx < 0 or rs_idx >= len(rulesets):
                    raise ValueError
            except ValueError:
                print("  ! Invalid ruleset choice; skipping.")
                continue
            existing = rulesets[rs_idx]
            tmp = TargetRuleset(existing=existing)
            targets.setdefault(tmp.key(), tmp)
            target = targets[tmp.key()]

        for idx in indices:
            if idx not in target.rule_indices:
                target.rule_indices.append(idx)
        print(
            f"  -> queued {len(indices)} rule(s) for ruleset '{target.display_name}'."
        )

        more = input("Add another mapping? [y/N]: ").strip().lower()
        if more != "y":
            break

    return [t for t in targets.values() if t.rule_indices]


# --------------------------------------------------------------------------- #
# Dry-run preview
# --------------------------------------------------------------------------- #
def print_dry_run(
    scope: Scope,
    entry_rules: List[Dict[str, Any]],
    movable: List[Dict[str, Any]],
    plan: List[TargetRuleset],
    originals_action: str,
) -> None:
    print("\n" + "=" * 78)
    print("DRY RUN — planned changes")
    print("=" * 78)
    print(f"Scope: {scope}")
    for target in plan:
        kind = "CREATE new ruleset" if target.is_new else "UPDATE existing ruleset"
        print(f"\n{kind}: '{target.display_name}'"
              + ("" if target.is_new else f" (id={target.existing['id']})"))
        for idx in target.rule_indices:
            r = movable[idx]
            desc = r.get("description") or "(no description)"
            print(f"    + copy rule: {desc}  [action={r.get('action')}]")
        print(f"    + ensure entry point has an 'execute' rule deploying this ruleset")
        verb = "DISABLE" if originals_action == "disable" else "DELETE"
        for idx in target.rule_indices:
            r = movable[idx]
            desc = r.get("description") or "(no description)"
            print(f"    * {verb} original entry-point rule: {desc}")
    print("\n" + "=" * 78)


# --------------------------------------------------------------------------- #
# Apply
# --------------------------------------------------------------------------- #
def apply_plan(
    client: CloudflareClient,
    scope: Scope,
    entrypoint: Dict[str, Any],
    movable: List[Dict[str, Any]],
    plan: List[TargetRuleset],
    originals_action: str,
) -> None:
    entrypoint_id = entrypoint["id"]
    moved_original_ids: List[str] = []

    # 1) Create / populate target rulesets.
    for target in plan:
        rules_payload = [copy_rule(movable[idx]) for idx in target.rule_indices]

        if target.is_new:
            print(f"\nCreating custom ruleset '{target.new_name}' ...")
            body = client.post(
                f"{scope.prefix}/rulesets",
                {
                    "name": target.new_name,
                    "description": target.new_desc,
                    "kind": "custom",
                    "phase": PHASE,
                    "rules": rules_payload,
                },
            )
            ruleset_id = body["result"]["id"]
            print(f"  created ruleset id={ruleset_id} with {len(rules_payload)} rule(s).")
        else:
            ruleset_id = target.existing["id"]
            print(f"\nAppending {len(rules_payload)} rule(s) to '{target.display_name}' "
                  f"(id={ruleset_id}) ...")
            for rule in rules_payload:
                client.post(f"{scope.prefix}/rulesets/{ruleset_id}/rules", rule)
            print("  done.")

        # 2) Deploy: ensure the entry point executes this ruleset.
        already_deployed = any(
            is_execute_rule_for(r, ruleset_id) for r in entrypoint.get("rules", [])
        )
        if already_deployed:
            print("  entry point already deploys this ruleset; skipping execute rule.")
        else:
            print("  adding 'execute' rule to entry point ...")
            client.post(
                f"{scope.prefix}/rulesets/{entrypoint_id}/rules",
                {
                    "action": "execute",
                    "action_parameters": {"id": ruleset_id},
                    "expression": "true",
                    "description": f"Execute custom ruleset '{target.display_name}'",
                    "enabled": True,
                },
            )
            print("  deployed.")

        # Track originals for disable/delete.
        for idx in target.rule_indices:
            moved_original_ids.append(movable[idx]["id"])

    # 3) Handle the original entry-point rules.
    if not moved_original_ids:
        return

    if originals_action == "disable":
        print("\nDisabling original entry-point rules ...")
        for rule in movable:
            if rule["id"] in moved_original_ids:
                payload = copy_rule(rule)
                payload["enabled"] = False
                client.patch(
                    f"{scope.prefix}/rulesets/{entrypoint_id}/rules/{rule['id']}",
                    payload,
                )
                print(f"  disabled: {rule.get('description') or rule['id']}")
    elif originals_action == "delete":
        print("\nDeleting original entry-point rules ...")
        for rule in movable:
            if rule["id"] in moved_original_ids:
                client.delete(
                    f"{scope.prefix}/rulesets/{entrypoint_id}/rules/{rule['id']}"
                )
                print(f"  deleted: {rule.get('description') or rule['id']}")

    print("\nAll changes applied successfully.")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Move Cloudflare WAF custom rules into custom rulesets."
    )
    p.add_argument(
        "--env-file",
        default=os.environ.get("ENV_FILE", ".env"),
        help="Path to a .env file to load config from (default: .env).",
    )
    p.add_argument(
        "--scope",
        choices=["zone", "account"],
        default=os.environ.get("CLOUDFLARE_SCOPE", "zone"),
        help="Ruleset scope (default: zone).",
    )
    p.add_argument("--zone-id", default=os.environ.get("CLOUDFLARE_ZONE_ID"))
    p.add_argument("--zone-name", default=os.environ.get("CLOUDFLARE_ZONE_NAME"))
    p.add_argument("--account-id", default=os.environ.get("CLOUDFLARE_ACCOUNT_ID"))
    p.add_argument(
        "--originals",
        choices=["disable", "delete"],
        default="disable",
        help="What to do with the original entry-point rules after copying "
             "(default: disable).",
    )
    p.add_argument(
        "--yes",
        action="store_true",
        help="Skip the confirmation prompt and apply immediately.",
    )
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    # Load .env before argparse, since defaults are read from the environment.
    # Do a light pre-scan so an explicit --env-file is honored.
    argv_list = list(argv) if argv is not None else sys.argv[1:]
    env_file = os.environ.get("ENV_FILE", ".env")
    for i, tok in enumerate(argv_list):
        if tok == "--env-file" and i + 1 < len(argv_list):
            env_file = argv_list[i + 1]
        elif tok.startswith("--env-file="):
            env_file = tok.split("=", 1)[1]
    load_dotenv(env_file)

    args = parse_args(argv)

    token = os.environ.get("CLOUDFLARE_API_TOKEN")
    if not token:
        print("ERROR: set CLOUDFLARE_API_TOKEN in your environment.", file=sys.stderr)
        return 2

    client = CloudflareClient(token)

    # Resolve scope.
    try:
        if args.scope == "account":
            if not args.account_id:
                print("ERROR: --account-id (or CLOUDFLARE_ACCOUNT_ID) is required "
                      "for account scope.", file=sys.stderr)
                return 2
            scope = Scope("account", args.account_id)
        else:
            zone_id = args.zone_id
            if not zone_id and args.zone_name:
                print(f"Resolving zone id for '{args.zone_name}' ...")
                zone_id = resolve_zone_id(client, args.zone_name)
            if not zone_id:
                print("ERROR: provide --zone-id, CLOUDFLARE_ZONE_ID, or --zone-name.",
                      file=sys.stderr)
                return 2
            scope = Scope("zone", zone_id)
    except CloudflareError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"Target scope: {scope}")

    # Fetch current state.
    try:
        print("Fetching entry point custom rules ...")
        entrypoint = fetch_entrypoint(client, scope)
        entry_rules = entrypoint.get("rules", []) or []
        print(f"  found {len(entry_rules)} rule(s) in the entry point.")

        print("Fetching existing custom rulesets ...")
        rulesets = fetch_custom_rulesets(client, scope)
        print(f"  found {len(rulesets)} custom ruleset(s).")
    except CloudflareError as exc:
        print(f"ERROR while fetching: {exc}", file=sys.stderr)
        return 1

    movable = [r for r in entry_rules if is_movable_rule(r)]

    # Build plan interactively.
    plan = build_plan(entry_rules, rulesets)
    if not plan:
        print("\nNothing selected. Exiting.")
        return 0

    # Dry run.
    print_dry_run(scope, entry_rules, movable, plan, args.originals)

    if not args.yes:
        confirm = input("\nApply these changes? Type 'yes' to proceed: ").strip().lower()
        if confirm != "yes":
            print("Aborted. No changes made.")
            return 0

    # Apply.
    try:
        apply_plan(client, scope, entrypoint, movable, plan, args.originals)
    except CloudflareError as exc:
        print(f"\nERROR while applying: {exc}", file=sys.stderr)
        print("Some changes may have been partially applied; review in the dashboard.",
              file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
