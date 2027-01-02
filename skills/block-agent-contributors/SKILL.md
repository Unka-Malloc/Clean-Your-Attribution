---
name: block-agent-contributors
description: Audit GitHub repositories' Contributors sidebars for commercial AI agent or bot pollution, then deploy a cloud-only GitHub Branch Ruleset (`block-agent-contributors`) that blocks AI agents and bots from entering GitHub Contributors via commit author email, committer email, or `Co-authored-by:` trailers — without touching repository files, workflows, commit body prose, or existing branch protection rulesets. Use when protecting GitHub Contributors purely through GitHub Rulesets.
---

# Block Agent Contributors — cloud-only GitHub Ruleset skill

Keep commercial AI coding tools and bots out of a repository's **GitHub Contributors** list using **GitHub Rulesets alone** — no workflow files, no CI minutes, no repository commits, and no interference with commit body prose or PR descriptions.

## Scope and boundaries

- **What this skill guards:** only the three commit metadata fields that GitHub maps to accounts in the **Contributors** sidebar:
  1. Commit **Author email** (`commit_author_email_pattern`)
  2. **Committer email** (`committer_email_pattern`)
  3. **`Co-authored-by:`** trailers in commit messages (`commit_message_pattern`)
- **What this skill deliberately ignores:** PR titles/bodies, `Generated with …` badges, `Generated-by:` / `Assisted-by:` trailers, and ordinary commit-body prose (none of these add accounts to GitHub's Contributors list).
- **Only touch Rulesets:** do not add GitHub Actions workflows, do not change repository merge settings, and do not modify or delete existing branch/tag protection rulesets.
- **When to use `clean-your-attribution` instead:** use the companion `clean-your-attribution` skill when you want to disable local agents' own attribution settings (`cya agents off`), install local hooks (`cya hook`), scrub unpublished local commits (`cya clean`), or enforce full commit/PR-body scanning.

## 1. Audit Contributors first (before adding Rulesets)

A Ruleset only blocks **future** pushes and merges; it cannot remove an account that already entered Contributors. Always audit every target repository before installing Rulesets:

1. **Enumerate strictly public repositories** per organization (e.g. `https://github.com/orgs/<ORG>/repositories?q=is%3Apublic`, verifying each row's `Public` visibility badge — GitHub's React repo list may display private repos if the query parameter is omitted or ignored).
2. **Inspect the actual Contributors sidebar** for every target repo:
   - Endpoint (same-origin in logged-in browser): `/<OWNER>/<REPO>/contributors_list?current_repository=<REPO>&deferred=true`
   - Why the sidebar and not just default-branch commit logs: GitHub's homepage Contributors sidebar indexes reachable refs (including tags) and reflects `Author` + `Co-authored-by:` mappings.
3. **Inspect existing Rulesets** at `/<OWNER>/<REPO>/settings/rules` so you skip repos that already have `block-agent-contributors` and never disturb existing protection rulesets.
4. **Gate on audit findings:**
   - **Polluted repo** (commercial AI tool or unwanted bot already appears in Contributors): **stop and report it to the user** before making changes — removing an existing contributor requires rewriting history + purging tags or rebuilding the repository.
   - **Clean repo** (only expected human/owner accounts): proceed to Step 2.

## 2. Exact Ruleset specification (`block-agent-contributors`)

Every repository gets one branch ruleset with these exact settings:

| Field | Value | Why |
| --- | --- | --- |
| **Ruleset Name** | `block-agent-contributors` | Distinct name; never collides with existing branch/release rulesets |
| **Target** | Branch (`~ALL` — Include all branches) | Covers direct pushes, feature branches, and PR merges across every branch |
| **Enforcement** | `Active` (`active` via API / `enabled` in UI data) | Enforces immediately at push and merge time |
| **Bypass list** | Empty (`[]`) | Even repo admins cannot accidentally push or web-merge a commercial agent into Contributors |
| **Branch lifecycle rules** | **All unchecked** (explicitly uncheck GitHub UI's default `Restrict deletions` and `Block force pushes`) | Leaving `deletion` or `non_fast_forward` enabled on `~ALL` breaks deleting merged PR branches and force-pushing topic branches |

### The 3 Commit Metadata Restrictions (RE2, `operator: "regex"`, `negate: true`)

GitHub allows **at most one restriction per metadata type** per ruleset (one Author email, one Committer email, one Commit message). All three use RE2 (`Must not match a given regex pattern`).

#### 1) `commit_author_email_pattern` — `Block AI agent and bot author emails`

```regex
(?i)^(?:(?:[0-9]+\+)?(?:codex|claude|cursoragent|commandcodebot|copilot|openhands|codegen-sh|gemini-cli|gemini-code-assist)@users\.noreply\.github\.com|[^@>\n]*(?:\[bot\]|agent)[^@>\n]*@[^>\n]+|(?:[^@>\n]*[._+-])?bot@[^>\n]+|[^@>\n]+@(?:openai\.com|chatgpt\.com|dotmail\.com|anthropic\.com|cursor\.com|devin\.ai|cognition\.ai|factory\.ai|aider\.chat|all-hands\.dev|warp\.dev|coderabbit\.ai|codeium\.com|windsurf\.com|augmentcode\.com|ampcode\.com|cline\.bot|sweep\.dev|trae\.ai|codegen\.sh|kiro\.dev|lovable\.dev|qodo\.ai|sourcery\.ai|ellipsis\.dev|greptile\.com|kilo\.ai|roocode\.com|opencode\.ai|manus\.im)|(?:copilot@github\.com|jules@google\.com|gemini@google\.com|gemini-code-assist@google\.com|noreply@google\.com|q-developer@amazon\.com|amazonq@amazon\.com|amazon-q@amazon\.com|kiro@(?:aws\.)?amazon\.com|amp@sourcegraph\.com|cody@sourcegraph\.com|junie@jetbrains\.com|ai@jetbrains\.com))$
```

#### 2) `committer_email_pattern` — `Block AI agent and bot committer emails`

Use the exact same pattern as `commit_author_email_pattern`.

> **Web-merge safety:** GitHub's web-merge committer is `noreply@github.com`. The pattern matches `copilot@github.com` specifically (never `@github.com` broadly), so normal PR merges, squash merges, and web commits continue working normally.

#### 3) `commit_message_pattern` — `Block AI agent and bot Co-authored-by trailers`

Because GitHub permits only one `commit_message_pattern` per ruleset, combine the denied commercial AI tool display names and denied email/domain/`[bot]`/`agent`/boundary-delimited `bot` addresses into a single `^[ \t]*co-authored-by:`-anchored RE2 pattern (plus `noreply@github.com` inside `Co-authored-by:` only, since human co-authors use `users.noreply.github.com` rather than GitHub's system `noreply@github.com`):

```regex
(?im)^[ \t]*co-authored-by:[ \t]*(?:(?:Cursor|Factory|OpenAI|ChatGPT|Codex|Copilot|GitHub[ \t]+Copilot|Gemini|CodeRabbit|OpenHands|Aider|Trae|Codegen|Cline|Sweep|Windsurf|Augment|Amp|Kiro|Junie|OpenCode|Qodo|Sourcery|Ellipsis|Greptile|Lovable|Manus|Command[ \t]*Code(?:Bot)?|Devin[ \t]+AI|Jules[ \t]+AI|Claude[ \t]+(?:Code|Opus|Sonnet|Haiku|AI)|Warp[ \t]+Agent|Amazon[ \t]+Q|Roo[ \t]+Code|Kilo[ \t]+Code|JetBrains[ \t]+AI|Replit[ \t]+Agent)(?:[ \t\-(:/][^<\n]*)?[ \t]*<|[^<\n]*(?:\[bot\]|agent)[^<\n]*<|[^\n]*<(?:(?:[0-9]+\+)?(?:codex|claude|cursoragent|commandcodebot|copilot|openhands|codegen-sh|gemini-cli|gemini-code-assist)@users\.noreply\.github\.com|[^@>\n]*(?:\[bot\]|agent)[^@>\n]*@[^>\n]+|(?:[^@>\n]*[._+-])?bot@[^>\n]+|[^@>\n]+@(?:openai\.com|chatgpt\.com|dotmail\.com|anthropic\.com|cursor\.com|devin\.ai|cognition\.ai|factory\.ai|aider\.chat|all-hands\.dev|warp\.dev|coderabbit\.ai|codeium\.com|windsurf\.com|augmentcode\.com|ampcode\.com|cline\.bot|sweep\.dev|trae\.ai|codegen\.sh|kiro\.dev|lovable\.dev|qodo\.ai|sourcery\.ai|ellipsis\.dev|greptile\.com|kilo\.ai|roocode\.com|opencode\.ai|manus\.im)|(?:copilot@github\.com|jules@google\.com|gemini@google\.com|gemini-code-assist@google\.com|noreply@google\.com|q-developer@amazon\.com|amazonq@amazon\.com|amazon-q@amazon\.com|kiro@(?:aws\.)?amazon\.com|amp@sourcegraph\.com|cody@sourcegraph\.com|junie@jetbrains\.com|ai@jetbrains\.com)|noreply@github\.com)>)
```

- **Human safety:** `^[ \t]*co-authored-by:` requires an email bracket `<`, uses delimiter-bounded product suffixes (`[ \t\-(:/]`) so words like `Ampersand` never false-positive, uses delimiter-bounded `bot@` (`[._+-]bot@`) so surnames like `Abbott`/`Talbot` never false-positive, omits bare squatted human logins (`jules`, `kiro`, `junie`, `windsurf`, `opencode`, `roocode`, `kilocode`) from `users.noreply.github.com`, and omits single-word human first names (`Devin`, `Claude`, `Jules`) from bare name matching — matching them only by verified vendor/bot addresses or explicit multi-word product/model names (`Devin AI`, `Claude Code`, `Claude Opus ...`). Human co-authors pass untouched.
- **Strict whitelist variant (optional for solo/private org repos that never accept external PRs):** instead of a deny list, set `commit_author_email_pattern` and `committer_email_pattern` to `Must match` (`negate: false`) your own email(s)/domain (plus `noreply@github.com` for committer) and set `commit_message_pattern` to `Must not match` `(?im)^co-authored-by:`.

## 3. Deploy: pilot first, then roll out and verify

Always **pilot on one repository first**, inspect the saved ruleset, and only then roll out across the remaining clean repositories.

### Path A — GitHub REST API (when write API auth is available)

POST the following payload to `/repos/{owner}/{repo}/rulesets` (or `/orgs/{org}/rulesets` on GitHub Team/Enterprise to cover all current and future org repos in one ruleset):

```json
{
  "name": "block-agent-contributors",
  "target": "branch",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "include": ["~ALL"],
      "exclude": []
    }
  },
  "rules": [
    {
      "type": "commit_author_email_pattern",
      "parameters": {
        "name": "Block AI agent and bot author emails",
        "operator": "regex",
        "negate": true,
        "pattern": "<AUTHOR_EMAIL_REGEX>"
      }
    },
    {
      "type": "committer_email_pattern",
      "parameters": {
        "name": "Block AI agent and bot committer emails",
        "operator": "regex",
        "negate": true,
        "pattern": "<COMMITTER_EMAIL_REGEX>"
      }
    },
    {
      "type": "commit_message_pattern",
      "parameters": {
        "name": "Block AI agent and bot Co-authored-by trailers",
        "operator": "regex",
        "negate": true,
        "pattern": "<COAUTHORED_BY_REGEX>"
      }
    }
  ],
  "bypass_actors": []
}
```

### Path B — Logged-in browser UI (when API is read-only)

1. Open `https://github.com/<OWNER>/<REPO>/settings/rules/new?target=branch` in a background tab (if GitHub prompts for Sudo/Passkey/2FA, stop and let the user confirm in the browser).
2. Fill **Ruleset Name** = `block-agent-contributors`.
3. Change **Enforcement status** from `Disabled` to `Active`.
4. Leave **Bypass list** empty.
5. Click **Add target** -> **Include all branches** (`~ALL`).
6. **Uncheck** `Restrict deletions` and `Block force pushes` (checked by default in GitHub's new-ruleset UI).
7. Check **Restrict commit metadata**, then click **Add restriction** three times to add `Author email`, `Committer email`, and `Commit message`, each with `Must not match a given regex pattern` (`regex:negate`) and the patterns from Step 2.
8. Click **Create** and wait for redirect to `/<OWNER>/<REPO>/settings/rules/<ID>`.
9. **Verify every created ruleset** by fetching `/<OWNER>/<REPO>/settings/rules/<ID>` and checking `react-app[app-name="repos-rules"] script[data-target="react-app.embeddedData"]` -> `payload.ruleset`:
   - `name === "block-agent-contributors"`
   - `enforcement === "enabled"`
   - `bypassActors.length === 0`
   - `conditions[0].parameters.include` is `["~ALL"]`
   - `rules` contains **exact** sorted types `["commit_author_email_pattern", "commit_message_pattern", "committer_email_pattern"]`, all with `negate: true` and `operator: "regex"` (no stray `deletion` or `non_fast_forward` rules).
10. Close only the temporary tabs you opened; leave all user tabs untouched.

## 4. Verified GitHub platform constraints

- **Personal user repositories do NOT support `Restrict commit metadata`:** on `/<personal-user>/<repo>/settings/rules/new?target=branch`, GitHub omits the `Restrict commit metadata` checkbox entirely. Migrating a repository into a GitHub Organization immediately unlocks it.
- **Public repos under GitHub Free Organizations DO support it:** even though GitHub's UI displays an `"Metadata restrictions are available to Enterprise organizations"` upsell banner, creating, saving, and enforcing `Active` commit metadata rulesets works natively on public organization repositories.
- **Private organization repos & Organization-wide rulesets:** require GitHub Team or Enterprise.
- **Tags are outside branch metadata rules:** GitHub's `commit_*_pattern` rules are branch-scoped. Because tags can also keep old commits reachable in the Contributors sidebar cache, protect tags separately on repos where non-admins can push tags.
- **Single slot per metadata type:** GitHub rejects adding a second `commit_message_pattern` inside the same ruleset ("All metadata restrictions have been used"). Keep all `Co-authored-by:` checks consolidated in one RE2 expression.

## Install

Link this directory into your agent skills directory alongside `clean-your-attribution`:

```sh
ln -s /path/to/clean-your-attribution/skills/block-agent-contributors ~/.agents/skills/block-agent-contributors
```
