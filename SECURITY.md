# PALACO-BOOK-1 security and release policy

## Scope

This repository contains the PALACO Bluebook application (Next.js, TypeScript,
React and SQLite) and architecture documentation. Documents, tests and CI
results are **evidence**, not authorization to issue identities, release
credentials, merge protected branches, or deploy to production.

## Local data and credentials

- Keep credentials in environment variables; never commit `.env` files,
  private keys, tokens, or account/session secrets.
- Keep SQLite databases, journals and WAL files outside source control.
  The `.gitignore` prevents accidental addition of common filenames, but
  **does not remove files that Git already tracks**.
- If a secret or sensitive record was committed, revoke/rotate it promptly,
  assess exposure and use an approved history-cleanup procedure. Simply
  deleting it in a later commit is not sufficient.

## Pull request gates

1. Make changes on a feature branch; retain human review.
2. Run `npm run typecheck`, `npm test` and `npm run build`.
3. Check the complete diff for secrets, personal data, unsafe logging,
   unauthorized network calls and SQLite persistence changes.
4. Do not treat a synthetic/mock provider as a validated live provider.
5. Release, identity issuance, and production deployment remain **HOLD**
   until explicitly authorized and supported by independently verified evidence.

## Reporting

Report suspected security flaws privately to the repository maintainers.
Do not put exploit details, live tokens or personal data in public issues.

## Dependency source gate

The pre-install `check-dependency-sources.mjs` gate accepts only explicit
three-component semver versions and supported comparator/range expressions in
direct `package.json` declarations. It rejects URL/Git/local/alias sources,
mutable dist-tags (such as `latest`), and wildcard ranges. It checks production,
development, optional and peer dependency sections. A future dependency that
requires a different syntax needs explicit policy review before use. This is a narrow
manifest policy: it does not scan transitive dependencies or guarantee a
malware-free supply chain.

The repository now contains a pinned npm v3 `package-lock.json`, derived
from the verified CI #460 candidate. A successful CI #470 confirmed the
**committed** lockfile path: offline metadata validation, `npm ci`,
TypeScript checks, regression tests, build and npm audit.

## Required dependency lockfile gate

`scripts/verify-lockfile.mjs` checks that root dependency declarations match,
the expected direct dependencies exist, each nested package is pinned with
approved integrity metadata and HTTPS `registry.npmjs.org` origins, and
every version override is satisfied (including nested instances).

CI **requires `package-lock.json` to be tracked by Git**. It validates
the lockfile before installing, records SHA-256, installs via `npm ci`, then
validates the metadata and checksum again. There is **no automatic fallback
to `npm install`** and no generation of unreviewed lockfiles in CI.

Any dependency update must change both the manifest and the lockfile in
a reviewed feature-branch commit. Regenerate, inspect all new package
origins, checksums and advisories, and obtain fresh CI evidence before
considering the PR for human review. These checks establish technical
consistency, not independent supplier trust or production authorization.

## npm advisory scan — evidence only

CI executes `npm audit --json --audit-level=low` against the installed
dependency graph. `scripts/summarize-npm-audit.mjs` creates
`npm-audit-summary.json` containing severity counts, a constrained list of affected npm package names (when the scanner supplies valid details), a status
(`NO_FINDINGS`, `FINDINGS`, or `ERROR`) and `release_authorization: DENY`.
The summary is retained as a GitHub Actions artifact for seven days.

- Any `FINDINGS` (**info, low, moderate, high or critical**) causes CI
  failure. This is a zero-reported-findings CI policy, not a guarantee that
  the entire dependency ecosystem has zero undiscovered vulnerabilities.
- `ERROR` causes CI failure: an incomplete or failed scan must never be
  presented as a clean result.
- `NO_FINDINGS` means no findings reported by npm at scan time; it is not
  a guarantee of dependency safety or an authorization to deploy.
- Raw advisory output is deliberately not published as an artifact.
  CI only uploads the sanitized summary; access to GitHub job logs/artifacts
  remains subject to repository policy.

## Vulnerability triage evidence

Audit summaries include `affected_packages` with package identifier, severity,
direct dependency marker and whether npm reports a fix is available. Detailed
advisory text, arbitrary URLs, fix command output and proof-of-concept content
are not copied into the artifact. Missing package details are explicitly
marked `UNAVAILABLE` and cannot be treated as proof that no packages are
affected.

TypeScript checks, unit tests and build run **before** the blocking audit,
so engineering status remains visible even when any reported vulnerability
correctly fails CI. Every finding is a merge/release blocker requiring
review, remediation and a repeat scan. A successful CI run still does not
supersede independent human review or GO-13 HOLD.


## Evidence-to-source binding

The sanitized `npm-audit-summary.json` now also records the CI checkout
commit identifier (`GITHUB_SHA`) and SHA-256 of the **exact tracked**
`package-lock.json` bytes. Missing or malformed provenance causes the
audit step to fail closed, even if npm reports no findings. These fields
allow later investigators to compare the artifact to its specific source
revision and lockfile, but do not themselves authenticate GitHub, npm,
or the runtime environment.

For `pull_request` events, `GITHUB_SHA` can represent the temporary
GitHub-generated merge commit rather than the PR branch tip. Reviewers must
use the workflow run metadata to distinguish these; never silently
substitute a branch SHA when verifying audit provenance.

## Independent audit evidence verification gate

After npm's scanner succeeds, CI runs
`node scripts/verify-audit-evidence.mjs` **before** uploading the
sanitized artifact. This is a separate verifier that reads the finished
report and `package-lock.json` directly from disk and obtains the actual
checkout SHA via `git rev-parse HEAD`. It requires:

- Known report schema, `release_authorization: DENY`, and `NO_FINDINGS`.
- All severity counters and their total equal to zero.
- No affected packages and complete package-detail metadata.
- Exact match between the report's Git checkout SHA and Git HEAD.
- Exact match between the report's lockfile SHA-256 and current lockfile bytes.

Any missing, inconsistent or altered field fails the independent CI gate.
The artifact-upload step remains `if: always()` so failed scans can still
leave forensic evidence; such artifacts are **not** an approval. Both the
scanner and this verifier are executed within the same CI environment, so
this is consistency verification, not a third-party attestation.

## Deterministic dependency inventory (review-only)

After `npm ci` and locked-source verification, CI generates a
`npm-dependency-inventory.json` artifact, retained for seven days.
The inventory is computed entirely from the committed npm lockfile,
not from mutable registry queries. Its source SHA-256 and checkout Git
commit permit comparison between builds. It lists package location,
name, pinned version, direct/optional flags, and package names with
multiple resolved versions.

The inventory never grants release authority (`release_authorization:
DENY`). A stable inventory is not a full software bill of materials,
license audit, supplier attestation, or proof that packages are safe.
Potential duplicate versions are visibility signals, not automatic
vulnerability findings.

## Cross-artifact inventory and audit consistency

CI now runs `scripts/verify-dependency-inventory.mjs` after the independent
npm audit verification and **before** publishing the inventory artifact.
It reconstructs the inventory from the committed lockfile and actual Git
checkout and requires an exact match with the generated inventory. It also
checks audit evidence against the same checkout SHA and lockfile SHA-256.
Any altered package, reordered or missing entry, discrepant summary count,
or mismatched audit source fails closed.

This verifies two reports refer to the same local build inputs. It does not
prove that upstream packages are benign, that all vulnerabilities have been
discovered, or that the software may be released.

## Registry tarball identity binding

The offline lockfile validator now requires each npm tarball URL to name
**exactly the same package and pinned version** as its lockfile installation
entry. For example, `node_modules/@scope/example` version `1.2.3` must
resolve to
`https://registry.npmjs.org/@scope/example/-/example-1.2.3.tgz`.
This includes matching the raw URL byte-for-byte against its canonical form,
rejecting query strings, fragments, percent-encoded aliases and path
normalization tricks. The check applies to nested dependencies too.

Only approved registry origins are allowed; checksums still protect package
content against accidental changes. This is URL identity consistency,
**not** independent registry trust or a guarantee of artifact safety.

## GitHub Actions supply-chain hardening

The CI workflow pins external actions to **full 40-character Git commit
identifiers**, rather than mutable major-version tags, and checks out source
with `persist-credentials: false`. The global token permissions remain
limited to `contents: read`.

The pre-install `scripts/check-ci-action-pins.mjs` gate rejects mutable or
dynamic external Action references and fails if checkout token persistence
or read-only permissions are no longer explicitly configured. Regression
tests exercise the policy with valid and malicious workflow snippets.

The pinned actions currently originate from reviewed release identifiers:
`actions/checkout` v4.2.2, `actions/setup-node` v4.4.0 and
`actions/upload-artifact` v4.6.2. Pinning prevents reference movement;
it does **not** guarantee those action implementations or their upstream
dependencies are free of vulnerabilities. Future updates require review
of the exact action commit, a deliberate pinned SHA change and new CI evidence.

## Exact GitHub Actions allowlist

The CI policy additionally requires the **specific approved SHA** for each
GitHub Action, not merely any syntactically valid 40-character hash. The
allowed invocations are one `actions/checkout`, one `actions/setup-node`
and two `actions/upload-artifact` steps, each at their documented pinned
commit. Missing, additional, substituted or stale action versions fail the
pre-install policy check.

Changes to the Action set therefore require an explicit policy and test
update, review of the proposed source and SHA, and fresh CI evidence.
This count-based guard covers the currently used CI workflow; it does not
analyze arbitrary shell scripts, invoked workflows or actions in other
workflow files. GO-13 remains HOLD regardless of green checks.

## Restricted CI events and token permissions

The CI policy also requires exactly two unprivileged workflow events:
`push` and `pull_request`. Changes introducing
`pull_request_target`, `workflow_run`, `workflow_dispatch`, or other
events fail the in-workflow policy check pending explicit review.

Global GitHub token permissions must remain `contents: read`, with
**no job-level permissions overrides** and no additional global
scopes such as `id-token: write`. Negative tests exercise event changes,
permission elevation and duplicated permission sections.

**Important boundary:** because this policy checker executes as a step
inside the workflow, it cannot prevent a malicious action or privileged
event from running before the checker. Repository branch protection,
workflow review and GitHub settings must independently enforce the policy.
A passing CI result alone is not authorization to merge or deploy.

## Runner environment and execution bound

The CI job now uses the explicit GitHub-hosted runner label
`ubuntu-24.04`, rather than the moving `ubuntu-latest` alias.
The workflow policy also requires exactly one `runs-on` declaration
with that value and exactly one `timeout-minutes: 20` declaration.
A mutable, self-hosted or unreviewed runner substitution, duplicate
runner declaration, or enlarged/missing timeout fails the policy gate.

This pins the **Ubuntu release label**, not the complete hosted
runner image or its package inventory. GitHub may still update
software on that runner. Any environment change requires fresh
CI evidence. The checker executes inside CI and is not a substitute
for branch protection or independent workflow review.

## No masked CI failures

The CI workflow policy now refuses `continue-on-error` declarations
anywhere in the checked workflow, including a literal `false` that could
later be changed unnoticed. A failed security, test, build or provenance
check must fail its job.

The sole approved unconditional `if: always()` declaration is the
upload step named `Upload sanitized npm audit summary`. Keeping this
evidence upload unconditional supports triage when a previous step
fails; it does not turn the failed job green or authorize release.

The checker is deliberately scoped to this workflow's text and should
not be treated as a general-purpose YAML security parser. Branch
protection and mandatory human review must provide independent
enforcement before merging workflow changes.

## Mandatory CI steps must not be conditionally bypassed

The workflow policy now rejects **all** `if:` condition declarations
except the existing `if: always()` on the `Upload sanitized npm audit
summary` step. This blocks bypass attempts such as `if: false`,
`if: success()`, GitHub expressions, or a job-level condition that
silently skips required validation.

The audit artifact upload remains unconditional solely to preserve
forensic evidence after a failed step. This exception does not change
the job result or confer release authority. These are narrow
workflow-text checks, **not** a complete GitHub Actions YAML security
analysis. Independent reviews and GO-13 HOLD remain mandatory.

## Required CI gate order and command consistency

The new pre-install `scripts/check-ci-step-order.mjs` verifies that
the required named steps appear in the approved order: source and
dependency checks, immutable-lockfile installation, package inventory,
typecheck, tests, build, vulnerability audit, independent evidence
verification and review artifact uploads. It also verifies the approved
one-line commands, requires the mandatory npm audit and sanitizer,
and refuses extra jobs or unnamed `run:` steps.

Regression tests check reordered, deleted and renamed validation gates,
unexpected job additions and changed installation or audit commands.
This is a **local text-based consistency check**, not a general GitHub
Actions YAML parser; it does not prove the contents of arbitrary
multiline scripts are benign. Because it executes within the CI
workflow, protection of workflow changes requires external repository
rules and independent human review. GO-13 remains HOLD.

## Exact audit shell sequence

The CI step-order gate now checks the **complete approved multiline bash
body** that invokes `npm audit`: cleanup trap, exit-code capture,
re-enabling fail-on-error and the sanitized summary generator. It rejects
injected shell commands, changed interpreters, missing cleanup, and
reordered handling even when the required audit command still appears.
Negative regression tests cover each case.

This is a narrow defense against accidental or adversarial changes to
the checked workflow body, not a general shell parser. External branch
protection and review are still required; GO-13 stays HOLD.

## Pinned forensic artifact publication

The CI gate now compares the **entire final artifact upload configuration**
against the reviewed publication policy. It permits only the generated
`npm-dependency-inventory.json` and `npm-audit-summary.json` files, uploaded
through the approved pinned action. Both artifacts retain a seven-day
lifetime. The inventory upload requires its file (`if-no-files-found:
error`); the audit upload uses `if: always()` and warns when no sanitized
report exists after an earlier failed job.

Changes to artifact paths, names, retention periods, extra upload options,
or trailing workflow steps must fail the policy gate. Regression tests cover
file substitutions, alternate missing-file handling, retention changes and
unreviewed upload options. These checks protect the workflow's declared
settings, not external artifact-storage integrity or independent release
authority. GO-13 remains HOLD.

## Reviewed checkout and Node action inputs

In addition to exact approved Action commit SHAs, the CI policy now
verifies the **complete reviewed initial action-setup sequence**:
checkout without persisted credentials, followed by `setup-node`
using Node.js 22, with no additional action inputs. Changes that
select another checkout repository or ref, change fetch depth, alter
the Node runtime, add caching or custom package registry settings,
or supply a different token fail the policy gate.

These checks constrain the workflow configuration but do not pin
the underlying Node.js patch release or runner image revision, and
cannot independently verify the upstream Action code. The workflow
must still undergo human review and branch-protection checks before
merging. GO-13 and release authorization remain HOLD / DENY.

## Fail-closed npm audit status handling

The npm audit evidence generator treats only npm scanner exit status
`0` as a clean scan and `1` as a completed scan reporting findings.
Any other status is classified as a scanner/infrastructure `ERROR`,
even if partial vulnerability counts are present. An unexpected,
missing or malformed audit gate result cannot return a successful
exit code. Regression tests cover nonstandard exit codes and
unrecognized result states.

These controls prevent partial scanner failures from being mistaken
for valid security evidence. They do not establish that all packages
are vulnerability-free, and release authorization remains `DENY`.

## CI concurrency and branch isolation

The CI policy requires one top-level concurrency declaration:
`ci-${{ github.workflow }}-${{ github.ref }}` with
`cancel-in-progress: true`. The workflow checker rejects changed or
missing cancellation, unreviewed global grouping, duplicate blocks,
and job-level overrides. Grouping by workflow and full Git ref helps
prevent unrelated branches from canceling each other's verification
while replacing outdated runs on the same ref.

GitHub scheduling and artifact availability remain external to this
policy: a canceled run is **not** a passing result. Reviewers must
verify a successful run against the exact PR HEAD, and GO-13 remains
HOLD until independently authorized.

## Restricted CI execution contexts

The single-job verification workflow does not use workflow/job/step
`env` maps, deployment `environment`, `secrets` mapping, custom
`container`, `services`, `strategy` matrix or `defaults` overrides.
The CI policy checker rejects new declarations of any of these
keys. Negative regression tests cover injected environment variables,
production environment bindings, secret maps, container/service
launchers, matrices and alternative run defaults.

This prevents those configuration fields from being introduced without
an explicit policy revision and external review. It is a narrow,
text-based workflow guard rather than full YAML validation or a
runtime sandbox. The use of `GITHUB_SHA` and other GitHub-managed
environment variables by Node scripts does not constitute approval
for injecting arbitrary environment values. GO-13 stays HOLD.

## Git-tracked workflow inventory baseline

The pre-install CI policy gate enumerates the Git index using
`git ls-files --cached -z -- .github/workflows` and requires the **five
already established tracked workflows** to match the reviewed inventory:

- `.github/workflows/ci.yml`
- `.github/workflows/live-provider-conformance-launcher.yml`
- `.github/workflows/live-provider-conformance.yml`
- `.github/workflows/registry-contract.yml`
- `.github/workflows/veldgids-runtime-ci.yml`

Missing, renamed, duplicated or newly added workflow paths fail this
inventory check until separately reviewed. Existing other workflows are
**not** thereby validated against the specific restrictions of `ci.yml`;
their code, triggers, tokens and execution privileges require a
separate security review. This gate checks file names, not file contents.

**Important:** Because this checker runs *inside* one workflow, it cannot
prevent a newly added privileged workflow from starting before the check.
Repository rulesets, branch protection and independent human approval
remain mandatory. GO-13 stays HOLD / authorization DENY.

## Legacy workflow content drift boundary

In addition to checking the five tracked workflow paths, the CI policy
now hashes the working-tree contents of the four **existing non-CI
workflows** using `git hash-object` and compares each to its explicitly
recorded Git blob identifier. Any missing file or content drift fails
the CI policy gate until a reviewer intentionally updates the baseline.
The actively maintained `ci.yml` is not frozen by this legacy-content
gate; its behavior is constrained by separate checks.

**Residual risks, not security approvals:** the legacy workflows still
contain mutable action tags (`@v4`, `@v5`), moving
`ubuntu-latest` runners, and some `npm install` commands. The
live-provider conformance workflows also use manually initiated runs
with secrets and intentionally continue past the provider-execution step
to produce a separate verdict. These existing behaviors need their own
dedicated review before any security or release assurance can be made.
Pinning their existing blobs only detects changes; it does not make
those behaviors safe or apply the primary CI policy to them.

This internal check cannot prevent a privileged workflow from starting
before the CI check. Repository rulesets, branch protection and a
human security review remain independent requirements. GO-13 HOLD.

## Noncanonical GitHub Actions `uses` keys

The CI Action SHA checker now counts every YAML-style `uses` key,
including valid-but-noncanonical whitespace variants such as `uses :`.
Any variant that the strict approved-action scanner does not recognize
fails closed instead of silently skipping an extra unpinned Action.
Regression tests exercise hidden local/external Actions and mutated
mandatory action lines.

This is a targeted guard against alternate key spelling, not a full YAML
parser. Other ways to alter workflow semantics still require independent
GitHub branch protection and code review. GO-13 HOLD.

## YAML condition and command key variants

The CI policy gate now also rejects noncanonical YAML mapping keys
`if :`, `if  :`, `run :` and `run  :`. Such spellings are valid
YAML but were invisible to the earlier strict `if:` and `run:`
scanners. The guards compare the number of all YAML-style keys
against canonical keys before checking required conditions and
verification commands. Regression tests cover extra hidden step and
job conditions, hidden shell commands and edited mandatory run steps.

The guard is intentionally scoped to this canonical workflow rather
than a full YAML parser; it does not replace independent review or
repository protection. GO-13 remains HOLD.

## Fixed shell and working-directory execution context

The CI step-order validator now permits exactly one explicit
`shell: bash` declaration, within the approved npm-audit step, and
rejects any additional shell declaration (including `shell :` or
alternative shells). The validator also prohibits all step-level
`working-directory` overrides, including YAML whitespace variants.
These settings otherwise allow unchanged-looking `run:` commands to
execute in an unreviewed environment or directory. The existing
job/workflow `defaults` prohibition remains in force.

Regression tests cover unreviewed shells, altered audit shell keys,
missing audit shell declarations and redirected test execution. This
is an in-workflow textual guard, not independent workflow attestation.
GO-13 remains HOLD / DENY.

## Approved CI root structure

The main CI workflow must have exactly these five top-level YAML keys,
in reviewed order: `name`, `on`, `permissions`,
`concurrency`, and `jobs`. The policy gate rejects unexpected,
duplicated, removed, reordered or whitespace-variant root keys. This
prevents silently introducing root-level workflow features or
overriding the existing reviewed structure. Regression tests exercise
extra `run-name`, duplicate root blocks and altered spelling.

This control constrains only the textual root structure of the
reviewed `ci.yml`; it is not an independent YAML parser or a
replacement for GitHub branch protections and workflow review.
GO-13 remains HOLD / DENY.

## Quoted YAML security keys

YAML allows quoted mapping keys such as `'uses':`, `"if":`,
`'continue-on-error':` and `"permissions":`. The canonical CI
policy checks previously examined plain key spellings and could miss
such equivalent keys. The pinned-action preflight now rejects quoted
forms of action, condition, execution, credential, privilege and
error-suppression keys before dependency installation. Negative
regression tests cover quoted local/external actions, hidden step
conditions, shell commands, secrets and execution overrides.

This guard operates on the committed workflow text; it does not
provide complete YAML parsing or independent policy enforcement.
Legacy workflows are subject to content-drift checks only and
continue to require their own security review. GO-13 HOLD / DENY.

## YAML anchor, alias and merge indirection

The reviewed CI workflow does not use YAML anchors (`&name`),
aliases (`*name`) or merge keys (`<<:`). The pre-install
Action-policy check now rejects those constructs when used as YAML
mapping values or merge keys. This reduces the risk that a configuration
change is hidden behind indirection instead of appearing as a reviewed
plain mapping. Two negative regression scenarios cover anchors,
aliases, quoted mapping keys and merge-key spelling variants.

The check is intentionally narrow and text-based, not a general YAML
parser or proof of the workflow's actual interpreted semantics.
Repository rulesets, protected branches, restricted workflow permissions
and independent review remain necessary. GO-13 HOLD / DENY.

## Single-document YAML boundary

The reviewed `ci.yml` uses one plain YAML document with space-based
indentation. The CI Action-policy preflight rejects document separators
(`---`, `...`), YAML `%YAML`/`%TAG` directives and tab indentation.
These constructs are outside the canonical text-scanning policy, and
must not introduce alternative parsing behavior or a second document
that is not covered by the verified action and step inventory.

Negative regression tests cover appended documents, document markers,
directives, and indentation changes. This is a limited textual
consistency check rather than a complete YAML parser or an independent
GitHub policy boundary. GO-13 remains HOLD / DENY.

## Canonical CI step mapping and labels

The CI step-order validator now requires exactly one canonical
`steps:` mapping at the reviewed indentation, and exactly the reviewed
set of named steps written as `- name:`. Duplicate `steps:` blocks,
valid YAML alternatives like `steps :` and `name :`, and additional
unreviewed step-name mappings are rejected. These changes prevent
alternate YAML key spellings from silently changing the set of
executed verification steps while the strict step-label comparison
still appears to match.

Regression tests cover injected, renamed, missing and duplicate
step metadata. This remains an in-workflow text consistency check,
not a YAML parser or independent branch-protection control.
GO-13 remains HOLD / DENY.

## No unreviewed CI dataflow

The canonical verification job has no `needs` dependencies, `outputs`
mappings or step `id` fields. The pre-install policy rejects these
keys, including whitespace-variant and quoted YAML spellings. New
job dependencies, step output references or exported result mappings
would require a separately reviewed contract rather than silently
changing execution or evidence lineage.

Two negative regression scenarios exercise job-level `needs` and
`outputs` as well as injected step IDs and output mappings. This
is an internal textual policy guard, not a full YAML parser or an
independent branch protection rule. GO-13 remains HOLD / DENY.

## Exactly one Action input mapping

The central CI workflow now requires a single canonical `with:` input
mapping for each of the four approved external Action invocations:
checkout, Node setup and the two evidence uploads. An added duplicate,
missing mapping, quoted `"with":` or whitespace-variant `with :`
fails the pre-install gate. This closes a configuration-drift path in
which the approved Action SHA remains unchanged but its effective
inputs may be shadowed or replaced.

Negative regression tests cover duplicate and missing maps, plus
alternate key spellings. The gate does not parse YAML into a semantic
tree and cannot replace independent code review, required checks or
GitHub repository protections. GO-13 HOLD / DENY.

## Canonical runner and timeout keys

The main CI job must retain one `runs-on: ubuntu-24.04` and one
`timeout-minutes: 20` mapping. In addition to checking their values,
the pre-install policy now rejects duplicate and whitespace-variant
forms such as `runs-on : self-hosted` and
`timeout-minutes : 0`. Such YAML mappings could otherwise alter the
effective runner or runtime limit without matching canonical-key scans.

Negative regression tests cover added, replaced and reordered
variants. These safeguards are in-workflow textual checks and do
not supersede independent rulesets, review or branch protection.
GO-13 HOLD / DENY.

## Canonical CI workflow encoding

The reviewed `.github/workflows/ci.yml` is plain UTF-8-compatible
text with LF line endings. The Action-policy preflight now rejects
a leading byte-order mark (BOM), carriage returns (including CRLF)
and noncanonical ASCII control characters. Such invisible characters
can change text-scanner assumptions or create differences between
inspection tools. Negative regression tests cover BOM, CRLF, CR-only
and embedded controls, while preserving the approved LF-only workflow.

This does not establish an independent attestation of the workflow
bytes or replace semantic YAML review and repository protections.
GO-13 remains HOLD / DENY.

## Quoted Action input map shadowing

The central CI policy now explicitly rejects quoted YAML `with` keys,
including a second quoted `with` mapping next to a canonical Action input
map. YAML treats quoted and unquoted mapping keys as equivalent, so a
shadow map could change checkout credential persistence or other pinned
Action parameters despite unchanged Action references. Negative tests
cover both single- and double-quoted replacements and duplicate maps.

This remains an in-workflow text guard, not a semantic YAML parser or an
independent protection against workflow edits. GO-13 HOLD / DENY.

## YAML explicit mapping keys

The CI Action-policy preflight now rejects explicit YAML mapping-key
indicators (lines beginning with `?` followed by a space or end of line).
Explicit keys can encode effective fields such as `uses`, `with`,
`runs-on` or `jobs` without matching canonical mapping-key scans.
The reviewed CI workflow has no such indicators. Negative regression
fixtures cover explicit keys at workflow, job and Action-input levels.

This is a conservative textual guard and does not provide full semantic
YAML verification or independent repository protection. GO-13 HOLD / DENY.

## CI #723 regression and corrective action

CI #723 failed during the pinned-Action preflight because the initial
explicit-key regular expression inadvertently matched blank lines. The
checker has been corrected to recognize a literal YAML `?` indicator
rather than an optional backslash. A positive regression fixture now
requires ordinary blank lines and comments to pass, while the earlier
negative fixtures continue to require explicit mapping keys to fail.
A failure is not evidence of a passing build; rerun verification is
mandatory. GO-13 HOLD / DENY.

## Bounded per-file CI test execution (phase 58)

CI #727 passed its initial policy and dependency checks but was cancelled at
the 20-minute job timeout while running the combined `npm test` command.
The GitHub log showed only the first three test cases before the timeout;
it did not identify the stalled test worker. This is **not** a passing CI run.

The `npm test` entry now invokes `scripts/run-tests-bounded.mjs`, which
discovers all existing `tests/*.test.mjs` and `tests/*.test.ts` files,
requires both suites, sorts the filenames, and executes each file
independently with a 90-second limit. It logs each file before execution
and fails the entire job on nonzero exit, signal, timeout or spawn error.
No file is silently skipped, retried, or marked as passing after a
timeout. TypeScript tests run via Node with the installed `tsx` import hook.
The root CI job still retains its existing 20-minute overall timeout.

This change improves fault localization and bounds individual test files,
but it does **not** prove that all tests will finish within the overall
job limit or that a timed-out child process has no descendants. Reviewers
must inspect the new GitHub Actions run and resolve any failing test.
GO-13 remains DRAFT / HOLD / DENY.

## CI #734 checkout scanner boundedness

CI #734 **FAILED** after the bounded runner identified
`check-ci-action-pins.test.mjs` as timing out after 90 seconds, with no
completed test case. The earlier checkout validator used an ambiguous
repeated whitespace/line regex. Its checkout shape check has been replaced
with a strictly line-anchored, fixed three-line matcher; the separate
reviewed setup-input sequence check continues to protect both setup Actions.
A negative performance regression fixture checks a large malformed input.
This is a targeted mitigation, not a guarantee against all ReDoS elsewhere.
Full CI remains mandatory, and GO-13 remains HOLD / DENY.

## CI #739 negative fixture correction (phase 60)

CI #739 **FAILED** in `check-ci-action-pins.test.mjs`: 46 of 47 cases
passed, with the explicit YAML mapping-key regression failing. Investigation
found that three fixture strings encoded literal `\\n` sequences instead
of JavaScript newline escapes `\n`; thus the inputs did not contain the
intended `? key` YAML lines. The test fixtures have been corrected without
weakening the existing explicit-key indicator guard. The failed CI run
remains failed, and the new HEAD requires complete independent CI
verification. GO-13 remains DRAFT / HOLD / DENY.

## Phase 61: Reject nonregular test entries

The bounded CI test runner now checks every discovered mandatory test
entry with `lstatSync` before execution and rejects symbolic links,
directories and other nonregular filesystem entries with an explicit
test-discovery failure. This reduces the risk of unexpectedly running a
test target outside the reviewed `tests` tree via a symlink. Negative
regressions cover symlinks, directories, missing metadata and valid
regular files. The 90-second per-test bound and 20-minute CI job bound
remain unchanged. This is not a general filesystem sandbox and does not
prevent races between the type check and execution. GO-13 HOLD / DENY.

## Phase 62: Mandatory tests-root type check

The bounded test runner now uses `lstatSync` to require the `tests`
root itself to be a non-symlink directory before enumerating or running
test files. This supplements the per-entry regular-file checks from
phase 61; a symbolic link at the parent directory would otherwise bypass
those per-entry checks. Regression tests cover a legitimate directory,
a symbolic link, a regular file and missing metadata.

The control is fail-closed but not a sandbox, and a filesystem change
between verification and execution remains possible. The 90-second
per-file test timeout and 20-minute CI job limit remain unchanged.
GO-13 HOLD / DENY; no merge or deployment.

## Phase 63: Git-index-bound test inventory

After CI #753 succeeded on the phase-62 HEAD, the bounded test runner
was extended to compare every discovered `*.test.mjs` and `*.test.ts`
file directly against the corresponding tracked paths returned by
`git ls-files --cached -z -- tests`. Any untracked test insertion,
missing tracked test, duplicate index entry or failure to read the Git
index aborts test discovery. The existing file type, symlink and
per-file timeout checks remain mandatory.

The Git index is part of the checked-out repository, not an independent
source of trust, and the new check does not prohibit authorized changes
to the test inventory. It does not prevent filesystem races, nor does
it replace required branch protection and human review. GO-13 remains
DRAFT / HOLD / DENY.

## Phase 64: Repair CI #757 test-inventory parser

CI #757 failed before tests started: a malformed JavaScript regex in
`scripts/run-tests-bounded.mjs` caused `SyntaxError: Unexpected token '^'`.
The pathname regex was corrected to match only direct
`tests/*.test.mjs` and `tests/*.test.ts` entries. The Git `-z`
index listing is split on a JavaScript NUL escape, not the literal
backslash-zero string. Regression cases verify direct paths, ignored
nested/non-test paths, and missing required test entries.

No mandatory checks were removed. A new full CI run must verify the
repair on its exact commit. GO-13 DRAFT / HOLD / DENY.

## Phase 65: HEAD-bound test source integrity

CI #762 succeeded on the phase-64 HEAD. The bounded test runner
now checks `git diff HEAD --quiet -- tests` before the suite, immediately
before each test file, and after each successful test file. Both staged
and unstaged modifications to tracked test sources cause a fail-closed
error. The Git check itself has a five-second timeout; Git errors,
signals and unexpected exit statuses fail rather than being ignored.

This prevents a test from altering tracked test sources while a later
test silently consumes those changes. Untracked test files are still
controlled by the separate Git-index inventory check. The comparison
is to local HEAD, not a remote attestation; filesystem races and
untrusted Git/runtime execution remain outside the guarantee. The
existing 90-second per-file and 20-minute overall job limits remain.
GO-13 stays DRAFT / HOLD / DENY.

## Phase 66: Test runner and package entrypoint integrity

CI #767 succeeded on phase-65 HEAD. The HEAD-bound clean-tree check now
covers not only tracked `tests` sources but also the test runner itself
(`scripts/run-tests-bounded.mjs`) and `package.json`, which defines
`npm test`. Before and after every mandatory test file, staged or
unstaged modifications to any of these paths cause a fail-closed error.
A regression verifies the exact immutable set of protected paths.

This is a local checked-out-HEAD consistency control, not a remote
signature or a defense against every filesystem race. The pre-existing
per-file and job limits remain unchanged. GO-13 HOLD / DENY.

## Phase 67: Nested tracked test files fail closed

CI #772 succeeded on the phase-66 HEAD. The mandatory test inventory
now rejects tracked `*.test.mjs` and `*.test.ts` files in nested
subdirectories of `tests`. Previously, the flat-directory execution
plan silently ignored such tracked files, potentially leaving new tests
unexecuted even with green CI. New negative cases cover one-level
and deeply nested test files; non-test paths still do not enter the
execution plan.

This guard covers Git-tracked nested test files. It does not recursively
enumerate arbitrary untracked directories, and does not replace code
review, Git branch protection, or independent test attestation.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 68: Stable HEAD throughout the test suite

CI #779 was SUCCESS on the phase-67 HEAD. The bounded runner now
records the full Git checkout commit identity at suite start and verifies
that identity before and after each test, with a final post-suite check.
A changed HEAD, invalid commit identity, failed Git invocation or timeout
causes a failure rather than relying on a moving `git diff HEAD` target.
Negative regressions cover changing and malformed identities, and Git
SHA-1/SHA-256 object formats. Per-Git-call timeout is five seconds.

This prevents unnoticed HEAD movement across check boundaries; it does
not constitute a remote attestation or eliminate concurrent filesystem
races. GO-13 remains DRAFT / HOLD / DENY.

## Phase 69: Revalidate mandatory test inventory throughout execution

CI #784 passed on the phase-68 HEAD. The bounded runner now re-enumerates
mandatory test filenames, re-reads the Git index with a five-second bound,
and rechecks regular-file types and the `tests` root before and after
each test file and once at the end. The snapshot must match the
originally planned suite exactly; additions, removals, newly indexed
files, or nested tracked tests fail closed. Regression cases cover
filesystem and Git-index inventory drift.

This is a local integrity check across test boundaries, not a sandbox.
Concurrent changes in the intervals between checks remain possible.
No tests are skipped and GO-13 remains DRAFT / HOLD / DENY.

## Phase 70: Nested filesystem test discovery

CI #789 succeeded on the phase-69 HEAD. Alongside the Git-index nested
test guard, the bounded runner now recursively checks real subdirectories
under `tests` and rejects nested `*.test.mjs` or `*.test.ts` files,
even if untracked. It does not traverse symlinks. The scan is bounded
to 20 levels of nesting and 10,000 directory entries, and runs at each
existing pre/post test-inventory checkpoint. Regressions cover nested
untracked test files, non-test fixtures, and scan bounds.

The check does not inspect the targets of symlinked subdirectories.
It is a local discovery control, not a complete filesystem sandbox or
a guarantee against races between checkpoints. GO-13 DRAFT / HOLD / DENY.

## Phase 71: Reject symbolic links inside the tests tree

CI #794 succeeded on the phase-70 HEAD. Recursive test discovery now
fails closed upon encountering a symbolic link anywhere under `tests`,
rather than silently ignoring its target. This covers linked folders
and linked non-test files; test files in the root already had a
regular-file type requirement. Regression tests assert symlink refusal,
ordinary fixtures and continued enumeration bounds.

No symlink target is followed. This does not constitute a filesystem
sandbox or remove time-of-check/time-of-use races. Mandatory tests, the
90-second per-file bound and the 20-minute CI timeout are unchanged.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 72: Reject special filesystem entries in test discovery

CI #799 succeeded on the phase-71 HEAD. The recursive test-tree
inspector now requires every non-directory, non-symlink entry to
be a regular file. Named pipes, UNIX sockets, device nodes and
unknown entry types fail closed rather than being treated as harmless
fixtures. Regressions cover special entries and ordinary files and
directories. The symlink ban and scan limits stay unchanged.

This is a type check performed at scan time; filesystem races and
untrusted test behavior remain possible. GO-13 remains DRAFT / HOLD / DENY.

## Phase 73: Reject multiply-linked mandatory test files

CI #804 succeeded on the phase-72 HEAD. The mandatory test-file type
check now also requires an exact hard-link count of one, using the
filesystem metadata returned by `lstatSync`. A file with multiple
hard links can share an inode with another path without appearing
as a symlink. Such mandatory test sources now fail closed before
execution, and at the repeated per-test inventory boundaries.

Negative regressions cover counts of zero, multiple links, missing
metadata and mixed file inventories. The check is not a guarantee
against concurrent inode replacement or other time-of-check/time-of-use
races; it also assumes CI checkouts use ordinary singly-linked files.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 74: Hardlink protection for all test-tree regular files

CI #808 succeeded on the phase-73 HEAD. In addition to mandatory
test sources, recursive test-tree discovery now inspects every ordinary
file's `lstatSync` metadata and requires a single hard link. This
prevents a fixture file sharing an inode with another filesystem path
from being silently accepted. The injected inspector is independently
covered by regressions for single-link fixtures, hardlinks and
invalid metadata. Each existing pre/post test boundary performs
the scan. No special files or symbolic links are permitted.

This remains a best-effort local filesystem consistency check, not
isolation from concurrent mutations or an external trust authority.
GO-13 stays DRAFT / HOLD / DENY.

## Phase 75: Pin dependency lockfile and CI workflow during tests

CI #813 succeeded on the phase-74 HEAD. The repeated
`git diff HEAD --quiet` integrity gate now also covers
`package-lock.json` and `.github/workflows/ci.yml`, in addition
to the tests, runner and `package.json`. Staged or unstaged
modifications to these tracked paths between test execution
boundaries fail closed. Regression assertions check both
critical paths and uniqueness of the immutable scope.

This protects checked-out source/configuration consistency, not the
installed `node_modules` tree or untracked files. It cannot rule
out concurrent time-of-check/time-of-use races. GO-13 remains
DRAFT / HOLD / DENY; no release or deployment.

## Phase 76: Protect all tracked security scripts and workflows

CI #818 succeeded on the phase-75 HEAD. The bounded runner's existing
`git diff HEAD --quiet` integrity check now uses the `scripts` and
`.github/workflows` directory pathspecs, instead of selecting only
`scripts/run-tests-bounded.mjs` and `.github/workflows/ci.yml`.
This broadens the repeated pre/post-test guard to all tracked descendants
of those directories, including other CI safety scripts and workflows.
The original `tests`, `package.json`, and `package-lock.json`
checks remain mandatory. Unit regressions assert the complete, immutable
and non-duplicated protected pathspec list.

The Git pathspec comparison covers tracked files; it does not catch
untracked files, runtime-installed dependencies, or simultaneous changes
entirely between checks. GO-13 remains DRAFT / HOLD / DENY.

## Phase 77: Refuse untracked security scripts and workflows

CI #823 succeeded on the phase-76 HEAD. The bounded test runner now
uses a separate, five-second bounded `git ls-files --others --directory -z`
check for `scripts` and `.github/workflows`, rejecting any output,
including additional untracked directories. The invocation intentionally
does **not** pass `--exclude-standard`, so files ignored by normal Git
status are also included in this fail-closed check. It runs at each
existing test-boundary integrity checkpoint and complements the
tracked-source `git diff HEAD --quiet` check. Unit regressions cover
untracked files, folders, malformed output and empty clean output.

This protects only the two named source trees, not installed
dependencies or other untracked paths. Git and filesystem races remain
outside the guarantee. GO-13 remains DRAFT / HOLD / DENY.

## Phase 78: Verify tracked security source file types

CI #828 succeeded on the phase-77 HEAD. The bounded test runner now
fetches the Git-indexed paths in `scripts` and `.github/workflows`
with a five-second bounded query and verifies each is a regular file
with exactly one hard link. Every parent directory is checked with
`lstatSync` and must not be a symlink. Missing files, special file
types, multiply-linked files, invalid paths or inaccessible parents
fail closed. Existing repeated test-boundary checks are retained.

Negative regressions cover symlinked parents, symlinked files, hardlinks,
special file types, invalid paths and missing inventory. This remains
a local check, not a defense against concurrent filesystem races.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 79: Verify dependency manifest file types

CI #833 succeeded on the phase-78 HEAD. The bounded runner now
checks `package.json` and `package-lock.json` with `lstatSync`
at each existing test-integrity checkpoint. Both are required to
be regular, non-symlink files with exactly one hard link. A missing,
special, symlinked or multiply linked dependency manifest fails closed.
Regressions cover ordinary files, missing metadata, special files,
symlinks, hardlinks and incomplete link counts.

This supplements the tracked-content and HEAD checks; it does not
attest installed dependencies or eliminate filesystem races.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 80: Revalidate every test-tree directory before enumeration

CI #838 succeeded on the phase-79 HEAD. Recursive test discovery now
uses `lstatSync` on each directory immediately before its entries are
read, including the `tests` root and nested fixture directories.
A replaced symlink, regular file, inaccessible path or other
non-directory fails closed instead of being traversed. The existing
test-tree file checks, symlink refusal, hardlink checks, scan depth and
entry limits remain mandatory. Regression tests cover a safe nested
directory, an unsafe root and a nested directory replaced by a symlink
or other non-directory entry.

The metadata check precedes enumeration and therefore reduces but
cannot eliminate concurrent filesystem replacement races. GO-13
remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 81: Pin mandatory test device and inode identities

CI #843 succeeded on the phase-80 HEAD. The bounded runner now
records the `dev` and `ino` values of each mandatory test file
at suite initialization, and rechecks them at every subsequent
test boundary. This detects replacement with another inode even
when file content still matches the Git HEAD. The initial
snapshot rejects missing, nonregular, symlinked, multiply linked,
or malformed inode metadata. Regressions cover stable identities,
changed device/inode, missing entries, and invalid metadata.

This is a local file identity consistency guard, not a kernel-level
open-file descriptor lock. Same-inode in-place changes and
time-of-check/time-of-use races require other controls; GO-13
remains DRAFT / HOLD / DENY.

## Phase 82: Pin dependency manifest device and inode identities

CI #848 succeeded on the phase-81 HEAD. The bounded runner now
captures the filesystem device and inode identifiers of both
`package.json` and `package-lock.json` at suite initialization.
Each subsequent pre/post-test source integrity checkpoint verifies
these identities alongside existing Git HEAD, file-type, hardlink
and content checks. A same-content substitution with a different
inode or device is rejected at the next checkpoint. Regressions
cover stable manifests, changed identifiers, missing inventories,
and invalid metadata.

This detects replacements at observation points, not in-place
mutation or changes entirely between checks. GO-13 remains
DRAFT / HOLD / DENY, with no merge, release or deployment.

## Phase 83: Pin tracked security script and workflow inode identities

CI #853 succeeded on the phase-82 HEAD. At suite startup, the runner
now captures filesystem `dev` and `ino` identifiers for every
Git-tracked file under `scripts` and `.github/workflows`.
Subsequent integrity checkpoints compare both the current Git-index
path inventory and each file's physical identity to the baseline.
Same-content inode replacements and additions/removals from the
tracked inventory therefore fail closed at the next checkpoint.
Regression tests cover legitimate files, swapped inodes or devices,
inventory changes, duplicate paths and malformed metadata.

This is a checkpoint consistency guard and does not prevent
same-inode in-place edits or changes made entirely between
observations. GO-13 remains DRAFT / HOLD / DENY.

## Phase 84: Pin security policy directory identities

CI #860 succeeded on the phase-83 HEAD. The bounded runner now
pins `dev` and `ino` for `scripts`, `.github`, and
`.github/workflows` at suite initialization and verifies those
identities at each subsequent test-integrity checkpoint. This rejects
replacement of a complete security script or workflow directory
with a different directory inode even if its tracked file contents
and names are unchanged. Regressions cover ordinary directories,
replacement, symlink redirection, non-directory entries, malformed
identity metadata, and missing baseline inventories.

This remains a checkpoint-based local filesystem guard; it does not
eliminate mutations occurring entirely between checks. GO-13
remains DRAFT / HOLD / DENY.

## Phase 85: Pin the tests root directory inode

CI #864 succeeded on the phase-84 HEAD. In addition to inspecting
the contents of `tests` and pinning mandatory test files, the bounded
runner now captures the `tests` directory's `dev` and `ino` values
at suite startup. Before and after every mandatory test file, it
rejects a test root replaced by another directory inode, including
a same-content replacement. Negative regressions cover changed device
and inode, invalid metadata, symlink redirection, and non-directory
substitution. The existing per-test discovery and policy checks remain.

This is a checkpoint consistency control, not a filesystem sandbox.
The root can still change and be restored entirely between checks.
GO-13 remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 86: Pin every recursive test-tree directory identity

The bounded recursive test-tree scan now records each directory's
`dev` and `ino` at suite startup, including nested fixture
directories. Each subsequent pre/post-test inventory check compares
the complete directory inventory and identities to that snapshot.
Unexpected added, removed, or inode-replaced nested directories
therefore fail closed. Regression tests cover stable directories,
replacement, inventory drift, duplicate paths and malformed metadata.

This is checkpoint consistency, not a filesystem sandbox or a
time-of-check/time-of-use guarantee. GO-13 remains DRAFT / HOLD / DENY.

## Phase 87: Repair recursive test-tree identity helper exports

CI #874 failed on the phase-86 HEAD because the test runner invoked
`recordTestTreeDirectoryIdentity` without its function being defined.
The paired `verifyTestTreeDirectoryIdentities` helper was also absent.
Both functions are now explicitly defined and exported in
`scripts/run-tests-bounded.mjs`, preserving the phase-86
nested-directory integrity policy. A regression now asserts the
named helper exports before exercising their behavior.

The failure is recorded as such; success requires a new passing CI run.
GO-13 remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 88: Pin all regular test-tree file identities

CI #879 passed on the phase-87 repair HEAD. The existing bounded
recursive test-tree scan now also records the filesystem `dev` and
`ino` values of every regular file, including fixtures as well as
mandatory tests. Each subsequent pre/post-test inventory check
compares both file paths and their identities with the initial snapshot.
Unexpected additions, removals and same-content inode replacements
of fixture files therefore fail closed at the next checkpoint.
Regression tests cover scan callback integration, stable identities,
replacement, inventory drift, duplicate paths and invalid metadata.

This is checkpoint-based consistency, not a filesystem sandbox or
a guarantee against mutations entirely between observations. GO-13
remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 89: Recheck each directory after enumeration

CI #884 succeeded on the phase-88 HEAD. The recursive test-tree
scanner now inspects each directory with `lstatSync` both before
and immediately after enumerating its entries. A symlink, other
non-directory type, or a changed `dev`/`ino` at the second
inspection fails closed. Regression tests cover stable scans, inode
replacement, device changes, symlink redirection and non-directory
substitution during enumeration. The pinned initial file and
directory inventories remain enforced at subsequent checkpoints.

This additional inspection narrows the observation gap but does not
eliminate concurrency or a change restored before reinspection.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 90: Recheck each test-tree file after identity recording

CI #889 succeeded on the phase-89 HEAD. When the recursive scanner
records the identity of a regular test or fixture file, it now
calls `lstatSync` again immediately after recording the identity.
An intervening inode/device change, symlink, hardlink, missing
file or nonregular filesystem entry fails closed. Regression
tests cover a stable file and each invalid post-recording state,
as well as missing initial metadata.

The second check reduces but cannot eliminate concurrent
time-of-check/time-of-use races. GO-13 remains DRAFT / HOLD / DENY.

## Phase 91: Validate recursive test-tree entry names and uniqueness

CI #894 succeeded on the phase-90 HEAD. The bounded recursive
test-tree scanner now refuses empty, dot, dot-dot, separator-containing,
NUL-containing, nonstring and duplicate entry names before constructing
any child paths or reading child file metadata. Duplicate detection is
scoped to each enumerated directory. Regression tests cover unsafe
names, duplicate records, and normal entries.

This is defense in depth against malformed enumeration data; it
does not eliminate filesystem races. GO-13 remains DRAFT / HOLD / DENY.

## Phase 92: Validate recursive directory entry type metadata

CI #899 succeeded on the phase-91 HEAD. The bounded scanner now
checks that each directory entry provides callable `isDirectory`
and `isFile` methods and an optional callable `isSymbolicLink`
method, and that file and directory classification is boolean and
not contradictory. Invalid entries fail closed before traversal
or file metadata inspection. Special filesystem entries remain
forbidden. Regression tests cover missing methods, malformed
return types, contradictory classification, normal files and
unsupported special entries.

This validates enumeration metadata but cannot eliminate concurrent
filesystem races. GO-13 remains DRAFT / HOLD / DENY.

## Phase 93: Repair legacy special-entry regression expectation

CI #904 failed on the phase-92 HEAD: 47/48 bounded-runner
regressions passed. The older special-filesystem-entry test
expected a special-file error even for an incomplete Dirent
missing its `isFile` method. The new phase-92 metadata gate
correctly rejects that entry earlier. The test now explicitly
asserts the metadata error for incomplete Dirent objects,
while the FIFO, socket and device cases still require the
special-filesystem-entry rejection. No runtime policy was
relaxed. A passing CI run on the new HEAD remains required.

GO-13 stays DRAFT / HOLD / DENY. No merge or deployment.

## Phase 94: Require boolean symbolic-link classification

CI #907 succeeded on the phase-93 repair HEAD. The recursive
Dirent-shape validator now checks that a supplied `isSymbolicLink()`
method returns a strict boolean and reports an explicit metadata
error otherwise. Confirmed symbolic links remain prohibited.
Legacy synthetic Dirents without this optional method remain
accepted, with their other type checks unchanged. Regression
tests cover strings, numbers, nullish and object return values,
true symbolic links, and ordinary entries.

This strengthens metadata validation without changing the existing
filesystem race assumptions. GO-13 remains DRAFT / HOLD / DENY.

## Phase 95: Require strict lstat type classifications in recursive scanning

CI #912 succeeded on the phase-94 HEAD. The recursive scanner now
requires callable `isFile` / `isDirectory` and
`isSymbolicLink` methods on inspected filesystem metadata, with
strict boolean results at directory entry/exit and file entry/exit
checks. Malformed results fail closed rather than relying on
truthiness. Existing inode checks, symlink rejection and hardlink
policy remain in force. Regressions cover invalid return types,
missing methods and integration with the scan.

This is checkpoint validation and does not eliminate filesystem races.
GO-13 remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 96: Repair strict-lstat regression expectations

CI #917 failed on the phase-95 HEAD (47/51 runner regressions
passing). Four older scanner tests expected the former directory
or file error text when mock `lstat` data was absent or lacked
valid type information. The phase-95 guard now correctly rejects
that input earlier with `Invalid test-tree filesystem type metadata`.
Assertions now accept this earlier failure for malformed mock data
while still checking the original rejection for well-formed unsafe
entries. Added an explicit regression separating missing lstat
metadata from a non-file or multiply linked file.

No runtime security checks were loosened. GO-13 remains
DRAFT / HOLD / DENY; success requires a new passing CI run.

## Phase 97: Reject contradictory lstat file and directory identity

CI #920 succeeded on the phase-96 repair HEAD. The recursive
filesystem metadata validator now checks the opposite file-kind
predicate whenever one is supplied by the stat object: a file may
not simultaneously claim to be a directory, and vice versa.
Nonboolean opposite-predicate results also fail closed. Existing
minimal one-predicate test doubles remain supported, but real
`fs.Stats` objects are checked for contradictory classifications.
Regression tests cover contradictory, malformed and valid types
and scanner integration.

This is a metadata consistency check, not a filesystem sandbox or a
time-of-check/time-of-use guarantee. GO-13 remains DRAFT / HOLD / DENY.

## Phase 98: Reject duplicate physical inodes across test-tree paths

CI #925 succeeded on the phase-97 HEAD. After collecting all
directory and ordinary-file identities in the bounded recursive
test scan, the runner now checks that no two paths share the
same device/inode pair, including across file and directory
inventories. Malformed inventory metadata fails closed. This
complements the single-hardlink rule for regular files and
detects duplicate or aliasing directory identities. Regression
tests cover valid distinct identities, device-separated inode
numbers, duplicate directory and file inodes, cross-kind aliases
and invalid inventories.

This is checkpoint consistency, not a filesystem isolation
guarantee. GO-13 remains DRAFT / HOLD / DENY.

## Phase 99: Reject nonportable test-tree entry names

CI #930 succeeded on the phase-98 HEAD. The recursive scanner now
rejects additional unsafe names before path construction: ASCII
control characters, DEL, colons, trailing spaces/dots and Windows
reserved device basenames (CON, PRN, AUX, NUL, COM1-COM9,
LPT1-LPT9, including names with extensions). This reduces
cross-platform path ambiguity and alternate-data-stream hazards.
Regression tests cover forbidden names and permitted near-misses.

This guard is for test-tree discovery; it does not replace operating
system filesystem isolation or remove race windows. GO-13 remains
DRAFT / HOLD / DENY; no merge or deployment.

## Phase 100: NFC and case-insensitive test-tree name uniqueness

CI #935 succeeded on the phase-99 HEAD. Recursive test discovery
now requires Unicode NFC-normalized entry names and compares their
lowercased spellings within each directory before accepting a new
entry. This rejects canonically decomposed spellings and common
case-insensitive name collisions that may behave differently on
Windows and macOS. It does not impose an ASCII-only restriction;
normalized Unicode names remain permitted. Regression tests cover
NFD inputs, case-only duplicates, mixed-case accented names and
distinct normalized names.

This is portable-name defense in depth; Unicode case folding can
vary by platform and the scanner remains subject to filesystem
race limitations. GO-13 remains DRAFT / HOLD / DENY.

## Phase 101: Complete Windows-forbidden filename character rejection

CI #940 succeeded on the phase-100 HEAD. The recursive test-tree
name validator now rejects the full Windows forbidden character set:
`< > : " / \\ | ? *`, in addition to previously blocked control
characters, device names, trailing spaces/dots, and Unicode-normalization
or case-insensitive collisions. The new regression checks each
prohibited character, verifies that no file metadata is inspected
after rejection, and permits ordinary portable names.

The policy covers test-tree enumeration and is not an OS-level
sandbox. GO-13 remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 102: Reject invisible Unicode format and separator characters

CI #944 succeeded on the phase-101 HEAD. The recursive test-tree
name validator now rejects Unicode format characters (category Cf),
Unicode line and paragraph separators (Zl/Zp), and the C1 control
range (U+0080-U+009F), in addition to earlier ASCII controls,
Windows-invalid names and Unicode NFC/case collision checks.
These characters can make filenames appear deceptively similar or
obscure their display in reviews. Regression tests cover zero-width
characters, bidirectional marks, BOM/word joiner, Unicode line
separators and C1 controls, while preserving ordinary accented,
CJK, Arabic and Cyrillic names.

This is a conservative test-tree filename policy, not a general
Unicode security solution or filesystem sandbox. GO-13 remains
DRAFT / HOLD / DENY; no merge or production deployment.

## Phase 103: Reject unpaired UTF-16 surrogates in test-tree paths

CI #948 succeeded on the phase-102 HEAD. Recursive test discovery
now rejects malformed UTF-16 names containing unpaired high or
low surrogate code units before filesystem metadata inspection.
This avoids lossy conversion of malformed JavaScript strings into
UTF-8 paths, where replacement characters could create ambiguity.
Well-formed surrogate pairs, including astral-plane characters
such as emoji, remain permitted. Regression tests cover malformed
high/low sequences, correct surrogate pairs and normal names.

This control is restricted to test-tree discovery; it does not
replace a filesystem sandbox or race-free path resolution.
GO-13 remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 104: Bound test-tree filename components to 255 UTF-8 bytes

CI #952 succeeded on the phase-103 HEAD. The recursive scanner
now caps each test-tree filename component at 255 bytes when
encoded as UTF-8, rather than counting UTF-16 code units. This
enforces a conservative component-size policy before constructing
child paths, helping avoid unexpectedly long names across common
filesystems. Regression tests cover the inclusive 255-byte limit
and refusal above it for ASCII, accented and supplementary-plane
Unicode characters.

This cap is a portable test discovery policy, not a guarantee of
compatibility with every filesystem or storage configuration.
GO-13 remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 105: Bound full test-tree paths to 4095 UTF-8 bytes

CI #957 succeeded on the phase-104 HEAD. The recursive scanner
now caps every complete path at 4095 UTF-8 bytes, reserving one
terminator byte within a 4096-byte POSIX-style path budget.
The root is checked before enumeration, and each child path is
checked before its filesystem metadata is inspected or the
directory is queued. Regression tests cover the inclusive
boundary, oversized child paths, multibyte oversized roots and
normal paths.

This intentionally conservative CI rule does not claim that all
operating systems support 4095-byte paths. It is not a filesystem
sandbox or a defense against every filesystem race. GO-13 remains
DRAFT / HOLD / DENY; no merge or deployment.

## Phase 106: Reject malformed complete UTF-8 test-tree paths

CI #962 succeeded on the phase-105 HEAD. Before applying the
4095-byte path budget or enumerating the test-tree root, the
runner now rejects embedded NUL characters and unpaired UTF-16
surrogates in the entire supplied path. This prevents lossy
UTF-16-to-UTF-8 conversion from disguising malformed root paths
that were not previously covered by child component validation.
Invalid encoding and excessive path length produce separate
fail-closed errors.

Regression tests verify root rejection before either filesystem
enumeration or metadata inspection, preserve the byte-length
boundary, and accept valid international and astral-plane names.
The change is a CI input-validation guard, not a filesystem
sandbox. GO-13 remains DRAFT / HOLD / DENY.

## Phase 107: Reject hidden Unicode formatting in complete root paths

CI #969 succeeded on the phase-106 HEAD. The complete test-tree path
validator now rejects ASCII controls (other than the already denied
NUL), C1 controls, DEL, Unicode formatting characters (Cf), and line
and paragraph separators (Zl/Zp), even when they occur in an
already-supplied root directory rather than a discovered child name.
Checks run before directory metadata inspection or enumeration.
Regression cases cover zero-width and bidi formatting, line
separators, controls and normal international paths.

This check cannot prevent all visually confusable Unicode names
or eliminate filesystem races. GO-13 remains DRAFT / HOLD / DENY.

## Phase 108: Refuse dot-segment path traversal in the test-tree root

CI #973 succeeded on the phase-107 HEAD. The complete test-tree path
validator now rejects explicit `.` and `..` path components,
recognizing both POSIX and Windows separators. This prevents
syntactically ambiguous or parent-traversing supplied root paths
from being enumerated before lexical validation. The check takes
place before lstat and readdir, and complements existing hidden
Unicode, UTF-16, NUL and byte-length restrictions. Regression tests
include POSIX and Windows-style traversal segments, early
filesystem rejection and benign names containing dots.

This does not claim containment against operating-system aliases,
junctions, symlinks or filesystem races. GO-13 remains
DRAFT / HOLD / DENY; no merge or deployment.

## Phase 109: Require NFC normalization across complete root paths

CI #978 succeeded on the phase-108 HEAD. Full test-tree root paths
must now already be in Unicode NFC form, not merely the child
entry names discovered during traversal. A canonically decomposed
parent directory segment is rejected before the first lstat or
readdir callback, including on Windows-style paths. Regression
tests cover decomposed root paths, early filesystem refusal and
normal composed international names.

This is lexical Unicode consistency rather than a guarantee against
filesystem aliasing, cross-platform collation differences or races.
GO-13 remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 110: Reject ambiguous repeated or mixed path separators

CI #983 succeeded on the phase-109 HEAD. Complete test-tree paths
now reject consecutive path separators within the path and mixed
leading separators, before any filesystem metadata inspection or
directory enumeration. A single conventional Windows UNC prefix
(two backslashes) and the corresponding double-forward-slash
network form remain permitted when their remaining separators
are unambiguous. Regression tests cover repeated POSIX, Windows
and mixed delimiters, early refusal, and ordinary or UNC roots.

This is lexical consistency in test discovery, not proof of
operating-system path containment or race-free traversal.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 111: Reject incomplete UNC root prefixes

CI #988 succeeded on the phase-110 HEAD. The root separator
validator now requires a UNC path to contain a nonempty server
and share component after its two-character network prefix.
Incomplete forms such as `//server`, `//server/` and their
backslash equivalents fail closed before any directory
enumeration or metadata inspection. Ordinary POSIX and Windows
paths and complete network roots remain permitted. Regression
tests cover incomplete and complete UNC paths with both styles
of separator.

This only validates path syntax; it does not authenticate remote
shares or provide filesystem containment. GO-13 remains
DRAFT / HOLD / DENY.

## Phase 112: Exclude Windows device namespaces from UNC test roots

CI #993 succeeded on the phase-111 HEAD. The root separator
validator now rejects Windows extended-length and device
namespace prefixes (including `\\?\` and `\\.\`)
rather than interpreting them as ordinary UNC server/share paths.
UNC server and share segments with Windows-forbidden filename
characters are rejected before filesystem enumeration or metadata
inspection. Valid ordinary UNC roots remain permitted.

Regression tests cover special namespaces, forbidden UNC host/share
characters, early refusal and valid network paths. This remains a
lexical path policy, not proof of share trust or filesystem
containment. GO-13 remains DRAFT / HOLD / DENY.

## Phase 113: Validate UNC server/share component portability

CI #998 succeeded on the phase-112 HEAD. The root path scanner now
applies a conservative portability policy to each UNC server and
share component: Windows reserved device basenames (with or without
extensions), trailing spaces or periods, forbidden Windows filename
characters, and components over 255 UTF-8 bytes fail closed.
Regression tests cover both slash styles, reserved names, exact
invalid endings, oversized ASCII/multibyte names and valid near-misses.

This is lexical validation of a test-runner input, not a DNS/network
share identity check or a filesystem containment guarantee.
GO-13 remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 114: Reject Windows drive-relative test-tree roots

CI #1005 succeeded on the phase-113 HEAD. Complete test-tree paths
now refuse drive-relative forms such as `C:tests`, `C:folder\\item`,
or a bare `C:`. On Windows, such paths depend on the current working
directory associated with the selected drive, creating ambiguity
that an absolute `C:\\tests` path does not have. The validator
rejects these forms before filesystem enumeration and metadata
inspection, while allowing drive-absolute paths.

Regression tests cover drive-relative roots, no filesystem access
after rejection, and allowed absolute Windows and POSIX roots.
This is lexical validation, not a filesystem sandbox or a
time-of-check/time-of-use solution. GO-13 remains DRAFT / HOLD / DENY.

## Phase 115: Reject mixed separators in Windows drive-absolute roots

CI #1012 succeeded on the phase-114 HEAD. A Windows drive-absolute
test-tree root must now use either forward slashes or backslashes
consistently after its drive prefix. A mixed path such as
`C:\\tests/sub` is refused before filesystem enumeration or metadata
inspection, while consistent `C:\\tests\\sub` and `C:/tests/sub`
remain permitted. Drive-relative paths remain blocked.

Regression tests cover both mixed orders, early refusal and
valid uniform drive-absolute and POSIX paths. This is lexical
consistency rather than an OS-level containment guarantee.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 116: Enforce uniform separators throughout UNC paths

CI #1017 succeeded on the phase-115 HEAD. Complete UNC test-tree
roots must now retain the separator style used by their leading
network prefix. A forward-slash UNC root containing backslashes,
or a backslash UNC root containing forward slashes, fails closed
before enumeration and metadata inspection. Both consistently
forward-slash and consistently backslash network paths remain
permitted, subject to all prior UNC component validation.

Regression tests cover mixing between server and share and in
later subdirectories, early refusal, and valid uniform UNC paths.
This is a lexical defense, not network-share authentication or
filesystem containment. GO-13 remains DRAFT / HOLD / DENY.

## Phase 117: Reject trailing separators outside filesystem roots

CI #1022 succeeded on the phase-116 HEAD. The root path
validator now rejects a trailing slash or backslash when it
would merely provide another spelling for an existing directory.
This includes ordinary POSIX/Windows directories and UNC
shares, before directory metadata inspection or enumeration.
Genuine POSIX root, Windows root and Windows drive roots retain
their necessary terminating separator.

Regression tests cover repeated representations, early refusal,
and permitted true volume roots. This is lexical validation,
not an operating-system containment or race-freedom guarantee.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 118: Validate parent directory components in supplied roots

CI #1027 succeeded on the phase-117 HEAD. The root path
validator now applies portable filename checks to every directory
component of a supplied test-tree root, not only to directory
entries discovered later by readdir. Windows device aliases,
forbidden Windows filename characters, and trailing dots/spaces
in intermediate directory names fail before any filesystem access.
A leading drive-letter prefix is excluded from component checks.
Regression tests cover POSIX, Windows drive and UNC paths, valid
near-miss names, and zero inspection after rejection.

The existing 4095-byte whole-path limit is unchanged; per-component
byte limits are not yet imposed on supplied parent paths. This is
lexical portability policy, not filesystem containment.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 119: Limit supplied parent directory components to 255 UTF-8 bytes

CI #1032 **FAILED** on the phase-118 HEAD: 77/78 regression tests
passed, but an older test still allowed the directory name `...`.
Phase 118 intentionally rejects any component ending in a period.
The old fixture was corrected by moving `...` into the rejected
examples and replacing its allowed example with `...safe`.

The complete root validator also limits each supplied directory
component to 255 UTF-8 bytes, matching the existing restriction on
names discovered during readdir. Regression tests verify the 255/256
byte boundary in ASCII and multibyte names, early rejection before
filesystem access and POSIX, Windows drive and UNC paths. The
4095-byte whole-path cap remains independent. No successful
post-fix CI result is asserted until the new run completes.

GO-13 remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 120: Repair legacy whole-path byte-budget regression fixtures

CI #1037 **FAILED** on the phase-119 HEAD: three tests used an
overlong *single directory component* to exercise the 4095-byte
whole-path limit. The earlier component-length security guard
correctly rejects these before the whole-path budget is reached.

Tests now construct exact 4094/4095/4096-byte paths using multiple
components of at most 255 UTF-8 bytes. Additional multibyte paths
cross the whole-path boundary with legal component lengths.
Previously accepted 100-emoji single-component fixture now uses
60 emoji (240 UTF-8 bytes). The malformed-NUL test continues to
check encoding-error priority without a separate component error.

No production security checks were loosened. GO-13 remains
DRAFT / HOLD / DENY; no merge or deployment.

## Phase 121: Recognize Windows superscript device aliases

CI #1040 succeeded on the phase-120 HEAD. Reserved Windows device
names include the superscript digits ¹, ² and ³ for COM and LPT
aliases, not only ASCII digits 1 through 9. The scanner now blocks
these spellings (including names with extensions) consistently
in discovered directory entries, supplied parent directories, and
UNC server/share components. Regression tests verify refusal
before metadata inspection or enumeration, and preserve harmless
names such as COM10 and COM⁴.

The policy is conservative cross-platform filename validation,
not a filesystem sandbox or a claim that every OS resolves
these aliases identically. GO-13 remains DRAFT / HOLD / DENY.

## Phase 122: Bound complete test-tree path component counts

CI #1045 succeeded on the phase-121 HEAD. In addition to the 20-level
recursive scan bound, 255-byte component cap and 4095-byte whole-path
cap, the runner now refuses a full test-tree path with more than 128
directory components. This includes ancestors supplied in the root
and components added by traversal; the drive prefix is not counted.
The check runs before directory enumeration and metadata inspection
for the offending path.

Regression tests cover the 128/129 boundary on POSIX, Windows drive
and UNC paths, and an entry that crosses the limit during traversal.
This is a defense-in-depth complexity limit, not a filesystem sandbox.
GO-13 remains DRAFT / HOLD / DENY; no merge or deployment.

## Phase 123: Pin each discovered directory-entry name once

CI #1050 succeeded on the phase-122 HEAD. The scanner previously
read `entry.name` for name validation, path construction and
nested-test detection. A synthetic or accessor-backed Dirent could
return different values on successive reads, breaking the binding
between the checked name and the inspected path. The scanner now
reads each name exactly once and reuses the validated local value
at all subsequent decision points.

Regression tests cover a mutable getter returning a different
traversal path, bypass attempts against nested `.test.mjs` refusal,
and an invalid first read failing before file inspection. This
guards the scanner's in-process metadata semantics; it does not
remove filesystem TOCTOU risks. GO-13 remains DRAFT / HOLD / DENY.

## Phase 124: Snapshot Dirent type predicate references once

CI #1054 succeeded on the phase-123 HEAD. The scanner now reads each
Dirent type predicate (`isDirectory`, `isFile` and optional
`isSymbolicLink`) once, validates the captured function reference,
and invokes that same reference with the original receiver.
This prevents accessor-backed metadata from returning a safe
predicate during validation and a different predicate during use.

Regression tests cover mutable getters, a first-read invalid
symlink predicate and receiver-dependent predicate methods. The
existing strict boolean and contradictory-type checks remain.
This does not prevent filesystem replacement races. GO-13 remains
DRAFT / HOLD / DENY; no merge or deployment.

## Phase 125: Snapshot lstat filesystem-type predicate references

CI #1059 succeeded on the phase-124 HEAD. The filesystem type
validator now captures `isDirectory`, `isFile` and
`isSymbolicLink` references exactly once from each lstat
metadata object. It validates each captured reference and invokes
the same function with the original receiver, preventing
accessor-backed metadata from swapping a method between validation
and use. An optional opposite-type predicate remains supported
for older one-predicate test doubles.

Regression tests cover swapped function getters, invalid first
values, receiver binding and legacy compatibility. Strict boolean
checks and contradictory type rejection remain enabled. This
guards JavaScript metadata consistency, not filesystem TOCTOU.
GO-13 remains DRAFT / HOLD / DENY.

## Phase 126: Pin filesystem identities before observer callbacks

CI #1063 succeeded on the phase-125 HEAD. In the recursive
filesystem scanner, the initial device and inode numbers are now
captured before invoking the directory or file observer callback.
A callback can no longer mutate the original stat object and cause
the exit comparison to read the replacement values as its baseline.
The file hardlink count is captured in the same original snapshot.

Regression tests exercise mutable initial directory/file metadata
objects, an unchanged identity passing through callbacks, and the
expected fail-closed errors when identity values change.
This is in-process evidence integrity, not a complete defense
against filesystem race conditions. GO-13 remains DRAFT / HOLD / DENY.

### Phase 127 — immutable test-tree recorder metadata snapshots

The directory and file identity recorders read `dev` and `ino` once, and the file recorder also reads `nlink` once. Numeric validation and frozen identity storage use the same local values. Regression tests exercise changing getters and invalid initial inode values. This is scoped to the two recorders; other metadata readers and filesystem TOCTOU races are not eliminated. GO-13 remains HOLD / DENY; no merge or deployment.

### Phase 128 — extended numeric identity snapshot integrity

CI #1074 succeeded on phase 127. Five additional identity capture functions now validate and store a single local snapshot of numeric metadata (`dev`, `ino`, and `nlink` for regular files). Mandatory test identity values are frozen, consistent with the other capture functions. Two regression tests exercise all five functions with changing getters and invalid initial inode values. Earlier type and hard-link requirements remain. This is per-capture protection, not an atomic filesystem snapshot; verification-side readers and TOCTOU races remain outside the scope. New-head CI is pending verification. GO-13 HOLD / DENY; no merge or deployment.

### Phase 129 — verification-side numeric identity snapshots

Seven identity verifiers now compare fixed local numeric values and reject invalid expected device/inode pairs even when observed values match. Root verification no longer rereads expected accessors after validation. Two regressions cover changing expected getters and matching invalid identities. This does not establish atomic filesystem snapshots or eliminate TOCTOU races. Phase 128 CI #1080 was pending at the start of this phase; no new-head CI success is asserted. GO-13 HOLD / DENY; no merge or deployment.

### Phase 130 — required stat predicate reference integrity

CI #1086 succeeded on phase 129. Fifteen legacy stat type checks now use a shared validator that captures both required predicate references before invocation, preserves the original receiver and accepts only literal true for the required type and literal false for symlink status. Three regression tests cover callback replacement, nonboolean results and receiver binding. Existing legacy single-type compatibility is retained; the stricter recursive scanner continues to check contradictory opposite-type predicates separately. This does not prevent arbitrary callback side effects or filesystem TOCTOU races. GO-13 HOLD / DENY; no merge or deployment.

### Phase 131 — cross-predicate consistency guard

CI #1092 succeeded on phase 130. The shared legacy stat validator now captures all three type predicate references before invocation, rejects malformed opposite predicates, and requires a present opposite predicate to return literal false. Single-predicate metadata remains supported. Three regressions cover contradictions, replacement and compatibility. The phase 129 invalid numeric identity fixture now uses separate unambiguous directory and file objects so that its numeric assertions remain meaningful. This does not eliminate arbitrary callback side effects or filesystem TOCTOU races. GO-13 HOLD / DENY; no merge or deployment.

### Phase 132 — unified filesystem stat classification

CI #1098 succeeded on phase 131. Legacy and recursive stat validators now share one classifier for pinned predicate references, strict boolean results and contradictory types, retaining caller-specific diagnostic behavior. Two regression tests cover acceptance parity and diagnostic distinctions. Legacy rejected inputs may now invoke additional captured predicates before rejection; arbitrary callback side effects remain outside the guarantee. Dirent validation remains separate because its predicate requirements differ. Filesystem TOCTOU races remain. GO-13 HOLD / DENY; no merge or deployment.

### Phase 133 — Dirent and stat predicate harmonization

CI #1104 succeeded on phase 132. Dirent and stat validators now share a single reference snapshot and optional-predicate shape check. Each retains its original required predicates, invocation order, strict boolean checks and diagnostics. Two regressions cover exactly-once property reads and distinct metadata contracts. Callback side effects and filesystem TOCTOU races remain outside the guarantee. New-head CI not yet verified. GO-13 HOLD / DENY; no merge or deployment.

### Phase 134 — predicate invocation integrity

CI #1110 succeeded on phase 133. Six predicate invocation sites now use the Reflect.apply intrinsic captured at module initialization, preserving the original receiver and zero arguments without reading the predicate's own call property. Three regression tests cover own call getters, forged call methods and post-import Reflect.apply replacement. This assumes trusted module initialization and does not prevent callable proxies, arbitrary predicate side effects or filesystem TOCTOU races. GO-13 HOLD / DENY; no merge or deployment.

### Phase 135 — numeric and freeze intrinsic reference integrity

CI #1116 succeeded on phase 134. The bounded runner captures Number.isSafeInteger and Object.freeze at module initialization and uses those references at 30 numeric validation sites and 11 freeze sites. Three regression tests cover post-import intrinsic replacement and replacement during a metadata predicate. Trusted initialization is required; this does not protect all mutable runtime references, arbitrary callback effects or filesystem TOCTOU races. GO-13 HOLD / DENY; no merge or deployment.

### Phase 136 — collection method intrinsic integrity

CI #1122 succeeded on phase 135. The runner captures Map.prototype.get/set/has and Set.prototype.has/add at module initialization and uses the pinned Reflect.apply reference at 18 direct collection method sites. Three regression tests cover own method overrides, later Map prototype replacements and duplicate-name detection. Collection constructors, size accessors, iteration and brand checks are not yet hardened; trusted initialization, callback side effects and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 137 — collection structural integrity

CI #1128 succeeded on phase 136. Map and Set constructor references and native size getters are captured at initialization. Native size access enforces the collection internal-slot brand and bypasses forged own size properties and later prototype getter replacements. Three regression tests cover size spoofing, prototype impostors and post-import constructor replacement. Genuine cross-realm collections may now pass the brand check; proxies without collection internal slots are rejected. Iteration and iterable constructor input processing remain mutable, as do collection contents; this does not establish atomic filesystem snapshots or eliminate callback side effects. GO-13 HOLD / DENY; no merge or deployment.

### Phase 138 — map iterator integrity

CI #1134 succeeded on phase 137. Three map enumeration sites now use the captured native Map.prototype.entries and Map iterator next operations, reading native entry pairs by index rather than array destructuring. Three regressions cover own iterator overrides, concealed inode aliases and later prototype method replacement. This protects the enumerated Map paths against iterator substitution, not concurrent or callback-driven collection content changes. Set iterable construction and other array iteration paths remain outside this phase. Trusted initialization and filesystem TOCTOU limitations remain. GO-13 HOLD / DENY; no merge or deployment.

### Phase 139 — collection construction and path enumeration integrity

CI #1140 succeeded on phase 138. Two duplicate-path checks now build sets using the captured Set.add intrinsic and indexed input reads. Eight path enumeration loops use indexed traversal rather than mutable array iterators. Security-source validation also checks each indexed path, rejecting ordinary sparse arrays and non-string entries without relying on Array.some. Three regression tests cover custom iterators, duplicate-path substitution, Set.add replacement and sparse inputs. Indexed getters, inherited array elements, mutation between validation and use, unbounded caller-supplied array lengths and other runtime references remain outside this phase. Trusted initialization and filesystem TOCTOU limitations remain. GO-13 HOLD / DENY; no merge or deployment.

### Phase 140 — immutable array inventory integrity

CI #1146 succeeded on phase 139. Security-source validation, capture and verification now use one frozen inventory snapshot per invocation, accepting only own string-valued data properties at each index, with a 100,000-entry cap. Captured descriptor and define-property intrinsics avoid ordinary inherited index setters and accessor invocation. Three regressions cover inherited and accessor indices, caller mutation during inspection and the inventory bound. The cap is a policy choice; array proxies may still execute descriptor or length traps, and other runtime references and filesystem TOCTOU races remain outside the guarantee. GO-13 HOLD / DENY; no merge or deployment.

### Phase 141 — proxy and descriptor integrity

CI #1152 succeeded on phase 140. The security-path snapshot rejects proxy inputs (including revoked proxies) using the captured Node.js util.types.isProxy reference before Array.isArray, length or descriptor reads. Output property descriptors use a null prototype to avoid inherited descriptor accessors. Three regression tests cover proxy trap avoidance, revoked proxies and descriptor pollution. This policy intentionally excludes proxy-wrapped arrays; other proxy-capable inputs, arbitrary runtime changes and filesystem TOCTOU remain outside this phase. GO-13 HOLD / DENY; no merge or deployment.

### Phase 142 — metadata proxy authenticity guard

CI #1158 succeeded on phase 141. Stat and Dirent validators refuse direct proxy objects and callable proxy predicates before relevant property reads or invocation. Recursive scanning also refuses proxy Dirent entries before reading their names. Three regressions cover get/apply trap avoidance, revoked proxies and ordinary metadata compatibility. This intentionally rejects proxy-wrapped metadata and callable proxy predicates, but does not authenticate ordinary objects as genuine OS metadata, detect proxies elsewhere in prototype chains, or prevent accessor side effects and filesystem TOCTOU races. GO-13 HOLD / DENY; no merge or deployment.

### Phase 143 — bounded metadata prototype chain integrity

CI #1164 succeeded on phase 142. Stat and Dirent objects and captured predicates are checked for direct and indirect proxies using captured getPrototypeOf and isProxy references. Recursive directory scanning checks the entry chain before name access. Traversal is limited to 64 objects, including the input object. Three regressions cover indirect proxies, bounded traversal and replacement of getPrototypeOf. Ordinary accessors and callbacks can still mutate chains after inspection; this is not proof of OS provenance or protection against all filesystem TOCTOU races. GO-13 HOLD / DENY; no merge or deployment.

### Phase 144 — checked metadata descriptor resolution

CI #1170 succeeded on phase 143. Predicate and Dirent name reads now resolve own descriptors along checked prototype chains, preserve the original getter receiver, reject proxy getters and recheck chain safety after getter invocation. Four regressions cover getter-introduced proxy chains, callable proxy accessors, inherited getter compatibility and name getter mutation. Safe-to-safe prototype changes, arbitrary getter effects, predicate-time mutation and direct numeric metadata reads remain outside this phase; filesystem TOCTOU and trusted initialization boundaries remain. GO-13 HOLD / DENY; no merge or deployment.

### Phase 145 — numeric metadata descriptor integrity

CI #1176 succeeded on phase 144. Numeric metadata reads in identity capture, comparison and scanning use checked descriptor resolution (21 destructuring sites and 14 direct reads replaced). Six type predicate invocation sites recheck receiver prototype safety and predicate authenticity before invocation and receiver safety afterwards. Three regressions cover numeric proxy getters, getter-introduced proxy chains and predicate-time prototype mutation. The inode alias inventory loop still has direct identity reads; ordinary accessor side effects, safe-to-safe prototype changes, transient mutations and filesystem TOCTOU remain outside this guarantee. GO-13 HOLD / DENY; no merge or deployment.

### Phase 146 — inode alias snapshot integrity

CI #1182 succeeded on phase 145. Inode alias detection now checks identity object prototype safety, resolves dev and ino once through the checked descriptor reader, and constructs the alias key from the same validated values. Directory and file inventory selection no longer uses array iteration or destructuring. Three regressions cover changing numeric getters, proxy identities and callable proxy accessors. Ordinary accessor side effects, mutations of map contents during enumeration, trusted initialization and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 147 — bounded identity map membership snapshots

CI #1188 succeeded on phase 146. Three test-tree verification functions now copy map membership into private maps before invoking metadata getters, with a 100,000-entry limit per map. A final native membership and reference comparison detects persistent additions, deletions and replacements. Four regressions cover same-size replacement, deletion hiding an alias, growth and the inventory cap. These are shallow membership snapshots, not frozen identity values or atomic transactions; temporary restored mutations, in-place object mutation and filesystem TOCTOU remain outside the guarantee. The cap is a policy choice. GO-13 HOLD / DENY; no merge or deployment.

### Phase 148 — immutable numeric identity value snapshots

CI #1194 succeeded on phase 147. Three test-tree verification functions now copy validated dev and ino values into private maps of frozen records, separately from membership snapshots. Baseline values are captured before observed values; alias detection captures directory values before file values. Three regressions cover baseline mutation, alias preservation and single-read numeric snapshots. Membership reconciliation remains in place. This is sequential capture, not an atomic transaction: earlier getters can still mutate identities not yet captured, and in-place changes after capture are not necessarily reported if they do not affect the captured comparison. Trusted initialization and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 149 — identity descriptor transaction preparation

CI #1200 succeeded on phase 148. All three test-tree verification functions prepare descriptors for both membership snapshots before executing any identity accessor. Own or inherited data values and original getter references are captured in frozen records; getter invocation retains the receiver and checks prototype safety. Four regression tests cover cross-register data mutation, alias preservation, replaced getters and proxy accessor preflight. This is descriptor preparation rather than an atomic transaction: getter closures and receiver state can still change, and descriptor changes themselves are not yet reconciled against the originals. Membership reconciliation remains active. Trusted initialization and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 150 — identity descriptor reconciliation gate

All three test-tree verification functions now reconcile the prepared identity descriptors after successful numeric comparison and membership verification. The final gate compares descriptor owner, kind, getter/setter references, data values (captured Object.is), and writable/enumerable/configurable attributes without invoking getters again. Five regression tests cover data mutation, attribute changes, getter/setter replacement, owner substitution and single-read compatibility. Phase 149 CI #1206 was pending at the initial check. Persistent descriptor changes are detected, not transient restored changes, unchanged getters with mutable closure state, or unrelated prototype changes that preserve the resolved descriptor. This is not an atomic filesystem transaction. GO-13 HOLD / DENY; no merge or deployment.

### Phase 151 — full identity prototype lineage reconciliation

CI #1212 succeeded on phase 150, including the integrated phase 149 changes. The three test-tree identity verification functions now retain a frozen, bounded sequence of prototype references for each identity, including intermediate objects and the terminal null boundary. Final reconciliation compares every reference without invoking getters or consulting proxy traps. Four regressions cover intermediate substitution with unchanged descriptor owners, terminal changes, late proxy insertion and stable inherited/null-prototype identities. The existing 64-object limit and descriptor/membership checks remain. Persistent lineage changes are detected; transient restored changes, unrelated property changes and mutable getter closure state are not fully covered. This is not an atomic filesystem transaction. GO-13 HOLD / DENY; no merge or deployment.

### Phase 152 — accessor function lineage reconciliation

CI #1218 succeeded on phase 151. Identity descriptor preparation now captures bounded prototype lineages for both getter and setter functions and rejects direct or indirect proxy setters as well as getters. Getter lineage is checked before invocation; final descriptor reconciliation compares both accessor lineages without invoking setters or repeating getter calls. Four regressions cover pre-invocation mutation, post-invocation mutation, setter lineage changes and proxy-setter preflight. This intentionally excludes proxy setters even though setters are not executed. Function closure state, bound-function targets, temporary restored mutations and filesystem TOCTOU remain outside the guarantee. GO-13 HOLD / DENY; no merge or deployment.

### Phase 153 — filesystem predicate function lineage integrity

Stat and Dirent predicate validation now captures bounded prototype lineages for all present, validated predicate functions before invoking any of them. The lineages are reconciled after each invocation, detecting persistent changes to earlier, current or later predicates before further invocation or acceptance. Four regressions cover mutation of later predicates, earlier predicates, mutation during the final optional predicate and stable custom prototypes. Optional predicate compatibility is retained. Phase 152 CI #1224 was in progress at the initial check. This does not detect temporary restored changes, changes before lineage capture during property resolution, closure state or bound-function targets. Trusted initialization and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 154 — predicate descriptor transaction preparation

Both stat and Dirent predicate validators now capture all three resolved property descriptors before executing any metadata getter, reusing the phase 149–152 descriptor preparation and checked invocation functions. Four regressions cover data method substitution, later getter replacement, proxy accessor preflight and injection of an initially absent optional predicate. This preserves the initial descriptor selection rather than rejecting every subsequent descriptor mutation; predicate descriptor reconciliation is not yet implemented. Getter closure state, predicate lineage changes before capture, trusted initialization and filesystem TOCTOU remain separate trust boundaries. Phase 153 CI #1230 was queued at the initial check. GO-13 HOLD / DENY; no merge or deployment.

### Phase 155 — predicate descriptor reconciliation gate

Both stat and Dirent validators now reconcile all three prepared descriptors after each accessor read and predicate invocation, without repeating getter calls. Persistent changes to property owners, attributes, data references and accessor references/lineages cause rejection; optional predicate injection is rejected. Three new regressions and five strengthened existing cases cover this stricter policy. Phase 154 CI #1236 was queued at initial inspection. Transient restored mutations, unrelated prototype changes preserving descriptors, closure state and filesystem TOCTOU remain outside the guarantee. GO-13 HOLD / DENY; no merge or deployment.

### Phase 156 — full predicate receiver lineage integrity

CI #1242 succeeded on phase 155, including integrated phases 153–154. Both stat and Dirent predicate validators now capture the receiver's full bounded prototype lineage before descriptor preparation and compare it at each existing descriptor reconciliation checkpoint after getter extraction and predicate invocation. Four regressions cover intermediate prototype substitution during extraction and invocation, terminal changes, and stable inherited/null-prototype receivers. The existing 64-object limit and descriptor/function lineage checks remain. Persistent changes are rejected without re-executing getters. Transient restored mutations, unrelated property changes, closure state and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 157 — cross-getter predicate lineage integrity

Stat and Dirent predicate preparation now pins safe data-predicate lineages before any accessor invocation and pins accessor-returned predicate lineages immediately after each read. Each subsequent extraction reconciles already known lineages and refuses rehabilitation of initially unsafe predicates. The original snapshots are retained through predicate execution. Four regressions cover earlier getter results, later data predicates, unsafe-to-safe mutation and stable single-read accessors. Phase 156 CI #1248 was pending at initial inspection. Functions not yet returned by a getter cannot be pre-snapshotted; temporary restored mutations, closure state, bound targets and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 158 — metadata transaction boundary integrity

CI #1254 succeeded on phase 157, including integrated phase 156. Both predicate validators now retain a frozen extraction context and route all six predicate call sites through one transaction helper that verifies original function lineages, descriptors and receiver lineage before and after each successful invocation. Three regressions cover final callback mutation, receiver binding/single invocation and getter lineage mutation. This consolidates the predicate validation boundary only: numeric metadata extraction after classification is not included, nor are temporary restored mutations, mutable closures or filesystem TOCTOU. GO-13 HOLD / DENY; no merge or deployment.

### Phase 159 — unified stat and numeric identity capture transaction

CI #1260 succeeded on phase 158. The test-tree directory/file identity recorders and root identity capture now prepare numeric descriptors before predicate extraction and retain the original predicate transaction through numeric extraction. Reconciliation checks numeric and predicate descriptors and lineages after callbacks, without repeating getters; nlink is included only for files. Four regressions cover numeric mutation during predicates, predicate mutation during numeric reads, getter replacement and unused directory nlink compatibility. Other capture/verification routes are not yet migrated. This is not an atomic filesystem transaction; restored transient mutations, mutable accessor state and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 160 — universal primary identity capture consolidation

CI #1266 succeeded on phase 159. Dependency manifest, security directory, tracked security source and mandatory test identity capture now use the same captureStatIdentity transaction as test-tree file/directory and root capture. Existing numeric acceptance rules and file-only link-count requirements are preserved. Three regression tests cover all four migrated routes, cross-boundary predicate substitution and unused directory nlink compatibility. This consolidates seven primary capture routes, not every verification route. Separate security source preflight inspections, mutable caller inventories, transient restored mutations, accessor closure state and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 161 — universal observed identity verification transaction

CI #1272 succeeded on phase 160. Dependency manifest, security directory, tracked security source, mandatory test and test-root verification now use captureStatIdentity for observed metadata, retaining predicate and numeric descriptor reconciliation throughout extraction. Existing expected identity comparisons and file link-count checks remain. Three regression tests cover all five migrated routes and cross-boundary mutation. Expected identity records are still read separately and are not yet snapshotted before inspection callbacks; source preflight and recursive scanner checks are separate routes. This is not an atomic filesystem transaction. Transient restored mutations, mutable accessor state and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 162 — expected identity baseline integrity

CI #1278 succeeded on phase 161. Four map-based verification routes now capture expected membership, descriptors and frozen numeric values before inspection callbacks, including tracked-source preflight. Root verification captures its expected identity before observed predicate execution. Descriptor reconciliation runs before and after verification; map membership is also reconciled for map-based routes. Five regressions cover baseline mutation, preflight ordering, same-size replacement and root mutation with matching or differing captured values. Expected-value getters still execute sequentially and can affect closure state; temporary restored mutations and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 163 — universal baseline transaction consolidation

CI #1284 succeeded on phase 162. Five primary verification routes share baseline preparation and reconciliation helpers. Four map-based routes reconcile the entire expected inventory after each inspection and observed identity extraction, and tracked-source verification additionally reconciles after preflight. Root verification uses the same helpers. Three new regressions cover early rejection before predicate invocation, rejection before a subsequent inspection can restore a changed baseline, and single-read reference getters. Existing mutation tests accept the earlier descriptor diagnostic. Full-inventory checks per inspection increase worst-case work to quadratic in inventory size; preflight remains a separate multi-callback boundary. Temporary restored mutations, mutable closures and filesystem TOCTOU remain outside the guarantee. GO-13 HOLD / DENY; no merge or deployment.

### Phase 164 — bounded baseline reconciliation and preflight boundaries

CI #1290 succeeded on phase 163. Baseline reconciliation now charges a private cumulative budget of 2,000,000 record-check units per transaction, with each full check charged inventory size plus one. An early minimum-work guard rejects inventories of 1,000 or more entries before baseline getters or inspection callbacks. Tracked-source preflight now reconciles after each parent/file inspection and after each successful type/link validation. Three regressions cover the early budget guard and two preflight mutation boundaries. This policy bounds reconciliation work rather than making it linear: the effective maximum for tracked-source verification is lower and depends on path depth. The budget is a chosen policy, not a measured runtime guarantee; arbitrary callback execution time, transient restored mutations and filesystem TOCTOU remain outside its scope. GO-13 HOLD / DENY; no merge or deployment.

### Phase 165 — private runner baseline architecture

CI #1296 succeeded on phase 164. The runner now privately copies four internally captured identity maps into unexposed maps of frozen null-prototype numeric records. A module-private WeakSet, accessed through pinned intrinsics, identifies only these private copies. Their verification avoids repeated whole-map reconciliation, yielding linear baseline lookup work per complete pass (excluding path traversal and other runner checks). Public capture maps, including Object.freeze(Map), remain on the bounded reconciliation route. Two regressions protect the public trust boundary; the private route is exercised by the runner's integration CI, not a dedicated benchmark. This relies on private map non-disclosure and trusted module initialization. The entire suite is not thereby linear, and filesystem TOCTOU and callback execution time remain outside the guarantee. GO-13 HOLD / DENY; no merge or deployment.

### Phase 166 — private baseline custody revalidation

CI #1302 succeeded on phase 165. Private baseline issuance now independently snapshots membership, captures identity descriptors, validates numeric values and reconciles original descriptors and membership before creating and registering the private map. Two regressions reject forged WeakSet membership via post-initialization intrinsic replacement and public lookalike maps. Issuance remains linear in record count for bounded prototype depth; the private verification path is unchanged. No empirical performance benchmark or independent third-party attestation was performed. Private map non-disclosure and trusted module initialization remain necessary assumptions. GO-13 HOLD / DENY; no merge or deployment.

### Phase 167 — private baseline performance and isolation probe

CI #1308 succeeded on phase 166. A fixed-input diagnostic exercises private issuance and full mandatory identity verification at 100, 1,000 and 4,000 synthetic records. It mutates every source record after issuance, checks the original identities still pass, rejects substituted observed identities and counts inspections. Only frozen scalar reports are returned; no caller inputs, private maps, records or trust tokens are exposed. A regression checks report shape and finite nonnegative elapsed times and logs timings to CI. Timings are diagnostic, not a threshold or complexity proof; verification timing includes source mutation. No independent external attestation or measured CI result for phase 167 is yet available. GO-13 HOLD / DENY; no merge or deployment.

### Phase 168 — separated and repeated performance evidence

CI #1314 succeeded on phase 167 (commit 9bc0e0f590d5a5c1690d19c7c99399f244e50c84; run 47782304264, job 146503987018). Retrieved diagnostic logs: at 100 records issuance 0.442098 ms, verification plus mutation 1.808361 ms; at 1,000 records 2.513410 ms and 11.867511 ms; at 4,000 records 16.243622 ms and 60.516878 ms. All three substitution challenges were rejected and inspection counts matched. Phase 168 splits issuance, source mutation and verification timings and adds three fixed repeated trials (nine samples, 15,300 records across the repeated probe). The existing single-trial regression is updated and a repeated-trial regression checks frozen scalar results and finite nonnegative durations. No runtime threshold, statistical independence, external attestation or measured phase 168 result is asserted. GO-13 HOLD / DENY; no merge or deployment.

### Phase 169 — performance evidence continuity and descriptive statistics

CI #1320 succeeded on phase 168 (commit 6376ec193c369c2a1f5759faf4f57fd0fbded10d; run 47783014701, job 146506361558). Retrieved nine repeated samples with exact inspection counts and substitution rejection. Verification min/median/max in ms: 100 records 1.846360/1.987632/6.277383; 1,000 records 18.538593/19.109967/22.678694; 4,000 records 75.195017/75.579263/89.089890. Median issuance in ms: 0.339423/3.637665/14.249272; median mutation in ms: 0.009708/0.086901/0.346275. Phase 169 adds frozen raw-sample and descriptive summary reporting with min, median, max, and normalized median verification microseconds per identity. One new regression reconciles summary against the raw samples. The observed medians are consistent with near-linear scaling on this run but do not prove asymptotic complexity, statistical independence or production latency. No runtime gate or independent external attestation is claimed. GO-13 HOLD / DENY; no merge or deployment.

### Phase 170 — integrated security and performance milestone

CI #1326 succeeded on phase 169 (commit 0558f87b1143cf9e1aa6edfb2c59fd6fb06fe110; run 47790939593, job 146532770920). Retrieved statistical report confirms all nine synthetic isolation challenges and exact inspection counts. Median issuance/verification in ms: 100 records 0.207465/1.163606; 1,000 records 1.939966/12.476672; 4,000 records 8.927189/48.991838. Median verification microseconds per identity: 11.63606, 12.476672, 12.2479595. These are descriptive synthetic measurements, not an SLA or independent attestation.

Review of the primary metadata trust boundaries identified three type/link-count preflight routes still reading nlink outside the predicate transaction. Dependency manifests, tracked security sources and mandatory test file preflight now share classifyLinkedFile, which pins only the required link-count descriptor before predicates, reconciles it through extraction, and preserves type versus link-count diagnostics. Three regression cases cover mutation, predicate substitution and single-read compatibility. Remaining review items: recursive scanner entry/exit numeric transaction integration, caller-owned planned inventory, cross-callback closure mutation, filesystem TOCTOU, and independent reviewer evidence. Private runner baseline custody assumes non-disclosure and trusted module initialization. This is a targeted internal milestone review, not a complete audit of every commit or an external TRIAS approval. GO-13 HOLD / DENY; no merge or deployment.

### Phase 171 — recursive scanner identity transaction integration

CI #1332 succeeded on phase 170. Recursive scanner directory entry and exit inspections and file entry/exit inspections with observers now use captureStatIdentity with strict type diagnostics. File inspections without observers use classifyLinkedFile, preserving the type-only synthetic fixture contract and avoiding unnecessary device/inode reads. Four regressions cover directory entry numeric mutation, file link-count mutation without observers, file exit numeric mutation and single reads per scanner inspection. Observer callbacks still receive original metadata and may perform additional reads; scanner entry/exit comparisons are not atomic filesystem operations. Numeric range validation of observer-free synthetic identities is unchanged. Caller-owned enumeration and planning, closure state and filesystem TOCTOU remain separate trust boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 172 — recursive observer identity custody

CI #1338 succeeded on phase 171. Recursive scanner observers now receive the captured frozen identity as a third argument, retaining the original metadata argument for compatibility. Internal inventory registration consumes the captured identity through private recorder helpers instead of repeating metadata extraction; public recorders retain their own transaction validation. Two regressions exercise frozen snapshot delivery, exact scanner read counts and isolation from subsequent metadata mutation. The snapshot is shallow-frozen; numeric range and link-count validation remains mandatory at internal registration. External observers may still access mutable metadata or perform additional reads, and entry/exit inspection is not an atomic filesystem operation. GO-13 HOLD / DENY; no merge or deployment.

### Phase 173 — immutable scanner enumeration and inventory integrity

CI #1344 succeeded on phase 172. Scanner enumeration now requires a non-proxy dense array with own data slots, captures membership under the existing cumulative 10,000-entry limit, and freezes validated name/path/type records before file inspection callbacks. Four regressions cover iterator replacement and membership truncation, mutation of later entries during inspection, accessor/sparse slots and proxy trap avoidance. This intentionally rejects custom iterable enumeration sources; native readdirSync with withFileTypes remains supported. Entry objects are still classified sequentially, so a getter or predicate on one entry can alter another before classification. The scanner snapshot does not constitute an atomic filesystem view. GO-13 HOLD / DENY; no merge or deployment.

### Phase 174 — cross-entry descriptor transaction integrity

CI #1350 failed on phase 173: two legacy tests expected one file inspection before duplicate-name or casefold-collision rejection; immutable enumeration now rejects both before any file inspection. Both assertions are corrected to require zero inspections, retaining rejection diagnostics. Phase 174 captures resolved name and type descriptors, receiver prototype lineages and direct predicate lineages for every directory entry before invoking any entry getter or predicate. Each entry is reconciled before classification, after name extraction and after type classification; all entries are reconciled again before filesystem inspection. Three new regressions cover mutation of later names, replacement of later predicates and mutation of previously classified entries. This catches persistent descriptor changes at the stated boundaries, not transient restored changes, arbitrary closure or receiver-state changes, or atomic filesystem races. No full-inventory reconciliation is performed after every individual callback; bounded entry count and linear record traversal are retained. GO-13 HOLD / DENY; no merge or deployment.

### Phase 175 — cross-entry callback boundary assurance

CI #1356 succeeded on phase 174, including the two corrected early-rejection assertions from phase 173. Directory classification now reconciles all captured entry descriptors after name getters, predicate getters and individual predicate invocations. A scan-wide budget of 2,000,000 additional record checks bounds the new reconciliation work; ordinary linear passes are separate. Three new regressions cover mutation before a later predicate restores it, mutation between predicate getters, and budget exhaustion before file inspection. This deliberately trades worst-case quadratic per-directory work for stronger callback-boundary checks, with fail-closed budget exhaustion. Large directories may now be rejected below the existing 10,000-entry scan limit. Mutations restored inside one callback, arbitrary closure state, callback runtime and atomic filesystem races remain outside the guarantee. No runtime benchmark or external attestation is claimed. GO-13 HOLD / DENY; no merge or deployment.

### Phase 176 — private native scanner enumeration isolation

CI #1362 succeeded on phase 175. The internal runner now uses a module-private native directory reader with fresh Dirent objects. Only exact reader function identity selects the internal classification route, which retains descriptor snapshots, per-entry transaction checks and full final reconciliation but omits repeated cross-entry full scans. Public callers retain the phase 175 budget and checks; two regressions reject forged trust arguments and reader lookalikes. This yields linear record traversal per native directory classification for bounded prototype depth, not a measured runtime bound or linear complexity for the entire runner. Trust depends on native reader isolation, trusted Node.js module initialization and uncompromised native Dirent behavior. No dedicated large-native-directory benchmark or independent attestation has yet been performed. GO-13 HOLD / DENY; no merge or deployment.

### Phase 177 — native scanner isolation and empirical scalability probe

CI #1368 succeeded on phase 176. A fixed-input diagnostic creates up to 4,000 empty files in a unique temporary directory and runs native private scanner verification at 100, 1,000 and 4,000 files, including directory and file identity registration and inode-alias checks. At 4,000 files the public scanner must reject the same directory through its bounded external route. One regression checks frozen scalar report shape, exact inventory sizes, rejection and finite nonnegative elapsed times. Temporary fixtures are removed in a finally block; caller-supplied paths, readers and observers are not accepted. The timing excludes fixture creation and the public rejection challenge, includes native filesystem inspection and registry checks, and is diagnostic only. External rejection is not a comparative runtime benchmark. No phase 177 empirical CI result or independent attestation is yet available. GO-13 HOLD / DENY; no merge or deployment.

### Phase 178 — native scanner performance evidence and descriptive statistics

CI #1374 succeeded on phase 177 (commit 796f5ab37c663a854f27b635af69084f673a53a7; run 47985986600, job 147206442326). Retrieved native scanner timings: 100 files 12.536490 ms; 1,000 files 82.507173 ms; 4,000 files 303.435709 ms. All expected inventory sizes matched and the public scanner rejected the 4,000-file challenge. Phase 178 adds three repeated fixed native trials, nine samples and 15,300 file verifications across the repeated diagnostic, with frozen raw results and min/median/max plus median microseconds per file. One regression reconciles summary against the raw measurements and validates each isolation challenge. Timings include native inspection and registry checks, exclude fixture creation and the public rejection challenge, and are not latency guarantees or proof of asymptotic complexity. No phase 178 measured CI result or independent external attestation is yet available. GO-13 HOLD / DENY; no merge or deployment.

### Phase 179 — native and synthetic performance evidence continuity

CI #1380 succeeded on phase 178 (commit bcc31c17c690585df71a4dc459a3b8a93531e395; run 47986322605, job 147207542720). Retrieved 18 statistical samples covering 30,600 identity/file verifications. Native min/median/max in ms: 100 files 9.802021/9.861886/9.949148; 1,000 files 92.116763/92.140341/98.125267; 4,000 files 373.811837/374.042103/375.119327. Synthetic median verification in ms: 1.462590, 14.866056, 59.620168. All reported inspection counts matched; all three 4,000-file external challenges rejected. Compared with CI #1374's single 4,000-file measurement (303.435709 ms), the new median is about 23.3% higher; cause not established. Phase 179 adds an immutable combined report with distinct normalized units, scale alignment and one regression reconciling source samples and isolation results. The combined diagnostic repeats both workloads; it is not a like-for-like benchmark, an SLA, proof of statistical independence or external attestation. No phase 179 CI result yet available. GO-13 HOLD / DENY; no merge or deployment.

### Phase 180 — integrated scanner security, custody and performance milestone

CI #1386 succeeded on phase 179 (commit 8c5bb30ca52613270846f0a268407ceba69c917e; run 47986661907, job 147208739963). Combined diagnostic normalized median microseconds at 100/1,000/4,000 items: synthetic 14.54938/12.429609/12.48895575; native 76.01687/74.611365/74.8092805. Native 4,000-file median 299.237122 ms, compared with phase 178's 374.042103 ms and phase 177's single 303.435709 ms. Variation is descriptive, not an SLA or proof of complexity.

Milestone review: phases 170–172 integrate type/numeric transactions and captured-identity registration; 173–175 pin directory inventory and reconcile descriptor changes at callback boundaries under a scan-wide budget (phase 173 legacy assertions corrected and confirmed by CI #1356); 176 separates private native enumeration from external callback checks; 177–179 exercise real temporary fixtures and reconcile descriptive statistics. Phase 180 freezes generated plan arrays, individual records and argument vectors, with one regression for mutation resistance and source-array isolation. Existing input validation semantics remain unchanged. Remaining trust boundaries: caller-owned filenames and external planned arrays, mutable prototype/intrinsic behavior, within-callback restored changes and closure state, native module initialization, filesystem TOCTOU, and independent external reviewer evidence. No claim of complete audit, external TRIAS approval or production readiness. GO-13 HOLD / DENY; no merge or deployment.

### Phase 181 — external execution plan descriptor integrity

CI #1392 succeeded on phase 180. Filename and tracked-path inventories now use bounded dense own-data array snapshots. External execution plan verification captures own name and argument descriptors, rejects proxy records and accessor slots, validates portable unique names, reconstructs canonical JS/TS argument vectors, and compares ordered names without serializing caller objects. Four regressions cover accessor/proxy records, forged arguments, caller serialization and iterator overrides, and sparse/accessor argument slots. Limits: 10,000 filenames or plan records, 100,000 tracked paths, four arguments per record. These checks cover inventory verification; direct public metadata capture and verification helpers still require separate plan-input hardening. Shared intrinsic mutation remains outside this phase. GO-13 HOLD / DENY; no merge or deployment.

### Phase 182 — universal execution inventory transaction integration

CI #1398 failed on phase 181 during test discovery. Source inspection identified an overescaped test filename suffix expression in snapshotExecutionPlan; phase 182 corrects it to the canonical literal-dot expression. The three direct metadata consumers now snapshot bounded own-data name records before inspection or baseline callbacks, reject proxy/accessor records and duplicate or nonportable names, and use only captured scalar names. Four new regressions cover canonical round-trip recovery, trap avoidance, callback mutation isolation and duplicate rejection. The metadata-only contract does not require execution arguments; full plan verification separately validates canonical arguments. The fix and new regressions require CI confirmation; shared intrinsic mutation and filesystem races remain separate boundaries. GO-13 HOLD / DENY; no merge or deployment.

### Phase 183 — execution inventory intrinsic integrity

CI #1404 succeeded on phase 182, confirming recovery of phase 181 discovery failure. Planning and tracked inventory comparison now use indexed loops, own-slot append, pinned sort and string operations, captured RegExp.exec and scalar comparison rather than dynamic array pipelines or JSON serialization. Canonical argument reconstruction uses the pinned suffix method. Three regressions exercise replaced array methods, JSON serialization, suffix method and regex execution. Portable-name validation still uses separate dynamic string and regex methods, and trusted module initialization is assumed. The regression coverage is targeted rather than proof of complete intrinsic isolation. GO-13 HOLD / DENY; no merge or deployment.

### Phase 184 — portable filename intrinsic integrity

CI #1410 succeeded on phase 183. The portable entry-name validator and UTF-16 surrogate checker now use captured normalization, lowercase conversion, character-code and UTF-8 byte-length operations, as well as pinned string inclusion and RegExp.exec. Three regressions exercise replacement of these intrinsics while retaining rejection of non-NFC names, case collisions, separators, reserved names, hidden formatting, malformed surrogates and oversized UTF-8 names. Full-path validation still contains dynamic string, regex and array operations; this phase does not establish complete intrinsic isolation or cross-platform filesystem equivalence. Trusted module initialization remains assumed. GO-13 HOLD / DENY; no merge or deployment.

### Phase 185 — universal filesystem path intrinsic integrity

CI #1416 succeeded on phase 184. Full path validation now uses captured string, regular expression, normalization and byte-length operations, explicit indexed separator parsing and a shared portable component validator. UNC server/share checks, drive-relative and mixed-separator checks, UTF-8 byte and component limits retain their prior policies. Two regressions exercise replaced string, array, regex and byte-length operations. This is lexical validation, not a guarantee of filesystem equivalence or atomic resolution across operating systems. Trusted module initialization and uncompromised captured native functions remain assumptions. Path parsing still allocates intermediate segment arrays before the final byte limit; bounded early parsing is a follow-up. GO-13 HOLD / DENY; no merge or deployment.

### Phase 186 — bounded early path parsing and resource exhaustion protection

CI #1422 succeeded on phase 185. Path validation now rejects strings exceeding 4,095 UTF-16 code units before normalization or component processing, a conservative lower bound on UTF-8 bytes. Component validation and counting use indexed traversal without intermediate segment arrays, and UNC server/share extraction is bounded to 255 code units per component. Existing UTF-8 byte and component limits remain enforced. Three regressions cover oversized inputs before enumeration, byte/component boundaries and UNC component limits. Oversized malformed inputs may now receive the length diagnostic earlier than the encoding diagnostic. Input strings themselves are already allocated by the caller; this is bounded parser work, not a process-wide memory guarantee. No runtime resource benchmark or external attestation is claimed. GO-13 HOLD / DENY; no merge or deployment.

### Phase 187 — universal filename resource boundary integration

CI #1428 failed on phase 186 because an older test expected the encoding error for an oversized NUL-containing path. The earlier length rejection is intentional and remains fail closed; phase 187 updates that assertion and adds a separate bounded NUL case. Filename inventories and metadata names are limited to 255 UTF-16 code units before classification, tracked paths to 4,095 code units, and argument strings to 261 code units before canonical comparison. Generated test plans now validate portable unique test names before sorting. Three new regressions cover oversized scalar inputs, valid name boundaries and rejection before inspection. These are per-string limits, not a cumulative byte budget or process-wide memory bound. CI confirmation of recovery is pending. GO-13 HOLD / DENY; no merge or deployment.

### Phase 188 — cumulative inventory resource budgets

CI #1434 succeeded on phase 187, confirming the phase 186 diagnostic reconciliation. String inventory snapshots now charge a cumulative 4,000,000 UTF-16 code-unit budget during own-data descriptor extraction, before appending each value. Tracked security source paths additionally enforce 4,095 code units per path. Generated plans and both external plan/name snapshots charge a separate 1,000,000 code-unit budget for selected test names. Three regressions exercise aggregate tracked-path limits, metadata callback isolation on aggregate name rejection and security-source path limits. These are conservative logical workload limits, not measured heap consumption; repeated references are charged individually, input allocations precede validation, and separate calls receive separate budgets. CI confirmation is pending. GO-13 HOLD / DENY; no merge or deployment.

### Phase 189 — scan-wide cumulative path resource continuity

CI #1440 succeeded on phase 188. The recursive scanner now charges the root and every validated child path against a shared 4,000,000 UTF-16 code-unit budget, retained across directory boundaries and applied to both native and external enumeration. Budget exhaustion rejects before metadata inspection of the current directory's children; earlier directories may already have been inspected. Nested test suffix detection also uses the pinned classifier. Two regressions exercise cross-directory budget exhaustion and successful bounded traversal. The budget accounts for logical path lengths, not actual heap allocations, and resets per scan; no empirical memory measurement or independent external attestation is claimed. GO-13 HOLD / DENY; no merge or deployment.

### Phase 190 — integrated scanner resource exhaustion assurance

Baseline phase 189 CI #1446 succeeded on `849b260093f6dba303cf9e8cb457ca1152d8a3ad`. The recursive scanner maintains independent scan-local ceilings for path units (4,000,000 UTF-16 code units, including root), enumeration entries (10,000), external full descriptor reconciliation (2,000,000 record checks), and depth (20). Phase 190 adds external-scanner regressions for cumulative descriptor exhaustion across directories despite small paths, and fresh-scan isolation after exhaustion. Earlier directories may already have been inspected; the failing directory must not reach file inspection. No production ceiling was raised. These are logical resource controls, not measured heap or elapsed-time bounds; empirical memory measurements, full new-head CI and independent TRIAS review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 191 — independent exact boundary reconciliation

Three regression scenarios independently calculate the UTF-16 resource totals for tracked inventory (including supplementary-plane characters), execution filenames, and a recursive synthetic scanner inventory of 1,600 files across four directories. The latter compares exactly 4,000,000 path units (including root and directory paths) with 4,000,001 units, requiring refusal before file inspection in the final directory. Tests preserve the production ceilings; they do not establish a runtime resource ledger or empirical heap bound. Baseline phase 190 CI #1450 was in progress when development resumed; phase 191 requires new-head CI validation. No independent TRIAS attestation is claimed. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 192 — scan-local resource ledger

Three closure-private counters now track entry count, UTF-16 path units and external full descriptor reconciliation checks. Each charge rejects invalid or excessive amounts before changing state and reconciles used plus remaining against the original ceiling. Successful scans return frozen null-prototype evidence records; failed scans throw and do not return success evidence. Existing ceilings and depth policy remain unchanged. Two regression scenarios cover immutable evidence and independent scan isolation. Evidence is process-local, not a signed attestation, durable ledger, or proof of heap consumption. CI #1450 for phase 190 succeeded; phase 191 CI #1454 was in progress at the start of this phase. New-head CI and independent review remain required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 193 — independent canonical resource evidence verification

Baseline phase 192 CI #1460 succeeded. The scanner now validates its frozen resource evidence before returning it. The exported structural verifier rejects proxies, non-null prototypes, mutable records, unexpected own keys, accessors, non-enumerable fields, incorrect fixed limits, unsafe or negative integers (including negative zero), and inconsistent balances. Arithmetic uses subtraction after bounded value checks. Two regression tests exercise hostile records and explicitly demonstrate that a consistent detached record is not proof of execution provenance. No cryptographic authentication, persistent exhaustion attestation, or independent TRIAS review is claimed. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 194 — private execution provenance and resource evidence custody

Baseline phase 193 CI #1466 succeeded. Successful scanner results are structurally verified before their object identity is registered in separate module-private weak sets for native and external enumeration. The exported custody verifier validates structure and then checks identity membership using captured WeakSet intrinsics. Detached copies remain structurally valid but fail custody; external reader names, properties and extra arguments cannot select native custody. Two regression tests exercise copy rejection, external classification and runtime WeakSet method replacement. Custody establishes module-instance-local issuance only, not freshness, request binding, correctness of external metadata, persistent provenance or cryptographic attestation. New-head CI, empirical memory measurement and independent review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 195 — scan transaction binding and historical evidence substitution guard

An optional transaction API issues opaque frozen request identities, consumes them before scanner callbacks (including failed or reentrant execution), and binds successful evidence by object identity in a module-private WeakMap. Captured WeakMap and WeakSet intrinsics enforce custody. Two regressions cover cross-transaction substitution, forged and pending identities, repeated execution, failure and reentrancy. Verification is repeatable for the original transaction; this does not establish wall-clock freshness, durable replay protection, authenticated caller identity or cryptographic attestation. Existing scanner calls remain compatible and the native runner has not yet been migrated to the transaction API. Phase 194 CI #1472 was in progress at the start; new-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 196 — mandatory native transaction evidence gate

Baseline phase 194 CI #1472 and phase 195 CI #1478 succeeded. Native test inventory checks now create a fresh scan transaction, execute the private native reader through the transaction API and require exact transaction binding and NATIVE_SCAN custody before continuing inode and inventory checks. This covers initial discovery, pre-test and post-test checks, and final reconciliation. The fixed native filesystem performance probe also exercises this gate. Two regressions cover rejection of authentic external evidence, cross-transaction substitution, and native fixture integration. Existing resource ceilings are unchanged. Custody remains module-instance-local, not cryptographic or persistent. New-head CI, empirical memory evidence and independent TRIAS review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 197 — independent native inventory resource reconciliation

The native runner and fixed filesystem probe now independently reconcile the captured directory and file map keys against the resource evidence after native transaction verification. Entry count excludes the root, path units include it, and native external descriptor-reconciliation charges must be zero. The reconciler bounds iteration, validates path lengths, requires root membership and rejects cross-kind path collisions. Two regressions exercise count, path-unit, root, descriptor-charge and collision mismatches. Equal-length substitutions of distinct paths are not detected by aggregate totals alone; existing identity checks remain mandatory. Phase 196 CI #1484 was queued at initial review. New-head CI, empirical memory evidence and independent TRIAS review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 198 — exact scan membership and canonical path binding

Baseline phase 197 CI #1490 succeeded; standalone phase 196 CI #1484 was cancelled. The scanner records each validated joined path and its classified kind in a private map, including the root. Duplicate paths are rejected. Successful evidence is associated with that map through a module-private WeakMap using captured intrinsics. The native runner and fixed filesystem probe now verify exact typed membership after native transaction and aggregate resource reconciliation. Two regressions exercise equal-length substitution, changed kind, missing paths and cross-transaction substitution. Membership is process-local, bounded by existing scan budgets, and is not a cryptographic path manifest or a binding of inode values. New-head CI, empirical memory evidence and independent TRIAS review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 199 — exact filesystem identity binding

The scanner retains captured directory identities and observer-enabled file identities in an evidence-keyed private WeakMap. Native runner and fixed filesystem probes require complete typed membership and exact device/inode values against the captured identities; captured file link counts must equal one. Verification reads own data descriptors and rejects proxy records without executing getters. Membership-only scans cannot satisfy complete identity verification. Two regressions exercise inode/device substitution, getter rejection and incomplete evidence. Observed inventory values retain their existing dev/ino shape; nlink is checked against the captured file snapshot, not an independently supplied link count. Phase 198 CI #1496 was in progress at initial review. Evidence is process-local, not a cryptographic attestation or proof of current filesystem state beyond the existing checks. New-head CI, empirical memory evidence and independent TRIAS review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Milestone 200 — integrated constitutional execution evidence assurance

The native runner and fixed filesystem probe now invoke a single mandatory verifier, `verifyNativeExecutionEvidence`, consolidating native transaction custody, independent resource reconciliation, exact typed membership, captured filesystem identity comparison and unique inode verification. A final identity reconciliation follows inode checks. Existing discovery, pre-test, post-test, final inventory and baseline checks remain mandatory. Two new integration-level negative regressions cover authentic external evidence, transaction substitution and structurally valid detached evidence. No resource ceiling was relaxed. Baseline phase 198 CI #1496 succeeded; phase 199 CI #1502 was queued at initial review. Milestone 200 new-head CI, empirical memory bounds, independent link-count attestation, cryptographic provenance, and independent TRIAS review remain outstanding. This milestone is a consolidation of process-local controls, not production authorization or an independent security certification. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 201 — canonical detached resource evidence envelope

The transaction-bound encoder emits a fixed-order, versioned ASCII resource envelope containing only used entry, descriptor-check and path-unit counts. The decoder bounds input to 128 characters, requires exact canonical grammar and LF termination, reconstructs fixed policy limits and remaining balances, and applies structural verification. Decoding never registers private custody or transaction membership. Two regressions cover round-trip structural equality without custody, incorrect transaction binding, and twelve malformed or excessive inputs. The envelope contains no signature, digest, filesystem path manifest, transaction identifier or freshness claim; a different valid envelope can be constructed by anyone. No native runner authorization path accepts decoded evidence. Milestone 200 CI #1508 was in progress at initial review and phase 199 CI #1502 was cancelled. New-head CI, empirical memory measurement and independent TRIAS review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 202 — domain-separated resource envelope integrity

Canonical resource envelopes are hashed with SHA-256 over UTF-8 bytes of the fixed domain `PALACO-BOOK1-RESOURCE-SHA256-V1`, a NUL separator, and the complete canonical envelope. The verifier requires a lowercase 64-character hexadecimal reference digest and canonical envelope validation. Hash update and digest methods are captured at initialization. Two regression tests compare an independently constructed hash, reject changed envelopes against the original digest, reject undomained hashes and malformed inputs, and demonstrate that recomputing a digest does not authenticate evidence. No signature, trusted external digest publication, freshness guarantee or custody registration is provided. Milestone 200 CI #1508 succeeded; phase 201 CI #1514 was queued at initial review. New-head CI, empirical memory evidence and independent TRIAS review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 203 — canonical filesystem manifest and cryptographic membership commitment

The transaction-bound manifest encoder exports captured private path membership and filesystem identity snapshots, sorted by UTF-16 code-unit order. Versioned records include type, path length in UTF-16 units, path, device, inode and captured file link count; directory link counts are not asserted. Complete identity coverage, safe numeric values, existing entry/path ceilings and resource-total reconciliation are required. SHA-256 commits the UTF-8 manifest under the distinct `PALACO-BOOK1-FILESYSTEM-SHA256-V1` domain followed by NUL. Two regressions cover deterministic order, independent digest construction, changed inode, cross-transaction substitution and incomplete identity capture. The encoder can export external scan evidence and does not imply native provenance. There is no independent manifest decoder, signature, durable storage, trusted publication or freshness claim. Absolute paths and filesystem identifiers may be sensitive; no manifest is automatically published. Phase 201 CI #1514 was cancelled; phase 202 CI #1520 was queued at initial review. New-head CI, empirical memory evidence and independent TRIAS review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 204 — unified transaction evidence commitment

The transaction-bound encoder combines the verified scanner source classification, canonical resource-envelope SHA-256 digest and canonical filesystem-manifest SHA-256 digest in a fixed-order versioned transaction envelope. The unified digest uses the distinct `PALACO-BOOK1-TRANSACTION-SHA256-V1` domain followed by NUL. Both component digests must originate from the same registered evidence and transaction identity. Two regressions exercise independent digest construction, changed inode, historical substitution, incomplete identity capture and malformed reference digests. Equal-content scans deliberately produce equal commitments; this is not a unique transaction nonce, signature, freshness claim or durable replay protection. Independent detached verification and trusted reference publication remain unimplemented. Phase 202 CI #1520 was cancelled; phase 203 CI #1526 was queued at initial review. New-head CI, empirical memory evidence and independent TRIAS review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 205 — detached evidence verification

A bounded detached verifier parses the canonical resource envelope, length-framed filesystem manifest and transaction commitment without consulting private scanner custody. It checks sorted distinct paths, portable path policy, safe integer identities, kind/link markers, count and path-unit totals, native descriptor-charge consistency, and all three domain-separated SHA-256 digests against the supplied reference. Manifest input is limited to 4,600,000 UTF-16 code units and commitment input to 256. Two regressions exercise component substitution and self-consistently hashed noncanonical manifests. The verifier returns frozen integrity VERIFIED, claimedSource, custody UNVERIFIED and authorization DENY. It does not establish a trusted reference, native provenance, tree topology, inode uniqueness, freshness or signature authenticity. No production authorization path is introduced. Phase 204 CI #1532 succeeded; phase 203 CI #1526 was cancelled. New-head CI, empirical memory evidence and independent TRIAS review remain outstanding. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 206 — atomic no-overwrite evidence persistence

Opt-in persistence verifies the detached bundle before writing a mode-0600 staging file, synchronizes file data, publishes by an atomic same-filesystem hard link without replacement, and synchronizes the directory. Recovery uses a digest-derived filename, no-follow/nonblocking open, bounded descriptor reads (13,000,000 bytes), metadata continuity, strict UTF-8 round trip, canonical framing and detached verification against the supplied reference. Two regressions exercise round trip, existing-record rejection, corruption, malformed UTF-8, invalid names, symlinks and excessive size. The directory must be trusted and caller-controlled; hostile parent replacement is not covered. Filesystem support for hard links and directory fsync is required; a failure after publication may leave a published record. Crash-orphan staging cleanup, power-loss fault injection, trusted anchor publication and independent attestation remain open. No automatic publication or authorization. Phase 205 CI #1538 succeeded; new-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 207 — anchored historical evidence ledger snapshots

The canonical ledger starts at a fixed zero genesis and links ordered records by domain-separated SHA-256 over sequence, previous head and evidence digest. Verification requires an independently supplied record count and head, rejects duplicate evidence digests, and re-verifies every referenced persisted bundle. Append produces a new immutable snapshot rather than modifying the original string. Bounds are 1,000 records and 210,000 UTF-16 code units; full evidence reads are bounded per bundle but aggregate historical I/O may be substantial. Two regression tests exercise rollback, altered records, duplicate evidence, missing files, invalid anchors and input ceilings. The ledger snapshot is not itself durably persisted or protected by a concurrent-writer CAS; externally trusted checkpoint publication, fork detection, signature verification and aggregate I/O limits remain open. No autonomous authorization is granted. Phase 206 CI #1544 was in progress at initial review. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 208 — pinned Ed25519 historical checkpoint verification

A canonical domain-separated checkpoint binds ledger count, head and the SHA-256 fingerprint of an independently supplied Ed25519 SPKI public key. The verifier requires canonical lowercase hexadecimal key and signature encodings, checks the pinned fingerprint, verifies the Ed25519 signature, and then verifies the complete historical ledger and persisted bundles. Two regression tests exercise independently signed checkpoints, altered count, signer pin, signature, ledger and malformed inputs. No production private keys are created or stored; test keys are ephemeral. Trusted key provisioning, revocation, independent witness quorum, freshness and checkpoint publication remain open. Signature validity alone does not confer governance authority; custody remains UNVERIFIED and authorization DENY. Phase 206 CI #1544 and phase 207 CI #1550 succeeded. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 209 — distinct pinned witness quorum

The checkpoint quorum verifier accepts an independently supplied roster of two to eight distinct Ed25519 public keys and matching fingerprints, with one signature per member. It snapshots own data properties, rejects proxies, accessors, duplicate keys and duplicate pins, verifies all signatures against the identical count and head before reading the historical ledger, and verifies persisted evidence once. Two regressions exercise valid quorum, duplicate witnesses, conflicting checkpoints, swapped signatures, malformed rosters and historical ledger rejection. This is unanimity within a caller-supplied roster, not independently established organizational independence, roster authorization, revocation or threshold governance. Authorization remains DENY. Phase 208 CI #1556 was in progress at initial review; new-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Milestone 210 — integrated historical trust architecture

The integrated historical verifier requires the selected evidence digest to appear in the exact anchored ledger, verifies the distinct pinned Ed25519 witness quorum over the same count and head, and re-verifies all persisted bundles. Two integration regressions cover real temporary evidence storage, two signed historical records, valid membership, valid but unlisted evidence, rollback under existing signatures, duplicate signature substitution, corruption elsewhere in the history and empty history. The returned report explicitly separates verified integrity, membership and signature quorum from unverified organizational independence, custody and freshness. Authorization remains DENY. Phase 208 CI #1556 succeeded; phase 209 CI #1562 was in progress at initial review. Trusted roster publication, revocation, independently anchored freshness, cumulative I/O budgets, durable ledger CAS and independent TRIAS assessment remain outstanding. New-head CI is required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 211 — canonical witness roster

The versioned roster transport encodes two to eight distinct Ed25519 SPKI keys with verified domain-separated SHA-256 fingerprints, sorted lexicographically by fingerprint. Decoding bounds input to 1,400 characters, rejects noncanonical ordering and malformed records by exact re-encoding, and returns frozen records and array. Own data descriptors are required; accessors, proxies and missing slots are rejected. Two regressions exercise round-trip determinism and malformed input. Canonical encoding is not proof of key possession, roster authorization, organizational independence or revocation status. The existing quorum verifier is unchanged; roster commitment and signed governance binding remain future work. Phase 209 CI #1562 succeeded; milestone 210 CI #1568 was in progress at initial review. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 212 — roster-bound historical checkpoint V2

The canonical witness roster is hashed under the distinct `PALACO-BOOK1-WITNESS-ROSTER-SHA256-V1` domain followed by NUL. V2 Ed25519 checkpoint messages bind count, head, signer fingerprint and the complete roster digest. The verifier requires an independently supplied expected roster digest, signatures in canonical roster order, and full historical ledger verification. Two regressions cover independently calculated roster digest, roster substitution, mixed roster signatures, V1 downgrade, changed count and malformed inputs. The V1 verifier remains available for legacy callers; V2 is a separate API, not yet a mandatory migration of the integrated historical gate. Trusted roster publication, revocation, succession, freshness and organizational independence remain open. Authorization remains DENY. Milestone 210 CI #1568 succeeded; phase 211 CI #1574 was in progress at initial review. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 213 — pinned cumulative witness revocation registry

The canonical revocation snapshot contains up to 1,000 sorted distinct lowercase SHA-256 witness fingerprints. Exact re-encoding, bounded parsing, own data descriptors and domain-separated registry hashing are required. Extension preserves all prior entries and requires the expected prior digest. The revocation-aware V2 checkpoint verifier checks the independently supplied revocation digest and rejects every roster containing a revoked fingerprint before signature and ledger verification. Two regressions exercise valid signatures from revoked keys, stale anchors, duplicate entries, canonical ordering, malformed inputs and independent digest construction. This does not independently establish registry freshness, authorized revocation, durable publication or permanent continuity across arbitrary caller-selected anchors. The revocation digest is not itself included in V2 signature messages; legacy entry points remain available. Authorization remains DENY. Phase 212 CI #1580 succeeded; new-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 214 — dual-consent witness succession

The domain-separated Ed25519 succession message binds generation, previous and next canonical roster digests, previous and next revocation digests, signer fingerprint and outgoing/incoming role. Verification pins the previous roster and revocation anchors, requires every member of both rosters to sign in canonical order, preserves all prior revocations, and rejects previously revoked outgoing keys and revoked incoming keys. Outgoing keys may be revoked as part of the transition. Two regression tests exercise signed transitions, generation and role substitution, anchor mismatch, removal of earlier revocations and revoked incoming keys. This verifies a single transition, not monotonic generation history, trusted publication, organizational independence, emergency recovery or freshness; unanimity may prevent recovery after key loss. Authorization remains DENY. Phase 213 CI #1586 was in progress at initial review. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 215 — independently pinned temporal checkpoint attestation

The domain-separated Ed25519 time attestation binds generation, historical count and head, roster and revocation digests, issued-at and expiry Unix seconds, and a separately pinned time signer fingerprint. Validity is half-open [issuedAt, expiresAt), with a maximum duration of 1,800 seconds. The verifier rejects time signer overlap with the witness roster and time signer revocation, then verifies the existing revocation-aware historical checkpoint. Two regressions exercise exact time boundaries, generation substitution, overlapping or revoked time signers, altered revocation anchors and malformed durations. The caller must independently provision the trusted time, time key pin and current governance anchors; no network TSA or clock synchronization is implemented. No freshness beyond the supplied time, organizational independence, monotonic generation history or automatic authorization is established. Phase 213 CI #1586 and phase 214 CI #1592 succeeded. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 216 — monotonic governance advance

The governance state digest binds generation, ledger count and head, roster and revocation digests, issuance time and time signer fingerprint. The verifier pins the previous state digest, requires exactly one generation advance, strictly increasing issuance time, an exact canonical historical ledger prefix, and fresh revocation-aware checkpoint verification. Changed rosters require dual-consent succession preserving previous revocations; changes to revocations alone and time signer rotation are deliberately rejected by this entry point. Two regressions exercise pinned state advancement, replay, skipped generations, timestamp and policy substitution, and independent digest construction. This is a read-only transition verifier, not durable CAS, independently published state, fork detection or a unique transition signature over the previous state digest. The state digest does not include expiry or signature bytes. Prior anchor and clock must come from trusted independent sources. Authorization remains DENY. Phase 215 CI #1598 succeeded. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 217 — verified sibling governance comparison

The comparison gate independently verifies two monotonic advances from the same pinned prior governance state, using the same supplied trusted time and time key. It compares their state digests, sorts both digests canonically, and computes a domain-separated comparison commitment binding the prior digest, generation and both sibling digests. Distinct states yield SPLIT_VIEW / QUARANTINE_REQUIRED; identical states yield MATCH / NO_CONFLICT_OBSERVED. Neither result grants authorization. A regression covers symmetry, independent digest construction, identical states and invalid sibling rejection. Different issuance timestamps alone constitute distinct state digests under this conservative policy. The comparison does not persist quarantine, establish independent observer custody, detect unseen forks, or compare expired historical attestations. No automatic winner is selected. Phase 216 CI #1604 was in progress at initial review. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 218 — durable governance anchor CAS

The local governance head stores a canonical 64-character digest plus newline. Initialization uses no-overwrite publication; advances require an exclusive cooperating-writer lock, exact prior anchor comparison, full monotonic advance verification, a second anchor comparison, staged file fsync, atomic rename and directory fsync. Readers use bounded no-follow nonblocking descriptor reads. Two regressions exercise initialization, stale writers, occupied locks, failed verification, malformed heads and symbolic links. Only the digest anchor is persisted; full state and transition evidence must remain available independently. This is a trusted local directory protocol, not protection against noncooperating writers, hostile directory replacement or distributed filesystems. Crash-left locks are intentionally not removed automatically; failures after rename may leave the new anchor published. Independent crash recovery, power-loss fault injection and quarantine integration remain outstanding. Phase 217 CI #1610 succeeded; new-head CI remains required. Authorization DENY. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 219 — read-only recovery attestation

Recovery observation classifies the stored governance head against supplied previous and next digests, checks the lock entry is a regular empty single-link file if present, and rereads the head. A domain-separated Ed25519 attestation binds both expected anchors, observed head, lock presence, independently supplied challenge and pinned recovery signer fingerprint. Two regressions exercise challenge and pin substitution, changed lock presence, changed head, unexpected head classification, malformed locks and symbolic links. This is a read-only observation, not an atomic filesystem snapshot or proof of writer death. Independent challenge issuance and consumption, recovery signer authorization, role separation, revocation and trusted anchor provenance remain external requirements. No lock removal or recovery mutation is authorized; recovery execution BLOCKED and authorization DENY. Phase 218 CI #1616 was in progress at initial review. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Milestone 220 — integrated sovereign governance review

The read-only consolidated review verifies two sibling monotonic advances from a pinned prior state, binds the recovery candidate to one of the verified state digests, rejects recovery signer overlap with prior and candidate witness rosters or time signer and checks supplied revocations. It verifies the recovery attestation against the observed local CAS head and lock presence. A split view or unexpected observed head yields QUARANTINE_REQUIRED; otherwise REVIEW_REQUIRED. The integration regression exercises signed sibling comparison, recovery signer separation, candidate substitution, challenge mismatch and unexpected head, and confirms no mutation by review. This does not execute CAS, persist quarantine, prove writer death, establish organizational independence, consume challenges or authorize recovery. External trusted pins, clock and challenge provisioning remain required; observation is not an atomic filesystem snapshot. Phase 219 CI #1622 succeeded; phase 218 CI #1616 was cancelled before the cumulative success. New-head CI and independent TRIAS assessment remain required. Authorization DENY, recovery execution BLOCKED. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 221 — canonical detached governance review envelope

The bounded ASCII review envelope binds generation, previous state digest, canonical sibling digests, independently recomputed comparison digest, selected candidate, observed head and lock presence. Exact re-encoding rejects noncanonical transport. The decoder derives comparison and recovery dispositions rather than trusting supplied verdicts, returns frozen null-prototype records, and explicitly marks source evidence and custody UNVERIFIED. Two regressions exercise canonical round trips, forged status fields, mismatched comparison digests, absent candidates, malformed framing, accessors and proxies. This format does not establish signatures, original observation custody, freshness, durable publication or authorization. A structurally consistent counterfeit remains possible; external commitment and source re-verification are future requirements. Milestone 220 CI #1628 was in progress at initial review. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 222 — cryptographic review commitment and source reproduction

The canonical review envelope is hashed under the separate PALACO-BOOK1-GOVERNANCE-REVIEW-SHA256-V1 domain followed by NUL. Detached verification requires an exact lowercase digest supplied independently and explicitly leaves source evidence and custody unverified. Source reproduction reruns the sovereign governance review including signed sibling advances and recovery observation, and requires exact canonical envelope equality. Two regressions exercise independent digest construction, changed lock/head/selection, malformed input, a self-committed counterfeit, and a changed local lock. Reproduction rechecks a current observation rather than proving historical custody or atomicity; source input anchors, time, challenge and signer authorization remain externally provisioned. Neither API persists quarantine or grants authority. Phase 221 CI #1634 succeeded; milestone 220 CI #1628 was cancelled before cumulative success. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.

### Phase 223 — durable governance quarantine publication

Quarantine publication requires full source reproduction and a QUARANTINE_REQUIRED disposition. Canonical review bytes are written to an exclusive staged file, synchronized, published by a no-overwrite hard link under the review digest and followed by directory synchronization. Bounded no-follow nonblocking reads verify framing, digest and quarantine disposition, but do not claim historical source custody. Two regressions exercise genuine conflict publication, matching-state rejection, counterfeit rejection, duplicate publication, tampering, malformed paths, oversized files and symbolic links. The directory must be trusted; noncooperating writers and privileged deletion are not prevented. Publication is not atomic with the live governance observation. Failures after link publication may leave a published record. Durable incident history, externally anchored completeness, crash recovery and power-loss tests remain outstanding. Phase 222 CI #1640 was in progress at initial review. New-head CI remains required. DRAFT / GO-13 HOLD / DENY; no merge or deployment.
