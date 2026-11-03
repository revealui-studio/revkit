# `rfx` Codex launcher

The maintained Linux launcher enters the dedicated Codex principal using an
explicit completed checkout admission. From the original owner checkout:

```text
rfx --review-admission <current-admission-sha256>
```

The digest selects the root-custodied admission for that exact owner path.
Entry accepts no trailing model, prompt, resume, worktree or vendor arguments.
It requires the current installed source, unchanged principal, completed
checkout provenance and the matching native instruction policy and Git hooks.
The private checkout retains its own mutable files, index, refs and history.

## Source generation renewal

Installing a new runtime source invalidates an admission bound to the previous
generation. `checkout-review-provision` owns the reviewed transition through its
closed schema 3 `renewal-plan` and `renewal-admit` requests. It preserves the
existing private target and `.git` directory identities and the exact owner
snapshot, bundle, repository, ref, commit, role and UID. It never exports the
owner checkout, delivers inputs, creates another checkout or resets private work.

The plan has exactly six fields:

```json
{
  "schema": 3,
  "mode": "renewal-plan",
  "priorAdmissionSha256": "<prior-admission-sha256>",
  "engineSourceSha256": "<installed-current-source-sha256>",
  "activeSourceSha256": "<installed-current-source-sha256>",
  "sourceTransitionReceipts": ["<complete-forward-source-receipt-sha256>"]
}
```

Root derives inherited checkout metadata from the exact prior admission. The
ordered lineage contains at most 16 complete forward source-only receipts and
ends at the installed current generation. Engine and active source must match.
The plan returns a complete `renewal-admit` request with prior binding,
completion, visible projection, instruction policy, policy revision, current
runtime policy, target identity, prior transaction history and `hookUpdate` pins.
The returned request and digest require independent review before admission.

The Git parser classifies an exact old managed hook setting or proves an
explicit `unconfigured` state with no local or effective setting. The reviewed
`hookUpdate` binds full before/after config hashes and file metadata; it permits
only the managed setting transition. Foreign, ambiguous and nonlocal settings
return a bounded blocked state without exposing their values. Missing prior
instruction policy also returns `renewal-blocked`; no policy is inferred from a
launcher or owner export.

Use the existing reviewed bootstrap transport for both requests:

```text
bash bootstrap.sh --agent-runtime-reviewed-command \
  <source-root> <source-manifest-path> <source-manifest-sha256> \
  <candidate-broker-sha256> <bootstrap-sha256> \
  <installed-broker-sha256> <installed-policy-sha256> <result-path> \
  checkout-review-provision <absolute-request-path> <request-sha256>
```

This renders a command for review; it does not execute it. Its fixed isolated
Python wrapper captures validated caller metadata after sudo and clears the
remaining environment. Verified broker execution retains that numeric caller
field for the runtime's exact operator check. Root service operations without
caller metadata keep it absent. No caller-supplied identity override is accepted.
Source intake and source installation have their own review and activation gates. The
receipt chain must end at the actual installed generation containing the renewal
owner. No source digest or admission is supplied implicitly by this document.

Both renewal modes hold the existing provision lock while validating root
receipts and observing only bounded directory identity metadata through the
existing dropped-UID checkout child. Admission archives old completion, visible
projection, instruction snapshot and any prior renewal completion as
content-addressed data under the existing review request owner. It publishes one
fixed per-checkout pending transaction, exchanges the root completion and the
same visible receipt by compare-and-swap, and publishes the new instruction
binding and hooks using the prior policy source revision. The final renewal
completion is published last. Other worker and artifact grants retain their
original bindings and require their own admission lifecycle.

The existing instruction-policy provisioning owner also supports schema 2
`plan` and `admit` requests for initial delivery to a current original admission.
These add explicit `beforeSourceSha256`, `targetIdentity` and `hookUpdate` fields
to the existing policy sources request. Initial delivery and renewal share the
same fixed tagged `renewal.json` transaction and Git-setting primitive. External
schema 1 requests now report `instruction-policy-plan-required` without writing;
historical snapshots remain readable. A
renewal may explicitly review first hook delivery when the old policy exists
and actual Git proves an unconfigured state; it retains that policy revision.

The dropped-UID owner retains the target and `.git` descriptors throughout
inspection and publication. Git parses all local records before and after the
proposed edit; every unrelated record and raw byte is preserved. Root durably
records a complete request-bound private stage inode before the child acquires
Git's conventional `config.lock` by no-replace rename and exchanges the config.
Private config contents remain private. A nonblocking exclusive lock on the
retained `.git` directory fences an original live helper across root-parent
interruption; replay holds until that helper and its retained parser descriptors
are retired. The conventional lock coordinates
cooperative Git writers; it is not a hostile same-UID filesystem boundary.
Foreign locks and stages are preserved and refuse the transition.

An interrupted transaction remains denied. Exact replay verifies pinned
before/after bytes and the recorded stage inode at its stage, lock or final
config location, then finishes remaining writes. Durable completion is last.
Completed entry and completed replay validate the effective owned hook setting
and original target identity while allowing unrelated later private config
changes. Other worker and artifact grants retain their original bindings.
Completed renewal must pass native entry and instruction-context validation
before its digest can be reported as a verified terminal launch command.

## Installation and historical instructions

Bootstrap owns installed launcher artifacts and operator command links. The
existing source, native and owner activation gates remain required. The launcher
provides no direct vendor fallback or environment override for admission.

Earlier versions of this document described unrestricted vendor argument
passthrough, resume/open launch commands, environment guard skips and a manual
launcher symlink. Those instructions were obsolete under the maintained
principal boundary and are removed here. Their original bytes remain in Git
history. The interactive shell wrapper in `shell/shellrc.d/56-rfx.sh` still
contains older discovery/completion and manual-install guidance; its durable
replacement belongs to the bootstrap-owned command-link migration, not to a
session-local shell override.
