# Native runtime owner steps

Root steps for the native agent runtime. Each one is run by the owner, by hand,
after review. Agents and launchers never run these steps and never hold sudo.

Values in angle brackets are placeholders. Real values never go in this repo.

## 1. Planning repository identity

The public runtime source does not name the planning repository. The identity
lives in a root-owned file, and the runtime policy records its sha256:

- File: `/etc/revealfleet/agents/planning-repository.json`, `root:root`, mode
  `0644`, one hard link, regular file, at most 4096 bytes.
- Shape: see `templates/agents/planning-repository.example.json`
  (`schema` 1, `repository` as `Owner/name`, `checkout` as a lowercase slug).
- Binding: policy key `planningBinding` (`path`, `sha256`) in
  `/etc/revealfleet/agents/runtime.json`.

Every policy load that carries the binding, and every planning lookup, reads
the file through the same root-custody check as the policy and compares its
sha256 with the binding. A missing binding, a missing or non-root file, a
digest drift, or a bad shape is denied with `revealfleet_agent_runtime_denied`.
There is no environment, HOME, or user configuration fallback. Until the
binding is in place, review flows that need the repository list are denied.

Create the file (owner shell, values from the private record):

```bash
sudo install -d -o root -g root -m 0755 /etc/revealfleet/agents
sudo tee /etc/revealfleet/agents/planning-repository.json >/dev/null <<"JSON"
{
  "checkout": "<planning-checkout>",
  "repository": "<Owner>/<planning-repository>",
  "schema": 1
}
JSON
sudo chown root:root /etc/revealfleet/agents/planning-repository.json
sudo chmod 0644 /etc/revealfleet/agents/planning-repository.json
stat -c "%U:%G %a %h %F" /etc/revealfleet/agents/planning-repository.json
# expect: root:root 644 1 regular file
sha256sum /etc/revealfleet/agents/planning-repository.json
# record this as <identity-sha256>
```

## 2. Reviewed source transition with the binding

Moving the active source off the current reviewed snapshot is a reviewed
source transition. Use the digest-pinned intake (`--agent-runtime-reviewed`),
never a checkout entry point:

1. Review the branch. Record the source manifest (the `files` map from the
   packet) and its digest. The manifest digest is the new `sourceSha256`;
   record the sha256 of `shell/lib/agent-runtime.py` as `<broker-sha256>`.
2. Stage the reviewed bootstrap bytes root-owned and check them:

   ```bash
   sudo install -o root -g root -m 0644 <checkout>/bootstrap.sh /root/revkit-reviewed-bootstrap.sh
   sudo sha256sum /root/revkit-reviewed-bootstrap.sh   # must equal the reviewed bootstrap.sh sha256
   ```

   This compare is mandatory. Stop on any mismatch and do not run the staged
   file.

3. Plan the binding from the reviewed source:

   ```bash
   sudo /usr/bin/bash /root/revkit-reviewed-bootstrap.sh --agent-runtime-reviewed \
     <checkout> <manifest.json> <sourceSha256> <broker-sha256> \
     prepare-plan source-planning <identity-sha256> | sudo tee /root/revkit-planning-plan.json
   sudo sha256sum /root/revkit-planning-plan.json      # <plan-sha256>
   ```

   The plan adds only `planningBinding`. Adding it is allowed only on a forward
   transition, and removing it only by the exact rollback receipt. Rotating it
   to another digest is denied.

4. Review the plan, then apply it with the same intake:
   `... --agent-runtime-reviewed <checkout> <manifest.json> <sourceSha256> <broker-sha256> prepare /root/revkit-planning-plan.json <plan-sha256>`.
5. Confirm: `python3 -c` reading `runtime.json` shows `planningBinding.sha256`
   equal to `<identity-sha256>`.

Rollback: `prepare-plan source-rollback <receipt-sha256>` through the same
intake restores the prior policy, including the absence of the binding.

## 3. Root audit-storm sweeper timer

Launchers no longer clear audit storms. Install the root timer once:

```bash
sudo install -o root -g root -m 0644 <checkout>/shell/config/systemd/revealfleet-audit-storm-sweep@.service /etc/systemd/system/
sudo install -o root -g root -m 0644 <checkout>/shell/config/systemd/revealfleet-audit-storm-sweep@.timer /etc/systemd/system/
sha256sum /etc/systemd/system/revealfleet-audit-storm-sweep@.*   # compare with the reviewed packet
stat -c "%U:%G %a" /usr/local/lib/revkit/kill-audit-storms.sh  # expect root:root 755
sudo systemctl daemon-reload
sudo systemctl enable --now revealfleet-audit-storm-sweep@<operator>.timer
systemctl list-timers "revealfleet-audit-storm-sweep@*"
```

The unit runs only `/usr/local/lib/revkit/kill-audit-storms.sh` (root-owned),
with `AUDIT_STORM_MIN_AGE_SEC=600`, `HOME=/home/<operator>` (the instance name) and idle I/O
priority. WSL needs systemd
enabled in `/etc/wsl.conf` (`[boot] systemd=true`). Remove with
`sudo systemctl disable --now revealfleet-audit-storm-sweep@<operator>.timer`.

## 4. Bootstrap checkout entry points under root

`bootstrap.sh` entry points that execute `shell/lib/agent-runtime.py` from
the checkout (`--agent-runtime-prepare-plan`, `--agent-runtime-prepare`,
`--agent-runtime-plan`, `--agent-artifact-plan`, `--agent-runtime-policy`,
`--agent-checkout-policy`) refuse to run as root unless every path component
of `bootstrap.sh` and the broker is `root:root`, not group or other writable,
and not a symlink. Operator runs (the operator-side `prepare-plan`) are
unaffected.

That root source check runs inside the file it protects, so it cannot detect
a tampered `bootstrap.sh`. The owner digest compare below (and in section 2)
is the control and is mandatory: never skip it, and stop on any mismatch.

Preferred: use the digest-pinned `--agent-runtime-reviewed` intake from
section 2, which checks the owner-supplied manifest and broker sha256 before
any source runs. If a checkout entry point is needed as root, stage a
root-owned copy first and compare digests:

```bash
sudo install -d -o root -g root -m 0755 /root/revkit-staged
git -C <checkout> archive <reviewed-commit> | sudo tar -x -C /root/revkit-staged --no-same-owner
sudo chown -R root:root /root/revkit-staged && sudo chmod -R go-w /root/revkit-staged
sudo sha256sum /root/revkit-staged/bootstrap.sh /root/revkit-staged/shell/lib/agent-runtime.py
# both must equal the reviewed packet values before continuing
sudo /usr/bin/bash /root/revkit-staged/bootstrap.sh --agent-runtime-plan
```

## 5. Grok 1.0.92 re-provision

The active policy pins Grok 1.0.44 in root custody. No auto-update path
exists for Grok (the updates owner covers Codex only) and none is added.
Moving to 1.0.92 is an owner re-provision with a hash and size check.

Official artifact: `https://x.ai/cli/grok-1.0.92-linux-x86_64`
- sha256 `add4d201dbf2c0bd6077a36feb55a76939de30bae48dbb06f16b2307d38ceacb`
- size `208487936` bytes

1. Stage the candidate as the operator. The candidate root is a directory
   named like the executable, holding the executable:

   ```bash
   d=<staging>/grok-1.0.92-linux-x86_64
   mkdir -p "$d" && curl -fsSL -o "$d/grok-1.0.92-linux-x86_64" https://x.ai/cli/grok-1.0.92-linux-x86_64
   echo "add4d201dbf2c0bd6077a36feb55a76939de30bae48dbb06f16b2307d38ceacb  $d/grok-1.0.92-linux-x86_64" | sha256sum -c -
   test "$(stat -c %s "$d/grok-1.0.92-linux-x86_64")" = 208487936
   chmod 0755 "$d/grok-1.0.92-linux-x86_64"
   ```

2. Plan as the operator (not root) with the current Claude and Codex
   custody roots, the new Grok root, and the current revvault and node:
   `bash <checkout>/bootstrap.sh --agent-runtime-prepare-plan "$(id -u)" <claude-root> <codex-root> "$d" <revvault> <node> > <request.json>`.
   Review that only the Grok profile changed and that its executable sha256
   is the value above.
3. Apply as root through the reviewed intake (section 2) with
   `prepare <request.json> <request-sha256>`.
4. Keep the 1.0.44 custody directory for rollback. Confirm with
   `python3 -I /usr/local/lib/revkit/agent-runtime.py plan` and an `rfg`
   launch that reports 1.0.92.

Open for review before running: confirm that a full preparation against
the current schema 4 policy keeps the reviewed tool pins and the planning
binding, or run this re-provision before section 2 so the binding is
added last.

## 6. Root-provisioned CI job (not yet built)

The launcher suites assert only the denial path. Below-guard launcher
behavior needs a throwaway root environment that provisions a test policy
through the real provision step and runs the suites through the real guard:

1. Disposable container or VM with root, python3, git and bash. No host
   mounts, no credentials.
2. Create the operator and agent accounts, stage the reviewed source
   root-owned, and run the real `--agent-runtime-reviewed` provision with
   stub vendor candidates whose sha256 the job records.
3. Install the launchers to `/usr/local/bin` through bootstrap, then run
   the launcher suites against the installed paths as the operator.
4. Destroy the environment. No test mode, flag, environment bypass, extra
   accepted path or second launcher.
