#!/usr/bin/env node
"use strict";
/**
 * guard-runner.js - run one enforced Grok PreToolUse hook script with a
 * deadline, and turn every failure into a deny.
 *
 * Grok lets a call through when a hook crashes, times out or prints nothing
 * it can read. Installed root-owned at /usr/local/lib/revkit/hooks/ and named
 * by /etc/grok/requirements.toml:
 *
 *   /usr/bin/env -i PATH=/usr/bin:/bin /usr/local/lib/revkit/bin/node \
 *     /usr/local/lib/revkit/hooks/guard-runner.js /usr/local/lib/revkit/hooks/<script>
 *
 * - Only nonukes.js or dirty-checkout-guard.js in this runner's own directory.
 * - The script gets the hook's stdin and a hard deadline of 8 s (Grok's own
 *   hook timeout is 10 s). Past the deadline the script is killed.
 * - Exit 0 or 2 from the script passes through with its stdout (a deny reply
 *   on exit 0 still denies). Any other exit, a signal, a timeout, a spawn error
 *   or an error in this runner exits 2 with a deny reply.
 */
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const DEADLINE_MS = 8000;
const ALLOWED = new Set(["nonukes.js", "dirty-checkout-guard.js"]);

function deny(reason) {
  try {
    process.stdout.write(JSON.stringify({ decision: "deny", reason: `guard-runner: ${reason}` }) + "\n");
  } catch {
    /* exit 2 denies even without a reply */
  }
  process.exit(2);
}

process.on("uncaughtException", (e) => deny(`runner error: ${(e && e.message) || e}`));

function main() {
  const script = process.argv[2] || "";
  const here = path.dirname(fs.realpathSync(__filename));
  const name = path.basename(script);
  if (!path.isAbsolute(script) || path.dirname(script) !== here || !ALLOWED.has(name)) {
    deny(`refusing to run ${JSON.stringify(script)}`);
  }
  let input = Buffer.alloc(0);
  try {
    input = fs.readFileSync(0);
  } catch {
    input = Buffer.alloc(0);
  }
  const r = spawnSync(process.execPath, [script], {
    input,
    timeout: DEADLINE_MS,
    killSignal: "SIGKILL",
    maxBuffer: 1024 * 1024,
    env: process.env,
  });
  if (r.error) {
    if (r.error.code === "ETIMEDOUT") deny(`${name} gave no answer within ${DEADLINE_MS} ms`);
    deny(`${name} could not run: ${r.error.message}`);
  }
  if (r.signal) deny(`${name} was killed by ${r.signal}`);
  if (r.status === 0 || r.status === 2) {
    if (r.stdout && r.stdout.length) process.stdout.write(r.stdout);
    process.exit(r.status);
  }
  deny(`${name} exited ${r.status}`);
}

try {
  main();
} catch (e) {
  deny(`runner error: ${(e && e.message) || e}`);
}
