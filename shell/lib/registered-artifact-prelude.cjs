'use strict';

// Trusted --require preload. It never requires/calls the workload itself, so
// Node subsequently loads its real main normally (including require.main).
// READY/ACK are control data only: the root original owner must independently
// verify the actual gated Node PIDFD, executable, namespaces, UID map and scope.
(() => {
  const fs = require('node:fs');
  const path = require('node:path');
  const NODE_SHA = '7fde7b8afa198da66257f42ee2001d874c7355631e6d1579a5fb5ef1f246df4c';
  const hex = (v) => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
  const need = (ok) => { if (!ok) throw new Error('denied'); };
  const ordered = (v) => Array.isArray(v) ? v.map(ordered) :
    v !== null && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, ordered(v[k])])) : v;
  const canonical = (v, pretty = false) => JSON.stringify(ordered(v), null, pretty ? 2 : undefined) + '\n';
  const keys = (v, expected) => v !== null && !Array.isArray(v) && typeof v === 'object' &&
    Object.keys(v).sort().join('\0') === [...expected].sort().join('\0');
  const root = path.dirname(__dirname);
  let configFd;
  try {
    const configPath = path.join(root, 'run', 'launch.json');
    configFd = fs.openSync(configPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    const before = fs.fstatSync(configFd);
    need(before.isFile() && before.nlink === 1 && before.size > 0 && before.size <= 65536);
    const raw = Buffer.alloc(before.size + 1);
    const count = fs.readSync(configFd, raw, 0, raw.length, 0);
    const after = fs.fstatSync(configFd);
    need(count === before.size && before.dev === after.dev && before.ino === after.ino &&
      before.size === after.size && before.mtimeMs === after.mtimeMs && before.ctimeMs === after.ctimeMs);
    fs.closeSync(configFd); configFd = undefined;
    const text = raw.subarray(0, count).toString('utf8');
    need(Buffer.from(text, 'utf8').equals(raw.subarray(0, count)));
    const cfg = JSON.parse(text);
    need(keys(cfg, ['schema', 'kind', 'executionId', 'bindingSha256', 'launchSpecSha256',
      'profileSha256', 'nodeSha256', 'entrypoint', 'argv', 'cwd']));
    need(text === canonical(cfg, true)); // Reject duplicate keys/noncanonical data.
    need(cfg.schema === 1 && cfg.kind === 'registered-readonly-node-launch' &&
      ['executionId', 'bindingSha256', 'launchSpecSha256', 'profileSha256'].every(k => hex(cfg[k])) &&
      cfg.nodeSha256 === NODE_SHA && cfg.cwd === '.');
    need(typeof cfg.entrypoint === 'string' && cfg.entrypoint.length <= 1024 &&
      cfg.entrypoint.split('/').every(p => /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(p) && p !== '.' && p !== '..') &&
      /\.(js|cjs|mjs)$/.test(cfg.entrypoint));
    need(Array.isArray(cfg.argv) && cfg.argv.length <= 64 && cfg.argv.every(v => typeof v === 'string' &&
      /^[A-Za-z0-9_./:=@,+-]{1,256}$/.test(v) && !v.includes('://') && !v.split('/').includes('..')));
    const node = path.join(root, 'runtime', 'node');
    const preload = path.join(root, 'runtime', 'prelude.cjs');
    const artifact = path.join(root, 'artifact');
    const target = path.join(artifact, cfg.entrypoint);
    need(process.execPath === node && process.cwd() === artifact &&
      JSON.stringify(process.execArgv) === JSON.stringify(['--single-threaded', '--v8-pool-size=1', '--require', preload]) &&
      JSON.stringify(process.argv) === JSON.stringify([node, target, ...cfg.argv]));
    need(Object.keys(process.env).sort().join('\0') === ['NODE_ENV', 'PWD', 'TZ'].join('\0') &&
      process.env.NODE_ENV === 'test' && process.env.TZ === 'UTC' && process.env.PWD === artifact);
    const frame = (kind) => ({ schema: 1, kind, executionId: cfg.executionId,
      bindingSha256: cfg.bindingSha256, launchSpecSha256: cfg.launchSpecSha256,
      profileSha256: cfg.profileSha256, nodePid: process.pid, nodeUid: process.getuid(), nodeGid: process.getgid() });
    const send = (prefix, value) => {
      const data = Buffer.from(prefix + canonical(value));
      need(data.length <= 2048 && fs.writeSync(1, data) === data.length);
    };
    send('REVEALFLEET_ARTIFACT_READY ', frame('registered-artifact-ready'));
    const one = Buffer.alloc(1); const received = [];
    while (true) {
      let n;
      try { n = fs.readSync(0, one, 0, 1, null); }
      catch (error) { if (error.code === 'EINTR') continue; throw error; }
      need(n === 1 && received.length < 1024);
      received.push(one[0]);
      if (one[0] === 10) break;
    }
    need(fs.readSync(0, one, 0, 1, null) === 0); // Root sends one frame then closes gate.
    const gateRaw = Buffer.from(received).toString('utf8');
    const gate = JSON.parse(gateRaw);
    need(keys(gate, ['schema', 'kind', 'executionId', 'bindingSha256', 'launchSpecSha256', 'profileSha256']) &&
      gateRaw === canonical(gate) && gate.schema === 1 && gate.kind === 'registered-artifact-gate' &&
      ['executionId', 'bindingSha256', 'launchSpecSha256', 'profileSha256'].every(k => gate[k] === cfg[k]));
    fs.closeSync(0);
    send('REVEALFLEET_ARTIFACT_ACK ', frame('registered-artifact-ack'));
    // Return to Node's loader. The target is still its ordinary main module.
  } catch {
    if (configFd !== undefined) { try { fs.closeSync(configFd); } catch {} }
    try { fs.closeSync(0); } catch {}
    try { fs.writeSync(2, 'registered-artifact-preload-denied\n'); } catch {}
    process.exit(73);
  }
})();
