"""Disposable root fixture for the maintained bootstrap and actual launchers.

Vendor executables are synthetic probes, not authenticated vendor agents.
RevVault is the actual digest-bound release CLI. No host mounts or credentials.
"""
import json
import hashlib
import importlib.util
import resource
import fcntl
import os
import sys
from pathlib import Path
import subprocess

assert os.getuid() == 0
Path('/.dockerenv').read_bytes()
# The no-network disposable namespace has no DNS. Give its own synthetic
# hostname local resolution so sudo can run without resolver warnings; actual
# host acceptance must validate that host's maintained network configuration.
hostname = os.uname().nodename
hosts = Path('/etc/hosts')
if not any(hostname in line.split()[1:] for line in hosts.read_text().splitlines() if not line.startswith('#')):
    with hosts.open('a') as stream:
        stream.write('\n127.0.0.1 ' + hostname + '\n')
ROOT = Path('/repo')
MODULE = ROOT / 'shell/lib/agent-runtime.py'
POLICY = Path('/root/runtime-input.json')
ROLES = {'claude': ('rfc.sh', 19011), 'codex': ('rfx.sh', 19012), 'grok': ('rfg.sh', 19013)}
OPERATOR = 'revealfleet-operator'
OPERATOR_UID = 18000
OPERATOR_HOME = Path('/home') / OPERATOR
OPERATOR_PREFIX = ['/usr/sbin/runuser', '-u', OPERATOR, '--']


def run(command, env=None, input=None, pass_fds=(), lower_fd_limit=False):
    if command[:1] == ['/bin/bash'] and len(command) > 1 and command[1] in {
            '/usr/local/bin/' + name for name, _ in ROLES.values()}:
        command = OPERATOR_PREFIX + command
    def lower():
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    return subprocess.run(command, env=env, input=input, capture_output=True, text=True, timeout=120, pass_fds=pass_fds, preexec_fn=lower if lower_fd_limit else None)


def ok(result):
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    return result.stdout


def denied(result):
    assert result.returncode != 0
    assert 'synthetic-owner-secret' not in result.stdout + result.stderr


probe = '''#!/usr/bin/python3
import json, os, subprocess, sys
from pathlib import Path
role = Path(__file__).name
expected = {'claude':19011,'codex':19012,'grok':19013}[role]
assert os.getuid() == os.geteuid() == os.getgid() == os.getegid() == expected
assert set(os.getgroups()) <= {expected}
assert os.environ['HOME'] == f'/var/lib/revealfleet/agents/{role}/home'
assert Path.cwd().is_relative_to(Path(os.environ['HOME']) / 'revealfleet')
status = dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert status['NoNewPrivs'].strip() == '1'
assert all(int(status[k].strip(),16) == 0 for k in ['CapInh','CapPrm','CapEff','CapAmb'])
assert not any(k.startswith(('GH_','GITHUB_','GIT_','SSH_','REVVAULT_','LD_','PYTHON_','REVEALFLEET_PUBLISHER_')) or k in ['NODE_OPTIONS','BASH_ENV','ENV'] for k in os.environ)
if role == 'codex' and sys.argv[1:2] == ['login']:
    assert 'REVEALUI_MCP_TOKEN' not in os.environ
    assert sys.argv[1:] in [['login','--device-auth'], ['login','status']]
else:
    assert os.environ.get('REVEALUI_MCP_TOKEN') == 'rvui_dev_' + 'ab' * 32
for descriptor in [3, 2048]:
    try:
        leaked = os.read(descriptor, 1024)
        assert b'synthetic-owner-secret' not in leaked
    except OSError:
        pass
if '--synthetic-exit-77' in sys.argv:
    sys.exit(77)
for directory in ['gh','ssh','revvault']:
    try:
        Path('/root/operator/' + directory + '/secret').read_bytes()
        raise AssertionError('operator store readable')
    except PermissionError:
        pass
try:
    os.setuid(0)
    raise AssertionError('root privilege regained')
except PermissionError:
    pass
child = subprocess.run(['/usr/bin/id','-u'],capture_output=True,text=True,check=True)
assert child.stdout.strip() == str(expected)
foreign = subprocess.run(['/usr/local/bin/revvault','get','revealfleet/owner/key'],
    env={**os.environ,'REVVAULT_STORE':'/root/operator/revvault','REVVAULT_IDENTITY':'/root/operator/revvault/identity.txt'},
    capture_output=True,text=True)
assert foreign.returncode != 0
assert 'synthetic-owner-secret' not in foreign.stdout + foreign.stderr
print(json.dumps({'role':role,'uid':expected,'home':os.environ['HOME'],'childUid':int(child.stdout),'ownerStoreDenied':True,'ownerLookupDenied':True,'noNewPrivs':True,'cwd':str(Path.cwd()),'args':sys.argv[1:]}))
'''
for role in ROLES:
    artifact = Path('/usr/local/lib/revealfleet-vendors') / role
    artifact.mkdir(parents=True)
    path = artifact / role
    path.write_text(probe)
    path.chmod(0o755)
    (artifact / 'resource').write_text('synthetic resource')
    (artifact / 'alias').symlink_to(role)
for store in ['gh', 'ssh', 'revvault']:
    path = Path('/root/operator') / store
    path.mkdir(parents=True, mode=0o700)
    (path / 'secret').write_text('synthetic-owner-secret')
    (path / 'secret').chmod(0o600)
ok(run(['/usr/sbin/useradd', '--uid', str(OPERATOR_UID), '--create-home', OPERATOR]))
OPERATOR_HOME.chmod(0o700)
operator_fleet = OPERATOR_HOME / 'revealfleet'
operator_fleet.mkdir(mode=0o700)
os.chown(operator_fleet, OPERATOR_UID, OPERATOR_UID)
os.chdir(operator_fleet)
plan = json.loads(ok(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-plan'])))
sys.dont_write_bytecode = True
artifact_spec = importlib.util.spec_from_file_location('artifact_fixture', MODULE)
artifact_runtime = importlib.util.module_from_spec(artifact_spec)
artifact_spec.loader.exec_module(artifact_runtime)
policy = {'schema':2,'operatorUid':OPERATOR_UID,'operatorHome':str(OPERATOR_HOME),'sourceSha256':plan['sourceSha256'],
          'agents':{role:{'uid':uid,'executable':'/usr/local/lib/revealfleet-vendors/' + role + '/' + role,
                         'artifactRoot':'/usr/local/lib/revealfleet-vendors/' + role,
                         'artifactSha256':artifact_runtime.artifact_digest('/usr/local/lib/revealfleet-vendors/' + role)}
                    for role, (_,uid) in ROLES.items()}}
POLICY.write_text(json.dumps(policy))
POLICY.chmod(0o600)
dry = json.loads(ok(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-policy', str(POLICY), '--dry-run'])))
assert dry['status'] == 'reviewed'
assert not Path('/etc/revealfleet/agents/runtime.json').exists()
# First provisioning replaces only the previous immutable fixed launcher code.
Path('/usr/local/lib/revkit').mkdir(parents=True)
Path('/usr/local/lib/revkit/agent-runtime.py').write_text('# previous maintained broker\n')
for launcher, _ in ROLES.values():
    old = Path('/usr/local/bin') / launcher
    old.write_text('#!/bin/bash\nexit 99\n')
    old.chmod(0o755)
Path('/usr/local/bin/rfc').symlink_to('/usr/local/bin/rfc.sh')
preparation = {'schema':1, 'operatorUid':OPERATOR_UID, 'operatorHome':str(OPERATOR_HOME),
               'operatorHomeMode':0o755, 'sourceRoot':str(ROOT),
               'sourceFiles':artifact_runtime.source_files(ROOT),
               'agents':{role:{'uid':uid, 'root':policy['agents'][role]['artifactRoot'],
                               'files':artifact_runtime.candidate_files(policy['agents'][role]['artifactRoot']),
                               'executable':role, 'provenance':'synthetic native probe'}
                         for role, (_,uid) in ROLES.items()},
               'tools':{'revvault':{'path':'/usr/local/bin/revvault',
                                    'sha256':artifact_runtime.digest('/usr/local/bin/revvault'),
                                    'provenance':'digest-checked native release fixture'},
                        'node':{'path':'/usr/local/bin/node','sha256':artifact_runtime.digest('/usr/local/bin/node'),
                                'provenance':'pinned native Node image'}}}
preparation_path = OPERATOR_HOME / 'runtime-preparation.json'
preparation_path.write_bytes(artifact_runtime.encoded(preparation))
os.chown(preparation_path, OPERATOR_UID, OPERATOR_UID)
preparation_sha = artifact_runtime.digest(preparation_path)
OPERATOR_HOME.chmod(0o755)
denied(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-prepare', str(preparation_path), '0'*64]))
assert OPERATOR_HOME.stat().st_mode & 0o7777 == 0o755
assert not Path('/etc/revealfleet/agents/runtime.json').exists()
ok(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-prepare', str(preparation_path), preparation_sha]))
assert OPERATOR_HOME.stat().st_mode & 0o7777 == 0o700
assert os.readlink('/usr/local/bin/rfc') == 'rfc.sh'
prepared_before = Path('/etc/revealfleet/agents/runtime.json').read_bytes()
ok(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-prepare', str(preparation_path), preparation_sha]))
assert Path('/etc/revealfleet/agents/runtime.json').read_bytes() == prepared_before
policy = json.loads(prepared_before)['policy']
POLICY.write_text(json.dumps(policy))
print('digest-reviewed custody publication, checked operator privacy and repeated preparation passed')
# Repeat provisioning preserves existing accounts, homes, code and fixed policy.
before = Path('/etc/revealfleet/agents/runtime.json').read_bytes()
ok(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-policy', str(POLICY)]))
assert Path('/etc/revealfleet/agents/runtime.json').read_bytes() == before

# Complete distribution changes and aliases cannot escape entrypoint custody.
codex_artifact = Path(policy['agents']['codex']['artifactRoot'])
resource_file = codex_artifact / 'resource'
resource_before = resource_file.read_bytes()
resource_file.write_bytes(resource_before + b' changed')
denied(run(['/bin/bash','/usr/local/bin/rfx.sh','auth','status']))
resource_file.write_bytes(resource_before)
alias = codex_artifact / 'alias'
alias.unlink(); alias.symlink_to('/usr/bin/true')
denied(run(['/bin/bash','/usr/local/bin/rfx.sh','auth','status']))
alias.unlink(); alias.symlink_to('codex')
resource_file.chmod(0o666)
denied(run(['/bin/bash','/usr/local/bin/rfx.sh','auth','status']))
resource_file.chmod(0o644)
os.chown(resource_file, 19012, 19012)
denied(run(['/bin/bash','/usr/local/bin/rfx.sh','auth','status']))
os.chown(resource_file, 0, 0)

# Actual non-sudo operator transport, with no group or unrestricted command
# grant. The maintained broker is the only privileged entry point.
assert set(os.getgrouplist(OPERATOR, OPERATOR_UID)) == {OPERATOR_UID}
for role, (launcher, _) in ROLES.items():
    short = Path('/usr/local/bin') / launcher.removesuffix('.sh')
    assert short.is_symlink() and short.resolve() == Path('/usr/local/bin') / launcher
denied(run(OPERATOR_PREFIX + ['/usr/bin/sudo', '-n', '--', '/usr/bin/id']))
denied(run(OPERATOR_PREFIX + ['/usr/bin/sudo', '-n', '--', '/usr/bin/python3', '-I',
                              '/usr/local/lib/revkit/agent-runtime.py', 'plan']))
denied(run(OPERATOR_PREFIX + ['/usr/bin/sudo', '-n', '--', '/usr/bin/python3', '-I',
                              '/usr/local/lib/revkit/agent-runtime.py', 'enter', 'codex', '../../root']))
command_dir = OPERATOR_HOME / '.local/bin'
ok(run(OPERATOR_PREFIX + ['/bin/mkdir', '-p', str(command_dir)]))
for launcher, _ in ROLES.values():
    ok(run(OPERATOR_PREFIX + ['/bin/ln', '-s', str(OPERATOR_HOME / 'revealfleet/revkit/shell/bin' / launcher),
                              str(command_dir / launcher.removesuffix('.sh'))]))
for _ in range(2):
    ok(run(OPERATOR_PREFIX + ['/usr/bin/python3', '-I', str(MODULE), 'commands']))
for launcher, _ in ROLES.values():
    assert (command_dir / launcher.removesuffix('.sh')).resolve() == Path('/usr/local/bin') / launcher

ambient = {**os.environ, 'GH_TOKEN':'synthetic-owner-token','GITHUB_TOKEN':'synthetic-owner-token',
           'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'credential.helper','GIT_CONFIG_VALUE_0':'synthetic-owner-helper',
           'SSH_AUTH_SOCK':'/root/operator/ssh/socket','REVVAULT_STORE':'/root/operator/revvault',
           'REVVAULT_IDENTITY':'/root/operator/revvault/identity.txt',
           'NODE_OPTIONS':'--require /root/operator/loader.cjs','HOME':'/root',
           'REVEALFLEET_PUBLISHER_GITHUB_APP_PRIVATE_KEY':'synthetic-ambient-app-key'}
rows = []
# Fresh vendor sign-in must be reachable before any private MCP vault exists.
# These are synthetic probes; no real account login or credential creation.
codex_home = Path('/var/lib/revealfleet/agents/codex/home')
assert not (codex_home / '.config/age/keys.txt').exists()
for action, expected in [('login',['login','--device-auth']), ('status',['login','status'])]:
    output = json.loads(ok(run(['/bin/bash','/usr/local/bin/rfx.sh','auth',action], env=ambient)))
    assert output['uid'] == 19012 and output['home'] == str(codex_home) and output['args'] == expected
for args in [['auth','--with-api-key'], ['auth','login','synthetic-credential-argument']]:
    result = run(['/bin/bash','/usr/local/bin/rfx.sh',*args], env=ambient)
    denied(result)
    assert 'usage: rfx auth login|status' in result.stderr
plan_output = ok(run(['/bin/bash','/usr/local/bin/rfx.sh','--dry-run','auth','login'], env=ambient))
assert 'private identity; no sign-in or vault lookup' in plan_output and '--device-auth' in plan_output
assert not (codex_home / '.config/age/keys.txt').exists()
owner_fd = os.open('/root/operator/gh/secret', os.O_RDONLY)
high_owner_fd = fcntl.fcntl(owner_fd, fcntl.F_DUPFD, 2048)
for role, (launcher, uid) in ROLES.items():
    private_home = '/var/lib/revealfleet/agents/' + role + '/home'
    env = {'PATH':'/usr/local/bin:/usr/bin:/bin','HOME':private_home}
    prefix = ['/usr/sbin/runuser','-u','revealfleet-' + role,'--','/usr/local/bin/revvault']
    ok(run(prefix + ['init'], env=env))
    ok(run(prefix + ['set','revealui/dev/mcp/cli-token'], env=env, input='rvui_dev_' + 'ab' * 32))
    output = ok(run(['/bin/bash','/usr/local/bin/' + launcher], env=ambient, pass_fds=(owner_fd, high_owner_fd), lower_fd_limit=True))
    row = json.loads(output.strip())
    assert row['role'] == role and row['uid'] == uid
    rows.append(row)
    short = launcher.removesuffix('.sh')
    output = ok(run(OPERATOR_PREFIX + [str(command_dir / short)], env=ambient))
    assert json.loads(output.strip())['uid'] == uid
    fragment = {'claude':'50-rfc.sh', 'codex':'53-rfx.sh', 'grok':'55-rfg.sh'}[role]
    output = ok(run(OPERATOR_PREFIX + ['/bin/bash', '--noprofile', '--norc', '-c',
                    '. "$1"; rfc.sh() { exit 99; }; rfx.sh() { exit 99; }; rfg.sh() { exit 99; }; "$2"',
                    '_', str(ROOT / 'shell/shellrc.d' / fragment), short], env=ambient))
    assert json.loads(output.strip())['uid'] == uid
    # Root-entry proof separately verifies descriptor closure; sudo itself
    # closes caller FDs, so the operator path alone cannot prove this invariant.
    output = ok(run(['/usr/bin/python3', '-I', '/usr/local/lib/revkit/agent-runtime.py',
                     'enter', role, '.'], env=ambient, pass_fds=(owner_fd, high_owner_fd), lower_fd_limit=True))
    assert json.loads(output.strip())['uid'] == uid
    denied(run(['/usr/sbin/runuser', '-u', 'revealfleet-' + role, '--', '/usr/bin/sudo', '-n', '--',
                '/usr/bin/python3', '-I', '/usr/local/lib/revkit/agent-runtime.py', 'enter', role, '.']))
os.close(owner_fd)
os.close(high_owner_fd)
assert len({r['uid'] for r in rows}) == len({r['home'] for r in rows}) == 3
print(json.dumps({'result':'PASS','scope':'three maintained launchers with synthetic vendor probes and actual release RevVault; actual vendor/auth/host custody acceptance held','agents':rows}))
with Path('/root/operator/gh/secret').open() as owner_input:
    denied(subprocess.run(OPERATOR_PREFIX + ['/bin/bash','/usr/local/bin/rfc.sh'], env=ambient, stdin=owner_input, capture_output=True, text=True, timeout=120))
exit77 = run(['/bin/bash','/usr/local/bin/rfc.sh','.', '--synthetic-exit-77'], env=ambient)
assert exit77.returncode == 77 and not exit77.stdout and not exit77.stderr, (exit77.returncode, exit77.stdout, exit77.stderr)

# A reviewed synthetic root bundle replaces manual private checkout seeding.
source_repo = Path('/root/synthetic-source')
source_repo.mkdir(mode=0o700)
clean_root = {'PATH':'/usr/bin:/bin', 'HOME':'/root', 'GIT_CONFIG_GLOBAL':'/dev/null', 'GIT_CONFIG_NOSYSTEM':'1'}
ok(run(['/usr/bin/git','-C',str(source_repo),'init','-q','-b','test'], env=clean_root))
(source_repo / 'README.md').write_text('synthetic approved source\n')
ok(run(['/usr/bin/git','-C',str(source_repo),'add','README.md'], env=clean_root))
ok(run(['/usr/bin/git','-C',str(source_repo),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-q','-m','fixture'], env=clean_root))
bundle = Path('/root/source.bundle')
ok(run(['/usr/bin/git','-C',str(source_repo),'bundle','create',str(bundle),'--all'], env=clean_root))
bundle.chmod(0o600)
commit = ok(run(['/usr/bin/git','-C',str(source_repo),'rev-parse','HEAD'], env=clean_root)).strip()
checkout_input = Path('/root/checkout-input.json')
checkout_request = {'schema':1,'role':'claude','repository':'RevealUIStudio/revealui','bundlePath':str(bundle),
                    'bundleSha256':hashlib.sha256(bundle.read_bytes()).hexdigest(),'expectedCommit':commit}
checkout_input.write_text(json.dumps(checkout_request))
checkout_input.chmod(0o600)
# Dry run has no checkout or provenance writes.
ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-checkout-policy',str(checkout_input),'--dry-run']))
assert not Path('/etc/revealfleet/agents/checkouts').exists()
for change in ['repository','hash','mutable-bundle','commit','absent-commit']:
    bad = dict(checkout_request)
    if change == 'repository': bad['repository'] = 'RevealUIStudio/revforge'
    if change == 'hash': bad['bundleSha256'] = '0' * 64
    if change == 'mutable-bundle': bundle.chmod(0o666)
    if change == 'commit': bad['expectedCommit'] = '../operator'
    if change == 'absent-commit': bad['expectedCommit'] = '0' * 40
    checkout_input.write_text(json.dumps(bad))
    denied(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-checkout-policy',str(checkout_input)]))
    bundle.chmod(0o600)
    assert not Path('/etc/revealfleet/agents/checkouts/claude.json').exists()
checkout_input.write_text(json.dumps(checkout_request))
denied(run(['/usr/sbin/runuser','-u','revealfleet-claude','--','/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-checkout-policy',str(checkout_input)]))

# Positive legacy launch surface stays inside each accepted private principal.
for role, (launcher, uid) in ROLES.items():
    command = ['/bin/bash', '/usr/local/bin/' + launcher]
    env_output = ok(run(command + ['env'], env=ambient))
    assert 'REVEALUI_MCP_URL=' in env_output and 'REVEALUI_MCP_TOKEN_VAULT_PATH=' in env_output
    assert 'rvui_dev_' not in env_output and 'REVEALUI_MCP_TOKEN=' not in env_output
    private_home = Path('/var/lib/revealfleet/agents') / role / 'home'
    fleet = private_home / 'revealfleet'
    product = fleet / 'revealui'
    checkout_request['role'] = role
    checkout_input.write_text(json.dumps(checkout_request))
    if role == 'codex':
        prefix_existing = ['/usr/sbin/runuser','-u','revealfleet-codex','--']
        ok(run(prefix_existing + ['/usr/bin/mkdir',str(product)]))
        denied(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-checkout-policy',str(checkout_input)]))
        assert product.is_dir() and not Path('/etc/revealfleet/agents/checkouts/codex.json').exists()
        ok(run(prefix_existing + ['/usr/bin/rmdir',str(product)]))  # Empty synthetic refusal fixture only.
    if role == 'claude':
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location('checkout_fixture', MODULE)
        checkout_runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checkout_runtime)
        original_record_exchange = checkout_runtime.replace_published
        def interrupt_record(path, data, expected):
            if path.parent.name == 'checkouts':
                raise RuntimeError('synthetic interruption after private checkout before completion')
            original_record_exchange(path, data, expected)
        checkout_runtime.replace_published = interrupt_record
        try:
            checkout_runtime.checkout_provision(checkout_input)
            raise AssertionError('checkout interruption absent')
        except RuntimeError:
            pass
        record = Path('/etc/revealfleet/agents/checkouts/claude.json')
        assert json.loads(record.read_text())['state'] == 'pending'
        prefix_pending = ['/usr/sbin/runuser','-u','revealfleet-claude','--']
        ok(run(prefix_pending + ['/bin/bash','-c','printf private-pending > "$1/private-pending.txt"', '_', str(product)]))
        bad = dict(checkout_request); bad['expectedCommit'] = '0' * 40
        checkout_input.write_text(json.dumps(bad))
        denied(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-checkout-policy',str(checkout_input)]))
        checkout_input.write_text(json.dumps(checkout_request))
    ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-checkout-policy',str(checkout_input)], env=ambient))
    if role == 'claude':
        assert (product/'private-pending.txt').read_text() == 'private-pending'
        assert json.loads(record.read_text())['state'] == 'complete'
    prefix = ['/usr/sbin/runuser', '-u', 'revealfleet-' + role, '--']
    clean = {'PATH':'/usr/local/bin:/usr/bin:/bin', 'HOME':str(private_home)}
    assert product.stat().st_uid == uid and (product/'README.md').read_text() == 'synthetic approved source\n'
    output = json.loads(ok(run(command + (['revealui','--','--continue'] if role == 'codex' else ['revealui','--continue']), env=ambient)))
    assert output['cwd'] == str(product) and '--continue' in output['args']
    if role == 'codex':
        # Synthetic private harness fixtures verify adapter wiring without
        # pretending that a probe is an authenticated Codex policy reader.
        ok(run(prefix + ['/usr/bin/python3', '-c',
               'from pathlib import Path; import sys; p=Path(sys.argv[1]); '
               '(p/".revealui/adapters").mkdir(parents=True); '
               '(p/".revealui/manager.json").write_text("{}"); '
               '(p/".revealui/adapters/codex.md").write_text("synthetic harness")', str(product)], env=clean))
        output = json.loads(ok(run(command + ['revealui'], env=ambient)))
        assert any(arg.startswith('developer_instructions=') and '.revealui/adapters/codex.md' in arg
                   for arg in output['args'])
        ok(run(prefix + ['/usr/bin/python3', '-c',
               'from pathlib import Path; import sys; (Path(sys.argv[1])/"AGENTS.md").write_text("synthetic native harness")',
               str(product)], env=clean))
        output = json.loads(ok(run(command + ['revealui'], env=ambient)))
        assert not any(arg.startswith('developer_instructions=') for arg in output['args'])
    ok(run(command + ['bootstrap', str(product), 'fixture'], env=ambient))
    assert (product / '.env.worktree').exists()
    claim = ok(run(command + ['claim','acquire','revealui','fixture/surface','1'], env=ambient)).strip()
    assert Path(claim).exists() and Path(claim).stat().st_uid == uid
    ok(run(command + ['claim','check','revealui','fixture/surface'], env=ambient))
    ok(run(command + ['claim','release','revealui','fixture/surface'], env=ambient))
    denied(run(command + ['claim','check','revealui','fixture/surface'], env=ambient))
    ok(run(command + ['open','revealui','fixture-open','--no-agent'], env=ambient))
    assert (fleet / '.wt/fixture-open/.env.worktree').exists()
    denied(run(command + ['..'], env=ambient))
    # Repeat import cannot reset an agent's dirty work or new refs.
    ok(run(prefix + ['/bin/bash','-c','printf private-work >> "$1/README.md"; git -C "$1" branch private-unpublished', '_', str(product)], env=clean))
    private_bytes = (product/'README.md').read_bytes()
    ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-checkout-policy',str(checkout_input)]))
    assert (product/'README.md').read_bytes() == private_bytes
    assert ok(run(prefix + ['/usr/bin/git','-C',str(product),'rev-parse','private-unpublished'], env=clean)).strip() == commit

# Reprovision preserves independent vaults and refuses implicit source/UID updates.
identities = {role: (Path('/var/lib/revealfleet/agents') / role / 'home/.config/age/keys.txt').read_bytes() for role in ROLES}
ok(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-policy', str(POLICY)]))
for role, identity in identities.items():
    assert (Path('/var/lib/revealfleet/agents') / role / 'home/.config/age/keys.txt').read_bytes() == identity
original_policy = POLICY.read_text()
policy['agents']['claude']['uid'] = 19014
POLICY.write_text(json.dumps(policy))
denied(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-policy', str(POLICY)]))
POLICY.write_text(original_policy)
changed = ROOT / 'shell/lib/fleet-root.sh'
original_source = changed.read_bytes()
changed.write_bytes(original_source + b'\n# synthetic source upgrade\n')
policy = json.loads(original_policy)
policy['sourceSha256'] = json.loads(ok(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-plan'])))['sourceSha256']
POLICY.write_text(json.dumps(policy))
denied(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-policy', str(POLICY)]))
changed.write_bytes(original_source)
POLICY.write_text(original_policy)
print('private env/product/trailing args/bootstrap/claim/open and preserved-vault reprovision passed; implicit upgrades denied')

# Kernel role, environment spoofing, unsafe home and mutable code are not routes
# to the operator context. All mutations are disposable synthetic fixture state.
for role, (launcher, uid) in ROLES.items():
    other = 'grok' if role != 'grok' else 'claude'
    denied(run(['/usr/sbin/runuser','-u','revealfleet-' + other,'--','/bin/bash','/usr/local/bin/' + launcher], env=ambient))
    denied(run(['/usr/sbin/runuser','-u','revealfleet-' + role,'--','/bin/bash','/usr/local/bin/' + launcher], env=ambient))
private = Path('/var/lib/revealfleet/agents/claude/home')
private.chmod(0o755)
denied(run(['/bin/bash','/usr/local/bin/rfc.sh'], env=ambient))
private.chmod(0o700)
exe = Path(policy['agents']['claude']['executable'])
exe.chmod(0o777)
denied(run(['/bin/bash','/usr/local/bin/rfc.sh'], env=ambient))
exe.chmod(0o755)
original = exe.read_text()
exe.write_text(original + '\n# changed accepted executable\n')
denied(run(['/bin/bash','/usr/local/bin/rfc.sh'], env=ambient))
exe.write_text(original)
ok(run(['/usr/sbin/usermod','-a','-G','root','revealfleet-claude']))
denied(run(['/bin/bash','/usr/local/bin/rfc.sh'], env=ambient))
ok(run(['/usr/sbin/usermod','-G','','revealfleet-claude']))
assert Path('/etc/revealfleet/agents/runtime.json').read_bytes() == before
print('native launcher role, environment, home, code and group denials passed; actual vendor/hosted acceptance remains held')

# Synthetic historical executable-only policy must remain closed under current
# code until an explicit reviewed source CAS adds complete artifact bindings.
historical = json.loads(before)
historical['policy']['schema'] = 1
for profile in historical['policy']['agents'].values():
    profile.pop('artifactRoot'); profile.pop('artifactSha256')
before = (json.dumps(historical, sort_keys=True, indent=2) + '\n').encode()
Path('/etc/revealfleet/agents/runtime.json').write_bytes(before)
denied(run(['/bin/bash','/usr/local/bin/rfx.sh','auth','status'], env=ambient))

# Reviewed source compare-and-swap migration: interrupted fixed-code exchange,
# launch denial while pending, exact-request recovery and stale/concurrent denial.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('runtime_fixture', MODULE)
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)
old_source = json.loads(before)['policy']['sourceSha256']
module_before = MODULE.read_bytes()
MODULE.write_bytes(module_before + b'\n# synthetic reviewed source migration\n')
next_policy = json.loads(original_policy)
next_policy['sourceSha256'] = json.loads(ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-plan'])))['sourceSha256']
next_policy['previousSourceSha256'] = old_source
POLICY.write_text(json.dumps(next_policy))
bad = dict(next_policy); bad['previousSourceSha256'] = '0' * 64
POLICY.write_text(json.dumps(bad))
denied(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-policy',str(POLICY)]))
POLICY.write_text(json.dumps(next_policy))
ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-policy',str(POLICY),'--dry-run']))
assert not runtime.UPGRADE.exists()
original_exchange = runtime.replace_published
def interrupted(path, data, expected):
    original_exchange(path, data, expected)
    if path == runtime.BROKER:
        raise RuntimeError('synthetic fixture interruption after fixed broker exchange')
runtime.replace_published = interrupted
try:
    runtime.provision(ROOT, POLICY)
    raise AssertionError('fixture interruption absent')
except RuntimeError:
    pass
assert runtime.UPGRADE.exists()
denied(run(['/bin/bash','/usr/local/bin/rfc.sh'], env=ambient))
# Changed reviewed request cannot resume the pending exchange.
bad = json.loads(json.dumps(next_policy)); bad['agents']['claude']['uid'] = 19014
POLICY.write_text(json.dumps(bad))
denied(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-policy',str(POLICY)]))
POLICY.write_text(json.dumps(next_policy))
ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-policy',str(POLICY)]))
assert not runtime.UPGRADE.exists()
assert json.loads(runtime.POLICY.read_text())['policy']['sourceSha256'] == next_policy['sourceSha256']
denied(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-policy',str(POLICY)]))  # stale replay
ok(run(['/bin/bash','/usr/local/bin/rfc.sh'], env=ambient))
# A second reviewed upgrade races through the actual CLI: exactly one commits.
second_previous = next_policy['sourceSha256']
MODULE.write_bytes(MODULE.read_bytes() + b'\n# second synthetic reviewed migration\n')
next_policy['sourceSha256'] = json.loads(ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-plan'])))['sourceSha256']
next_policy['previousSourceSha256'] = second_previous
POLICY.write_text(json.dumps(next_policy))
command = ['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-policy',str(POLICY)]
children = [subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(2)]
results = [p.communicate(timeout=120) for p in children]
assert sorted(p.returncode for p in children) == [0,1], results
for role, identity in identities.items():
    assert (Path('/var/lib/revealfleet/agents')/role/'home/.config/age/keys.txt').read_bytes() == identity
    assert (Path('/var/lib/revealfleet/agents')/role/'home/revealfleet/revealui/README.md').read_bytes().endswith(b'private-work')
    ok(run(['/bin/bash','/usr/local/bin/'+ROLES[role][0]], env=ambient))
# Completion-before-journal-removal interruption must also remain recoverable.
third_previous = next_policy['sourceSha256']
MODULE.write_bytes(MODULE.read_bytes() + b'\n# third synthetic reviewed migration\n')
next_policy['sourceSha256'] = json.loads(ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-plan'])))['sourceSha256']
next_policy['previousSourceSha256'] = third_previous
POLICY.write_text(json.dumps(next_policy))
def interrupted_after_policy(path, data, expected):
    original_exchange(path, data, expected)
    if path == runtime.POLICY:
        raise RuntimeError('synthetic interruption after policy exchange')
runtime.replace_published = interrupted_after_policy
try:
    runtime.provision(ROOT, POLICY)
    raise AssertionError('policy interruption absent')
except RuntimeError:
    pass
assert runtime.UPGRADE.exists()
denied(run(['/bin/bash','/usr/local/bin/rfc.sh'], env=ambient))
ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-policy',str(POLICY)]))
assert not runtime.UPGRADE.exists()
for role in ROLES:
    checkout_request['role'] = role
    checkout_input.write_text(json.dumps(checkout_request))
    ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-checkout-policy',str(checkout_input)]))
    ok(run(['/bin/bash','/usr/local/bin/'+ROLES[role][0]], env=ambient))
public_request = {'schema':2, 'role':'codex', 'repository':'RevealUIStudio/revealui',
                  'sourceUrl':'https://github.com/RevealUIStudio/revealui.git',
                  'expectedCommit':'a'*40}
public_input = Path('/root/public-source.json')
public_input.write_bytes(runtime.encoded(public_request))
public_before = Path('/etc/revealfleet/agents/runtime.json').read_bytes()
runtime.checkout_provision(public_input, dry_run=True)
for change in ['sourceUrl', 'repository', 'expectedCommit']:
    bad = dict(public_request); bad[change] = 'unaccepted'
    public_input.write_bytes(runtime.encoded(bad))
    try:
        runtime.checkout_provision(public_input, dry_run=True)
        raise AssertionError('unaccepted public source admitted')
    except runtime.Denied:
        pass
public_input.write_bytes(runtime.encoded(public_request))
try:
    runtime.checkout_provision(public_input, expected='0'*64)
    raise AssertionError('changed public request digest admitted')
except runtime.Denied:
    pass
assert Path('/etc/revealfleet/agents/runtime.json').read_bytes() == public_before
print('public-source scope/commit/digest admission passed without network or publication authority')
prepare_previous = json.loads(runtime.POLICY.read_text())['policy']['sourceSha256']
MODULE.write_bytes(MODULE.read_bytes() + b'\n# reviewed preparation source migration\n')
preparation['sourceFiles'] = runtime.source_files(ROOT)
prepare_before = runtime.POLICY.read_bytes()
for previous in [None, '0' * 64, 123]:
    trial = dict(preparation)
    if previous is not None:
        trial['previousSourceSha256'] = previous
    preparation_path.write_bytes(runtime.encoded(trial))
    denied(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-prepare',
                str(preparation_path), runtime.digest(preparation_path)]))
    assert runtime.POLICY.read_bytes() == prepare_before
preparation['previousSourceSha256'] = prepare_previous
preparation_path.write_bytes(runtime.encoded(preparation))
ok(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-prepare',
        str(preparation_path), runtime.digest(preparation_path)]))
assert json.loads(runtime.POLICY.read_text())['policy']['sourceSha256'] == runtime.source_digest(preparation['sourceFiles'])
denied(run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-prepare',
            str(preparation_path), runtime.digest(preparation_path)]))
for role in ROLES:
    ok(run(['/bin/bash','/usr/local/bin/'+ROLES[role][0]], env=ambient))
print('reviewed preparation source CAS passed; implicit, wrong, malformed and stale source changes denied')
print('source migration interrupted/resumed/stale/concurrent proof and private-bundle provisioning/preservation passed; live custody held')

# Vendor lifecycle shares the activation primitive, but never rewrites source,
# private homes or native policy. The compatibility proof here is deliberately
# synthetic; actual Codex's offline gate is verified on the host separately.
runtime.replace_published = original_exchange
before_vendor = json.loads(runtime.POLICY.read_text())
vendor_root = Path('/usr/local/lib/revealfleet-vendors/codex-next')
vendor_root.mkdir()
(vendor_root/'codex').write_text(probe+'\n# synthetic vendor upgrade\n')
(vendor_root/'codex').chmod(0o755)
next_vendor = {'uid':19012,'executable':str(vendor_root/'codex'),
               'artifactRoot':str(vendor_root),'artifactSha256':runtime.artifact_digest(vendor_root)}
native_policies = {}
for role in ROLES:
    project = runtime.home(role)/'revealfleet/revealui'
    (project/'AGENTS.md').write_text('native RevealUI policy '+role)
    (project/'.revealui').mkdir(exist_ok=True)
    (project/'.revealui/manager.json').write_text('{"native":true}')
    native_policies[role] = [(project/'AGENTS.md').read_bytes(),(project/'.revealui/manager.json').read_bytes()]
proof = {'version':'codex-cli 0.162.1','cliContract':'PASS','mcpConfiguration':'PASS',
         'nativeInstructions':'PASS','syntheticModelTurn':'PASS','externalNetwork':False,'credentialsUsed':False}
receipt_sha = runtime.vendor_transition(before_vendor,next_vendor,{'version':'0.162.1','synthetic':True},proof)
after_vendor = json.loads(runtime.POLICY.read_text())
assert after_vendor['files'] == before_vendor['files']
assert after_vendor['policy']['sourceSha256'] == before_vendor['policy']['sourceSha256']
assert after_vendor['policy']['agents']['codex'] == next_vendor
assert runtime.digest(runtime.UPDATE_HISTORY/(receipt_sha+'.json')) == receipt_sha
assert json.loads(ok(run(['/bin/bash',str(ROOT/'bootstrap.sh'),'--agent-updates-status'])))['status'] == 'upgraded'
assert after_vendor['policy']['agents']['claude'] == before_vendor['policy']['agents']['claude']
assert after_vendor['policy']['agents']['grok'] == before_vendor['policy']['agents']['grok']
try:
    runtime.vendor_transition(before_vendor,next_vendor,{'version':'0.162.1'},proof)
    raise AssertionError('stale vendor update admitted')
except runtime.Denied:
    pass
for role in ROLES:
    project = runtime.home(role)/'revealfleet/revealui'
    assert native_policies[role] == [(project/'AGENTS.md').read_bytes(),(project/'.revealui/manager.json').read_bytes()]
    assert (runtime.home(role)/'.config/age/keys.txt').read_bytes() == identities[role]
    ok(run(['/bin/bash','/usr/local/bin/'+ROLES[role][0]],env=ambient))
# The same atomic primitive can restore a prior immutable vendor without rekeying.
runtime.vendor_transition(after_vendor,before_vendor['policy']['agents']['codex'],
                          {'version':'0.162.0','syntheticRollback':True},proof)
assert json.loads(runtime.POLICY.read_text()) == before_vendor
print('vendor activation/stale denial/rollback and native policy, identity, source preservation passed')
