#!/usr/bin/python3
"""Native-context-backed branch/publication policy. No independent project grant."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import time

class PolicyError(Exception):
    pass

def need(value, message):
    if not value:
        raise PolicyError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def immutable(path):
    for part in [Path(path), *Path(path).parents]:
        info = part.lstat()
        need(not stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             'policy helper custody refused')

def git(repo, *args):
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null', GIT_OPTIONAL_LOCKS='0',
               GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1')
    result = subprocess.run(['/usr/bin/git', '-C', str(repo), '-c', 'core.fsmonitor=false',
                             '-c', 'core.untrackedCache=false', '-c', 'core.hooksPath=/dev/null', *args],
                            capture_output=True, text=True, env=env, timeout=30)
    need(result.returncode == 0, 'Git inspection failed')
    return result.stdout.strip()

def policy_from_record(record, body):
    need(record['sourceHashes'].get('operational-policy.json') == sha(body), 'policy source hash differs')
    policy = json.loads(body)
    need(type(policy) is dict and type(policy.get('version')) is int and policy['version'] == (2 if policy.get('repository') == 'revealui-studio/revkit' else 1),
         'policy schema differs')
    need(policy['repository'] == record['binding']['repository'] and
         policy['repository'] in {'RevealUIStudio/revealui', 'revealui-studio/revkit', 'revealui-studio/revdev'}, 'policy repository differs')
    need(type(policy['prefixes']) is list and 0 < len(policy['prefixes']) <= 32 and
         all(type(x) is str and re.fullmatch('[a-z][a-z0-9-]{0,31}', x) for x in policy['prefixes']) and
         len(set(policy['prefixes'])) == len(policy['prefixes']), 'policy prefixes differ')
    need(policy['integrationRefs'] == ['main', 'test'] and policy['prBase'] == 'test' and
         policy['taskBranchSuffix'] in {'single-component', 'short-description'}, 'policy workflow differs')
    if policy['repository'] == 'revealui-studio/revkit':
        need(policy.get('source') == {
            'path': '.revealui/content/rules/git.md',
            'sha256': 'feb72f9ac185ab69c27b38653f2631b9f5bec908af80c6131b87d109c36564c0'},
            'canonical Git policy source differs')
        need(record['sourceHashes'].get('git-conventions.md') == policy['source']['sha256'],
             'canonical Git policy content hash differs')
    if policy['repository'] == 'revealui-studio/revdev':
        need(set(policy) == {'version', 'repository', 'rulesetId', 'prefixes',
                            'integrationRefs', 'taskBranchSuffix', 'prBase', 'reviewOnly'}
             and policy['reviewOnly'] is True and policy['rulesetId'] is None
             and policy['prefixes'] == ['feat', 'fix', 'chore']
             and policy['taskBranchSuffix'] == 'short-description',
             'RevDev requires explicit non-publishing review policy')
    return policy

def native_context():
    here = Path(__file__)
    manifest_path = Path('/etc/revealfleet/agents/runtime.json')
    immutable(manifest_path)
    need(manifest_path.stat().st_size <= 65536, 'runtime manifest exceeds bound')
    manifest = json.loads(manifest_path.read_bytes())
    files = manifest['files']
    digest = sha(json.dumps(files, sort_keys=True, separators=(',', ':')).encode())
    need(digest == manifest['policy']['sourceSha256'], 'runtime generation differs')
    root = Path('/usr/local/lib/revkit/agent-runtime') / digest
    need(here == root / 'shell/lib/codex-project-policy.py', 'helper is not the accepted artifact')
    helper = root / 'shell/lib/codex-instruction-context.py'
    for name, path in [('shell/lib/codex-project-policy.py', here),
                       ('shell/lib/codex-instruction-context.py', helper)]:
        immutable(path)
        need(path.stat().st_size <= 1048576 and sha(path.read_bytes()) == files[name], 'matched helper hash differs')
    spec = importlib.util.spec_from_file_location('revealfleet_native_instruction_context', helper)
    sys.dont_write_bytecode = True
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    record = module.consume_record(os.environ.get('REVEALFLEET_LAUNCH_CONTEXT', ''))
    path = module.POLICY_DIR / 'instruction-sources' / record['policyRevision'] / 'operational-policy.json'
    body = module.root_regular(path, module.MAX_SOURCE)
    policy = policy_from_record(record, body)
    target = Path(record['binding']['target'])
    need(Path(git(target, 'rev-parse', '--show-toplevel')).resolve() == target,
         'Git root differs from admitted context')
    return target, policy, record

def validate_branch(repo, policy, branch, refs=None, publication=False):
    need(policy.get('repository') != 'revealui-studio/revdev',
         'RevDev review policy forbids branch and publication actions')
    need(subprocess.run(['/usr/bin/git', 'check-ref-format', '--branch', branch],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0,
         'invalid Git branch syntax')
    # Reject integration refs for task creation/publication even though GitHub
    # permits them as integration refs.
    need(branch not in policy['integrationRefs'], 'reserved integration ref')
    prefix, sep, suffix = branch.partition('/')
    if refs is None:
        refs = git(repo, 'for-each-ref', '--format=%(refname)', 'refs/heads', 'refs/remotes').splitlines()
    names = []
    for ref in refs:
        if ref.startswith('refs/heads/'):
            names.append(ref[len('refs/heads/'):])
        elif ref.startswith('refs/remotes/') and '/' in ref[len('refs/remotes/'):]:
            names.append(ref[len('refs/remotes/'):].split('/', 1)[1])
    for name in names:
        need(not (branch.startswith(name + '/') or name.startswith(branch + '/')),
             'Git ref namespace collision: ' + name)
        if not publication:
            need(branch != name, 'branch already exists: ' + name)
    need(sep and suffix and prefix in policy['prefixes'], 'branch violates canonical prefix policy')
    need(policy.get('taskBranchSuffix') in {'single-component', 'short-description'},
         'unsupported canonical task branch suffix policy')
    if policy['taskBranchSuffix'] == 'single-component':
        need('/' not in suffix, 'branch exceeds canonical single-component suffix policy')

def validate_ruleset(policy, ruleset):
    need(type(ruleset) is dict and type(ruleset.get('id')) is int
         and ruleset['id'] == policy['rulesetId'] and ruleset.get('enforcement') == 'active',
         'wrong or inactive ruleset')
    need(ruleset.get('target') == 'branch',
         'unsupported GitHub ruleset scope; reconcile before publication')
    need(ruleset.get('source_type') == 'Repository'
         and ruleset.get('source') == policy['repository'], 'GitHub ruleset repository differs')
    need(policy.get('taskBranchSuffix') == 'single-component',
         'missing or unsupported canonical task branch suffix policy')
    # Ruleset 18576291 restricts creation on ALL refs except these exact
    # exclusions. It is not a branch-name regex or permission to bypass other
    # rulesets. PR base and reserved task refs remain canonical workflow policy.
    expected = ['refs/heads/' + name for name in policy['integrationRefs']]
    expected += ['refs/heads/' + prefix + '/**' for prefix in policy['prefixes']]
    conditions = ruleset.get('conditions')
    need(type(conditions) is dict and set(conditions) == {'ref_name'},
         'unsupported GitHub ruleset scope; reconcile before publication')
    scope = conditions['ref_name']
    need(type(scope) is dict and set(scope) == {'include', 'exclude'}
         and scope['include'] == ['~ALL'] and type(scope['exclude']) is list
         and all(type(ref) is str for ref in scope['exclude']),
         'unsupported GitHub ruleset scope; reconcile before publication')
    need(sorted(scope['exclude']) == sorted(expected), 'GitHub branch policy drift')
    need(ruleset.get('rules') == [{'type': 'creation'}],
         'unsupported ruleset semantics; reconcile before publication')
    need(ruleset.get('bypass_actors') == []
         and ruleset.get('current_user_can_bypass') == 'never',
         'GitHub ruleset bypass drift; reconcile before publication')

def validate_remote(repo, policy, remote, actual_url):
    need(remote in git(repo, 'remote').splitlines(), 'unknown publication remote')
    repository = policy['repository']
    allowed = {f'https://github.com/{repository}.git', f'git@github.com:{repository}.git'}
    urls = git(repo, 'remote', 'get-url', '--push', '--all', remote).splitlines()
    need(len(urls) == 1 and urls[0] in allowed and actual_url == urls[0],
         'publication remote repository binding differs')
    return urls[0]


def publication_heads(repo, policy, remote, actual_url):
    # A named remote can fetch from one repository and push to another. Inspect
    # the exact validated push destination, not the remote's fetch URL.
    push_url = validate_remote(repo, policy, remote, actual_url)
    return git(repo, 'ls-remote', '--heads', push_url).splitlines()


def publication_policy(policy):
    need(policy['repository'] == 'RevealUIStudio/revealui' and policy.get('rulesetId') == 18576291,
         'fresh supported repository-specific ruleset remains unverified; publication refused')

def publication_preflight(target, policy, remote, actual_url):
    publication_policy(policy)
    validate_remote(target, policy, remote, actual_url)
    response = subprocess.run(['gh', 'api', f"repos/{policy['repository']}/rulesets/{policy['rulesetId']}"],
                              capture_output=True, text=True, timeout=30)
    need(response.returncode == 0, 'current GitHub ruleset unavailable')
    validate_ruleset(policy, json.loads(response.stdout))
    lines = publication_heads(target, policy, remote, actual_url)
    return [line.split('\t', 1)[1] for line in lines]

def push_frames(data):
    need(len(data) <= 1048576 and b'\x00' not in data, 'push input bound differs')
    rows = []
    for line in data.decode('utf8').splitlines():
        if not line.strip():
            continue
        row = line.split()
        need(len(row) == 4 and all(re.fullmatch('[a-f0-9]{40}', x) for x in (row[1], row[3])),
             'push input shape differs')
        need(row[2].startswith('refs/heads/') and row[1] != '0' * 40,
             'deletion or non-branch publication requires separate review')
        rows.append(row)
        need(len(rows) <= 1024, 'too many push refs')
    return rows

def reference_frames(data):
    need(len(data) <= 1048576 and b'\x00' not in data, 'reference input bound differs')
    rows = []
    for line in data.decode('utf8').splitlines():
        if not line.strip():
            continue
        row = line.split()
        need(len(row) == 3 and all(re.fullmatch('[a-f0-9]{40}', x) for x in row[:2]),
             'reference input shape differs')
        rows.append(row)
        need(len(rows) <= 1024, 'too many reference updates')
    return rows

def check_reference_rows(target, policy, rows):
    need(policy.get('repository') != 'revealui-studio/revdev' or not rows,
         'RevDev review policy forbids every Git reference mutation')
    for old, new, ref in rows:
        if not ref.startswith('refs/heads/'):
            continue
        branch = ref.removeprefix('refs/heads/')
        need(branch not in policy['integrationRefs'], 'reserved integration ref mutation requires separate review')
        if new == '0' * 40:
            continue
        validate_branch(target, policy, branch, publication=old != '0' * 40)

def bounded_stdin():
    data = bytearray()
    deadline = time.monotonic() + 5
    while len(data) <= 1048576:
        left = deadline - time.monotonic()
        need(left > 0 and select.select([0], [], [], left)[0], 'push input timeout')
        block = os.read(0, min(65536, 1048577 - len(data)))
        if not block:
            break
        data.extend(block)
    need(len(data) <= 1048576, 'push input exceeds bound')
    return bytes(data)

def main():
    args = sys.argv[1:]
    need(args, 'policy operation required')
    command, *args = args
    if command == 'hook-reference-transaction':
        need(len(args) == 1 and args[0] in {'prepared', 'committed', 'aborted'}, 'reference phase differs')
        rows = reference_frames(bounded_stdin())
        if args[0] != 'prepared' or not rows:
            return
        target, policy, receipt = native_context()
        check_reference_rows(target, policy, rows)
    elif command == 'hook-pre-push':
        need(len(args) == 2, 'remote and actual URL required')
        rows = push_frames(bounded_stdin())
        if not rows:
            return
        target, policy, receipt = native_context()
        refs = publication_preflight(target, policy, *args)
        for row in rows:
            branch = row[2].removeprefix('refs/heads/')
            validate_branch(target, policy, branch, publication=True)
            validate_branch(target, policy, branch, refs, publication=True)
    else:
        need(len(args) >= 2, 'fleet and exact target required')
        _fleet, requested, *args = args
        target, policy, receipt = native_context()
        need(Path(requested).is_absolute() and Path(requested).resolve() == target,
             'requested target differs from native context')
        if command == 'context':
            need(not args, 'context takes no trailing arguments')
            print(json.dumps({'target': str(target), 'prBase': policy['prBase'],
                              'instructions': receipt['payload'], 'receipt': receipt}))
            return
        need(command in {'branch', 'publish'}, 'resume/worktree/switch require reviewed lifecycle binding')
        need(len(args) == (3 if command == 'publish' else 1), 'invalid validation arguments')
        validate_branch(target, policy, args[0], publication=command == 'publish')
        if command == 'publish':
            refs = publication_preflight(target, policy, args[1], args[2])
            validate_branch(target, policy, args[0], refs, publication=True)
    _, _, fresh = native_context()
    need(fresh == receipt, 'native policy context changed during validation')
    print(json.dumps({'accepted': True, 'contextPayloadSha256': receipt['payloadSha256']}))

if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('rfx policy refused; check completed admission, reviewed policy and current native context', file=sys.stderr)
        sys.exit(1)
