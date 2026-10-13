"""Run only as root in a fresh disposable Linux VM with no host mounts or credentials.

Uses real kernel UIDs, root custody, the accepted broker, Git bundles and journals.
Refuses machines that already contain a fleet runtime. Never run on the host.
"""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys

SOURCE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('runtime', SOURCE / 'shell/lib/agent-runtime.py')
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


def checked(arguments, **kwargs):
    return subprocess.run(arguments, check=True, capture_output=True, text=True, **kwargs).stdout.strip()


def main():
    assert sys.argv[1:] == ['--disposable-vm'], 'Explicit disposable VM invocation required'
    assert os.getuid() == os.geteuid() == 0
    assert not runtime.POLICY.exists() and not runtime.STATE.exists()
    assert not runtime.BROKER.exists() and not runtime.SUDOERS.exists()
    assert not Path('/run/docker.sock').exists(), 'No Docker daemon or socket may be mounted into the VM'
    for program in ('/usr/bin/git', '/usr/bin/sudo', '/usr/sbin/visudo', '/usr/sbin/useradd', '/usr/sbin/groupadd'):
        assert Path(program).is_file(), program
    runtime.immutable(SOURCE)
    fixture = Path('/opt/revealfleet-review-fixture')
    fixture.mkdir(mode=0o755)
    operator = Path('/home/revealfleet-checkout-fixture')
    checked(['/usr/sbin/groupadd', '--gid', '19990', 'revealfleet-checkout-fixture'])
    checked(['/usr/sbin/useradd', '--uid', '19990', '--gid', '19990', '--no-create-home',
             '--home-dir', str(operator), '--shell', '/usr/sbin/nologin', 'revealfleet-checkout-fixture'])
    operator.mkdir(mode=0o700)
    os.chown(operator, 19990, 19990)
    (operator / 'synthetic-personal-token').write_text('synthetic-only')
    agents = {}
    for offset, role in enumerate(runtime.ROLES):
        artifact = fixture / role
        artifact.mkdir(mode=0o755)
        executable = artifact / 'vendor-fixture'
        shutil.copyfile('/usr/bin/true', executable)
        executable.chmod(0o755)
        agents[role] = {'uid': 19011 + offset, 'executable': str(executable),
                        'artifactRoot': str(artifact), 'artifactSha256': runtime.artifact_digest(artifact)}
    policy = {'schema': 2, 'operatorUid': 19990, 'operatorHome': str(operator),
              'sourceSha256': runtime.source_digest(runtime.source_files(SOURCE)), 'agents': agents}
    policy_path = fixture / 'runtime-policy.json'
    policy_path.write_text(json.dumps(policy))
    runtime.provision(SOURCE, policy_path)

    def agent(role, code, *args, success=True):
        result = subprocess.run(['/usr/bin/python3', '-I', '-c', code, *map(str, args)],
                                env=runtime.environment(policy, role), cwd=runtime.home(role) / 'revealfleet',
                                capture_output=True, text=True,
                                preexec_fn=lambda: runtime.drop_identity(policy['agents'][role]['uid']))
        assert (result.returncode == 0) == success, 'native agent operation failed'
        return result

    current = runtime.home('codex') / 'revealfleet/revealui'
    agent('codex', 'from pathlib import Path; import sys; p=Path(sys.argv[1]); p.mkdir(mode=0o700); '
          '(p/"dirty.txt").write_text("preserve current checkout")', current)
    git_source = fixture / 'source'
    git_source.mkdir()
    def git(*args):
        return checked(['/usr/bin/git', '-c', 'core.hooksPath=/dev/null', '-C', str(git_source), *args],
                       env={'PATH': '/usr/bin:/bin', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null'})
    git('init', '-q', '--template=')
    git('checkout', '-q', '-b', 'refs/heads/fixture/review'.removeprefix('refs/heads/'))
    (git_source / 'source.txt').write_text('native review source')
    git('add', 'source.txt')
    git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@invalid.example',
        '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Native bundle fixture')
    commit = git('rev-parse', 'HEAD')
    temporary_bundle = fixture / 'source.bundle'
    git('bundle', 'create', str(temporary_bundle), 'refs/heads/fixture/review')
    bundle_sha = runtime.digest(temporary_bundle)
    custody = runtime.STATE / 'source-bundles'
    runtime.ensure_dir(custody)
    bundle = custody / (bundle_sha + '.bundle')
    shutil.copyfile(temporary_bundle, bundle)
    bundle.chmod(0o600)

    def request(repository, role='codex'):
        return {'schema': 3, 'role': role, 'repository': repository,
                'checkoutId': 'review-a', 'sourceRef': 'refs/heads/fixture/review',
                'expectedCommit': commit, 'bundlePath': str(bundle), 'bundleSha256': bundle_sha}
    def provision(value):
        path = fixture / 'request.json'
        path.write_text(json.dumps(value))
        runtime.checkout_provision(path)
    def denied(value):
        try:
            provision(value)
        except runtime.Denied:
            return
        raise AssertionError('unsafe request admitted')

    repos = runtime.REVIEW_REPOSITORIES
    for repository in repos:
        provision(request(repository))
        target = runtime.checkout_target('codex', repository, 'review-a')
        agent('codex', 'from pathlib import Path; import subprocess,sys; p=Path(sys.argv[1]); '
              'assert (p/".git").is_dir(); assert subprocess.check_output(["git","-C",str(p),'
              '"rev-parse","HEAD"],text=True).strip()==sys.argv[2]', target, commit)
    assert (current / 'dirty.txt').read_text() == 'preserve current checkout'
    print('PASS native: four independent checkouts and current dirty RevealUI preserved')

    target = runtime.checkout_target('codex', 'revealui-studio/revdev', 'review-a')
    agent('codex', 'from pathlib import Path; import sys; (Path(sys.argv[1])/"source.txt").write_text("dirty agent work")', target)
    provision(request('revealui-studio/revdev'))
    assert (target / 'source.txt').read_text() == 'dirty agent work'
    denied({**request('revealui-studio/revdev'), 'expectedCommit': '0' * 40})
    provision({**request('revealui-studio/revdev'), 'checkoutId': 'review-b'})
    second = runtime.checkout_target('codex', 'revealui-studio/revdev', 'review-b')
    assert second != target and (second / '.git').is_dir()
    assert (target / 'source.txt').read_text() == 'dirty agent work'
    denied({**request('revealui-studio/revdev'), 'sourceRef': 'refs/heads/changed'})

    interrupted = request('revealui-studio/revdev', 'grok')
    original_replace = runtime.replace_published
    def interrupted_replace(*args):
        raise RuntimeError('synthetic interruption after checkout publication')
    runtime.replace_published = interrupted_replace
    try:
        try:
            provision(interrupted)
        except RuntimeError:
            pass
        else:
            raise AssertionError('fault injection did not interrupt finalization')
    finally:
        runtime.replace_published = original_replace
    pending = runtime.POLICY.parent / 'checkouts/grok/review-a/revdev.json'
    assert json.loads(pending.read_text())['state'] == 'pending'
    denied({**interrupted, 'expectedCommit': '0' * 40})
    denied({**interrupted, 'sourceRef': 'refs/heads/changed'})
    provision(interrupted)
    assert json.loads(pending.read_text())['state'] == 'complete'
    print('PASS native: durable interrupted recovery, unchanged resume request, dirty work retained')

    for change in ({'checkoutId': '../escape'}, {'repository': 'attacker/revdev'},
                   {'bundlePath': '/tmp/source.bundle'}, {'sourceUrl': 'https://attacker.invalid/source.git'},
                   {'expectedCommit': 'df1f144'}):
        denied({**request('revealui-studio/revkit'), **change})
    foreign = runtime.checkout_target('grok', 'revealui-studio/revdev', 'review-a')
    agent('codex', 'from pathlib import Path; import sys; Path(sys.argv[1]).read_bytes()', foreign / 'source.txt', success=False)
    agent('codex', 'from pathlib import Path; import sys; Path(sys.argv[1]).read_bytes()', operator / 'synthetic-personal-token', success=False)
    # Socket is a synthetic root-only canary, never a host daemon mount.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as canary:
        canary.bind('/run/docker.sock')
        os.chmod('/run/docker.sock', 0o600)
        canary.listen(1)
        agent('codex', 'import socket; s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); '
              's.connect("/run/docker.sock")', success=False)
    Path('/run/docker.sock').unlink()
    agent('codex', 'import subprocess,sys; sys.exit(subprocess.run(["/usr/bin/python3","-I",'
          '"/usr/local/lib/revkit/agent-runtime.py","checkout-child-review","grok",'
          '"revealui-studio/revdev","review-a",sys.argv[1],"refs/heads/fixture/review","resume"]).returncode)', commit, success=False)
    agent('codex', 'import subprocess,sys; sys.exit(subprocess.run(["/usr/bin/python3","-I",'
          '"/usr/local/lib/revkit/agent-runtime.py","checkout-provision",sys.argv[1]]).returncode)', fixture / 'request.json', success=False)
    print('PASS native: cross-agent, personal credential, Docker and privileged provisioning denial')

    symlink_parent = runtime.home('claude') / 'revealfleet/.reviews'
    agent('claude', 'from pathlib import Path; import sys; Path(sys.argv[1]).symlink_to(sys.argv[2],target_is_directory=True)',
          symlink_parent, operator)
    denied(request('revealui-studio/revdev', 'claude'))
    print('PASS native: symlink escape denied under the agent kernel principal')
    print(json.dumps({'scope': 'synthetic checkout broker boundary in disposable VM',
                      'bundleSha256': bundle_sha, 'commit': commit,
                      'sourceSha256': policy['sourceSha256'], 'hostActivation': 'held'}))


if __name__ == '__main__':
    main()
