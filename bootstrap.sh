#!/usr/bin/env bash
# bootstrap.sh — cross-platform RevKit bootstrap (macOS + Linux + WSL2).
# Operator machine kit (not a customer runtime): writes sudoers (WSL), sets git config --global core.hooksPath, installs to /usr/local/bin, wires fleet hooks.
#
# Replaces bootstrap-wsl.sh as the universal entry point. Detect-then-dispatch:
# everything that is platform-agnostic runs unconditionally; WSL-only steps are
# gated by revkit_is_wsl; macOS-specific paths are chosen by revkit_is_macos.
#
# Usage:
#   bash bootstrap.sh           # install
#   bash bootstrap.sh --dry-run # preview steps, make no changes

set -euo pipefail

# Text only: generate a closed reviewed transport for independent review.
# A supplied digest is a reviewed external anchor, never self-authentication.
if [ "${1:-}" = "--agent-runtime-reviewed-command" ]; then
  shift
  exec /usr/bin/python3 -I - "$@" <<'PY_REVEALFLEET_COMMAND'
import os
import hashlib
import json
import stat
from pathlib import Path
import re
import shlex
import sys

def require(ok):
    if not ok:
        raise ValueError('revealfleet reviewed command arguments refused')

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()

def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value)
        value[key] = item
    return value

def request_read(path, expected):
    require(re.fullmatch('[a-f0-9]{64}', expected) is not None)
    require(Path(path).is_absolute() and str(Path(path)) == path and '..' not in Path(path).parts)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 512*1024)
        raw = os.pread(fd, 512*1024+1, 0)
        require(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == expected)
    finally:
        os.close(fd)
    value = json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: require(False), parse_float=lambda _: require(False))
    require(type(value) is dict and raw == encoded(value))
    if value.get('mode') == 'registered-lifecycle-code':
        require(set(value) == {'schema','mode','direction','engineSourceSha256','policySha256',
            'operatorUid','operatorGid','operatorHome','transitionNonce','slot','before','after','rollbackOf'} |
            ({'artifactRequestSha256','artifactReceiptSha256'} if value.get('slot')=='daemon' else {'helperBefore','helperAfter'}))
        require(type(value['schema']) is int and value['schema']==(1 if value['slot']=='daemon' else 2) and value['slot'] in {'work-services','daemon'}
                and value['direction'] in {'forward','rollback'})
        require(re.fullmatch('[a-f0-9]{64}',value['engineSourceSha256']) and
                re.fullmatch('[a-f0-9]{64}',value['policySha256']))
        return value
    require(set(value) == {'schema', 'mode', 'direction', 'engineSourceSha256', 'transitionNonce',
        'sourceRoot', 'sourceFiles', 'before', 'after', 'beforeTransport', 'afterTransport', 'rollbackOf'})
    require(type(value['schema']) is int and value['schema'] == 1 and value['mode'] == 'source-only'
            and value['direction'] in {'forward', 'rollback'})
    for state in (value['before'], value['after']):
        require(type(state) is dict and set(state) == {'policy', 'files', 'executableSha256'}
                and type(state['policy']) is dict and type(state['files']) is dict)
        require(hashlib.sha256(json.dumps(state['files'], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                == state['policy']['sourceSha256'])
    require(value['sourceFiles'] == value['after']['files'])
    return value

require(os.getuid() == os.geteuid() != 0)
if sys.argv[1:2] == ['--rollback-request']:
    # Candidate inverse DATA only. The privileged owner independently requires
    # the real immutable forward-completion receipt and its exact current state.
    require(len(sys.argv) == 4)
    original = request_read(sys.argv[2], sys.argv[3])
    require(original['direction'] == 'forward' and original['rollbackOf'] is None)
    if original['mode'] == 'registered-lifecycle-code':
        expected_receipt = {'status':'complete','requestSha256':sys.argv[3],'request':original}
        inverse = {**original,'direction':'rollback','transitionNonce':os.urandom(32).hex(),
            'before':original['after'],'after':original['before'],
            'rollbackOf':hashlib.sha256(encoded(expected_receipt)).hexdigest()}
        if original['slot']=='work-services':
            inverse.update(helperBefore=original['helperAfter'],helperAfter=original['helperBefore'])
        sys.stdout.buffer.write(encoded(inverse));sys.exit(0)
    require(original['engineSourceSha256'] == original['after']['policy']['sourceSha256'])
    expected_receipt = {'status': 'complete', 'requestSha256': sys.argv[3], 'request': original}
    inverse = {**original, 'direction': 'rollback', 'transitionNonce': os.urandom(32).hex(),
        'sourceRoot': '/usr/local/lib/revkit/agent-runtime/' + original['before']['policy']['sourceSha256'],
        'sourceFiles': original['before']['files'], 'before': original['after'], 'after': original['before'],
        'beforeTransport': original['afterTransport'], 'afterTransport': original['beforeTransport'],
        'rollbackOf': hashlib.sha256(encoded(expected_receipt)).hexdigest()}
    sys.stdout.buffer.write(encoded(inverse))
    sys.exit(0)

require(os.getuid() == os.geteuid() != 0 and len(sys.argv) in {9, 12})
source, manifest, manifest_sha, broker_sha, bootstrap_sha, before_broker, before_policy, result = sys.argv[1:9]
operation = ['prepare-plan', 'source-only']
paths = [source, manifest]
digests = [manifest_sha, broker_sha, bootstrap_sha, before_broker, before_policy]
if len(sys.argv) == 12:
    name, request, request_sha = sys.argv[9:]
    require(name in {'checkout-review-provision', 'prepare', 'source-tools'})
    paths.append(request); digests.append(request_sha)
    operation = (['prepare-plan', 'source-tools', request, request_sha]
                 if name == 'source-tools' else [name, request, request_sha])
applying = operation[0] == 'prepare'
if applying: require(result == '-')  # ACK on stdout permits exact-request replay.
else: paths.append(result)
for value in paths:
    require(0 < len(value) <= 4096 and not any(ord(c) < 32 or ord(c) == 127 for c in value))
    path = Path(value)
    require(path.is_absolute() and '..' not in path.parts and str(path) == value and value != '/')
for value in digests:
    require(re.fullmatch('[a-f0-9]{64}', value) is not None)
after_broker, after_policy = before_broker, before_policy
if applying:
    value = request_read(request, request_sha)
    require(value['engineSourceSha256'] == manifest_sha)
    if value['mode'] == 'registered-lifecycle-code':
        require(value['policySha256'] == before_policy)
    else:
        require(value['engineSourceSha256'] == manifest_sha
                and value['before']['files']['shell/lib/agent-runtime.py'] == before_broker
                and hashlib.sha256(encoded(value['before'])).hexdigest() == before_policy)
        after_broker = value['after']['files']['shell/lib/agent-runtime.py']
        after_policy = hashlib.sha256(encoded(value['after'])).hexdigest()
        require(re.fullmatch('[a-f0-9]{64}', after_broker) is not None)
# Capture sudo's caller metadata only after sudo, then clear all other state.
privileged_transport = (
    'import os,sys\n'
    'u=os.environ.get("SUDO_UID", "")\n'
    'if not (os.getuid()==os.geteuid()==0 and 1<=len(u)<=10 and u.isascii() and '
    'u.isdecimal() and u[0]!="0" and int(u)<=4294967294): '
    'raise SystemExit("reviewed transport requires authenticated sudo caller")\n'
    'os.execve("/usr/bin/bash",["/usr/bin/bash","--noprofile","--norc","-p","-s","--",'
    '*sys.argv[1:]],{"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","SUDO_UID":u})\n')
q = shlex.quote
def check(sha, path):
    return "/usr/bin/printf '%s  %s\\n' " + q(sha) + ' ' + q(path) + ' | /usr/bin/sha256sum --check --status'
before_checks = ''; after_checks = ''
for old, new, path in ((before_broker, after_broker, '/usr/local/lib/revkit/agent-runtime.py'),
                       (before_policy, after_policy, '/etc/revealfleet/agents/runtime.json')):
    # Only root's exact journal/receipt can authorize a partially applied or
    # completed replay; these two pinned hashes merely admit it to that owner.
    before_checks += '  ' + check(old, path) + (' || ' + check(new, path) if applying and old != new else '') + ' || exit 1\n'
    after_checks += '  ' + check(new, path) + ' || exit 1\n'
command = (
    '(\n  set -euo pipefail\n  set +a\n  set -o noclobber\n  umask 077\n' + before_checks +
    '  export -n REVEALFLEET_REVIEWED_BOOTSTRAP_BASE64 REVEALFLEET_REVIEWED_BOOTSTRAP_SHA256 || exit 1\n' +
    '  REVEALFLEET_REVIEWED_BOOTSTRAP_BASE64=$(/usr/bin/head -c 131073 -- ' + q(str(Path(source) / 'bootstrap.sh')) +
    ' | /usr/bin/base64 -w0) || exit 1\n' +
    '  REVEALFLEET_REVIEWED_BOOTSTRAP_SHA256=$(/usr/bin/base64 --decode <<< "$REVEALFLEET_REVIEWED_BOOTSTRAP_BASE64" | /usr/bin/sha256sum | /usr/bin/cut -d \' \' -f 1) || exit 1\n' +
    '  test "$REVEALFLEET_REVIEWED_BOOTSTRAP_SHA256" = ' + q(bootstrap_sha) + ' || exit 1\n' +
    '  /usr/bin/base64 --decode <<< "$REVEALFLEET_REVIEWED_BOOTSTRAP_BASE64" |\n' +
    '    /usr/bin/sudo -n /usr/bin/python3 -I -c ' + q(privileged_transport) + ' \\\n' +
    '      --agent-runtime-reviewed-stdin \\\n' +
    '      ' + q(source) + ' \\\n' +
    '      ' + q(manifest) + ' \\\n' +
    '      ' + q(manifest_sha) + ' \\\n' +
    '      ' + q(broker_sha) + ' \\\n' +
    '      ' + shlex.join(operation) + ('' if applying else ' > ' + q(result)) + ' || exit 1\n' + after_checks + ')\n')
sys.stdout.write(command)
PY_REVEALFLEET_COMMAND
fi

# Principal provisioning is an exclusive maintained bootstrap mode. It must
# precede operator installation, shell changes and personal-store attachment.
# Exclusive digest-pinned source intake. The caller transports the reviewed
# bootstrap bytes to a clean privileged Bash; no ordinary host setup runs.
if [ "${1:-}" = "--agent-runtime-reviewed" ] || [ "${1:-}" = "--agent-runtime-reviewed-stdin" ]; then
  if [ "$1" = "--agent-runtime-reviewed-stdin" ]; then
    # Drain the complete verified stdin script before exclusive exec; otherwise
    # a successful operation can leave its upstream transport with SIGPIPE.
    /usr/bin/cat >/dev/null
  fi
  shift
  exec /usr/bin/python3 -I - "$@" <<'PY_REVEALFLEET_RUNTIME'
# Maintained bootstrap's privileged source intake. Never import candidate code
# until complete hash-reviewed source is in immutable root custody.
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

CUSTODY = Path('/usr/local/lib/revkit/agent-runtime')
COMPONENTS = Path('/usr/local/lib/revkit/agent-runtime-components')
NATIVE_FIRMWARE = Path('/usr/share/seabios/bios-256k.bin')
NATIVE_FIRMWARE_SHA = '1a9ea4f17bcfb27bda5728e2c21d9fa074cf7947b9b4910bb28213a735c96735'
BROKER_NAME = 'shell/lib/agent-runtime.py'
REQUIRED = {'bootstrap.sh', BROKER_NAME, 'shell/grok-home/AGENTS.md',
            *{'shell/bin/' + name for name in ('rfc.sh', 'rfx.sh', 'rfg.sh',
                'revealui-mcp-mint.sh', 'revealui-mcp-smoke.sh')}}
FILE_LIMIT = 1024 * 1024
TOTAL_LIMIT = 16 * 1024 * 1024
MANIFEST_LIMIT = 256 * 1024
# Closed relocated public runtime DATA, not execution or loader admission.
# Supplier bytes and normal import/getpath semantics are reviewed separately.
NATIVE_PYTHON_PROFILE_SHA = 'abb87d1799162900700f796c4b7f860ab343a6f3bc30052b3bb04ce9c9dd3a0c'
NATIVE_PYTHON_PROFILE = {'abi': 'cpython-312-x86_64-linux-gnu',
 'files': {'bin/python3.12': {'kind': 'interpreter',
                              'mode': 493,
                              'sha256': 'e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f',
                              'size': 8020928,
                              'sourceMode': 493,
                              'sourcePath': '/usr/bin/python3.12'},
           'lib/python3.12/_compression.py': {'kind': 'source',
                                              'mode': 420,
                                              'sha256': '3ad5d60627477a60939ee44fc1bb3a05dbe8fb52f0f75039b8f5d8f1a278b981',
                                              'size': 5681,
                                              'sourceMode': 420,
                                              'sourcePath': '/usr/lib/python3.12/_compression.py'},
           'lib/python3.12/_weakrefset.py': {'kind': 'source',
                                             'mode': 420,
                                             'sha256': '91895a451d06e9f521a1171b31b9b19bc9740f35af00d4fa106338ab7167c9ac',
                                             'size': 5893,
                                             'sourceMode': 420,
                                             'sourcePath': '/usr/lib/python3.12/_weakrefset.py'},
           'lib/python3.12/argparse.py': {'kind': 'source',
                                          'mode': 420,
                                          'sha256': '29395feb61bc376ca4ff9d44069af8d914ec2a1f25a4bd7978f6e2afef5bc07f',
                                          'size': 101750,
                                          'sourceMode': 420,
                                          'sourcePath': '/usr/lib/python3.12/argparse.py'},
           'lib/python3.12/ast.py': {'kind': 'source',
                                     'mode': 420,
                                     'sha256': 'd16626aa5c054bcc45221e56f84e55051b046caf0f8be1fe4902ea71534fb735',
                                     'size': 64260,
                                     'sourceMode': 420,
                                     'sourcePath': '/usr/lib/python3.12/ast.py'},
           'lib/python3.12/base64.py': {'kind': 'source',
                                        'mode': 420,
                                        'sha256': '65c70b5b6361c6f7a71ecc2df0f55315474b669221dd8d81d7c1ae8d56748ada',
                                        'size': 20602,
                                        'sourceMode': 493,
                                        'sourcePath': '/usr/lib/python3.12/base64.py'},
           'lib/python3.12/bisect.py': {'kind': 'source',
                                        'mode': 420,
                                        'sha256': 'f1cf7b85fc36b5da249813fc5ab97d9464f8cc1bc817f7146206fa2713e35999',
                                        'size': 3423,
                                        'sourceMode': 420,
                                        'sourcePath': '/usr/lib/python3.12/bisect.py'},
           'lib/python3.12/bz2.py': {'kind': 'source',
                                     'mode': 420,
                                     'sha256': '76ab3252924e71e859d7d90e8d3db13b6554975cfcac0fdadced4de7f8779330',
                                     'size': 11847,
                                     'sourceMode': 420,
                                     'sourcePath': '/usr/lib/python3.12/bz2.py'},
           'lib/python3.12/calendar.py': {'kind': 'source',
                                          'mode': 420,
                                          'sha256': 'fb3fbcc0a0c8f33941153c425e5c39aedae687c86fcb001bf3a9526a9584459c',
                                          'size': 25418,
                                          'sourceMode': 420,
                                          'sourcePath': '/usr/lib/python3.12/calendar.py'},
           'lib/python3.12/collections/__init__.py': {'kind': 'source',
                                                      'mode': 420,
                                                      'sha256': '0af967cd58036507b3d0fbc33b7a996c61dbb52a94b0b738c8bef12cd4cc7dd4',
                                                      'size': 52378,
                                                      'sourceMode': 420,
                                                      'sourcePath': '/usr/lib/python3.12/collections/__init__.py'},
           'lib/python3.12/collections/abc.py': {'kind': 'source',
                                                 'mode': 420,
                                                 'sha256': '9cb4208f99128a0489b6c8e6c61637617dd7d4250c59e065491957eda084dd10',
                                                 'size': 119,
                                                 'sourceMode': 420,
                                                 'sourcePath': '/usr/lib/python3.12/collections/abc.py'},
           'lib/python3.12/contextlib.py': {'kind': 'source',
                                            'mode': 420,
                                            'sha256': '8b7a477f978a8532852fd81e241c78182516bc4975d672d580a5848a76e11eb6',
                                            'size': 27637,
                                            'sourceMode': 420,
                                            'sourcePath': '/usr/lib/python3.12/contextlib.py'},
           'lib/python3.12/copy.py': {'kind': 'source',
                                      'mode': 420,
                                      'sha256': 'cbd25547933176fcf6bb05c2adc9f4796d15ac20b9b82dcf890daea7203daeab',
                                      'size': 8412,
                                      'sourceMode': 420,
                                      'sourcePath': '/usr/lib/python3.12/copy.py'},
           'lib/python3.12/copyreg.py': {'kind': 'source',
                                         'mode': 420,
                                         'sha256': 'c8eda41f05c6bf95a4da4726a530409d2485ae060b8d019b3a8034389a15d3e9',
                                         'size': 7614,
                                         'sourceMode': 420,
                                         'sourcePath': '/usr/lib/python3.12/copyreg.py'},
           'lib/python3.12/ctypes/__init__.py': {'kind': 'source',
                                                 'mode': 420,
                                                 'sha256': '0782592567ad71097198a3afe985ac3e2ea0b9b5e75452402c9460c89a86318a',
                                                 'size': 18182,
                                                 'sourceMode': 420,
                                                 'sourcePath': '/usr/lib/python3.12/ctypes/__init__.py'},
           'lib/python3.12/ctypes/_endian.py': {'kind': 'source',
                                                'mode': 420,
                                                'sha256': 'c5d692bdce10dfee242752620061bab684633bc72445a3def484961ef1bdbf3a',
                                                'size': 2535,
                                                'sourceMode': 420,
                                                'sourcePath': '/usr/lib/python3.12/ctypes/_endian.py'},
           'lib/python3.12/datetime.py': {'kind': 'source',
                                          'mode': 420,
                                          'sha256': 'ef20dc6b3554cd585dddffdc573f1f9a7a54c522f2a3fb4576c44edbb1e14238',
                                          'size': 268,
                                          'sourceMode': 420,
                                          'sourcePath': '/usr/lib/python3.12/datetime.py'},
           'lib/python3.12/email/__init__.py': {'kind': 'source',
                                                'mode': 420,
                                                'sha256': 'e4f46e3414c4602c9abb8b404a45e84412fc49dbe38a3d163f9575132dc7c93e',
                                                'size': 1764,
                                                'sourceMode': 420,
                                                'sourcePath': '/usr/lib/python3.12/email/__init__.py'},
           'lib/python3.12/email/_encoded_words.py': {'kind': 'source',
                                                      'mode': 420,
                                                      'sha256': '4178321600c0a19ca04cfe8542ce44487f339d15d89a473b58cea63c0b230217',
                                                      'size': 8541,
                                                      'sourceMode': 420,
                                                      'sourcePath': '/usr/lib/python3.12/email/_encoded_words.py'},
           'lib/python3.12/email/_parseaddr.py': {'kind': 'source',
                                                  'mode': 420,
                                                  'sha256': '4308932872acbf4a674312a45a49b870e48026e3dfedc878ee2f512ddf2f30ba',
                                                  'size': 17821,
                                                  'sourceMode': 420,
                                                  'sourcePath': '/usr/lib/python3.12/email/_parseaddr.py'},
           'lib/python3.12/email/_policybase.py': {'kind': 'source',
                                                   'mode': 420,
                                                   'sha256': '3db4bf3be5bdba13ab9a78ce30784c330d6dbc657b4e9142210dc8b264cfd424',
                                                   'size': 15534,
                                                   'sourceMode': 420,
                                                   'sourcePath': '/usr/lib/python3.12/email/_policybase.py'},
           'lib/python3.12/email/base64mime.py': {'kind': 'source',
                                                  'mode': 420,
                                                  'sha256': 'e2b4b87a5f42a8c5780e343f675513bbcc6abdd23fa14f8f1a7d4f7d72304770',
                                                  'size': 3551,
                                                  'sourceMode': 420,
                                                  'sourcePath': '/usr/lib/python3.12/email/base64mime.py'},
           'lib/python3.12/email/charset.py': {'kind': 'source',
                                               'mode': 420,
                                               'sha256': 'a90653f13a4dc5eb3205079dda1d62561a8bf9a7b45585f5dbf90aa31a966680',
                                               'size': 17063,
                                               'sourceMode': 420,
                                               'sourcePath': '/usr/lib/python3.12/email/charset.py'},
           'lib/python3.12/email/encoders.py': {'kind': 'source',
                                                'mode': 420,
                                                'sha256': '690b275529788cc48e8f541a2aef321dc31e92f75764ac7924896db72d8a9555',
                                                'size': 1778,
                                                'sourceMode': 420,
                                                'sourcePath': '/usr/lib/python3.12/email/encoders.py'},
           'lib/python3.12/email/errors.py': {'kind': 'source',
                                              'mode': 420,
                                              'sha256': 'dbfb4bbfc85e9d556d3385dc6356518846d8a122bc643b171ea61b6e8dc42c8b',
                                              'size': 3814,
                                              'sourceMode': 420,
                                              'sourcePath': '/usr/lib/python3.12/email/errors.py'},
           'lib/python3.12/email/feedparser.py': {'kind': 'source',
                                                  'mode': 420,
                                                  'sha256': '6046239fcdd6977d1c25841581cabedaeec8046cc5fedcb8ff2d6450a36442bd',
                                                  'size': 22796,
                                                  'sourceMode': 420,
                                                  'sourcePath': '/usr/lib/python3.12/email/feedparser.py'},
           'lib/python3.12/email/header.py': {'kind': 'source',
                                              'mode': 420,
                                              'sha256': '4d9baa908ad5288dd8fad8cf20b3802ffac77ba1642727804a633b201c56e5ca',
                                              'size': 24092,
                                              'sourceMode': 420,
                                              'sourcePath': '/usr/lib/python3.12/email/header.py'},
           'lib/python3.12/email/iterators.py': {'kind': 'source',
                                                 'mode': 420,
                                                 'sha256': '1080a2d03779176d6d45f6ecd976dbe69f5579f7e4e83b75224c3f92fd258102',
                                                 'size': 2129,
                                                 'sourceMode': 420,
                                                 'sourcePath': '/usr/lib/python3.12/email/iterators.py'},
           'lib/python3.12/email/message.py': {'kind': 'source',
                                               'mode': 420,
                                               'sha256': '5dca7305c5218c06527d699e6b526eaf0c34bb6c2dda155d4e7f0815429e677c',
                                               'size': 48110,
                                               'sourceMode': 420,
                                               'sourcePath': '/usr/lib/python3.12/email/message.py'},
           'lib/python3.12/email/parser.py': {'kind': 'source',
                                              'mode': 420,
                                              'sha256': '88890ea9994c55ff7d6c1fd570fece2785f51ed407ee95df4aff946e250bcd66',
                                              'size': 4975,
                                              'sourceMode': 420,
                                              'sourcePath': '/usr/lib/python3.12/email/parser.py'},
           'lib/python3.12/email/quoprimime.py': {'kind': 'source',
                                                  'mode': 420,
                                                  'sha256': '77b454bd3ba3b5e3776be28ae3a0fd8de5d1e50d5b8ee10dd539c37c2bd68082',
                                                  'size': 9864,
                                                  'sourceMode': 420,
                                                  'sourcePath': '/usr/lib/python3.12/email/quoprimime.py'},
           'lib/python3.12/email/utils.py': {'kind': 'source',
                                             'mode': 420,
                                             'sha256': '3952883e261b8d7b6873001047f838c88cee6dfbba10df537a9c07eb2e7d66ad',
                                             'size': 16071,
                                             'sourceMode': 420,
                                             'sourcePath': '/usr/lib/python3.12/email/utils.py'},
           'lib/python3.12/encodings/__init__.py': {'kind': 'source',
                                                    'mode': 420,
                                                    'sha256': '78c4744d407690f321565488710b5aaf6486b5afa8d185637aa1e7633ab59cd8',
                                                    'size': 5884,
                                                    'sourceMode': 420,
                                                    'sourcePath': '/usr/lib/python3.12/encodings/__init__.py'},
           'lib/python3.12/encodings/aliases.py': {'kind': 'source',
                                                   'mode': 420,
                                                   'sha256': '6fdcc49ba23a0203ae6cf28e608f8e6297d7c4d77d52e651db3cb49b9564c6d2',
                                                   'size': 15677,
                                                   'sourceMode': 420,
                                                   'sourcePath': '/usr/lib/python3.12/encodings/aliases.py'},
           'lib/python3.12/encodings/utf_8.py': {'kind': 'source',
                                                 'mode': 420,
                                                 'sha256': 'ba0cac060269583523ca9506473a755203037c57d466a11aa89a30a5f6756f3d',
                                                 'size': 1005,
                                                 'sourceMode': 420,
                                                 'sourcePath': '/usr/lib/python3.12/encodings/utf_8.py'},
           'lib/python3.12/enum.py': {'kind': 'source',
                                      'mode': 420,
                                      'sha256': 'c8ead615c159598370295649eb296819ad4b40d50b200c4fec2d4269bf7af9ae',
                                      'size': 81636,
                                      'sourceMode': 420,
                                      'sourcePath': '/usr/lib/python3.12/enum.py'},
           'lib/python3.12/fnmatch.py': {'kind': 'source',
                                         'mode': 420,
                                         'sha256': '6683da36e47af523f3f41e18ad244d837783e19e98911cc0b7415dea81494ebc',
                                         'size': 5999,
                                         'sourceMode': 420,
                                         'sourcePath': '/usr/lib/python3.12/fnmatch.py'},
           'lib/python3.12/functools.py': {'kind': 'source',
                                           'mode': 420,
                                           'sha256': 'cca971c456e1bec8b751aecdf41466f34dbf72321ee0840627280ba2ccf9d033',
                                           'size': 38126,
                                           'sourceMode': 420,
                                           'sourcePath': '/usr/lib/python3.12/functools.py'},
           'lib/python3.12/gettext.py': {'kind': 'source',
                                         'mode': 420,
                                         'sha256': '1cc6fd33bdce3bb29c0c37ec9a2f5bf15a315e9776b329247e6675c028a8af39',
                                         'size': 21747,
                                         'sourceMode': 420,
                                         'sourcePath': '/usr/lib/python3.12/gettext.py'},
           'lib/python3.12/hashlib.py': {'kind': 'source',
                                         'mode': 420,
                                         'sha256': '6dbdebf270868b391080e21dc9687eddfaf321c965ad979f68d3f5c423c613ab',
                                         'size': 9349,
                                         'sourceMode': 420,
                                         'sourcePath': '/usr/lib/python3.12/hashlib.py'},
           'lib/python3.12/hmac.py': {'kind': 'source',
                                      'mode': 420,
                                      'sha256': '7facd1330e5487ed995eda5c8619df0d3e32f69cb619f97662372fb76325746e',
                                      'size': 7716,
                                      'sourceMode': 420,
                                      'sourcePath': '/usr/lib/python3.12/hmac.py'},
           'lib/python3.12/http/__init__.py': {'kind': 'source',
                                               'mode': 420,
                                               'sha256': '17f4f6832cfc84b5b9600414bab80b77e67ccb611bdfed10a3f2beca9d0d568b',
                                               'size': 8308,
                                               'sourceMode': 420,
                                               'sourcePath': '/usr/lib/python3.12/http/__init__.py'},
           'lib/python3.12/http/client.py': {'kind': 'source',
                                             'mode': 420,
                                             'sha256': '0242200eed2aa47dc2723c99605055c9b792dc197ab36884db0a193772ba99d1',
                                             'size': 58537,
                                             'sourceMode': 420,
                                             'sourcePath': '/usr/lib/python3.12/http/client.py'},
           'lib/python3.12/importlib/__init__.py': {'kind': 'source',
                                                    'mode': 420,
                                                    'sha256': 'c9e1b3dbc619ac31e7017ac43668a20200872c1c0e79ae379c0dab6ed399b730',
                                                    'size': 4774,
                                                    'sourceMode': 420,
                                                    'sourcePath': '/usr/lib/python3.12/importlib/__init__.py'},
           'lib/python3.12/ipaddress.py': {'kind': 'source',
                                           'mode': 420,
                                           'sha256': 'cc9831e239bd81c1480a12733bded744002d93815fd0d083c77aea348c956e67',
                                           'size': 78294,
                                           'sourceMode': 420,
                                           'sourcePath': '/usr/lib/python3.12/ipaddress.py'},
           'lib/python3.12/json/__init__.py': {'kind': 'source',
                                               'mode': 420,
                                               'sha256': 'd5d41e2c29049515d295d81a6d40b4890fbec8d8482cfb401630f8ef2f77e4d5',
                                               'size': 14020,
                                               'sourceMode': 420,
                                               'sourcePath': '/usr/lib/python3.12/json/__init__.py'},
           'lib/python3.12/json/decoder.py': {'kind': 'source',
                                              'mode': 420,
                                              'sha256': '9f02654649816145bc76f8c210a5fe3ba1de142d4d97a1c93105732e747c285b',
                                              'size': 12473,
                                              'sourceMode': 420,
                                              'sourcePath': '/usr/lib/python3.12/json/decoder.py'},
           'lib/python3.12/json/encoder.py': {'kind': 'source',
                                              'mode': 420,
                                              'sha256': 'af7bd40a0d0d0a3e726a9b4b3a2a543019f6ab97a340d0162a9c29ca9da97869',
                                              'size': 16070,
                                              'sourceMode': 420,
                                              'sourcePath': '/usr/lib/python3.12/json/encoder.py'},
           'lib/python3.12/json/scanner.py': {'kind': 'source',
                                              'mode': 420,
                                              'sha256': '8604d9d03786d0d509abb49e9f069337278ea988c244069ae8ca2c89acc2cb08',
                                              'size': 2425,
                                              'sourceMode': 420,
                                              'sourcePath': '/usr/lib/python3.12/json/scanner.py'},
           'lib/python3.12/keyword.py': {'kind': 'source',
                                         'mode': 420,
                                         'sha256': '18c2be738c04ad20ad375f6a71db34b3823c7f40b0340f5294d0e89f3c9b093b',
                                         'size': 1073,
                                         'sourceMode': 420,
                                         'sourcePath': '/usr/lib/python3.12/keyword.py'},
           'lib/python3.12/lib-dynload/_bz2.cpython-312-x86_64-linux-gnu.so': {'kind': 'extension',
                                                                               'mode': 420,
                                                                               'sha256': 'eff8df23cdc54d38ce9ca600d07c21ccfd7f22bd52a0720e599e6828d3e2eb76',
                                                                               'size': 32112,
                                                                               'sourceMode': 420,
                                                                               'sourcePath': '/usr/lib/python3.12/lib-dynload/_bz2.cpython-312-x86_64-linux-gnu.so'},
           'lib/python3.12/lib-dynload/_ctypes.cpython-312-x86_64-linux-gnu.so': {'kind': 'extension',
                                                                                  'mode': 420,
                                                                                  'sha256': 'aad3e24f186e6c0a1c7efa8f16004f951f527db86f6451d30118657384a456c1',
                                                                                  'size': 137968,
                                                                                  'sourceMode': 420,
                                                                                  'sourcePath': '/usr/lib/python3.12/lib-dynload/_ctypes.cpython-312-x86_64-linux-gnu.so'},
           'lib/python3.12/lib-dynload/_hashlib.cpython-312-x86_64-linux-gnu.so': {'kind': 'extension',
                                                                                   'mode': 420,
                                                                                   'sha256': '8dc6cda6dd9495b95a2bfb5b26e8cf06b72f36dc0213d958b9277a958287f0fe',
                                                                                   'size': 64368,
                                                                                   'sourceMode': 420,
                                                                                   'sourcePath': '/usr/lib/python3.12/lib-dynload/_hashlib.cpython-312-x86_64-linux-gnu.so'},
           'lib/python3.12/lib-dynload/_json.cpython-312-x86_64-linux-gnu.so': {'kind': 'extension',
                                                                                'mode': 420,
                                                                                'sha256': 'ca8e35c58f7bc8e27258c4af43651c941413bc6318903621253485b0395758a3',
                                                                                'size': 48952,
                                                                                'sourceMode': 420,
                                                                                'sourcePath': '/usr/lib/python3.12/lib-dynload/_json.cpython-312-x86_64-linux-gnu.so'},
           'lib/python3.12/lib-dynload/_lzma.cpython-312-x86_64-linux-gnu.so': {'kind': 'extension',
                                                                                'mode': 420,
                                                                                'sha256': 'cb298120e40f064dc047e638d911f8b3b0abf625bf1d6bd07902b46efd820fd7',
                                                                                'size': 49256,
                                                                                'sourceMode': 420,
                                                                                'sourcePath': '/usr/lib/python3.12/lib-dynload/_lzma.cpython-312-x86_64-linux-gnu.so'},
           'lib/python3.12/lib-dynload/_ssl.cpython-312-x86_64-linux-gnu.so': {'kind': 'extension',
                                                                               'mode': 420,
                                                                               'sha256': '80c755c80688b92e0f32af9168a605f1283256077f35d30f6cf518252f2a6660',
                                                                               'size': 221360,
                                                                               'sourceMode': 420,
                                                                               'sourcePath': '/usr/lib/python3.12/lib-dynload/_ssl.cpython-312-x86_64-linux-gnu.so'},
           'lib/python3.12/locale.py': {'kind': 'source',
                                        'mode': 420,
                                        'sha256': 'd1134b7212bad37b7b81339061dc37a19a194aa183ec2cb60412cf365993b151',
                                        'size': 78562,
                                        'sourceMode': 420,
                                        'sourcePath': '/usr/lib/python3.12/locale.py'},
           'lib/python3.12/lzma.py': {'kind': 'source',
                                      'mode': 420,
                                      'sha256': '58fb9d2fdc8a8af7b25e218f17ea3b51bdfa53bdf40f440ab33c605974ca5c2e',
                                      'size': 13277,
                                      'sourceMode': 420,
                                      'sourcePath': '/usr/lib/python3.12/lzma.py'},
           'lib/python3.12/operator.py': {'kind': 'source',
                                          'mode': 420,
                                          'sha256': 'b2af20f67667203c1730e686cc5d0427becc94db4c97f1d3efe3ed2158473f6a',
                                          'size': 10965,
                                          'sourceMode': 420,
                                          'sourcePath': '/usr/lib/python3.12/operator.py'},
           'lib/python3.12/os.py': {'kind': 'source',
                                    'mode': 420,
                                    'sha256': '316d1b7307fd851bded3423c9d437e0a383c725d993f0fcff2e8b749fe560b62',
                                    'size': 39786,
                                    'sourceMode': 420,
                                    'sourcePath': '/usr/lib/python3.12/os.py'},
           'lib/python3.12/pathlib.py': {'kind': 'source',
                                         'mode': 420,
                                         'sha256': 'b43e134bf7479759838b4ecec3d78e0e67fdfde2d671c5c2d7886a47da93885d',
                                         'size': 51153,
                                         'sourceMode': 420,
                                         'sourcePath': '/usr/lib/python3.12/pathlib.py'},
           'lib/python3.12/platform.py': {'kind': 'source',
                                          'mode': 420,
                                          'sha256': 'ed0defe8ff7c116710493ffd099b566d3de686ab1b431a3d5401056798e59341',
                                          'size': 43331,
                                          'sourceMode': 493,
                                          'sourcePath': '/usr/lib/python3.12/platform.py'},
           'lib/python3.12/quopri.py': {'kind': 'source',
                                        'mode': 420,
                                        'sha256': 'e808f1327b86800e6fcabf98bc194733dbd4348c06d92e8fc9c39829ed477c3b',
                                        'size': 7183,
                                        'sourceMode': 493,
                                        'sourcePath': '/usr/lib/python3.12/quopri.py'},
           'lib/python3.12/random.py': {'kind': 'source',
                                        'mode': 420,
                                        'sha256': '0693d4ded36916f5b07d6c395cc331dbf1011bb70e90daaa29eaa32490a09425',
                                        'size': 34683,
                                        'sourceMode': 420,
                                        'sourcePath': '/usr/lib/python3.12/random.py'},
           'lib/python3.12/re/__init__.py': {'kind': 'source',
                                             'mode': 420,
                                             'sha256': '8ff3c37c63b917fcf8dc8d50993a502292a3dc159e41de4f4018c72a53d1c07b',
                                             'size': 16315,
                                             'sourceMode': 420,
                                             'sourcePath': '/usr/lib/python3.12/re/__init__.py'},
           'lib/python3.12/re/_casefix.py': {'kind': 'source',
                                             'mode': 420,
                                             'sha256': '41572ac50cf96b04496e676d8a6708898bb8e752e06dad34ed4c50c5d8f1fe40',
                                             'size': 5446,
                                             'sourceMode': 420,
                                             'sourcePath': '/usr/lib/python3.12/re/_casefix.py'},
           'lib/python3.12/re/_compiler.py': {'kind': 'source',
                                              'mode': 420,
                                              'sha256': 'c05067f8bfa4c13cbbf1eedc4d5cafc9b621bcb6ebc5771ba0518a18095af15a',
                                              'size': 26089,
                                              'sourceMode': 420,
                                              'sourcePath': '/usr/lib/python3.12/re/_compiler.py'},
           'lib/python3.12/re/_constants.py': {'kind': 'source',
                                               'mode': 420,
                                               'sha256': 'fa4fdb200f238f9e7817b63892b0d69833d8165134801e775e10cc113348a375',
                                               'size': 5930,
                                               'sourceMode': 420,
                                               'sourcePath': '/usr/lib/python3.12/re/_constants.py'},
           'lib/python3.12/re/_parser.py': {'kind': 'source',
                                            'mode': 420,
                                            'sha256': 'a51a85b37cf3f44ba7ff25754da5f31306e4ccfa6eb3c017f9d37bdf4e770840',
                                            'size': 41201,
                                            'sourceMode': 420,
                                            'sourcePath': '/usr/lib/python3.12/re/_parser.py'},
           'lib/python3.12/reprlib.py': {'kind': 'source',
                                         'mode': 420,
                                         'sha256': '8da31054076803065758311f54b18b8a616824941977d907dc3ee729228e9015',
                                         'size': 6569,
                                         'sourceMode': 420,
                                         'sourcePath': '/usr/lib/python3.12/reprlib.py'},
           'lib/python3.12/secrets.py': {'kind': 'source',
                                         'mode': 420,
                                         'sha256': '277000574358a6ecda4bb40e73332ae81a3bc1c8e1fa36f50e5c6a7d4d3f0f17',
                                         'size': 1984,
                                         'sourceMode': 420,
                                         'sourcePath': '/usr/lib/python3.12/secrets.py'},
           'lib/python3.12/selectors.py': {'kind': 'source',
                                           'mode': 420,
                                           'sha256': '1eeb102373e18c96311203f30c516e785bd8642275aa0bd66e43a284c9692385',
                                           'size': 19671,
                                           'sourceMode': 420,
                                           'sourcePath': '/usr/lib/python3.12/selectors.py'},
           'lib/python3.12/shutil.py': {'kind': 'source',
                                        'mode': 420,
                                        'sha256': '819e518cb7a539d09b2526138015541b34d2646afb9c2f6ae4ffd476d6a0fcf4',
                                        'size': 58120,
                                        'sourceMode': 420,
                                        'sourcePath': '/usr/lib/python3.12/shutil.py'},
           'lib/python3.12/signal.py': {'kind': 'source',
                                        'mode': 420,
                                        'sha256': '0363c964c90ac0b3e515de5749205e6e6454051a1211058375d84d91eab6071a',
                                        'size': 2495,
                                        'sourceMode': 420,
                                        'sourcePath': '/usr/lib/python3.12/signal.py'},
           'lib/python3.12/socket.py': {'kind': 'source',
                                        'mode': 420,
                                        'sha256': 'b59366f7c35583a274c8031351c146d9c64c4e680adf45d99a3335536a20a6cc',
                                        'size': 37411,
                                        'sourceMode': 420,
                                        'sourcePath': '/usr/lib/python3.12/socket.py'},
           'lib/python3.12/ssl.py': {'kind': 'source',
                                     'mode': 420,
                                     'sha256': 'ca7dd38c7d39af5112b9669abffcef3f1bb374fb8fa0a2cd071aea09fce203da',
                                     'size': 50822,
                                     'sourceMode': 420,
                                     'sourcePath': '/usr/lib/python3.12/ssl.py'},
           'lib/python3.12/string.py': {'kind': 'source',
                                        'mode': 420,
                                        'sha256': '24aeae1f0526250f442022022bf98df9a823b1cb330543ee79e70e44907462e9',
                                        'size': 11786,
                                        'sourceMode': 420,
                                        'sourcePath': '/usr/lib/python3.12/string.py'},
           'lib/python3.12/struct.py': {'kind': 'source',
                                        'mode': 420,
                                        'sha256': '9c231f9497caf513a22dee8f790b07f969b0e45854a0bdd6dd84b492e08c2856',
                                        'size': 257,
                                        'sourceMode': 420,
                                        'sourcePath': '/usr/lib/python3.12/struct.py'},
           'lib/python3.12/subprocess.py': {'kind': 'source',
                                            'mode': 420,
                                            'sha256': 'baa9f9138d8d20df6284f67e7d2e790f847f65e2c5370de322d54cccd737f2d9',
                                            'size': 88725,
                                            'sourceMode': 420,
                                            'sourcePath': '/usr/lib/python3.12/subprocess.py'},
           'lib/python3.12/tarfile.py': {'kind': 'source',
                                         'mode': 420,
                                         'sha256': '664f862558196d80a46663a81bc16cd51061ccec6c1fdda5950a106e97e12512',
                                         'size': 113907,
                                         'sourceMode': 493,
                                         'sourcePath': '/usr/lib/python3.12/tarfile.py'},
           'lib/python3.12/tempfile.py': {'kind': 'source',
                                          'mode': 420,
                                          'sha256': '8c8033ed1426ace79e07a6608887d2a1694d817d63d61b04c3d59339f24b4269',
                                          'size': 37334,
                                          'sourceMode': 420,
                                          'sourcePath': '/usr/lib/python3.12/tempfile.py'},
           'lib/python3.12/threading.py': {'kind': 'source',
                                           'mode': 420,
                                           'sha256': '8273b4cf5b6f274b4993f5cae08634dd272c6952af9867ff9aa13ed446f1549b',
                                           'size': 60123,
                                           'sourceMode': 420,
                                           'sourcePath': '/usr/lib/python3.12/threading.py'},
           'lib/python3.12/types.py': {'kind': 'source',
                                       'mode': 420,
                                       'sha256': '345474ef027a1273f353da9bdc1f7c18f65335e72e681bcc0376774cc51f2405',
                                       'size': 10993,
                                       'sourceMode': 420,
                                       'sourcePath': '/usr/lib/python3.12/types.py'},
           'lib/python3.12/urllib/__init__.py': {'kind': 'source',
                                                 'mode': 420,
                                                 'sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
                                                 'size': 0,
                                                 'sourceMode': 420,
                                                 'sourcePath': '/usr/lib/python3.12/urllib/__init__.py'},
           'lib/python3.12/urllib/error.py': {'kind': 'source',
                                              'mode': 420,
                                              'sha256': 'd12b3cc66af3f42a8ebe63e1c91d24f92c6237b6a93a3702938dffabd812d77b',
                                              'size': 2415,
                                              'sourceMode': 420,
                                              'sourcePath': '/usr/lib/python3.12/urllib/error.py'},
           'lib/python3.12/urllib/parse.py': {'kind': 'source',
                                              'mode': 420,
                                              'sha256': 'a67b5694763137dbac085adbf0c22821d435ec8ca22d3bd3786d2c9f4ee748d5',
                                              'size': 45591,
                                              'sourceMode': 420,
                                              'sourcePath': '/usr/lib/python3.12/urllib/parse.py'},
           'lib/python3.12/urllib/request.py': {'kind': 'source',
                                                'mode': 420,
                                                'sha256': '96ae4b051b87eb7694da24f5fa75bf3931486b49b755699934bf15ab0ca5829d',
                                                'size': 103013,
                                                'sourceMode': 420,
                                                'sourcePath': '/usr/lib/python3.12/urllib/request.py'},
           'lib/python3.12/urllib/response.py': {'kind': 'source',
                                                 'mode': 420,
                                                 'sha256': '7e6c3b6d7a95f0d74f5968f51a87adae8a51bf42390cdfec98c7a99203e7bb76',
                                                 'size': 2361,
                                                 'sourceMode': 420,
                                                 'sourcePath': '/usr/lib/python3.12/urllib/response.py'},
           'lib/python3.12/warnings.py': {'kind': 'source',
                                          'mode': 420,
                                          'sha256': '8eb1bb88d0beb82ebecfe7ee5cf54ed9b77b4a7acee1989e392a65de42017c49',
                                          'size': 21760,
                                          'sourceMode': 420,
                                          'sourcePath': '/usr/lib/python3.12/warnings.py'},
           'lib/python3.12/weakref.py': {'kind': 'source',
                                         'mode': 420,
                                         'sha256': '56f8d313fb74019e53eb9287400702fbce788b7fe30e097b0b6e06296f3f080c',
                                         'size': 21513,
                                         'sourceMode': 420,
                                         'sourcePath': '/usr/lib/python3.12/weakref.py'}},
 'kind': 'native-review-python-runtime',
 'schema': 1}
NATIVE_BROKER_FILES = REQUIRED | {'shell/lib/' + name for name in (
    'fleet-root.sh', 'grok-attach.sh', 'revealui-mcp-env.sh',
    'revkit-mode.sh', 'rfg-usage-delta.py', 'worktree-env.sh')}

NATIVE_RUST_SOURCES = {'shell/native-child/' + name for name in (
    'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
    *('src/' + name + '.rs' for name in ('main','execution','launch','process','guard','confinement','protocol','sealed','transport')))}
NATIVE_RUST_ARTIFACT = 'shell/native-child/target/reviewed/revealfleet-native-child'
NATIVE_RUST_BUILD = 'shell/native-child/target/revealfleet-native-child-build.json'
NATIVE_RUST_INPUTS = 'shell/native-child/target/reviewed/revealfleet-native-child-inputs.json'


def require(ok):
    if not ok:
        raise ValueError('revealfleet_agent_runtime_denied: reviewed bootstrap custody invariant')


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def sha(value):
    return hashlib.sha256(value).hexdigest()


def valid_sha(value):
    return type(value) is str and re.fullmatch(r'[a-f0-9]{64}', value) is not None


def root_owned(info):
    return info.st_uid == 0 and info.st_gid == 0 and not info.st_mode & 0o022


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def close_once(fd):
    # Linux may have released fd even when close reports EINTR. Ownership must
    # already be detached; never retry it, and preserve an earlier failure.
    primary = sys.exception()
    try:
        os.close(fd)
    except BaseException as cleanup:
        if primary is not None:
            raise BaseExceptionGroup('Custody operation and cleanup failed', [primary, cleanup]) from None
        raise


def unlink_staging_once(directory, name):
    primary = sys.exception()
    try:
        os.unlink(name, dir_fd=directory)
    except FileNotFoundError:
        pass  # Successful noReplace publication consumed this private name.
    except BaseException as cleanup:
        if primary is not None:
            raise BaseExceptionGroup('Custody operation and staging cleanup failed', [primary, cleanup]) from None
        raise


def open_directory(path, trusted=False):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if trusted:
            require(root_owned(os.fstat(fd)))
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            previous, fd = fd, child
            close_once(previous)
            if trusted:
                require(root_owned(os.fstat(fd)))
        return fd
    except BaseException:
        close_once(fd)
        raise


def read_relative(root_fd, name, limit, trusted=False, expected_mode=None, empty_xattrs=False):
    parts = name.split('/')
    require(parts and all(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9._-]{0,127}', p) and p not in {'.', '..'} for p in parts))
    fd = os.dup(root_fd)
    leaf = None
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            previous, fd = fd, child
            close_once(previous)
            if trusted:
                require(root_owned(os.fstat(fd)))
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        info = os.fstat(leaf)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit)
        if trusted:
            require(root_owned(info) and stat.S_IMODE(info.st_mode) == expected_mode)
        if empty_xattrs:
            require(trusted and os.listxattr(leaf) == [])
        data = bytearray()
        while True:
            part = os.read(leaf, min(65536, limit + 1 - len(data)))
            if not part: break
            data.extend(part); require(len(data) <= limit)
        require(len(data) == info.st_size and fingerprint(os.fstat(leaf)) == fingerprint(info) and
                fingerprint(os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)) == fingerprint(info)
                and (not empty_xattrs or os.listxattr(leaf) == []))
        return bytes(data)
    finally:
        try:
            if leaf is not None: close_once(leaf)
        finally:
            close_once(fd)


def read_absolute(path, limit):
    path = Path(path)
    fd = open_directory(path.parent)
    try:
        return read_relative(fd, path.name, limit)
    finally:
        close_once(fd)


def manifest_read(path, expected_sha, broker_sha, *, native=False):
    require(valid_sha(expected_sha) and valid_sha(broker_sha))
    data = read_absolute(path, MANIFEST_LIMIT)
    manifest = json.loads(data, object_pairs_hook=unique_object)
    require(type(manifest) is dict and 1 <= len(manifest) <= 256 and REQUIRED <= set(manifest))
    for name, value in manifest.items():
        require(type(name) is str and len(name) <= 512 and valid_sha(value))
        parts = name.split('/')
        require(all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', p) and p not in {'.', '..'} for p in parts))
        require(name in REQUIRED or name.startswith('shell/lib/') and Path(name).suffix in {'.py', '.sh'}
                or name in {'shell/lib/registered-artifact-prelude.cjs',
                    'shell/lib/registered-artifact-profile.json', 'shell/lib/registered-artifact-canary.json'}
                or native and name in NATIVE_RUST_SOURCES)
    canonical = json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()
    require(sha(canonical) == expected_sha and manifest[BROKER_NAME] == broker_sha)
    return manifest


def operation_check(operation, engine_sha):
    if operation == ['prepare-plan', 'source-only']:
        return
    if len(operation) == 4 and operation[:2] == ['prepare-plan', 'source-tools']:
        require(valid_sha(operation[3]))
        data = read_absolute(operation[2], MANIFEST_LIMIT)
        require(sha(data) == operation[3])
        bindings = json.loads(data, object_pairs_hook=unique_object)
        require(type(bindings) is dict and set(bindings) in ({'revvault', 'node'}, {'revvault', 'node', 'busctl'}))
        for name, binding in bindings.items():
            expected_path = '/usr/bin/busctl' if name == 'busctl' else '/usr/local/bin/' + name
            allowed_paths = {expected_path}
            if name == 'node':
                allowed_paths.add('/opt/revealfleet/toolchains/node-v24.21.0-linux-x64/bin/node')
            require(type(binding) is dict and set(binding) == {'path', 'sha256'} and
                    type(binding['path']) is str and binding['path'] in allowed_paths and valid_sha(binding['sha256']))
        return
    if len(operation) == 3 and operation[:2] == ['prepare-plan', 'source-rollback']:
        require(valid_sha(operation[2]))
        return
    if len(operation) == 3 and operation[0] == 'checkout-review-provision':
        require(valid_sha(operation[2]))
        data = read_absolute(operation[1], MANIFEST_LIMIT)
        require(sha(data) == operation[2])
        request = json.loads(data, object_pairs_hook=unique_object)
        require(type(request) is dict and type(request.get('schema')) is int and request['schema'] in {1, 2, 3} and
                request.get('engineSourceSha256') == engine_sha)
        require(type(request.get('mode')) is str and request['mode'] in
                ({'plan', 'admit'} if request['schema'] == 1 else {'input-plan', 'input-admit'} if request['schema'] == 2 else {'renewal-plan', 'renewal-admit'}))
        if request['schema'] == 3:
            require(set(request) == ({'schema', 'mode', 'priorAdmissionSha256', 'engineSourceSha256',
                'activeSourceSha256', 'sourceTransitionReceipts'} if request['mode'] == 'renewal-plan' else
                {'schema', 'mode', 'engineSourceSha256', 'activeSourceSha256',
                'role', 'uid', 'checkoutId', 'exportRequest', 'expectedExportId', 'expectedBundleSha256',
                'priorAdmissionSha256', 'sourceTransitionReceipts', 'activePolicySha256',
                'priorBindingSha256', 'priorCompletionSha256', 'priorVisibleCompletionSha256',
                'priorInstructionPolicySha256', 'priorInstructionPolicyRevision', 'targetIdentity', 'hookUpdate', 'priorRenewalHistorySha256'}))
        return
    require(len(operation) == 3 and operation[0] == 'prepare' and valid_sha(operation[2]))
    data = read_absolute(operation[1], 512*1024)
    require(sha(data) == operation[2])
    request = json.loads(data, object_pairs_hook=unique_object)
    require(type(request) is dict and request.get('mode') in {'source-only','registered-lifecycle-code'} and
            request.get('engineSourceSha256') == engine_sha and request.get('direction') in {'forward', 'rollback'})


def descend(root_fd, parts, mode=0o755):
    fd = os.dup(root_fd)
    try:
        for part in parts:
            created = False
            try:
                os.mkdir(part, mode=mode, dir_fd=fd)
                created = True
                os.fsync(fd)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            previous, fd = fd, child
            close_once(previous)
            require(root_owned(os.fstat(fd)))
            if created:
                os.fchmod(fd, mode)
                os.fsync(fd)
            require(stat.S_IMODE(os.fstat(fd).st_mode) == mode)
        return fd
    except BaseException:
        close_once(fd)
        raise


def move_noreplace(source_fd, source_name, target_fd, target_name):
    # Atomic move gives the final inode one link even if the process dies
    # immediately afterwards; it never replaces a preexisting custody entry.
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.renameat2(ctypes.c_int(source_fd), ctypes.c_char_p(source_name.encode()),
                           ctypes.c_int(target_fd), ctypes.c_char_p(target_name.encode()), ctypes.c_uint(1))
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def native_python_profile():
    # No caller rows, runtime registry, root override or profile discovery.
    raw = json.dumps(NATIVE_PYTHON_PROFILE, sort_keys=True, separators=(',', ':')).encode()
    require(len(raw) <= MANIFEST_LIMIT and sha(raw) == NATIVE_PYTHON_PROFILE_SHA)
    value = json.loads(raw, object_pairs_hook=unique_object)
    require(set(value) == {'schema', 'kind', 'abi', 'files'} and type(value['schema']) is int
            and value['schema'] == 1 and value['kind'] == 'native-review-python-runtime'
            and value['abi'] == 'cpython-312-x86_64-linux-gnu'
            and type(value['files']) is dict and 3 <= len(value['files']) <= 128
            and {'bin/python3.12', 'lib/python3.12/os.py'} <= set(value['files']))
    total = 0
    for name, row in value['files'].items():
        parts = name.split('/')
        require(all(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9._-]{0,127}', part)
                    and part not in {'.', '..', '__pycache__'} for part in parts))
        require(type(row) is dict and set(row) == {'sourcePath', 'sha256', 'size', 'sourceMode', 'mode', 'kind'}
                and row['sourcePath'] == '/usr/' + name and valid_sha(row['sha256'])
                and type(row['size']) is int and type(row['sourceMode']) is int
                and type(row['mode']) is int and row['sourceMode'] in {0o644, 0o755})
        if name == 'bin/python3.12':
            require(row['kind'] == 'interpreter' and row['sourceMode'] == row['mode'] == 0o755
                    and 0 < row['size'] <= 8 * FILE_LIMIT)
        else:
            require(name.startswith('lib/python3.12/') and row['mode'] == 0o644)
            if row['kind'] == 'source':
                require(name.endswith('.py') and parts[-1] not in {'sitecustomize.py', 'usercustomize.py'}
                        and 0 <= row['size'] <= FILE_LIMIT)
            else:
                require(row['kind'] == 'extension' and name.startswith('lib/python3.12/lib-dynload/')
                        and len(parts) == 4 and name.endswith('.cpython-312-x86_64-linux-gnu.so')
                        and 0 < row['size'] <= FILE_LIMIT)
        total += row['size']
    require(total <= TOTAL_LIMIT)
    return value, raw


def custody_limit(name):
    # Generic manifests cannot name this native-only role. The limit is the
    # exact source-pinned interpreter size, never a caller-declared exception.
    if name == 'rust/revealfleet-native-child': return 8 * FILE_LIMIT
    if name == 'python/bin/python3.12':
        return native_python_profile()[0]['files']['bin/python3.12']['size']
    return FILE_LIMIT


def custody_mode(name):
    return 0o755 if name.startswith(('shell/bin/', 'broker/shell/bin/')) or name in {'helper/shell/bin/work-services.py', 'python/bin/python3.12', 'rust/revealfleet-native-child'} else 0o644


def stage_file(root_fd, staging_fd, name, data):
    require(type(data) is bytes and len(data) <= custody_limit(name))
    if name == 'python/bin/python3.12':
        row = native_python_profile()[0]['files']['bin/python3.12']
        require(len(data) == row['size'] and sha(data) == row['sha256'])
    parts = name.split('/')
    mode = custody_mode(name)
    temporary = '.reviewed-' + secrets.token_hex(16)
    directory = descend(root_fd, parts[:-1])
    fd = None
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=staging_fd)
        remaining = memoryview(data)
        while remaining:
            count = os.write(fd, remaining)
            require(type(count) is int and 0 < count <= len(remaining))
            remaining = remaining[count:]
        os.fchmod(fd, mode)
        if name.startswith(('python/', 'rust/')):
            require(os.listxattr(fd) == [])
        os.fsync(fd)
        previous, fd = fd, None
        close_once(previous)
        try:
            move_noreplace(staging_fd, temporary, directory, parts[-1])
        except FileExistsError:
            pass
        require(read_relative(directory, parts[-1], custody_limit(name), True, mode, name.startswith(('python/', 'rust/'))) == data)
        os.fsync(directory)
        os.fsync(staging_fd)
    finally:
        try:
            if fd is not None: close_once(fd)
        finally:
            try: unlink_staging_once(staging_fd, temporary)
            finally: close_once(directory)


def verify_tree(root_fd, manifest, prefix=''):
    if prefix.startswith(('python/', 'rust/')):
        require(os.listxattr(root_fd) == [])
    expected = {name[len(prefix):].split('/')[0] for name in manifest if name.startswith(prefix)}
    require(set(os.listdir(root_fd)) == expected)
    for name in sorted(expected):
        relative = prefix + name
        if relative in manifest:
            mode = custody_mode(relative)
            require(sha(read_relative(root_fd, name, custody_limit(relative), True, mode, relative.startswith(('python/', 'rust/')))) == manifest[relative])
        else:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
            try:
                require(root_owned(os.fstat(fd)) and stat.S_IMODE(os.fstat(fd).st_mode) == 0o755)
                verify_tree(fd, manifest, relative + '/')
            finally:
                close_once(fd)


def component_root_custody(fd):
    info = os.fstat(fd)
    require(root_owned(info) and stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o755)


def read_native_sealed_payload(fd, role, expected_sha):
    """Read a borrowed, immutable native-child payload, never mint authority.

    Only the existing root parent supplies these original descriptors and hash
    anchors. Kernel parent/channel authentication is a separate mandatory step
    before any subordinate action. No anonymous-file exception reaches generic
    custody readers, and no mutable pathname is opened or candidate executed.
    """
    limits = {'broker': FILE_LIMIT, 'helper': FILE_LIMIT,
              'profile': MANIFEST_LIMIT, 'capsule': 65536}
    require(type(fd) is int and fd >= 3 and type(role) is str and role in limits
            and valid_sha(expected_sha))
    info = os.fstat(fd)
    require(root_owned(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 0
            and stat.S_IMODE(info.st_mode) == 0o400
            and 0 < info.st_size <= limits[role])
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    require(flags & os.O_ACCMODE == os.O_RDONLY and not flags & os.O_PATH)
    # Linux6.18 MFD_NOEXEC_SEAL adds F_SEAL_EXEC(0x20). Require this and
    # WRITE/GROW/SHRINK/SEAL exactly; no executable or mutable fallback.
    seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
    require(seals == 0x2f)
    body = bytearray()
    while len(body) < info.st_size:
        part = os.pread(fd, min(65536, info.st_size - len(body)), len(body))
        require(0 < len(part) <= info.st_size - len(body))
        body.extend(part)
    require(os.pread(fd, 1, len(body)) == b''
            and fingerprint(os.fstat(fd)) == fingerprint(info)
            and fcntl.fcntl(fd, fcntl.F_GET_SEALS) == seals
            and fcntl.fcntl(fd, fcntl.F_GETFL) == flags
            and sha(body) == expected_sha)
    # The exact bounded read-once bytes are the sole result. In particular a
    # failure never closes/retries a borrowed FD or changes its shared offset.
    return bytes(body)


def native_component_shape(value):
    require(type(value) is dict and type(value.get('schema')) is int and value['schema'] in {1, 2, 3, 4}
            and set(value) == {'schema', 'kind', 'broker', 'helper', 'firmware'} |
                ({'producer'} if value['schema'] >= 2 else set()) |
                ({'python'} if value['schema'] == 3 else set()) |
                ({'rust'} if value['schema'] == 4 else set())
            and value['kind'] == 'native-review-components')
    broker, helper, firmware = value['broker'], value['helper'], value['firmware']
    require(type(broker) is dict and set(broker) == {'sourceRoot', 'sourceSha256', 'files'})
    require(type(helper) is dict and set(helper) == {'sourceRoot', 'path', 'sha256', 'size'}
            and helper['path'] == 'shell/bin/work-services.py')
    require(type(firmware) is dict and set(firmware) == {'path', 'sha256', 'size'}
            and firmware['path'] == str(NATIVE_FIRMWARE) and firmware['sha256'] == NATIVE_FIRMWARE_SHA)
    for item in (broker, helper):
        require(type(item['sourceRoot']) is str and Path(item['sourceRoot']).is_absolute()
                and str(Path(item['sourceRoot'])) == item['sourceRoot'] and '..' not in Path(item['sourceRoot']).parts)
    require(type(broker['files']) is dict and set(broker['files']) == NATIVE_BROKER_FILES | (NATIVE_RUST_SOURCES if value['schema'] == 4 else set()))
    for row in [*broker['files'].values(), helper, firmware]:
        require(type(row) is dict and valid_sha(row.get('sha256')) and type(row.get('size')) is int
                and 0 < row['size'] <= FILE_LIMIT)
    require(all(set(row) == {'sha256', 'size'} for row in broker['files'].values()))
    if value['schema'] >= 2:
        producer = value['producer']
        require(type(producer) is dict and set(producer) == {'path', 'sha256', 'size'}
                and producer['path'] == 'tests/run-agent-runtime-native.py' and valid_sha(producer['sha256'])
                and type(producer['size']) is int and 0 < producer['size'] <= FILE_LIMIT)
    if value['schema'] == 3:
        native_python_profile()
        require(type(value['python']) is dict and set(value['python']) == {'profileSha256'}
                and value['python']['profileSha256'] == NATIVE_PYTHON_PROFILE_SHA)
    if value['schema'] == 4:
        rust = value['rust']
        require(type(rust) is dict and set(rust) == {'profile', 'artifact','inventory'})
        for name, path, limit in [('profile',NATIVE_RUST_BUILD,MANIFEST_LIMIT),('artifact',NATIVE_RUST_ARTIFACT,8*FILE_LIMIT),('inventory',NATIVE_RUST_INPUTS,FILE_LIMIT)]:
            row=rust[name]
            require(type(row) is dict and set(row) == {'path','sha256','size'} and row['path']==path
                and valid_sha(row['sha256']) and type(row['size']) is int and 0 < row['size'] <= limit)
    plain = {name: row['sha256'] for name, row in broker['files'].items()}
    require(valid_sha(broker['sourceSha256']) and sha(json.dumps(plain, sort_keys=True, separators=(',', ':')).encode()) == broker['sourceSha256'])
    return value


def verify_native_rust(component, raw, body, inventory_raw, lock_raw):
    """Closed reviewed build DATA; root never runs compiler or candidate ELF."""
    import struct
    row=component['rust']
    require(sha(raw)==row['profile']['sha256'] and len(raw)==row['profile']['size']
        and sha(body)==row['artifact']['sha256'] and len(body)==row['artifact']['size'])
    value=json.loads(raw,object_pairs_hook=unique_object)
    require(raw==json.dumps(value,sort_keys=True,separators=(',',':')).encode()
        and type(value) is dict and set(value)=={'schema','kind','target','toolchain','flags','command','environment','inputs','artifact','buildLogSha256','inventory'}
        and type(value['schema']) is int and value['schema']==1 and value['kind']=='native-review-rust-build'
        and value['target']=='x86_64-unknown-linux-gnu' and value['toolchain']=='1.95.0'
        and valid_sha(value['buildLogSha256']))
    require(value['inputs']['sources']=={n:component['broker']['files'][n] for n in NATIVE_RUST_SOURCES})
    require(value['inventory']==component['rust']['inventory'] and sha(inventory_raw)==value['inventory']['sha256']
        and len(inventory_raw)==value['inventory']['size'])
    inventory=json.loads(inventory_raw,object_pairs_hook=unique_object)
    require(inventory_raw==json.dumps(inventory,sort_keys=True,separators=(',',':')).encode()
        and type(inventory) is dict and set(inventory)=={'schema','kind','compiler','native','dependencies'}
        and type(inventory['schema']) is int and inventory['schema']==1 and inventory['kind']=='native-review-rust-build-inputs')
    def rows(value):
        require(type(value) is dict and 0 < len(value) <= 4096)
        for name,row in value.items():
            require(type(name) is str and 0<len(name)<=512 and '..' not in name.split('/')
                and type(row) is dict and set(row)=={'sha256','size'} and valid_sha(row['sha256'])
                and type(row['size']) is int and 0<=row['size']<=1024*1024*1024)
    rows(inventory['compiler']);rows(inventory['native'])
    inputs=value['inputs']
    require(type(inputs) is dict and set(inputs)=={'sources','compilerTreeSha256','compiler','nativeInputsSha256','dependencies'}
        and inputs['compilerTreeSha256']==sha(json.dumps(inventory['compiler'],sort_keys=True,separators=(',',':')).encode())
        and inputs['nativeInputsSha256']==sha(json.dumps(inventory['native'],sort_keys=True,separators=(',',':')).encode())
        and inputs['compiler']=={n:inventory['compiler'][n] for n in ('bin/cargo','bin/rustc')})
    import tomllib
    lock=tomllib.loads(lock_raw.decode('utf-8'))
    expected={p['name']+'-'+p['version']:p['checksum'] for p in lock['package'] if 'source' in p}
    require(all(p.get('source')=='registry+https://github.com/rust-lang/crates.io-index' for p in lock['package'] if 'source' in p))
    require(type(inputs['dependencies']) is list and len(inputs['dependencies'])==len(expected)
        and type(inventory['dependencies']) is dict and set(inventory['dependencies'])==set(expected))
    observed=set()
    for dep in inputs['dependencies']:
        require(type(dep) is dict and set(dep)=={'name','version','checksum','treeSha256'}
            and type(dep['name']) is str and type(dep['version']) is str)
        name=dep['name']+'-'+dep['version'];require(name in expected and name not in observed and dep['checksum']==expected[name])
        observed.add(name);rows(inventory['dependencies'][name])
        require(dep['treeSha256']==sha(json.dumps(inventory['dependencies'][name],sort_keys=True,separators=(',',':')).encode()))
    environment=value['environment'];command=value['command'];source=component['broker']['sourceRoot']
    require(type(environment) is dict and set(environment)=={'PATH','LANG','CARGO_HOME','CARGO_TARGET_DIR','RUSTC','RUSTFLAGS','CARGO_INCREMENTAL','SOURCE_DATE_EPOCH'}
        and all(type(v) is str for v in environment.values()) and environment['PATH']=='/usr/bin:/bin'
        and environment['LANG']=='C.UTF-8' and environment['CARGO_INCREMENTAL']=='0' and environment['SOURCE_DATE_EPOCH']=='0')
    compiler=Path(environment['RUSTC'])
    require(str(compiler).endswith('/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc') and compiler.is_absolute() and '..' not in compiler.parts)
    home=str(compiler).removesuffix('/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc')
    require(environment['CARGO_HOME']==home+'/.cargo' and re.fullmatch(re.escape(source+'/shell/native-child/target/.revealfleet-build-')+r'[a-z0-9_]{8}',environment['CARGO_TARGET_DIR']))
    flags='-C target-feature=+crt-static -C linker=/usr/bin/x86_64-linux-gnu-gcc-13 --remap-path-prefix='+source+'=/revealfleet/revkit --remap-path-prefix='+home+'/.cargo=/revealfleet/cargo --remap-path-prefix='+environment['CARGO_TARGET_DIR']+'=/revealfleet/native-child-build'
    require(value['flags']==environment['RUSTFLAGS']==flags and command==[str(compiler.parent/'cargo'),'build','--manifest-path',source+'/shell/native-child/Cargo.toml','--target','x86_64-unknown-linux-gnu','--release','--offline','--locked'])
    require(value['artifact']=={'path':NATIVE_RUST_ARTIFACT,'sha256':sha(body),'size':len(body),'mode':493,
        'format':'elf64-x86_64-static','externalLoader':False})
    require(64 <= len(body) <= 8*FILE_LIMIT and body[:7]==b'\x7fELF\x02\x01\x01' and body[7] in (0,3) and body[8:16]==bytes(8))
    h=struct.unpack_from('<HHIQQQIHHHHHH',body,16)
    require(h[0] in (2,3) and h[1]==62 and h[2]==1 and h[3]>0 and h[7]==64 and h[8]==56
        and 1<=h[9]<=32 and h[4]>=64 and h[4]+56*h[9]<=len(body))
    executable=False
    for i in range(h[9]):
        typ,flags,offset,address,_,size,memory,_=struct.unpack_from('<IIQQQQQQ',body,h[4]+56*i)
        require(offset<=len(body) and size<=len(body)-offset and size<=memory and typ!=3 and flags&3!=3)
        if typ==1 and flags&1 and address<=h[3]<address+memory: executable=True
        if typ==2:
            require(size%16==0)
            tags=[struct.unpack_from('<qQ',body,offset+j)[0] for j in range(0,size,16)]
            require(0 in tags and not ({1,15,29,0x7fffffff,0x7ffffffd}&set(tags)))
    require(executable)
    return value


def native_component_receipt(value, component_sha):
    result = {'schema': value['schema'], 'kind': 'native-review-component-custody', 'componentSha256': component_sha,
            'brokerSourceSha256': value['broker']['sourceSha256'], 'helperSha256': value['helper']['sha256'],
            'firmwareSha256': value['firmware']['sha256'], 'installationChanged': False, 'servicesChanged': False}
    if value['schema'] >= 2: result['producerSha256'] = value['producer']['sha256']
    if value['schema'] == 3: result['pythonProfileSha256'] = NATIVE_PYTHON_PROFILE_SHA
    if value['schema'] == 4: result.update(rustProfileSha256=value['rust']['profile']['sha256'], rustArtifactSha256=value['rust']['artifact']['sha256'])
    return result


def native_component_files(value, component_sha):
    result = {'broker/' + name: row['sha256'] for name, row in value['broker']['files'].items()}
    result.update({'helper/shell/bin/work-services.py': value['helper']['sha256'],
                   'firmware/seabios-bios-256k.bin': value['firmware']['sha256'],
                   'manifest.json': component_sha,
                   'custody-receipt.json': sha(json.dumps(native_component_receipt(value, component_sha), sort_keys=True, separators=(',', ':')).encode())})
    if value['schema'] >= 2: result['producer/' + value['producer']['path']] = value['producer']['sha256']
    if value['schema'] == 3:
        profile, raw = native_python_profile()
        result.update({'python/' + name: row['sha256'] for name, row in profile['files'].items()})
        result['python/profile.json'] = sha(raw)
    if value['schema'] == 4:
        result.update({'rust/profile.json':value['rust']['profile']['sha256'],'rust/revealfleet-native-child':value['rust']['artifact']['sha256'],'rust/build-inputs.json':value['rust']['inventory']['sha256']})
    return result


def stage_native_components(arguments):
    """Stage the closed complete composite, without executing any candidate."""
    require(sys.platform == 'linux' and os.getuid() == os.geteuid() == 0 and len(arguments) == 7)
    source, flat_path, flat_sha, broker_sha, action, manifest_path, expected = arguments
    require(action == 'source-native-components' and valid_sha(expected))
    manifest = manifest_read(flat_path, flat_sha, broker_sha, native=True)
    raw = read_absolute(manifest_path, MANIFEST_LIMIT)
    require(sha(raw) == expected)
    value = native_component_shape(json.loads(raw, object_pairs_hook=unique_object))
    require(raw == json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
            and value['broker']['sourceRoot'] == source and value['broker']['sourceSha256'] == flat_sha
            and manifest == {name: row['sha256'] for name, row in value['broker']['files'].items()})
    payloads = {}
    total = 0
    components = [
            ('broker/', source, value['broker']['files']),
            ('helper/', value['helper']['sourceRoot'], {'shell/bin/work-services.py': value['helper']})]
    if value['schema'] >= 2:
        components.append(('producer/', source, {value['producer']['path']: value['producer']}))
    for prefix, candidate, rows in components:
        directory = open_directory(candidate)
        try:
            for name, row in sorted(rows.items()):
                body = read_relative(directory, name, min(FILE_LIMIT, TOTAL_LIMIT - total))
                require(len(body) == row['size'] and sha(body) == row['sha256'])
                payloads[prefix + name] = body; total += len(body)
        finally:
            close_once(directory)
    if value['schema'] == 4:
        directory = open_directory(source)
        try:
            for name, destination in [('profile','rust/profile.json'),('artifact','rust/revealfleet-native-child'),('inventory','rust/build-inputs.json')]:
                row=value['rust'][name]
                body=read_relative(directory,row['path'],MANIFEST_LIMIT if name=='profile' else 8*FILE_LIMIT if name=='artifact' else FILE_LIMIT)
                require(len(body)==row['size'] and sha(body)==row['sha256'])
                payloads[destination]=body
        finally: close_once(directory)
        verify_native_rust(value,payloads['rust/profile.json'],payloads['rust/revealfleet-native-child'],payloads['rust/build-inputs.json'],payloads['broker/shell/native-child/Cargo.lock'])
    if value['schema'] == 3:
        profile, profile_raw = native_python_profile()
        directory = open_directory('/usr', True)
        try:
            for name, row in sorted(profile['files'].items()):
                body = read_relative(directory, name, min(custody_limit('python/' + name), TOTAL_LIMIT - total),
                                     True, row['sourceMode'], True)
                require(len(body) == row['size'] and sha(body) == row['sha256'])
                payloads['python/' + name] = body; total += len(body)
        finally:
            close_once(directory)
        payloads['python/profile.json'] = profile_raw
    firmware_parent = open_directory(NATIVE_FIRMWARE.parent, True)
    try:
        body = read_relative(firmware_parent, NATIVE_FIRMWARE.name, FILE_LIMIT, True, 0o644)
        require(len(body) == value['firmware']['size'] and sha(body) == value['firmware']['sha256'])
    finally:
        close_once(firmware_parent)
    payloads['firmware/seabios-bios-256k.bin'] = body
    payloads['manifest.json'] = raw
    receipt = native_component_receipt(value, expected)
    payloads['custody-receipt.json'] = json.dumps(receipt, sort_keys=True, separators=(',', ':')).encode()
    require(sum(map(len, payloads.values())) <= TOTAL_LIMIT)
    files = native_component_files(value, expected)
    require(set(files) == set(payloads) and all(sha(body) == files[name] for name, body in payloads.items()))
    # The existing installation parent must already be root custody. This only
    # provisions the fixed component namespace, never accounts or host services.
    os.umask(0o022)
    parent = open_directory(COMPONENTS.parent, True)
    try:
        store = descend(parent, [COMPONENTS.name])
    except BaseException:
        close_once(parent)
        raise
    try:
        try:
            existing = os.open(expected, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=store)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            try:
                component_root_custody(existing)
                verify_tree(existing, files)
                os.fsync(existing); os.fsync(store)
            finally: close_once(existing)
            return receipt
        staging = descend(store, ['.reviewed-source-staging'], mode=0o700)
        try:
            name = '.native-' + secrets.token_hex(16)
            os.mkdir(name, mode=0o755, dir_fd=staging); os.fsync(staging)
            tree = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=staging)
            try:
                component_root_custody(tree)
                for relative, body in sorted(payloads.items()): stage_file(tree, staging, relative, body)
                verify_tree(tree, files); component_root_custody(tree); os.fsync(tree)
                # No partial tree is ever visible at the content identity.
                # Failed/uncertain publications retain private root staging;
                # they are never executed or adopted as completed custody.
                move_noreplace(staging, name, store, expected)
                os.fsync(store); os.fsync(staging)
            finally:
                close_once(tree)
        finally:
            close_once(staging)
    finally:
        try: close_once(store)
        finally: close_once(parent)
    return receipt


def verified_native_components(component_sha):
    """Return read-once verified bytes; preserve historical schema1 custody."""
    require(sys.platform == 'linux' and os.getuid() == os.geteuid() == 0 and valid_sha(component_sha))
    store = open_directory(COMPONENTS, True)
    tree = None
    try:
        tree = os.open(component_sha, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=store)
        component_root_custody(tree)
        raw = read_relative(tree, 'manifest.json', MANIFEST_LIMIT, True, 0o644)
        require(sha(raw) == component_sha)
        value = native_component_shape(json.loads(raw, object_pairs_hook=unique_object))
        require(raw == json.dumps(value, sort_keys=True, separators=(',', ':')).encode())
        verify_tree(tree, native_component_files(value, component_sha))
        broker = read_relative(tree, 'broker/' + BROKER_NAME, FILE_LIMIT, True, 0o644)
        helper = read_relative(tree, 'helper/shell/bin/work-services.py', FILE_LIMIT, True, 0o755)
        bootstrap = read_relative(tree, 'broker/bootstrap.sh', FILE_LIMIT, True, 0o644)
        require(sha(broker) == value['broker']['files'][BROKER_NAME]['sha256'] and sha(helper) == value['helper']['sha256'])
        result = {'componentSha256': component_sha, 'manifest': value, 'brokerBytes': broker, 'helperBytes': helper,
                'intakeProgram': reviewed_intake_program(bootstrap, value['broker']['files']['bootstrap.sh']['sha256']),
                'brokerPath': COMPONENTS / component_sha / 'broker' / BROKER_NAME,
                'helperPath': COMPONENTS / component_sha / 'helper/shell/bin/work-services.py'}
        if value['schema'] >= 2:
            producer = read_relative(tree, 'producer/' + value['producer']['path'], FILE_LIMIT, True, 0o644)
            require(sha(producer) == value['producer']['sha256'] and len(producer) == value['producer']['size'])
            result.update(producerBytes=producer,
                producerPath=COMPONENTS / component_sha / 'producer' / value['producer']['path'])
        if value['schema'] == 4:
            profile_raw=read_relative(tree,'rust/profile.json',MANIFEST_LIMIT,True,0o644,True)
            child=read_relative(tree,'rust/revealfleet-native-child',8*FILE_LIMIT,True,0o755,True)
            inventory=read_relative(tree,'rust/build-inputs.json',FILE_LIMIT,True,0o644,True)
            lock=read_relative(tree,'broker/shell/native-child/Cargo.lock',FILE_LIMIT,True,0o644)
            profile=verify_native_rust(value,profile_raw,child,inventory,lock)
            result.update(rustProfile=profile,rustProfileSha256=sha(profile_raw),
                rustPath=COMPONENTS/component_sha/'rust/revealfleet-native-child')
        if value['schema'] == 3:
            profile, profile_raw = native_python_profile()
            require(read_relative(tree, 'python/profile.json', MANIFEST_LIMIT, True, 0o644, True) == profile_raw)
            result.update(pythonProfile=profile, pythonProfileSha256=NATIVE_PYTHON_PROFILE_SHA,
                          pythonPath=COMPONENTS / component_sha / 'python/bin/python3.12')
        return result
    finally:
        try:
            if tree is not None: close_once(tree)
        finally:
            close_once(store)


def reviewed_intake_source(bootstrap_bytes, bootstrap_sha):
    """Full authoritative intake from read-once, digest-verified bootstrap bytes."""
    require(type(bootstrap_bytes) is bytes and 0 < len(bootstrap_bytes) <= FILE_LIMIT
            and valid_sha(bootstrap_sha) and sha(bootstrap_bytes) == bootstrap_sha)
    start = b"<<'PY_REVEALFLEET_RUNTIME'\n"
    end = b'\nPY_REVEALFLEET_RUNTIME\n'
    require(bootstrap_bytes.count(start) == bootstrap_bytes.count(end) == 1)
    return bootstrap_bytes.split(start, 1)[1].split(end, 1)[0].decode('utf-8')


def execute_reviewed_intake(bootstrap_sha):
    """Manager dispatch: verify complete immutable bootstrap before any load."""
    require(sys.platform == 'linux' and os.getuid() == os.geteuid() == 0
            and len(sys.argv) == 6 and sys.argv[1] == 'native-custody-exec'
            and valid_sha(sys.argv[2]) and valid_sha(sys.argv[5])
            and sys.argv[3] in {'native-review-provision', 'native-review-worker',
                                'native-review-cancel', 'native-review-status',
                                'native-backend-check', 'native-backend-worker'})
    path = COMPONENTS / sys.argv[2] / 'broker/bootstrap.sh'
    directory = open_directory(path.parent, True)
    try:
        bootstrap = read_relative(directory, path.name, FILE_LIMIT, True, 0o644)
    finally:
        close_once(directory)
    # No candidate definitions are evaluated before digest verification. There
    # is no reopen between verification, extraction and execution of held bytes.
    program = reviewed_intake_source(bootstrap, bootstrap_sha)
    namespace = {'__name__': '__main__', '__file__': str(path), '__package__': None}
    exec(compile(program, str(path), 'exec'), namespace)
    return namespace


def reviewed_intake_program(bootstrap_bytes, bootstrap_sha):
    """Bounded dispatcher made from the same maintained custody primitives.

    The large full intake (including runtime profile DATA) stays in immutable
    component custody. No compressed/shortened replacement intake is executed.
    """
    import ast
    source = reviewed_intake_source(bootstrap_bytes, bootstrap_sha)
    required = ('require', 'sha', 'valid_sha', 'root_owned', 'fingerprint',
                'close_once', 'open_directory', 'read_relative',
                'reviewed_intake_source', 'execute_reviewed_intake')
    definitions = {name: [] for name in required}
    globals_allowed = set(required) | {'hashlib', 'os', 're', 'stat', 'sys', 'Path',
        'FILE_LIMIT', 'COMPONENTS', 'ValueError', 'BaseException', 'BaseExceptionGroup',
        'type', 'str', 'bytes', 'len', 'all', 'bytearray', 'min', 'compile', 'exec'}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name in definitions:
            require(not node.decorator_list and not node.returns and not node.type_comment
                    and not node.args.vararg and not node.args.kwarg
                    and not node.args.posonlyargs and not node.args.kwonlyargs
                    and all(not arg.annotation for arg in node.args.args)
                    and all(isinstance(value, ast.Constant) for value in node.args.defaults))
            local = {arg.arg for arg in node.args.args}
            local.update(item.id for item in ast.walk(node) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store))
            local.update(item.name for item in ast.walk(node) if isinstance(item, ast.ExceptHandler) and item.name)
            used = {item.id for item in ast.walk(node) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)}
            require(used <= local | globals_allowed)
            definitions[node.name].append(ast.get_source_segment(source, node))
        # Conservatively reject protected bindings at any depth, including
        # class/function globals and bindings without Name(Store) AST nodes.
        # A primitive definition itself is the only allowed binding of its name.
        for item in ast.walk(node):
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                require(item is node and isinstance(node, ast.FunctionDef)
                        and node.name in definitions or item.name not in definitions)
            if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)):
                require(item.id not in definitions)
            if isinstance(item, ast.arg):require(item.arg not in definitions)
            if isinstance(item, ast.ExceptHandler):require(item.name not in definitions)
            if isinstance(item, (ast.Global, ast.Nonlocal)):
                require(not set(item.names) & set(definitions))
            if isinstance(item, (ast.MatchAs, ast.MatchStar)):
                require(item.name not in definitions)
            if isinstance(item, ast.MatchMapping):require(item.rest not in definitions)
            if isinstance(item, ast.alias):
                require(item.name != '*' and (item.asname or item.name.split('.')[0]) not in definitions)
    require(all(len(rows) == 1 and rows[0] for rows in definitions.values()))
    program = ('import hashlib, os, re, stat, sys\nfrom pathlib import Path\n'
               + 'FILE_LIMIT = ' + repr(FILE_LIMIT) + '\nCOMPONENTS = Path('
               + repr('/usr/local/lib/revkit/agent-runtime-components') + ')\n'
               + '\n\n'.join(definitions[name][0] for name in required)
               + '\nexecute_reviewed_intake(' + repr(bootstrap_sha) + ')\n')
    # Reserve the rest of the unchanged32KiB manager budget for fixed arguments.
    require(len(json.dumps(program).encode()) <= 24576)
    return program


def verified_custody(arguments):
    require(sys.platform == 'linux' and os.getuid() == os.geteuid() == 0 and len(arguments) >= 6)
    # This dedicated intake process owns creation semantics. Required directory
    # permissions must exist at mkdir itself, including death before fchmod.
    os.umask(0o022)
    source, manifest_path, manifest_sha, broker_sha, *operation = arguments
    manifest = manifest_read(manifest_path, manifest_sha, broker_sha)
    operation_check(operation, manifest_sha)
    source_fd = open_directory(source)
    try:
        payloads = {}
        total = 0
        for name in sorted(manifest):
            payloads[name] = read_relative(source_fd, name, min(FILE_LIMIT, TOTAL_LIMIT - total))
            total += len(payloads[name])
    finally:
        close_once(source_fd)
    require(sum(map(len, payloads.values())) <= TOTAL_LIMIT)
    require(all(sha(data) == manifest[name] for name, data in payloads.items()))
    # Existing root custody is mandatory: this mode never bootstraps the host.
    parent = open_directory(CUSTODY, True)
    try:
        require(stat.S_IMODE(os.fstat(parent).st_mode) == 0o755)
        staging = descend(parent, ['.reviewed-source-staging'], mode=0o700)
        root = None
        try:
            root = descend(parent, [manifest_sha])
            for name, data in payloads.items():
                stage_file(root, staging, name, data)
            verify_tree(root, manifest)
            # These exact read-once verified bytes are returned for execution;
            # the interpreter never reopens a mutable or staged script path.
            broker = read_relative(root, BROKER_NAME, FILE_LIMIT, True, 0o644)
            require(sha(broker) == broker_sha and broker == payloads[BROKER_NAME])
        finally:
            if root is not None:
                close_once(root)
            close_once(staging)
    finally:
        close_once(parent)
    return broker, CUSTODY / manifest_sha / BROKER_NAME, operation


def execute_verified(broker, path, operation, native_components=None):
    caller = os.environ.get('SUDO_UID')
    if caller is not None:
        require(os.getuid() == os.geteuid() == 0 and 1 <= len(caller) <= 10 and caller.isascii()
                and caller.isdecimal() and caller[0] != '0' and int(caller) <= 4294967294)
    sys.dont_write_bytecode = True
    sys.argv = [str(path), *operation]
    os.environ.clear()
    os.environ.update({'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/root', 'LANG': 'C.UTF-8'})
    if caller is not None: os.environ['SUDO_UID'] = caller
    os.chdir('/')
    namespace = {'__name__': '__main__', '__file__': str(path), '__package__': None}
    if native_components is not None:
        namespace['__revealfleet_native_components__'] = native_components
    exec(compile(broker, str(path), 'exec'), namespace)
    return namespace


if __name__ == '__main__':
    try:
        if len(sys.argv) == 8 and sys.argv[5] == 'source-native-components':
            print(json.dumps(stage_native_components(sys.argv[1:]), sort_keys=True))
        elif sys.argv[1:2] == ['native-custody-exec']:
            require(len(sys.argv) == 6 and sys.argv[3] in {'native-review-provision', 'native-review-worker',
                                                        'native-review-cancel', 'native-review-status',
                                'native-backend-check', 'native-backend-worker'}
                    and valid_sha(sys.argv[5]))
            context = verified_native_components(sys.argv[2])
            execute_verified(context['brokerBytes'], context['brokerPath'], sys.argv[3:], context)
        else:
            execute_verified(*verified_custody(sys.argv[1:]))
    except (OSError, ValueError, KeyError, TypeError):
        print('revealfleet_agent_runtime_denied: reviewed bootstrap custody rejected', file=sys.stderr)
        raise SystemExit(1)
PY_REVEALFLEET_RUNTIME
fi

REVEALFLEET_BOOTSTRAP_SOURCE="$(cd "$(dirname "$0")" && pwd)"
if [ "${1:-}" = "--agent-updates-policy" ] && [ "$#" -eq 3 ]; then
  exec /usr/bin/python3 -I /usr/local/lib/revkit/agent-runtime.py updates-policy "$2" "$3"
fi
if [ "${1:-}" = "--agent-updates-run" ] && [ "$#" -eq 1 ]; then
  exec /usr/bin/python3 -I /usr/local/lib/revkit/agent-runtime.py updates-run
fi
if [ "${1:-}" = "--agent-updates-status" ] && [ "$#" -eq 1 ]; then
  exec /usr/bin/python3 -I /usr/local/lib/revkit/agent-runtime.py updates-status
fi
if [ "${1:-}" = "--agent-vendor-rollback" ] && [ "$#" -eq 2 ]; then
  exec /usr/bin/python3 -I /usr/local/lib/revkit/agent-runtime.py vendor-rollback "$2"
fi
if [ "${1:-}" = "--agent-runtime-prepare-plan" ] && [ "$#" -eq 7 ]; then
  exec /usr/bin/python3 -I "$REVEALFLEET_BOOTSTRAP_SOURCE/shell/lib/agent-runtime.py" prepare-plan "$2" "$3" "$4" "$5" "$6" "$7"
fi
if [ "${1:-}" = "--agent-runtime-prepare" ] && [ "$#" -eq 3 ]; then
  exec /usr/bin/python3 -I "$REVEALFLEET_BOOTSTRAP_SOURCE/shell/lib/agent-runtime.py" prepare "$2" "$3"
fi
if [ "${1:-}" = "--agent-runtime-plan" ] && [ "$#" -eq 1 ]; then
  exec /usr/bin/python3 -I "$REVEALFLEET_BOOTSTRAP_SOURCE/shell/lib/agent-runtime.py" plan
fi
if [ "${1:-}" = "--agent-artifact-plan" ] && [ "$#" -eq 2 ]; then
  exec /usr/bin/python3 -I "$REVEALFLEET_BOOTSTRAP_SOURCE/shell/lib/agent-runtime.py" artifact-plan "$2"
fi
if [ "${1:-}" = "--agent-runtime-policy" ] || [ "${1:-}" = "--agent-checkout-policy" ]; then
  REVEALFLEET_BOOTSTRAP_OPERATION=provision
  [ "$1" != --agent-checkout-policy ] || REVEALFLEET_BOOTSTRAP_OPERATION=checkout-provision
  if [ "$REVEALFLEET_BOOTSTRAP_OPERATION" = checkout-provision ] && [ "$#" -eq 4 ] && [ "$3" = --request-sha256 ]; then
    exec /usr/bin/python3 -I "$REVEALFLEET_BOOTSTRAP_SOURCE/shell/lib/agent-runtime.py" checkout-provision "$2" --request-sha256 "$4"
  elif [ "$#" -eq 2 ]; then
    exec /usr/bin/python3 -I "$REVEALFLEET_BOOTSTRAP_SOURCE/shell/lib/agent-runtime.py" "$REVEALFLEET_BOOTSTRAP_OPERATION" "$2"
  elif [ "$#" -eq 3 ] && [ "$3" = "--dry-run" ]; then
    exec /usr/bin/python3 -I "$REVEALFLEET_BOOTSTRAP_SOURCE/shell/lib/agent-runtime.py" "$REVEALFLEET_BOOTSTRAP_OPERATION" "$2" --dry-run
  fi
  echo "revealfleet_agent_runtime_denied: invalid bootstrap arguments" >&2
  exit 1
fi

DRY_RUN=0
CLAUDE_SETUP=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --vendor-claude-setup) CLAUDE_SETUP=1 ;;
    *) printf 'Unknown argument: %s\n' "$arg" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Load OS detection + capability predicates (sets REVKIT_OS; exports predicates).
. "$SCRIPT_DIR/lib/platform.sh"
# shellcheck disable=SC1091
. "$SCRIPT_DIR/shell/lib/fleet-root.sh"

echo ""
echo "=== RevKit Bootstrap ==="
echo "Source:   $SCRIPT_DIR"
echo "Platform: $REVKIT_OS"
[ "$DRY_RUN" -eq 1 ] && echo "Mode:     dry-run (no changes)"
echo ""

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '  [dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

# ---------------------------------------------------------------------------
# Resolve platform-appropriate directories
# ---------------------------------------------------------------------------

# helpers dir: user-owned on macOS (no sudo), system-wide on Linux/WSL.
# Matched lib prefix is always <prefix>/lib/revkit next to <prefix>/bin.
if revkit_is_macos; then
  HELPERS_DIR="$HOME/.local/bin"
else
  HELPERS_DIR="/usr/local/bin"
fi
LIBS_DIR="$(cd "$(dirname "$HELPERS_DIR")" && pwd)/lib/revkit"

# RC files: hook into every present rc file + the platform-primary one.
_rc_files=()
[ -f "$HOME/.bashrc" ] && _rc_files+=("$HOME/.bashrc")
[ -f "$HOME/.zshrc"  ] && _rc_files+=("$HOME/.zshrc")
# Ensure at least one file exists to receive the hook.
if [ ${#_rc_files[@]} -eq 0 ]; then
  if revkit_is_macos; then
    _rc_files+=("$HOME/.zshrc")
  else
    _rc_files+=("$HOME/.bashrc")
  fi
fi

# ---------------------------------------------------------------------------
# Step 1: Install helper scripts
# ---------------------------------------------------------------------------
echo "[1] Installing helper scripts to $HELPERS_DIR..."
if [ "$DRY_RUN" -eq 0 ] && ! revkit_is_macos; then
  sudo mkdir -p "$HELPERS_DIR"
elif [ "$DRY_RUN" -eq 0 ]; then
  mkdir -p "$HELPERS_DIR"
fi

_installed=0
for script in "$SCRIPT_DIR/shell/bin/"*.sh; do
  [ -f "$script" ] || continue
  name="$(basename "$script")"
  case "$name" in
    rfc.sh|rfx.sh|rfg.sh)
      if [ -e /etc/revealfleet/agents/runtime.json ]; then
        printf '  [bound-runtime] %s; reviewed runtime provisioning owns this file\n' "$name"
        continue
      fi ;;
  esac
  # Skip WSL-only helpers on non-WSL platforms.
  case "$name" in
    mount-sandbox-drive.sh | sandbox-services.sh | sandbox-validate.sh | wsl-status.sh)
      if ! revkit_is_wsl; then
        printf '  [skip-wsl] %s\n' "$name"
        continue
      fi
      ;;
  esac
  if revkit_is_macos; then
    run cp "$script" "$HELPERS_DIR/$name"
    run chmod +x "$HELPERS_DIR/$name"
  else
    # Positional-arg form: $script reaches sed as "$1", never re-parsed by a
    # second shell (an injection-safe replacement for `bash -c "... $script ..."`).
    run sh -c 'sed "s/\r$//" "$1" | sudo tee "$2" >/dev/null' _ "$script" "$HELPERS_DIR/$name"
    run sudo chmod +x "$HELPERS_DIR/$name"
  fi
  printf '  Installed: %s/%s\n' "$HELPERS_DIR" "$name"
  _installed=$((_installed + 1))
  # Unsuffixed PATH name so `revkit-mode` works in bare shells too.
  if [ "$name" = "revkit-mode.sh" ]; then
    if revkit_is_macos; then
      run cp "$HELPERS_DIR/$name" "$HELPERS_DIR/revkit-mode"
      run chmod +x "$HELPERS_DIR/revkit-mode"
    else
      run sudo cp "$HELPERS_DIR/$name" "$HELPERS_DIR/revkit-mode"
      run sudo chmod +x "$HELPERS_DIR/revkit-mode"
    fi
    printf '  Installed: %s/revkit-mode\n' "$HELPERS_DIR"
  fi
done
printf '  %d helper(s) installed.\n' "$_installed"

# Converge historical user-owned source-tree short commands on the maintained
# installed launchers. This updates command links only; runtime admission still
# requires accepted root provisioning. Custom command collisions fail closed.
echo "[1a] Installing maintained agent command links..."
run /usr/bin/python3 -I "$SCRIPT_DIR/shell/lib/agent-runtime.py" commands

# GAP-351: the untracked tmux launcher lived at ~/.local/bin/revealui (no
# .sh suffix) and still pointed at ~/projects. Always overwrite that PATH
# name with the tracked retire shim so muscle memory cannot start tmux.
echo "[1b] Installing retired revealui PATH name at ~/.local/bin/revealui..."
_shim="$SCRIPT_DIR/shell/bin/revealui.sh"
if [ -f "$_shim" ]; then
  if [ "$DRY_RUN" -eq 0 ]; then
    mkdir -p "$HOME/.local/bin"
    sed 's/\r$//' "$_shim" > "$HOME/.local/bin/revealui"
    chmod +x "$HOME/.local/bin/revealui"
  else
    printf '  [dry-run] %s -> %s/revealui\n' "$_shim" "$HOME/.local/bin"
  fi
  printf '  Installed: %s/revealui (retired; use rfg / rfc)\n' "$HOME/.local/bin"
else
  printf '  [skip] %s missing\n' "$_shim"
fi

# Matched lib prefix: rfg/rfc copies in <prefix>/bin load <prefix>/lib/revkit.
# This is the portable install unit (Linux /usr/local, macOS ~/.local) — not $HOME/revealfleet.
echo "[1d] Installing matched libs to $LIBS_DIR..."
if [ "$DRY_RUN" -eq 0 ] && ! revkit_is_macos; then
  sudo mkdir -p "$LIBS_DIR"
elif [ "$DRY_RUN" -eq 0 ]; then
  mkdir -p "$LIBS_DIR"
fi
_lib_n=0
for lib in "$SCRIPT_DIR/shell/lib/"*.sh "$SCRIPT_DIR/shell/lib/"*.py; do
  [ -f "$lib" ] || continue
  name="$(basename "$lib")"
  if [ "$name" = agent-runtime.py ] && [ -e /etc/revealfleet/agents/runtime.json ]; then
    printf '  [bound-runtime] %s; reviewed runtime provisioning owns this file\n' "$name"
    continue
  fi
  if revkit_is_macos; then
    run cp "$lib" "$LIBS_DIR/$name"
  else
    run sh -c 'sed "s/\r$//" "$1" | sudo tee "$2" >/dev/null' _ "$lib" "$LIBS_DIR/$name"
  fi
  _lib_n=$((_lib_n + 1))
done
if [ -d "$SCRIPT_DIR/shell/grok-home" ]; then
  if revkit_is_macos; then
    run mkdir -p "$LIBS_DIR/grok-home"
    run cp "$SCRIPT_DIR/shell/grok-home/AGENTS.md" "$LIBS_DIR/grok-home/AGENTS.md"
  else
    run sudo mkdir -p "$LIBS_DIR/grok-home"
    run sh -c 'sed "s/\r$//" "$1" | sudo tee "$2" >/dev/null' _ \
      "$SCRIPT_DIR/shell/grok-home/AGENTS.md" "$LIBS_DIR/grok-home/AGENTS.md"
  fi
fi
_FLEET_PIN="$(rfg_infer_fleet_from_path "$SCRIPT_DIR" 2>/dev/null || true)"
_PIN_BODY="# revkit matched-prefix pin. Absolute paths. Generated by bootstrap.sh."$'\n'
_PIN_BODY+="REVEALUI_ROOT=$SCRIPT_DIR"$'\n'
if [ -n "$_FLEET_PIN" ]; then
  _PIN_BODY+="REVEALFLEET_ROOT=$_FLEET_PIN"$'\n'
fi
if [ "$DRY_RUN" -eq 0 ]; then
  if revkit_is_macos; then
    printf '%s' "$_PIN_BODY" > "$LIBS_DIR/pin.env"
  else
    printf '%s' "$_PIN_BODY" | sudo tee "$LIBS_DIR/pin.env" >/dev/null
  fi
else
  printf '  [dry-run] pin.env REVEALUI_ROOT=%s REVEALFLEET_ROOT=%s\n' \
    "$SCRIPT_DIR" "${_FLEET_PIN:-unset}"
fi
printf '  %d lib(s) + pin at %s\n' "$_lib_n" "$LIBS_DIR"

# Deploy Grok vendor hooks from the product manager (SSOT in git). HOME is
# the attach point Grok CLI requires; operators must not `cp` policy there.
echo "[1c] Attaching Grok vendor hooks from product manager (if present)..."
# shellcheck disable=SC1091
if [ -f "$SCRIPT_DIR/shell/lib/grok-attach.sh" ]; then
  . "$SCRIPT_DIR/shell/lib/grok-attach.sh"
  if [ -f "$SCRIPT_DIR/shell/lib/fleet-root.sh" ]; then
    # shellcheck disable=SC1091
    . "$SCRIPT_DIR/shell/lib/fleet-root.sh"
  fi
  _product=""
  if [ -n "${_FLEET_PIN:-}" ]; then
    _product="$_FLEET_PIN/revealui"
  else
    _product="$(rfg_resolve_fleet_root 2>/dev/null || true)"
    [ -n "$_product" ] && _product="$_product/revealui"
  fi
  if [ -z "$_product" ]; then
    printf '  [skip] fleet root unresolved (set REVEALFLEET_ROOT)\n'
  elif [ "$DRY_RUN" -eq 0 ]; then
    rfg_attach_grok_constitution
    rfg_attach_grok_hooks "$_product"
    printf '  Attached Grok HOME stub + hooks from %s\n' "$_product"
  else
    printf '  [dry-run] rfg_attach_grok_constitution; rfg_attach_grok_hooks %s\n' "$_product"
  fi
else
  printf '  [skip] grok-attach.sh missing\n'
fi

# Shared shell libs (rfg worktree-env, mcp-env, …) next to helpers so installed
# rfg.sh can source them without requiring a revkit git checkout on PATH.
_lib_installed=0
_lib_dest="$(dirname "$HELPERS_DIR")/lib/revkit"
if [ "$DRY_RUN" -eq 0 ]; then
  if revkit_is_macos; then
    mkdir -p "$_lib_dest"
  else
    sudo mkdir -p "$_lib_dest"
  fi
fi
for lib in "$SCRIPT_DIR/shell/lib/"*.sh "$SCRIPT_DIR/shell/lib/"*.py; do
  [ -f "$lib" ] || continue
  name="$(basename "$lib")"
  if [ "$name" = agent-runtime.py ] && [ -e /etc/revealfleet/agents/runtime.json ]; then
    printf '  [bound-runtime] %s; reviewed runtime provisioning owns this file\n' "$name"
    continue
  fi
  if revkit_is_macos; then
    run cp "$lib" "$_lib_dest/$name"
    run chmod 644 "$_lib_dest/$name"
  else
    run sh -c 'sed "s/\r$//" "$1" | sudo tee "$2" >/dev/null' _ "$lib" "$_lib_dest/$name"
    run sudo chmod 644 "$_lib_dest/$name"
  fi
  printf '  Installed lib: %s/%s\n' "$_lib_dest" "$name"
  _lib_installed=$((_lib_installed + 1))
done
printf '  %d shell lib(s) installed.\n' "$_lib_installed"

# Grok HOME stub (AGENTS.md only) next to grok-attach.sh.
_gh_src="$SCRIPT_DIR/shell/grok-home"
_gh_dest="$_lib_dest/grok-home"
if [ -f "$_gh_src/AGENTS.md" ]; then
  if [ "$DRY_RUN" -eq 0 ]; then
    if revkit_is_macos; then
      mkdir -p "$_gh_dest"
    else
      sudo mkdir -p "$_gh_dest"
    fi
  fi
  if revkit_is_macos; then
    run cp "$_gh_src/AGENTS.md" "$_gh_dest/AGENTS.md"
    run chmod 644 "$_gh_dest/AGENTS.md"
  else
    run sh -c 'sed "s/\r$//" "$1" | sudo tee "$2" >/dev/null' _ "$_gh_src/AGENTS.md" "$_gh_dest/AGENTS.md"
    run sudo chmod 644 "$_gh_dest/AGENTS.md"
  fi
  printf '  Installed Grok home stub: %s/AGENTS.md\n' "$_gh_dest"
else
  printf '  [skip] shell/grok-home/AGENTS.md missing\n'
fi

# ---------------------------------------------------------------------------
# Step 2: Sudoers — WSL only (passwordless mount for sandbox drive)
# ---------------------------------------------------------------------------
if revkit_is_wsl; then
  echo "[2] Configuring sudoers for passwordless mount..."
  SUDOERS_FILE="/etc/sudoers.d/wsl-revealui"
  CURRENT_USER="$(whoami)"
  if [ "$DRY_RUN" -eq 0 ]; then
    sudo tee "$SUDOERS_FILE" > /dev/null << EOF
# RevKit — passwordless mount (pinned to --mount-only; --init requires interactive sudo).
$CURRENT_USER ALL=(ALL) NOPASSWD: /usr/local/bin/mount-sandbox-drive.sh --mount-only
EOF
    sudo chmod 0440 "$SUDOERS_FILE"
    if sudo visudo -cf "$SUDOERS_FILE" > /dev/null 2>&1; then
      echo "  Sudoers validated (NOPASSWD pinned to --mount-only)"
    else
      echo "  ERROR: Sudoers syntax error, removing" >&2
      sudo rm "$SUDOERS_FILE"
      exit 1
    fi
  else
    printf '  [dry-run] would write %s\n' "$SUDOERS_FILE"
  fi
else
  echo "[2] Sudoers — skipped (not WSL)"
fi

# ---------------------------------------------------------------------------
# Step 3: RC hook (bash + zsh)
# ---------------------------------------------------------------------------
echo "[3] Adding RevKit hook to rc file(s)..."
MARKER="# --- RevealUI environment mode ---"
END_MARKER="# --- end RevealUI ---"

for rcfile in "${_rc_files[@]}"; do
  # One-time pristine backup before any in-place rewrite. Guarded so re-runs
  # never clobber the original snapshot with already-modified content.
  if [ "$DRY_RUN" -eq 0 ] && [ -f "$rcfile" ] && [ ! -f "$rcfile.revkit.bak" ]; then
    cp "$rcfile" "$rcfile.revkit.bak"
  fi

  # Self-healing: remove any stale RevKit block before re-adding. Strip only
  # when BOTH markers are present — a lone OPEN marker (truncated/hand-edited
  # rc) would otherwise make awk drop everything to EOF.
  if grep -qF "$MARKER" "$rcfile" 2>/dev/null && grep -qF "$END_MARKER" "$rcfile" 2>/dev/null; then
    if [ "$DRY_RUN" -eq 0 ]; then
      # Temp beside the target so the final mv is an atomic same-fs rename.
      _tmp="$(mktemp "${rcfile}.revkit.XXXXXX")"
      # END guard: if the OPEN block never closed, drop stays set -> exit 3 ->
      # leave the original untouched rather than truncate it.
      if awk -v s="$MARKER" -v e="$END_MARKER" '
        $0 == s { drop = 1 }
        drop != 1 { print }
        $0 == e { drop = 0 }
        END { if (drop) exit 3 }
      ' "$rcfile" > "$_tmp"; then
        mv "$_tmp" "$rcfile"
        printf '  Removed stale hook from %s (reinstalling)\n' "$rcfile"
      else
        rm -f "$_tmp"
        printf '  WARNING: %s has an unterminated RevKit block; left untouched\n' "$rcfile" >&2
      fi
    else
      printf '  Removed stale hook from %s (reinstalling)\n' "$rcfile"
    fi
  fi

  if [ "$DRY_RUN" -eq 0 ]; then
    # Atomic append: assemble (existing + new block) in a sibling temp, then
    # rename into place so the rc file is never left half-written.
    _tmp="$(mktemp "${rcfile}.revkit.XXXXXX")"
    [ -f "$rcfile" ] && cat "$rcfile" > "$_tmp"
    cat >> "$_tmp" << HOOKEOF

# --- RevealUI environment mode ---
# Absolute pins captured at bootstrap — not \$HOME/revealfleet at runtime.
export REVEALUI_ROOT="$SCRIPT_DIR"
${_FLEET_PIN:+export REVEALFLEET_ROOT="$_FLEET_PIN"}
# Guard: apply once per terminal session. Mode resolution (env >
# ~/.config/revkit/mode > fleet) lives in shell/lib/revkit-mode.sh.
# managed is a silent alias for fleet. Subshells inherit REVEALUI_SHELL_READY.
if [ -z "\${REVEALUI_SHELL_READY:-}" ]; then
  if [ -f "\${REVEALUI_ROOT}/shell/lib/revkit-mode.sh" ]; then
    . "\${REVEALUI_ROOT}/shell/lib/revkit-mode.sh"
    revkit_mode_activate
  else
    export REVEALUI_MODE="bare"
    export REVEALUI_SHELL_READY=1
    printf '\033[0;37m● RevKit: bare\033[0m\n'
  fi
fi
# --- end RevealUI ---
HOOKEOF
    mv "$_tmp" "$rcfile"
  else
    printf '  [dry-run] would append hook to %s\n' "$rcfile"
  fi
  printf '  Hook installed: %s\n' "$rcfile"
done

# ---------------------------------------------------------------------------
# Step 4: Git + SSH configs
# ---------------------------------------------------------------------------
echo "[4] Linking git and SSH configs..."
CONFIGS_DIR="$SCRIPT_DIR/shell/config"
LOCAL_CFG="$HOME/.config/revkit"

if [ "$DRY_RUN" -eq 0 ]; then
  mkdir -p "$LOCAL_CFG"
  if [ ! -f "$LOCAL_CFG/identity.gitconfig" ]; then
    _gn="$(git config --global user.name 2>/dev/null || true)"
    _ge="$(git config --global user.email 2>/dev/null || true)"
    {
      echo "# RevKit per-user git identity — machine-local, never committed."
      echo "[user]"
      printf '\tname = %s\n' "$_gn"
      printf '\temail = %s\n' "$_ge"
    } > "$LOCAL_CFG/identity.gitconfig"
    if [ -n "$_gn" ] && [ -n "$_ge" ]; then
      echo "  Seeded $LOCAL_CFG/identity.gitconfig from existing git identity"
    else
      echo "  Created $LOCAL_CFG/identity.gitconfig — set your git name + email there"
    fi
  else
    echo "  $LOCAL_CFG/identity.gitconfig already exists"
  fi

  if [ ! -f "$LOCAL_CFG/ssh.local" ]; then
    {
      echo "# RevKit per-user SSH overrides — machine-local, never committed."
      echo "# Add Host blocks here; the tracked ssh-config includes this file."
    } > "$LOCAL_CFG/ssh.local"
    echo "  Created $LOCAL_CFG/ssh.local"
  fi

  if [ -f "$CONFIGS_DIR/gitconfig" ]; then
    git config --global include.path "$CONFIGS_DIR/gitconfig"
    echo "  Git config: include.path → $CONFIGS_DIR/gitconfig"
  fi

  if [ -f "$CONFIGS_DIR/ssh-config" ]; then
    mkdir -p ~/.ssh && chmod 700 ~/.ssh
    if ! grep -qF "Include $CONFIGS_DIR/ssh-config" ~/.ssh/config 2>/dev/null; then
      if [ -f ~/.ssh/config ]; then
        _tmp="$(mktemp)"
        printf 'Include %s\n\n' "$CONFIGS_DIR/ssh-config" > "$_tmp"
        cat ~/.ssh/config >> "$_tmp"
        mv "$_tmp" ~/.ssh/config
      else
        printf 'Include %s\n' "$CONFIGS_DIR/ssh-config" > ~/.ssh/config
      fi
      chmod 600 ~/.ssh/config
      echo "  SSH config: Include directive added"
    else
      echo "  SSH config: Include already present"
    fi
  fi
else
  printf '  [dry-run] would seed %s/{identity.gitconfig,ssh.local}\n' "$LOCAL_CFG"
  printf '  [dry-run] would set git include.path + SSH Include\n'
fi

# ---------------------------------------------------------------------------
# Step 5: WSL boot optimization — WSL only
# ---------------------------------------------------------------------------
if revkit_is_wsl; then
  echo "[5] Running WSL boot optimization..."
  BOOT_SCRIPT="$SCRIPT_DIR/shell/setup-wsl-boot.sh"
  if [ -f "$BOOT_SCRIPT" ]; then
    if [ "$DRY_RUN" -eq 0 ]; then
      sudo bash "$BOOT_SCRIPT"
    else
      printf '  [dry-run] would run %s\n' "$BOOT_SCRIPT"
    fi
  else
    printf '  WARNING: %s not found, skipping\n' "$BOOT_SCRIPT" >&2
  fi
else
  echo "[5] WSL boot optimization — skipped (not WSL)"
fi

# ---------------------------------------------------------------------------
# Step 6: Sandbox directory init — WSL only
# ---------------------------------------------------------------------------
if revkit_is_wsl; then
  if mountpoint -q /mnt/sandbox 2>/dev/null; then
    echo "[6] Initializing Sandbox directories..."
    for d in databases/postgres databases/redis databases/supabase models cache; do
      run mkdir -p "/mnt/sandbox/$d"
    done
    echo "  Sandbox directories initialized"
  else
    echo "[6] Sandbox drive not mounted, skipping directory init"
  fi
else
  echo "[6] Sandbox directories — skipped (not WSL)"
fi

# Vendor maintenance is explicit compatibility setup, never the fleet default.
if [ "$CLAUDE_SETUP" -eq 1 ]; then
# ---------------------------------------------------------------------------
# Step 7: Claude global config (~/.claude) via the claude-config repo
# ---------------------------------------------------------------------------
# Durable replacement for the RETIRED symlink-into-worktree mechanism: ~/.claude
# is a real-file git clone of claude-config (layer L1); reusable skills come from
# the revskills plugin (layer L2, declared in claude-config's settings.json).
# NEVER symlink ~/.claude entries into a revealfleet worktree — that outage is what
# this step exists to prevent.
echo "[7] Wiring Claude global config (~/.claude) from claude-config..."
CC_REMOTE="git@github.com-revealui:RevealUIStudio/claude-config.git"
CC_DIR="$HOME/.claude"

if ! command -v git >/dev/null 2>&1; then
  echo "  WARNING: git not in PATH — skipping claude-config" >&2
elif [ -d "$CC_DIR/.git" ]; then
  _cc_origin="$(git -C "$CC_DIR" remote get-url origin 2>/dev/null || true)"
  case "$_cc_origin" in
    *claude-config*)
      # Already our repo — fast-forward only. Never resets/clobbers: machine-local
      # runtime state (projects/, sessions/, history.jsonl, settings.local.json)
      # is untracked + gitignored and is left exactly as-is.
      if [ "$DRY_RUN" -eq 0 ]; then
        git -C "$CC_DIR" fetch --quiet origin main || true
        if git -C "$CC_DIR" merge --ff-only origin/main >/dev/null 2>&1; then
          echo "  claude-config: fast-forwarded ~/.claude to origin/main"
        else
          echo "  claude-config: local main diverged from origin/main; left as-is (reconcile manually)"
        fi
      else
        printf '  [dry-run] would fetch + ff-only merge %s\n' "$CC_REMOTE"
      fi
      ;;
    *)
      printf '  WARNING: %s is a git repo with a different origin (%s); left untouched\n' \
        "$CC_DIR" "${_cc_origin:-none}" >&2
      ;;
  esac
else
  # Fresh machine: initialize ~/.claude as a claude-config clone IN PLACE so any
  # pre-existing runtime state is preserved. checkout WITHOUT -f aborts rather
  # than overwrite an existing real config file — non-clobbering by construction.
  if [ "$DRY_RUN" -eq 0 ]; then
    mkdir -p "$CC_DIR"
    git -C "$CC_DIR" init --quiet
    git -C "$CC_DIR" remote add origin "$CC_REMOTE" 2>/dev/null || \
      git -C "$CC_DIR" remote set-url origin "$CC_REMOTE"
    if git -C "$CC_DIR" fetch --quiet origin main && \
       git -C "$CC_DIR" checkout -B main origin/main >/dev/null 2>&1; then
      git -C "$CC_DIR" branch --set-upstream-to=origin/main main >/dev/null 2>&1 || true
      echo "  claude-config: initialized ~/.claude from origin/main (real files, no symlinks)"
    else
      echo "  WARNING: could not populate ~/.claude from claude-config" >&2
      echo "           (pre-existing config files or fetch failed); left untouched — reconcile manually" >&2
    fi
  else
    printf '  [dry-run] would git init %s + fetch/checkout %s\n' "$CC_DIR" "$CC_REMOTE"
  fi
fi

# Assertion: the retired anti-pattern must never return. Fail loudly if any
# ~/.claude entry is a symlink pointing into a revealfleet worktree.
if [ -d "$CC_DIR" ]; then
  _cc_bad="$(find "$CC_DIR" -maxdepth 2 -type l \( -lname '*revealfleet*' -o -lname '*revealfleet*' \) 2>/dev/null || true)"
  if [ -n "$_cc_bad" ]; then
    printf '  ERROR: symlink-into-worktree detected under ~/.claude (retired mechanism):\n' >&2
    printf '%s\n' "$_cc_bad" >&2
    exit 1
  fi
fi

# revskills skills plugin (L2): declare the marketplace so `claude` can resolve
# the enabledPlugins entry already present in claude-config's settings.json.
# Idempotent — only adds when absent.
if command -v claude >/dev/null 2>&1; then
  if claude plugin marketplace list 2>/dev/null | grep -q "revskills"; then
    echo "  revskills marketplace already present"
  elif [ "$DRY_RUN" -eq 0 ]; then
    if claude plugin marketplace add RevealUIStudio/revskills >/dev/null 2>&1; then
      echo "  revskills marketplace added"
    else
      echo "  WARNING: could not add revskills marketplace (add manually if needed)" >&2
    fi
  else
    printf '  [dry-run] would run: claude plugin marketplace add RevealUIStudio/revskills\n'
  fi
else
  echo "  claude CLI not in PATH — skipping revskills marketplace add (settings.json still declares it)"
fi

# ---------------------------------------------------------------------------
# Step 8: Claude Code M-4 scanner hook
# ---------------------------------------------------------------------------
echo "[8] Deploying Claude Code M-4 scanner hook..."
CLAUDE_HOOKS_DIR="$HOME/.claude/hooks"
M4_SRC="$SCRIPT_DIR/shell/bin/m4-sudoers-fs-scanner.js"
M4_DEST="$CLAUDE_HOOKS_DIR/m4-sudoers-fs-scanner.js"

if [ ! -f "$M4_SRC" ]; then
  printf '  WARNING: %s not found — M-4 scanner not deployed\n' "$M4_SRC" >&2
elif ! command -v node >/dev/null 2>&1; then
  echo "  WARNING: node not in PATH — skipping M-4 scanner deploy" >&2
else
  if ! node --check "$M4_SRC" >/dev/null 2>&1; then
    printf '  ERROR: %s failed node --check; refusing to deploy\n' "$M4_SRC" >&2
    exit 1
  fi
  if [ "$DRY_RUN" -eq 0 ]; then
    mkdir -p "$CLAUDE_HOOKS_DIR"
    if [ -f "$M4_DEST" ] && cmp -s "$M4_SRC" "$M4_DEST"; then
      echo "  $M4_DEST already up to date"
    else
      sed 's/\r$//' "$M4_SRC" > "$M4_DEST"
      chmod 0644 "$M4_DEST"
      printf '  Deployed: %s\n' "$M4_DEST"
    fi
  else
    printf '  [dry-run] would deploy to %s\n' "$M4_DEST"
  fi
  echo "  Note: wire M-4 into ~/.claude/hooks/session-start.js (one-time edit)"
fi

# ---------------------------------------------------------------------------
# Step 9: Shared project policy belongs to the RevealUI manager
# ---------------------------------------------------------------------------
echo "[9] Shared project policy: .revealui/manager.json and .revealui/content/."
echo "  Generate Claude and other vendor adapters from the reviewed project manager."
echo "  Legacy revcon Claude-profile deployment is retired; existing files are preserved."

else
  echo "[7-9] RevealUI native default; Claude compatibility setup skipped."
fi

# ---------------------------------------------------------------------------
# Step 10: Fleet-wide pre-push hook (M-11)
# ---------------------------------------------------------------------------
echo "[10] Wiring fleet-wide pre-push hook (M-11)..."
HOOKS_SRC_DIR="$SCRIPT_DIR/git-hooks"
PRE_PUSH_HOOK="$HOOKS_SRC_DIR/pre-push"
# Deploy hooks to a stable, user-owned path OUTSIDE the repo. Pointing
# core.hooksPath at the in-repo copy would run a CRLF-corrupted hook whenever
# the tree was checked out with autocrlf=true; deploying an LF-normalized copy
# here keeps M-11 working regardless of the clone's line-ending settings.
HOOKS_DIR="$HOME/.config/revkit/git-hooks"

if [ ! -f "$PRE_PUSH_HOOK" ]; then
  printf '  WARNING: %s not found — skipping M-11\n' "$PRE_PUSH_HOOK" >&2
elif ! bash -n "$PRE_PUSH_HOOK" >/dev/null 2>&1; then
  printf '  ERROR: %s failed bash -n; refusing to wire M-11\n' "$PRE_PUSH_HOOK" >&2
  exit 1
else
  if [ "$DRY_RUN" -eq 0 ]; then
    mkdir -p "$HOOKS_DIR"
    sed 's/\r$//' "$PRE_PUSH_HOOK" > "$HOOKS_DIR/pre-push"
    chmod +x "$HOOKS_DIR/pre-push"
    EXISTING="$(git config --global --get core.hooksPath 2>/dev/null || true)"
    if [ "$EXISTING" = "$HOOKS_DIR" ]; then
      echo "  global core.hooksPath already set (no-op)"
    elif [ -z "$EXISTING" ] || [ "$EXISTING" = "$HOOKS_SRC_DIR" ]; then
      # Fresh install, or migrating off the legacy in-repo hooks path.
      git config --global core.hooksPath "$HOOKS_DIR"
      printf '  Set: global core.hooksPath = %s\n' "$HOOKS_DIR"
    else
      printf '  ERROR: global core.hooksPath already points elsewhere:\n' >&2
      printf '    current: %s\n' "$EXISTING" >&2
      printf '    revkit:  %s\n' "$HOOKS_DIR" >&2
      printf '  Resolve: git config --global --unset core.hooksPath\n' >&2
      exit 1
    fi
    echo "  M-11 active: pre-push rejects direct/force/unsigned pushes to main + test"
  else
    printf '  [dry-run] would deploy LF-normalized pre-push to %s and set core.hooksPath\n' "$HOOKS_DIR"
  fi
fi

echo ""
echo "=== RevKit Bootstrap Complete ($REVKIT_OS) ==="
echo ""
echo "Restart your shell or:"
if revkit_is_macos; then
  echo "  source ~/.zshrc"
else
  echo "  source ~/.bashrc"
fi
echo ""
