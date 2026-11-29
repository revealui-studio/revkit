"""Existing native reviewed-command renderer and private output custody.

Approval evidence is operator-owned DATA, never root attestation or permission.
Privileged source intake retains its separate reviewed bootstrap boundary.
Operator delivery permits only a closed privileged read of authenticated DATA.
"""
import base64
import ast
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import stat
import subprocess
import sys
import contextlib
import io
import zlib
import errno

POLICY = Path('/etc/revealfleet/agents/runtime.json')
BROKER = Path('/usr/local/lib/revkit/agent-runtime.py')
STORE_PARTS = ('.local','share','revealfleet','agent-runtime','reviews')
LIMIT = 512*1024
# Preserve the existing checkout/export owner's256MiB per-file contract.
# LIMIT is the accepted planner-output parser bound, not a source-file cap.
INTAKE_FILE_LIMIT = 256*1024*1024
SOURCE_PACKET_LIMIT = 32*1024*1024
SOURCE_TOTAL_LIMIT = 16*1024*1024


class Refused(ValueError): pass


def require(ok, reason='native review output refused'):
    if not ok: raise Refused(reason)


def encoded(value): return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def compact(value): return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def digest(body): return hashlib.sha256(body).hexdigest()


def unique(pairs):
    value={}
    for key,item in pairs:
        require(key not in value);value[key]=item
    return value


def decoded(body, limit=LIMIT):
    require(0<len(body)<=limit)
    return json.loads(body,object_pairs_hook=unique,parse_float=lambda _:require(False),
                      parse_constant=lambda _:require(False))


def identity(info):
    return [info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid]


def directory(path, owner=None, *, no_git=False):
    path=Path(path)
    require(path.is_absolute() and '..' not in path.parts and len(str(path))<=4096 and len(path.parts)<=64)
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        if no_git:no_git_marker(fd)
        for part in path.parts[1:]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd);fd=child
            info=os.fstat(fd)
            require(owner is None or info.st_uid in {0,owner} and not info.st_mode&0o022)
            if no_git:no_git_marker(fd)
        return fd
    except BaseException:os.close(fd);raise


def no_git_marker(fd):
    try:os.stat('.git',dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError:return
    raise Refused('native input storage contains a Git checkout')


def regular(fd, uid=None):
    info=os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink==1)
    require(uid is None or info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o600)
    return info


def body_read(fd, limit=LIMIT):
    info=regular(fd);require(info.st_size<=limit)
    body=os.pread(fd,limit+1,0)
    require(len(body)==info.st_size and len(body)<=limit
            and (identity(info),info.st_size,info.st_mtime_ns,info.st_ctime_ns)==
                (identity(os.fstat(fd)),os.fstat(fd).st_size,os.fstat(fd).st_mtime_ns,os.fstat(fd).st_ctime_ns))
    return body


def source_read(path, limit=LIMIT, *, trusted=False):
    parent=directory(Path(path).parent,0 if trusted else None)
    try:
        fd=os.open(Path(path).name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        try:
            info=regular(fd)
            require(not trusted or info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o644)
            body=body_read(fd,limit)
            require(identity(os.stat(Path(path).name,dir_fd=parent,follow_symlinks=False))==identity(info))
            return body
        finally:os.close(fd)
    finally:os.close(parent)


def account():
    uid=os.getuid();require(uid==os.geteuid()!=0)
    entry=pwd.getpwuid(uid);home=Path(entry.pw_dir)
    fd=directory(home,uid)
    try:require(os.fstat(fd).st_uid==uid and stat.S_IMODE(os.fstat(fd).st_mode)==0o700)
    finally:os.close(fd)
    return uid,home


def preflight(binding, uid, home):
    raw=source_read(POLICY,65536,trusted=True);require(digest(raw)==binding['beforePolicySha256'])
    value=decoded(raw);policy=value['policy']
    require(policy['operatorUid']==uid and policy['operatorHome']==str(home))
    require(digest(source_read(BROKER,1024*1024,trusted=True))==binding['beforeBrokerSha256'])


def binding_check(value):
    require(type(value) is dict and set(value)=={'schema','nonce','source','manifest','sourceSha256',
        'brokerSha256','bootstrapSha256','beforeBrokerSha256','beforePolicySha256','ownerCodeSha256','operation'})
    require(type(value['schema']) is int and value['schema']==1)
    for key in ('nonce','sourceSha256','brokerSha256','bootstrapSha256','beforeBrokerSha256','beforePolicySha256','ownerCodeSha256'):
        require(type(value[key]) is str and re.fullmatch('[a-f0-9]{64}',value[key]))
    for key in ('source','manifest'):
        path=value[key];require(type(path) is str and 0<len(path)<=4096 and Path(path).is_absolute()
                               and '..' not in Path(path).parts and str(Path(path))==path)
    operation=value['operation']
    require(type(operation) is list and all(type(v) is str for v in operation))
    require(operation==['prepare-plan','source-only'] or len(operation)==4 and operation[:2] in
            (['prepare-plan','source-tools'],['prepare-plan','validation-toolchain'],['prepare-plan','validation-toolchain-rollback'])
            or len(operation)==3 and operation[0]=='checkout-review-provision')
    if len(operation)>2:
        require(len(operation[-2])<=4096 and Path(operation[-2]).is_absolute()
                and '..' not in Path(operation[-2]).parts and str(Path(operation[-2]))==operation[-2]
                and re.fullmatch('[a-f0-9]{64}',operation[-1]))
    return value


def store(home, uid, *, create):
    fd=directory(home,uid)
    try:
        for index,part in enumerate(STORE_PARTS):
            if create:
                try:os.mkdir(part,0o700,dir_fd=fd);os.fsync(fd)
                except FileExistsError:pass
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd);fd=child;info=os.fstat(fd)
            require(info.st_uid==uid and not info.st_mode&0o022)
            if index==len(STORE_PARTS)-1:require(stat.S_IMODE(info.st_mode)==0o700)
        return fd
    except BaseException:os.close(fd);raise


def child_dir(parent,name,uid):
    fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
    try:
        info=os.fstat(fd);require(info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o700)
        return fd
    except BaseException:os.close(fd);raise


def create_file(parent,name,uid):
    fd=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600,dir_fd=parent)
    try:os.fchmod(fd,0o600);regular(fd,uid);os.fsync(fd);os.fsync(parent);return fd
    except BaseException:os.close(fd);raise


def file_current(parent,name,fd,uid, expected=None):
    info=regular(fd,uid);named=os.stat(name,dir_fd=parent,follow_symlinks=False)
    require(identity(info)==identity(named) and named.st_nlink==1
            and (expected is None or identity(info)==expected),'native output inode changed; retained')


def write_new(parent,name,body,uid,*,identity_field=None):
    temporary='.record-'+secrets.token_hex(16)
    fd=create_file(parent,temporary,uid)
    try:
        if identity_field is not None:
            require(identity_field=='receiptIdentity' and type(body) is dict and identity_field not in body)
            body=encoded({**body,identity_field:identity(os.fstat(fd))})
        with os.fdopen(os.dup(fd),'wb') as stream:stream.write(body);stream.flush();os.fsync(stream.fileno())
        file_current(parent,temporary,fd,uid)
        require(ctypes.CDLL(None,use_errno=True).renameat2(parent,os.fsencode(temporary),parent,os.fsencode(name),1)==0,
                'native review record collision retained')
        file_current(parent,name,fd,uid);os.fsync(parent)
    finally:os.close(fd)


def json_file(parent,name,uid):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
    try:
        file_current(parent,name,fd,uid);body=body_read(fd);value=decoded(body)
        require(body==encoded(value));return value
    finally:os.close(fd)


def names(fd):
    result=os.listdir(fd);require(len(result)<=128,'native review retention capacity reached')
    return set(result)


def input_request(binding):
    operation=binding['operation']
    if operation[0]=='checkout-review-provision' or operation[:2] in (
            ['prepare-plan','source-tools'],['prepare-plan','validation-toolchain-rollback']):
        raw=source_read(Path(operation[-2]),LIMIT);require(digest(raw)==operation[-1])
        value=decoded(raw);require(raw==encoded(value) and type(value) is dict)
        return value
    return None


def executor_sha():
    body=globals().get('__review_owner_source_bytes__')
    require(type(body) is bytes,'use the maintained read-once native owner entry')
    return digest(body)


def command_text(binding):
    body=globals().get('__review_owner_source_bytes__');require(type(body) is bytes)
    require(0<len(body)<=131072 and digest(body)==binding['ownerCodeSha256'])
    program=('import base64,hashlib,sys,zlib\n'
        +'d=zlib.decompressobj()\n'
        +'b=d.decompress(base64.b64decode('+repr(base64.b64encode(zlib.compress(body)).decode())+',validate=True),131073)\n'
        +'assert 0<len(b)<=131072 and d.eof and not d.unconsumed_tail and not d.unused_data\n'
        +'assert hashlib.sha256(b).hexdigest()=='+repr(digest(body))+'\n'
        +'exec(compile(b,"<reviewed-native-output-owner>","exec"),'
        +'{"__name__":"__main__","__file__":"<reviewed-native-output-owner>","__review_owner_source_bytes__":b})\n')
    require(len(program.encode())<131072,'native review executor exceeds command argument bound')
    return '/usr/bin/python3 -I -c '+shlex.quote(program)+' capture '+shlex.quote(base64.b64encode(encoded(binding)).decode())+'\n'


def proposal(operation,uid,key,binding,*,create):
    if 'proposal' not in names(operation):
        require(create,'prepare the durable native review packet before privileged intake')
        require(executor_sha()==binding['ownerCodeSha256'])
        temporary='.proposal-init-'+secrets.token_hex(16)
        os.mkdir(temporary,0o700,dir_fd=operation);os.fsync(operation)
        fd=child_dir(operation,temporary,uid)
        try:
            body=command_text(binding).encode();write_new(fd,'command.sh',body,uid)
            record={'schema':1,'bindingSha256':key,'directoryIdentity':identity(os.fstat(fd)),
                    'commandIdentity':identity(os.stat('command.sh',dir_fd=fd,follow_symlinks=False)),
                    'commandSha256':digest(body),'rootAttestation':False}
            write_new(fd,'receipt.json',encoded(record),uid);os.fsync(fd)
            require(ctypes.CDLL(None,use_errno=True).renameat2(operation,os.fsencode(temporary),operation,b'proposal',1)==0,
                    'native review proposal collision retained')
            os.fsync(operation)
        finally:os.close(fd)
    fd=child_dir(operation,'proposal',uid)
    try:
        record=json_file(fd,'receipt.json',uid)
        require(set(record)=={'schema','bindingSha256','directoryIdentity','commandIdentity','commandSha256','rootAttestation'}
                and record['schema']==1 and record['bindingSha256']==key
                and record['directoryIdentity']==identity(os.fstat(fd)) and record['rootAttestation'] is False)
        command=os.open('command.sh',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        try:
            file_current(fd,'command.sh',command,uid,record['commandIdentity']);body=body_read(command)
            require(digest(body)==record['commandSha256'])
            return record,body
        finally:os.close(command)
    finally:os.close(fd)


def attempt_names(operation):
    return sorted(name for name in names(operation)-{'metadata.json','lock','proposal','renewal-application'}
                  if not re.fullmatch(r'\.(attempt|proposal|application)-init-[a-f0-9]{32}',name))


def namespace_current(home,uid,key,operation,attempt=None,attempt_fd=None):
    base=store(home,uid,create=False)
    try:
        fresh=child_dir(base,key,uid)
        try:
            require(identity(os.fstat(fresh))==identity(os.fstat(operation)),'review namespace changed; evidence retained')
            if attempt is not None:
                current=child_dir(fresh,attempt,uid)
                try:require(identity(os.fstat(current))==identity(os.fstat(attempt_fd)))
                finally:os.close(current)
        finally:os.close(fresh)
    finally:os.close(base)


def source_name(name):
    require(type(name) is str and len(name)<=512)
    parts=name.split('/')
    require(1<=len(parts)<=16 and all(re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,127}',p)
            and p not in {'.','..'} for p in parts))


def source_payload_check(manifest, bodies, pins):
    """Closed source DATA, not source admission or execution permission."""
    require(type(manifest) is dict and type(bodies) is dict and set(manifest)==set(bodies)
            and 1<=len(manifest)<=256 and digest(compact(manifest))==pins['sourceSha256'])
    require({'bootstrap.sh','shell/lib/agent-runtime.py','shell/lib/runtime-review-output.py'}<=set(manifest))
    total=0
    for name,value in manifest.items():
        source_name(name);require(type(value) is str and re.fullmatch('[a-f0-9]{64}',value))
        body=bodies[name];require(type(body) is bytes and len(body)<=1024*1024 and digest(body)==value)
        total+=len(body);require(total<=SOURCE_TOTAL_LIMIT)
    require(manifest['bootstrap.sh']==pins['bootstrapSha256'] and len(bodies['bootstrap.sh'])<=131072
            and manifest['shell/lib/runtime-review-output.py']==pins['ownerCodeSha256']
            and len(bodies['shell/lib/runtime-review-output.py'])<=131072
            and manifest['shell/lib/agent-runtime.py']==pins['brokerSha256'])


def delivered_source(manifest,bodies,pins,uid,home):
    """Private inputs owned by this same review owner; no checkout dependency."""
    source_payload_check(manifest,bodies,pins)
    base=store(home,uid,create=True)
    base_identity=identity(os.fstat(base))
    try:
        try:os.mkdir('inputs',0o700,dir_fd=base);os.fsync(base)
        except FileExistsError:pass
        inputs=child_dir(base,'inputs',uid)
        inputs_identity=identity(os.fstat(inputs))
        try:
            key=pins['sourceSha256']
            try:os.stat(key,dir_fd=inputs,follow_symlinks=False);existing=True
            except FileNotFoundError:existing=False
            if not existing:
                staging='.input-init-'+secrets.token_hex(16)
                os.mkdir(staging,0o700,dir_fd=inputs);os.fsync(inputs)
                fd=child_dir(inputs,staging,uid)
                try:
                    os.mkdir('source',0o700,dir_fd=fd)
                    source=child_dir(fd,'source',uid)
                    try:
                        identities={}
                        for name,body in sorted(bodies.items()):
                            parent=os.dup(source)
                            try:
                                for part in name.split('/')[:-1]:
                                    try:os.mkdir(part,0o700,dir_fd=parent);os.fsync(parent)
                                    except FileExistsError:pass
                                    child=child_dir(parent,part,uid);os.close(parent);parent=child
                                leaf=name.split('/')[-1];write_new(parent,leaf,body,uid)
                                identities[name]=identity(os.stat(leaf,dir_fd=parent,follow_symlinks=False))
                            finally:os.close(parent)
                        os.fsync(source)
                        record={'schema':1,'sourceSha256':key,'directoryIdentity':identity(os.fstat(fd)),
                            'sourceIdentity':identity(os.fstat(source)),'fileIdentities':identities,'rootAttestation':False}
                    finally:os.close(source)
                    write_new(fd,'runtime-manifest.json',encoded(manifest),uid)
                    record['manifestIdentity']=identity(os.stat('runtime-manifest.json',dir_fd=fd,follow_symlinks=False))
                    write_new(fd,'receipt.json',encoded(record),uid);os.fsync(fd)
                    require(ctypes.CDLL(None,use_errno=True).renameat2(inputs,os.fsencode(staging),inputs,os.fsencode(key),1)==0,
                            'private source delivery collision retained')
                    os.fsync(inputs)
                finally:os.close(fd)
            fd=child_dir(inputs,key,uid)
            try:
                require(names(fd)=={'source','runtime-manifest.json','receipt.json'})
                record=json_file(fd,'receipt.json',uid)
                require(set(record)=={'schema','sourceSha256','directoryIdentity','sourceIdentity','fileIdentities',
                    'rootAttestation','manifestIdentity'} and type(record['schema']) is int and record['schema']==1 and record['sourceSha256']==key
                    and record['directoryIdentity']==identity(os.fstat(fd)) and record['rootAttestation'] is False
                    and set(record['fileIdentities'])==set(manifest))
                require(json_file(fd,'runtime-manifest.json',uid)==manifest
                        and identity(os.stat('runtime-manifest.json',dir_fd=fd,follow_symlinks=False))==record['manifestIdentity'])
                source=child_dir(fd,'source',uid)
                try:
                    require(identity(os.fstat(source))==record['sourceIdentity'])
                    def verify(parent,prefix=''):
                        expected={name[len(prefix):].split('/')[0] for name in manifest if name.startswith(prefix)}
                        require(names(parent)==expected,'private source contains foreign entries')
                        for leaf in sorted(expected):
                            name=prefix+leaf
                            if name in manifest:
                                data=os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
                                try:
                                    file_current(parent,leaf,data,uid,record['fileIdentities'][name])
                                    require(digest(body_read(data,1024*1024))==manifest[name]);os.fsync(data)
                                finally:os.close(data)
                            else:
                                child=child_dir(parent,leaf,uid)
                                try:verify(child,name+'/')
                                finally:os.close(child)
                        os.fsync(parent)
                    verify(source)
                finally:os.close(source)
                os.fsync(fd);os.fsync(inputs);os.fsync(base)
            finally:os.close(fd)
        finally:os.close(inputs)
    finally:os.close(base)
    path=home.joinpath(*STORE_PARTS)/'inputs'/pins['sourceSha256']
    def current():
        # Byte equality is insufficient after a namespace replacement. Reopen
        # the entire fixed chain and prove the original acknowledged inodes.
        fresh_base=store(home,uid,create=False)
        try:
            require(identity(os.fstat(fresh_base))==base_identity)
            fresh_inputs=child_dir(fresh_base,'inputs',uid)
            try:
                require(identity(os.fstat(fresh_inputs))==inputs_identity)
                fresh=child_dir(fresh_inputs,pins['sourceSha256'],uid)
                try:
                    require(identity(os.fstat(fresh))==record['directoryIdentity']
                            and json_file(fresh,'receipt.json',uid)==record
                            and json_file(fresh,'runtime-manifest.json',uid)==manifest
                            and identity(os.stat('runtime-manifest.json',dir_fd=fresh,follow_symlinks=False))==record['manifestIdentity'])
                    source_now=child_dir(fresh,'source',uid)
                    try:
                        require(identity(os.fstat(source_now))==record['sourceIdentity']);verify(source_now)
                    finally:os.close(source_now)
                finally:os.close(fresh)
            finally:os.close(fresh_inputs)
        finally:os.close(fresh_base)
    current()
    return path/'source',path/'runtime-manifest.json',current


def prepare_delivered():
    delivery=globals().get('__review_owner_verified_delivery__')
    require(type(delivery) is dict and set(delivery)=={'manifest','bodies','pins'})
    manifest,bodies,pins=(delivery[k] for k in ('manifest','bodies','pins'))
    require(executor_sha()==pins['ownerCodeSha256'])
    source_payload_check(manifest,bodies,pins)
    uid,home=account();preflight(pins,uid,home)
    previous=os.umask(0o077)
    try:source,manifest_path,current=delivered_source(manifest,bodies,pins,uid,home)
    finally:os.umask(previous)
    sys.argv=[str(source/'shell/lib/runtime-review-output.py'),'prepare-command',str(source),str(manifest_path),
        pins['sourceSha256'],pins['brokerSha256'],pins['bootstrapSha256'],pins['beforeBrokerSha256'],pins['beforePolicySha256'],'review']
    current()
    result=io.StringIO()
    with contextlib.redirect_stdout(result):main()
    current()
    sys.stdout.write(result.getvalue())


def verifier_definitions(owner_source,wanted):
    """Structurally close the existing owning primitives; never import siblings."""
    tree=ast.parse(owner_source);selected={}
    for node in tree.body:
        if isinstance(node,ast.FunctionDef) and node.name in wanted:
            require(node.name not in selected and not node.decorator_list and node.returns is None
                    and not node.args.vararg and not node.args.kwarg
                    and all(arg.annotation is None for arg in (*node.args.posonlyargs,*node.args.args,*node.args.kwonlyargs)))
            require(all(isinstance(default,ast.Constant) or isinstance(default,ast.Name) and default.id=='LIMIT'
                        for default in (*node.args.defaults,*node.args.kw_defaults) if default is not None))
            local={arg.arg for arg in ast.walk(node) if isinstance(arg,ast.arg)}
            local.update(item.id for item in ast.walk(node) if isinstance(item,ast.Name) and isinstance(item.ctx,ast.Store))
            local.update(item.name for item in ast.walk(node) if isinstance(item,ast.ExceptHandler) and item.name)
            used={item.id for item in ast.walk(node) if isinstance(item,ast.Name) and isinstance(item.ctx,ast.Load)}
            allowed=wanted|{'os','stat','hashlib','json','re','Path','Refused','LIMIT','SOURCE_TOTAL_LIMIT',
                'all','len','str','type','set','dict','bytes','int','BaseException','FileNotFoundError'}
            require(used<=local|allowed,'preparation verifier dependency closure changed')
            selected[node.name]=ast.get_source_segment(owner_source.decode(),node)
    require(set(selected)==wanted)
    return '\n\n'.join(selected[name] for name in sorted(selected))+'\n'


def preparation_program(owner_source,pins,payload_sha):
    """Emit the same owning readers, before any candidate definition executes."""
    wanted={'require','digest','compact','unique','decoded','identity','directory','no_git_marker','regular','body_read','source_read','source_name','source_payload_check'}
    require(digest(owner_source)==pins['ownerCodeSha256'])
    program=('import os,stat,sys,hashlib,json,pwd,base64,zlib,re\nfrom pathlib import Path\n'
        +'class Refused(ValueError):pass\nLIMIT=524288\nSOURCE_PACKET_LIMIT=33554432\nSOURCE_TOTAL_LIMIT=16777216\n'
        +verifier_definitions(owner_source,wanted)
        +'pins='+repr(pins)+'\npayload_sha='+repr(payload_sha)+'\n')
    program+='''def prepare_verified():
    require(sys.platform=='linux' and len(sys.argv)==1)
    policy_body=source_read(Path('/etc/revealfleet/agents/runtime.json'),65536,trusted=True)
    require(digest(policy_body)==pins['beforePolicySha256'])
    policy=decoded(policy_body)['policy']
    require(os.getuid()==os.geteuid()==policy['operatorUid']!=0)
    require(pwd.getpwuid(os.getuid()).pw_dir==policy['operatorHome'])
    broker=source_read(Path('/usr/local/lib/revkit/agent-runtime.py'),1048576,trusted=True)
    require(digest(broker)==pins['beforeBrokerSha256'])
    encoded_payload=sys.stdin.buffer.read(SOURCE_PACKET_LIMIT*2+1)
    require(len(encoded_payload)<=SOURCE_PACKET_LIMIT*2)
    compressed=base64.b64decode(encoded_payload.strip(),validate=True)
    require(base64.b64encode(compressed)+b'\\n'==encoded_payload and digest(compressed)==payload_sha)
    decoder=zlib.decompressobj()
    raw=decoder.decompress(compressed,SOURCE_PACKET_LIMIT+1)
    require(len(raw)<=SOURCE_PACKET_LIMIT and decoder.eof and not decoder.unconsumed_tail and not decoder.unused_data)
    packet=decoded(raw,SOURCE_PACKET_LIMIT)
    require(raw==compact(packet) and type(packet) is dict and set(packet)=={'schema','manifest','files'}
            and type(packet['schema']) is int and packet['schema']==1)
    manifest=packet['manifest'];files=packet['files']
    require(type(files) is dict and all(type(v) is str and len(v)<=1398104 for v in files.values()))
    bodies={name:base64.b64decode(value,validate=True) for name,value in files.items()}
    source_payload_check(manifest,bodies,pins)
    helper=bodies['shell/lib/runtime-review-output.py']
    sys.argv=['<authenticated-native-preparation>','prepare-delivered-command']
    exec(compile(helper,'<authenticated-native-preparation>','exec'),{
        '__name__':'__main__','__file__':'<authenticated-native-preparation>',
        '__review_owner_source_bytes__':helper,
        '__review_owner_verified_delivery__':{'manifest':manifest,'bodies':bodies,'pins':pins}})
try:prepare_verified()
except (OSError,ValueError,KeyError,TypeError,RecursionError):
    raise SystemExit('native operator preparation refused; no approval granted')
'''
    require(len(program.encode())<=24576)
    return program


def preparation_action(binding):
    """Private source-byte transport through this owner; never execute it here."""
    binding_check(binding);require(binding['operation']==['prepare-plan','source-only'])
    owner_source=globals().get('__review_owner_source_bytes__');require(type(owner_source) is bytes)
    manifest=decoded(source_read(Path(binding['manifest']),256*1024))
    require(type(manifest) is dict and 1<=len(manifest)<=256)
    for name in manifest:source_name(name)
    bodies={name:source_read(Path(binding['source'])/name,1024*1024) for name in manifest}
    pins={key:binding[key] for key in ('sourceSha256','brokerSha256','bootstrapSha256','beforeBrokerSha256','beforePolicySha256','ownerCodeSha256')}
    source_payload_check(manifest,bodies,pins)
    require(bodies['shell/lib/runtime-review-output.py']==owner_source)
    packet={'schema':1,'manifest':manifest,'files':{name:base64.b64encode(body).decode() for name,body in bodies.items()}}
    raw=compact(packet);require(len(raw)<=SOURCE_PACKET_LIMIT)
    compressed=zlib.compress(raw,9)
    program=preparation_program(owner_source,pins,digest(compressed))
    return ('/usr/bin/python3 -I -c '+shlex.quote(program)+" <<'REVEALFLEET_AUTHENTICATED_SOURCE'\n"
        +base64.b64encode(compressed).decode()+'\nREVEALFLEET_AUTHENTICATED_SOURCE\n')


def delivery_parent(path,uid,operator):
    """Host-only ancestry check for the fixed operator DATA read."""
    require(type(operator) is int and operator>0)
    path=Path(path)
    require(path.is_absolute() and '..' not in path.parts and len(str(path))<=4096 and len(path.parts)<=64)
    fd=directory('/')
    try:
        chain=[identity(os.fstat(fd))]
        require(os.fstat(fd).st_uid==0 and not os.fstat(fd).st_mode&0o022)
        for part in path.parts[1:]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd);fd=child;info=os.fstat(fd)
            require(info.st_uid in {0,uid,operator} and not info.st_mode&0o022)
            chain.append(identity(info))
        return fd,chain
    except BaseException:os.close(fd);raise


def delivery_body(path,uid,size,sha,*,trusted=False,operator=None):
    """Read DATA only; authenticate its one captured regular inode before release."""
    require(type(uid) is int and uid>0 and type(size) is int and 0<size<=64*1024*1024
            and type(sha) is str and re.fullmatch('[a-f0-9]{64}',sha))
    path=Path(path)
    parent,chain=delivery_parent(path.parent,uid,operator) if trusted else (directory(path.parent),None)
    try:
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        try:
            info=regular(fd,uid);require(info.st_size==size)
            body=body_read(fd,size)
            require(len(body)==size and digest(body)==sha
                    and identity(os.stat(path.name,dir_fd=parent,follow_symlinks=False))==identity(info))
            if trusted:
                fresh,current=delivery_parent(path.parent,uid,operator)
                try:require(current==chain and identity(os.fstat(fresh))==identity(os.fstat(parent)))
                finally:os.close(fresh)
            final=regular(fd,uid);named=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            require(named.st_nlink==1 and identity(named)==identity(info)
                    and (identity(final),final.st_size,final.st_mtime_ns,final.st_ctime_ns)==
                        (identity(info),info.st_size,info.st_mtime_ns,info.st_ctime_ns))
            return body
        finally:os.close(fd)
    finally:os.close(parent)


def preparation_action_pins(body,owner_source):
    """Only a genuine finite preparation artifact may enter operator delivery."""
    marker=" <<'REVEALFLEET_AUTHENTICATED_SOURCE'\n"
    text=body.decode();require(text.count(marker)==1)
    command,tail=text.split(marker);tokens=shlex.split(command)
    require(len(tokens)==4 and tokens[:3]==['/usr/bin/python3','-I','-c'] and len(tokens[3].encode())<=24576)
    lines=tail.splitlines();require(len(lines)==2 and lines[-1]=='REVEALFLEET_AUTHENTICATED_SOURCE')
    encoded_payload=lines[0].encode();require(len(encoded_payload)<=SOURCE_PACKET_LIMIT*2)
    compressed=base64.b64decode(encoded_payload,validate=True)
    require(base64.b64encode(compressed)==encoded_payload)
    decoder=zlib.decompressobj();raw=decoder.decompress(compressed,SOURCE_PACKET_LIMIT+1)
    require(len(raw)<=SOURCE_PACKET_LIMIT and decoder.eof and not decoder.unconsumed_tail and not decoder.unused_data)
    packet=decoded(raw,SOURCE_PACKET_LIMIT)
    require(raw==compact(packet) and type(packet) is dict and set(packet)=={'schema','manifest','files'}
            and type(packet['schema']) is int and packet['schema']==1 and type(packet['files']) is dict
            and all(type(v) is str and len(v)<=1398104 for v in packet['files'].values()))
    bodies={name:base64.b64decode(value,validate=True) for name,value in packet['files'].items()}
    assignments=[node for node in ast.parse(tokens[3]).body if isinstance(node,ast.Assign)
                 and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id=='pins']
    require(len(assignments)==1);pins=ast.literal_eval(assignments[0].value)
    require(type(pins) is dict and set(pins)=={'sourceSha256','brokerSha256','bootstrapSha256',
        'beforeBrokerSha256','beforePolicySha256','ownerCodeSha256'}
        and all(type(v) is str and re.fullmatch('[a-f0-9]{64}',v) for v in pins.values()))
    source_payload_check(packet['manifest'],bodies,pins)
    require(bodies['shell/lib/runtime-review-output.py']==owner_source)
    program=preparation_program(owner_source,pins,digest(compressed))
    require(body==('/usr/bin/python3 -I -c '+shlex.quote(program)+marker
        +base64.b64encode(compressed).decode()+'\nREVEALFLEET_AUTHENTICATED_SOURCE\n').encode())
    return pins


def operator_delivery_action(path,sha):
    """Maintained operator terminal entry; privileged portion reads fixed DATA only."""
    uid=os.getuid();require(uid==os.geteuid()!=0)
    path=Path(path);require(path.is_absolute() and str(path)==str(path.absolute()) and '..' not in path.parts)
    size=path.lstat().st_size;body=delivery_body(path,uid,size,sha)
    owner_source=globals().get('__review_owner_source_bytes__');require(type(owner_source) is bytes)
    pins=preparation_action_pins(body,owner_source)
    policy_body=source_read(POLICY,65536);require(digest(policy_body)==pins['beforePolicySha256'])
    operator=decoded(policy_body)['policy']['operatorUid'];require(type(operator) is int and operator>0 and operator!=uid)
    reader=('import os,stat,sys,hashlib,re\nfrom pathlib import Path\n'
        +'class Refused(ValueError):pass\nLIMIT=524288\n'
        +verifier_definitions(owner_source,{'require','digest','identity','directory','no_git_marker','regular','body_read','source_read','delivery_parent','delivery_body'})
        +'def deliver_readonly():\n'
        +"    require(sys.platform=='linux' and len(sys.argv)==1 and os.getuid()==os.geteuid()==0)\n"
        +'    require(os.environ.get(\'SUDO_UID\')=='+repr(str(operator))+')\n'
        +"    require(digest(source_read(Path('/etc/revealfleet/agents/runtime.json'),65536,trusted=True))=="+repr(pins['beforePolicySha256'])+')\n'
        +"    require(digest(source_read(Path('/usr/local/lib/revkit/agent-runtime.py'),1048576,trusted=True))=="+repr(pins['beforeBrokerSha256'])+')\n'
        +'    body=delivery_body('+repr(str(path))+','+repr(uid)+','+repr(size)+','+repr(sha)+',trusted=True,operator='+repr(operator)+')\n'
        +'    sys.stdout.buffer.write(body);sys.stdout.buffer.flush()\n'
        +'try:deliver_readonly()\nexcept (OSError,ValueError,KeyError,TypeError):\n'
        +"    raise SystemExit('native preparation artifact read refused; preparation remains held')\n")
    program=('import os,stat,sys,subprocess,hashlib,json,pwd,re\nfrom pathlib import Path\n'
        +'class Refused(ValueError):pass\nLIMIT=524288\n'
        +verifier_definitions(owner_source,{'require','digest','unique','decoded','identity','directory','no_git_marker','regular','body_read','source_read'})
        +'reader='+repr(reader)+'\n'
        +'def receive_verified():\n'
        +"    if sys.platform!='linux' or len(sys.argv)!=1 or os.getuid()!=os.geteuid() or os.getuid()!="+repr(operator)+':raise ValueError()\n'
        +"    raw=source_read(Path('/etc/revealfleet/agents/runtime.json'),65536,trusted=True)\n"
        +'    require(digest(raw)=='+repr(pins['beforePolicySha256'])+')\n'
        +"    policy=decoded(raw)['policy']\n"
        +"    require(policy['operatorUid']==os.getuid() and policy['operatorHome']==pwd.getpwuid(os.getuid()).pw_dir)\n"
        +"    require(digest(source_read(Path('/usr/local/lib/revkit/agent-runtime.py'),1048576,trusted=True))=="+repr(pins['beforeBrokerSha256'])+')\n'
        +"    environment={'PATH':'/usr/bin:/bin','LANG':'C'}\n"
        +"    result=subprocess.run(['/usr/bin/sudo','--','/usr/bin/python3','-I','-B','-c',reader],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,env=environment,check=True)\n"
        +'    body=result.stdout\n'
        +'    if len(body)!='+repr(size)+' or hashlib.sha256(body).hexdigest()!='+repr(sha)+':raise ValueError()\n'
        +"    subprocess.run(['/usr/bin/bash','--noprofile','--norc','-p','-s'],input=body,env=environment,check=True)\n"
        +'try:receive_verified()\nexcept (OSError,ValueError,KeyError,TypeError,subprocess.CalledProcessError):\n'
        +"    raise SystemExit('native preparation delivery refused; no intake authorized')\n")
    require(len(program.encode())<=24576 and len(reader.encode())<=16384)
    return '/usr/bin/python3 -I -B -c '+shlex.quote(program)+'\n'


def native_input_context():
    """Authenticate active public code before any operator input write or fetch."""
    uid,home=account();raw=source_read(POLICY,65536,trusted=True);current=decoded(raw)
    require(type(current) is dict and set(current)=={'policy','files','executableSha256'})
    policy=current['policy'];files=current['files']
    require(policy['operatorUid']==uid and policy['operatorHome']==str(home)
            and digest(compact(files))==policy['sourceSha256'] and not POLICY.with_name('upgrade.json').exists())
    root=BROKER.parent/'agent-runtime'/policy['sourceSha256']
    require(Path(__file__)==root/'shell/lib/runtime-review-output.py'
            and executor_sha()==files['shell/lib/runtime-review-output.py'])
    require(digest(source_read(Path(__file__),131072,trusted=True))==executor_sha())
    core=source_read(root/'shell/lib/agent-runtime.py',1024*1024,trusted=True)
    require(digest(core)==files['shell/lib/agent-runtime.py']
            and digest(source_read(BROKER,1024*1024,trusted=True))==digest(core))
    namespace={'__name__':'revkit_native_input_metadata','__file__':str(root/'shell/lib/agent-runtime.py')}
    exec(compile(core,str(root/'shell/lib/agent-runtime.py'),'exec'),namespace)
    require(sys.platform=='linux' and namespace['platform'].machine()=='x86_64'
            and policy['tools']['node']==namespace['NATIVE_TOOLCHAIN_NODE'])
    context={'uid':uid,'home':home,'current':current,'policySha256':digest(raw),
        'brokerSha256':digest(core),'ownerSha256':executor_sha(),'sourceRoot':root,'core':namespace}
    native_input_current(context);return context


def native_input_current(context):
    uid,home=account()
    require(uid==context['uid'] and home==context['home'],'native input principal changed; retained')
    native_input_generation(context)


def native_input_generation(context):
    """Read-only generation check shared with the authenticated root consumer."""
    require(not POLICY.with_name('upgrade.json').exists()
            and digest(source_read(POLICY,65536,trusted=True))==context['policySha256']
            and digest(source_read(BROKER,1024*1024,trusted=True))==context['brokerSha256']
            and executor_sha()==context['ownerSha256'],'native input context changed; retained')


def native_input_base(context,*,create):
    """Use the existing private HOME review owner; never choose a Git fallback."""
    home=context['home'];uid=context['uid'];fd=directory(home,uid,no_git=True)
    try:
        require(os.fstat(fd).st_uid==uid and stat.S_IMODE(os.fstat(fd).st_mode)==0o700)
        parts=context['core']['NATIVE_TOOLCHAIN_INPUT_PARTS']
        require(parts==(*STORE_PARTS,'inputs','native'))
        for index,part in enumerate(parts):
            if create:
                try:os.mkdir(part,0o700,dir_fd=fd);os.fsync(fd)
                except FileExistsError:pass
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd);fd=child;info=os.fstat(fd)
            require(info.st_uid==uid and not info.st_mode&0o022)
            no_git_marker(fd)
            if index==len(parts)-1:require(stat.S_IMODE(info.st_mode)==0o700)
        return fd
    except BaseException:os.close(fd);raise


def native_input_record(context,base,item):
    uid=context['uid'];fd=child_dir(base,item['key'],uid)
    try:
        require(names(fd)=={item['binding']['filename'],'receipt.json'})
        receipt_identity=identity(os.stat('receipt.json',dir_fd=fd,follow_symlinks=False))
        record=json_file(fd,'receipt.json',uid)
        require(type(record) is dict and set(record)=={'schema','binding','baseIdentity','directoryIdentity','inputIdentity','receiptIdentity','rootAttestation'}
                and type(record['schema']) is int and record['schema']==2 and record['binding']==item['binding']
                and record['baseIdentity']==identity(os.fstat(base))
                and record['directoryIdentity']==identity(os.fstat(fd)) and record['rootAttestation'] is False
                and record['receiptIdentity']==receipt_identity
                and all(type(record[k]) is list and len(record[k])==5 and all(type(v) is int for v in record[k])
                        for k in ('baseIdentity','directoryIdentity','inputIdentity','receiptIdentity'))
                and (item.get('directoryIdentity') is None or record['directoryIdentity']==item['directoryIdentity'])
                and (item.get('receiptIdentity') is None or receipt_identity==item['receiptIdentity']))
        data=os.open(item['binding']['filename'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        try:
            file_current(fd,item['binding']['filename'],data,uid,record['inputIdentity'])
            raw=body_read(data,item['binding']['bytes'])
            require(len(raw)==item['binding']['bytes'] and digest(raw)==item['binding']['sha256'])
            file_current(fd,item['binding']['filename'],data,uid,record['inputIdentity'])
        finally:os.close(data)
        require(identity(os.stat('receipt.json',dir_fd=fd,follow_symlinks=False))==receipt_identity)
        return record,receipt_identity
    finally:os.close(fd)


def native_input_verify(context,item):
    uid=context['uid'];base=native_input_base(context,create=False)
    try:
        require(identity(os.fstat(base))==item['baseIdentity'])
        result=native_input_record(context,base,item)
    finally:os.close(base)
    native_input_generation(context)
    fresh=native_input_base(context,create=False)
    try:
        require(identity(os.fstat(fresh))==item['baseIdentity'])
        require(native_input_record(context,fresh,item)==result,'native input namespace changed; retained')
    finally:os.close(fresh)
    return result[0]


def native_input_binding(context,kind,expected,size):
    require(kind in {'runtime-manifest','renewal-plan','renewal-admission','native-pnpm-archive','native-pnpm-inverse'}
            and type(size) is int and 0<size<=64*1024*1024 and re.fullmatch('[a-f0-9]{64}',expected))
    binding={'schema':2,'kind':kind,'filename':'archive.tar.gz' if kind=='native-pnpm-archive' else 'input.json',
        'sha256':expected,'bytes':size,'sourceSha256':context['current']['policy']['sourceSha256'],
        'policySha256':context['policySha256'],'brokerSha256':context['brokerSha256'],
        'ownerSha256':context['ownerSha256'],'operatorUid':context['uid'],'operatorHome':str(context['home'])}
    if kind=='native-pnpm-archive':binding['supplierUrl']=context['core']['NATIVE_TOOLCHAIN_ARCHIVE_URL']
    return binding


def native_input_snapshot(context,kind,expected,size,path):
    """One read-only receipt validator for the client and native root consumer."""
    binding=native_input_binding(context,kind,expected,size);key=digest(encoded(binding))
    require(Path(path)==context['home'].joinpath(*context['core']['NATIVE_TOOLCHAIN_INPUT_PARTS'],key,binding['filename']))
    base=native_input_base(context,create=False)
    try:item={'key':key,'binding':binding,'baseIdentity':identity(os.fstat(base))}
    finally:os.close(base)
    record=native_input_verify(context,item)
    return {'key':key,'receiptSha256':digest(encoded(record)),'record':record}


def native_input_publish(context,kind,expected,size,producer,validator=None):
    binding=native_input_binding(context,kind,expected,size)
    native_input_current(context);uid=context['uid'];home=context['home']
    key=digest(encoded(binding));previous=os.umask(0o077)
    try:
        base=native_input_base(context,create=True)
        try:
            base_identity=identity(os.fstat(base));path=home.joinpath(*context['core']['NATIVE_TOOLCHAIN_INPUT_PARTS'],key)
            item={'key':key,'binding':binding,'baseIdentity':base_identity,'path':str(path/binding['filename']),
                  'sha256':expected,'bytes':size,'receipt':str(path/'receipt.json')}
            try:os.stat(key,dir_fd=base,follow_symlinks=False);existing=True
            except FileNotFoundError:existing=False
            if not existing:
                stage='.input-init-'+secrets.token_hex(16);os.mkdir(stage,0o700,dir_fd=base);os.fsync(base)
                fd=child_dir(base,stage,uid)
                try:
                    body=producer();require(type(body) is bytes and len(body)==size and digest(body)==expected)
                    write_new(fd,binding['filename'],body,uid)
                    data=os.open(binding['filename'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
                    try:
                        original=identity(regular(data,uid));file_current(fd,binding['filename'],data,uid,original)
                        if validator:validator(path.with_name(stage)/binding['filename'])
                        native_input_current(context);file_current(fd,binding['filename'],data,uid,original)
                        require(digest(body_read(data,size))==expected)
                        record={'schema':2,'binding':binding,'baseIdentity':base_identity,'directoryIdentity':identity(os.fstat(fd)),
                            'inputIdentity':original,'rootAttestation':False}
                        write_new(fd,'receipt.json',record,uid,identity_field='receiptIdentity');os.fsync(fd)
                        file_current(fd,binding['filename'],data,uid,original)
                        require(identity(os.stat(stage,dir_fd=base,follow_symlinks=False))==identity(os.fstat(fd)))
                    finally:os.close(data)
                    require(ctypes.CDLL(None,use_errno=True).renameat2(base,os.fsencode(stage),base,os.fsencode(key),1)==0,
                            'native input publication collision retained')
                    os.fsync(base)
                finally:os.close(fd)
            record=native_input_verify(context,item);item['directoryIdentity']=record['directoryIdentity']
            item['receiptIdentity']=record['receiptIdentity']
            native_input_verify(context,item);return item
        finally:os.close(base)
    finally:os.umask(previous)


def prepare_native_input_packet(context,item,operation,*,nonce=None):
    require(nonce is None or type(nonce) is str and re.fullmatch('[a-f0-9]{64}',nonce))
    raw=encoded(context['current']['files'])
    manifest=native_input_publish(context,'runtime-manifest',digest(raw),len(raw),lambda:raw)
    binding={'schema':1,'nonce':secrets.token_hex(32) if nonce is None else nonce,'source':str(context['sourceRoot']),'manifest':manifest['path'],
        'sourceSha256':context['current']['policy']['sourceSha256'],'brokerSha256':context['brokerSha256'],
        'bootstrapSha256':context['current']['files']['bootstrap.sh'],'beforeBrokerSha256':context['brokerSha256'],
        'beforePolicySha256':context['policySha256'],'ownerCodeSha256':context['ownerSha256'],'operation':operation}
    native_input_verify(context,item);native_input_verify(context,manifest)
    packet=capture(binding,prepare_only=True)
    native_input_verify(context,item);native_input_verify(context,manifest);native_input_current(context)
    return {'input':item,'manifest':manifest,'packet':packet,'rootAttestation':False,'installationAuthorized':False,
            'executionAuthorized':False,'rootCustodyAccepted':False,'supplierAttestationVerified':False}


def prepare_renewal_input(prior,receipts, *, prior_context=None,current_runtime_acceptance=None):
    require(type(prior) is str and re.fullmatch('[a-f0-9]{64}',prior) and type(receipts) is list and 1<=len(receipts)<=16)
    if prior_context is None:
        require(current_runtime_acceptance is None)
        require(all(type(v) is str and re.fullmatch('[a-f0-9]{64}',v) for v in receipts) and len(set(receipts))==len(receipts))
        fields={'schema':3,'sourceTransitionReceipts':receipts}
    else:
        migration=current_runtime_acceptance is not None
        expected={'kind':'legacy-vendor-current-runtime','scope':'existing-checkout-only','historicalCompletion':'unverified'}
        require(not migration or type(current_runtime_acceptance) is dict and current_runtime_acceptance==expected)
        allowed={'source','vendor'}|({'legacy-vendor-intent'} if migration else set())
        require(type(prior_context) is str and re.fullmatch('[a-f0-9]{64}',prior_context) and all(type(v) is dict and
                set(v)=={'kind','sha256'} and v['kind'] in allowed and type(v['sha256']) is str and
                re.fullmatch('[a-f0-9]{64}',v['sha256']) for v in receipts) and
                len({v['sha256'] for v in receipts})==len(receipts))
        require(not migration or any(v['kind']=='legacy-vendor-intent' for v in receipts))
        fields={'schema':6 if migration else 5,'transitionReceipts':receipts,'priorLaunchContextSha256':prior_context}
        if migration:fields['currentRuntimeAcceptance']=dict(expected)
    context=native_input_context();source=context['current']['policy']['sourceSha256']
    raw=encoded({**fields,'mode':'renewal-plan','priorAdmissionSha256':prior,'engineSourceSha256':source,'activeSourceSha256':source})
    item=native_input_publish(context,'renewal-plan',digest(raw),len(raw),lambda:raw)
    return prepare_native_input_packet(context,item,['checkout-review-provision',item['path'],item['sha256']])


def acquire_pnpm_input():
    context=native_input_context();core=context['core']
    item=native_input_publish(context,'native-pnpm-archive',core['NATIVE_TOOLCHAIN_ARCHIVE'],
        core['NATIVE_TOOLCHAIN_ARCHIVE_BYTES'],
        lambda:core['public_download'](core['NATIVE_TOOLCHAIN_ARCHIVE_URL'],core['NATIVE_TOOLCHAIN_ARCHIVE_BYTES']),
        lambda path:validate_native_archive(context,path))
    return prepare_native_input_packet(context,item,['prepare-plan','validation-toolchain',item['path'],item['sha256']])


def validate_native_archive(context,path):
    core=context['core']
    try:return core['native_toolchain_archive_profile'](path,core['NATIVE_TOOLCHAIN_ARCHIVE'])
    except core['Denied']:raise Refused('native archive profile refused') from None


def prepare_pnpm_rollback_input(request_sha,receipt_sha):
    require(all(type(v) is str and re.fullmatch('[a-f0-9]{64}',v) for v in (request_sha,receipt_sha)))
    context=native_input_context();raw=encoded({'requestSha256':request_sha,'receiptSha256':receipt_sha})
    item=native_input_publish(context,'native-pnpm-inverse',digest(raw),len(raw),lambda:raw)
    return prepare_native_input_packet(context,item,['prepare-plan','validation-toolchain-rollback',item['path'],item['sha256']])


def native_custody_shape(custody):
    require(type(custody) is dict and set(custody)=={'key','receiptSha256','record'})
    record=custody['record']
    require(type(record) is dict and set(record)=={'schema','binding','baseIdentity','directoryIdentity','inputIdentity','receiptIdentity','rootAttestation'}
            and type(record['schema']) is int and record['schema']==2 and record['rootAttestation'] is False)
    binding=record['binding']
    require(type(binding) is dict and set(binding)=={'schema','kind','filename','sha256','bytes','sourceSha256',
        'policySha256','brokerSha256','ownerSha256','operatorUid','operatorHome','supplierUrl'}
        and type(binding['schema']) is int and binding['schema']==2
        and binding['kind']=='native-pnpm-archive' and binding['filename']=='archive.tar.gz'
        and type(binding['bytes']) is int and 0<binding['bytes']<=64*1024*1024
        and type(binding['operatorUid']) is int and binding['operatorUid']>0
        and type(binding['operatorHome']) is str and Path(binding['operatorHome']).is_absolute()
        and type(binding['supplierUrl']) is str and 0<len(binding['supplierUrl'])<=4096
        and all(type(binding[k]) is str and re.fullmatch('[a-f0-9]{64}',binding[k])
                for k in ('sha256','sourceSha256','policySha256','brokerSha256','ownerSha256')))
    require(all(type(record[k]) is list and len(record[k])==5 and all(type(v) is int for v in record[k])
                for k in ('baseIdentity','directoryIdentity','inputIdentity','receiptIdentity')))
    require(custody['key']==digest(encoded(binding)) and custody['receiptSha256']==digest(encoded(record)))


def validate_output(body,binding,uid,request=None):
    operation=binding['operation']
    if operation[0]=='prepare-plan':
        value=decoded(body)
        require(type(value) is dict and body==encoded(value)
                and value['engineSourceSha256']==binding['sourceSha256'])
        if operation[1] in {'source-only','source-tools'}:
            require(set(value)=={'schema','mode','direction','engineSourceSha256','transitionNonce','sourceRoot',
                'sourceFiles','before','after','beforeTransport','afterTransport','rollbackOf'}
                and type(value['schema']) is int and value['schema']==1 and value['mode']=='source-only'
                and value['direction']=='forward' and value['rollbackOf'] is None
                and digest(encoded(value['before']))==binding['beforePolicySha256']
                and value['before']['files']['shell/lib/agent-runtime.py']==binding['beforeBrokerSha256']
                and value['before']['policy']['operatorUid']==uid
                and value['sourceFiles']==value['after']['files']
                and digest(compact(value['sourceFiles']))==value['after']['policy']['sourceSha256']==binding['sourceSha256'])
            after_policy={**value['before']['policy'],'sourceSha256':binding['sourceSha256']}
            if operation[1]=='source-tools':
                require(type(request) is dict)
                after_policy.update(schema=4 if set(request)=={'revvault','node','busctl'} else 3,tools=request)
            require(value['after']=={**value['before'],'policy':after_policy,'files':value['sourceFiles']})
        else:
            require(type(value.get('schema')) is int and value['schema'] in {1,2})
            require(set(value)=={'schema','mode','direction','engineSourceSha256','policySha256','transportSha256',
                'operatorUid','nodeBinding','transitionNonce','archive','beforeCommand','beforeBinding','afterBinding','rollbackOf'}
                | ({'archiveCustody'} if value['schema']==2 else set())
                and value['mode']=='validation-toolchain'
                and value['operatorUid']==uid and value['policySha256']==binding['beforePolicySha256']
                and value['direction']==('rollback' if operation[1].endswith('-rollback') else 'forward'))
            if value['schema']==2:native_custody_shape(value['archiveCustody'])
            if operation[1]=='validation-toolchain':
                require(value['archive']=={'path':operation[2],'sha256':operation[3]} and value['rollbackOf'] is None)
            else:require(request is not None and value['rollbackOf']==request)
        return
    # Existing checkout owner emits compact JSON, sometimes preceded by its own
    # provisioning receipts. Preserve that finite JSON-sequence contract.
    require(type(request) is dict and request['engineSourceSha256']==binding['sourceSha256']
            and digest(encoded(request))==operation[-1])
    decoder=json.JSONDecoder(object_pairs_hook=unique,parse_float=lambda _:require(False),
                            parse_constant=lambda _:require(False));text=body.decode();values=[]
    while text.strip():
        require(len(values)<8);value,end=decoder.raw_decode(text.lstrip());require(type(value) is dict)
        values.append(value);text=text.lstrip()[end:]
    require(values and values[-1].get('status') in {'review-planned','review-admitted','input-planned',
        'input-admitted','input-preserved','renewal-planned','renewal-blocked','renewal-complete'})
    final=values[-1]
    status=final['status'];mode=request['mode']
    allowed={'plan':{'review-planned'},'admit':{'review-admitted'},'input-plan':{'input-planned'},
             'input-admit':{'input-admitted','input-preserved'},'renewal-plan':{'renewal-planned','renewal-blocked'},
             'renewal-admit':{'renewal-complete','renewal-blocked'}}
    require(mode in allowed and status in allowed[mode])
    schemas={
        'review-planned':{'status','admission','admissionRequestSha256','installationChanged','accessGranted'},
        'input-planned':{'status','admission','admissionRequestSha256','installationChanged','accessGranted'},
        'renewal-planned':{'status','admission','admissionRequestSha256','installationChanged','accessGranted'},
        'review-admitted':{'status','role','uid','target','snapshotSha256','engineSourceSha256','activeSourceSha256',
                           'installationChanged','peerReviewCompleted','servicesChanged','publication'},
        'input-admitted':{'status','grantSha256','currentAccessVerified','installationChanged','servicesChanged'},
        'input-preserved':{'status','grantSha256','currentAccessVerified','installationChanged'},
        'renewal-complete':{'status','admissionRequestSha256','target','activeSourceSha256','policySnapshotSha256',
                            'privateWorkChanged','gitHooksPathChanged','otherGrantsRenewed'},
    }
    if request.get('schema')==6 and status=='renewal-complete':
        schemas['renewal-complete'] |= {'currentRuntimeAccepted','historicalCompletionVerified'}
        require(final.get('currentRuntimeAccepted') is True and final.get('historicalCompletionVerified') is False)
    if request.get('schema')==6:
        require(all('currentRuntimeAccepted' not in row and 'historicalCompletionVerified' not in row for row in values[:-1]))
    if status=='renewal-blocked':
        require(final.get('missingPrerequisite') in {'prior-instruction-policy','managed-git-hooks'})
        expected={'status','missingPrerequisite','priorAdmissionSha256','installationChanged','accessGranted'}
        expected.add('owningOperation' if final['missingPrerequisite']=='prior-instruction-policy' else 'hookState')
        require(set(final)==expected and final['priorAdmissionSha256']==request['priorAdmissionSha256'])
    else:require(set(final)==schemas[status])
    for name in ('installationChanged','accessGranted','peerReviewCompleted','servicesChanged','publication',
                 'privateWorkChanged','otherGrantsRenewed'):
        if name in final:require(final[name] is False)
    if status=='review-admitted':
        require(all(final[k]==request[k] for k in ('role','uid','activeSourceSha256'))
                and final['snapshotSha256']==request['expectedExportId'])
    if status.startswith('input-') and status!='input-planned':
        require(final['grantSha256']==operation[-1] and final['currentAccessVerified'] is (status=='input-admitted'))
    if status=='renewal-complete':
        require(final['admissionRequestSha256']==operation[-1] and final['activeSourceSha256']==request['activeSourceSha256']
                and final['gitHooksPathChanged'] is True)
    for value in values:
        if 'engineSourceSha256' in value:require(value['engineSourceSha256']==binding['sourceSha256'])
    if 'admission' in final:
        require(final['admission']['engineSourceSha256']==binding['sourceSha256']
                and digest(encoded(final['admission']))==final['admissionRequestSha256'])
        changes=({'mode','expectedExportId','expectedBundleSha256'} if mode=='plan' else
                 {'mode','targetIdentity','files'} if mode=='input-plan' else
                 {'mode','activePolicySha256','priorBindingSha256','priorCompletionSha256','priorVisibleCompletionSha256',
                  'priorInstructionPolicySha256','priorInstructionPolicyRevision','targetIdentity','hookUpdate',
                  'priorRenewalHistorySha256','instructionPolicyRevision','instructionPayloadSha256',
                  'role','uid','checkoutId','exportRequest','expectedExportId','expectedBundleSha256'})
        admission=final['admission']
        require({k:v for k,v in admission.items() if k not in changes}=={k:v for k,v in request.items() if k not in changes}
                and admission['mode']=={'plan':'admit','input-plan':'input-admit','renewal-plan':'renewal-admit'}[mode])
        if mode=='renewal-plan':
            inherited={'role','uid','checkoutId','exportRequest','expectedExportId','expectedBundleSha256'}
            pins={'activePolicySha256','priorBindingSha256','priorCompletionSha256','priorVisibleCompletionSha256',
                'priorInstructionPolicySha256','priorInstructionPolicyRevision','targetIdentity','hookUpdate','priorRenewalHistorySha256'}
            extra={'instructionPolicyRevision','instructionPayloadSha256'}
            required=set(request)|inherited|pins
            require(set(admission)==required|(extra if request['schema']==4 else set()))
            require(admission['role'] in {'claude','codex','grok'} and type(admission['uid']) is int
                    and 10000<=admission['uid']<=60000 and type(admission['checkoutId']) is str
                    and 1<=len(admission['checkoutId'])<=128 and type(admission['exportRequest']) is dict
                    and all(type(admission[k]) is str and re.fullmatch('[a-f0-9]{64}',admission[k])
                            for k in ('expectedExportId','expectedBundleSha256'))
                    and admission['activePolicySha256']==binding['beforePolicySha256'])
    return final


def custody_file(parent,name,uid):
    """Read one bounded original file and bind its inode and exact bytes."""
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
    try:
        file_current(parent,name,fd,uid);raw=body_read(fd)
        file_current(parent,name,fd,uid)
        return raw,{'identity':identity(os.fstat(fd)),'sha256':digest(raw),'bytes':len(raw)}
    finally:os.close(fd)


def review_store_chain(home,uid):
    """Pin canonical ancestry as well as the children held below the store."""
    paths=[*reversed(home.parents),home]
    paths.extend(home.joinpath(*STORE_PARTS[:index+1]) for index in range(len(STORE_PARTS)))
    result=[]
    for path in paths:
        fd=directory(path,uid)
        try:result.append({'path':str(path),'identity':identity(os.fstat(fd))})
        finally:os.close(fd)
    return result


def packet_custody(home,uid,key):
    chain=review_store_chain(home,uid)
    base=store(home,uid,create=False)
    with contextlib.ExitStack() as stack:
        stack.callback(os.close,base)
        require(chain[-1]['identity']==identity(os.fstat(base)))
        operation=child_dir(base,key,uid);stack.callback(os.close,operation)
        raw,meta_pin=custody_file(operation,'metadata.json',uid);metadata=decoded(raw)
        require(raw==encoded(metadata) and metadata['binding'] and digest(encoded(metadata['binding']))==key
                and metadata['operatorUid']==uid and metadata['operatorHome']==str(home)
                and metadata['directoryIdentity']==identity(os.fstat(operation)))
        binding_check(metadata['binding'])
        lock,lock_pin=custody_file(operation,'lock',uid)
        require(lock==b'' and lock_pin['identity']==metadata['lockIdentity'])
        record,command=proposal(operation,uid,key,metadata['binding'],create=False)
        require(command==command_text(metadata['binding']).encode())
        child=child_dir(operation,'proposal',uid);stack.callback(os.close,child)
        command_raw,command_pin=custody_file(child,'command.sh',uid)
        receipt_raw,receipt_pin=custody_file(child,'receipt.json',uid)
        require(command_raw==command and decoded(receipt_raw)==record
                and receipt_raw==encoded(record))
        namespace_current(home,uid,key,operation)
        require(review_store_chain(home,uid)==chain)
        return {'storeChain':chain,'baseIdentity':identity(os.fstat(base)),
                'directoryIdentity':identity(os.fstat(operation)),'metadata':meta_pin,'lock':lock_pin,
                'proposalIdentity':identity(os.fstat(child)),'command':command_pin,'receipt':receipt_pin}


@contextlib.contextmanager
def completed_renewal(context,key,result_sha,admission_sha):
    """Hold the original review lock; no capture, retry, transport or root work."""
    require(all(type(v) is str and re.fullmatch('[a-f0-9]{64}',v) for v in (key,result_sha,admission_sha)))
    native_input_current(context);uid=context['uid'];home=context['home']
    base=store(home,uid,create=False)
    with contextlib.ExitStack() as stack:
        stack.callback(os.close,base)
        operation=child_dir(base,key,uid);stack.callback(os.close,operation)
        lock=os.open('lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=operation)
        stack.callback(os.close,lock);regular(lock,uid);fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        def current():
            native_input_current(context);packet=packet_custody(home,uid,key)
            require(packet['directoryIdentity']==identity(os.fstat(operation))
                    and packet['baseIdentity']==identity(os.fstat(base)))
            metadata=json_file(operation,'metadata.json',uid);binding=binding_check(metadata['binding'])
            require(type(metadata['schema']) is int and metadata['schema']==1
                    and set(metadata)=={'schema','binding','operatorUid','operatorHome','directoryIdentity','inputRequest','lockIdentity'})
            file_current(operation,'lock',lock,uid,metadata['lockIdentity'])
            require(binding['source']==str(context['sourceRoot'])
                    and binding['sourceSha256']==context['current']['policy']['sourceSha256']
                    and binding['brokerSha256']==binding['beforeBrokerSha256']==context['brokerSha256']
                    and binding['bootstrapSha256']==context['current']['files']['bootstrap.sh']
                    and binding['ownerCodeSha256']==context['ownerSha256']
                    and binding['beforePolicySha256']==context['policySha256']
                    and binding['operation'][0]=='checkout-review-provision')
            request=input_request(binding)
            require(request==metadata['inputRequest'] and request['mode']=='renewal-plan'
                    and request['engineSourceSha256']==request['activeSourceSha256']==binding['sourceSha256'])
            request_raw=encoded(request)
            input_pin=native_input_snapshot(context,'renewal-plan',digest(request_raw),len(request_raw),binding['operation'][1])
            manifest_raw=encoded(context['current']['files'])
            manifest_pin=native_input_snapshot(context,'runtime-manifest',digest(manifest_raw),len(manifest_raw),binding['manifest'])
            done=observe(operation,metadata,uid);require(done is not None)
            attempt,completion=done;child=child_dir(operation,attempt,uid)
            try:
                require(names(child)=={'result.json','stderr.log','attempt.json','complete.json'})
                captures={};bodies={}
                for name in sorted(names(child)):
                    bodies[name],captures[name]=custody_file(child,name,uid)
                intent=decoded(bodies['attempt.json'])
                require(type(intent['schema']) is int and intent['schema']==1
                        and set(intent)=={'schema','bindingSha256','directoryIdentity','outputIdentity','stderrIdentity'}
                        and bodies['attempt.json']==encoded(intent) and intent['bindingSha256']==key
                        and intent['directoryIdentity']==identity(os.fstat(child))
                        and captures['result.json']['identity']==intent['outputIdentity']==completion['outputIdentity']
                        and captures['stderr.log']['identity']==intent['stderrIdentity']
                        and bodies['complete.json']==encoded(completion)
                        and type(completion['schema']) is int and type(completion['rootExitCode']) is int
                        and type(completion['bytes']) is int
                        and captures['result.json']['sha256']==completion['outputSha256']==result_sha)
                final=validate_output(bodies['result.json'],binding,uid,request)
                require(final['status']=='renewal-planned' and final['admissionRequestSha256']==admission_sha)
                admission=final['admission']
                try:context['core']['checkout_renewal_shape'](admission)
                except context['core']['Denied']:raise Refused('renewal admission shape refused') from None
                require(admission['role']=='codex' and admission['uid']==context['current']['policy']['agents']['codex']['uid']
                        and admission['activePolicySha256']==context['policySha256']
                        and admission['hookUpdate']['afterSourceSha256']==binding['sourceSha256']
                        and admission['hookUpdate']['configIdentity']['uid']==admission['uid']
                        and admission['hookUpdate']['configIdentity']['gid']==admission['uid'])
                source=admission['exportRequest']['sourceRoot']
                require(type(source) is str and 0<len(source)<=4096 and Path(source).is_absolute()
                        and all(ord(c)>=32 and ord(c)!=127 for c in source)
                        and str(Path(source))==source and '..' not in Path(source).parts
                        and bool(Path(source).relative_to(home/'revealfleet').parts))
                if admission['schema']==4:
                    name='shell/lib/codex-instruction-context.py';path=context['sourceRoot']/name
                    code=source_read(path,1024*1024,trusted=True)
                    require(digest(code)==context['current']['files'][name])
                    helper={'__name__':'revkit_renewal_source_data','__file__':str(path)}
                    exec(compile(code,str(path),'exec'),helper)
                    try:policy=helper['source_plan'](admission['initialInstructionSources'],admission['exportRequest']['repository'])
                    except (ValueError,helper['ContextDenied']):raise Refused('first-policy renewal source DATA refused') from None
                    require(policy['workflow'].get('reviewOnly') is True
                            and policy['revision']==admission['instructionPolicyRevision']
                            and digest(policy['payload'])==admission['instructionPayloadSha256'])
                snapshot={'packet':packet,'attempt':attempt,'attemptIdentity':identity(os.fstat(child)),
                          'files':captures,'input':input_pin,'manifest':manifest_pin}
                namespace_current(home,uid,key,operation,attempt,child);native_input_current(context)
                require(packet_custody(home,uid,key)==packet)
                return snapshot,admission
            finally:os.close(child)
        original=current()
        def unchanged():
            require(current()==original,'completed renewal evidence changed; retained')
        yield operation,original,unchanged
        unchanged()


def renewal_application(key,result_sha,admission_sha,*,capture_sha=None):
    """Inspect or prepare DATA and a held application proposal; never apply."""
    previous=os.umask(0o077)
    try:return _renewal_application(key,result_sha,admission_sha,capture_sha=capture_sha)
    finally:os.umask(previous)


def _renewal_application(key,result_sha,admission_sha,*,capture_sha=None):
    require(capture_sha is None or type(capture_sha) is str and re.fullmatch('[a-f0-9]{64}',capture_sha))
    context=native_input_context();uid=context['uid']
    with completed_renewal(context,key,result_sha,admission_sha) as (operation,original,unchanged):
        snapshot,admission=original;fingerprint=digest(encoded(snapshot))
        if capture_sha is None:
            return {'reviewId':key,'resultSha256':result_sha,'admissionSha256':admission_sha,
                    'captureSha256':fingerprint,'capture':snapshot,'rootAttestation':False,'executionAuthorized':False}
        require(fingerprint==capture_sha,'reviewed renewal capture changed; retained')
        nonce=digest(encoded({'schema':1,'kind':'renewal-application','reviewId':key,
            'resultSha256':result_sha,'admissionSha256':admission_sha,'captureSha256':capture_sha}))
        if 'renewal-application' not in names(operation):
            unchanged();stage='.application-init-'+secrets.token_hex(16)
            os.mkdir(stage,0o700,dir_fd=operation);os.fsync(operation)
            fd=child_dir(operation,stage,uid)
            try:
                intent={'schema':1,'reviewId':key,'resultSha256':result_sha,'admissionSha256':admission_sha,
                        'captureSha256':capture_sha,'nonce':nonce,'directoryIdentity':identity(os.fstat(fd))}
                write_new(fd,'receipt.json',intent,uid,identity_field='receiptIdentity')
                unchanged()
                require(ctypes.CDLL(None,use_errno=True).renameat2(operation,os.fsencode(stage),operation,b'renewal-application',1)==0)
                os.fsync(operation)
            finally:os.close(fd)
        fd=child_dir(operation,'renewal-application',uid)
        try:
            require(all(name in {'receipt.json','complete.json'} or re.fullmatch(r'\.record-[a-f0-9]{32}',name)
                        for name in names(fd)))
            intent=json_file(fd,'receipt.json',uid)
            require(set(intent)=={'schema','reviewId','resultSha256','admissionSha256','captureSha256','nonce',
                    'directoryIdentity','receiptIdentity'} and type(intent['schema']) is int and intent['schema']==1
                    and intent['reviewId']==key and intent['resultSha256']==result_sha
                    and intent['admissionSha256']==admission_sha and intent['captureSha256']==capture_sha
                    and intent['nonce']==nonce
                    and intent['directoryIdentity']==identity(os.fstat(fd))
                    and intent['receiptIdentity']==identity(os.stat('receipt.json',dir_fd=fd,follow_symlinks=False)))
            def retained():
                unchanged();require(json_file(fd,'receipt.json',uid)==intent
                    and identity(os.stat('receipt.json',dir_fd=fd,follow_symlinks=False))==intent['receiptIdentity']
                    and identity(os.stat('renewal-application',dir_fd=operation,follow_symlinks=False))==intent['directoryIdentity'])
            def completed():
                complete=json_file(fd,'complete.json',uid);result=complete['result']
                require(set(complete)=={'result','packetCustody','receiptIdentity'}
                        and complete['receiptIdentity']==identity(os.stat('complete.json',dir_fd=fd,follow_symlinks=False))
                        and type(result) is dict and set(result)=={'input','manifest','packet','rootAttestation',
                            'installationAuthorized','executionAuthorized','rootCustodyAccepted','supplierAttestationVerified'}
                        and type(result['packet']) is dict and set(result['packet'])=={'status','reviewId','command',
                            'commandSha256','rootAttestation','privilegeExecuted'})
                raw=encoded(admission);manifest_raw=encoded(context['current']['files'])
                for item,kind,body in ((result['input'],'renewal-admission',raw),(result['manifest'],'runtime-manifest',manifest_raw)):
                    require(item['binding']==native_input_binding(context,kind,digest(body),len(body))
                            and set(item)=={'key','binding','baseIdentity','path','sha256','bytes','receipt',
                                'directoryIdentity','receiptIdentity'}
                            and item['key']==digest(encoded(item['binding']))
                            and item['sha256']==item['binding']['sha256'] and type(item['bytes']) is int
                            and item['bytes']==item['binding']['bytes']
                            and item['receipt']==str(Path(item['path']).parent/'receipt.json')
                            and Path(item['path'])==context['home'].joinpath(*context['core']['NATIVE_TOOLCHAIN_INPUT_PARTS'],
                                item['key'],item['binding']['filename']))
                native_input_verify(context,result['input']);native_input_verify(context,result['manifest'])
                expected={'schema':1,'nonce':intent['nonce'],'source':str(context['sourceRoot']),
                    'manifest':result['manifest']['path'],'sourceSha256':context['current']['policy']['sourceSha256'],
                    'brokerSha256':context['brokerSha256'],'bootstrapSha256':context['current']['files']['bootstrap.sh'],
                    'beforeBrokerSha256':context['brokerSha256'],'beforePolicySha256':context['policySha256'],
                    'ownerCodeSha256':context['ownerSha256'],
                    'operation':['checkout-review-provision',result['input']['path'],admission_sha]}
                require(result['packet']['reviewId']==digest(encoded(expected))
                        and result['packet']['status']=='prepared-review' and result['packet']['privilegeExecuted'] is False
                        and result['packet']['rootAttestation'] is False
                        and all(result[k] is False for k in ('rootAttestation','installationAuthorized',
                            'executionAuthorized','rootCustodyAccepted','supplierAttestationVerified'))
                        and result['packet']['command']==str(context['home'].joinpath(*STORE_PARTS,
                            result['packet']['reviewId'],'proposal','command.sh'))
                        and result['packet']['commandSha256']==complete['packetCustody']['command']['sha256'])
                require(packet_custody(context['home'],uid,result['packet']['reviewId'])==complete['packetCustody'])
                retained()
                require(json_file(fd,'complete.json',uid)==complete
                        and complete['receiptIdentity']==identity(os.stat('complete.json',dir_fd=fd,follow_symlinks=False)))
                native_input_verify(context,result['input']);native_input_verify(context,result['manifest'])
                require(packet_custody(context['home'],uid,result['packet']['reviewId'])==complete['packetCustody'])
                return result
            if 'complete.json' in names(fd):return completed()
            retained();raw=encoded(admission)
            item=native_input_publish(context,'renewal-admission',admission_sha,len(raw),lambda:raw)
            retained()
            result=prepare_native_input_packet(context,item,['checkout-review-provision',item['path'],admission_sha],nonce=intent['nonce'])
            custody=packet_custody(context['home'],uid,result['packet']['reviewId']);retained()
            write_new(fd,'complete.json',{'result':result,'packetCustody':custody},uid,identity_field='receiptIdentity')
            return completed()
        finally:os.close(fd)


def run_intake(binding,bootstrap,stdout,stderr):
    def limits():
        import resource
        resource.setrlimit(resource.RLIMIT_FSIZE,(INTAKE_FILE_LIMIT,INTAKE_FILE_LIMIT))
    return subprocess.run(['/usr/bin/sudo','-n','/usr/bin/python3','-I','-c',PRIVILEGED_TRANSPORT,
        '--agent-runtime-reviewed-stdin',binding['source'],binding['manifest'],binding['sourceSha256'],
        binding['brokerSha256'],*binding['operation']],input=bootstrap,stdout=stdout,stderr=stderr,
        env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},preexec_fn=limits).returncode


def observe(operation,metadata,uid):
    require(json_file(operation,'metadata.json',uid)==metadata)
    completed=[]
    for name in attempt_names(operation):
        require(re.fullmatch('attempt-[0-9]{4}',name))
        fd=child_dir(operation,name,uid)
        try:
            if 'complete.json' not in names(fd):continue
            receipt=json_file(fd,'complete.json',uid)
            require(set(receipt)=={'schema','bindingSha256','attempt','directoryIdentity','outputIdentity',
                'outputSha256','bytes','rootExitCode','rootAttestation'} and receipt['schema']==1
                and receipt['bindingSha256']==digest(encoded(metadata['binding'])) and receipt['attempt']==name
                and receipt['directoryIdentity']==identity(os.fstat(fd))
                and receipt['rootExitCode']==0 and receipt['rootAttestation'] is False)
            output=os.open('result.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
            try:
                file_current(fd,'result.json',output,uid,receipt['outputIdentity']);body=body_read(output)
                require(len(body)==receipt['bytes'] and digest(body)==receipt['outputSha256'])
                validate_output(body,metadata['binding'],uid,metadata['inputRequest'])
                completed.append((name,receipt))
            finally:os.close(output)
        finally:os.close(fd)
    require(len(completed)<=1)
    return completed[0] if completed else None


def capture(binding, *, retry=False, prepare_only=False):
    previous=os.umask(0o077)
    try:return _capture(binding,retry=retry,prepare_only=prepare_only)
    finally:os.umask(previous)


def _capture(binding, *, retry=False, prepare_only=False):
    binding_check(binding);uid,home=account();key=digest(encoded(binding))
    # Existing completion may be read after a source transition. New privileged
    # attempts always recheck the exact before-state and configured operator.
    try:base=store(home,uid,create=False)
    except FileNotFoundError:
        preflight(binding,uid,home);base=store(home,uid,create=True)
    with contextlib.ExitStack() as stack:
        stack.callback(os.close,base)
        try:os.stat(key,dir_fd=base,follow_symlinks=False);existing=True
        except FileNotFoundError:existing=False
        if not existing:
            preflight(binding,uid,home)
            staging='.review-init-'+secrets.token_hex(16)
            os.mkdir(staging,0o700,dir_fd=base);os.fsync(base)
        operation=child_dir(base,key if existing else staging,uid);stack.callback(os.close,operation)
        metadata={'schema':1,'binding':binding,'operatorUid':uid,'operatorHome':str(home),
                  'directoryIdentity':identity(os.fstat(operation))}
        if not existing:
            metadata['inputRequest']=input_request(binding)
            lock=create_file(operation,'lock',uid);stack.callback(os.close,lock)
            metadata['lockIdentity']=identity(os.fstat(lock));write_new(operation,'metadata.json',encoded(metadata),uid)
            require(ctypes.CDLL(None,use_errno=True).renameat2(base,os.fsencode(staging),base,os.fsencode(key),1)==0,
                    'native review directory collision retained')
            os.fsync(base)
        else:
            saved=json_file(operation,'metadata.json',uid)
            metadata['inputRequest']=saved['inputRequest']
            if metadata['inputRequest'] is not None:
                require(digest(encoded(metadata['inputRequest']))==binding['operation'][-1])
            metadata['lockIdentity']=saved['lockIdentity'];require(saved==metadata)
            lock=os.open('lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=operation)
            stack.callback(os.close,lock);file_current(operation,'lock',lock,uid,metadata['lockIdentity'])
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        result_base=home.joinpath(*STORE_PARTS)/key
        prepared,command=proposal(operation,uid,key,binding,create=prepare_only)
        if prepare_only:
            require(proposal(operation,uid,key,binding,create=False)==(prepared,command))
            namespace_current(home,uid,key,operation)
            return {'status':'prepared-review','reviewId':key,'command':str(result_base/'proposal/command.sh'),
                    'commandSha256':prepared['commandSha256'],'rootAttestation':False,'privilegeExecuted':False}
        done=observe(operation,metadata,uid)
        if done:
            namespace_current(home,uid,key,operation)
            return {'status':'complete','reviewId':key,'result':str(result_base/done[0]/'result.json'),
                    'requestSha256':done[1]['outputSha256'],'rootAttestation':False,'replayed':True}
        prior=attempt_names(operation)
        require(not prior or retry,'interrupted review retained; inspect and explicitly retry this exact binding')
        for name in prior:
            fd=child_dir(operation,name,uid)
            try:
                require(all(name in {'stdout.pending','stderr.log','attempt.json','result.json'} or
                            re.fullmatch(r'\.record-[a-f0-9]{32}',name) for name in names(fd)),
                        'unknown review evidence retained')
                intent=json_file(fd,'attempt.json',uid)
                require(intent['bindingSha256']==key and intent['directoryIdentity']==identity(os.fstat(fd)))
                output_name='result.json' if 'result.json' in names(fd) else 'stdout.pending'
                output=os.open(output_name,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
                try:
                    file_current(fd,output_name,output,uid,intent['outputIdentity'])
                    # This is the same OFD inherited as stdout by sudo and its
                    # descendants. A surviving writer keeps it locked after the
                    # unprivileged wrapper dies; never retry into that interval.
                    fcntl.flock(output,fcntl.LOCK_EX|fcntl.LOCK_NB)
                finally:os.close(output)
            finally:os.close(fd)
        require(len(prior)<64)
        require(executor_sha()==binding['ownerCodeSha256'],'review owner generation changed; retain evidence for new review')
        require(command==command_text(binding).encode(),'prepared command changed; retained')
        preflight(binding,uid,home)
        bootstrap=source_read(Path(binding['source'])/'bootstrap.sh',131072)
        require(digest(bootstrap)==binding['bootstrapSha256'])
        attempt='attempt-'+str(len(prior)+1).zfill(4)
        pending='.attempt-init-'+secrets.token_hex(16)
        os.mkdir(pending,0o700,dir_fd=operation);os.fsync(operation)
        fd=child_dir(operation,pending,uid);stack.callback(os.close,fd)
        stdout=create_file(fd,'stdout.pending',uid);writer=[stdout]
        stack.callback(lambda:os.close(writer[0]) if writer[0] is not None else None)
        stderr=create_file(fd,'stderr.log',uid);stack.callback(os.close,stderr)
        fcntl.flock(stdout,fcntl.LOCK_EX|fcntl.LOCK_NB)
        intent={'schema':1,'bindingSha256':key,'directoryIdentity':identity(os.fstat(fd)),
                'outputIdentity':identity(os.fstat(stdout)),'stderrIdentity':identity(os.fstat(stderr))}
        write_new(fd,'attempt.json',encoded(intent),uid)
        require(ctypes.CDLL(None,use_errno=True).renameat2(operation,os.fsencode(pending),operation,os.fsencode(attempt),1)==0,
                'native review attempt collision retained')
        os.fsync(operation)
        require(names(fd)=={'stdout.pending','stderr.log','attempt.json'})
        file_current(fd,'stdout.pending',stdout,uid,intent['outputIdentity'])
        file_current(fd,'stderr.log',stderr,uid,intent['stderrIdentity'])
        # Reopen the entire fixed chain to detect namespace replacement before
        # privilege; the subprocess receives our already-held regular FD only.
        namespace_current(home,uid,key,operation,attempt,fd)
        require(identity(os.stat(attempt,dir_fd=operation,follow_symlinks=False))==intent['directoryIdentity'])
        require(run_intake(binding,bootstrap,stdout,stderr)==0,'native planner failed; private attempt retained')
        preflight(binding,uid,home)
        require(identity(os.stat(attempt,dir_fd=operation,follow_symlinks=False))==intent['directoryIdentity'])
        file_current(fd,'stdout.pending',stdout,uid,intent['outputIdentity'])
        file_current(fd,'stderr.log',stderr,uid,intent['stderrIdentity'])
        # The root leader's exit is insufficient if a descendant kept stdout.
        # Drop our writer OFD and acquire a fresh lock before accepting bytes.
        # Any surviving inherited writer keeps the original OFD lock alive.
        os.close(stdout);writer[0]=None
        stdout=os.open('stdout.pending',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        stack.callback(os.close,stdout);file_current(fd,'stdout.pending',stdout,uid,intent['outputIdentity'])
        fcntl.flock(stdout,fcntl.LOCK_EX|fcntl.LOCK_NB)
        body=body_read(stdout);validate_output(body,binding,uid,metadata['inputRequest']);os.fsync(stdout);os.fsync(stderr)
        require(proposal(operation,uid,key,binding,create=False)==(prepared,command))
        namespace_current(home,uid,key,operation,attempt,fd)
        libc=ctypes.CDLL(None,use_errno=True)
        require(libc.renameat2(fd,b'stdout.pending',fd,b'result.json',1)==0,'review result collision retained')
        os.fsync(fd);file_current(fd,'result.json',stdout,uid,intent['outputIdentity'])
        receipt={'schema':1,'bindingSha256':key,'attempt':attempt,'directoryIdentity':identity(os.fstat(fd)),
                 'outputIdentity':intent['outputIdentity'],'outputSha256':digest(body),'bytes':len(body),
                 'rootExitCode':0,'rootAttestation':False}
        write_new(fd,'complete.json',encoded(receipt),uid);os.fsync(operation);os.fsync(base)
        require(observe(operation,metadata,uid)==(attempt,receipt))
        require(proposal(operation,uid,key,binding,create=False)==(prepared,command))
        namespace_current(home,uid,key,operation,attempt,fd)
        return {'status':'complete','reviewId':key,'result':str(result_base/attempt/'result.json'),
                'requestSha256':digest(body),'rootAttestation':False,'replayed':False}


def inspect_review(key, *, retry=False):
    require(type(key) is str and re.fullmatch('[a-f0-9]{64}',key))
    uid,home=account();base=store(home,uid,create=False)
    try:
        operation=child_dir(base,key,uid)
        try:
            metadata=json_file(operation,'metadata.json',uid)
            require(digest(encoded(metadata['binding']))==key and metadata['operatorUid']==uid
                    and metadata['operatorHome']==str(home)
                    and metadata['directoryIdentity']==identity(os.fstat(operation)))
            if retry:return capture(metadata['binding'],retry=True)
            done=observe(operation,metadata,uid)
            namespace_current(home,uid,key,operation)
            return {'status':'complete' if done else 'incomplete-retained','reviewId':key,'binding':metadata['binding'],
                    'completion':done[1] if done else None,'rootAttestation':False,'activationAuthorized':False}
        finally:os.close(operation)
    finally:os.close(base)


def main():
    args=sys.argv[1:]
    if len(args)==4 and args[0]=='inspect-renewal-application':
        print(json.dumps(renewal_application(*args[1:]),sort_keys=True));return
    if len(args)==5 and args[0]=='prepare-renewal-application':
        print(json.dumps(renewal_application(*args[1:4],capture_sha=args[4]),sort_keys=True));return
    if args==['acquire-pnpm-input']:
        print(json.dumps(acquire_pnpm_input(),sort_keys=True));return
    if len(args)==3 and args[0]=='prepare-pnpm-rollback-plan':
        print(json.dumps(prepare_pnpm_rollback_input(args[1],args[2]),sort_keys=True));return
    if args[:1]==['prepare-renewal-plan']:
        require(3<=len(args)<=20)
        if args[2] in {'--runtime-lineage','--legacy-runtime-migration'}:
            require(len(args)>=5 and all(value.count(':')==1 for value in args[4:]))
            refs=[dict(zip(('kind','sha256'),value.split(':'))) for value in args[4:]]
            acceptance=({'kind':'legacy-vendor-current-runtime','scope':'existing-checkout-only','historicalCompletion':'unverified'}
                        if args[2]=='--legacy-runtime-migration' else None)
            result=prepare_renewal_input(args[1],refs,prior_context=args[3],current_runtime_acceptance=acceptance)
        else:result=prepare_renewal_input(args[1],args[2:])
        print(json.dumps(result,sort_keys=True));return
    if len(args)==3 and args[0]=='operator-delivery-action':
        sys.stdout.write(operator_delivery_action(args[1],args[2]));return
    if args==['prepare-delivered-command']:
        prepare_delivered();return
    if args[:1] in (['prepare-command'],['preparation-action']):
        action_only=args[0]=='preparation-action'
        sys.argv=[sys.argv[0],*args[1:]]
        if args[1:2]==['--rollback-request']:
            require(not action_only)
            # Historical inverse DATA constructor retains its explicit contract;
            # it does not run the root planner or confer receipt/approval status.
            render();return
        preview=io.StringIO()
        with contextlib.redirect_stdout(preview):render()
        tokens=shlex.split(preview.getvalue())
        if tokens[:3]!=['/usr/bin/python3','-I','-c']:
            require(not action_only)
            sys.stdout.write(preview.getvalue());return
        require(len(tokens)==6 and tokens[4]=='capture')
        raw=base64.b64decode(tokens[5],validate=True);binding=decoded(raw);require(raw==encoded(binding))
        if action_only:
            sys.stdout.write(preparation_action(binding));return
        print(json.dumps(capture(binding,prepare_only=True),sort_keys=True));return
    if args[:1]==['render']:
        sys.argv=[sys.argv[0],*args[1:]];render();return
    if len(args)==2 and args[0]=='capture':
        body=base64.b64decode(args[1],validate=True);binding=decoded(body);require(body==encoded(binding))
        result=capture(binding)
    elif len(args)==2 and args[0] in {'inspect','retry'}:
        result=inspect_review(args[1],retry=args[0]=='retry')
    else:raise Refused('native review action refused')
    print(json.dumps(result,sort_keys=True))



def render():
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
        if value.get('mode') == 'validation-toolchain':
            require(type(value.get('schema')) is int and value['schema'] in {1,2})
            require(set(value) == {'schema','mode','direction','engineSourceSha256','policySha256',
                'transportSha256','operatorUid','nodeBinding','transitionNonce','archive',
                'beforeCommand','beforeBinding','afterBinding','rollbackOf'} | ({'archiveCustody'} if value['schema']==2 else set()))
            require(value['direction'] in {'forward','rollback'})
            if value['schema']==2:native_custody_shape(value['archiveCustody'])
            for key in ('engineSourceSha256','policySha256','transportSha256','transitionNonce'):
                require(type(value[key]) is str and re.fullmatch('[a-f0-9]{64}',value[key]))
            return value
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
        require(original['mode'] != 'validation-toolchain') # Inverse needs the actual root completion receipt.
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
        require(name in {'checkout-review-provision', 'prepare', 'source-tools',
                        'validation-toolchain-plan','validation-toolchain-rollback-plan'})
        paths.append(request); digests.append(request_sha)
        operation = (['prepare-plan', name.removesuffix('-plan'), request, request_sha]
                     if name in {'source-tools','validation-toolchain-plan','validation-toolchain-rollback-plan'}
                     else [name, request, request_sha])
    applying = operation[0] == 'prepare'
    if applying: require(result == '-')  # ACK on stdout permits exact-request replay.
    else: require(result == 'review')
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
        if value['mode'] in {'registered-lifecycle-code','validation-toolchain'}:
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
        '      ' + shlex.join(operation) + ' || exit 1\n' + after_checks + ')\n')
    if not applying:
        # The complete owner code is captured once and pinned into transport
        # text. Execution never reopens a helper in a mutable source checkout.
        body=globals().get('__review_owner_source_bytes__');require(type(body) is bytes)
        manifest_value=json.loads(source_read(Path(manifest),256*1024),object_pairs_hook=unique)
        require(digest(compact(manifest_value))==manifest_sha
                and manifest_value['shell/lib/runtime-review-output.py']==digest(body))
        binding={'schema':1,'nonce':secrets.token_hex(32),'source':source,'manifest':manifest,
            'sourceSha256':manifest_sha,'brokerSha256':broker_sha,'bootstrapSha256':bootstrap_sha,
            'beforeBrokerSha256':before_broker,'beforePolicySha256':before_policy,
            'ownerCodeSha256':digest(body),'operation':operation}
        command=command_text(binding)
    sys.stdout.write(command)


PRIVILEGED_TRANSPORT = 'import os,sys\nu=os.environ.get("SUDO_UID", "")\nif not (os.getuid()==os.geteuid()==0 and 1<=len(u)<=10 and u.isascii() and u.isdecimal() and u[0]!="0" and int(u)<=4294967294): raise SystemExit("reviewed transport requires authenticated sudo caller")\nos.execve("/usr/bin/bash",["/usr/bin/bash","--noprofile","--norc","-p","-s","--",*sys.argv[1:]],{"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","SUDO_UID":u})\n'


def failure_diagnostic(error):
    owner='main';line=0;trace=error.__traceback__
    while trace is not None:
        code=trace.tb_frame.f_code
        if code.co_filename==__file__ and re.fullmatch('[A-Za-z_][A-Za-z0-9_]*',code.co_name):
            owner=code.co_name;line=trace.tb_lineno
        trace=trace.tb_next
    kind='os-error' if isinstance(error,OSError) else 'invalid-data'
    number=error.errno if isinstance(error,OSError) else None
    return ('revealfleet native review refused; existing evidence retained; kind='+kind
            +' owner='+owner+':'+str(line)+' errno='+errno.errorcode.get(number,'NONE'))


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,TypeError,RecursionError) as error:
        print(failure_diagnostic(error),file=sys.stderr);raise SystemExit(1)
