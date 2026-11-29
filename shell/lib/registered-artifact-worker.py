"""Concrete original-worker composition; no CLI, adoption or default authority.

Only the original fixed root worker may call Worker.run. All side effects remain
behind current authenticated broker records, exact immutable source modules,
original ChildGrant/PIDFD custody and irreversible owner phase transitions.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import sys
import time

ROOT=Path('/etc/revealfleet/agents/work-executions')
def repositories(broker):
    """Owner-bound planning repository set; Denied while the policy binding is absent."""
    return broker.planning_repositories()
TERMINAL=frozenset({'terminal','completion-pending','completion-recorded','release-pending','released','finished-no-protection'})

class Held(RuntimeError):pass

def need(ok,reason):
    if not ok:raise Held(reason)

def encoded(value):return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def hex64(value):return type(value) is str and re.fullmatch('[a-f0-9]{64}',value) is not None


CODEX_KEEPER_KIND = 'codex-inert-keeper-request/v1'
CODEX_GETALL_BYTES = 65536


def _codex_original_owner(value):
    import threading
    need(value._pid == os.getpid() and value._thread is threading.current_thread(),
         'original Codex lifecycle owner required')


def codex_keeper_request(b, value):
    """Closed request DATA, never an original entry/submission capability."""
    need(type(value) is dict and set(value) == {'schema','kind','nonce','binding','relative',
         'admissionSha256','managerIdentity','claimedMonotonicUSec'}, 'closed Codex keeper request required')
    need(type(value['schema']) is int and value['schema'] == 1 and value['kind'] == CODEX_KEEPER_KIND
         and hex64(value['nonce']) and value['nonce'] != '0'*64, 'distinct Codex keeper request required')
    binding = value['binding']
    need(type(binding) is dict and set(binding) == {'schema','role','uid','gid','runtimeSourceSha256',
         'policySha256','admissionSha256','target','bootId','preparerPid','preparerBirth','deadlineMonotonicUSec'},
         'closed original entry binding required')
    need(type(binding['schema']) is int and binding['schema'] == 1 and binding['role'] == 'codex'
         and type(binding['uid']) is int and 10000 <= binding['uid'] <= 60000
         and type(binding['gid']) is int and binding['gid'] == binding['uid'], 'configured Codex principal required')
    for name in ('runtimeSourceSha256','policySha256','admissionSha256'):
        need(hex64(binding[name]), 'bounded original source/admission pin required')
    need(value['admissionSha256'] == binding['admissionSha256'], 'Codex admission differs')
    path = value['relative']
    need(type(path) is str and 0 < len(path) <= 1024 and not path.startswith('/')
         and all(32 < ord(c) < 127 for c in path)
         and all(part not in {'','.','..'} for part in path.split('/')), 'canonical relative Codex target required')
    target = binding['target']
    need(type(target) is dict and set(target) == {'device','inode'} and
         all(type(v) is int and v >= 0 for v in target.values()) and target['inode'] > 0,
         'original target identity required')
    need(type(binding['preparerPid']) is int and 1 < binding['preparerPid'] < 2**31,
         'original preparer identity required')
    try: manager = b.work_manager_identity_shape(value['managerIdentity'])
    except BaseException as error: raise Held('Codex manager identity data differs') from error
    need(re.fullmatch(r'255\.4(?:[ +~\-][^\x00-\x1f\x7f]*)?', manager['managerVersion']) is not None,
         'reviewed Codex manager version required')
    need(binding['bootId'] == manager['bootId'] and type(binding['preparerBirth']) is str
         and re.fullmatch(re.escape(binding['bootId'])+r':[0-9]{1,24}', binding['preparerBirth']) is not None,
         'Codex original boot/birth differs')
    claimed, deadline = value['claimedMonotonicUSec'], binding['deadlineMonotonicUSec']
    need(type(claimed) is int and type(deadline) is int and 0 < claimed < deadline < 2**63
         and 0 < deadline-claimed-35_000_000 <= 3600_000_000, 'Codex manager reserves exhausted')
    need(len(encoded(value)) <= 16384, 'Codex keeper request byte limit exceeded')
    return json.loads(encoded(value))


def codex_keeper_contract(b, value):
    request = codex_keeper_request(b, value)
    identifier = sha(encoded(request));binding = request['binding']
    engine = str(b.INSTALL/'agent-runtime'/binding['runtimeSourceSha256']/'shell/lib/agent-runtime.py')
    argv = ['/usr/bin/python3','-I',engine,'codex-keeper',identifier,request['nonce']]
    properties = {}
    for name, value in {'Description':'revealfleet Codex inert keeper '+identifier,
            'Type':'exec','ExitType':'main','Restart':'no','KillMode':'control-group',
            'User':'root','Group':'root','WorkingDirectory':'/','OOMPolicy':'continue',
            'StandardInput':'null','StandardOutput':'null','StandardError':'null'}.items():
        properties[name] = {'type':'s','value':value}
    for name, value in {'RemainAfterExit':False,'SendSIGKILL':True,
            'NoNewPrivileges':True,'ProtectControlGroups':False,'PrivateMounts':False}.items():
        properties[name] = {'type':'b','value':value}
    for name, value in {'TimeoutStartUSec':5_000_000,'TimeoutStopUSec':30_000_000,
            'JobTimeoutUSec':5_000_000,'RuntimeRandomizedExtraUSec':0,
            'RuntimeMaxUSec':binding['deadlineMonotonicUSec']-request['claimedMonotonicUSec']-35_000_000,
            'TasksMax':16,'MemoryMax':256*1024*1024,'CPUWeight':20}.items():
        properties[name] = {'type':'t','value':value}
    properties['UMask'] = {'type':'u','value':0o077}
    properties['DelegateControllers'] = {'type':'as','value':['cpu','memory','pids']}
    properties['DelegateSubgroup'] = {'type':'s','value':'keeper'}
    properties['Environment'] = {'type':'as','value':['PATH=/usr/bin:/bin','HOME=/root','LANG=C.UTF-8']}
    properties['UnsetEnvironment'] = {'type':'as','value':['LD_PRELOAD','LD_LIBRARY_PATH','LD_AUDIT',
        'PYTHONPATH','PYTHONHOME','GCONV_PATH','BASH_ENV','ENV','NODE_OPTIONS']}
    properties['ExecStart'] = {'type':'a(sasb)','value':[[argv[0],argv,False]]}
    return {'schema':2,'kind':'codex-inert-keeper-manager/v2','requestSha256':identifier,
        'unit':'revealfleet-work-execution-'+identifier+'.service','worker':argv,'properties':properties}


def codex_keeper_start_tail(b, request):
    """Protocol DATA only; the original submission owns the only mutator."""
    contract = codex_keeper_contract(b, request)
    # systemd255's setter defect is already owned by the exact existing prefix
    # drop-in. Never set the broken queued bound or the read-only running bound.
    setters = {k:v for k,v in contract['properties'].items() if k != 'JobTimeoutUSec'}
    return [request['managerIdentity']['owner'],'/org/freedesktop/systemd1',
        'org.freedesktop.systemd1.Manager','StartTransientUnit','ssa(sv)a(sa(sv))',contract['unit'],
        'fail',str(len(setters)),*b.work_manager_property_arguments(setters),'0']


def _codex_single_signature(value):
    """Parse one bounded complete D-Bus type; metadata has no code authority."""
    need(type(value) is str and 0 < len(value) <= 64 and value.isascii(), 'bounded D-Bus signature required')
    def one(index, depth, *, dictionary=False):
        need(depth <= 12 and index < len(value), 'D-Bus type nesting differs')
        token = value[index];index += 1
        if token in 'ybnqiuxtdhsogv': return index
        if token == 'a': return one(index, depth+1, dictionary=True)
        if token == '(':
            start = index
            while index < len(value) and value[index] != ')': index = one(index, depth+1)
            need(index > start and index < len(value), 'D-Bus struct differs')
            return index+1
        if token == '{':
            need(dictionary and index < len(value) and value[index] in 'ybnqiuxtdhsog', 'D-Bus dictionary key differs')
            index = one(index+1, depth+1)
            need(index < len(value) and value[index] == '}', 'D-Bus dictionary differs')
            return index+1
        raise Held('unsupported D-Bus signature')
    need(one(0,0) == len(value), 'one complete D-Bus variant type required')


def codex_keeper_dictionary(b, raw, required):
    """Bound the WHOLE GetAll envelope before selecting typed required facts.

    Unselected values are structurally bounded and unused, not accepted process
    or configuration evidence. No raw manager response is persisted here.
    """
    need(type(raw) is bytes and 0 < len(raw) <= CODEX_GETALL_BYTES, 'Codex GetAll byte budget exceeded')
    def unique(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate Codex manager dictionary key');result[key] = value
        return result
    def invalid(value): raise Held('integer-only Codex manager metadata required')
    try: body = json.loads(raw.decode('utf-8'),object_pairs_hook=unique,parse_float=invalid,parse_constant=invalid)
    except (ValueError,UnicodeError,RecursionError) as error: raise Held('Codex GetAll encoding differs') from error
    pending = [(body,0)];count = 0
    while pending:
        item, depth = pending.pop();count += 1
        need(depth <= 16 and count <= 8192, 'Codex GetAll structure budget exceeded')
        if type(item) is dict:
            need(len(item) <= 512 and all(type(k) is str and len(k) <= 128 for k in item), 'Codex GetAll dictionary bound exceeded')
            pending.extend((v,depth+1) for v in item.values())
        elif type(item) is list:
            need(len(item) <= 2048, 'Codex GetAll array bound exceeded');pending.extend((v,depth+1) for v in item)
        elif type(item) is str: need(len(item) <= 8192 and '\x00' not in item, 'Codex GetAll string bound exceeded')
        elif type(item) is int: need(-2**63 <= item < 2**64, 'Codex GetAll integer overflow')
        else: need(type(item) in {bool,type(None)}, 'Codex GetAll scalar differs')
    need(type(body) is dict and set(body) == {'type','data'} and body['type'] == 'a{sv}'
         and type(body['data']) is list and len(body['data']) == 1 and type(body['data'][0]) is dict,
         'typed Codex GetAll envelope required')
    properties = body['data'][0]
    for variant in properties.values():
        need(type(variant) is dict and set(variant) == {'type','data'}, 'typed Codex property variant required')
        _codex_single_signature(variant['type'])
    result = {}
    for name, signature in required.items():
        need(name in properties and properties[name]['type'] == signature, 'required Codex property type differs')
        value = properties[name]['data']
        if name.startswith('Exec') and name != 'ExecStart' and signature == 'a(sasbttttuii)' and value == []:
            result[name] = [];continue
        try: result[name] = b.work_manager_value(value, signature)
        except BaseException as error: raise Held('Codex required property value differs') from error
    return result


CODEX_UNIT_FIELDS = {'Id':'s','Transient':'b','InvocationID':'ay','ActiveState':'s','SubState':'s',
    'ActiveEnterTimestampMonotonic':'t','Description':'s','JobTimeoutUSec':'t',
    'JobRunningTimeoutUSec':'t','DropInPaths':'as'}
CODEX_EMPTY_COMMANDS = ('ExecCondition','ExecStartPre','ExecStartPost','ExecReload','ExecStop','ExecStopPost')


def codex_keeper_read_fields(b, request):
    contract = codex_keeper_contract(b, request)
    service = {name:('a(sasbttttuii)' if name == 'ExecStart' else variant['type'])
        for name,variant in contract['properties'].items() if name not in CODEX_UNIT_FIELDS}
    service.update(MainPID='u',ControlGroup='s',ExecMainStartTimestampMonotonic='t',Delegate='b',
        KillSignal='i',FinalKillSignal='i')
    service.update({name:'a(sasbttttuii)' for name in CODEX_EMPTY_COMMANDS})
    return dict(CODEX_UNIT_FIELDS), service


def codex_keeper_observation(b, request, unit, service):
    """Validate selected readback DATA; not an invocation or child capability."""
    contract = codex_keeper_contract(b, request);binding = request['binding']
    unit_fields, service_fields = codex_keeper_read_fields(b, request)
    need(type(unit) is dict and set(unit) == set(unit_fields) and type(service) is dict
         and set(service) == set(service_fields), 'complete Codex keeper readback required')
    need(unit['Id'] == contract['unit'] and unit['Transient'] is True and unit['ActiveState'] == 'active'
         and unit['SubState'] == 'running' and service['ControlGroup'] == '/system.slice/'+contract['unit'],
         'Codex keeper unit identity differs')
    # Every typed required field is validated even when invoked as a pure
    # normalized-data verifier rather than through the dictionary decoder.
    for values, fields in ((unit,unit_fields),(service,service_fields)):
        for name, signature in fields.items():
            if name in CODEX_EMPTY_COMMANDS:
                need(values[name] == [], 'unexpected Codex lifecycle command');continue
            try: b.work_manager_value(values[name], signature)
            except BaseException as error: raise Held('Codex keeper readback type differs') from error
    row = service['ExecStart'][0]
    need(row[:3] == contract['properties']['ExecStart']['value'][0] and row[3] > 0
         and row[4] == service['ExecMainStartTimestampMonotonic'] and row[5:7] == [0,0]
         and row[7] == service['MainPID'] > 1 and row[8:] == [0,0], 'Codex keeper original command differs')
    for name, variant in contract['properties'].items():
        if name == 'ExecStart': continue
        actual = unit[name] if name in unit else service[name]
        need(type(actual) is type(variant['value']) and actual == variant['value'], 'effective Codex keeper property differs')
    need(service['KillSignal'] == 15 and service['FinalKillSignal'] == 9, 'Codex manager kill policy differs')
    need(service['Delegate'] is True,'Codex root controller delegation not effective')
    claimed, deadline = request['claimedMonotonicUSec'], binding['deadlineMonotonicUSec']
    start, active = service['ExecMainStartTimestampMonotonic'], unit['ActiveEnterTimestampMonotonic']
    need(claimed <= start <= active <= claimed+5_000_000
         and active+contract['properties']['RuntimeMaxUSec']['value']+30_000_000 <= deadline,
         'Codex manager activation exceeds original deadline')
    b.work_manager_registered_job_timeout_guard(effective=unit)
    return {'schema':1,'kind':'codex-inert-keeper-observation/v1','requestSha256':contract['requestSha256'],
        'unit':contract['unit'],'invocationId':bytes(unit['InvocationID']).hex(),'mainPid':service['MainPID'],
        'controlGroup':service['ControlGroup'],'unitValues':unit,'serviceValues':service}


class CodexManagerPort:
    """Closed Codex branch on the existing authenticated manager connection.

    No caller path/method/profile or Node/VM claim is accepted. Start requires
    the same original already-consumed submission; observations require an
    original entry submission or a current concrete keeper invocation.
    """
    def __init__(self, api, manager, original):
        need(type(manager) is api.b.WorkManagerConnection and manager._native_capability is None,
             'actual authenticated Codex manager connection required')
        need(type(original) in {CodexKeeperSubmission,CodexKeeperInvocation}, 'original Codex manager owner required')
        need(original.records.production is True,'fixture cannot acquire Codex manager authority')
        need(not hasattr(manager,'_codex_keeper_port'), 'one Codex port per connection')
        self.api,self.manager,self.original = api,manager,original
        self.request = json.loads(encoded(original.request))
        self.contract = codex_keeper_contract(api.b,self.request)
        manager._codex_keeper_port = self

    def _current(self):
        need(self.manager._codex_keeper_port is self, 'original Codex port association differs')
        self.original.local_current()
        need(self.original.request == self.request and self.manager.owner == self.request['managerIdentity']['owner'],
             'Codex port request/manager changed')

    def allowed(self):
        self._current()
        owner = self.request['managerIdentity']['owner'];unit = self.contract['unit']
        path = self.api.b.work_manager_unit_path(unit)
        result = [[owner,'/org/freedesktop/systemd1','org.freedesktop.systemd1.Manager','GetUnit','s',unit]]
        result.extend([owner,path,'org.freedesktop.DBus.Properties','GetAll','s','org.freedesktop.systemd1.'+kind]
                      for kind in ('Unit','Service'))
        if type(self.original) is CodexKeeperSubmission and self.original._submitting:
            self.original.start_current()
            result.append(codex_keeper_start_tail(self.api.b,self.request))
        return result

    def before(self, tail):
        need(tail in self.allowed(), 'Codex manager call outside original grammar')
        if tail == codex_keeper_start_tail(self.api.b,self.request):
            need(type(self.original) is CodexKeeperSubmission, 'only original Codex submission may start')
            self.original.start_current()
            self.api.b.work_manager_registered_job_timeout_guard()

    def start(self):
        need(type(self.original) is CodexKeeperSubmission, 'Codex invocation cannot submit another keeper')
        job = self.api.b.work_manager_reply(self.manager._run(codex_keeper_start_tail(self.api.b,self.request)), 'o')
        need(re.fullmatch(r'/org/freedesktop/systemd1/job/[1-9][0-9]{0,19}',job) is not None, 'Codex manager ACK differs')
        return job  # ACK DATA, never original process or acceptance proof.

    def snapshot(self, expected=None):
        b = self.api.b;self._current()
        before = self.manager.identity()
        need(b.work_manager_registered_identity_matches(before,self.request['managerIdentity']), 'Codex manager incarnation changed')
        owner = self.request['managerIdentity']['owner'];unit = self.contract['unit']
        path = b.work_manager_reply(self.manager._run([owner,'/org/freedesktop/systemd1',
            'org.freedesktop.systemd1.Manager','GetUnit','s',unit]),'o')
        need(path == b.work_manager_unit_path(unit), 'Codex manager returned another object')
        fields = codex_keeper_read_fields(b,self.request)
        def values(index):
            kind = ('Unit','Service')[index]
            raw = self.manager._run([owner,path,'org.freedesktop.DBus.Properties','GetAll','s',
                                    'org.freedesktop.systemd1.'+kind])
            return codex_keeper_dictionary(b,raw,fields[index])
        first = codex_keeper_observation(b,self.request,values(0),values(1))
        second = codex_keeper_observation(b,self.request,values(0),values(1))
        need(first == second and (expected is None or first == expected), 'Codex invocation changed across GetAll reads')
        need(b.work_manager_registered_identity_matches(self.manager.identity(),before), 'Codex manager changed across readback')
        self._current();return first

    def close(self):
        need(self.manager._codex_keeper_port is self, 'original Codex manager port required for close')
        del self.manager._codex_keeper_port


class CodexKeeperRecords:
    """Original root files in the existing lifecycle store, never adoption.

    An intent/attempt is immutable DATA. Only actual PID1 invocation proof can
    mint the keeper context. Files and socket names are never removed here.
    """
    def __init__(self, api, identifier):
        self._initialise(api,identifier,ROOT,False)

    @classmethod
    def for_tests(cls, api, root, identifier):
        need(type(root) is str and root.startswith('/tmp/'),'explicit ordinary-UID record fixture required')
        result = object.__new__(cls)
        result._initialise(api,identifier,Path(root),True)
        return result

    def _initialise(self, api, identifier, path, fixture):
        import threading
        need(hex64(identifier), 'closed Codex request identifier required')
        self.api,self.identifier = api,identifier
        self.owner = os.getuid() if fixture else 0
        self.owner_gid = os.getgid() if fixture else 0
        self.fixture,self.path,self.production = fixture,path,not fixture
        self._pid,self._thread = os.getpid(),threading.current_thread()
        self.root = None;self._root_identity = None
        self.intent_fd = self.attempt_fd = None
        self.records = {};self._writes = set();self._closed = False;self._error = None
        self.created = {};self._published = set()

    def _directory(self, fd):return self.api.c.RootCapsuleStore._directory(self,fd)

    def original(self):
        import threading
        need(os.getpid() == self._pid and threading.current_thread() is self._thread
             and (self.fixture and os.getuid() == self.owner and os.getgid() == self.owner_gid
                  or not self.fixture and os.getresuid() == (0,0,0) and os.getresgid() == (0,0,0)),
             'original root Codex record owner required')

    def open(self):
        self.original();need(self.root is None and not self._closed, 'Codex root handle already consumed')
        self.api.b.ensure_dir(self.path,uid=self.owner,gid=self.owner_gid,mode=0o700)
        self.root = self.api.c.RootCapsuleStore._open_absolute_directory(self,str(self.path))
        info = os.fstat(self.root)
        self._root_identity = self.api.k.stamp(info)[:5]
        need(info.st_gid == self.owner_gid and stat.S_IMODE(info.st_mode) == 0o700, 'private existing Codex record namespace required')
        self.current()

    def name(self, suffix):
        need(suffix in {'intent','attempt','result'}, 'closed Codex record kind required')
        return 'cs-'+self.identifier+'.'+suffix+'.json'

    def current(self):
        self.original();need(not self._closed and self.root is not None, 'Codex record owner closed')
        check = self.api.c.RootCapsuleStore._open_absolute_directory(self,str(self.path))
        try:
            need(self.api.k.stamp(os.fstat(check))[:5] == self._root_identity ==
                 self.api.k.stamp(os.fstat(self.root))[:5], 'Codex record root replaced')
        finally:os.close(check)
        for suffix,original in self.created.items():
            need(suffix in self._published,'private publication acknowledgement unresolved')
            try:original.current()
            except BaseException as error:raise Held('original Codex publication changed') from error
        for suffix,(raw,capture) in self.records.items():
            if suffix in self.created:
                original = self.created[suffix]
                need(original.raw == raw and original.capture == capture,'original Codex publication changed')
                continue
            fd = getattr(self,suffix+'_fd')
            need(fd is not None and self.api.k.stamp(os.fstat(fd)) == capture ==
                 self.api.k.stamp(os.stat(self.name(suffix),dir_fd=self.root,follow_symlinks=False))
                 and os.pread(fd,len(raw)+1,0) == raw, 'original Codex record changed')

    def write(self, suffix, value):
        self.current();need(suffix not in self._writes, 'Codex publication attempt consumed')
        self._writes.add(suffix)  # Consume even a create/fsync acknowledgement failure.
        raw = encoded(value);need(len(raw) <= 32768, 'Codex record byte budget exceeded')
        original = self.api.c.RetainedPrivateRecord()
        self.created[suffix] = original  # Register BEFORE the existing writer opens.
        self.api.c.RootCapsuleStore._write_new(self,self.root,self.name(suffix),raw,0o600,retained=original)
        os.fsync(self.root);self._published.add(suffix);self.current()
        return raw

    def read(self, suffix):
        self.current();need(suffix in {'intent','attempt'} and suffix not in self.records,
                             'one original Codex record acquisition required')
        if suffix in self.created:
            original = self.created[suffix];original.current()
            self.records[suffix] = original.raw,original.capture
            self.current();return original.raw
        fd,raw,capture = self.api.k.regular_at(self.root,self.name(suffix),mode=0o600,
            uid=self.owner,gid=self.owner_gid,maximum=32768)
        setattr(self,suffix+'_fd',fd)
        self.records[suffix] = raw,capture
        self.current();return raw

    def close(self):
        self.original()
        if self._closed:
            if self._error is not None:raise self._error
            return
        self._closed = True;errors = []
        for slot in ('attempt_fd','intent_fd'):
            fd = getattr(self,slot);setattr(self,slot,None)
            if fd is not None:
                try:
                    expected = self.records[slot[:-3]][1]
                    # Ownership uses device/inode; unlink/mode drift does not
                    # turn an original open file into another descriptor.
                    if expected is not None:
                        need(self.api.k.stamp(os.fstat(fd))[:2] == expected[:2],
                             'Codex record descriptor recycled; foreign descriptor retained')
                    os.close(fd)
                except BaseException as error:errors.append(error)
        for original in self.created.values():
            try:original.close()
            except BaseException as error:errors.append(error)
        fd,self.root = self.root,None
        if fd is not None:
            try:
                if self._root_identity is not None:
                    need(self.api.k.stamp(os.fstat(fd))[:2] == self._root_identity[:2], 'Codex root descriptor recycled')
                os.close(fd)
            except BaseException as error:errors.append(error)
        if errors:
            self._error = self.api.b.WorkResourceError(errors)
            raise self._error


def _codex_record(raw):
    def unique(items):
        value = {}
        for key,item in items:
            need(key not in value,'duplicate Codex root record field');value[key] = item
        return value
    def invalid(value):raise Held('integer-only Codex record required')
    try:value = json.loads(raw,object_pairs_hook=unique,parse_float=invalid,parse_constant=invalid)
    except (ValueError,RecursionError) as error:raise Held('Codex root record encoding differs') from error
    need(type(value) is dict and encoded(value) == raw,'canonical Codex root record required')
    return value


class CodexKeeperSubmission:
    """Original entry-only submission; consume before the sole manager Start.

    No public record constructor, adoption, retry or selected provider exists.
    The API retains this object before prepare, including partial failures.
    """
    def __init__(self, api, relative, admission, deadline):
        import threading
        self._pid,self._thread = os.getpid(),threading.current_thread()
        self.api,self.relative,self.admission,self.deadline = api,relative,admission,deadline
        self.nonce = secrets.token_hex(32)
        self.context = self.records = self.request = self.intent = None
        self._prepared = self._prepare_attempted = self._attempted = self._submitting = False
        self._attempt_durable = self._acked = self._closed = False
        self._close_error = None;self._port = self._manager = self.client = None

    def prepare(self):
        _codex_original_owner(self)
        need(not self._prepare_attempted,'original Codex preparation already attempted')
        self._prepare_attempted = True
        self.context = self.api.c.CodexPrincipalContext(self.api.b,self.relative,self.admission,self.deadline)
        binding = self.context.current()
        with self.api.b.WorkManagerConnection(self.context.policy) as manager:
            identity = manager.identity()
        self.context.current()
        self.request = codex_keeper_request(self.api.b,{'schema':1,'kind':CODEX_KEEPER_KIND,'nonce':self.nonce,
            'binding':binding,'relative':self.relative,'admissionSha256':self.admission,
            'managerIdentity':identity,'claimedMonotonicUSec':int(time.monotonic()*1000000)})
        identifier = sha(encoded(self.request))
        self.records = CodexKeeperRecords(self.api,identifier);self.records.open()
        self.intent = {'schema':1,'kind':'codex-inert-keeper-intent/v1','request':self.request,
            'contract':codex_keeper_contract(self.api.b,self.request)}
        self.records.write('intent',self.intent)
        need(_codex_record(self.records.read('intent')) == self.intent,'Codex intent publication differs')
        self.context.current();self._prepared = True
        return {'requestSha256':identifier,'kind':'codex-inert-keeper-prepared','launchAuthority':False}

    def local_current(self):
        _codex_original_owner(self)
        need(self._prepared and not self._closed and self.request is not None,'original prepared Codex entry required')
        need(self.context.current() == self.request['binding'],'original Codex entry context changed')
        self.records.current()
        need(self.records.records['intent'][0] == encoded(self.intent), 'original Codex intent differs')

    def start_current(self):
        self.local_current()
        need(self._attempted and self._submitting and self._attempt_durable,'original consumed Codex start required')
        need(self.records.records['attempt'][0] == encoded(self.attempt),'original Codex start fence changed')
        need(time.monotonic()*1000000 < self.request['claimedMonotonicUSec']+5_000_000,
             'original Codex start window exhausted')

    def submit(self):
        self.local_current();need(not self._attempted,'Codex manager start attempt consumed')
        self._attempted = True
        self.attempt = {'schema':1,'kind':'codex-inert-keeper-submission/v1',
            'requestSha256':self.records.identifier,'intentSha256':sha(encoded(self.intent)),
            'managerIdentity':self.request['managerIdentity']}
        self.records.write('attempt',self.attempt)
        need(_codex_record(self.records.read('attempt')) == self.attempt,'Codex start fence differs')
        self._attempt_durable = True;self._submitting = True
        try:
            with self.api.b.WorkManagerConnection(self.context.policy) as manager:
                need(self.api.b.work_manager_registered_identity_matches(manager.identity(),self.request['managerIdentity']),
                     'original Codex manager changed before submission')
                port = CodexManagerPort(self.api,manager,self)
                try:
                    self.start_current();job = port.start();self.start_current()
                    need(self.api.b.work_manager_registered_identity_matches(manager.identity(),self.request['managerIdentity']),
                         'original Codex manager changed after submission')
                finally:port.close()
            self._acked = True
            return {'requestSha256':self.records.identifier,'job':job,'status':'manager-ack-data',
                    'launchAuthority':False,'originalWaitProven':False}
        finally:self._submitting = False

    def connect(self):
        self.local_current();need(self._acked and self.client is None,'only original acknowledged Codex submission may attach')
        with self.api.b.WorkManagerConnection(self.context.policy) as manager:
            port = CodexManagerPort(self.api,manager,self)
            try:observed = port.snapshot()
            finally:port.close()
        self.client = object.__new__(self.api.rpc_module.CodexKeeperClient)
        self.api.rpc_module.CodexKeeperClient.__init__(self.client,self,observed)
        return self.client.attach()  # Inert observation, never provider activation.

    def verify_keeper_observation(self, expected):
        self.local_current();need(self._acked,'original acknowledged Codex submission required')
        with self.api.b.WorkManagerConnection(self.context.policy) as manager:
            port = CodexManagerPort(self.api,manager,self)
            try:return port.snapshot(expected)
            finally:port.close()

    def close(self):
        _codex_original_owner(self)
        errors = []
        if self._closed:
            if self._close_error is not None:raise self._close_error
            return
        # A client disconnect is cleanup input for the independent keeper,
        # never permission to signal it or reconstruct its original children.
        self._closed = True
        for name in ('client','records','context'):
            resource = getattr(self,name)
            if resource is not None:
                try:resource.close()
                except BaseException as error:errors.append(error)
        if errors:
            self._close_error = self.api.b.WorkResourceError(errors)
            raise self._close_error


class CodexKeeperInvocation:
    """Original PID1 main authenticated before any configured-principal fork."""
    def __init__(self, api, identifier, nonce, owner):
        import threading
        self._pid,self._thread = os.getpid(),threading.current_thread()
        need(type(owner) is CodexKeeperWorker and owner.invocation is self,'original Codex keeper owner required')
        self.owner = owner
        self.api,self.identifier,self.nonce = api,identifier,nonce
        self.actor = self.records = self.target_fd = self.scope = None
        self._sealed = self._closed = False;self._close_error = None
        self.request = self.observation = None
        self._capture_attempted = False
        self.control = None;self._peer_bound = False
        self._owned_resources = {}
        self._owned_target_fd = self._owned_target_identity = None

    def _retain_resource(self, name, resource):
        _codex_original_owner(self)
        need(not self._closed and name in {'scope','actor','records'} and name not in self._owned_resources
             and getattr(self,name) is resource,'fresh original invocation allocation required')
        self._owned_resources[name] = resource

    def _retain_target(self, fd):
        _codex_original_owner(self)
        need(not self._closed and self._owned_target_fd is None and type(fd) is int and fd >= 3
             and self.target_fd == fd,'fresh original target descriptor required')
        self._owned_target_fd = fd;self._owned_target_identity = None
        info = os.fstat(fd);self._owned_target_identity = info.st_dev,info.st_ino

    def capture(self):
        _codex_original_owner(self)
        need(not self._capture_attempted,'original Codex invocation capture consumed')
        self._capture_attempted = True
        b = self.api.b
        need(os.getresuid() == (0,0,0) and os.getresgid() == (0,0,0) and 'SUDO_UID' not in os.environ
             and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL and len(os.listdir('/proc/self/task')) == 1,
             'actual original root Codex keeper required')
        need(hex64(self.identifier) and hex64(self.nonce),'closed Codex worker arguments required')
        self.namespace = b.native_review_namespace()
        self.policy,self.source = b.load()
        self.records = object.__new__(CodexKeeperRecords);self._retain_resource('records',self.records)
        CodexKeeperRecords.__init__(self.records,self.api,self.identifier);self.records.open()
        intent = _codex_record(self.records.read('intent'))
        need(set(intent) == {'schema','kind','request','contract'} and type(intent['schema']) is int
             and intent['schema'] == 1 and intent['kind'] == 'codex-inert-keeper-intent/v1','distinct Codex intent required')
        self.request = codex_keeper_request(b,intent['request'])
        need(sha(encoded(self.request)) == self.identifier and self.request['nonce'] == self.nonce
             and intent['contract'] == codex_keeper_contract(b,self.request),'original Codex intent binding differs')
        attempt = _codex_record(self.records.read('attempt'))
        need(attempt == {'schema':1,'kind':'codex-inert-keeper-submission/v1','requestSha256':self.identifier,
            'intentSha256':sha(encoded(intent)),'managerIdentity':self.request['managerIdentity']},
            'original consumed Codex submission required')
        binding = self.request['binding']
        need(self.policy['sourceSha256'] == binding['runtimeSourceSha256'] and b.work_execution_boot() == binding['bootId'],
             'Codex worker source or boot changed')
        self.policy_raw = b.work_execution_read(b.POLICY,limit=65536,mode=0o644)
        need(sha(self.policy_raw) == binding['policySha256'] and
             _codex_record(self.policy_raw)['policy'] == self.policy,'Codex worker policy differs')
        self.argv = codex_keeper_contract(b,self.request)['worker']
        need(sys.argv == self.argv[2:],'exact generation-bound Codex worker argv required')
        self.uid = self.policy['agents']['codex']['uid'];b.account('codex',self.uid)
        need(self.uid == binding['uid'],'Codex worker principal changed')
        self.admission_binding = {}
        self.target = b.entry_checkout('codex',self.request['relative'],self.policy,self.request['admissionSha256'],
                                       binding=self.admission_binding)
        self.target_fd = b.review_open_directory(self.target,self.uid)
        self._retain_target(self.target_fd)
        info = os.fstat(self.target_fd)
        need(binding['target'] == {'device':info.st_dev,'inode':info.st_ino},'Codex worker target changed')
        self.actor = object.__new__(b.WorkProcessHandle);self._retain_resource('actor',self.actor)
        b.WorkProcessHandle.__init__(self.actor,os.getpid());self.birth = self.actor.observe()
        need(self.birth[0] == 0,'Codex keeper is not root')
        self.local_current()
        with b.WorkManagerConnection(self.policy) as manager:
            port = CodexManagerPort(self.api,manager,self)
            try:self.observation = port.snapshot()
            finally:port.close()
        need(self.observation['mainPid'] == os.getpid() and
             self.actor.cgroup() == self.observation['controlGroup']+'/keeper','Codex keeper is not original unit main')
        self.api.k.CodexKeeperCgroup.capture(self)
        self.local_current();self._sealed = True
        return self

    def local_current(self):
        _codex_original_owner(self)
        b = self.api.b
        need(self.owner.invocation is self and not self.owner._cancelled and not self.owner._stopped,
             'original Codex keeper no longer accepts work')
        need(not self._closed and self.actor is not None and self.actor.pid == os.getpid()
             and self.actor.observe() == self.birth and os.getresuid() == (0,0,0)
             and os.getresgid() == (0,0,0) and 'SUDO_UID' not in os.environ
             and len(os.listdir('/proc/self/task')) == 1,'original Codex keeper task changed')
        need(b.native_review_namespace() == self.namespace and sys.argv == self.argv[2:]
             and b.work_execution_boot() == self.request['binding']['bootId'],'original Codex keeper namespace/argv changed')
        need(time.monotonic()*1000000 < self.request['binding']['deadlineMonotonicUSec']
             and not b.UPGRADE.exists() and b.work_execution_read(b.POLICY,limit=65536,mode=0o644) == self.policy_raw,
             'Codex keeper source/policy/window changed')
        self.records.current();b.account('codex',self.uid)
        selected = {}
        target = b.entry_checkout('codex',self.request['relative'],self.policy,self.request['admissionSha256'],binding=selected)
        held = os.fstat(self.target_fd);named = os.stat(target,follow_symlinks=False)
        need(selected == self.admission_binding and target == self.target and stat.S_ISDIR(named.st_mode)
             and named.st_uid == held.st_uid == self.uid and
             (named.st_dev,named.st_ino) == (held.st_dev,held.st_ino) ==
             (self.request['binding']['target']['device'],self.request['binding']['target']['inode']),
             'Codex keeper admission/target changed')
        if self.observation is not None:
            need(self.observation['mainPid'] == self.actor.pid and self.actor.cgroup() == self.observation['controlGroup']+'/keeper',
                 'original Codex keeper association changed')
        if self.scope is not None:self.scope.observe_keeper()
        if self._peer_bound:self.control.current()

    def bind_control(self, control):
        self.local_current()
        need(self._sealed and not self._peer_bound and type(control) is self.api.rpc_module.CodexKeeperServer
             and control.invocation is self and control.peer is not None,'original authenticated Codex control required')
        control.current();self.control = control;self._peer_bound = True
        self.local_current()

    def refresh_manager(self):
        self.local_current()
        with self.api.b.WorkManagerConnection(self.policy) as manager:
            port = CodexManagerPort(self.api,manager,self)
            try:port.snapshot(self.observation)
            finally:port.close()
        self.local_current()

    def binding(self):
        need(self._sealed and self._peer_bound,'original Codex invocation/control not sealed');self.local_current()
        return {'schema':2,'role':'codex','uid':self.uid,'gid':self.uid,
            'runtimeSourceSha256':self.policy['sourceSha256'],'policySha256':sha(self.policy_raw),
            'admissionSha256':self.request['admissionSha256'],'target':self.request['binding']['target'],
            'bootId':self.request['binding']['bootId'],'deadlineMonotonicUSec':self.request['binding']['deadlineMonotonicUSec'],
            'actorRole':'pid1-inert-keeper','keeperPid':self.actor.pid,'keeperBirth':self.birth[1],
            'keeperInvocationId':self.observation['invocationId'],'requestSha256':self.identifier}

    def close(self):
        _codex_original_owner(self)
        if self._closed:
            if self._close_error is not None:raise self._close_error
            return
        self._closed = True;errors = []
        for name in ('scope','actor','records'):
            resource = self._owned_resources.pop(name,None)
            if getattr(self,name) is not resource:
                errors.append(Held('original invocation observer slot changed; foreign resource retained'))
            else:setattr(self,name,None)
            if resource is not None:
                try:resource.close()
                except BaseException as error:errors.append(error)
        fd,self._owned_target_fd = self._owned_target_fd,None
        if self.target_fd != fd:errors.append(Held('original target slot changed; foreign descriptor retained'))
        else:self.target_fd = None
        if fd is not None:
            try:
                if self._owned_target_identity is not None:
                    info = os.fstat(fd)
                    need((info.st_dev,info.st_ino) == self._owned_target_identity,'target FD recycled; foreign allocation retained')
                os.close(fd)
            except BaseException as error:errors.append(error)
        if errors:
            self._close_error = self.api.b.WorkResourceError(errors)
            raise self._close_error


_CODEX_RETIREMENT_KEY = object()


class CodexCombinedRetirement:
    """Original in-memory resource proof. No status/file restore constructor."""
    def __init__(self, key, lifetime):
        need(key is _CODEX_RETIREMENT_KEY and lifetime._proof is None and lifetime._retired
             and lifetime._error is None,'original combined retirement producer required')
        self.lifetime = lifetime;self.production = lifetime.production;self._sealed = False
        self.scope,self.reaper,self.parent,self.reservation = lifetime.scope,lifetime.reaper,lifetime.parent,lifetime.reservation

    def _facts(self):
        lifetime = self.lifetime;lifetime.original()
        if lifetime._eligibility_error is not None:raise lifetime._eligibility_error
        if lifetime._error is not None:raise lifetime._error
        need(lifetime._proof is self and lifetime._retired,'original retirement proof required')
        owner = lifetime.owner
        lifetime.associations(after_observer_close=True)
        lifetime.store.require_eligible()
        self.reservation.require_eligible()
        need(owner._stopped and lifetime.store._closed and self.reservation._retired
             and self.reservation._child_wait_complete and lifetime.store._context_retirement_error is None
             and self.reservation._retirement_error is None and self.reservation._child_retirement_error is None
             and self.reservation._child_association_error is None,'principal evidence disposal uncertain')
        reaper,scope = self.reaper,self.scope
        reaper.require_eligible()
        scope.require_eligible();self.parent.require_eligible()
        need(reaper._closed and reaper._error is None and reaper._drained
             and scope._closed and scope._close_error is None and scope._failure is None
             and scope._kill_ack and lifetime._empty_bookends,'original child/scope retirement uncertain')
        if self.production:
            need(lifetime.invocation._closed and lifetime.invocation._close_error is None
                 and lifetime.control._closed and lifetime.control._error is None
                 and lifetime.parent._closed and lifetime.parent._close_error is None
                 and lifetime.parent._failure is None,'original keeper observers not retired')
    def seal(self):
        lifetime = self.lifetime
        try:
            self._facts()
            need(not self._sealed,'original unsealed retirement required')
            self._sealed = True
        except BaseException as error:
            self._sealed = False;held = lifetime.rejected(error)
            if held is error:raise
            raise held from error

    def current(self):
        lifetime = self.lifetime
        try:
            self._facts();need(self._sealed,'original sealed retirement required')
        except BaseException as error:
            self._sealed = False;held = lifetime.rejected(error)
            if held is error:raise
            raise held from error
        # A public result is observation only. No UID-release consumer exists.
        return self


class CodexPayloadLifetime:
    """Compose original scope, pre-fork reaper and child owner; inert only."""
    @classmethod
    def create(cls, owner):
        api = owner.api;api.k._codex_payload_worker(owner)
        need(owner.payload_lifetime is None and owner.reservation.child is None,'payload lifetime already owned')
        result = object.__new__(cls);owner.payload_lifetime = result
        result._initialise(owner,True);return result

    @classmethod
    def for_tests(cls, owner):
        need(os.getuid() == os.geteuid() != 0,'ordinary-UID lifetime fixture required')
        result = object.__new__(cls);owner.payload_lifetime = result
        result._initialise(owner,False);return result

    def _initialise(self, owner, production):
        import threading
        self._pid,self._thread = os.getpid(),threading.current_thread()
        self.owner,self.api,self.production = owner,owner.api,production
        self.invocation = owner.invocation;self.parent = self.invocation.scope
        self.control = getattr(owner,'control',None)
        self.store,self.reservation = owner.store,owner.reservation
        self.reaper = self.scope = None
        self._started = self._start_attempted = self._stopping = self._retired = False
        self._stop_deadline = None;self._error = None;self._proof = None;self._empty_bookends = False
        self._eligibility_error = None
        self._closed_resources = set()

    def original(self):
        _codex_original_owner(self)
        need(self.owner.payload_lifetime is self,'original payload lifetime association changed')
        if self.production:
            need(os.getresuid() == (0,0,0) and os.getresgid() == (0,0,0)
                 and self.api._codex_workers.get(self.owner.identifier) is self.owner,
                 'original root lifetime controller required')

    def failed(self, error):
        if self._error is None:self._error = self.api.k.CodexPayloadError((error,),self)
        self._proof = None
        return self._error

    def rejected(self, error):
        # Preserve the original guard error (including its owning API type).
        # This eligibility failure cannot be erased by restoring visible slots;
        # it never prevents disposal of the retained original resources.
        if self._eligibility_error is None:self._eligibility_error = error
        self._proof = None
        return self._eligibility_error

    def associations(self, *, after_observer_close=False):
        try:
            if self._eligibility_error is not None:raise self._eligibility_error
            self._associations(after_observer_close=after_observer_close)
        except BaseException as error:
            held = self.rejected(error)
            if held is error:raise
            raise held from error

    def _associations(self, *, after_observer_close=False):
        self.original()
        need(self.owner.invocation is self.invocation,'original keeper invocation association changed')
        need(getattr(self.owner,'control',None) is self.control,'original keeper control association changed')
        if self.production:need(self.invocation.control is self.control,'original invocation control changed')
        need(self.owner.store is self.store and self.owner.reservation is self.reservation and
             self.store._reservation is self.reservation and self.reservation._store is self.store,
             'original principal owner association changed')
        need(self.owner.child_reaper is self.reaper and self.owner.payload_scope is self.scope and
             type(self.reaper) is self.api.k.CodexChildReaper and type(self.scope) is self.api.k.CodexPayloadCgroup
             and self.reaper._reservation is self.reservation and self.scope.parent is self.parent
             and self.scope.owner is self.owner and self.scope.production == self.reaper.production == self.production,
             'original scope/reaper ownership association changed')
        if not after_observer_close:need(self.owner.invocation.scope is self.parent,'original keeper parent changed')
        if self.scope._bound:
            need(self.scope.child is self.reaper._child is self.reservation.child,
                 'combined retirement child owners differ')

    def start(self):
        self.original();need(not self._start_attempted and not self.owner._stopped,'payload start attempt consumed')
        if self._eligibility_error is not None:raise self._eligibility_error
        self._start_attempted = True
        # Every resource producer retains its partial object on the owner
        # BEFORE its kernel operation; the coordinator never reconstructs one.
        try:self.api.codexChildReaper(self.owner)
        finally:self.reaper = self.owner.child_reaper
        try:self.api.codexPayloadCgroup(self.owner)
        finally:self.scope = self.owner.payload_scope
        self.associations();self.scope.prepare()
        child = self.reservation.construct_inert_child(reaper=self.reaper)
        self.reaper.bind_child(child)
        self.scope.bind_child(child,self.reaper)
        self.associations()
        self._started = True

    def _close_resource(self, name, resource):
        if name in self._closed_resources:return
        self._closed_resources.add(name)
        try:resource.close()
        except BaseException as error:self.failed(error)

    def stop(self):
        self.original();need(self.owner._stopped,'new work must stop before combined retirement')
        if self._retired:return True
        if not self._stopping:
            self._stopping = True
            # Cleanup retains original custody after admission expiry. This
            # one stop budget never renews new-work authority or on retries.
            self._stop_deadline = time.monotonic()+29
        reaper,scope = self.reaper,self.scope
        if reaper is not None and scope is not None:
            try:self.associations()
            except BaseException as error:self.failed(error)
        if scope is not None and not scope._kill_attempted:
            try:scope.kill()
            except BaseException as error:self.failed(error)
        try:self.reservation.close_child()
        except BaseException as error:
            child = self.reservation._owned_child
            if child is not None and not getattr(child,'cleanup_done',False):return False
            self.failed(error)
        if reaper is None:
            self.failed(Held('original pre-fork reaper was not acquired'));return False
        try:drained = reaper.drain()
        except BaseException as error:self.failed(error);return False
        if not drained:return False
        if scope is None:
            self.failed(Held('original payload scope was not acquired'));return False
        if not scope._capture_complete and not self.reservation._child_attempted:
            # No principal fork was attempted. Retire only known original FD
            # allocations and the drained reaper. The incomplete scope and
            # principal reservation remain unresolved; no namespace adoption,
            # principal unlock or combined proof follows this partial path.
            self.failed(Held('original payload capture incomplete before fork'))
            self._close_resource('payload',scope)
            self._close_resource('reaper',reaper)
            self._retired = True
            return True
        try:
            # Both observations are bound to the same retained scope while
            # revalidating the actual original parent's ECHILD between them.
            before = scope.empty()
            need(before,'payload remains populated after original parent ECHILD')
            need(reaper.drain(),'original parent retirement contradicted')
            need(scope.empty(),'original payload repopulated after ECHILD')
            self._empty_bookends = True
        except BaseException as error:self.failed(error);return False
        # A changed public slot invalidates authority, but cannot replace or
        # prevent disposal of the original resources retained before creation.
        try:self.associations()
        except BaseException as error:self.failed(error)
        if scope._failure is not None:self.failed(scope._failure)
        if self.parent._failure is not None:self.failed(self.parent._failure)
        try:reaper.require_eligible()
        except BaseException as error:self.failed(error)
        if not scope._kill_ack:self.failed(Held('payload termination acknowledgement uncertain'))
        self._close_resource('payload',scope)
        self._close_resource('reaper',reaper)
        if self.store._reservation is self.reservation:
            self._close_resource('principal',self.store)
        else:self.failed(Held('original store reservation changed; retain principal evidence'))
        self._retired = True
        if self._error is None and self._eligibility_error is None:
            self._proof = CodexCombinedRetirement(_CODEX_RETIREMENT_KEY,self)
        return True

    def seal(self):
        if self._error is not None:raise self._error
        try:
            self.original()
            if self._eligibility_error is not None:raise self._eligibility_error
            need(self._retired and self._proof is not None,'combined retirement incomplete')
            self._proof.seal();return self._proof.current()
        except BaseException as error:
            held = self.rejected(error)
            if held is error:raise
            raise held from error


class CodexKeeperWorker:
    """Surviving PID1 keeper of one original inert child, no provider exec.

    The manager owns this process independently of the submitting transport.
    It never reconstructs another keeper/child or releases a principal from
    process absence, status JSON or service-group termination.
    """
    def __init__(self, api, identifier, nonce):
        import threading
        self._pid,self._thread = os.getpid(),threading.current_thread()
        self.api,self.identifier,self.nonce = api,identifier,nonce
        self.invocation = self.control = self.store = self.reservation = None
        self.child_reaper = self.payload_scope = None
        self.payload_lifetime = None
        self._attempted = self._stopped = self._cancelled = False
        self._signals = {};self._result = None

    def request_cancel(self):
        _codex_original_owner(self);self._cancelled = True

    def run(self):
        _codex_original_owner(self);need(not self._attempted,'original Codex keeper run consumed')
        self._attempted = True
        need(os.getresuid() == (0,0,0) and os.getresgid() == (0,0,0) and 'SUDO_UID' not in os.environ,
             'actual PID1 Codex root worker required')
        for number in (signal.SIGTERM,signal.SIGINT):
            self._signals[number] = signal.getsignal(number)
            signal.signal(number,lambda signum,frame:self.request_cancel())
        reason = 'failure';failure = None
        try:
            self.invocation = object.__new__(CodexKeeperInvocation)
            CodexKeeperInvocation.__init__(self.invocation,self.api,self.identifier,self.nonce,self)
            self.invocation.capture()
            need(not self._cancelled,'Codex keeper cancelled before attach')
            self.control = object.__new__(self.api.rpc_module.CodexKeeperServer)
            self.api.rpc_module.CodexKeeperServer.__init__(self.control,self.invocation)
            self.control.accept()
            self.invocation.bind_control(self.control)
            self.invocation.refresh_manager()
            need(not self._cancelled,'Codex keeper cancelled before reservation')
            self.store = self.api.c.CodexPrincipalStore.for_keeper(self.invocation)
            self.reservation = self.store.reserve()
            self.invocation.local_current();self.control.current()
            need(not self._cancelled,'Codex keeper cancelled before inert child')
            self.api.codexPayloadLifetime(self)
            self.payload_lifetime.start()
            self.control.reply('inert-owned')
            while True:
                if self._cancelled:reason = 'cancel';break
                # Reserve stop time; expiry never extends new work authority.
                if time.monotonic()*1000000 >= self.invocation.request['binding']['deadlineMonotonicUSec']-30_000_000:
                    reason = 'deadline';break
                self.invocation.local_current()
                operation = self.control.receive(.05)
                if operation == 'cancel':
                    reason = 'cancel';self.control.reply('stopping');break
                if operation == 'ping':self.control.reply('inert-owned')
        except self.api.rpc_module.CodexControlDisconnected:
            reason = 'disconnect'
        except BaseException as error:failure = error
        finally:
            try:self._stop(reason,failure)
            finally:
                for number,handler in self._signals.items():signal.signal(number,handler)
        return self._result

    def _stop(self, reason, failure):
        _codex_original_owner(self);need(not self._stopped,'original Codex stop already consumed')
        self._stopped = True;errors = [] if failure is None else [failure]
        cleanup_errors = []
        lifetime = self.payload_lifetime
        invocation = self.invocation if lifetime is None else lifetime.invocation
        control = self.control if lifetime is None else lifetime.control
        store = self.store if lifetime is None else lifetime.store
        reservation = (None if store is None else store._reservation) if lifetime is None else lifetime.reservation
        child = None if reservation is None else reservation._owned_child
        if lifetime is not None:
            if (self.invocation is not invocation or self.control is not control or self.store is not store
                    or self.reservation is not lifetime.reservation):
                error = Held('original keeper cleanup owner slot changed')
                cleanup_errors.append(error);lifetime.failed(error)
            while True:
                try:
                    if lifetime.stop():break
                except BaseException as error:
                    cleanup_errors.append(error);lifetime.failed(error);break
                if lifetime._error is not None:break
                if time.monotonic() >= lifetime._stop_deadline:
                    error = Held('original combined retirement remains incomplete at stop deadline')
                    cleanup_errors.append(error);lifetime.failed(error);break
                time.sleep(.01)
            if lifetime._error is not None:cleanup_errors.append(lifetime._error)
        elif self.store is not None:
            until = time.monotonic()+29
            while True:
                try:self.store.close();break
                except BaseException as error:
                    cleanup_errors.append(error)
                    # Only the existing original child may continue bounded
                    # wait cleanup. Sticky observer/context retirement is never
                    # retried or hidden by another public wrapper.
                    if (child is None or getattr(child,'reaped',False) or getattr(child,'cleanup_done',False)
                            or time.monotonic() >= until):break
                    time.sleep(.01)
        result = {'schema':1,'kind':'codex-inert-keeper-result/v1','requestSha256':self.identifier,
            'reason':reason,'status':'retained-unknown' if errors else 'inert-stopped',
            'inertChildReaped':child is not None and getattr(child,'reaped',False) is True,
            'providerLaunched':False,'principalReleased':False,'payloadScopeRetired':False,
            'combinedRetirementVerified':False,'terminalAuthority':False,
            'nativeAcceptance':False,'fullSessionSupervisionAccepted':False}
        # Retire the original transport and observers even after source/expiry
        # drift. This does not clear any intent, socket or UID reservation.
        if control is not None and hasattr(control,'_pid'):
            try:control.close()
            except BaseException as error:cleanup_errors.append(error)
        records = None if invocation is None else getattr(invocation,'_owned_resources',{}).get('records')
        if invocation is not None and invocation._sealed and records is not None:
            # Immutable observation precedes final observer/record disposal.
            # It explicitly withholds terminal/release/retirement authority;
            # a later close failure must never leave a falsely clean receipt.
            observation = {**result,'status':'unresolved-observation',
                'observerRetirement':'not-established','terminalAuthority':False}
            try:records.write('result',observation)
            except BaseException as error:cleanup_errors.append(error)
        if invocation is not None:
            try:invocation.close()
            except BaseException as error:cleanup_errors.append(error)
        if lifetime is not None and not cleanup_errors:
            try:
                lifetime.seal()
                result['combinedRetirementVerified'] = result['payloadScopeRetired'] = True
            except BaseException as error:cleanup_errors.append(error);lifetime.failed(error)
        if errors or cleanup_errors:result['status'] = 'retained-unknown'
        self._result = result

class Worker:
    """Retain this object BEFORE run, including all partial constructor handles."""
    def __init__(self,api,identifier,nonce):
        self.api=api;self.identifier=identifier;self.nonce=nonce
        self.binding=self.record=self.intent_raw=self.journal=self.owner=None
        self.child=self.child_class=self.capsule=self.store=None
        self.artifact_fds=[];self.source_fds=[];self._attempted=False;self._cancelled=False
        self._operations=set();self._signals={};self._materialization=None
        self._profile_raw=None;self._selection=None;self._retired=False;self._manager_deadline=None

    def request_cancel(self):
        self._cancelled=True
        if self.owner is not None:self.owner.request_cancel()

    def _window(self):
        binding=self.binding;record=self.record
        need(binding is not None and record is not None,'original-worker-context-required')
        now,mono=time.time(),time.monotonic()
        need(type(self._manager_deadline) in (int,float),'original-manager-deadline-required')
        end=min(binding.budget.deadline_monotonic,self._manager_deadline)
        need(record['request']['issuedAt']<=now<record['request']['deadline'] and
             binding.budget.claimed_monotonic<=mono<end,
             'original-worker-window-exhausted')
        return mono

    def _same(self):
        need(self.api.custody.read_intent(self.identifier)==(self.record,self.intent_raw),
             'original-worker-intent-changed')
        need(self.api.custody.verify(self.binding) is None,'original-worker-binding-changed')
        need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0) and 'SUDO_UID' not in os.environ,
             'original-host-root-worker-required')
        execution=self.binding.execution
        need(os.getpid()==execution.worker.pid and self.api.b.work_execution_boot()==execution.worker.boot_id,
             'original-root-worker-or-boot-differs')
        engine=self.api.b.INSTALL/'agent-runtime'/execution.runtime_source_sha256/'shell/lib/agent-runtime.py'
        need(sys.argv==[str(engine),'work-execution-worker',self.identifier,self.nonce]
             and execution.submission_nonce==self.nonce,'exact-original-worker-argv-required')

    def _phase(self):
        phase=self.journal.read();phase.validate(self.binding);return phase

    def _live(self,phase=None,*,verify_child=True):
        mono=self._window();self._same()
        need(mono<min(self.binding.budget.deadline_monotonic,self._manager_deadline)-self.binding.budget.startup_reserve_seconds
             -self.binding.budget.stop_reserve_seconds,'original-runtime-reserves-exhausted')
        need(not self._cancelled,'original-worker-cancelled')
        phase=self._phase() if phase is None else phase
        need(self._phase()==phase,'worker-phase-drift')
        need(self.api.authority.live(self.binding,phase,verify_child=verify_child) is None,
             'actual-live-authority-required')
        self._window();self._same();need(self._phase()==phase,'worker-live-phase-drift')
        return phase

    def _terminal(self,phase=None):
        # Cleanup/completion must survive a late cancellation, never expiry.
        self._window();self._same();phase=self._phase() if phase is None else phase
        need(phase.name in TERMINAL and self._phase()==phase,'durable-terminal-phase-required')
        observed=self.api.o.verify_existing_terminal(self.binding,self.journal,model=self.api.m,
                                                     allowed_repositories=repositories(self.api.b))
        need(observed['phaseSha256']==phase.sha256 and observed['terminalDurable'] is True
             and observed['outcomeSha256']==phase.outcome_sha256,'durable-original-outcome-required')
        self._window();self._same();need(self._phase()==phase,'terminal-bookend-drift')
        return observed

    def _progress(self,phase):
        if phase.name in TERMINAL:self._terminal(phase)
        else:self._live(phase,verify_child=phase.name!='running')

    def _local_progress(self,phase):
        # Socket progress must not recursively enter manager/daemon IPC.
        if phase.name in TERMINAL:
            self._terminal(phase);return
        self._window();self._same();need(self._phase()==phase,'rpc-local-phase-drift')
        need(not self._cancelled and not self.api.authority.cancelled(self.binding),'rpc-local-cancelled')
        stored=self.api.b.work_execution_json(self.api.b.POLICY,limit=65536,mode=0o644)
        need(type(stored) is dict and type(stored.get('policy')) is dict and
             stored['policy'].get('sourceSha256')==self.binding.execution.runtime_source_sha256,
             'rpc-public-source-pointer-changed')
        self._window();self._same();need(self._phase()==phase,'rpc-local-bookend-drift')

    def _task_context(self,phase):
        self._live(phase,verify_child=phase.name!='running')
        value=self.api.rpc.call(self.identifier,'task-context',self.record['taskContextAuthorizationSha256'],
            lambda:self._local_progress(phase),binding=self.binding)
        need(type(value) is dict and set(value)=={'taskBindingSha256','binding'}
             and value['taskBindingSha256']==self.record['taskBindingSha256']
             and value['binding']==self.record['taskBinding'],'exact-current-signed-task-context-required')
        self._live(phase,verify_child=phase.name!='running')

    def _directory(self,path):
        info=path.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0
             and stat.S_IMODE(info.st_mode)==0o700,'private-root-operation-directory-required')

    def _publish(self,path,raw,phase):
        need(type(raw) is bytes and 0<len(raw)<=65536 and path.is_relative_to(ROOT/'operations'),
             'closed-root-operation-publication-required')
        self._progress(phase)
        with self.api.b.work_execution_lock(self.identifier,kind='registered',deadline=min(self.binding.budget.deadline_monotonic,self._manager_deadline)):
            self._window();self._same();need(self._phase()==phase,'local-publication-phase-drift')
            if phase.name not in TERMINAL:
                need(not self._cancelled and not self.api.authority.cancelled(self.binding),'publication-cancelled')
            # Only local immutable custody/phase checks under the EID lock.
            # Manager/daemon IPC remains outside the publication lock.
            for directory in (ROOT,ROOT/'operations',path.parent):
                if directory!=ROOT:self.api.b.ensure_dir(directory,mode=0o700)
                self._directory(directory);self.api.b.sync_directory(directory.parent);self.api.b.sync_directory(directory)
            need(not os.path.lexists(path),'original-operation-publication-already-exists')
            self.api.b.publish(path,raw,0o600)
            need(self.api.b.work_execution_read(path,limit=65536,mode=0o600)==raw,'operation-publication-readback-unconfirmed')
            self._window();self._same();need(self._phase()==phase,'local-publication-bookend-drift')
        self._progress(phase)

    def _operation(self,action):
        need(action in {'prepare','bind','release'} and action not in self._operations,'original-unused-lease-operation-required')
        self._operations.add(action);phase=self._phase()
        value=self.api.authority.operation_record(self.binding,phase,action);raw=encoded(value);authorization=sha(raw)
        self._publish(ROOT/'operations'/(authorization+'.json'),raw,phase)
        result=self.api.rpc.call(self.identifier,action,authorization,lambda:self._local_progress(phase),binding=self.binding)
        wanted={'executionId':self.identifier,'generation':self.binding.execution.generation,
                'phase':{'prepare':'preparing','bind':'bound','release':'released'}[action],'launchAuthority':False}
        need(type(result) is dict and set(result)==set(wanted) and result==wanted and result['launchAuthority'] is False,
             'exact-false-authority-lease-ack-required')
        self._progress(phase);return result

    def _complete(self,outcome_sha256):
        need('complete' not in self._operations and hex64(outcome_sha256),'original-unused-completion-right-required')
        self._operations.add('complete');phase=self._phase()
        need(phase.name=='completion-pending' and phase.outcome_sha256==outcome_sha256,
             'exact-durable-completion-pending-required')
        self._terminal(phase)
        token=secrets.token_hex(32)
        value={'schema':1,'kind':'registered-artifact-task-completion-authorization/v1',
            'executionId':self.identifier,'bindingSha256':self.binding.sha256,
            'taskBindingSha256':self.record['taskBindingSha256'],'outcomeSha256':outcome_sha256,
            'authorizationSha256':token}
        self._publish(ROOT/'operations'/self.identifier/(token+'.json'),encoded(value),phase)
        result=self.api.rpc.call(self.identifier,'task-complete',token,lambda:self._local_progress(phase),
                                 binding=self.binding,outcome_sha256=outcome_sha256)
        # The fixed RPC transport checks the complete durable SQL tuple/hash;
        # keep the owning completion projection exact as well.
        need(result['executionId']==self.identifier and result['executionBindingSha256']==self.binding.sha256
             and result['taskBindingSha256']==self.record['taskBindingSha256'] and result['outcomeSha256']==outcome_sha256
             and result['taskId']==self.binding.task.task_id and result['claimantAgentId']==self.binding.task.claimant_agent_id
             and result['status'] in {'completed','failed'} and hex64(result['recordSha256']),
             'exact-durable-task-completion-required')
        self._terminal(phase)
        return self.api.o.CompletionAck(self.binding.sha256,outcome_sha256,self.binding.task.task_id,
            self.binding.task.claimant_agent_id,result['status'],result['recordSha256'],True)

    def _launch(self):
        b=self.binding
        return {'schema':1,'kind':'registered-readonly-node-launch','executionId':self.identifier,
            'bindingSha256':b.sha256,'launchSpecSha256':b.launch.sha256,'profileSha256':b.confinement_profile_sha256,
            'nodeSha256':b.launch.node_tool_sha256,'entrypoint':b.launch.entrypoint,'argv':list(b.launch.argv),'cwd':'.'}

    def _materialization_sha(self,artifact_fd,source_fd,files,launch):
        return sha(self.api.c.canonical({'executionId':self.identifier,'bindingSha256':self.binding.sha256,
            'profileSha256':self.binding.confinement_profile_sha256,
            'artifactDirectoryIdentity':list(self.api.c.stamp(os.fstat(artifact_fd))),
            'runtimeSourceDirectoryIdentity':list(self.api.c.stamp(os.fstat(source_fd))),
            'artifactFiles':files,'launch':launch,'bootId':self.binding.execution.worker.boot_id,
            'deadlineMonotonicUSec':int(self.binding.budget.deadline_monotonic*1000000)}))

    def _factory(self,grant):
        need(grant.binding is self.binding and self.capsule is None and self.child is None,
             'one-original-child-grant-required')
        phase=self._live();need(phase.name=='child-create-pending','original-child-create-phase-required')
        self._task_context(phase)
        policy=self.api.b.work_execution_policy()
        profile,raw=self.api.source_data('registered-artifact-profile.json',policy)
        spec,_=self.api.source_data('registered-artifact-canary.json',policy)
        need(profile==self.record['profile'] and sha(raw)==self.binding.confinement_profile_sha256,
             'actual-root-provider-template-differs')
        selection=self.api.selection(self.record['request'],spec)
        artifact=self.api._artifact(self.record['request'],self.record['admission'],policy,selection,
                                    self.binding.budget.deadline_monotonic)
        need(str(artifact)==self.record['artifactRoot'],'actual-root-artifact-directory-differs')
        source=self.api.b.INSTALL/'agent-runtime'/self.binding.execution.runtime_source_sha256
        self.artifact_fds=self.api.k.root_directory(str(artifact))
        self.source_fds=self.api.k.root_directory(str(source))
        files=selection['files'];launch=self._launch()
        self._materialization=self._materialization_sha(self.artifact_fds[-1],self.source_fds[-1],files,launch)
        worker=self
        class ProducerAuthority(self.api.c.RootAuthority):
            def current(port,execution_id,binding_sha256,profile_sha256,deadline_monotonic,materialization_sha256):
                need((execution_id,binding_sha256,profile_sha256,deadline_monotonic,materialization_sha256)==
                     (worker.identifier,worker.binding.sha256,worker.binding.confinement_profile_sha256,
                      worker.binding.budget.deadline_monotonic,worker._materialization),'exact-root-materialization-context-required')
                need(worker._materialization_sha(worker.artifact_fds[-1],worker.source_fds[-1],files,launch)==materialization_sha256,
                     'held-materialization-input-drift')
                worker._live(phase,verify_child=False)
            def verify_released(port,reservation_raw,reservation_sha256):
                need(type(reservation_raw) is bytes and sha(reservation_raw)==reservation_sha256,'exact-prior-private-uid-record-required')
                old=json.loads(reservation_raw);need(old.get('kind')=='registered-artifact-private-uid-reservation'
                     and old.get('uid')==65000 and old.get('gid')==65000 and hex64(old.get('executionId')),
                     'prior-private-uid-reservation-binding-required')
                prior=worker.api.custody.resolve(old['executionId'])
                need(old['bindingSha256']==prior.sha256 and old['profileSha256']==prior.confinement_profile_sha256
                     and old['bootId']==prior.execution.worker.boot_id,'prior-private-uid-original-binding-differs')
                reader=worker.api.j.HistoricalReader(worker.api.b,worker.api.o,worker.api.m,prior,worker.api.custody,
                                                    allowed_repositories=repositories(worker.api.b))
                result=worker.api.o.verify_existing_terminal(prior,reader,model=worker.api.m,allowed_repositories=repositories(worker.api.b))
                need(result['phase']=='released' and result['terminalDurable'] is True and result['taskCompletionRecorded'] is True
                     and result['leaseReleaseRecorded'] is True,'prior-private-uid-original-release-proof-required')
        self.store=self.api.c.RootCapsuleStore(ProducerAuthority())
        self.capsule=self.store.materialize(execution_id=self.identifier,binding_sha256=self.binding.sha256,
            profile_raw=raw,artifact_fd=self.artifact_fds[-1],runtime_source_fd=self.source_fds[-1],artifact_files=files,
            launch=launch,deadline_monotonic=self.binding.budget.deadline_monotonic,boot_id=self.binding.execution.worker.boot_id)
        need(self.capsule.production is True,'actual-root-produced-capsule-required')
        class KernelAuthority(self.api.k.RootAuthority):
            def current(port,binding,capsule_manifest_sha256,reservation_sha256):
                need(binding is worker.binding and (capsule_manifest_sha256,reservation_sha256)==
                     (worker.capsule.manifest_sha256,worker.capsule.reservation_sha256),'exact-root-kernel-capsule-binding-required')
                worker._live(verify_child=False)
        self.child_class=self.api.k.make_child_class(self.api.o)
        try:
            returned=self.child_class(grant,broker=self.api.b,capsule_api=self.api.c,capsule=self.capsule,
                                      authority=KernelAuthority())
            need(grant.child is returned,'original-kernel-child-registration-required')
            return returned
        finally:self.child=grant.child

    def _ports(self):
        worker=self;o=self.api.o
        class Authority:
            def cancelled(port,binding):
                need(binding is worker.binding,'exact-owner-binding-required')
                return worker._cancelled or worker.api.authority.cancelled(binding)
            def current(port,binding,phase,child):
                need(binding is worker.binding and worker._phase()==phase,'exact-original-owner-fence-required')
                if child is not None:
                    need(child is worker.child and worker.child_class is not None and type(child) is worker.child_class
                         and child._grant.binding is binding and child._grant.child is child,'original-kernel-child-object-required')
                worker._task_context(phase)
                return o.CurrentAck(binding.sha256,phase.sha256,phase.child_sha256,True,True,True,True,True)
        class Bridges:
            def prepare(port,binding):
                need(binding is worker.binding,'exact-prepare-binding-required');worker._operation('prepare')
                return o.PrepareAck(binding.sha256,True)
            def bind(port,binding,child_sha):
                need(binding is worker.binding and child_sha==worker._phase().child_sha256,'exact-bind-child-required')
                worker._operation('bind');return o.BindAck(binding.sha256,child_sha,True)
            def complete(port,binding,outcome_sha):
                need(binding is worker.binding,'exact-completion-binding-required');return worker._complete(outcome_sha)
            def release(port,binding,outcome_sha,completion_sha):
                phase=worker._phase();need(binding is worker.binding and phase.outcome_sha256==outcome_sha
                    and phase.completion_sha256==completion_sha,'exact-release-terminal-binding-required')
                worker._operation('release');return o.ReleaseAck(binding.sha256,outcome_sha,completion_sha,True)
        return Authority(),Bridges()

    def _retire(self):
        phase=self._phase();need(phase.name in {'released','finished-no-protection'},'no-retirement-before-durable-task-and-release')
        observed=self.api.o.verify_existing_terminal(self.binding,self.journal,model=self.api.m,allowed_repositories=repositories(self.api.b))
        need(observed['terminalDurable'] and observed['taskCompletionRecorded'] and
             (observed['leaseReleaseRecorded'] or phase.name=='finished-no-protection'),'durable-resource-retirement-proof-required')
        if self.child is not None:self.child.close_observers()
        if self.capsule is not None:self.capsule.close_descriptors()
        for slots in (self.artifact_fds,self.source_fds):
            while slots:os.close(slots.pop())
        self._retired=True

    def run(self):
        need(not self._attempted,'original-worker-run-already-attempted');self._attempted=True
        need(hex64(self.identifier) and hex64(self.nonce),'exact-worker-id-and-submission-nonce-required')
        need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0) and 'SUDO_UID' not in os.environ,
             'actual-root-worker-principal-required')
        record,raw=self.api.custody.read_intent(self.identifier)
        source=record['request']['runtimeSourceSha256'];engine=self.api.b.INSTALL/'agent-runtime'/source/'shell/lib/agent-runtime.py'
        need(sys.argv==[str(engine),'work-execution-worker',self.identifier,self.nonce],'fixed-original-worker-command-required')
        self.api.b.work_execution_invocation_claim(self.identifier,self.nonce)
        self.binding=self.api.custody.resolve(self.identifier);self.record,self.intent_raw=self.api.custody.read_intent(self.identifier)
        need(self.record==record and self.intent_raw==raw,'worker-intent-drift-during-invocation-claim')
        claim_raw=self.api.b.work_execution_read(ROOT/'manager'/(self.identifier+'.json'),limit=65536,mode=0o600)
        claim=self.api.b.work_manager_claim_shape(json.loads(claim_raw))
        need(sha(claim_raw)==self.binding.execution.reservation_sha256 and encoded(claim)==claim_raw
             and claim['executionId']==self.identifier and claim['submissionNonce']==self.nonce
             and type(claim['deadlineMonotonicUSec']) is int,'exact-original-manager-claim-required')
        self._manager_deadline=claim['deadlineMonotonicUSec']/1000000
        need(0<self._manager_deadline<=self.binding.budget.deadline_monotonic,'original-manager-window-cannot-renew')
        self.api.k.root_actor(self.binding,self.api.b);self._same();self._window()
        self.journal=self.api.j.RootJournal(self.api.b,self.api.o,self.api.m,self.binding,self.api.custody,
                                          allowed_repositories=repositories(self.api.b))
        self.journal.initialize()
        authority,bridges=self._ports()
        self.owner=self.api.o.ArtifactOwner(self.binding,self.journal,bridges,self._factory,authority,time.monotonic,
                                           model=self.api.m,allowed_repositories=repositories(self.api.b))
        return self._drive()

    def _drive(self):
        need(self.owner is not None and self.owner.binding is self.binding and self.owner.journal is self.journal,
             'retained-original-owner-required')
        for signum in (signal.SIGTERM,signal.SIGINT):
            self._signals[signum]=signal.getsignal(signum)
            signal.signal(signum,lambda _number,_frame:self.request_cancel())
        failure=None;cleanup_failure=None
        try:
            if self._cancelled:self.owner.request_cancel()
            self.owner.start()
            while self._phase().name=='running':
                self.owner.poll()
                if self._phase().name=='running':time.sleep(min(.025,max(0,self.binding.budget.deadline_monotonic-time.monotonic())))
        except BaseException as error:
            # ArtifactOwner consumes its own original cleanup right. Never run
            # another factory, replay a bridge or adopt a persisted PID here.
            failure=type(error).__name__
            if self.owner._claimed and not self.owner._stop_attempted and self.owner._terminal is None:
                try:self.owner.stop('failure')
                except BaseException as cleanup:cleanup_failure=type(cleanup).__name__
        finally:
            for signum,handler in self._signals.items():signal.signal(signum,handler)
            self._signals.clear()
        phase=self._phase()
        if phase.name in {'released','finished-no-protection'}:self._retire()
        result=self.owner.summary()
        result.update(kind='original-root-artifact-worker-result',workerErrorClass=failure,
            kernelAdapterImplemented=True,cleanupErrorClass=cleanup_failure,originalObserversRetired=self._retired,automaticRetry=False,
            registeredRuntimeAcceptanceEstablished=False)
        return result

def run(api,identifier,nonce):
    # The owning native API must retain this Worker before invoking .run;
    # this convenience function cannot supply that original lifetime guarantee.
    raise Held('native-api-must-retain-original-Worker-before-run')
