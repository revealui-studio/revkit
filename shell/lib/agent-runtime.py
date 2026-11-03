"""Maintained Linux principal boundary for the three RevKit launchers.

Only bootstrap provisions principals/source; the accepted updater changes
vendor bindings. No credential input, token delivery, private GitHub API,
operator checkout copying, or caller-selected privileged command.
"""
import ctypes
import shlex
import ast
import errno
import contextlib
import fcntl
import hashlib
import grp
import json
import shutil
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
import tarfile
import urllib.request
import urllib.parse
import platform
import re
import secrets
import io
import base64
import socket
import struct
import time
import select
import selectors
import signal
from types import SimpleNamespace, ModuleType

POLICY = Path('/etc/revealfleet/agents/runtime.json')
UPGRADE = POLICY.with_name('upgrade.json')
INSTALL = Path('/usr/local/lib/revkit')
STATE = Path('/var/lib/revealfleet/agents')
ROLES = {'claude': 'rfc.sh', 'codex': 'rfx.sh', 'grok': 'rfg.sh'}
HELPERS = ('revealui-mcp-mint.sh', 'revealui-mcp-smoke.sh')
TOOLS = {name: Path('/usr/local/bin') / name for name in ('revvault', 'node')}
MANAGER_TOOLS = {'busctl': Path('/usr/bin/busctl')}
NATIVE_COMPONENTS = INSTALL / 'agent-runtime-components'
NATIVE_REVIEW_TOOLS = {'busctl': Path('/usr/bin/busctl'),
    'libsystemd': Path('/usr/lib/x86_64-linux-gnu/libsystemd.so.0.38.0'),
    'libvirt': Path('/usr/lib/x86_64-linux-gnu/libvirt.so.0.10000.0'),
    'qemu': Path('/usr/bin/qemu-system-x86_64'),
    'libvirtd': Path('/usr/sbin/libvirtd')}
NATIVE_REVIEW_TOOL_SHA = {
    'libsystemd': 'b10be60fc80ea6910df1b253658e638bd29f3d1aeeb3798006fc66972366cb94',
    'busctl': '55de316380235403dee2a22a24d1cd6106b461d967b857c9d25ffb80f41f2dc2',
    'libvirt': '9ab70537c13725ba3b37f1498ba609ba23786af22d7560f0ee8bac5190ca9249',
    'qemu': '8a35ccba41582fc6c38b9df85fc9e35fa1d42f414d2d7d8090ee9b2f5e7c0854',
    'libvirtd': '5662dc72f7c5a398bba989c7e87cc2dfe3114d1a4c503f8a6de668342f79d20d'}
# Fixed public ELF metadata for the existing native libvirt binding.
# DATA custody only: never a loader, resolver or child read grant.
# Fixed literal metadata DATA; literal_eval accepts no executable expressions.
# Exact tuple types and canonical profile digest are preserved.
NATIVE_REVIEW_PUBLIC_ELF = ast.literal_eval(r'''{'libvirt': ({'path': '/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2',
              'sha256': 'c20a2dc8917c755f02b94049356320fe1f62ac7d9f8994731f807d9df39302da',
              'size': 236616,
              'mode': 493,
              'soname': 'ld-linux-x86-64.so.2',
              'needed': ()},
             {'path': '/usr/lib/x86_64-linux-gnu/libacl.so.1.1.2302',
              'sha256': '1f5247285409ec89990e9fe384d78dfb2ae6ec8e210a2657073babc8d6b7e54f',
              'size': 38984,
              'mode': 420,
              'soname': 'libacl.so.1',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libapparmor.so.1.17.2',
              'sha256': '4e13ac4a55559e2f9265ed9462213c95247c46590dd47c505fa93b3f3f78ce10',
              'size': 84864,
              'mode': 420,
              'soname': 'libapparmor.so.1',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libaudit.so.1.0.0',
              'sha256': '8a4ca5eda7607f2e65da7cb32a780cc0dcfbf202037482ef4261a3c1ec339083',
              'size': 133200,
              'mode': 420,
              'soname': 'libaudit.so.1',
              'needed': ('libcap-ng.so.0', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libblkid.so.1.1.0',
              'sha256': '9c3860ffab5422410ff9e073d3e82267f00bc68ff1248cbb191640ee2ff045bc',
              'size': 236592,
              'mode': 420,
              'soname': 'libblkid.so.1',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libbrotlicommon.so.1.1.0',
              'sha256': 'a91ead095d2c80520c55a89057bbe10b031a075340442e63f44b310f93883a1b',
              'size': 141640,
              'mode': 420,
              'soname': 'libbrotlicommon.so.1',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libbrotlidec.so.1.1.0',
              'sha256': '64d8a5019d4c294b89fde1193343ea324bbd8603652554e5545f0a01595fa2c5',
              'size': 51512,
              'mode': 420,
              'soname': 'libbrotlidec.so.1',
              'needed': ('libbrotlicommon.so.1', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libc.so.6',
              'sha256': '3a15d66867d83762c7f2f1e37359cb8f6c5743edb369c65285cb0b1c4f7498bf',
              'size': 2129424,
              'mode': 493,
              'soname': 'libc.so.6',
              'needed': ('ld-linux-x86-64.so.2',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libcap-ng.so.0.0.0',
              'sha256': '25349c22956c7af94f46e728d7e4c1eba57d0e4a0517f72781fb495d541eeef3',
              'size': 26848,
              'mode': 420,
              'soname': 'libcap-ng.so.0',
              'needed': ('libc.so.6', 'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libcom_err.so.2.1',
              'sha256': '022943b3b11c860b049bce41342f1c2594941b7b401d95dfdf235521099fee08',
              'size': 18504,
              'mode': 420,
              'soname': 'libcom_err.so.2',
              'needed': ('libc.so.6', 'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libcrypto.so.3',
              'sha256': '6866ed711dab8927e1bf82bf1cd30e828bdfc34f3cc1e83b1c9eb01ce6c37d9a',
              'size': 5309400,
              'mode': 420,
              'soname': 'libcrypto.so.3',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libcurl-gnutls.so.4.8.0',
              'sha256': '83f783be410435ef15c7f0d30de9f0d11f2fc64b9ca0567fb956ab29842214c8',
              'size': 765856,
              'mode': 420,
              'soname': 'libcurl-gnutls.so.4',
              'needed': ('libnghttp2.so.14',
                         'libidn2.so.0',
                         'librtmp.so.1',
                         'libssh.so.4',
                         'libpsl.so.5',
                         'libnettle.so.8',
                         'libgnutls.so.30',
                         'libgssapi_krb5.so.2',
                         'libldap.so.2',
                         'liblber.so.2',
                         'libzstd.so.1',
                         'libbrotlidec.so.1',
                         'libz.so.1',
                         'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libffi.so.8.1.4',
              'sha256': '00f593fe192f2851b8ce23b25cec2488d769beb5a8f63e8c9e563071e1075153',
              'size': 47672,
              'mode': 420,
              'soname': 'libffi.so.8',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libgcc_s.so.1',
              'sha256': 'd93224d2b0dab4247598be683adca02f5cf00586f99c187579cd7e92058fb7cb',
              'size': 183024,
              'mode': 420,
              'soname': 'libgcc_s.so.1',
              'needed': ('libc.so.6', 'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libgio-2.0.so.0.8000.0',
              'sha256': 'd72a56593ae024d868cb7b494f7e48c76e90e4ced9498ab4da2eb3bece85bda3',
              'size': 1887632,
              'mode': 420,
              'soname': 'libgio-2.0.so.0',
              'needed': ('libglib-2.0.so.0',
                         'libgobject-2.0.so.0',
                         'libgmodule-2.0.so.0',
                         'libz.so.1',
                         'libmount.so.1',
                         'libselinux.so.1',
                         'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libglib-2.0.so.0.8000.0',
              'sha256': '96ef9163aee942bdc09e6f4a1acd2fd6b178c03af824c569741440d63ac9f4f4',
              'size': 1343056,
              'mode': 420,
              'soname': 'libglib-2.0.so.0',
              'needed': ('libm.so.6', 'libpcre2-8.so.0', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libgmodule-2.0.so.0.8000.0',
              'sha256': '556b3e8f3c18dbb0255971b1792a076dbd07338482927fe7f9f6c597b1801833',
              'size': 22736,
              'mode': 420,
              'soname': 'libgmodule-2.0.so.0',
              'needed': ('libglib-2.0.so.0', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libgmp.so.10.5.0',
              'sha256': '0ccdfb6d6f5c039465f6d002cf7e4c072d48ac6a2cffc8dd6c748dec31592804',
              'size': 534896,
              'mode': 420,
              'soname': 'libgmp.so.10',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libgnutls.so.30.37.1',
              'sha256': 'ddbae2995750875c07bc218d12a062d73f8250678f54dedda7e9be5068781c98',
              'size': 2065824,
              'mode': 420,
              'soname': 'libgnutls.so.30',
              'needed': ('libp11-kit.so.0',
                         'libidn2.so.0',
                         'libunistring.so.5',
                         'libtasn1.so.6',
                         'libnettle.so.8',
                         'libhogweed.so.6',
                         'libgmp.so.10',
                         'libc.so.6',
                         'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libgobject-2.0.so.0.8000.0',
              'sha256': '7a8981c2df678797438cc92f246402b81d185604623d12ab71c1ff1c2840e9fc',
              'size': 399752,
              'mode': 420,
              'soname': 'libgobject-2.0.so.0',
              'needed': ('libglib-2.0.so.0', 'libffi.so.8', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libgssapi_krb5.so.2.2',
              'sha256': '8d0b00978cde2a5a9ec76bee1e16a80efd502bc4db8647174a00a61c9d90f989',
              'size': 338696,
              'mode': 420,
              'soname': 'libgssapi_krb5.so.2',
              'needed': ('libkrb5.so.3',
                         'libk5crypto.so.3',
                         'libcom_err.so.2',
                         'libkrb5support.so.0',
                         'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libhogweed.so.6.8',
              'sha256': 'c3c606139d4f7776efa4dbd4a6b62e30c916b07a0cafd8c3ef173d6f093607e3',
              'size': 288920,
              'mode': 420,
              'soname': 'libhogweed.so.6',
              'needed': ('libnettle.so.8', 'libgmp.so.10', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libicudata.so.74.2',
              'sha256': 'ddbb3718b8bd9cbd780e5ab08b4503c30a6c4fa0706ebe5d074ed6b596c1714e',
              'size': 30795392,
              'mode': 420,
              'soname': 'libicudata.so.74',
              'needed': ()},
             {'path': '/usr/lib/x86_64-linux-gnu/libicuuc.so.74.2',
              'sha256': '7560aadde38e5f4237a47a1ddd5891f9b36768a77a60faae30beee003ac01901',
              'size': 2140336,
              'mode': 420,
              'soname': 'libicuuc.so.74',
              'needed': ('libicudata.so.74',
                         'libstdc++.so.6',
                         'libm.so.6',
                         'libgcc_s.so.1',
                         'libc.so.6',
                         'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libidn2.so.0.4.0',
              'sha256': '6e632fd9a3125db60bbc623719bbc17b0470330321c5b1c57f1ff7190e5551ad',
              'size': 133192,
              'mode': 420,
              'soname': 'libidn2.so.0',
              'needed': ('libunistring.so.5', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libk5crypto.so.3.1',
              'sha256': 'dd8b93b95adf53a638772061dbe81dc0252d2d8857ae1df774aed78c6a79e0c0',
              'size': 178648,
              'mode': 420,
              'soname': 'libk5crypto.so.3',
              'needed': ('libkrb5support.so.0', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libkeyutils.so.1.10',
              'sha256': 'f48214417757f18793ed6e180cc14ee1d6f04252a518fc7270e8ca1d0b4260fe',
              'size': 22600,
              'mode': 420,
              'soname': 'libkeyutils.so.1',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libkrb5.so.3.3',
              'sha256': '8cd11f2aa69efdac7c040a2794f8bf1a737405abff53908b737c721d1c4ba65d',
              'size': 823488,
              'mode': 420,
              'soname': 'libkrb5.so.3',
              'needed': ('libk5crypto.so.3',
                         'libcom_err.so.2',
                         'libkrb5support.so.0',
                         'libkeyutils.so.1',
                         'libresolv.so.2',
                         'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libkrb5support.so.0.1',
              'sha256': '8253bcdf7f39fcf8f25e797757808e671d777efc00b0cd1fbbcd9da61b0e98f7',
              'size': 47904,
              'mode': 420,
              'soname': 'libkrb5support.so.0',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/liblber.so.2.0.200',
              'sha256': 'ddf14275b1fb70ba06510094071adcc1462e675f15ae6cdcadbf40c1dabe5a03',
              'size': 59888,
              'mode': 420,
              'soname': 'liblber.so.2',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libldap.so.2.0.200',
              'sha256': 'a9829b999c95452eb0a34cc7b5349427b76dbf3e5d5c8672a5ca69e454c1b151',
              'size': 372400,
              'mode': 420,
              'soname': 'libldap.so.2',
              'needed': ('liblber.so.2', 'libsasl2.so.2', 'libgnutls.so.30', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/liblzma.so.5.4.5',
              'sha256': '696e868dd0700a19a6d65fc01608ec2d70d3cb91f65710e89180cd2e688f30cb',
              'size': 202904,
              'mode': 420,
              'soname': 'liblzma.so.5',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libm.so.6',
              'sha256': 'fce00b6f25f459cf4ae0b7fae4257909a1a8a86f9149e7c029a5d617baf1ccd0',
              'size': 952616,
              'mode': 420,
              'soname': 'libm.so.6',
              'needed': ('libc.so.6', 'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libmount.so.1.1.0',
              'sha256': '7472255ae5799059b37ddd544788f5665dbd3e1cb78259f52180293039efc2a5',
              'size': 309960,
              'mode': 420,
              'soname': 'libmount.so.1',
              'needed': ('libblkid.so.1', 'libselinux.so.1', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libnettle.so.8.8',
              'sha256': 'a245ed916229583d6fe0b07657b3ed945bc148c28cc08b5266295f620d2b91cc',
              'size': 342280,
              'mode': 420,
              'soname': 'libnettle.so.8',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libnghttp2.so.14.26.0',
              'sha256': '46764ab5b6ca7e353a322054f0bee45d9158a27f3e6a82a2fa4447f2ba9ba268',
              'size': 170352,
              'mode': 420,
              'soname': 'libnghttp2.so.14',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libnl-3.so.200.26.0',
              'sha256': 'afcb69e2ef0b46c2ce7b7483848332fa9462776d33163f64209acf01f86eddd7',
              'size': 133944,
              'mode': 420,
              'soname': 'libnl-3.so.200',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libnuma.so.1.0.0',
              'sha256': '02d7582c5d391e460e56aa67a414360e3183b968206645b9123f9dc7bff5d009',
              'size': 52248,
              'mode': 420,
              'soname': 'libnuma.so.1',
              'needed': ('libc.so.6', 'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.3.1',
              'sha256': 'a59efd4792d3343dedea1d26a28f5597abfe3369082deb504c4802a31b014897',
              'size': 1714008,
              'mode': 420,
              'soname': 'libp11-kit.so.0',
              'needed': ('libffi.so.8', 'libc.so.6', 'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libpcre2-8.so.0.11.2',
              'sha256': 'e00576d71d81d3ba0cfa4903c835a44a8723aac96f72f79ff75200b4cff9071b',
              'size': 625344,
              'mode': 420,
              'soname': 'libpcre2-8.so.0',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libpsl.so.5.3.4',
              'sha256': 'ae6c5a9aecc249fc66e03c16ec6c4385d09d7e12e0ea7694bb831ab4fee8133c',
              'size': 75768,
              'mode': 420,
              'soname': 'libpsl.so.5',
              'needed': ('libunistring.so.5', 'libidn2.so.0', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libresolv.so.2',
              'sha256': '1d730ea434da5a5595bc6a961d7a9ace83e03703205df9644044b3dca79c362f',
              'size': 64008,
              'mode': 420,
              'soname': 'libresolv.so.2',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/librtmp.so.1',
              'sha256': '15a2a75e8c437b9c99971b5ee10278ab110beef1a56d1d9e5d6759ea140e98ac',
              'size': 121848,
              'mode': 420,
              'soname': 'librtmp.so.1',
              'needed': ('libgnutls.so.30',
                         'libhogweed.so.6',
                         'libnettle.so.8',
                         'libgmp.so.10',
                         'libz.so.1',
                         'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libsasl2.so.2.0.25',
              'sha256': 'a0f410ad093236856eee59c4ff2838dc04d932ea0993400f23ed77d67d85af34',
              'size': 101200,
              'mode': 420,
              'soname': 'libsasl2.so.2',
              'needed': ('libcrypto.so.3', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libselinux.so.1',
              'sha256': '0ec0843463f90e227b0e138e1f379774f50b5514bd7f5dbd4c8a87aca0aa6670',
              'size': 174472,
              'mode': 420,
              'soname': 'libselinux.so.1',
              'needed': ('libpcre2-8.so.0', 'libc.so.6', 'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libssh.so.4.9.6',
              'sha256': 'b82bd54edb908605b8142be1a6d242df65501af0e9bb7581cc36ebf4d8a5ecfd',
              'size': 462360,
              'mode': 420,
              'soname': 'libssh.so.4',
              'needed': ('libcrypto.so.3',
                         'libz.so.1',
                         'libgssapi_krb5.so.2',
                         'libc.so.6',
                         'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.33',
              'sha256': '1fd75fe70354a416d75aef22bcae68c47bd25d20e2d0568c30b1a9838cf62f11',
              'size': 2592224,
              'mode': 420,
              'soname': 'libstdc++.so.6',
              'needed': ('libm.so.6', 'libc.so.6', 'ld-linux-x86-64.so.2', 'libgcc_s.so.1')},
             {'path': '/usr/lib/x86_64-linux-gnu/libtasn1.so.6.6.3',
              'sha256': '59994414d0cdec4f678ef91eaaafc44b26b00bca507e4cc7978caaf79f584173',
              'size': 88216,
              'mode': 420,
              'soname': 'libtasn1.so.6',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libtirpc.so.3.0.0',
              'sha256': 'bc8768306c9212184e906329fc70fa9e69b680711596f7663c6e51ba32c91194',
              'size': 178816,
              'mode': 420,
              'soname': 'libtirpc.so.3',
              'needed': ('libgssapi_krb5.so.2', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libunistring.so.5.0.0',
              'sha256': '7bcf825cd449892db5105ad2aed91dcf94a27b796426600c765720c584c54dd1',
              'size': 1755312,
              'mode': 420,
              'soname': 'libunistring.so.5',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libvirt.so.0.10000.0',
              'sha256': '9ab70537c13725ba3b37f1498ba609ba23786af22d7560f0ee8bac5190ca9249',
              'size': 4900192,
              'mode': 420,
              'soname': 'libvirt.so.0',
              'needed': ('libglib-2.0.so.0',
                         'libgobject-2.0.so.0',
                         'libgio-2.0.so.0',
                         'libxml2.so.2',
                         'libacl.so.1',
                         'libaudit.so.1',
                         'libcap-ng.so.0',
                         'libgnutls.so.30',
                         'libm.so.6',
                         'libnl-3.so.200',
                         'libnuma.so.1',
                         'libselinux.so.1',
                         'libapparmor.so.1',
                         'libyajl.so.2',
                         'libssh.so.4',
                         'libsasl2.so.2',
                         'libtirpc.so.3',
                         'libcurl-gnutls.so.4',
                         'libgcc_s.so.1',
                         'libc.so.6',
                         'ld-linux-x86-64.so.2')},
             {'path': '/usr/lib/x86_64-linux-gnu/libxml2.so.2.9.14',
              'sha256': '209e941be9eb2eb9ab36caaa0b81d1c6b36c8f5d7268c24f19e81039137e6485',
              'size': 1967424,
              'mode': 420,
              'soname': 'libxml2.so.2',
              'needed': ('libicuuc.so.74', 'libz.so.1', 'liblzma.so.5', 'libm.so.6', 'libc.so.6')},
             {'path': '/usr/lib/x86_64-linux-gnu/libyajl.so.2.1.0',
              'sha256': 'e2f03ac7f73cdef2d6600bdc0e9ad728a85b3febc45ef0079f9d97921d3c21aa',
              'size': 43312,
              'mode': 420,
              'soname': 'libyajl.so.2',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libz.so.1.3',
              'sha256': '86200da370f20476a2507e9097a789b5ef97269b4ca8d5e164ad82dab9d99892',
              'size': 113000,
              'mode': 420,
              'soname': 'libz.so.1',
              'needed': ('libc.so.6',)},
             {'path': '/usr/lib/x86_64-linux-gnu/libzstd.so.1.5.5',
              'sha256': '0a2128bc10841fb29e76d08d945864dfb0b6a66da5df6df5d8299197439e54bb',
              'size': 755864,
              'mode': 420,
              'soname': 'libzstd.so.1',
              'needed': ('libc.so.6',)})}''')
NATIVE_LIBVIRT_DIRECTORY = Path('/run/libvirt')
BROKER = INSTALL / 'agent-runtime.py'
SUDOERS = Path('/etc/sudoers.d/revealfleet-agents')
PATH = '/usr/local/bin:/usr/bin:/bin'
UPDATES = POLICY.with_name('updates.json')
UPDATE_STATUS = POLICY.with_name('updates-status.json')
UPDATE_HISTORY = POLICY.parent / 'updates'
UPDATE_SERVICE = Path('/etc/systemd/system/revealfleet-agent-updates.service')
UPDATE_TIMER = Path('/etc/systemd/system/revealfleet-agent-updates.timer')
REVIEW_REPOSITORIES = {
    'revealui-studio/revdev': 'revdev',
    'revealui-studio/revkit': 'revkit',
    'RevealUIStudio/revealui': 'revealui',
    'RevealUIStudio/revealui-jv': 'revealui-jv',
    'revealui-studio/revvault': 'revvault',
    'revealui-studio/revskills': 'revskills',
}


def review_identifier(value):
    require(type(value) is str and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', value) is not None)
    return value


def review_ref(value):
    require(type(value) is str and len(value) <= 255 and value.startswith('refs/heads/'))
    branch = value.removeprefix('refs/heads/')
    require(branch != 'HEAD')
    for part in branch.split('/'):
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', part) is not None
                and '..' not in part and not part.endswith(('.', '.lock')))
    return value


def review_record_path(path):
    try:
        parts = path.relative_to(POLICY.parent / 'checkouts').parts
        require(len(parts) == 3 and parts[0] in ROLES)
        review_identifier(parts[1])
        require(parts[2] in {slug + '.json' for slug in REVIEW_REPOSITORIES.values()})
        return True
    except (ValueError, Denied):
        return False


class Denied(Exception):
    pass


class CheckoutHookBlocked(Denied):
    def __init__(self, state):
        super().__init__('reviewed Git hook prerequisite unavailable')
        self.state = state


def require(value, reason=None):
    if not value:
        # Report only the owning invariant location, never policy values,
        # credential environment, caller arguments or store contents.
        caller = sys._getframe(1)
        raise Denied('revealfleet_agent_runtime_denied: ' + (reason or caller.f_code.co_name + ':' + str(caller.f_lineno)))


def runtime_failure(error):
    """Closed error metadata only; never interpolate exception data or argv."""
    kind = ('timeout' if isinstance(error, subprocess.TimeoutExpired) else
            'os-error' if isinstance(error, OSError) else
            'subprocess-error' if isinstance(error, subprocess.SubprocessError) else 'invalid-data')
    owner = 'main'; line = 0; trace = error.__traceback__
    while trace is not None:
        code = trace.tb_frame.f_code
        if code.co_filename == __file__ and re.fullmatch('[a-zA-Z_][a-zA-Z_0-9]*', code.co_name):
            owner, line = code.co_name, trace.tb_lineno
        trace = trace.tb_next
    number = error.errno if isinstance(error, OSError) else None
    os_code = errno.errorcode.get(number, 'OTHER') if type(number) is int else 'NONE'
    return ('revealfleet_agent_runtime_denied: runtime failure kind=' + kind
            + ' owner=' + owner + ':' + str(line) + ' errno=' + os_code)


def immutable(path):
    path = Path(path)
    require(path.is_absolute())
    for item in [path, *path.parents]:
        info = item.lstat()
        require(not stat.S_ISLNK(info.st_mode) and info.st_uid == 0
                and not info.st_mode & 0o022)
    return path


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


class _RuntimeExecutableDigests:
    """One full load only: retain at most the three vendor executable FDs.

    Every other artifact file still uses the ordinary full reader. Cached
    digests are never serialized or shared between invocations. Named paths,
    original FDs and metadata are checked at each use and before retirement.
    """
    def __init__(self):
        self.targets=set();self.entries={};self.active=False

    @staticmethod
    def _capture(info):
        return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,
                info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)

    def __enter__(self):
        require(not self.active and not self.targets and not self.entries)
        self.active=True;return self

    def expect(self,path):
        require(self.active and type(path) is type(Path()))
        path=immutable(path)
        require(path.is_absolute() and '..' not in path.parts)
        self.targets.add(str(path));require(len(self.targets)<=len(ROLES))

    def _unchanged(self,path,entry):
        immutable(path)
        require(self._capture(os.fstat(entry.fd))==entry.capture
                and self._capture(path.lstat())==entry.capture,
                'vendor executable changed within full runtime verification')

    def digest(self,path):
        require(self.active)
        path=Path(path);key=str(path)
        if key not in self.targets:return digest(path)
        entry=self.entries.get(key)
        if entry is not None:
            self._unchanged(path,entry);return entry.sha256
        immutable(path)
        owner=SimpleNamespace(fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC))
        try:
            before=os.fstat(owner.fd)
            require(stat.S_ISREG(before.st_mode)
                    and self._capture(path.lstat())==self._capture(before),
                    'original vendor executable descriptor required')
            with io.FileIO(owner.fd,'rb',closefd=False) as stream:
                hashed=hashlib.file_digest(stream,'sha256').hexdigest()
            entry=SimpleNamespace(fd=owner.fd,capture=self._capture(before),sha256=hashed)
            self._unchanged(path,entry)
            self.entries[key]=entry;owner.fd=None
            return hashed
        except BaseException as error:
            try:work_close_descriptors(owner,('fd',))
            except BaseException as cleanup:raise WorkResourceError((error,cleanup)) from cleanup
            raise

    def __exit__(self,kind,primary,trace):
        errors=[]
        if primary is None:
            for path,entry in self.entries.items():
                try:self._unchanged(Path(path),entry)
                except BaseException as error:errors.append(error)
        self.active=False
        for entry in self.entries.values():
            try:work_close_descriptors(entry,('fd',))
            except BaseException as error:errors.append(error)
        if errors:raise WorkResourceError(tuple(([primary] if primary is not None else [])+errors)) from errors[-1]
        return False


# Closed registered-artifact source inventory; no JSON/CJS wildcard intake.
REGISTERED_ARTIFACT_MODULES = (('owner', 'registered-artifact-owner.py'), ('intent', 'registered-artifact-intent.py'), ('mapper', 'registered-artifact-mapping.py'), ('capsule', 'registered-artifact-capsule.py'), ('kernel', 'registered-artifact-kernel.py'), ('journal', 'registered-artifact-journal.py'), ('custody', 'registered-artifact-custody.py'), ('queries', 'registered-artifact-queries.py'), ('authority', 'registered-artifact-authority.py'), ('rpc', 'registered-artifact-rpc.py'), ('worker', 'registered-artifact-worker.py'), ('native', 'registered-artifact-native.py'))
REGISTERED_ARTIFACT_DATA_FILES = frozenset(('shell/lib/registered-artifact-prelude.cjs', 'shell/lib/registered-artifact-profile.json', 'shell/lib/registered-artifact-canary.json'))
REGISTERED_ARTIFACT_BASE_FILES = frozenset(('bootstrap.sh', 'shell/bin/revealui-mcp-mint.sh', 'shell/bin/revealui-mcp-smoke.sh', 'shell/bin/rfc.sh', 'shell/bin/rfg.sh', 'shell/bin/rfx.sh', 'shell/grok-home/AGENTS.md', 'shell/lib/agent-runtime.py', 'shell/lib/codex-existing-pre-push.sh', 'shell/lib/codex-existing-reference-transaction.sh', 'shell/lib/codex-hook-dispatch.py', 'shell/lib/codex-instruction-context.py', 'shell/lib/codex-policy-pre-push.sh', 'shell/lib/codex-policy-reference-transaction.sh', 'shell/lib/codex-project-policy.py', 'shell/lib/fleet-root.sh', 'shell/lib/grok-attach.sh', 'shell/lib/registered-blocked-owner.py', 'shell/lib/registered-work-native.py', 'shell/lib/revealui-mcp-env.sh', 'shell/lib/revkit-mode.sh', 'shell/lib/rfg-usage-delta.py', 'shell/lib/worktree-env.sh'))
REGISTERED_ARTIFACT_PY_FILES = frozenset('shell/lib/' + name for _, name in REGISTERED_ARTIFACT_MODULES)
REGISTERED_ARTIFACT_EXTRA_FILES = REGISTERED_ARTIFACT_PY_FILES | REGISTERED_ARTIFACT_DATA_FILES
REGISTERED_ARTIFACT_ALL_FILES = REGISTERED_ARTIFACT_BASE_FILES | REGISTERED_ARTIFACT_EXTRA_FILES

def source_files(root):
    # Preserve the accepted23-file base. A successor carrying any artifact
    # component must carry ALL15 fixed additions; unrelated files are not read.
    root = Path(root)
    extra = any(os.path.lexists(root / name) for name in REGISTERED_ARTIFACT_EXTRA_FILES)
    names = REGISTERED_ARTIFACT_ALL_FILES if extra else REGISTERED_ARTIFACT_BASE_FILES
    require(all(os.path.lexists(root / name) for name in names), 'partial artifact source generation refused')
    return {name: hashlib.sha256(candidate_read(root, name)).hexdigest() for name in sorted(names)}

def source_digest(files):
    return hashlib.sha256(json.dumps(files, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def artifact_files(root, custody=True, *, bounded=False, deadline=None, elf_inputs=None, profile=None, _executable_digests=None):
    require(_executable_digests is None or type(_executable_digests) is _RuntimeExecutableDigests and _executable_digests.active and not bounded)
    require(profile is None or bounded and profile == 'daemon-custody')
    entry_limit = DAEMON_ARTIFACT_ENTRIES if profile else 20000
    file_limit = DAEMON_ARTIFACT_FILE_BYTES if profile else 256 * 1024 * 1024
    byte_limit = DAEMON_ARTIFACT_BYTES + DAEMON_MANIFEST_BYTES if profile else 2 * 1024 * 1024 * 1024
    require(elf_inputs is None or bounded and type(elf_inputs) is list and not elf_inputs)
    require(deadline is None or bounded and type(deadline) in {int,float} and 0<deadline<float('inf'))
    if deadline is not None:require(time.monotonic()<deadline)
    root = immutable(root) if custody else Path(root)
    require(root.is_dir() and root == root.resolve())
    files = {}; total = 0
    for item in (root.rglob('*') if bounded else sorted(root.rglob('*'))):
        if deadline is not None:require(time.monotonic()<deadline)
        info = item.lstat()
        name = str(item.relative_to(root))
        if bounded:
            require(name not in files and len(files)<entry_limit and (stat.S_ISLNK(info.st_mode) or not info.st_mode & 0o7022),
                    'candidate artifact metadata exceeds policy')
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
                require(info.st_size<=(DAEMON_MANIFEST_BYTES if profile and name == 'manifest.json' else file_limit)
                        and total<=byte_limit,'candidate artifact bytes exceed policy')
        if stat.S_ISLNK(info.st_mode):
            if bounded:require(not Path(os.readlink(item)).is_absolute(),'absolute candidate alias')
            # Internal aliases are part of a distribution, not authority to
            # load mutable code or resources from outside its reviewed root.
            require(item.resolve(strict=True).is_relative_to(root))
            if custody:
                require(info.st_uid == 0)
                immutable(item.resolve(strict=True))
            files[name] = {'link': os.readlink(item)}
        else:
            if custody:
                immutable(item)
            require(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode))
            if bounded and stat.S_ISREG(info.st_mode):
                hashed=hashlib.sha256();header=bytearray()
                def capture(chunk):
                    hashed.update(chunk)
                    if len(header)<4:header.extend(chunk[:4-len(header)])
                candidate_read(root,name,limit=info.st_size,consumer=hashed.update if elf_inputs is None else capture,
                               expected=info,**({} if deadline is None else {'deadline':deadline}))
                files[name]={'mode':stat.S_IMODE(info.st_mode),'sha256':hashed.hexdigest(),'size':info.st_size}
                if elf_inputs is not None and bytes(header)==b'\x7fELF':elf_inputs.append(name)
            else:
                files[name] = {'mode': stat.S_IMODE(info.st_mode),
                               **({'sha256': digest(item) if _executable_digests is None else _executable_digests.digest(item)} if item.is_file() else {'directory': True})}
    require(files)
    return dict(sorted(files.items())) if bounded else files


def elf_metadata(body, deadline, *, profile='public-library'):
    """Shared bounded ELF64 DATA parser; never linking or resolving names.

    The public-library default preserves the existing native controller profile.
    candidate-runtime adds executable/optional SONAME metadata, not permission.
    """
    require(type(profile) is str and profile in {'public-library','candidate-runtime'})
    candidate = profile == 'candidate-runtime'
    def budget():
        require(type(deadline) in {int, float} and 0 < deadline < float('inf')
                and time.monotonic() < deadline, 'public ELF parser deadline exhausted')
    budget(); require(type(body) is bytes and 64 <= len(body) <= (256*1024*1024 if candidate else 33554432))
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', body)
    ident, kind, machine, version, _, phoff, _, flags, ehsize, phsize, count, _, _, _ = header
    require(ident[:7] == b'\x7fELF\x02\x01\x01' and ident[7] in {0, 3} and ident[8] == 0
            and ident[9:] == b'\0'*7 and kind in ({2,3} if candidate else {3}) and machine == 62 and version == 1 and flags == 0
            and ehsize == 64 and phsize == 56 and 1 <= count <= 64
            and 64 <= phoff <= len(body) and phoff + count * phsize <= len(body))
    elf_type = kind
    loads = []; dynamic = []; interpreters = []
    for index in range(count):
        budget()
        row = struct.unpack_from('<IIQQQQQQ', body, phoff + index * phsize)
        kind, _, offset, address, _, size, memory, _ = row
        require(offset <= len(body) and size <= len(body)-offset and address+memory < 2**64)
        if kind == 1:
            require(size <= memory); loads.append((offset, address, size))
        if kind == 2: dynamic.append((offset, size))
        if candidate and kind == 3:
            require(not interpreters and 2 <= size <= 4096, 'candidate ELF interpreter shape differs')
            raw = body[offset:offset+size]
            require(raw[-1:] == b'\0' and b'\0' not in raw[:-1] and
                    all(32 <= value <= 126 for value in raw[:-1]), 'invalid candidate ELF interpreter')
            interpreters.append(raw[:-1].decode('ascii'))
    require(loads and (len(dynamic) <= 1 if candidate else len(dynamic) == 1))
    extra = {'elfType':elf_type, 'interpreter':interpreters[0] if interpreters else None,
             'rpath':None, 'runpath':None, 'dynamicSegmentPresent':bool(dynamic)}
    if candidate and not dynamic:
        budget(); return {'soname':None, 'needed':[], **extra}
    offset, size = dynamic[0]
    require(16 <= size <= 4096*16 and size % 16 == 0)
    needed = []; tags = {}; terminated = False
    for cursor in range(offset, offset+size, 16):
        budget(); tag, value = struct.unpack_from('<qQ', body, cursor)
        if tag == 0:
            terminated = True; continue  # DT_NULL ignores its union payload.
        require(not terminated and tag not in ({0x7ffffffd, 0x7fffffff, 0x6ffffefa, 0x6ffffefb, 0x6ffffefc} if candidate else {15, 29, 0x7ffffffd, 0x7fffffff, 0x6ffffefa, 0x6ffffefb, 0x6ffffefc}),
                'public ELF has search path or external provider')
        if tag == 1:
            require(len(needed) < 64); needed.append(value)
        elif tag in ({5,10,14,15,29} if candidate else {5,10,14}):
            require(tag not in tags); tags[tag] = value
    require(terminated and ({5,10} <= set(tags) if candidate else set(tags) == {5,10,14})
            and 0 < tags[10] <= len(body))
    mappings = [(start + tags[5] - address, tags[10]) for start, address, span in loads
                if address <= tags[5] and tags[5] + tags[10] <= address + span]
    require(len(mappings) == 1, 'public ELF string mapping ambiguous')
    start, span = mappings[0]; require(start <= len(body) and span <= len(body)-start)
    def string(index, path=False):
        budget(); require(0 <= index < span)
        bound = 4096 if path else 255
        end = body.find(b'\0', start+index, min(start+span, start+index+bound+1))
        require(start+index <= end <= start+index+bound if path else start+index < end <= start+index+255)
        raw = body[start+index:end]
        require(all(32 <= value <= 126 for value in raw) if path else re.fullmatch(rb'[A-Za-z0-9_.+-]{1,255}', raw))
        return raw.decode('ascii')
    result = {'soname': string(tags[14]) if 14 in tags else None, 'needed': [string(index) for index in needed]}
    if candidate:
        extra.update(rpath=string(tags[15],path=True) if 15 in tags else None,
                     runpath=string(tags[29],path=True) if 29 in tags else None)
        result.update(extra)
    budget(); return result


# Additional source-pinned compatibility providers for the daemon Node runtime.
# Existing public libvirt profile remains unchanged; these are never searched.
DAEMON_RUNTIME_COMPAT_ELF = (
    {'path':'/usr/lib/x86_64-linux-gnu/libdl.so.2',
     'sha256':'c2994527172cc23b7fb0f7d611b71e00a37da27af12c2e5e9e0dc1a742886c96',
     'size':14408,'mode':0o644,'soname':'libdl.so.2','needed':('libc.so.6',)},
    {'path':'/usr/lib/x86_64-linux-gnu/libpthread.so.0',
     'sha256':'90491a21ce44efcf3bd4b65ec82501c091d7ebe7f8d9b341dd01d721001d9ecd',
     'size':14408,'mode':0o644,'soname':'libpthread.so.0','needed':('libc.so.6',)},
)


def elf_dependency_graph(entries, roots, deadline):
    """Validate a closed source profile and select its exact reachable graph."""
    require(type(entries) is tuple and 1<=len(entries)<=64 and type(roots) is tuple and roots)
    paths=set();by_name={};total=0
    for entry in entries:
        require(time.monotonic()<deadline)
        require(type(entry) is dict and set(entry)=={'path','sha256','size','mode','soname','needed'})
        require(type(entry['path']) is str and re.fullmatch(r'/usr/lib/x86_64-linux-gnu/[A-Za-z0-9_.+-]{1,255}',entry['path'])
                and entry['path'] not in paths and type(entry['sha256']) is str and re.fullmatch('[a-f0-9]{64}',entry['sha256'])
                and type(entry['size']) is int and 64<=entry['size']<=33554432
                and type(entry['mode']) is int and entry['mode'] in {0o644,0o755}
                and type(entry['soname']) is str and re.fullmatch('[A-Za-z0-9_.+-]{1,255}',entry['soname'])
                and entry['soname'] not in by_name and type(entry['needed']) is tuple and len(entry['needed'])<=64
                and all(type(name) is str and re.fullmatch('[A-Za-z0-9_.+-]{1,255}',name) for name in entry['needed'])
                and len(set(entry['needed']))==len(entry['needed']))
        paths.add(entry['path']);by_name[entry['soname']]=entry;total+=entry['size']
    require(total<=134217728 and all(name in by_name for entry in entries for name in entry['needed']))
    require(all(type(name) is str and name in by_name for name in roots))
    seen=set();pending=list(roots)
    while pending:
        require(time.monotonic()<deadline)
        name=pending.pop()
        if name in seen:continue
        seen.add(name);pending.extend(by_name[name]['needed'])
    return tuple(entry for entry in entries if entry['soname'] in seen)


def read_public_elf_profile(entries, state, deadline):
    """Shared retained public custody reader; caller owns the same FD lifetime."""
    state.leaves=[SimpleNamespace(fd=None,parent=None,name=None,capture=None) for _ in entries]
    state.root=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    require(time.monotonic()<deadline)
    state.root_capture=review_directory_custody(state.root)
    parent=review_open_directory(Path('usr/lib/x86_64-linux-gnu'),0,held_base=state.root,
                                retained=state.directories,deadline=deadline)
    rows=[]
    for entry,leaf in zip(entries,state.leaves):
        require(time.monotonic()<deadline)
        result=review_read_entry(parent,Path(entry['path']).name,33554432,uid=0,
                                retained=leaf,public_elf=entry,deadline=deadline)
        require(result is not None,'public dependency absent')
        metadata=elf_metadata(result['data'],deadline)
        require(metadata=={'soname':entry['soname'],'needed':list(entry['needed'])},'public ELF static metadata differs')
        rows.append({'path':entry['path'],'sha256':result['sha256'],'capture':result['capture'],**metadata})
    return rows


def retire_public_elf_profile(state):
    errors=[]
    for leaf in state.leaves:
        try:work_close_descriptors(leaf,('fd',))
        except BaseException as error:errors.append(error)
    for directory in reversed(state.directories):
        try:work_close_descriptors(directory,('fd',))
        except BaseException as error:errors.append(error)
    try:work_close_descriptors(state,('root',))
    except BaseException as error:errors.append(error)
    if errors:raise WorkResourceError(errors) from errors[-1]


def artifact_elf_closure(raw_root, expected, *, deadline=None):
    """Candidate ELF and fixed host-provider closure DATA, no execution grant."""
    deadline=time.monotonic()+60 if deadline is None else min(deadline,time.monotonic()+60)
    require(type(raw_root) is str and type(expected) is str and re.fullmatch('[a-f0-9]{64}',expected))
    root=Path(raw_root)
    require(root.is_absolute() and str(root)==raw_root and '..' not in root.parts)
    names=[]
    files=artifact_files(root,custody=False,bounded=True,deadline=deadline,elf_inputs=names)
    require(source_digest(files)==expected,'runtime inventory differs')
    candidates=[];needed=set()
    for name in names:
        require(time.monotonic()<deadline)
        row=files[name]
        value=artifact_elf_plan(str(root/name),row['sha256'],deadline=deadline)
        elf=value['elf']
        require(elf['rpath'] is None and elf['runpath'] is None,'runtime search path not admitted')
        require(elf['interpreter'] in {None,'/lib64/ld-linux-x86-64.so.2'},'runtime interpreter not admitted')
        needed.update(elf['needed'])
        if elf['interpreter']:needed.add('ld-linux-x86-64.so.2')
        candidates.append({'path':name,**value})
    require(candidates and any(row['path']=='bin/node' for row in candidates))
    entries=elf_dependency_graph(NATIVE_REVIEW_PUBLIC_ELF['libvirt']+DAEMON_RUNTIME_COMPAT_ELF,tuple(sorted(needed)),deadline)
    state=SimpleNamespace(root=None,root_capture=None,directories=[],leaves=[])
    try:
        rows=read_public_elf_profile(entries,state,deadline)
        require(artifact_files(root,custody=False,bounded=True,deadline=deadline)==files,'runtime inventory changed')
        require(time.monotonic()<deadline)
        result={'schema':1,'status':'candidate-elf-provider-closure','artifactSha256':expected,
                'elfInputs':candidates,'providers':list(entries),'providerEvidence':rows,
                'profileSha256':source_digest(entries),'interpreterAliases':{'/lib64/ld-linux-x86-64.so.2':'/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'},
                'elfProviderClosureAccepted':True,'completeRuntimeClosureAccepted':False,
                'custodyAccepted':False,'executionAuthorized':False}
    except BaseException as error:
        try:retire_public_elf_profile(state)
        except BaseException as cleanup:raise WorkResourceError((error,cleanup)) from cleanup
        raise
    retire_public_elf_profile(state)
    require(time.monotonic()<deadline)
    return result


def artifact_elf_plan(raw_path, expected, *, deadline=None):
    """Digest-pinned static candidate data through the existing retained reader."""
    require(type(raw_path) is str and type(expected) is str and re.fullmatch('[a-f0-9]{64}',expected))
    deadline=time.monotonic()+10 if deadline is None else min(deadline,time.monotonic()+10)
    path=Path(raw_path)
    require(path.is_absolute() and str(path)==raw_path and '..' not in path.parts)
    before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and not before.st_mode & 0o7022 and 64<=before.st_size<=256*1024*1024)
    body=candidate_read(path.parent,path.name,limit=256*1024*1024,expected=before,deadline=deadline)
    require(hashlib.sha256(body).hexdigest()==expected,'candidate ELF digest differs')
    require(time.monotonic()<deadline,'candidate ELF acquisition budget exhausted')
    metadata=elf_metadata(body,deadline,profile='candidate-runtime')
    return {'schema':1,'status':'candidate-elf-metadata-only','sha256':expected,'size':len(body),
            'mode':stat.S_IMODE(before.st_mode),'elf':metadata,'custodyAccepted':False,
            'completeRuntimeClosureAccepted':False,'executionAuthorized':False}


def candidate_files(root):
    root = Path(root)
    if root.is_file() and not root.is_symlink():
        return {root.name: {'mode': stat.S_IMODE(root.stat().st_mode), 'sha256': digest(root)}}
    return artifact_files(root, custody=False)


def artifact_digest(root, *, _executable_digests=None):
    return source_digest(artifact_files(root,_executable_digests=_executable_digests))


def home(role):
    return STATE / role / 'home'


def private_dir(path, uid):
    info = Path(path).lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid
            and info.st_mode & 0o7777 == 0o700)


def native_review_tool_paths(component_sha):
    require(type(component_sha) is str and re.fullmatch('[a-f0-9]{64}', component_sha))
    return {**NATIVE_REVIEW_TOOLS,
            'firmware': NATIVE_COMPONENTS / component_sha / 'firmware/seabios-bios-256k.bin'}


def tool_bindings(bindings, schema=3, *, component_sha=None):
    native = type(schema) is str and schema == 'native-review'
    require(native or type(schema) is int and schema in {3, 4})
    if native:
        paths = native_review_tool_paths(component_sha)
    else:
        require(component_sha is None)
        paths = {**TOOLS, **MANAGER_TOOLS} if schema == 4 else TOOLS
    require(type(bindings) is dict and set(bindings) == set(paths))
    for name, binding in bindings.items():
        require(type(binding) is dict and set(binding) == {'path', 'sha256'})
        allowed = {str(paths[name])}
        if not native and name == 'node':
            allowed.add(str(VALIDATION_TOOLS['node']))
        require(type(binding['path']) is str and binding['path'] in allowed)
        require(type(binding['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}', binding['sha256']))
    return bindings


def open_reviewed_tool(policy, name):
    """Return the verified executable descriptor; consumers must not reopen it."""
    require(type(policy) is dict and type(policy.get('schema')) is int and policy['schema'] in {3, 4},
            'explicit reviewed tool bindings required before credential operations')
    bindings = tool_bindings(policy.get('tools'), policy['schema'])
    require(type(name) is str and name in bindings)
    return open_reviewed_native_tool(bindings[name])


def open_reviewed_native_tool(binding, *, profile=None, name=None, component_sha=None, with_capture=False):
    """Shared root-custody native descriptor check; no lookup or execution."""
    require(type(with_capture) is bool)
    require(type(binding) is dict and set(binding) == {'path', 'sha256'})
    require(type(binding['sha256']) is str and re.fullmatch('[a-f0-9]{64}', binding['sha256']))
    kind = 'executable'
    if profile is not None:
        require(profile == 'native-review' and type(profile) is str)
        paths = native_review_tool_paths(component_sha)
        require(type(name) is str and name in paths and binding['path'] == str(paths[name]))
        kind = {'libvirt': 'library', 'libsystemd': 'library', 'firmware': 'firmware'}.get(name, 'executable')
    else:
        require(name is None and component_sha is None)
    path = immutable(binding['path'])
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and info.st_nlink == 1 and not info.st_mode & 0o7022)
        if kind == 'executable': require(info.st_mode & 0o111)
        else: require(stat.S_IMODE(info.st_mode) == 0o644)
        # Native Linux tools only. Descriptor execution of interpreter scripts
        # has different lifetime/lookup semantics and is not admitted here.
        if kind != 'firmware': require(os.read(fd, 4) == b'\x7fELF')
        os.lseek(fd, 0, os.SEEK_SET)
        # Borrow the original descriptor. Stream construction cannot strand an
        # unowned duplicate, and stream.close never retires the outer owner.
        with io.FileIO(fd, 'rb', closefd=False) as stream:
            require(hashlib.file_digest(stream, 'sha256').hexdigest() == binding['sha256'],
                    'tool executable differs from explicitly reviewed binding')
        final = os.fstat(fd)
        capture = checkout_input_fingerprint(info)
        require(capture == checkout_input_fingerprint(final))
        os.lseek(fd, 0, os.SEEK_SET)
        return (fd, capture) if with_capture else fd
    except BaseException as error:
        try: os.close(fd)
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise


def validate_input(policy, legacy_upgrade=False, *, _executable_digests=None):
    require(_executable_digests is None or type(_executable_digests) is _RuntimeExecutableDigests and _executable_digests.active)
    require(type(policy) is dict)
    require(set(policy) == {'schema', 'operatorUid', 'operatorHome', 'sourceSha256', 'agents'} |
            ({'tools'} if policy.get('schema') in {3, 4} else set()))
    require(type(policy['schema']) is int and
            (policy['schema'] in {2, 3, 4} or legacy_upgrade and policy['schema'] == 1),
            'schema 2 full vendor artifact bindings required')
    require(type(policy['operatorUid']) is int)
    operator = pwd.getpwuid(policy['operatorUid'])
    require(policy['operatorHome'] == operator.pw_dir)
    private_dir(policy['operatorHome'], operator.pw_uid)
    require(type(policy['sourceSha256']) is str and len(policy['sourceSha256']) == 64
            and all(c in '0123456789abcdef' for c in policy['sourceSha256']))
    require(type(policy['agents']) is dict and set(policy['agents']) == set(ROLES))
    ids = []
    for role, profile in policy['agents'].items():
        fields = {'uid', 'executable'}
        if policy['schema'] >= 2:
            fields |= {'artifactRoot', 'artifactSha256'}
        require(type(profile) is dict and set(profile) == fields)
        uid = profile['uid']
        require(type(uid) is int and 10000 <= uid <= 60000 and uid != operator.pw_uid)
        ids.append(uid)
        executable = immutable(profile['executable'])
        require(executable.is_file() and os.access(executable, os.X_OK))
        if policy['schema'] >= 2:
            artifact = immutable(profile['artifactRoot'])
            require(executable == executable.resolve() and executable.is_relative_to(artifact) and artifact.is_dir())
            expected = profile['artifactSha256']
            require(type(expected) is str and len(expected) == 64 and all(c in '0123456789abcdef' for c in expected))
            if _executable_digests is not None:_executable_digests.expect(executable)
            require(artifact_digest(artifact,_executable_digests=_executable_digests) == expected,
                    'vendor distribution digest differs from accepted artifact')
    require(len(set(ids)) == 3)
    if policy['schema'] in {3, 4}:
        for name in tool_bindings(policy.get('tools'), policy['schema']):
            os.close(open_reviewed_tool(policy, name))


def account(role, uid):
    if role == 'operator':
        entry = pwd.getpwuid(uid)
        require(entry.pw_uid == uid != 0 and entry.pw_gid != 0)
        group = grp.getgrgid(entry.pw_gid)
        require(group.gr_gid == entry.pw_gid and group.gr_name == entry.pw_name
                and set(group.gr_mem) <= {entry.pw_name}, 'operator audience group is shared')
        members = [row.pw_uid for row in pwd.getpwall() if row.pw_gid == entry.pw_gid]
        require(members == [uid], 'operator audience primary group is shared')
        return entry
    entry = pwd.getpwnam('revealfleet-' + role)
    require(entry.pw_uid == uid == entry.pw_gid and entry.pw_dir == str(home(role))
            and entry.pw_shell == '/usr/sbin/nologin')
    require(set(os.getgrouplist(entry.pw_name, uid)) == {uid})
    group = grp.getgrgid(uid)
    require(group.gr_name == entry.pw_name and set(group.gr_mem) <= {entry.pw_name})
    return entry


def load():
    return installed_runtime(Path(__file__))


def installed_runtime(executing, *, with_capture=False):
    require(type(with_capture) is bool)
    require(not UPGRADE.exists(), 'reviewed source upgrade pending; resume the accepted bootstrap request')
    try:
        POLICY.lstat()
    except FileNotFoundError:
        raise Denied('revealfleet_agent_runtime_denied: runtime policy absent; accepted bootstrap provisioning required')
    immutable(POLICY)
    immutable(executing)  # Reject unaccepted code custody before scanning vendor artifacts.
    policy_bytes = work_execution_read(POLICY, limit=65536, mode=0o644)
    stored = json.loads(policy_bytes, object_pairs_hook=unique_object)
    require(set(stored) == {'policy', 'files', 'executableSha256'})
    policy = stored['policy']
    with _RuntimeExecutableDigests() as executable_digests:
        validate_input(policy,_executable_digests=executable_digests)
        root = INSTALL / 'agent-runtime' / policy['sourceSha256']
        require(source_digest(stored['files']) == policy['sourceSha256'])
        require(source_files(root) == stored['files'])
        for name in stored['files']:
            immutable(root / name)
        require(digest(immutable(executing)) == stored['files']['shell/lib/agent-runtime.py'])
        for name in HELPERS:
            require(digest(immutable(Path('/usr/local/bin') / name)) == stored['files']['shell/bin/' + name])
        for role, profile in policy['agents'].items():
            account(role, profile['uid'])
            immutable(home(role).parent)
            private_dir(home(role), profile['uid'])
            # Root validates every checkout before dropping privilege. A runtime
            # principal may inspect only its own private checkout; inspecting a
            # different agent's home would correctly fail kernel permission checks.
            if os.getuid() in {0, profile['uid']}:
                private_dir(home(role) / 'revealfleet', profile['uid'])
            require(executable_digests.digest(profile['executable']) == stored['executableSha256'][role])
        require(work_execution_read(POLICY,limit=65536,mode=0o644)==policy_bytes and not UPGRADE.exists(),
                'runtime policy changed during full verification')
        if with_capture:
            return policy, root, {'schema': 1, 'policySha256': hashlib.sha256(policy_bytes).hexdigest()}
        return policy, root


def review_runtime(engine=None):
    if engine is None:
        return load()
    # The review engine is additional custody, never an active-source override.
    policy, active = installed_runtime(BROKER)
    require(type(engine) is str and re.fullmatch('[a-f0-9]{64}', engine))
    root = immutable(INSTALL / 'agent-runtime' / engine)
    files = source_files(root)
    require(source_digest(files) == engine)
    for name in files: immutable(root / name)
    require(Path(__file__) == root / 'shell/lib/agent-runtime.py')
    require(digest(Path(__file__)) == files['shell/lib/agent-runtime.py'])
    return policy, root


def review_child_command(engine, command, *args):
    if engine is None:
        return ['/usr/bin/python3', '-I', str(BROKER), command, *map(str, args)]
    require(command in {'owner-export', 'review-source-child', 'checkout-owner-child', 'checkout-inputs-child'})
    return ['/usr/bin/python3', '-I', str(INSTALL / 'agent-runtime' / engine / 'shell/lib/agent-runtime.py'),
            'review-execution-child', engine, command, *map(str, args)]


def environment(policy, role):
    if role == 'operator':
        entry = pwd.getpwuid(policy['operatorUid'])
        return {'HOME': entry.pw_dir, 'USER': entry.pw_name, 'LOGNAME': entry.pw_name,
                'PATH': PATH, 'LANG': 'C.UTF-8', 'REVEALFLEET_ROOT': str(Path(entry.pw_dir) / 'revealfleet')}
    return {'HOME': str(home(role)), 'USER': 'revealfleet-' + role,
            'LOGNAME': 'revealfleet-' + role, 'PATH': PATH, 'LANG': 'C.UTF-8',
            'REVEALFLEET_ROOT': str(home(role) / 'revealfleet'),
            'REVEALFLEET_AGENT_EXECUTABLE': policy['agents'][role]['executable']}


def kernel(role, policy):
    uid = policy['operatorUid'] if role == 'operator' else policy['agents'][role]['uid']
    gid = pwd.getpwuid(uid).pw_gid if role == 'operator' else uid
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    require([int(v) for v in status['Uid'].split()] == [uid] * 4)
    require([int(v) for v in status['Gid'].split()] == [gid] * 4)
    require(set(os.getgroups()) <= {gid} and status['NoNewPrivs'].strip() == '1')
    require(all(int(status[name].strip(), 16) == 0 for name in ['CapInh', 'CapPrm', 'CapEff', 'CapAmb']))
    for key, value in environment(policy, role).items():
        require(os.environ.get(key) == value)
    forbidden = ('GH_', 'GITHUB_', 'GIT_', 'SSH_', 'REVVAULT_', 'LD_', 'PYTHON_', 'REVEALFLEET_PUBLISHER_')
    require(not any(key.startswith(forbidden) or key in {'BASH_ENV', 'ENV', 'NODE_OPTIONS', 'CODEX_HOME', 'GROK_HOME'} for key in os.environ))
    root = Path(policy['operatorHome']) if role == 'operator' else home(role)
    require(Path.cwd().is_relative_to(root / 'revealfleet'))


def entry_checkout(role, relative, policy, admission=None, binding=None):
    """Resolve an exact owner path using existing completed review custody.

    Never infer a grant from a directory, a caller argument, or private Git
    state. The reviewed owner-export binding and completed checkout record are
    the authority; mutable private work is deliberately not re-created here.
    """
    require(type(relative) is str and not Path(relative).is_absolute()
            and '..' not in Path(relative).parts)
    source = str(Path(policy['operatorHome']) / 'revealfleet' / relative)
    directory = POLICY.parent / 'review-requests'
    matches = []
    historical = False
    require(binding is None or type(binding) is dict and not binding, 'invalid context output')
    require(admission is None or type(admission) is str and re.fullmatch('[a-f0-9]{64}', admission),
            'invalid reviewed checkout admission digest')
    if directory.exists():
        immutable(directory)
        with os.scandir(directory) as entries:
            paths = (Path(entry.path) for entry in entries) if admission is None else [directory / (admission + '.json')]
            for count, path in enumerate(paths):
                require(count < 1024, 'review admission inventory exceeds entry bound')
                require(re.fullmatch('[a-f0-9]{64}\\.json', path.name), 'invalid review admission record name')
                binding_bytes = work_execution_read(path, limit=OWNER_REVIEW_REQUEST_LIMIT)
                value = json.loads(binding_bytes, object_pairs_hook=unique_object)
                require(type(value) is dict)
                # This directory also holds the derived checkout requests.
                if 'request' not in value: continue
                require(set(value) == {'request', 'checkout'})
                request, checkout = value['request'], value['checkout']
                require(type(request) is dict and type(checkout) is dict)
                export = request.get('exportRequest', {})
                require(type(export) is dict)
                if request.get('role') != role or export.get('sourceRoot') != source: continue
                require(path.name == hashlib.sha256(encoded(request)).hexdigest() + '.json')
                require(type(request.get('schema')) is int and
                        (request['schema'] == 1 and request.get('mode') == 'admit' or
                         request['schema'] == 3 and request.get('mode') == 'renewal-admit'))
                if request['schema'] == 3: checkout_renewal_shape(request)
                owner_export_request(export)
                active_source = request.get('activeSourceSha256')
                require(type(active_source) is str and re.fullmatch('[a-f0-9]{64}', active_source),
                        'invalid owner checkout admission source')
                if active_source != policy['sourceSha256']:
                    require(admission is None, 'owner checkout admission is stale')
                    historical = True
                    continue
                require(request.get('uid') == policy['agents'][role]['uid'],
                        'owner checkout admission is stale')
                target = checkout_request(checkout, policy)
                require(checkout['schema'] == 5 and checkout['role'] == role
                        and checkout['targetUid'] == request['uid']
                        and checkout['checkoutId'] == request['checkoutId']
                        and checkout['activeSourceSha256'] == request['activeSourceSha256']
                        and checkout['reviewEngineSourceSha256'] == request['engineSourceSha256']
                        and checkout['ownerSnapshotSha256'] == request['expectedExportId']
                        and checkout['bundleSha256'] == request['expectedBundleSha256']
                        and all(checkout[key] == export[key] for key in ('repository', 'sourceRef', 'expectedCommit')),
                        'owner checkout admission binding differs')
                record = POLICY.parent / 'checkouts' / role / checkout['checkoutId'] / (target.name + '.json')
                completion_bytes = work_execution_read(record, limit=OWNER_REVIEW_REQUEST_LIMIT)
                complete = json.loads(completion_bytes, object_pairs_hook=unique_object)
                require(complete == {'request': checkout, 'sourceSha256': policy['sourceSha256'],
                                     'state': 'complete', 'reviewEngineSourceSha256': request['engineSourceSha256']},
                        'owner checkout admission is incomplete')
                context_binding = checkout_binding(request, checkout, binding_bytes, completion_bytes, target)
                if request['schema'] == 3:
                    checkout_renewal_entry(request, checkout, context_binding, complete, policy)
                else:
                    initial = record.parent / 'renewal.json'
                    if initial.exists():
                        instruction_delivery_entry(initial, request, checkout, context_binding, policy)
                matches.append((target, context_binding))
    require(len(matches) <= 1, 'owner checkout admission is ambiguous')
    if matches:
        if binding is not None: binding.update(matches[0][1])
        return matches[0][0]
    require(not historical, 'owner checkout admission is stale')
    require(admission is None, 'selected owner checkout admission does not match this role and source path')
    require(binding is None, 'Codex instruction context requires completed checkout admission')
    require('.worktrees' not in Path(relative).parts,
            'owner worktree requires completed reviewed checkout admission')
    return home(role) / 'revealfleet' / relative


def instruction_context_helper(root):
    # load()/review_runtime() has already verified this helper in the accepted
    # source manifest before it is imported. Never import from the checkout.
    import importlib.util
    path = root / 'shell/lib/codex-instruction-context.py'
    immutable(path)
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('revealfleet_codex_instruction_context', path)
    require(spec is not None and spec.loader is not None, 'reviewed instruction helper unavailable')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def instruction_context_consume(identifier):
    policy, root = load()
    kernel('codex', policy)
    require(type(identifier) is str, 'invalid instruction context selector')
    helper = instruction_context_helper(root)
    try: return helper.consume(identifier)
    except (helper.ContextDenied, OSError, ValueError, KeyError, UnicodeError) as error:
        raise Denied('Codex instruction context unavailable') from error


def checkout_transaction_limit(*values):
    require(all(len(encoded(value)) <= OWNER_REVIEW_REQUEST_LIMIT for value in values),
            'checkout transaction exceeds metadata bound')


def checkout_stage_bound():
    return {'device':2**64-1,'inode':2**64-1,'mode':0o644,'uid':2**64-1,'gid':2**64-1,'sha256':'f'*64}


def instruction_delivery_record(value, binding, policy_sha, *, complete=True):
    require(type(value) is dict and set(value) == {'schema', 'kind', 'state', 'requestSha256',
        'request', 'admissionBinding', 'instructionPolicySha256', 'targetIdentity', 'hookUpdate', 'hookStageIdentity'}
        and type(value['schema']) is int and value['schema'] == 1 and value['kind'] == 'instruction-policy'
        and value['state'] in ({'complete'} if complete else {'pending', 'complete'})
        and value['admissionBinding'] == binding and value['instructionPolicySha256'] == policy_sha)
    request = value['request']
    require(hashlib.sha256(encoded(request)).hexdigest() == value['requestSha256']
            and request['schema'] == 2 and request['mode'] == 'admit'
            and request['outerRequestSha256'] == binding['outerRequestSha256']
            and request['activeSourceSha256'] == binding['activeSourceSha256']
            and request['targetUid'] == binding['uid']
            and request['targetIdentity'] == value['targetIdentity']
            and request['hookUpdate'] == value['hookUpdate'])
    checkout_identity_shape(value['targetIdentity'])
    checkout_hook_projection_shape(value['hookUpdate'])
    require(value['hookUpdate']['beforeSourceSha256'] == request['beforeSourceSha256']
            and value['hookUpdate']['afterSourceSha256'] == binding['activeSourceSha256'])
    if value['hookStageIdentity'] is not None: checkout_hook_stage_shape(value['hookStageIdentity'])
    if complete: require(value['hookStageIdentity'] is not None)
    return value


def instruction_policy_delivery(request, expected, policy, helper, current_binding):
    fields = {'schema', 'kind', 'outerRequestSha256', 'ownerRelativeSource', 'activeSourceSha256',
              'reviewEngineSourceSha256', 'ownerSnapshotSha256', 'repository', 'targetUid', 'sources',
              'mode', 'beforeSourceSha256', 'targetIdentity', 'hookUpdate'}
    require(set(request) == fields and type(request['schema']) is int and request['schema'] == 2
            and request['mode'] in {'plan', 'admit'}
            and request['reviewEngineSourceSha256'] == request['activeSourceSha256'] == policy['sourceSha256'])
    require(request['beforeSourceSha256'] is None or type(request['beforeSourceSha256']) is str
            and re.fullmatch('[a-f0-9]{64}', request['beforeSourceSha256']))
    require(request['mode'] != 'plan' or request['targetIdentity'] is request['hookUpdate'] is None)
    base_request = {key: value for key,value in request.items() if key not in
                    {'mode', 'beforeSourceSha256', 'targetIdentity', 'hookUpdate'}}
    base_request['schema'] = 1
    directory = POLICY.parent / 'review-requests'
    outer_raw = work_execution_read(directory / (request['outerRequestSha256'] + '.json'), limit=OWNER_REVIEW_REQUEST_LIMIT)
    outer = json.loads(outer_raw, object_pairs_hook=unique_object)
    require(outer['request']['schema'] == 1 and outer['request']['mode'] == 'admit',
            'initial instruction delivery requires original completed checkout admission')
    checkout = outer['checkout']; target = checkout_request(checkout, policy)
    base = POLICY.parent / 'checkouts' / 'codex' / checkout['checkoutId']
    journal = base / 'renewal.json'
    previous_raw = work_execution_read(journal, limit=OWNER_REVIEW_REQUEST_LIMIT) if journal.exists() else None
    previous = json.loads(previous_raw, object_pairs_hook=unique_object) if previous_raw is not None else None
    replay = previous is not None and previous.get('kind') == 'instruction-policy' and previous.get('requestSha256') == expected
    require(previous is None or replay or previous.get('state') == 'complete', 'different checkout transaction pending')
    if replay:
        binding = previous['admissionBinding']
    else:
        binding = current_binding(request['ownerRelativeSource'], request['outerRequestSha256'])
    helper.binding_shape(binding)
    policy_bytes = work_execution_read(POLICY, limit=65536, mode=0o644)
    completion_path = base / (target.name + '.json')
    visible_path = INSTALL / 'checkout-receipts' / str(binding['uid']) / checkout['checkoutId'] / completion_path.name
    completion = work_execution_read(completion_path, limit=OWNER_REVIEW_REQUEST_LIMIT)
    def private_binding(relative, admission):
        require(relative == request['ownerRelativeSource'] and admission == binding['outerRequestSha256']
                and work_execution_read(POLICY, limit=65536, mode=0o644) == policy_bytes
                and hashlib.sha256(outer_raw).hexdigest() == binding['bindingRecordSha256']
                and work_execution_read(directory / (admission + '.json'), limit=OWNER_REVIEW_REQUEST_LIMIT) == outer_raw
                and hashlib.sha256(completion).hexdigest() == binding['completionRecordSha256']
                and work_execution_read(completion_path, limit=OWNER_REVIEW_REQUEST_LIMIT) == completion
                and work_execution_read(visible_path, limit=OWNER_REVIEW_REQUEST_LIMIT, mode=0o440, gid=binding['uid']) == completion
                and binding['activeSourceSha256'] == policy['sourceSha256'] and binding['uid'] == policy['agents']['codex']['uid']
                and binding['target'] == str(target), 'instruction delivery binding changed')
        return binding
    plan = helper.provision_plan(base_request, policy, private_binding)
    policy_sha = hashlib.sha256(plan['snapshot_bytes']).hexdigest()
    destination = helper.policy_path(binding, POLICY.parent)
    if destination.exists():
        require(work_execution_read(destination, limit=helper.MAX_POLICY, mode=0o644) == plan['snapshot_bytes'],
                'existing instruction policy semantics differ')
    child_request = {'engineSourceSha256': policy['sourceSha256'], 'role':'codex', 'uid':binding['uid'],
                     'checkoutId':checkout['checkoutId']}
    identity = checkout_renewal_identity(child_request, checkout, policy)
    try:
        hook_update = request['hookUpdate'] if replay else checkout_instruction_hooks(
            child_request, checkout, policy, 'plan', identity=identity, before_source=request['beforeSourceSha256'])
    except CheckoutHookBlocked as error:
        if request['mode'] != 'plan': raise
        return {'status':'instruction-policy-blocked','missingPrerequisite':'managed-git-hooks',
                'hookState':error.state,'accessGranted':False}
    if request['mode'] == 'plan':
        admission = {**request, 'mode':'admit', 'targetIdentity':identity, 'hookUpdate':hook_update,
                     'beforeSourceSha256':hook_update['beforeSourceSha256']}
        return {'status':'instruction-policy-planned','admission':admission,
                'admissionRequestSha256':hashlib.sha256(encoded(admission)).hexdigest(), 'accessGranted':False}
    require(request['targetIdentity'] == identity and request['hookUpdate'] == hook_update)
    pending = {'schema':1,'kind':'instruction-policy','state':'pending','requestSha256':expected,
        'request':request,'admissionBinding':binding,'instructionPolicySha256':policy_sha,
        'targetIdentity':identity,'hookUpdate':hook_update,
        'hookStageIdentity':previous.get('hookStageIdentity') if replay else None}
    final = {**pending,'state':'complete'}
    checkout_transaction_limit(pending,final,{**final,'hookStageIdentity':checkout_stage_bound()})
    if replay:
        instruction_delivery_record(previous,binding,policy_sha,complete=False)
        require(previous in (pending,final))
    else:
        if previous_raw is not None:
            path,raw = checkout_renewal_history(previous_raw);publish(path,raw,0o600)
            replace_published(journal,encoded(pending),hashlib.sha256(previous_raw).hexdigest())
        else:publish(journal,encoded(pending),0o600)
    result = helper.provision(base_request,policy,private_binding,
        reader=lambda path,limit,mode=0o644:work_execution_read(path,limit=limit,mode=mode),
        publish=publish,ensure_dir=ensure_dir,policy_dir=POLICY.parent)
    if pending['hookStageIdentity'] is None:
        stage = checkout_instruction_hooks(child_request,checkout,policy,'stage',identity=identity,
            before_source=request['beforeSourceSha256'],hook_update=hook_update,request_sha=expected)
        staged={**pending,'hookStageIdentity':stage}
        replace_published(journal,encoded(staged),hashlib.sha256(encoded(pending)).hexdigest())
        pending=staged;final={**pending,'state':'complete'}
    require(published_replay(journal,encoded(final if replay and previous['state']=='complete' else pending),0o600,gid=0))
    operations = ('inspect',) if replay and previous['state'] == 'complete' else ('apply','verify')
    for operation in operations:
        checkout_instruction_hooks(child_request,checkout,policy,operation,identity=identity,
            before_source=request['beforeSourceSha256'],hook_update=hook_update,
            stage=pending['hookStageIdentity'],request_sha=expected)
    private_binding(request['ownerRelativeSource'],request['outerRequestSha256'])
    require(checkout_renewal_identity(child_request,checkout,policy)==identity)
    replace_published(journal,encoded(final),hashlib.sha256(encoded(pending)).hexdigest())
    return {**result,'status':'instruction-policy-delivery-complete','requestSha256':expected,
            'gitHooksPathChanged':hook_update['beforeSha256']!=hook_update['afterSha256']}


def instruction_policy_provision(request_path, expected):
    require(os.getuid() == os.geteuid() == 0, 'root policy provision required')
    policy, root = load()
    require(os.environ.get('SUDO_UID') == str(policy['operatorUid']),
            'authenticated operator required for policy provision')
    helper = instruction_context_helper(root)
    require(type(expected) is str and re.fullmatch('[a-f0-9]{64}', expected),
            'invalid policy request digest')
    request_path = Path(request_path)
    owner_fleet = Path(policy['operatorHome']) / 'revealfleet'
    require(request_path.is_absolute() and '..' not in request_path.parts
            and request_path.is_relative_to(owner_fleet),
            'policy request must be owner-custodied')
    data = candidate_read(request_path.parent, request_path.name,
                          limit=helper.MAX_PROVISION_REQUEST)
    require(hashlib.sha256(data).hexdigest() == expected,
            'policy request bytes differ from reviewed digest')
    request = json.loads(data, object_pairs_hook=unique_object)
    require(type(request) is dict and type(request.get('schema')) is int and request['schema'] in {1,2})
    if request['schema'] == 1:
        return {'status':'instruction-policy-plan-required','requiredSchema':2,'requiredMode':'plan',
                'installationChanged':False,'accessGranted':False}
    def current_binding(relative, admission):
        current, _ = load()
        require(current['sourceSha256'] == policy['sourceSha256']
                and current['agents']['codex']['uid'] == policy['agents']['codex']['uid'],
                'runtime changed during policy publication')
        binding = {}
        entry_checkout('codex', relative, current, admission, binding=binding)
        return binding
    try:
        # Existing source CAS and checkout provisioning use this same lock.
        # Keep policy bytes and active-source/completion rechecks in one window.
        with immutable(POLICY.parent / 'provision.lock').open('rb') as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            manifest = work_execution_json(POLICY, limit=65536, mode=0o644)
            dispatch = 'shell/lib/codex-hook-dispatch.py'
            require(manifest['policy']['sourceSha256'] == policy['sourceSha256']
                    and dispatch in manifest['files']
                    and digest(immutable(root / dispatch)) == manifest['files'][dispatch],
                    'accepted Git hook dispatch source unavailable')
            require(data == encoded(request))
            return instruction_policy_delivery(request, expected, policy, helper, current_binding)
    except (helper.ContextDenied, OSError, ValueError, KeyError, UnicodeError) as error:
        raise Denied('Codex instruction policy provision refused') from error


def enter(role, relative, args):
    require(os.getuid() == 0 and os.geteuid() == 0 and role in ROLES)
    policy, root = load()
    # Root is trusted; sudo's authenticated caller metadata must match the
    # configured operator. The agent has neither sudo membership nor a grant.
    if 'SUDO_UID' in os.environ:
        require(os.environ['SUDO_UID'] == str(policy['operatorUid']))
    admission = None
    if args[:1] == ['--review-admission']:
        require(len(args) >= 2, 'reviewed checkout admission digest required')
        admission, args = args[1], args[2:]
    # First accepted instruction path is an explicitly admitted cwd start.
    # The shell's later target selection must not change this root decision.
    if role == 'codex':
        require(admission is not None, 'explicit completed checkout admission required')
        require(args == [], 'Codex resume, switch, worktree and argv start require separate binding')
    binding = {} if role == 'codex' else None
    target = entry_checkout(role, relative, policy, admission, binding=binding)
    env = environment(policy, role)
    uid = policy['agents'][role]['uid']
    for descriptor in range(3):
        info = os.fstat(descriptor)
        access = fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_ACCMODE
        require(not stat.S_ISREG(info.st_mode) or info.st_uid == uid or access == os.O_WRONLY)
    # Environment scrubbing alone does not close already-open owner stores or
    # credential sockets. Preserve only the interactive standard streams.
    # Enumerate actual descriptors: a caller may lower its limits after opening
    # a high-numbered credential FD, so the current soft limit is insufficient.
    for descriptor in os.listdir('/proc/self/fd'):
        if int(descriptor) >= 3:
            try:
                os.close(int(descriptor))
            except OSError:
                pass  # The enumeration directory FD has already closed.
    # Walk without symlinks, retain the directory, and enter that same
    # directory object only after dropping authority. A renamed private path
    # cannot redirect a root chdir or substitute another principal's checkout.
    directory = SimpleNamespace(fd=None)
    directory.fd = review_open_directory(target, uid)
    try:
        if role == 'codex':
            if binding:
                admitted = work_execution_json(POLICY.parent / 'review-requests' /
                    (binding['outerRequestSha256'] + '.json'), limit=OWNER_REVIEW_REQUEST_LIMIT)
                if admitted['request']['schema'] == 3:
                    retained = os.fstat(directory.fd)
                    identity = admitted['request']['targetIdentity']
                    require((retained.st_dev, retained.st_ino) == (identity['device'], identity['inode']),
                            'renewed target changed before instruction context')
            helper = instruction_context_helper(root)
            manifest_bytes = work_execution_read(POLICY, limit=65536, mode=0o644)
            manifest = json.loads(manifest_bytes, object_pairs_hook=unique_object)
            try:
                env['REVEALFLEET_LAUNCH_CONTEXT'] = helper.prepare(
                    binding, directory.fd, manifest_bytes,
                    manifest['files']['shell/bin/rfx.sh'],
                    manifest['files']['shell/lib/codex-instruction-context.py'],
                    reader=lambda path, limit, mode=0o644: work_execution_read(path, limit=limit, mode=mode),
                    publish=publish, ensure_dir=ensure_dir)
            except (helper.ContextDenied, OSError, ValueError, KeyError, UnicodeError) as error:
                raise Denied('Codex instruction context unavailable') from error
        drop_identity(uid)
        os.fchdir(directory.fd)
    except BaseException as error:
        try: work_close_descriptors(directory, ('fd',))
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise
    work_close_descriptors(directory, ('fd',))
    os.execve('/bin/bash', ['/bin/bash', str(root / 'shell/bin' / ROLES[role]), *args], env)


def guard(role, launcher, args, verify=False):
    require(sys.platform == 'linux' and role in ROLES)
    policy, root = load()
    launcher = Path(launcher).resolve()
    accepted = [root / 'shell/bin' / ROLES[role], Path('/usr/local/bin') / ROLES[role]]
    require(launcher in accepted, 'launcher is not an accepted installed artifact; use the bootstrap-managed command')
    immutable(launcher)
    require(digest(launcher) == source_files(root)['shell/bin/' + ROLES[role]])
    if os.getuid() == policy['agents'][role]['uid']:
        kernel(role, policy)
        return
    require(not verify)
    require(os.getuid() == policy['operatorUid'])
    operator_fleet = Path(policy['operatorHome']) / 'revealfleet'
    relative = Path.cwd().relative_to(operator_fleet)
    clean = {'PATH': PATH, 'LANG': 'C.UTF-8'}
    command = ['/usr/bin/python3', '-I', str(BROKER), 'enter', role, str(relative), *args]
    if os.getuid() == 0:
        os.execve(command[0], command, clean)
    else:
        os.execve('/usr/bin/sudo', ['/usr/bin/sudo', '-n', '--', *command], clean)


def ensure_dir(path, uid=0, mode=0o755, gid=None):
    path = Path(path)
    gid = uid if gid is None else gid
    if not path.exists():
        immutable(path.parent)
        if uid == 0:
            # Publish final root custody only after ownership and modes are
            # durable. A death before rename leaves no incompatible final dir.
            stage = Path(tempfile.mkdtemp(prefix='.revealfleet-directory-', dir=path.parent))
            original = stage.lstat(); pending = True; failure = None
            try:
                os.chown(stage, uid, gid); stage.chmod(mode); sync_directory(stage)
                libc = ctypes.CDLL(None, use_errno=True)
                result = libc.renameat2(-100, os.fsencode(stage), -100, os.fsencode(path), 1)
                if result == 0: pending = False  # The old name no longer belongs to us.
                require(result == 0 or ctypes.get_errno() == 17)
                sync_directory(path.parent)
            except BaseException as error:
                failure = error
                raise
            finally:
                if pending:
                    try:
                        named = stage.lstat()
                        require((named.st_dev, named.st_ino) == (original.st_dev, original.st_ino),
                                'directory staging identity changed; retained')
                        stage.rmdir()
                    except BaseException as cleanup:
                        if failure is not None: raise WorkResourceError((failure, cleanup)) from cleanup
                        raise
        else:
            path.mkdir(mode=mode)
            os.chown(path, uid, gid)
            os.chmod(path, mode)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_gid == gid
            and info.st_mode & 0o7777 == mode)


def published_replay(path, data, mode, *, gid=None):
    immutable(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode)
        require(gid is None or info.st_gid == gid)
        with os.fdopen(os.dup(fd), 'rb') as stream: existing = stream.read(len(data) + 1)
        if existing != data: return False
        os.fsync(fd)
    finally: os.close(fd)
    sync_directory(path.parent)
    return True


def publish(path, data, mode=0o644, replace_code=False, *, gid=None):
    require(gid is None or type(gid) is int and 0 <= gid < 2**31)
    immutable(path.parent)
    if path.exists():
        if published_replay(path, data, mode, gid=gid): return
        require(replace_code and not POLICY.exists() and path in {BROKER, *[Path('/usr/local/bin') / name for name in (*ROLES.values(), *HELPERS)]})
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        original = os.fstat(stream.fileno()); pending = True; failure = None
        try:
            if gid is not None: os.fchown(stream.fileno(), 0, gid)
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            if replace_code and path.exists():
                os.replace(temporary, path)  # Reviewed fixed code only, before policy activation.
                pending = False
            else:
                # Link/unlink publication can strand an ambiguous multi-link
                # record on process death. Atomic rename is required, no fallback.
                libc = ctypes.CDLL(None, use_errno=True)
                if libc.renameat2(-100, os.fsencode(temporary), -100, os.fsencode(path), 1) != 0:
                    error = ctypes.get_errno()
                    if error == 17:  # Concurrent exact publication is replay, never replacement.
                        require(published_replay(path, data, mode, gid=gid), 'publication collision differs from exact bytes')
                    else: raise OSError(error, 'atomic no-replace publication failed')
                else: pending = False
        except BaseException as error:
            failure = error
            raise
        finally:
            if pending:
                try:
                    named = temporary.lstat()
                    require((named.st_dev, named.st_ino) == (original.st_dev, original.st_ino),
                            'publication staging identity changed; retained')
                    temporary.unlink()
                except BaseException as cleanup:
                    if failure is not None: raise WorkResourceError((failure, cleanup)) from cleanup
                    raise
    sync_directory(path.parent)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate JSON object member')
        value[key] = item
    return value


def work_read_regular_descriptor(fd, limit, *, deadline=None, consumer=None):
    """Bounded bytes from a borrowed regular FD; no lookup or ownership change."""
    require(type(fd) is int and fd >= 0 and type(limit) is int and limit >= 0)
    require(deadline is None or type(deadline) in {int, float} and 0 < deadline < float('inf'))
    if deadline is not None: require(time.monotonic() < deadline, 'regular read deadline exhausted')
    require(stat.S_ISREG(os.fstat(fd).st_mode))
    if deadline is not None: require(time.monotonic() < deadline, 'regular read deadline exhausted')
    require(consumer is None or callable(consumer))
    data = bytearray(); total=0
    while True:
        if deadline is not None: require(time.monotonic() < deadline, 'regular read deadline exhausted')
        part = os.read(fd, min(16384, limit + 1 - total))
        if deadline is not None: require(time.monotonic() < deadline, 'regular read deadline exhausted')
        if not part: break
        total+=len(part)
        require(total <= limit, 'regular metadata exceeds limit')
        if consumer is None:data.extend(part)
        else:consumer(part)
    return bytes(data) if consumer is None else None


def candidate_read(root, name, limit=None, *, consumer=None, expected=None, deadline=None):
    # Candidates are mutable. Open every component without following links;
    # only bytes matching the reviewed manifest become immutable root code.
    path = Path(root) / name
    require(path.is_absolute() and '..' not in path.parts)
    require(limit is None or type(limit) is int and limit >= 0)
    require(deadline is None or type(deadline) in {int,float} and 0 < deadline < float('inf'))
    def budget():
        if deadline is not None:require(time.monotonic()<deadline,'candidate read deadline exhausted')
    budget()
    read_options={} if deadline is None else {'deadline':deadline}
    resources = SimpleNamespace(directory=None, leaf=None)
    resources.directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        budget()
        for part in path.parts[1:-1]:
            budget()
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=resources.directory)
            previous, resources.directory = resources.directory, child
            os.close(previous)  # Already detached; never retry after EINTR.
            budget()
        resources.leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                 dir_fd=resources.directory)
        budget()
        if expected is not None:require(checkout_input_fingerprint(os.fstat(resources.leaf))==checkout_input_fingerprint(expected))
        if consumer is None:
            data = work_read_regular_descriptor(resources.leaf, sys.maxsize if limit is None else limit,**read_options)
        else:
            data = work_read_regular_descriptor(resources.leaf, sys.maxsize if limit is None else limit,consumer=consumer,**read_options)
        budget()
        if expected is not None:
            require(checkout_input_fingerprint(os.fstat(resources.leaf))==checkout_input_fingerprint(expected)
                    and checkout_input_fingerprint(os.stat(path.name,dir_fd=resources.directory,follow_symlinks=False))==checkout_input_fingerprint(expected))
    except BaseException as error:
        try: work_close_descriptors(resources, ('leaf', 'directory'))
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise
    work_close_descriptors(resources, ('leaf', 'directory'))
    budget()
    return data


def preparation_plan(operator_uid, candidates):
    require(len(candidates) == 5 and operator_uid == os.getuid())
    operator = pwd.getpwuid(operator_uid)
    source = Path(__file__).resolve().parents[2]
    profiles = {}
    for offset, (role, path) in enumerate(zip(ROLES, candidates[:3])):
        root = Path(path).resolve(strict=True)
        files = candidate_files(root)
        executable = 'bin/codex' if role == 'codex' else root.name
        require(executable in files and 'sha256' in files[executable])
        uid = 19011 + offset
        try:
            existing = pwd.getpwuid(uid)
            require(existing.pw_name == 'revealfleet-' + role)
        except KeyError:
            pass
        profiles[role] = {'uid': uid, 'root': str(root), 'files': files,
                          'executable': executable,
                          'provenance': 'Reviewed local vendor candidate; complete manifest pinned in preparation request. Upstream authenticity is a separate evidence claim.'}
    tools = {}
    for name, path in zip(('revvault', 'node'), candidates[3:]):
        tool = Path(path).resolve(strict=True)
        tools[name] = {'path': str(tool), 'sha256': digest(tool),
                       'provenance': 'Reviewed local release executable; no operator data or credentials imported.'}
    request = {'schema': 1, 'operatorUid': operator_uid, 'operatorHome': operator.pw_dir,
            'operatorHomeMode': stat.S_IMODE(Path(operator.pw_dir).lstat().st_mode),
            'sourceRoot': str(source), 'sourceFiles': source_files(source), 'agents': profiles,
            'tools': tools}
    if POLICY.exists():
        current = json.loads(immutable(POLICY).read_text())['policy']
        require(current['operatorUid'] == operator_uid and current['operatorHome'] == operator.pw_dir)
        if current['sourceSha256'] != source_digest(request['sourceFiles']):
            request['previousSourceSha256'] = current['sourceSha256']
    return request


def source_policy_identity(before, after, rollback=False):
    """Source custody may add explicit tool pins, never rotate them or identities."""
    left = {k: v for k, v in before.items() if k != 'sourceSha256'}
    right = {k: v for k, v in after.items() if k != 'sourceSha256'}
    if before['schema'] == 2 and after['schema'] == 3 and not rollback:
        require({**left, 'schema': 3, 'tools': after['tools']} == right)
    elif before['schema'] == 3 and after['schema'] == 2 and rollback:
        require({**right, 'schema': 3, 'tools': before['tools']} == left)
    elif before['schema'] == 3 and after['schema'] == 4 and not rollback:
        tool_bindings(before['tools']); tool_bindings(after['tools'], 4)
        require({**left, 'schema': 4, 'tools': after['tools']} == right
                and {k: after['tools'][k] for k in TOOLS} == before['tools'])
    elif before['schema'] == 4 and after['schema'] == 3 and rollback:
        tool_bindings(before['tools'], 4); tool_bindings(after['tools'])
        require({**right, 'schema': 4, 'tools': before['tools']} == left
                and {k: before['tools'][k] for k in TOOLS} == after['tools'])
    else:
        require(left == right)


def _source_tool_payloads(root, files):
    """Capture complete source bytes and bind every byte to the admitted map."""
    require(source_files(root) == files)
    payloads = {name: candidate_read(root, name) for name in files}
    require(all(hashlib.sha256(payloads[name]).hexdigest() == sha for name, sha in files.items()))
    return payloads


def _source_tool_chain(payload):
    """Conservative finite compatibility comparison; never execute target code."""
    require(type(payload) is bytes and len(payload) <= 1024 * 1024)
    try:
        tree = ast.parse(payload)
    except (SyntaxError, ValueError, RecursionError) as error:
        raise Denied('source tool compatibility syntax refused') from error
    pending = [(tree, 0)]; count = 0
    while pending:
        node, depth = pending.pop(); count += 1
        require(count <= 200000 and depth <= 128, 'source tool compatibility AST budget')
        pending.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
    functions = {'validate_input', 'tool_bindings', 'open_reviewed_tool',
                 'open_reviewed_native_tool', 'immutable'}
    constants = {'TOOLS', 'MANAGER_TOOLS', 'VALIDATION_TOOLS'}
    names = functions | constants
    selected = {}
    for statement in tree.body:
        declared = None
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)) and statement.name in functions:
            require(isinstance(statement, ast.FunctionDef))
            declared = statement.name
        elif isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target = statement.targets[0]
            if isinstance(target, ast.Name) and target.id in constants:
                declared = target.id
        if declared is not None:
            require(declared not in selected, 'duplicate source tool owner')
            selected[declared] = ast.dump(statement, include_attributes=False)
        # No additional module-evaluated reference may alias or mutate these
        # owners. Class suites execute at definition time; function bodies do
        # not. This deliberately refuses even harmless extra module-level uses.
        pending = [statement]
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                require(node.name not in names or node is statement and declared == node.name,
                        'rebound source tool owner')
                for field, value in ast.iter_fields(node):
                    if field == 'body' and not isinstance(node, ast.ClassDef): continue
                    if isinstance(value, ast.AST): pending.append(value)
                    elif isinstance(value, list): pending.extend(child for child in value if isinstance(child, ast.AST))
                continue
            if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
                require(node.name not in names, 'rebound source tool owner')
            if isinstance(node, ast.MatchMapping):
                require(node.rest not in names, 'rebound source tool owner')
            if isinstance(node, ast.Name) and node.id in names:
                require(isinstance(statement, ast.Assign) and declared == node.id
                        and node is statement.targets[0], 'rebound source tool owner')
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                require(all((alias.asname or alias.name.split('.')[0]) not in names
                            and alias.name != '*' for alias in node.names), 'imported source tool owner')
            pending.extend(ast.iter_child_nodes(node))
    require(set(selected) == names, 'missing source tool owner')
    return selected


def _source_tool_compatibility(policy, target, reference):
    if policy['schema'] in {3, 4}:
        require(_source_tool_chain(target['shell/lib/agent-runtime.py']) ==
                _source_tool_chain(reference['shell/lib/agent-runtime.py']),
                'target source tool custody semantics differ')


def source_preparation_plan(rollback=None, tools=None):
    """Read-only plan for existing custody; never discovers or installs vendors."""
    require(os.getuid() == os.geteuid() == 0)
    require(not UPGRADE.exists(), 'resume the exact pending source request')
    current = json.loads(immutable(POLICY).read_bytes())
    validate_input(current['policy'])
    engine = Path(__file__).resolve().parents[2]
    engine_files = source_files(engine)
    engine_sha = source_digest(engine_files)
    engine_payloads = _source_tool_payloads(engine, engine_files)
    transport = immutable(SUDOERS).read_bytes()
    if rollback is None:
        require(not UPGRADE.exists(), 'resume the exact pending source request')
        files = source_files(engine)
        after = {**current, 'policy': {**current['policy'], 'sourceSha256': source_digest(files)},
                 'files': files}
        if tools is not None:
            schema = 4 if type(tools) is dict and set(tools) == set(TOOLS) | set(MANAGER_TOOLS) else 3
            tool_bindings(tools, schema)
            after['policy'] = {**after['policy'], 'schema': schema, 'tools': tools}
            source_policy_identity(current['policy'], after['policy'])
            validate_input(after['policy'])
        require(after != current, 'source already active')
        require(transport in known_transports(current['policy']))
        target = engine
        target_transport = transport_policy(after['policy'])
    else:
        require(tools is None, 'rollback accepts only the exact forward receipt')
        require(type(rollback) is str and re.fullmatch(r'[a-f0-9]{64}', rollback))
        receipt_path = POLICY.parent / 'source-transitions' / (rollback + '.json')
        receipt_data = immutable(receipt_path).read_bytes()
        require(hashlib.sha256(receipt_data).hexdigest() == rollback)
        receipt = json.loads(receipt_data)
        require(receipt['status'] == 'complete' and receipt['request']['direction'] == 'forward')
        original = receipt['request']
        require(current == original['after'] and engine_sha == original['engineSourceSha256'],
                'rollback is stale or reviewed recovery engine differs')
        require(transport == base64.b64decode(original['afterTransport'], validate=True))
        after = original['before']
        target = INSTALL / 'agent-runtime' / after['policy']['sourceSha256']
        target_transport = base64.b64decode(original['beforeTransport'], validate=True)
    require(source_digest(after['files']) == after['policy']['sourceSha256'])
    _source_tool_compatibility(after['policy'], _source_tool_payloads(target, after['files']), engine_payloads)
    request = {'schema': 1, 'mode': 'source-only', 'direction': 'rollback' if rollback else 'forward',
               'transitionNonce': os.urandom(32).hex(), 'engineSourceSha256': engine_sha, 'sourceRoot': str(target), 'sourceFiles': after['files'],
               'before': current, 'after': after, 'beforeTransport': base64.b64encode(transport).decode(),
               'afterTransport': base64.b64encode(target_transport).decode(), 'rollbackOf': rollback}
    return request


def source_effects():
    return [(BROKER, 'shell/lib/agent-runtime.py'),
            *[(Path('/usr/local/bin') / name, 'shell/bin/' + name) for name in (*ROLES.values(), *HELPERS)]]


LIFECYCLE_MODE = 'registered-lifecycle-code'
LIFECYCLE_LIMIT = 128 * 1024
LIFECYCLE_SLOTS = {'work-services': 'revealfleet-work-services', 'daemon': 'revdev-daemon'}


def lifecycle_code_helper_path(sha):
    require(type(sha) is str and re.fullmatch('[a-f0-9]{64}',sha))
    return INSTALL/'work-service-helpers'/sha/'work-services.py'


def lifecycle_code_wrapper(sha):
    path=lifecycle_code_helper_path(sha)
    return ('#!/bin/sh\nexec /usr/bin/python3 -I '+str(path)+' "$@"\n').encode()


def lifecycle_code_helper_row(body):
    require(type(body) is bytes and 0<len(body)<=LIFECYCLE_LIMIT)
    return {'sha256':hashlib.sha256(body).hexdigest(),'mode':0o444,
            'bytesBase64':base64.b64encode(body).decode()}


def lifecycle_code_helper_bytes(row):
    require(type(row) is dict and set(row)=={'sha256','mode','bytesBase64'}
            and type(row['mode']) is int and row['mode']==0o444
            and type(row['sha256']) is str and re.fullmatch('[a-f0-9]{64}',row['sha256'])
            and type(row['bytesBase64']) is str and len(row['bytesBase64'])<=4*((LIFECYCLE_LIMIT+2)//3))
    body=base64.b64decode(row['bytesBase64'],validate=True)
    require(lifecycle_code_helper_row(body)==row)
    return body


def lifecycle_code_helper_read(sha):
    path=immutable(lifecycle_code_helper_path(sha));info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o444)
    body=candidate_read(path.parent,path.name,limit=LIFECYCLE_LIMIT,expected=info)
    require(hashlib.sha256(body).hexdigest()==sha)
    return body


def lifecycle_code_helpers(request, *, publish_after=False):
    if request['slot']!='work-services':return
    # Before custody must exist even during interrupted replay or rollback.
    # Never reconstruct missing authority from caller-supplied prior bytes.
    before=lifecycle_code_helper_bytes(request['helperBefore'])
    after=lifecycle_code_helper_bytes(request['helperAfter'])
    require(lifecycle_code_helper_read(request['helperBefore']['sha256'])==before)
    if publish_after:
        require(request['direction']=='forward')
        path=lifecycle_code_helper_path(request['helperAfter']['sha256'])
        ensure_dir(path.parent.parent);ensure_dir(path.parent)
        publish(path,after,0o444)
    require(lifecycle_code_helper_read(request['helperAfter']['sha256'])==after)


def lifecycle_code_daemon(request):
    root = INSTALL / 'work-artifacts/operators' / str(request['operatorUid']) / request['artifactRequestSha256'] / 'runtime'
    return ('#!/usr/bin/bash\nset -euo pipefail\nexec ' + shlex.quote(str(root / 'bin/node')) + ' ' +
            shlex.quote(str(root / 'package/dist/cli.js')) + ' \"$@\"\n').encode()


def lifecycle_code_plan(source,engine_sha,helper_sha,policy_sha,before_sha, *, slot='work-services'):
    """Ordinary data rendering; never acquire root or execute payloads."""
    for value in (engine_sha,helper_sha,policy_sha,before_sha):
        require(type(value) is str and re.fullmatch('[a-f0-9]{64}',value))
    require(slot in LIFECYCLE_SLOTS)
    uid=os.getuid();operator=account('operator',uid) if slot=='daemon' else pwd.getpwuid(uid)
    require(uid==os.geteuid()!=0 and os.getgid()==operator.pw_gid)
    executing=Path(__file__)
    root=load()[1] if executing==BROKER else executing.resolve().parents[2]
    require(source_digest(source_files(root))==engine_sha)
    raw=candidate_read(POLICY.parent,POLICY.name,limit=LIFECYCLE_LIMIT)
    require(hashlib.sha256(raw).hexdigest()==policy_sha)
    policy=json.loads(raw)['policy']
    require(policy['operatorUid']==uid and policy['operatorHome']==operator.pw_dir)
    request={'schema':2 if slot=='work-services' else 1,'mode':LIFECYCLE_MODE,'direction':'forward','slot':slot,
        'engineSourceSha256':engine_sha,'policySha256':policy_sha,'operatorUid':uid,'operatorGid':operator.pw_gid,
        'operatorHome':operator.pw_dir,'transitionNonce':secrets.token_hex(32),'rollbackOf':None}
    if slot=='daemon':
        require(type(source) is str and re.fullmatch('[a-f0-9]{64}',source))
        request.update(artifactRequestSha256=source,artifactReceiptSha256=helper_sha)
        request['before']={'mode':0o777,'sha256':before_sha}
        request['after']={'mode':0o755}
        lifecycle_code_artifact(request,policy,deadline=time.monotonic()+60)
    resources=SimpleNamespace(parent=None)
    try:
        resources.parent=review_open_directory(Path(operator.pw_dir)/'.local/bin',uid)
        before,identity=lifecycle_code_read(request,resources.parent,with_info=True,capture=True)
        if slot=='daemon':after=lifecycle_code_daemon(request)
        else:
            # The operator slot remains a fixed launcher, never mutable helper
            # code. Only the exact maintained digest-path spelling is admitted.
            match=re.fullmatch(rb'#!/bin/sh\nexec /usr/bin/python3 -I '+
                re.escape(os.fsencode(INSTALL))+rb'/work-service-helpers/([a-f0-9]{64})/work-services.py "\$@"\n',before)
            require(match is not None,'installed helper launcher is not immutable custody')
            previous_sha=match[1].decode()
            require(before==lifecycle_code_wrapper(previous_sha))
            request['helperBefore']=lifecycle_code_helper_row(lifecycle_code_helper_read(previous_sha))
            path=Path(source);helper=candidate_read(path.parent,path.name,limit=LIFECYCLE_LIMIT)
            require(hashlib.sha256(helper).hexdigest()==helper_sha)
            request['helperAfter']=lifecycle_code_helper_row(helper)
            after=lifecycle_code_wrapper(helper_sha)
        require(hashlib.sha256(before).hexdigest()==before_sha and before!=after and 0<len(after)<=LIFECYCLE_LIMIT)
    except BaseException as error:
        try:work_close_descriptors(resources,('parent',))
        except BaseException as cleanup:raise WorkResourceError((error,cleanup)) from cleanup
        raise
    work_close_descriptors(resources,('parent',))
    for key,body in [('before',before),('after',after)]:
        mode=stat.S_IMODE(identity[2]) if key=='before' else 0o755
        request[key]={'sha256':hashlib.sha256(body).hexdigest(),'mode':mode,'bytesBase64':base64.b64encode(body).decode()}
    lifecycle_code_shape(request)
    print(json.dumps(request,sort_keys=True,indent=2))


def lifecycle_code_artifact(request,policy, *, deadline):
    root,artifact,receipt_sha=work_artifact_operator_custody(request['artifactRequestSha256'],policy,deadline=deadline)
    require(receipt_sha==request['artifactReceiptSha256'] and artifact['operatorUid']==request['operatorUid']
            and artifact['operatorGid']==request['operatorGid'])
    for name in ('runtime/bin/node','runtime/package/dist/cli.js'):
        row=artifact['files'].get(name)
        require(type(row) is dict and set(row)=={'mode','sha256'} and row['mode']==0o550,
                'daemon launcher requires admitted executable Node and CLI entries')
    return root


def lifecycle_code_shape(request):
    require(type(request) is dict and set(request) == {'schema', 'mode', 'direction',
        'engineSourceSha256', 'policySha256', 'operatorUid', 'operatorGid', 'operatorHome',
        'transitionNonce', 'slot', 'before', 'after', 'rollbackOf'} |
        ({'artifactRequestSha256', 'artifactReceiptSha256'} if request.get('slot') == 'daemon' else {'helperBefore','helperAfter'}))
    require(type(request['schema']) is int and request['schema'] == (1 if request['slot']=='daemon' else 2) and request['mode'] == LIFECYCLE_MODE
            and type(request['slot']) is str and request['slot'] in LIFECYCLE_SLOTS
            and request['direction'] in {'forward', 'rollback'})
    for key in ('engineSourceSha256','policySha256','transitionNonce',
                *(('artifactRequestSha256','artifactReceiptSha256') if request['slot']=='daemon' else ())):
        require(type(request[key]) is str and re.fullmatch('[a-f0-9]{64}',request[key]))
    for key in ('operatorUid','operatorGid'):
        require(type(request[key]) is int and 0 < request[key] < 2**31)
    operator = account('operator',request['operatorUid']) if request['slot']=='daemon' else pwd.getpwuid(request['operatorUid'])
    require(operator.pw_gid == request['operatorGid'] and operator.pw_dir == request['operatorHome'])
    payloads = []
    for key in ('before','after'):
        row = request[key]
        require(type(row) is dict and set(row) == {'sha256','mode','bytesBase64'}
                and type(row['mode']) is int and row['mode'] in ({0o755,0o777} if request['slot']=='daemon' else {0o755})
                and type(row['sha256']) is str and re.fullmatch('[a-f0-9]{64}',row['sha256'])
                and type(row['bytesBase64']) is str and len(row['bytesBase64']) <= 4*((LIFECYCLE_LIMIT+2)//3))
        body = base64.b64decode(row['bytesBase64'],validate=True)
        require(0 < len(body) <= LIFECYCLE_LIMIT and hashlib.sha256(body).hexdigest() == row['sha256']
                and base64.b64encode(body).decode() == row['bytesBase64'])
        if row['mode']==0o777:require(len(body)<=4096 and b'\x00' not in body)
        payloads.append(body)
    if request['slot']=='daemon':
        key='after' if request['direction']=='forward' else 'before'
        require(request[key]['mode']==0o755 and base64.b64decode(request[key]['bytesBase64'])==lifecycle_code_daemon(request))
    else:
        for key,helper_key in [('before','helperBefore'),('after','helperAfter')]:
            lifecycle_code_helper_bytes(request[helper_key])
            require(base64.b64decode(request[key]['bytesBase64'])==lifecycle_code_wrapper(request[helper_key]['sha256']),
                    'lifecycle helper launcher differs from immutable binding')
    require(payloads[0] != payloads[1])
    require(request['rollbackOf'] is None if request['direction']=='forward' else
            type(request['rollbackOf']) is str and re.fullmatch('[a-f0-9]{64}',request['rollbackOf']))
    return operator, payloads


def lifecycle_code_parent(request, resources):
    operator,_ = lifecycle_code_shape(request)
    immutable(Path(operator.pw_dir).parent)
    resources.home = review_open_directory(Path(operator.pw_dir),operator.pw_uid)
    captures=[]
    for key,parent,name in [('home',None,None),('local','home','.local'),('bin','local','bin')]:
        if parent is not None:
            setattr(resources,key,os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,
                                         dir_fd=getattr(resources,parent)))
        info=os.fstat(getattr(resources,key))
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==operator.pw_uid and info.st_gid==operator.pw_gid
                and not info.st_mode & 0o7022 and info.st_nlink>0)
        if key=='home':require(stat.S_IMODE(info.st_mode)==0o700)
        captures.append([info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid])
    return captures


def lifecycle_code_current(request, resources, captures):
    names=[Path(request['operatorHome']),'.local','bin']
    parents=[None,resources.home,resources.local]
    for key,name,parent,expected in zip(('home','local','bin'),names,parents,captures):
        held=os.fstat(getattr(resources,key))
        named=os.stat(name,dir_fd=parent,follow_symlinks=False)
        signature=lambda st:[st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid]
        require(held.st_nlink>0 and signature(held)==signature(named)==expected,
                'lifecycle code ancestry changed')


def lifecycle_code_identity(info):
    # rename may change ctime; retain every other original identity field.
    return [info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,info.st_size,info.st_mtime_ns]


def lifecycle_code_read(request, parent, name=None, *, with_info=False, capture=False):
    name=LIFECYCLE_SLOTS[request['slot']] if name is None else name
    resources=SimpleNamespace(fd=None)
    try:
        named=os.stat(name,dir_fd=parent,follow_symlinks=False)
        link=request['slot']=='daemon' and stat.S_ISLNK(named.st_mode)
        options=(os.O_PATH if link else os.O_RDONLY|os.O_NONBLOCK)|os.O_NOFOLLOW|os.O_CLOEXEC
        resources.fd=os.open(name,options,dir_fd=parent)
        info=os.fstat(resources.fd)
        require((stat.S_ISLNK(info.st_mode) if link else stat.S_ISREG(info.st_mode)) and info.st_nlink==1
                and info.st_uid==request['operatorUid'] and info.st_gid==request['operatorGid']
                and stat.S_IMODE(info.st_mode)==(0o777 if link else 0o755)
                and 0<info.st_size<=(4096 if link else LIFECYCLE_LIMIT))
        data=os.fsencode(os.readlink('',dir_fd=resources.fd)) if link else work_read_regular_descriptor(resources.fd,LIFECYCLE_LIMIT)
        if capture:
            # Only the ordinary data planner discovers the preexisting type;
            # every finalized root/worker request must enforce its typed row.
            require(os.getuid()==os.geteuid()==request['operatorUid']!=0
                    and name==LIFECYCLE_SLOTS[request['slot']])
        else:
            require(any(row['mode']==stat.S_IMODE(info.st_mode)
                        and row['sha256']==hashlib.sha256(data).hexdigest()
                        and base64.b64decode(row['bytesBase64'])==data
                        for row in (request['before'],request['after'])), 'lifecycle typed state differs')
        signature=lambda st:(st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        require(len(data)==info.st_size and signature(named)==signature(info)
                and signature(os.fstat(resources.fd))==signature(info)
                and signature(os.stat(name,dir_fd=parent,follow_symlinks=False))==signature(info))
        return (data,lifecycle_code_identity(info)) if with_info else data
    except BaseException as error:
        try:work_close_descriptors(resources,('fd',))
        except BaseException as cleanup:raise WorkResourceError((error,cleanup)) from cleanup
        raise
    finally:
        if resources.fd is not None:work_close_descriptors(resources,('fd',))


def lifecycle_code_exchange(parent, temporary, target='revealfleet-work-services'):
    # No destructive fallback: retain the displaced inode under the nonce name.
    libc=ctypes.CDLL(None,use_errno=True)
    function=libc.renameat2
    function.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    function.restype=ctypes.c_int
    if function(parent,os.fsencode(temporary),parent,os.fsencode(target),2)!=0:
        error=ctypes.get_errno();raise OSError(error,os.strerror(error))


def lifecycle_code_recovery_name(request, identity):
    return '.revealfleet-lifecycle-'+request['transitionNonce']+'.unadmitted-'+hashlib.sha256(encoded(identity)).hexdigest()[:16]


def lifecycle_code_recovery_check(request, parent, row, *, completed=False):
    require(type(row) is dict and set(row)=={'schema','requestSha256','source','retained','identity'}
            and type(row['schema']) is int and row['schema']==1
            and row['requestSha256']==hashlib.sha256(encoded(request)).hexdigest()
            and row['source']=='.revealfleet-lifecycle-'+request['transitionNonce'])
    identity=row['identity']
    require(type(identity) is list and len(identity)==8 and all(type(v) is int for v in identity)
            and identity[3:5]==[request['operatorUid'],request['operatorGid']]
            and row['retained']==lifecycle_code_recovery_name(request,identity))
    def entry(name):
        try:return os.stat(name,dir_fd=parent,follow_symlinks=False)
        except FileNotFoundError:return None
    source=entry(row['source']);retained=entry(row['retained'])
    # Unknown bytes are never adopted. Retention pins only inode/type/owner;
    # an existing editor may continue changing its data after the rename.
    same=lambda info:info is not None and lifecycle_code_identity(info)[:5]==identity[:5]
    if retained is not None:
        require(same(retained) and not same(source),'unadmitted staging retention differs')
        return True
    require(not completed and source is not None and lifecycle_code_identity(source)==identity,
            'unadmitted staging recovery is ambiguous')
    return False


def lifecycle_code_recoveries(request, owner, custody, current, original, *, completed, deadline=None):
    def budget():
        if deadline is not None:require(time.monotonic()<deadline)
    budget()
    directory=custody/'staging-recoveries';ensure_dir(directory)
    records=[]
    with os.scandir(directory) as entries:
        for entry in entries:
            budget()
            require(len(records)<32 and re.fullmatch(r'[a-f0-9]{64}\.json',entry.name))
            path=immutable(directory/entry.name);info=path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o644)
            body=candidate_read(directory,entry.name,4096,expected=info,deadline=deadline)
            require(hashlib.sha256(body).hexdigest()+'.json'==entry.name)
            row=json.loads(body,object_pairs_hook=unique_object);require(body==encoded(row))
            records.append(row)
    pending=[]
    for row in records:
        if not lifecycle_code_recovery_check(request,owner.bin,row,completed=completed):pending.append(row)
    require(len(pending)<=1)
    before=base64.b64decode(request['before']['bytesBase64'])
    if completed or current!=before:
        require(not pending)
        return None,records
    require(lifecycle_code_read(request,owner.bin,with_info=True)==(before,original))
    name='.revealfleet-lifecycle-'+request['transitionNonce']
    try:named=os.stat(name,dir_fd=owner.bin,follow_symlinks=False)
    except FileNotFoundError:
        require(not pending)
        return None,records
    owner.stage=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=owner.bin)
    info=os.fstat(owner.stage);identity=lifecycle_code_identity(info)
    require(lifecycle_code_identity(named)==identity)
    require(info.st_uid==request['operatorUid'] and info.st_gid==request['operatorGid'] and info.st_nlink>0
            and (info.st_dev,info.st_ino)!=(original[0],original[1]))
    require(lifecycle_code_identity(os.stat(name,dir_fd=owner.bin,follow_symlinks=False))==identity)
    if pending:
        require(pending[0]['identity']==identity)
        return pending[0],records
    require(len(records)<32,'lifecycle staging recovery bound exhausted')
    row={'schema':1,'requestSha256':hashlib.sha256(encoded(request)).hexdigest(),
         'source':name,'retained':lifecycle_code_recovery_name(request,identity),'identity':identity}
    # Root-only metadata is durable before any operator rename. This certifies
    # retention of an unknown inode, never source/byte/execution acceptance.
    budget()
    body=encoded(row);publish(directory/(hashlib.sha256(body).hexdigest()+'.json'),body,0o644)
    budget()
    records.append(row)
    return row,records


def lifecycle_code_slot(request, resources, captures, original, *, deadline=None):
    """Pinned operator publication retains the original inode, including edits."""
    def budget():
        if deadline is not None:require(time.monotonic()<deadline)
    budget()
    operator,(before,after)=lifecycle_code_shape(request)
    require(os.getuid()==os.geteuid()==operator.pw_uid and os.getgid()==os.getegid()==operator.pw_gid
            and not os.getgroups())
    require(type(original) is list and len(original)==8 and all(type(value) is int for value in original))
    temporary='.revealfleet-lifecycle-'+request['transitionNonce']
    def displacement():
        body,identity=lifecycle_code_read(request,resources.bin,temporary,with_info=True)
        require(body==before and identity==original,'lifecycle displacement changed; original retained')
    lifecycle_code_current(request,resources,captures)
    current=lifecycle_code_read(request,resources.bin)
    require(current in (before,after),'managed lifecycle code changed')
    staging=getattr(resources,'staging',None)
    if staging is not None:
        require(current==before and lifecycle_code_read(request,resources.bin,with_info=True)==(before,original))
        if not lifecycle_code_recovery_check(request,resources.bin,staging):
            budget()
            libc=ctypes.CDLL(None,use_errno=True)
            result=libc.renameat2(resources.bin,os.fsencode(staging['source']),resources.bin,os.fsencode(staging['retained']),1)
            require(result==0,'unadmitted staging retention collision')
            os.fsync(resources.bin)
            budget()
        lifecycle_code_recovery_check(request,resources.bin,staging,completed=True)

    if current==after:
        # A pending replay may acknowledge only the exact retained original.
        # Missing, foreign, symlinked or edited displacement never becomes ACK.
        displacement();os.fsync(resources.bin)
        lifecycle_code_current(request,resources,captures)
        budget()
        return
    owner=SimpleNamespace(fd=None)
    created=False;exchanged=False
    try:
        budget()
        if request['after']['mode']==0o777:
            os.symlink(after,temporary,dir_fd=resources.bin);created=True
            owner.fd=os.open(temporary,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=resources.bin)
            info=os.fstat(owner.fd)
            require(stat.S_ISLNK(info.st_mode) and info.st_uid==operator.pw_uid and info.st_gid==operator.pw_gid
                    and info.st_nlink==1 and os.fsencode(os.readlink('',dir_fd=owner.fd))==after)
        else:
            owner.fd=os.open(temporary,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o755,dir_fd=resources.bin)
            created=True;os.fchmod(owner.fd,0o755)
            offset=0
            while offset<len(after):
                budget()
                written=os.write(owner.fd,after[offset:]);require(written>0);offset+=written
            os.fsync(owner.fd)
            info=os.fstat(owner.fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==operator.pw_uid
                    and info.st_gid==operator.pw_gid and stat.S_IMODE(info.st_mode)==0o755
                    and os.pread(owner.fd,LIFECYCLE_LIMIT+1,0)==after)
            named=os.stat(temporary,dir_fd=resources.bin,follow_symlinks=False)
            require((info.st_dev,info.st_ino)==(named.st_dev,named.st_ino))
        staged_identity=lifecycle_code_identity(info)
        lifecycle_code_current(request,resources,captures)
        require(lifecycle_code_read(request,resources.bin,with_info=True)==(before,original),'managed lifecycle code raced')
        require(lifecycle_code_identity(os.stat(temporary,dir_fd=resources.bin,follow_symlinks=False))==staged_identity)
        budget()
        lifecycle_code_exchange(resources.bin,temporary,LIFECYCLE_SLOTS[request['slot']])
        exchanged=True
        # Even successful publication keeps the original inode named. An editor
        # holding it can continue writing without its work becoming unlinked.
        os.fsync(resources.bin)
        lifecycle_code_current(request,resources,captures)
        displacement()
        require(lifecycle_code_read(request,resources.bin)==after)
        budget()
    except BaseException as error:
        errors=[error]
        if created and not exchanged:
            try:
                named=os.stat(temporary,dir_fd=resources.bin,follow_symlinks=False)
                require(owner.fd is not None, 'created lifecycle stage custody unconfirmed; retained without ACK')
                held=os.fstat(owner.fd)
                require((named.st_dev,named.st_ino)==(held.st_dev,held.st_ino),'lifecycle staging name changed')
                os.unlink(temporary,dir_fd=resources.bin)
            except BaseException as cleanup:errors.append(cleanup)
        try:work_close_descriptors(owner,('fd',))
        except BaseException as cleanup:errors.append(cleanup)
        if len(errors)>1:raise WorkResourceError(errors) from error
        raise
    work_close_descriptors(owner,('fd',))


def lifecycle_code_seal(owner,name,data):
    setattr(owner,name,os.memfd_create('revealfleet-lifecycle',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING))
    fd=getattr(owner,name);offset=0
    while offset<len(data):
        written=os.write(fd,data[offset:]);require(written>0);offset+=written
    seals=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL
    fcntl.fcntl(fd,fcntl.F_ADD_SEALS,seals)
    require(fcntl.fcntl(fd,fcntl.F_GET_SEALS)==seals and os.pread(fd,len(data)+1,0)==data)


def lifecycle_code_operator(request,resources,captures,engine,engine_sha,original, *, deadline=None, operation='publish'):
    # Execute only these read/verified/sealed engine bytes after dropping UID.
    # close_fds excludes the root lock, policy journal and every other root FD.
    require(operation in {'publish','native-state'})
    owner=SimpleNamespace(source=None,packet=None)
    try:
        lifecycle_code_seal(owner,'source',engine)
        packet={'request':request,'directories':[resources.home,resources.local,resources.bin],
                'captures':captures,'engineSha256':engine_sha,'original':original,'staging':getattr(resources,'staging',None),'deadline':deadline,'operation':operation}
        lifecycle_code_seal(owner,'packet',encoded(packet))
        timeout=30 if deadline is None else min(30,deadline-time.monotonic())
        require(timeout>0)
        result=subprocess.run(['/usr/bin/python3','-I','/proc/self/fd/'+str(owner.source),
            'lifecycle-code-child',str(owner.packet),str(owner.source)],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            env={'PATH':PATH,'HOME':request['operatorHome'],'LANG':'C.UTF-8'},timeout=timeout,
            pass_fds=(owner.source,owner.packet,resources.home,resources.local,resources.bin),
            preexec_fn=lambda:drop_identity(request['operatorUid'],request['operatorGid']))
        require(result.returncode==0 and result.stdout==(b'lifecycle-code-published\n' if operation=='publish' else b'lifecycle-code-state-ready\n'),
                'operator lifecycle publication unconfirmed')
    except BaseException as error:
        try:work_close_descriptors(owner,('packet','source'))
        except BaseException as cleanup:raise WorkResourceError((error,cleanup)) from cleanup
        raise
    work_close_descriptors(owner,('packet','source'))


def lifecycle_code_child(packet_fd,source_fd):
    require(os.getuid()==os.geteuid()!=0)
    seals=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL
    require(fcntl.fcntl(packet_fd,fcntl.F_GET_SEALS)==fcntl.fcntl(source_fd,fcntl.F_GET_SEALS)==seals)
    packet=json.loads(os.pread(packet_fd,512*1024+1,0))
    require(type(packet) is dict and set(packet)=={'request','directories','captures','engineSha256','original','staging','deadline','operation'})
    require(hashlib.sha256(os.pread(source_fd,1024*1024+1,0)).hexdigest()==packet['engineSha256'])
    require(type(packet['directories']) is list and len(packet['directories'])==3
            and all(type(fd) is int and fd>2 for fd in packet['directories']))
    resources=SimpleNamespace(**dict(zip(('home','local','bin'),packet['directories'])),staging=packet['staging'])
    require(packet['deadline'] is None or type(packet['deadline']) in {int,float} and 0<packet['deadline']<float('inf'))
    require(packet['operation'] in {'publish','native-state'})
    if packet['operation']=='native-state':
        lifecycle_code_native_state(packet['request'],resources,packet['captures'],deadline=packet['deadline'])
        print('lifecycle-code-state-ready')
    else:
        lifecycle_code_slot(packet['request'],resources,packet['captures'],packet['original'],deadline=packet['deadline'])
        print('lifecycle-code-published')


def lifecycle_code_native_state(request, resources, captures, *, deadline):
    """Initialize only the existing fixture fence as the ordinary operator.

    This is the existing sealed installation child, not a helper execution or
    a new privileged launcher. Creator UID is correct even on abrupt death.
    """
    require(request['slot']=='work-services' and os.getuid()==os.geteuid()==request['operatorUid']
            and os.getgid()==os.getegid()==request['operatorGid'] and not os.getgroups())
    lifecycle_code_current(request,resources,captures)
    with contextlib.ExitStack() as held:
        parent=resources.local
        for name in ('share','revealfleet','work-services','native-service-custody','revvault'):
            require(time.monotonic()<deadline,'native fixture fence preparation deadline exhausted')
            if name in {'native-service-custody','revvault'}:
                try:os.mkdir(name,mode=0o700,dir_fd=parent)
                except FileExistsError:pass
            fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            held.callback(os.close,fd)
            info=os.fstat(fd)
            require(info.st_uid==request['operatorUid'] and info.st_gid==request['operatorGid']
                    and not info.st_mode&0o022,'native fixture fence directory custody differs')
            if name in {'work-services','native-service-custody','revvault'}:
                require(stat.S_IMODE(info.st_mode)==0o700)
            os.fsync(fd);os.fsync(parent);parent=fd
        lock=os.open('lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600,dir_fd=parent)
        held.callback(os.close,lock);info=os.fstat(lock)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==request['operatorUid']
                and info.st_gid==request['operatorGid'] and info.st_nlink==1
                and stat.S_IMODE(info.st_mode)==0o600,'native fixture fence lock custody differs')
        os.fsync(lock);os.fsync(parent)
        lifecycle_code_current(request,resources,captures)
        require(time.monotonic()<deadline,'native fixture fence preparation deadline exhausted')


def lifecycle_code_native_released(raw):
    """Independent admission of the shared cooperative wire projection only.

    Full resource retirement belongs to the driver. Exact emitted cross-owner
    vectors bind this consumer to that existing producer/helper contract.
    """
    try:
        require(type(raw) is bytes and 0<len(raw)<=1024*1024)
        value=json.loads(raw,object_pairs_hook=unique_object)
        canonical=lambda data:(json.dumps(data,sort_keys=True,separators=(',',':'))+'\n').encode()
        require(type(value) is dict and canonical(value)==raw and type(value.get('schema')) is int
                and value['schema']==2 and value.get('fixture')=='revvault-native-service-custody'
                and type(value.get('run')) is str and re.fullmatch('[a-f0-9]{32}',value['run'])
                and value.get('status') in {'PASS','RETIRED_FAILED'})
        projection=value.get('retention')
        require(type(projection) is dict and set(projection)=={'schema','phase','payload_sha256'}
                and type(projection['schema']) is int and projection['schema']==1
                and projection['phase']=='released' and type(projection['payload_sha256']) is str
                and re.fullmatch('[a-f0-9]{64}',projection['payload_sha256']))
        payload={key:item for key,item in value.items() if key!='retention'}
        return hashlib.sha256(canonical(payload)).hexdigest()==projection['payload_sha256']
    except (Denied,ValueError,TypeError,UnicodeError,RecursionError):return False


class LifecycleWorkServicesHandoff:
    """Fixed cooperative idle-owner handoff; never a runtime authority grant.

    No stop/start/signal is sent. Busy or incompletely visible old invocations
    leave the existing installation journal pending for exact-request replay.
    The operator must not intentionally execute a retained obsolete helper.
    """
    UNIT = 'revealfleet-work-services.service'

    def __init__(self, request, deadline):
        require(os.getuid() == os.geteuid() == 0 and request['slot'] == 'work-services')
        self.request = request; self.deadline = deadline
        self.resources = contextlib.ExitStack(); self.chain = []; self.lock = None
        self.expected_cgroup = ('/user.slice/user-' + str(request['operatorUid']) + '.slice/user@' +
                                str(request['operatorUid']) + '.service/app.slice/' + self.UNIT)
        try:
            home = review_open_directory(Path(request['operatorHome']), request['operatorUid'])
            self.resources.callback(os.close, home); parent = home
            for name in ('.local', 'share', 'revealfleet', 'work-services'):
                self.remaining('state')
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                self.resources.callback(os.close, fd)
                info = os.fstat(fd)
                require(info.st_uid == request['operatorUid'] and info.st_gid == request['operatorGid']
                        and not info.st_mode & 0o022, 'idle owner state custody differs')
                if name == 'work-services': require(stat.S_IMODE(info.st_mode) == 0o700)
                self.chain.append((parent, name, fd, (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)))
                parent = fd
            self.lock = os.open('tick.lock', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                dir_fd=parent)
            self.resources.callback(os.close, self.lock)
            info = os.fstat(self.lock)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                    and info.st_uid == request['operatorUid'] and info.st_gid == request['operatorGid'],
                    'existing idle owner lock custody differs')
            self.lock_identity = (info.st_dev, info.st_ino)
            try: fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error: raise Denied('old idle-owner tick remains active') from error
            # BOTH forward and inverse must retain the same native fence. An
            # old helper generation must never replace the current idle owner
            # while an original fixture is live or its outcome is unknown.
            for name in ('native-service-custody','revvault'):
                fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
                self.resources.callback(os.close,fd);info=os.fstat(fd)
                require(info.st_uid==request['operatorUid'] and info.st_gid==request['operatorGid']
                        and stat.S_IMODE(info.st_mode)==0o700,'native handoff directory custody differs')
                self.chain.append((parent,name,fd,(info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode)))
                parent=fd
            self.native_directory=parent
            self.native_lock=os.open('lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
            self.resources.callback(os.close,self.native_lock);info=os.fstat(self.native_lock)
            require(stat.S_ISREG(info.st_mode) and info.st_uid==request['operatorUid']
                    and info.st_gid==request['operatorGid'] and info.st_nlink==1
                    and stat.S_IMODE(info.st_mode)==0o600,'native handoff lock custody differs')
            self.native_lock_identity=(info.st_dev,info.st_ino)
            try:fcntl.flock(self.native_lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
            except BlockingIOError as error:raise Denied('native fixture still owns lifecycle') from error
            self.verify()
        except BaseException as error:
            try: self.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    def remaining(self, _boundary):
        value = self.deadline - time.monotonic()
        require(value > 0, 'idle-owner handoff deadline exhausted')
        return min(value, 10)

    def attached(self):
        self.remaining('attachment')
        for parent, name, fd, identity in self.chain:
            held = os.fstat(fd); named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            signature=lambda info:(info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode)
            require(stat.S_ISDIR(named.st_mode) and signature(held) == identity == signature(named),
                    'idle owner state attachment changed')
        named = os.stat('tick.lock', dir_fd=self.chain[3][2], follow_symlinks=False)
        held = os.fstat(self.lock)
        require(stat.S_ISREG(named.st_mode) and (held.st_dev, held.st_ino) == self.lock_identity ==
                (named.st_dev, named.st_ino) and held.st_nlink == 1
                and held.st_uid == self.request['operatorUid'] and held.st_gid == self.request['operatorGid']
                and stat.S_IMODE(held.st_mode) == 0o600, 'idle owner lock attachment changed')
        held=os.fstat(self.native_lock);named=os.stat('lock',dir_fd=self.native_directory,follow_symlinks=False)
        require(stat.S_ISREG(named.st_mode) and held.st_nlink==1
                and (held.st_dev,held.st_ino)==self.native_lock_identity==(named.st_dev,named.st_ino)
                and held.st_uid==self.request['operatorUid'] and held.st_gid==self.request['operatorGid']
                and stat.S_IMODE(held.st_mode)==0o600,'native handoff lock attachment changed')

    def native_released(self):
        self.remaining('native journal')
        try:fd=os.open('current.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=self.native_directory)
        except FileNotFoundError:return  # Absence is protected by the shared fixed lock.
        try:
            before=os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_uid==self.request['operatorUid']
                    and before.st_gid==self.request['operatorGid'] and before.st_nlink==1
                    and stat.S_IMODE(before.st_mode)==0o600 and 0<before.st_size<=1024*1024,
                    'native handoff journal custody differs')
            raw=work_read_regular_descriptor(fd,1024*1024,deadline=self.deadline)
            after=os.fstat(fd);named=os.stat('current.json',dir_fd=self.native_directory,follow_symlinks=False)
            require(checkout_input_fingerprint(before)==checkout_input_fingerprint(after)
                    and (named.st_dev,named.st_ino)==(before.st_dev,before.st_ino)
                    and lifecycle_code_native_released(raw),'native fixture release is unconfirmed')
        finally:os.close(fd)

    def unit(self, *, docker=False):
        fields = ('Id', 'LoadState', 'ActiveState', 'SubState', 'MainPID', 'ControlPID', 'Job')
        if not docker: fields += ('InvocationID', 'ControlGroup', 'Slice', 'ExecStart', 'Type', 'KillMode')
        name = 'docker.service' if docker else self.UNIT
        command = ['/usr/bin/systemctl', *([] if docker else ['--user']), 'show', '--no-pager']
        command += ['--property=' + field for field in fields] + [name]
        environment = {'PATH': PATH, 'LANG': 'C.UTF-8', 'HOME': self.request['operatorHome'],
                       'XDG_RUNTIME_DIR': '/run/user/' + str(self.request['operatorUid']),
                       'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/' + str(self.request['operatorUid']) + '/bus'}
        tool = os.open(immutable('/usr/bin/systemctl'), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            status, output, _errors = work_manager_owned_capture(command, executable='/proc/self/fd/' + str(tool),
                pass_fds=(tool,), environment=environment, remaining=self.remaining,
                credentials=(self.request['operatorUid'], self.request['operatorGid']))
        finally: os.close(tool)
        require(status == 0 and len(output) <= 16384, 'idle-owner fixed unit observation unavailable')
        values = {}
        for line in output.decode('utf-8', errors='strict').splitlines():
            key, separator, value = line.partition('=')
            require(separator and key in fields and key not in values, 'idle-owner unit response differs')
            values[key] = value
        require(set(values) == set(fields) and values['Id'] == name and values['LoadState'] == 'loaded'
                and values['ControlPID'] == '0' and values['Job'] == '', 'idle-owner unit job remains')
        if docker:
            require((values['ActiveState'], values['SubState']) in {('inactive', 'dead'), ('active', 'running')}
                    and re.fullmatch('[0-9]+', values['MainPID'])
                    and (values['MainPID'] == '0') == (values['ActiveState'] == 'inactive'),
                    'Docker stop or transition remains unresolved')
        else:
            require(values['ActiveState'] == 'inactive' and values['SubState'] == 'dead'
                    and values['MainPID'] == '0' and values['Type'] == 'oneshot'
                    and values['KillMode'] == 'control-group' and values['Slice'] == 'app.slice'
                    and values['ControlGroup'] in {'', self.expected_cgroup}
                    and (values['InvocationID'] == '' or re.fullmatch('[a-f0-9]{32}', values['InvocationID'])),
                    'old idle-owner invocation remains')
            launcher = re.escape(self.request['operatorHome'] + '/.local/bin/revealfleet-work-services')
            require(re.fullmatch(r'\{ path=' + launcher + r' ; argv\[\]=' + launcher +
                    r' tick ; ignore_errors=no ; start_time=[^;\n{}]* ; stop_time=[^;\n{}]* ; pid=[0-9]+ ; '
                    r'code=[^;\n{}]* ; status=[^;\n{}]* \}', values['ExecStart']),
                    'idle-owner fixed launcher differs')
        return values

    def empty_cgroup(self):
        # Hierarchical kernel populated state covers privileged children in the
        # old user unit. Absence is established only through a retained parent.
        with contextlib.ExitStack() as resources:
            fd = os.open('/sys/fs/cgroup', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            resources.callback(os.close, fd)
            filesystem = (ctypes.c_long * 32)()
            require(ctypes.CDLL(None, use_errno=True).fstatfs(fd, ctypes.byref(filesystem)) == 0
                    and filesystem[0] == 0x63677270, 'unified cgroup observation unavailable')
            chain = []
            for name in self.expected_cgroup.lstrip('/').split('/'):
                self.remaining('cgroup')
                try:
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                except FileNotFoundError:
                    for parent, leaf, child, identity in chain:
                        named = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                        require(stat.S_ISDIR(named.st_mode) and (named.st_dev, named.st_ino) == identity)
                    return  # Fixed subtree absent, not a MainPID-only inference.
                resources.callback(os.close, child)
                info = os.fstat(child); chain.append((fd, name, child, (info.st_dev, info.st_ino))); fd = child
            raw = WorkProcessHandle._read_file(fd, 'cgroup.events', 4096)
            require(WorkCgroupHandle._parse_events(raw)[b'populated'] == b'0', 'old idle-owner cgroup populated')
            require(WorkProcessHandle._read_file(fd, 'cgroup.procs', 4096).strip() == b'', 'old idle-owner tasks remain')
            for parent, leaf, child, identity in chain:
                named = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                require(stat.S_ISDIR(named.st_mode) and (named.st_dev, named.st_ino) == identity)

    def census(self):
        # Filter root commands by comm before bounded argv reads. Neither argv
        # nor environment is persisted or included in errors. Root processes
        # unrelated to the old helper's exact Docker-stop command are ignored.
        old = os.fsencode(lifecycle_code_helper_path(self.request['helperBefore']['sha256']))
        launcher = os.fsencode(self.request['operatorHome'] + '/.local/bin/revealfleet-work-services')
        root = os.open('/proc', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            filesystem=(ctypes.c_long*32)()
            require(ctypes.CDLL(None,use_errno=True).fstatfs(root,ctypes.byref(filesystem))==0
                    and filesystem[0]==0x9fa0,'idle-owner census requires procfs')
            with os.scandir(root) as entries:
                count = 0
                for entry in entries:
                    self.remaining('process census'); count += 1
                    require(count <= 32768, 'idle-owner process census exceeds bound')
                    if not entry.name.isdecimal(): continue
                    try: info = entry.stat(follow_symlinks=False)
                    except FileNotFoundError: continue
                    if info.st_uid not in {0, self.request['operatorUid']}: continue
                    try: fd = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
                    except FileNotFoundError: continue
                    try:
                        if info.st_uid == 0:
                            comm = WorkProcessHandle._read_file(fd, 'comm', 64).strip()
                            if comm not in {b'sudo', b'systemctl'}: continue
                        raw = WorkProcessHandle._read_file(fd, 'cmdline', 16384)
                        require(not raw or raw.endswith(b'\0'), 'idle-owner process command truncated')
                        args = raw.rstrip(b'\0').split(b'\0') if raw else []
                        if info.st_uid == 0:
                            if not (b'stop' in args and b'docker.service' in args): continue
                        elif old not in args and launcher not in args: continue
                    finally: os.close(fd)
                    # Any uncertain selected identity refuses the handoff.
                    with WorkProcessHandle.for_lifecycle_handoff(int(entry.name), self.request,
                            root_child=info.st_uid == 0, deadline=self.deadline) as process:
                        before = process.observe()
                        raw = process._read_file(process.procfd, 'cmdline', 16384)
                        require(process.observe() == before and (not raw or raw.endswith(b'\0')),
                                'idle-owner process changed')
                        args = raw.rstrip(b'\0').split(b'\0') if raw else []
                        if info.st_uid == 0:
                            require(not (b'stop' in args and b'docker.service' in args),
                                    'original Docker stop child remains')
                        else:
                            require(old not in args and launcher not in args, 'old idle-owner process remains')
        finally: os.close(root)

    def verify(self):
        self.attached(); self.native_released(); self.census()
        before = self.unit(); self.empty_cgroup(); docker_before = self.unit(docker=True)
        self.census(); after = self.unit(); self.empty_cgroup(); docker_after = self.unit(docker=True)
        require(before == after and docker_before == docker_after, 'idle-owner invocation changed during handoff')
        self.native_released(); self.attached()

    def close(self): self.resources.close()


def lifecycle_code_transition(request,request_sha):
    require(os.getuid()==os.geteuid()==0)
    operator,payloads=lifecycle_code_shape(request)
    deadline=time.monotonic()+60
    def budget():
        if deadline is not None:require(time.monotonic()<deadline)
    require(hashlib.sha256(encoded(request)).hexdigest()==request_sha)
    require(hashlib.sha256(immutable(POLICY).read_bytes()).hexdigest()==request['policySha256'])
    policy=json.loads(POLICY.read_bytes())['policy']
    require(policy['operatorUid']==operator.pw_uid and policy['operatorHome']==operator.pw_dir)
    engine_root=Path(__file__).resolve().parents[2]
    require(source_digest(source_files(immutable(engine_root)))==request['engineSourceSha256'])
    engine=candidate_read(engine_root,'shell/lib/agent-runtime.py',limit=1024*1024)
    engine_sha=hashlib.sha256(engine).hexdigest()
    require(engine_sha==source_files(engine_root)['shell/lib/agent-runtime.py'])
    forward_request=None
    if request['direction']=='rollback':
        receipt_data=immutable(POLICY.parent/'source-transitions'/(request['rollbackOf']+'.json')).read_bytes()
        require(hashlib.sha256(receipt_data).hexdigest()==request['rollbackOf'])
        receipt=json.loads(receipt_data);original=receipt['request']
        require(receipt['status']=='complete' and original['mode']==LIFECYCLE_MODE and original['direction']=='forward')
        forward_request=original
        inverse={**original,'direction':'rollback','transitionNonce':request['transitionNonce'],
                 'before':original['after'],'after':original['before'],'rollbackOf':request['rollbackOf']}
        if request['slot']=='work-services':
            inverse.update(helperBefore=original['helperAfter'],helperAfter=original['helperBefore'])
        require(inverse==request)
    owner=SimpleNamespace(home=None,local=None,bin=None,stage=None,staging=None,handoff=None)
    def retire():
        errors=[]
        handoff,owner.handoff=owner.handoff,None
        if handoff is not None:
            try:handoff.close()
            except BaseException as error:errors.append(error)
        try:work_close_descriptors(owner,('stage','bin','local','home'))
        except BaseException as error:errors.append(error)
        if errors:raise WorkResourceError(errors) from errors[-1]
    try:
        with immutable(POLICY.parent/'provision.lock').open('rb') as lock:
            if deadline is None:fcntl.flock(lock,fcntl.LOCK_EX)
            else:work_lock_acquire(lock,deadline=deadline)
            # Shared source transitions may have finished while this waited.
            require(hashlib.sha256(immutable(POLICY).read_bytes()).hexdigest()==request['policySha256'])
            locked_policy=json.loads(POLICY.read_bytes())['policy']
            require(locked_policy['operatorUid']==operator.pw_uid and locked_policy['operatorHome']==operator.pw_dir)
            require(pwd.getpwuid(operator.pw_uid)==operator)
            require(source_digest(source_files(immutable(engine_root)))==request['engineSourceSha256']
                    and candidate_read(engine_root,'shell/lib/agent-runtime.py',limit=1024*1024)==engine)
            if request['slot']=='daemon':lifecycle_code_artifact(request,locked_policy,deadline=deadline)
            captures=lifecycle_code_parent(request,owner)
            lifecycle_code_current(request,owner,captures)
            receipt={'status':'complete','requestSha256':request_sha,'request':request}
            receipt_data=encoded(receipt);receipt_sha=hashlib.sha256(receipt_data).hexdigest()
            receipt_path=POLICY.parent/'source-transitions'/(receipt_sha+'.json')
            journal={'schema':1,'mode':LIFECYCLE_MODE,'requestSha256':request_sha,'request':request}
            completed=receipt_path.exists()
            if completed:require(immutable(receipt_path).read_bytes()==receipt_data)
            pending=UPGRADE.exists()
            if pending:
                saved=json.loads(immutable(UPGRADE).read_bytes())
                require(type(saved) is dict and set(saved)==set(journal)|{'original'}
                        and {key:saved[key] for key in journal}==journal,'different installation pending')
                original=saved['original']
                require(type(original) is list and len(original)==8 and all(type(value) is int for value in original))
            before,after=payloads
            current,current_identity=lifecycle_code_read(request,owner.bin,with_info=True)
            custody=INSTALL/'agent-runtime-components'/'lifecycle-code'/request_sha
            if completed:
                original=json.loads(immutable(custody/'original.json').read_bytes())
            elif not pending:original=current_identity
            require(type(original) is list and len(original)==8 and all(type(value) is int for value in original))
            journal['original']=original
            require(current==after if completed else current in (before,after) if pending else current==before,
                    'managed lifecycle code drifted')
            if request['slot']=='work-services':
                lifecycle_code_operator(request,owner,captures,engine,engine_sha,original,
                                        deadline=deadline,operation='native-state')
                owner.handoff=LifecycleWorkServicesHandoff(request,deadline)
                lifecycle_code_helpers(request,publish_after=request['direction']=='forward')
            # Stage both exact source versions and request in root custody before
            # the first operator-side write. No helper code is ever executed.
            ensure_dir(custody.parent.parent);ensure_dir(custody.parent);ensure_dir(custody)
            for name,data in [('before.py',before),('after.py',after),('request.json',encoded(request)),('original.json',encoded(original))]:
                publish(custody/name,data,0o644)
                require(immutable(custody/name).read_bytes()==data)
            if request['direction']=='rollback':
                forward=forward_request
                original_forward=INSTALL/'agent-runtime-components/lifecycle-code'/hashlib.sha256(encoded(forward)).hexdigest()/'original.json'
                require(lifecycle_code_read(forward,owner.bin,'.revealfleet-lifecycle-'+forward['transitionNonce'],with_info=True)==
                        (base64.b64decode(forward['before']['bytesBase64']),json.loads(immutable(original_forward).read_bytes())))
            owner.staging,recoveries=lifecycle_code_recoveries(request,owner,custody,current,original,completed=completed,deadline=deadline)
            if not completed:
                budget()
                publish(UPGRADE,encoded(journal),0o600)
                lifecycle_code_operator(request,owner,captures,engine,engine_sha,original,deadline=deadline)
            for row in recoveries:lifecycle_code_recovery_check(request,owner.bin,row,completed=True)
            lifecycle_code_current(request,owner,captures)
            require(lifecycle_code_read(request,owner.bin)==after)
            require(lifecycle_code_read(request,owner.bin,'.revealfleet-lifecycle-'+request['transitionNonce'],with_info=True)==(before,original),
                    'lifecycle displacement changed; original retained')
            if request['slot']=='daemon':lifecycle_code_artifact(request,locked_policy,deadline=deadline)
            else:
                lifecycle_code_helpers(request)
                owner.handoff.verify()
            require(hashlib.sha256(immutable(POLICY).read_bytes()).hexdigest()==request['policySha256'])
            budget()
            receipts=POLICY.parent/'source-transitions';ensure_dir(receipts)
            publish(receipt_path,receipt_data,0o600)
            if UPGRADE.exists():UPGRADE.unlink();sync_directory(POLICY.parent)
            budget()
    except BaseException as error:
        try:retire()
        except BaseException as cleanup:raise WorkResourceError((error,cleanup)) from cleanup
        raise
    retire()
    print(json.dumps({'status':'lifecycle-code-transition-complete','receiptSha256':receipt_sha,
        'helperSha256':request['helperAfter']['sha256'] if request['slot']=='work-services' else request['after']['sha256'],
        'launcherSha256':request['after']['sha256'],'servicesChanged':False,'configurationChanged':False}))


def source_transition(request, request_sha):
    """Existing preparation's source-only CAS; fixed files, no account bootstrap."""
    require(os.getuid() == os.geteuid() == 0)
    require(hashlib.sha256(encoded(request)).hexdigest() == request_sha)
    require(type(request) is dict and set(request) == {'schema', 'mode', 'direction', 'engineSourceSha256',
        'transitionNonce', 'sourceRoot', 'sourceFiles', 'before', 'after', 'beforeTransport', 'afterTransport', 'rollbackOf'})
    require(type(request['schema']) is int and request['schema'] == 1 and request['mode'] == 'source-only')
    require(request['direction'] in {'forward', 'rollback'})
    require(type(request['transitionNonce']) is str and re.fullmatch(r'[a-f0-9]{64}', request['transitionNonce']))
    engine = Path(__file__).resolve().parents[2]
    engine_files = source_files(engine)
    require(source_digest(engine_files) == request['engineSourceSha256'])
    engine_payloads = _source_tool_payloads(engine, engine_files)
    before, after = request['before'], request['after']
    require(set(before) == set(after) == {'policy', 'files', 'executableSha256'})
    validate_input(before['policy']); validate_input(after['policy'])
    require(before['executableSha256'] == after['executableSha256'])
    source_policy_identity(before['policy'], after['policy'], request['direction'] == 'rollback')
    # Binding tools is also a legitimate policy-only CAS when this exact source
    # is already active. Identity validation still permits only explicit 2->3
    # additions or their receipt-bound inverse, never a no-op or tool rotation.
    require(before != after)
    require(source_digest(before['files']) == before['policy']['sourceSha256'])
    require(request['sourceFiles'] == after['files'] and source_digest(after['files']) == after['policy']['sourceSha256'])
    old_root = immutable(INSTALL / 'agent-runtime' / before['policy']['sourceSha256'])
    require(source_files(old_root) == before['files'])
    for name in before['files']: immutable(old_root / name)
    for role, profile in before['policy']['agents'].items():
        account(role, profile['uid']); private_dir(home(role), profile['uid'])
        private_dir(home(role) / 'revealfleet', profile['uid'])
        require(digest(profile['executable']) == before['executableSha256'][role])
    before_transport = base64.b64decode(request['beforeTransport'], validate=True)
    after_transport = base64.b64decode(request['afterTransport'], validate=True)
    if request['direction'] == 'forward':
        require(request['rollbackOf'] is None)
        require(Path(request['sourceRoot']).is_absolute() and '..' not in Path(request['sourceRoot']).parts)
        require(after['policy']['sourceSha256'] == request['engineSourceSha256'])
        require(before_transport in known_transports(before['policy']))
        require(after_transport == transport_policy(after['policy']))
    else:
        identifier = request['rollbackOf']
        require(type(identifier) is str and re.fullmatch(r'[a-f0-9]{64}', identifier))
        receipt_data = immutable(POLICY.parent / 'source-transitions' / (identifier + '.json')).read_bytes()
        require(hashlib.sha256(receipt_data).hexdigest() == identifier)
        receipt = json.loads(receipt_data)
        original = receipt['request']
        require(receipt['status'] == 'complete' and original['direction'] == 'forward')
        require(original['before'] == after and original['after'] == before and
                original['beforeTransport'] == request['afterTransport'] and
                original['afterTransport'] == request['beforeTransport'] and
                original['engineSourceSha256'] == request['engineSourceSha256'])
        require(request['sourceRoot'] == str(INSTALL / 'agent-runtime' / after['policy']['sourceSha256']))
    # Validate both exact transport variants before any custody publication.
    immutable('/usr/sbin/visudo'); immutable(SUDOERS.parent)
    for data in (before_transport, after_transport):
        with tempfile.NamedTemporaryFile(dir=SUDOERS.parent) as stream:
            os.fchmod(stream.fileno(), 0o440); stream.write(data); stream.flush()
            result = subprocess.run(['/usr/sbin/visudo', '-c', '-f', stream.name], env={'PATH': PATH}, capture_output=True)
            require(result.returncode == 0)
    lock = immutable(POLICY.parent / 'provision.lock')
    with lock.open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        journal = {'schema': 1, 'mode': 'source-only', 'requestSha256': request_sha, 'request': request}
        receipt = {'status': 'complete', 'requestSha256': request_sha, 'request': request}
        receipt_data = encoded(receipt); receipt_sha = hashlib.sha256(receipt_data).hexdigest()
        receipt_path = POLICY.parent / 'source-transitions' / (receipt_sha + '.json')
        completed = receipt_path.exists()
        if completed:
            require(immutable(receipt_path).read_bytes() == receipt_data)
        if UPGRADE.exists():
            require(json.loads(immutable(UPGRADE).read_bytes()) == journal, 'different source transition pending')
        else:
            require(json.loads(immutable(POLICY).read_bytes()) == (after if completed else before))
        require(json.loads(immutable(POLICY).read_bytes()) in [before, after])
        root = INSTALL / 'agent-runtime' / after['policy']['sourceSha256']
        # All candidate bytes must match before the first root source write.
        candidate_root = Path(request['sourceRoot'])
        # An interrupted exchange resumes from its immutable complete snapshot
        # even if the original mutable checkout has since changed or vanished.
        if (UPGRADE.exists() or completed) and root.exists():
            try:
                complete = source_files(immutable(root)) == after['files']
            except FileNotFoundError:
                complete = False
            if complete:
                candidate_root = root
                for name in after['files']: immutable(root / name)
        require(source_files(candidate_root) == after['files'])
        payloads = {name: candidate_read(candidate_root, name) for name in after['files']}
        require(all(hashlib.sha256(payloads[name]).hexdigest() == sha for name, sha in after['files'].items()))
        _source_tool_compatibility(after['policy'], payloads, engine_payloads)
        effects = source_effects()
        for path, name in effects:
            require(digest(immutable(path)) in {before['files'][name], after['files'][name]})
        require(immutable(SUDOERS).read_bytes() in {before_transport, after_transport})
        # If no journal, only the exact before state may initiate an exchange.
        if not UPGRADE.exists():
            expected_state = after if completed else before
            require(all(digest(path) == expected_state['files'][name] for path, name in effects))
            require(SUDOERS.read_bytes() == (after_transport if completed else before_transport))
        ensure_dir(root)
        for name, payload in payloads.items():
            target = root / name
            for parent in reversed(target.relative_to(root).parents):
                if str(parent) != '.': ensure_dir(root / parent)
            publish(target, payload, 0o755 if name.startswith('shell/bin/') else 0o644)
        require(source_files(root) == after['files'])
        # Recovery engine survives replacement of the installed entry point.
        engine_root = immutable(INSTALL / 'agent-runtime' / request['engineSourceSha256'])
        require(source_digest(source_files(engine_root)) == request['engineSourceSha256'])
        for name in source_files(engine_root): immutable(engine_root / name)
        # Admission closes only after complete immutable target and recovery
        # sources exist. A staging interruption leaves installed-before usable.
        publish(UPGRADE, encoded(journal), 0o600)
        for path, name in effects:
            replace_published(path, (root / name).read_bytes(), before['files'][name])
        replace_published(SUDOERS, after_transport, hashlib.sha256(before_transport).hexdigest())
        replace_published(POLICY, encoded(after), hashlib.sha256(encoded(before)).hexdigest())
        require(all(digest(path) == after['files'][name] for path, name in effects))
        require(POLICY.read_bytes() == encoded(after) and SUDOERS.read_bytes() == after_transport)
        receipt = {'status': 'complete', 'requestSha256': request_sha, 'request': request}
        receipt_data = encoded(receipt); receipt_sha = hashlib.sha256(receipt_data).hexdigest()
        receipts = POLICY.parent / 'source-transitions'; ensure_dir(receipts)
        publish(receipts / (receipt_sha + '.json'), receipt_data, 0o600)
        UPGRADE.unlink(); sync_directory(POLICY.parent)
        print(json.dumps({'status': 'source-transition-complete', 'sourceSha256': after['policy']['sourceSha256'],
            'receiptSha256': receipt_sha, 'recoveryEngine': str(engine_root / 'shell/lib/agent-runtime.py'),
            'accountsChanged': False, 'vendorsChanged': False, 'servicesChanged': False}))


def prepare(request_path, expected):
    """Publish digest-reviewed candidate bytes into custody, then provision.

    The request digest binds the root invocation's explicit acceptance. No
    vendor execution, credential import, arbitrary destination or overwrite.
    """
    require(sys.platform == 'linux' and os.getuid() == os.geteuid() == 0)
    data = candidate_read(Path(request_path).parent, Path(request_path).name, limit=512*1024)
    require(hashlib.sha256(data).hexdigest() == expected, 'reviewed preparation request digest differs')
    request = json.loads(data)
    if type(request) is dict and request.get('mode') == LIFECYCLE_MODE:
        lifecycle_code_transition(request, expected)
        return
    if type(request) is dict and request.get('mode') == 'source-only':
        source_transition(request, expected)
        return
    previous = request.pop('previousSourceSha256', None)
    require(previous is None or (type(previous) is str and len(previous) == 64
            and all(c in '0123456789abcdef' for c in previous)))
    require(set(request) == {'schema', 'operatorUid', 'operatorHome', 'operatorHomeMode',
                             'sourceRoot', 'sourceFiles', 'agents', 'tools'})
    require(type(request['schema']) is int and request['schema'] == 1)
    require(type(request['operatorUid']) is int and request['operatorUid'] != 0)
    operator = pwd.getpwuid(request['operatorUid'])
    require(request['operatorHome'] == operator.pw_dir)
    immutable(Path(operator.pw_dir).parent)
    info = Path(operator.pw_dir).lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == operator.pw_uid)
    require(type(request['operatorHomeMode']) is int)
    require(info.st_mode & 0o7777 in {request['operatorHomeMode'], 0o700})
    files = request['sourceFiles']
    require(type(files) is dict and files == source_files(Path(request['sourceRoot'])))
    if POLICY.exists():
        current = json.loads(immutable(POLICY).read_text())['policy']['sourceSha256']
        require(current == (previous if previous is not None else source_digest(files)),
                'source change requires the reviewed current previousSourceSha256')
    require(Path(__file__).resolve() == Path(request['sourceRoot']) / 'shell/lib/agent-runtime.py')
    require(set(request['agents']) == set(ROLES) and set(request['tools']) == {'revvault', 'node'})
    candidates = {}
    for role, profile in request['agents'].items():
        require(set(profile) == {'uid', 'root', 'files', 'executable', 'provenance'})
        require(type(profile['uid']) is int and 10000 <= profile['uid'] <= 60000)
        require(type(profile['provenance']) is str and profile['provenance'])
        require(profile['files'] == candidate_files(profile['root']))
        executable = Path(profile['executable'])
        require(not executable.is_absolute() and '..' not in executable.parts)
        require(str(executable) in profile['files'] and 'sha256' in profile['files'][str(executable)])
        candidates[role] = profile
    require(len({p['uid'] for p in candidates.values()}) == 3)
    tools = {}
    for name, tool in request['tools'].items():
        require(set(tool) == {'path', 'sha256', 'provenance'} and tool['provenance'])
        payload = candidate_read(Path(tool['path']).parent, Path(tool['path']).name)
        require(hashlib.sha256(payload).hexdigest() == tool['sha256'])
        tools[name] = payload
    for path in [INSTALL, Path('/usr/local/bin'), SUDOERS.parent]:
        immutable(path)
    source = INSTALL / 'artifacts' / source_digest(files)
    for path in [INSTALL / 'artifacts', source]:
        ensure_dir(path)
    for name, sha in files.items():
        payload = candidate_read(request['sourceRoot'], name)
        require(hashlib.sha256(payload).hexdigest() == sha)
        target = source / name
        for parent in reversed(target.relative_to(source).parents):
            if str(parent) != '.':
                ensure_dir(source / parent)
        publish(target, payload, 0o755 if name.startswith('shell/bin/') else 0o644)
    agents = {}
    for role, profile in candidates.items():
        artifact = INSTALL / 'vendor-artifacts' / source_digest(profile['files'])
        ensure_dir(INSTALL / 'vendor-artifacts')
        ensure_dir(artifact)
        for name, entry in profile['files'].items():
            target = artifact / name
            if 'directory' in entry:
                require(not entry['mode'] & 0o7022)
                ensure_dir(target, mode=entry['mode'])
            elif 'sha256' in entry:
                require(not entry['mode'] & 0o7022)
                candidate = Path(profile['root'])
                payload = candidate_read(candidate.parent if candidate.is_file() else candidate, name)
                require(hashlib.sha256(payload).hexdigest() == entry['sha256'])
                publish(target, payload, entry['mode'])
            else:
                require(set(entry) == {'link'})
                link = Path(entry['link'])
                require(not link.is_absolute())
                require((target.parent / link).resolve().is_relative_to(artifact))
                if not target.exists() and not target.is_symlink():
                    target.symlink_to(entry['link'])
                require(target.is_symlink() and os.readlink(target) == entry['link'] and target.lstat().st_uid == 0)
        require(artifact_digest(artifact) == source_digest(profile['files']))
        agents[role] = {'uid': profile['uid'], 'executable': str(artifact / profile['executable']),
                        'artifactRoot': str(artifact), 'artifactSha256': artifact_digest(artifact)}
    for name, payload in tools.items():
        publish(Path('/usr/local/bin') / name, payload, 0o755)
    policy = {'schema': 3, 'operatorUid': operator.pw_uid, 'operatorHome': operator.pw_dir,
              'sourceSha256': source_digest(files), 'agents': agents,
              'tools': {name: {'path': str(TOOLS[name]), 'sha256': request['tools'][name]['sha256']}
                        for name in TOOLS}}
    # Home privacy is an explicit checked transition in the reviewed model.
    os.chmod(operator.pw_dir, 0o700, follow_symlinks=False)
    validate_input(policy)
    if previous is not None:
        policy['previousSourceSha256'] = previous
    policy_path = source / 'agent-runtime-policy.json'
    publish(policy_path, encoded(policy))
    publish(source / 'acceptance.json', data)
    provision(source, policy_path)


def transport_policy(policy, registered=True, artifacts=True, executions=True, contexts=True, services=True, databases=True):
    # Numeric UID avoids shell/sudoers interpolation of operator account names.
    # Every privileged entry point remains a fixed immutable broker operation.
    # Admission validates exact requests/records and the authenticated operator;
    # none accepts a privileged executable, SQL command, identity or socket.
    commands = ', '.join('/usr/bin/python3 -I ' + str(BROKER) + ' enter ' + role + ' *'
                         for role in ROLES)
    if registered:
        commands += ', ' + ', '.join('/usr/bin/python3 -I ' + str(BROKER) + ' ' + command + ' *'
                                     for command in ('checkout-provision', *(('work-artifact-provision',) if artifacts else ()), 'work-admission-provision',
                                                     'work-register', 'work-admission-revoke'))
        if artifacts and executions:
            commands += ', ' + ', '.join('/usr/bin/python3 -I ' + str(BROKER) + ' ' + command + ' *'
                                        for command in ('work-execution-provision', 'work-execution-status', 'work-execution-cancel'))
            if contexts:
                commands += ', /usr/bin/python3 -I ' + str(BROKER) + ' work-execution-context *'
                if services:
                    commands += ', /usr/bin/python3 -I ' + str(BROKER) + ' work-service-status *'
                    if databases:
                        commands += ', /usr/bin/python3 -I ' + str(BROKER) + ' work-database-prepare *'
    return ('# Maintained by accepted revealfleet runtime bootstrap.\n'
            '#' + str(policy['operatorUid']) + ' ALL=(root) NOPASSWD: ' + commands + '\n').encode()


def known_transports(policy):
    # Exact historical maintained grants are intake compatibility only. New
    # authority is published solely by the reviewed source CAS and inverse.
    return {transport_policy(policy), transport_policy(policy, databases=False), transport_policy(policy, services=False), transport_policy(policy, contexts=False), transport_policy(policy, executions=False), transport_policy(policy, artifacts=False),
            transport_policy(policy, registered=False)}


def provision_transport(policy, upgrade=None):
    immutable('/usr/sbin/visudo')
    immutable(SUDOERS.parent)
    data = transport_policy(policy)
    # Validate syntax before publishing a root-owned, create-only narrow grant.
    # Repeated provisioning cannot silently change existing execution authority.
    with tempfile.NamedTemporaryFile(dir=SUDOERS.parent) as stream:
        os.fchmod(stream.fileno(), 0o440)
        stream.write(data)
        stream.flush()
        result = subprocess.run(['/usr/sbin/visudo', '-c', '-f', stream.name],
                                env={'PATH': PATH}, capture_output=True)
        require(result.returncode == 0)
    if SUDOERS.exists() and SUDOERS.read_bytes() != data:
        require(upgrade is not None and UPGRADE.exists(), 'transport change requires reviewed source CAS')
        previous = SUDOERS.read_bytes()
        require(previous in known_transports(upgrade['before']['policy']), 'unrecognized prior operator transport')
        replace_published(SUDOERS, data, hashlib.sha256(previous).hexdigest())
    else:
        publish(SUDOERS, data, 0o440)


def provision_commands():
    # Canonical short names resolve to the same digest-bound .sh launchers.
    # No copied wrapper, PATH-selected implementation or source-tree fallback.
    directory = immutable('/usr/local/bin')
    # Admit the complete set before modifying any command. Historical absolute
    # links to the same maintained installed launcher are safe to converge;
    # unrelated/custom entries remain collisions, even when root-owned.
    for name in ROLES.values():
        target = directory / name.removesuffix('.sh')
        if target.exists() or target.is_symlink():
            info = target.lstat()
            require(stat.S_ISLNK(info.st_mode) and info.st_uid == 0
                    and os.readlink(target) in {name, str(directory / name)},
                    'installed command collision; only maintained launcher links may be migrated')
    for name in ROLES.values():
        target = directory / name.removesuffix('.sh')
        if target.is_symlink() and os.readlink(target) == str(directory / name):
            with tempfile.TemporaryDirectory(prefix='.revealfleet-command-', dir=directory) as stage:
                link = Path(stage) / 'command'
                link.symlink_to(name)
                os.replace(link, target)
            sync_directory(directory)
        if not target.exists() and not target.is_symlink():
            target.symlink_to(name)
            sync_directory(directory)
        info = target.lstat()
        require(stat.S_ISLNK(info.st_mode) and info.st_uid == 0
                and os.readlink(target) == name)


def operator_commands():
    # Ordinary operator bootstrap owns migration of its historical PATH links.
    # Never run this under privilege for another user or follow an arbitrary
    # HOME. Runtime provisioning owns the destinations and admission policy.
    operator = pwd.getpwuid(os.getuid())
    require(os.getuid() == os.geteuid())
    directory = Path(operator.pw_dir) / '.local/bin'
    directory.mkdir(parents=True, exist_ok=True)
    require(directory.resolve().is_relative_to(Path(operator.pw_dir).resolve()))
    targets = []
    for name in ROLES.values():
        target = directory / name.removesuffix('.sh')
        destination = Path('/usr/local/bin') / name
        if target.exists() or target.is_symlink():
            info = target.lstat()
            require(stat.S_ISLNK(info.st_mode) and info.st_uid == operator.pw_uid,
                    'operator command collision; preserve custom entry for owner disposition')
            historical = Path(operator.pw_dir) / 'revealfleet/revkit/shell/bin' / name
            require(target.resolve() in {destination, historical},
                    'operator command collision; only maintained launcher links may be migrated')
        targets.append((target, destination))
    # Validate every collision before changing any entry. Replace only owned
    # known launcher links, preserving unrelated custom command files.
    for target, destination in targets:
        with tempfile.TemporaryDirectory(prefix='.revealfleet-command-', dir=directory) as stage:
            link = Path(stage) / 'command'
            link.symlink_to(destination)
            os.replace(link, target)
    print(json.dumps({'status': 'command links installed', 'activation': 'unchanged'}))


def checkout_provenance_path(path):
    """Only fixed checkout projections and the owning renewal transaction."""
    try:
        parts = path.relative_to(INSTALL / 'checkout-receipts').parts
        require(len(parts) == 3 and re.fullmatch(r'[1-9][0-9]{3,4}', parts[0]))
        require(10000 <= int(parts[0]) <= 60000)
        review_identifier(parts[1])
        require(parts[2] in {slug + '.json' for slug in REVIEW_REPOSITORIES.values()})
        return True
    except (ValueError, Denied):
        pass
    try:
        parts = path.relative_to(POLICY.parent / 'checkouts').parts
        require(len(parts) == 3 and parts[0] in ROLES and parts[2] == 'renewal.json')
        review_identifier(parts[1])
        return True
    except (ValueError, Denied):
        return False


def replace_published(path, data, expected):
    # Only fixed code, activation policy and fixed root provenance records may be exchanged.
    metadata = path.parent in {POLICY.parent / 'work-admissions' / 'acknowledged', POLICY.parent / 'work-artifacts', POLICY.parent / 'work-executions' / 'phases', POLICY.parent / 'native-reviews' / 'phases', POLICY.parent / 'input-grants'} and re.fullmatch(r'[a-f0-9]{64}\.json', path.name)
    require(path in {POLICY, BROKER, SUDOERS, *[target for target, _ in source_effects()], *[Path('/usr/local/bin') / name for name in (*ROLES.values(), *HELPERS)], UPDATES, UPDATE_STATUS, UPDATE_SERVICE, UPDATE_TIMER, *[POLICY.parent / 'checkouts' / (role + '.json') for role in ROLES]} or review_record_path(path) or checkout_provenance_path(path) or metadata)
    require(path != SUDOERS or UPGRADE.exists())
    immutable(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    mode = stat.S_IMODE(info.st_mode)
    if published_replay(path, data, mode, gid=info.st_gid):
        return
    require(digest(path) == expected)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        original = os.fstat(stream.fileno()); pending = True; failure = None
        try:
            os.fchown(stream.fileno(), info.st_uid, info.st_gid)
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            current = path.lstat()
            require((current.st_dev, current.st_ino, current.st_mode, current.st_uid,
                     current.st_gid, current.st_nlink) ==
                    (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                     info.st_gid, info.st_nlink) and digest(path) == expected,
                    'publication compare-and-swap changed')
            os.replace(temporary, path)
            pending = False
            sync_directory(path.parent)
        except BaseException as error:
            failure = error
            raise
        finally:
            if pending:
                try:
                    named = temporary.lstat()
                    require((named.st_dev, named.st_ino) == (original.st_dev, original.st_ino),
                            'publication staging identity changed; retained')
                    temporary.unlink()
                except BaseException as cleanup:
                    if failure is not None: raise WorkResourceError((failure, cleanup)) from cleanup
                    raise


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def upgrade_plan(policy, files, previous):
    require(POLICY.exists())
    current = json.loads(immutable(POLICY).read_text())
    if UPGRADE.exists():
        immutable(UPGRADE)
        journal = json.loads(UPGRADE.read_text())
        require(set(journal) == {'before', 'after'})
        before, after = journal['before'], journal['after']
        require(current in [before, after])
    else:
        before = current
        after = {'policy': policy, 'files': files, 'executableSha256': before['executableSha256']}
    require(set(before) == set(after) == {'policy', 'files', 'executableSha256'})
    # Schema 1 is historical executable-only custody. Only an explicit reviewed
    # source CAS may add complete artifact bindings; new admission never uses it.
    validate_input(before['policy'], legacy_upgrade=True)
    require(before['policy']['sourceSha256'] == previous != policy['sourceSha256'])
    require(after['policy'] == policy and after['files'] == files)
    require(after['executableSha256'] == before['executableSha256'])
    old_policy = before['policy']
    if old_policy['schema'] == 1:
        require(policy['schema'] in {2, 3})
        require(all(old_policy[k] == policy[k] for k in ['operatorUid', 'operatorHome']))
        require(all(old_policy['agents'][role] == {k: policy['agents'][role][k] for k in ['uid', 'executable']}
                    for role in ROLES))
    else:
        source_policy_identity(old_policy, policy)
    old_root = INSTALL / 'agent-runtime' / previous
    require(source_digest(before['files']) == previous and source_files(old_root) == before['files'])
    for name in before['files']:
        immutable(old_root / name)
    for role, profile in policy['agents'].items():
        account(role, profile['uid'])
        private_dir(home(role), profile['uid'])
        private_dir(home(role) / 'revealfleet', profile['uid'])
        require(digest(profile['executable']) == before['executableSha256'][role])
    return {'before': before, 'after': after}


def provision_locked(source, policy, files, previous=None):
    if previous is not None:
        journal = upgrade_plan(policy, files, previous)
        # The journal closes launch admission before the first fixed-code write.
        # It binds both accepted states, so the same reviewed request can resume
        # after any exchange, including policy publication before journal removal.
        publish(UPGRADE, encoded(journal), 0o600)
        provision_accounts(source, policy, files, journal)
        UPGRADE.unlink()
        sync_directory(POLICY.parent)
        return
    require(not UPGRADE.exists())
    if POLICY.exists():
        stored = json.loads(immutable(POLICY).read_text())
        require(stored['policy'] == policy and stored['files'] == files)
        require(stored['executableSha256'] == {role: digest(profile['executable']) for role, profile in policy['agents'].items()})
    provision_accounts(source, policy, files)


def provision(source, policy_path, dry_run=False):
    require(sys.platform == 'linux' and os.getuid() == 0 and os.geteuid() == 0)
    immutable(policy_path)
    policy = json.loads(Path(policy_path).read_text())
    require(type(policy) is dict)
    if 'previousSourceSha256' in policy:
        require(type(policy['previousSourceSha256']) is str)
    previous = policy.pop('previousSourceSha256', None)
    require(previous is None or (type(previous) is str and len(previous) == 64 and all(c in '0123456789abcdef' for c in previous)))
    validate_input(policy)
    immutable(source)
    files = source_files(source)
    require(source_digest(files) == policy['sourceSha256'])
    for name in files:
        immutable(source / name)
    # Missing sudo/invalid fixed transport is a bootstrap dependency failure,
    # never an excuse to activate a runtime that operators cannot enter.
    immutable('/usr/bin/sudo')
    immutable('/usr/sbin/visudo')
    immutable(SUDOERS.parent)
    if SUDOERS.exists() or SUDOERS.is_symlink():
        immutable(SUDOERS)
        require(SUDOERS.read_bytes() == transport_policy(policy) or
                previous is not None and SUDOERS.read_bytes() in known_transports(policy))
    if dry_run:
        if previous is not None:
            upgrade_plan(policy, files, previous)
        print(json.dumps({'status': 'reviewed', 'sourceSha256': policy['sourceSha256'], 'credentialChanges': 'none'}))
        return
    for path in [Path('/etc/revealfleet'), POLICY.parent]:
        ensure_dir(path)
    lock = POLICY.parent / 'provision.lock'
    if not lock.exists():
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
    immutable(lock)
    require(lock.is_file() and lock.stat().st_mode & 0o7777 == 0o600)
    with lock.open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        provision_locked(source, policy, files, previous)


def provision_accounts(source, policy, files, upgrade=None):
    for path in [Path('/var/lib/revealfleet'), STATE, INSTALL, INSTALL / 'agent-runtime']:
        ensure_dir(path)
    root = INSTALL / 'agent-runtime' / policy['sourceSha256']
    ensure_dir(root)
    for role, profile in policy['agents'].items():
        name, uid = 'revealfleet-' + role, profile['uid']
        try:
            pwd.getpwnam(name)
        except KeyError:
            # Collisions fail in the maintained OS tools. No memberships,
            # password, interactive shell, machine-user or credential import.
            try:
                group = grp.getgrnam(name)
                require(group.gr_gid == uid and not group.gr_mem)
            except KeyError:
                subprocess.run(['/usr/sbin/groupadd', '--gid', str(uid), name], check=True, env={'PATH': PATH})
            subprocess.run(['/usr/sbin/useradd', '--uid', str(uid), '--gid', str(uid), '--no-create-home',
                            '--home-dir', str(home(role)), '--shell', '/usr/sbin/nologin', '--password', '!', name], check=True, env={'PATH': PATH})
        account(role, uid)
        locked = subprocess.run(['/usr/bin/passwd', '-S', name], check=True, capture_output=True,
                                text=True, env={'PATH': PATH}).stdout.split()
        require(len(locked) >= 2 and locked[1] == 'L')
        ensure_dir(STATE / role)
        ensure_dir(home(role), uid, 0o700)
        # User-owned parent intentionally permits only that principal's data.
        fleet = home(role) / 'revealfleet'
        if not fleet.exists():
            fleet.mkdir(mode=0o700)
            os.chown(fleet, uid, uid)
        private_dir(fleet, uid)
    for name in files:
        target = root / name
        for parent in reversed(target.parent.relative_to(root).parents):
            if str(parent) != '.':
                ensure_dir(root / parent)
        ensure_dir(target.parent)
        publish(target, (source / name).read_bytes(), 0o755 if name.startswith('shell/bin/') else 0o644)
    stored = {'policy': policy, 'files': files,
              'executableSha256': {role: digest(profile['executable']) for role, profile in policy['agents'].items()}}
    if upgrade:
        before = upgrade['before']
        replace_published(BROKER, (source / 'shell/lib/agent-runtime.py').read_bytes(), before['files']['shell/lib/agent-runtime.py'])
        for name in (*ROLES.values(), *HELPERS):
            replace_published(Path('/usr/local/bin') / name, (source / 'shell/bin' / name).read_bytes(), before['files']['shell/bin/' + name])
    else:
        publish(BROKER, (source / 'shell/lib/agent-runtime.py').read_bytes(), replace_code=True)
        for name in (*ROLES.values(), *HELPERS):
            publish(Path('/usr/local/bin') / name, (source / 'shell/bin' / name).read_bytes(), 0o755, replace_code=True)
    provision_commands()
    provision_transport(policy, upgrade)
    if upgrade:
        require(stored == upgrade['after'])
        replace_published(POLICY, encoded(stored), hashlib.sha256(encoded(before)).hexdigest())
    else:
        publish(POLICY, encoded(stored))
    print(json.dumps({'status': 'provisioned', 'sourceSha256': policy['sourceSha256'], 'credentialChanges': 'none'}))


def drop_identity(uid, gid=None):
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(38, 1, 0, 0, 0) == 0)
    os.setgroups([])
    gid = uid if gid is None else gid
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)


def checkout_target(role, repository, checkout_id=None):
    require(type(role) is str and role in ROLES)
    fleet = home(role) / 'revealfleet'
    if checkout_id is None:
        require(repository == 'RevealUIStudio/revealui')
        return fleet / 'revealui'
    review_identifier(checkout_id)
    require(type(repository) is str and repository in REVIEW_REPOSITORIES)
    return fleet / '.reviews' / checkout_id / REVIEW_REPOSITORIES[repository]


def checkout_request(request, policy=None):
    require(type(request) is dict and type(request.get('schema')) is int)
    fields = {'schema', 'role', 'repository', 'expectedCommit'}
    require(request['schema'] in {1, 2, 3, 4, 5})
    fields |= {'sourceUrl'} if request['schema'] == 2 else {'bundlePath', 'bundleSha256'}
    if request['schema'] in {3, 4, 5}:
        fields |= {'checkoutId', 'sourceRef'}
    if request['schema'] in {4, 5}:
        fields |= {'bundleSource', 'inputs'}
    if request['schema'] == 5:
        fields |= {'ownerSnapshotSha256', 'reviewEngineSourceSha256', 'activeSourceSha256', 'targetUid'}
    require(set(request) == fields and type(request['role']) is str and request['role'] in ROLES)
    commit = request['expectedCommit']
    require(type(commit) is str and re.fullmatch(r'[0-9a-f]{40}', commit) is not None)
    checkout_id = request.get('checkoutId')
    require(request['schema'] not in {3, 4, 5} or type(checkout_id) is str)
    target = checkout_target(request['role'], request['repository'], checkout_id)
    if request['schema'] == 2:
        require(request['sourceUrl'] == 'https://github.com/RevealUIStudio/revealui.git')
    else:
        bundle_sha = request['bundleSha256']
        require(type(bundle_sha) is str and re.fullmatch(r'[0-9a-f]{64}', bundle_sha) is not None)
        if request['schema'] in {3, 4, 5}:
            review_ref(request['sourceRef'])
            require(request['bundlePath'] == str(STATE / 'source-bundles' / (bundle_sha + '.bundle')))
    if request['schema'] in {4, 5}:
        review_source_request(request['bundleSource'], policy)
        inputs = request['inputs']
        require(type(inputs) is list and len(inputs) <= 32)
        names = set()
        for item in inputs:
            require(type(item) is dict and set(item) == {'source', 'name', 'sha256'})
            review_source_request(item['source'], policy)
            name = item['name']
            require(type(name) is str and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}', name))
            require(name not in names)
            names.add(name)
            require(type(item['sha256']) is str and re.fullmatch(r'[0-9a-f]{64}', item['sha256']))
    if request['schema'] == 5:
        require(type(request['ownerSnapshotSha256']) is str and re.fullmatch('[a-f0-9]{64}', request['ownerSnapshotSha256']))
        for field in ('reviewEngineSourceSha256', 'activeSourceSha256'):
            require(type(request[field]) is str and re.fullmatch('[a-f0-9]{64}', request[field]))
        require(type(request['targetUid']) is int)
        require(request['bundleSource']['role'] == 'operator')
        prefix = request['bundleSource']['path'].removesuffix('source.bundle')
        require(prefix == 'review-owner-exports/' + request['ownerSnapshotSha256'] + '/')
        require(names in (OWNER_EXPORT_FILES - {'source.bundle'}, OWNER_EVIDENCE_FILES - {'source.bundle'}))
        for item in inputs:
            require(item['source'] == {'role': 'operator', 'path': prefix + item['name']})
            if item['name'] == 'provenance.json': require(item['sha256'] == request['ownerSnapshotSha256'])
    return target


# Owner exports are local provenance, not proof of hosted identity or authorship.
OWNER_EXPORT_FILES = {'source.bundle', 'staged.patch', 'worktree.patch', 'untracked.json', 'provenance.json'}
OWNER_EVIDENCE_FILES = OWNER_EXPORT_FILES | {'evidence.json'}
OWNER_REVIEW_REQUEST_LIMIT = 256 * 1024
OWNER_EXPORT_LIMIT = 16 * 1024 * 1024
OWNER_EXPORT_BUNDLE_LIMIT = 256 * 1024 * 1024
OWNER_EXPORT_SCAN_LIMIT = 512 * 1024 * 1024
OWNER_REPLACE_REF_LIMIT = 8192
OWNER_REPLACE_REF_BYTES = 1024 * 1024
OWNER_RAW_OBJECT_LIMIT = 100000
OWNER_RAW_EDGE_LIMIT = 1000000
OWNER_RAW_BYTE_LIMIT = 512 * 1024 * 1024
OWNER_RAW_OBJECT_BYTES = 16 * 1024 * 1024
OWNER_RAW_SECONDS = 120
OWNER_RAW_CEILINGS = {'objects': 250000, 'edges': 2000000, 'bytes': 2 * 1024 * 1024 * 1024,
                      'objectBytes': 64 * 1024 * 1024, 'seconds': 300}


def owner_raw_limits(request):
    defaults = {'objects': OWNER_RAW_OBJECT_LIMIT, 'edges': OWNER_RAW_EDGE_LIMIT, 'bytes': OWNER_RAW_BYTE_LIMIT,
                'objectBytes': OWNER_RAW_OBJECT_BYTES, 'seconds': OWNER_RAW_SECONDS}
    limits = request.get('rawHistoryLimits', defaults)
    require(type(limits) is dict and set(limits) == set(OWNER_RAW_CEILINGS) and
            all(type(limits[k]) is int and 0 < limits[k] <= ceiling for k, ceiling in OWNER_RAW_CEILINGS.items()) and
            limits['objectBytes'] <= limits['bytes'], 'raw history resource bound exceeded')
    return dict(limits)


def owner_raw_space(fd, limits):
    # Observe the held private scratch filesystem, including only blocks that
    # this unprivileged owner may allocate. This is not a capacity reservation.
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
    space = os.fstatvfs(fd)
    fragment, available, blocks = space.f_frsize, space.f_bavail, space.f_blocks
    require(all(type(v) is int for v in (fragment, available, blocks)) and 0 < fragment <= 1024 * 1024 and
            0 <= available <= blocks and blocks <= ((1 << 63) - 1) // fragment, 'raw scratch capacity observation invalid')
    required = max(3 * limits['bytes'] + 2 * OWNER_EXPORT_BUNDLE_LIMIT + 256 * 1024 * 1024,
                   4 * OWNER_EXPORT_BUNDLE_LIMIT + 256 * 1024 * 1024)
    require(required <= (1 << 63) - 1 and available * fragment >= required, 'raw scratch available-byte bound exceeded')


def owner_export_request(request):
    require(type(request) is dict and type(request.get('schema')) is int and request['schema'] in {1, 2, 3, 4})
    fields = {'schema', 'repository', 'sourceRoot', 'sourceRef', 'expectedCommit', 'untracked'}
    if request['schema'] >= 2: fields |= {'evidence'}
    if request['schema'] >= 3: fields |= {'objectSemantics', 'replacementRefsSha256'}
    if request['schema'] == 4:
        fields.add('shallowRefsSha256')
        if 'rawHistoryLimits' in request: fields.add('rawHistoryLimits')
    require(set(request) == fields)
    if request['schema'] >= 3:
        require(request['objectSemantics'] == 'raw' and type(request['replacementRefsSha256']) is str
                and re.fullmatch('[a-f0-9]{64}', request['replacementRefsSha256']))
    if request['schema'] == 4:
        require(type(request['shallowRefsSha256']) is str and re.fullmatch('[a-f0-9]{64}', request['shallowRefsSha256']))
        owner_raw_limits(request)
    require(request['repository'] in REVIEW_REPOSITORIES)
    require(type(request['expectedCommit']) is str and re.fullmatch('[a-f0-9]{40}', request['expectedCommit']))
    review_ref(request['sourceRef'])
    require(type(request['untracked']) is list and all(type(x) is str for x in request['untracked'])
            and len(set(request['untracked'])) == len(request['untracked']))
    return request


def owner_replace_inventory(git):
    # Names and opaque object IDs only: never inspect replacement target data.
    data = git('for-each-ref', '--format=%(refname)%00%(objectname)%00%(symref)', 'refs/replace')
    require(len(data) <= OWNER_REPLACE_REF_BYTES, 'replacement reference inventory too large')
    rows = data.splitlines(); require(len(rows) <= OWNER_REPLACE_REF_LIMIT)
    result = {}
    for row in rows:
        fields = row.split(b'\0'); require(len(fields) == 3 and fields[2] == b'')
        name, oid = fields[:2]
        require(re.fullmatch(rb'refs/replace/[a-f0-9]{40}', name) and re.fullmatch(rb'[a-f0-9]{40}', oid))
        name = name.decode(); require(name not in result); result[name] = oid.decode()
    return dict(sorted(result.items()))


def owner_raw_commit(git, commit):
    data = git('cat-file', 'commit', commit)
    return owner_raw_commit_data(commit, data)


def owner_raw_commit_data(commit, data):
    require(hashlib.sha1(b'commit ' + str(len(data)).encode() + b'\0' + data).hexdigest() == commit,
            'raw commit object identity mismatch')
    require(b'\n\n' in data)
    headers = data.split(b'\n\n', 1)[0].splitlines()
    trees = [line[5:] for line in headers if line.startswith(b'tree ')]
    parents = [line[7:] for line in headers if line.startswith(b'parent ')]
    require(len(trees) == 1 and headers[0] == b'tree ' + trees[0]
            and all(re.fullmatch(rb'[a-f0-9]{40}', oid) for oid in [*trees, *parents]))
    return {'commit': commit, 'tree': trees[0].decode(), 'parents': [p.decode() for p in parents]}


def owner_shallow_shape(value):
    require(type(value) is dict and set(value) == {'exists', 'oids', 'sha256'} and type(value['exists']) is bool)
    oids = value['oids']
    require(type(oids) is list and len(oids) <= OWNER_REPLACE_REF_LIMIT and
            all(type(oid) is str and re.fullmatch('[a-f0-9]{40}', oid) for oid in oids)
            and oids == sorted(set(oids)))
    require(value['sha256'] is None and not oids if not value['exists'] else
            type(value['sha256']) is str and re.fullmatch('[a-f0-9]{64}', value['sha256']) and
            (bool(oids) or value['sha256'] == hashlib.sha256(b'').hexdigest()))
    return value


def owner_shallow_inventory(value):
    if value is None: return {'exists': False, 'oids': [], 'sha256': None}
    data = value['data']
    require(value['mode'] == '100644' and len(data) <= OWNER_REPLACE_REF_BYTES)
    rows = data.splitlines()
    require(len(rows) <= OWNER_REPLACE_REF_LIMIT and data == b''.join(row + b'\n' for row in rows)
            and all(re.fullmatch(rb'[a-f0-9]{40}', row) for row in rows) and len(set(rows)) == len(rows))
    return owner_shallow_shape({'exists': True, 'oids': sorted(row.decode() for row in rows), 'sha256': value['sha256']})


def owner_raw_provenance(record):
    """Explicit new-mode grammar; immutable legacy snapshots keep their format."""
    require(type(record) is dict and type(record.get('schema')) is int and record['schema'] in {1, 2, 3, 4})
    if record['schema'] < 3: return
    require(set(record) == {'schema', 'request', 'capture', 'headTree', 'stagedTree', 'workingTree',
        'bundleSha256', 'artifactSha256', 'hostedIdentityVerified', 'secretContentValidated'})
    request = owner_export_request(record['request']); require(request['schema'] == record['schema'])
    capture = record['capture']
    require(type(capture) is dict and set(capture) == {'index', 'entries', 'metadata', 'untracked', 'replacementRefs', 'rawCommit'} |
            ({'shallow'} if record['schema'] == 4 else set()))
    if record['schema'] == 4:
        shallow = owner_shallow_shape(capture['shallow'])
        require(hashlib.sha256(encoded(shallow)).hexdigest() == request['shallowRefsSha256'])
        metadata = capture['metadata']['common/shallow']
        require(metadata is None if not shallow['exists'] else type(metadata) is dict and
                metadata['sha256'] == shallow['sha256'] and metadata['size'] == 41 * len(shallow['oids']))
    refs = capture['replacementRefs']
    require(type(refs) is dict and len(refs) <= OWNER_REPLACE_REF_LIMIT and len(encoded(refs)) <= OWNER_REPLACE_REF_BYTES
            and all(type(k) is str and re.fullmatch('refs/replace/[a-f0-9]{40}', k)
                    and type(v) is str and re.fullmatch('[a-f0-9]{40}', v) for k, v in refs.items()))
    require(hashlib.sha256(encoded(refs)).hexdigest() == request['replacementRefsSha256'])
    raw = capture['rawCommit']
    require(type(raw) is dict and set(raw) == {'commit', 'tree', 'parents'} and raw['commit'] == request['expectedCommit']
            and raw['tree'] == record['headTree'] and type(raw['parents']) is list and len(raw['parents']) <= 1024
            and all(type(v) is str and re.fullmatch('[a-f0-9]{40}', v) for v in [raw['tree'], *raw['parents']]))
    require(record['hostedIdentityVerified'] is False and record['secretContentValidated'] is False)


def review_export_path(name, data=None, classify=True):
    require(type(name) is str and not name.startswith('/') and len(name) <= 1024)
    parts = name.split('/')
    require(all(part not in {'', '.', '..'} and '\x00' not in part for part in parts))
    require('.git' not in parts)
    if not classify:
        return
    # Public source templates and certificate envelopes have supported formats;
    # neither this classification nor an unchanged committed baseline is a
    # claim that arbitrary source content has been scanned for secrets.
    template = lambda part: re.fullmatch(r'\.env(?:\.[A-Za-z0-9_-]+)*\.(?:example|template)', part.lower()) is not None
    forbidden = {'.git', '.ssh', '.aws', '.gnupg', '.config', '.local', '.npmrc', '.pypirc',
                 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'credentials', 'credentials.json',
                 'service-account.json', 'service_account.json', 'password', 'token'}
    require(not any(part.lower() in forbidden or
                    (part.lower() == '.env' or part.lower().startswith('.env.')) and not template(part)
                    for part in parts), 'credential or private-store path is not an owning-source export')
    require(Path(parts[-1]).suffix.lower() not in {'.key', '.p12', '.pfx', '.kdbx', '.vault', '.password', '.token', '.secret'},
            'credential or private-store file is not an owning-source export')
    if Path(parts[-1]).suffix.lower() == '.pem':
        require(type(data) is bytes)
        match = re.fullmatch(rb'-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\r\n]+)\s+-----END CERTIFICATE-----\s*', data)
        require(match is not None, 'only public certificate PEM envelopes are owning-source exports')
        require(bool(base64.b64decode(re.sub(rb'\s+', b'', match[1]), validate=True)))


def review_directory_custody(fd):
    """Strict root directory identity, excluding mutable sibling timestamps."""
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and not info.st_mode & 0o7022 and not os.get_inheritable(fd))
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid]


def review_open_directory(path, uid, *, held_base=None, retained=None, deadline=None):
    require(deadline is None or type(deadline) in {int, float} and 0 < deadline < float('inf'))
    if deadline is not None: require(time.monotonic() < deadline, 'directory deadline exhausted')
    path = Path(path)
    if held_base is not None:
        # Internal held-base mode returns a BORROWED descriptor; the retaining
        # lifecycle owns every traversed directory, including the base duplicate.
        require(type(held_base) is int and held_base >= 0 and uid == 0 and type(retained) is list)
        require(not path.is_absolute() and 0 < len(path.parts) <= 8
                and all(part not in {'', '.', '..'} for part in path.parts))
        owner = SimpleNamespace(fd=None, parent=held_base, name=None, capture=None)
        retained.append(owner)
        owner.fd = os.dup(held_base)
        if deadline is not None: require(time.monotonic() < deadline, 'directory deadline exhausted')
        owner.capture = review_directory_custody(owner.fd)
        if deadline is not None: require(time.monotonic() < deadline, 'directory deadline exhausted')
        require(owner.capture == review_directory_custody(held_base))
        for part in path.parts:
            if deadline is not None: require(time.monotonic() < deadline, 'directory deadline exhausted')
            child = SimpleNamespace(fd=None, parent=owner.fd, name=part, capture=None)
            retained.append(child)
            before = os.stat(part, dir_fd=owner.fd, follow_symlinks=False)
            if deadline is not None: require(time.monotonic() < deadline, 'directory deadline exhausted')
            child.fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=owner.fd)
            if deadline is not None: require(time.monotonic() < deadline, 'directory deadline exhausted')
            child.capture = review_directory_custody(child.fd)
            require(child.capture == [before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid])
            if deadline is not None: require(time.monotonic() < deadline, 'directory deadline exhausted')
            owner = child
        return owner.fd
    require(deadline is None)
    require(path.is_absolute() and '..' not in path.parts)
    owner = SimpleNamespace(fd=None)
    try:
        owner.fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=owner.fd)
            retired, owner.fd = owner.fd, child
            os.close(retired)
        require(os.fstat(owner.fd).st_uid == uid)
        result, owner.fd = owner.fd, None
        return result
    except BaseException as error:
        try: work_close_descriptors(owner, ('fd',))
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise


def review_read_entry(root_fd, name, limit, links=False, uid=None, indexed_blob=None, *, retained=None,
                      public_elf=None, deadline=None, consumer=None):
    require(consumer is None or callable(consumer) and retained is None and indexed_blob is None)
    require(deadline is None or type(deadline) in {int, float} and 0 < deadline < float('inf'))
    if deadline is not None: require(time.monotonic() < deadline, 'retained read deadline exhausted')
    if retained is not None:
        # The original retaining owner registers this empty slot before entry.
        # Fixed native configuration callers retain the leaf, never reopen it.
        require(type(name) is str and '/' not in name and name not in {'', '.', '..'}
                and '\x00' not in name and uid == 0
                and links is False and indexed_blob is None and retained.fd is None)
        if public_elf is None:
            require(limit == 65536)
            modes = {0o600, 0o640, 0o644}
        else:
            require(type(public_elf) is dict and set(public_elf) == {'path', 'sha256', 'size', 'mode', 'soname', 'needed'}
                    and type(public_elf['path']) is str and Path(public_elf['path']).name == name
                    and type(public_elf['sha256']) is str and re.fullmatch('[a-f0-9]{64}', public_elf['sha256'])
                    and type(public_elf['mode']) is int and public_elf['mode'] in {0o644, 0o755}
                    and type(public_elf['size']) is int and 64 <= public_elf['size'] <= 33554432
                    and limit == 33554432 and deadline is not None)
            modes = {public_elf['mode']}
        retained.parent = root_fd; retained.name = name; retained.capture = None
        review_directory_custody(root_fd)
        if deadline is not None: require(time.monotonic() < deadline, 'retained read deadline exhausted')
        try: before = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError: return None
        require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
                and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) in modes
                and before.st_size <= limit and (public_elf is None or before.st_size == public_elf['size']))
        if deadline is not None: require(time.monotonic() < deadline, 'retained read deadline exhausted')
        retained.fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=root_fd)
        if deadline is not None: require(time.monotonic() < deadline, 'retained read deadline exhausted')
        retained.capture = checkout_input_fingerprint(before)
        require(checkout_input_fingerprint(os.fstat(retained.fd)) == retained.capture
                and not os.get_inheritable(retained.fd))
        data = (work_read_regular_descriptor(retained.fd, limit) if deadline is None else
                work_read_regular_descriptor(retained.fd, limit, deadline=deadline))
        if deadline is not None: require(time.monotonic() < deadline, 'retained read deadline exhausted')
        hashed = hashlib.sha256(data).hexdigest()
        if deadline is not None: require(time.monotonic() < deadline, 'retained read deadline exhausted')
        if public_elf is not None: require(len(data) == public_elf['size'] and hashed == public_elf['sha256'],
                                         'public ELF differs from source profile')
        held = checkout_input_fingerprint(os.fstat(retained.fd))
        if deadline is not None: require(time.monotonic() < deadline, 'retained read deadline exhausted')
        named = checkout_input_fingerprint(os.stat(name, dir_fd=root_fd, follow_symlinks=False))
        require(held == retained.capture == named)
        if deadline is not None: require(time.monotonic() < deadline, 'retained read deadline exhausted')
        return {'data': data, 'sha256': hashed, 'capture': list(retained.capture)}
    require(public_elf is None and deadline is None)
    # Only indexed working-tree bytes may have aliases. Custody, evidence and
    # metadata callers keep the strict single-link default.
    if indexed_blob is not None:
        require(type(indexed_blob) is dict and set(indexed_blob) == {'mode', 'oid'} and
                type(indexed_blob['mode']) is str and indexed_blob['mode'] in {'100644', '100755'} and type(indexed_blob['oid']) is str and
                re.fullmatch('[a-f0-9]{40}', indexed_blob['oid']))
    fingerprint = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns,
                            s.st_uid, s.st_gid, s.st_nlink)
    parts = name.split('/')
    require(parts and all(p not in {'', '.', '..', '.git'} and '\x00' not in p for p in parts))
    held = SimpleNamespace(directory=None, leaf=None)
    primary = None
    try:
        held.directory = os.dup(root_fd)
        for part in parts[:-1]:
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.directory)
            except FileNotFoundError:
                return None
            retired, held.directory = held.directory, child
            os.close(retired)
        try:
            before = os.stat(parts[-1], dir_fd=held.directory, follow_symlinks=False)
        except FileNotFoundError:
            return None
        require(uid is None or before.st_uid == uid)
        if stat.S_ISLNK(before.st_mode):
            require(links and before.st_nlink == 1)
            data = os.fsencode(os.readlink(parts[-1], dir_fd=held.directory)); mode = '120000'
        else:
            require(stat.S_ISREG(before.st_mode) and before.st_size <= limit and before.st_nlink >= 1)
            if before.st_nlink != 1:
                require(indexed_blob is not None and before.st_uid == os.getuid(),
                        'aliased source requires an operator-owned exact indexed blob')
            held.leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=held.directory)
            require(fingerprint(os.fstat(held.leaf)) == fingerprint(before))
            streamed_size = 0; streamed_sha = hashlib.sha256()
            streamed_oid = hashlib.sha1(b'blob ' + str(before.st_size).encode() + b'\0')
            def consume(part):
                nonlocal streamed_size
                streamed_size += len(part); streamed_sha.update(part); streamed_oid.update(part); consumer(part)
            data = work_read_regular_descriptor(held.leaf, limit, **({} if consumer is None else {'consumer': consume}))
            require(fingerprint(os.fstat(held.leaf)) == fingerprint(before))
            mode = '100755' if before.st_mode & 0o100 else '100644'
        after = os.stat(parts[-1], dir_fd=held.directory, follow_symlinks=False)
        if consumer is not None:
            require(stat.S_ISREG(before.st_mode) and fingerprint(before) == fingerprint(after)
                    and streamed_size == before.st_size and streamed_size <= limit)
            return {'mode': mode, 'sha256': streamed_sha.hexdigest(), 'oid': streamed_oid.hexdigest(),
                    'size': streamed_size, 'metadata': fingerprint(after), 'data': None}
        require(fingerprint(before) == fingerprint(after) and len(data) <= limit)
        oid = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
        if before.st_nlink != 1:
            require({'mode': mode, 'oid': oid} == indexed_blob, 'aliased working bytes differ from exact index')
        return {'mode': mode, 'sha256': hashlib.sha256(data).hexdigest(), 'oid': oid,
                'size': len(data), 'metadata': fingerprint(after), 'data': data}
    except BaseException as error:
        primary = error
        raise
    finally:
        try: work_close_descriptors(held, ('leaf', 'directory'))
        except BaseException as cleanup:
            if primary is not None: raise WorkResourceError((primary, cleanup)) from cleanup
            raise


def owner_export_git_limits(file_limit):
    import resource
    resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024))


def owner_export_git_command(directory, args):
    return ['/usr/bin/git', '--no-optional-locks', '-c', 'core.hooksPath=/dev/null',
        '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', '-c', 'core.attributesFile=/dev/null',
        '-c', 'core.excludesFile=/dev/null',
        '-c', 'credential.helper=', '-c', 'core.askPass=/usr/bin/false', '-c', 'core.sshCommand=/usr/bin/false',
        '-c', 'http.extraHeader=', '-c', 'gc.auto=0', '-c', 'maintenance.auto=false', '-c', 'protocol.allow=never',
        *[part for protocol in ('http', 'https', 'ssh', 'git', 'ext', 'file')
          for part in ('-c', 'protocol.' + protocol + '.allow=never')], '-C', str(directory), *args]


def owner_export_git_child_guard():
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            'Git child ownership requires default child reaping')
    require(len(os.listdir('/proc/self/task')) == 1, 'Git child ownership requires a single-thread owner')


def owner_export_git_cleanup(process):
    if process.returncode is not None: return
    # Our unreaped direct child pins its PID/PGID under this ownership contract.
    # Never signal a recycled number or make an unbounded cleanup/reap claim.
    owner_export_git_child_guard()
    try: os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError: pass
    try: process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        require(False, 'Git child cleanup uncertain after bounded reap')


def owner_export_git_fd(fd, limit, output=False):
    require(type(fd) is int and fd >= 3, 'private Git descriptor required')
    info = os.fstat(fd); flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    access = flags & os.O_ACCMODE
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and
            stat.S_IMODE(info.st_mode) == 0o600 and 0 <= info.st_size <= limit and
            not flags & os.O_APPEND and access in ({os.O_WRONLY, os.O_RDWR} if output else {os.O_RDONLY, os.O_RDWR}) and
            os.lseek(fd, 0, os.SEEK_CUR) == 0 and (not output or info.st_size == 0),
            'private Git descriptor ownership, mode, offset or size differs')
    return checkout_input_fingerprint(info)


def owner_export_git(directory, args, env, payload=None, limit=OWNER_EXPORT_LIMIT, file_limit=None, pass_fds=(), timeout=150,
                     input_fd=None, output_fd=None):
    # One fixed command boundary for ordinary plumbing and raw-object streaming.
    require(input_fd is None or payload is None, 'Git input descriptor and byte payload are exclusive')
    require(input_fd is None or output_fd is None, 'Git input and output descriptors are exclusive')
    descriptor_limit = file_limit or limit
    incoming = None if input_fd is None else owner_export_git_fd(input_fd, descriptor_limit)
    outgoing = None if output_fd is None else owner_export_git_fd(output_fd, descriptor_limit, output=True)
    command = owner_export_git_command(directory, args)
    owner_export_git_child_guard()
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors, tempfile.TemporaryFile() as input_file:
        if payload is not None: input_file.write(payload); input_file.seek(0)
        process = subprocess.Popen(command, env={**env, 'GIT_NO_REPLACE_OBJECTS': '1'},
                                   stdin=input_file if input_fd is None else input_fd,
                                   stdout=output if output_fd is None else output_fd, stderr=errors,
                                   pass_fds=pass_fds, start_new_session=True,
                                   preexec_fn=lambda: owner_export_git_limits(file_limit or limit))
        try:
            code = process.wait(timeout=timeout)
        except BaseException:
            owner_export_git_cleanup(process); raise
        owner_export_git_child_guard()
        require(code == 0, 'owner export Git operation refused; source and active work preserved')
        if incoming is not None:
            require(checkout_input_fingerprint(os.fstat(input_fd)) == incoming, 'Git input descriptor changed')
        if outgoing is not None:
            current = checkout_input_fingerprint(os.fstat(output_fd))
            require(current[:6] == outgoing[:6] and 0 <= current[6] <= descriptor_limit and
                    os.lseek(output_fd, 0, os.SEEK_CUR) == current[6], 'Git output descriptor changed or exceeded bound')
            return b''
        output.seek(0); result = output.read(limit + 1)
        require(len(result) <= limit)
        return result


def owner_raw_pack_checksum(fd, count, remaining):
    before = checkout_input_fingerprint(os.fstat(fd)); size = before[6]
    require(32 <= size <= OWNER_EXPORT_BUNDLE_LIMIT, 'raw pack size bound exceeded')
    require(os.pread(fd, 12, 0) == b'PACK' + (2).to_bytes(4, 'big') + count.to_bytes(4, 'big'),
            'raw pack header differs from verified object inventory')
    checksum = hashlib.sha1(); offset = 0
    while offset < size - 20:
        remaining(); chunk = os.pread(fd, min(65536, size - 20 - offset), offset)
        require(bool(chunk), 'raw pack ended before checksum'); checksum.update(chunk); offset += len(chunk)
    require(os.pread(fd, 20, size - 20) == checksum.digest() and
            checkout_input_fingerprint(os.fstat(fd)) == before, 'raw pack checksum or descriptor changed')
    return checksum.hexdigest()


def owner_raw_bundle_inventory(git, commit, reason='bundle contains objects outside admitted raw history'):
    reachable = git('rev-list', '--objects', '--no-object-names', commit).splitlines()
    packed = git('cat-file', '--batch-all-objects', '--batch-check=%(objectname)').splitlines()
    require(all(re.fullmatch(rb'[a-f0-9]{40}', oid) for oid in [*reachable, *packed])
            and len(reachable) == len(set(reachable)) and len(packed) == len(set(packed))
            and set(reachable) == set(packed), reason)
    return set(packed)


def owner_raw_edges(kind, oid, data, edge_limit=None):
    edge_limit = OWNER_RAW_EDGE_LIMIT if edge_limit is None else edge_limit
    if kind == 'blob': return []
    if kind == 'commit':
        commit = owner_raw_commit_data(oid, data)
        return [(commit['tree'], 'tree'), *[(parent, 'commit') for parent in commit['parents']]]
    require(kind == 'tree')
    edges = []; offset = 0; names = set(); previous = None
    while offset < len(data):
        space = data.find(b' ', offset); nul = data.find(b'\0', space + 1)
        require(space > offset and nul > space and nul + 21 <= len(data), 'malformed raw tree')
        mode = data[offset:space]; name = data[space + 1:nul]
        require(mode in {b'40000', b'100644', b'100755', b'120000', b'160000'} and bool(name) and
                name not in {b'.', b'..'} and b'/' not in name and name not in names, 'malformed raw tree entry')
        key = name + (b'/' if mode == b'40000' else b'')
        require(previous is None or previous < key, 'noncanonical raw tree order')
        names.add(name); previous = key
        child = data[nul + 1:nul + 21].hex(); offset = nul + 21
        # A gitlink names another repository, not a reachable object in this one.
        if mode != b'160000': edges.append((child, 'tree' if mode == b'40000' else 'blob'))
        require(len(names) <= edge_limit, 'raw tree entry bound exceeded')
    return edges


def owner_export_raw_bundle(source_fd, env, temporary, request):
    """Complete actual object closure; shallow/replacement history is not used."""
    limits = owner_raw_limits(request)
    deadline = time.monotonic() + limits['seconds']
    def remaining():
        value = deadline - time.monotonic()
        require(value > 0, 'raw history time bound exceeded')
        return value
    fd = review_open_directory(temporary, os.getuid())
    try: owner_raw_space(fd, limits)
    finally: os.close(fd)
    with tempfile.TemporaryDirectory(prefix='.raw-source-', dir=temporary) as private:
        private = Path(private); bare_path = private / 'source.git'
        def bare(*args, payload=None, input_fd=None):
            return owner_export_git(private, ['--git-dir=' + str(bare_path), *args], env, payload,
                                    file_limit=OWNER_EXPORT_BUNDLE_LIMIT, timeout=remaining(), input_fd=input_fd)
        owner_export_git(private, ['init', '--bare', '--template=', str(bare_path)], env, timeout=remaining())
        objects = {request['expectedCommit']: 'commit'}; queue = [request['expectedCommit']]
        graph = {}; total = edge_count = 0
        with tempfile.TemporaryFile() as errors:
            owner_export_git_child_guard()
            process = subprocess.Popen(owner_export_git_command('/proc/self/fd/' + str(source_fd), ['cat-file', '--batch']),
                env={**env, 'GIT_NO_REPLACE_OBJECTS': '1'}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                pass_fds=(source_fd,), start_new_session=True, bufsize=0,
                preexec_fn=lambda: owner_export_git_limits(OWNER_EXPORT_LIMIT))
            buffer = bytearray()
            def more():
                ready, _, _ = select.select([process.stdout], [], [], remaining())
                require(bool(ready), 'raw history time bound exceeded')
                chunk = os.read(process.stdout.fileno(), 65536)
                require(bool(chunk), 'raw object stream ended before completion')
                buffer.extend(chunk)
            def take(count):
                while len(buffer) < count: more()
                result = bytes(buffer[:count]); del buffer[:count]
                return result
            def header():
                while b'\n' not in buffer:
                    require(len(buffer) <= 256, 'raw object header bound exceeded'); more()
                length = buffer.index(b'\n')
                require(length <= 256, 'raw object header bound exceeded')
                return take(length + 1)[:-1].split()
            try:
                while queue:
                    remaining(); oid = queue.pop(); kind = objects[oid]
                    process.stdin.write((oid + '\n').encode())
                    fields = header()
                    require(fields != [oid.encode(), b'missing'], 'missing raw object ' + oid + ' in admitted history')
                    require(len(fields) == 3 and fields[:2] == [oid.encode(), kind.encode()] and
                            re.fullmatch(rb'[0-9]{1,10}', fields[2]), 'raw object type or header mismatch')
                    size = int(fields[2]); total += size
                    require(size <= limits['objectBytes'] and total <= limits['bytes'],
                            'raw history byte bound exceeded')
                    digestor = hashlib.sha1(kind.encode() + b' ' + str(size).encode() + b'\0')
                    captured = bytearray(); left = size
                    while left:
                        chunk = take(min(left, 65536)); digestor.update(chunk); left -= len(chunk)
                        if kind != 'blob': captured.extend(chunk)
                    require(take(1) == b'\n' and digestor.hexdigest() == oid, 'raw object SHA mismatch')
                    edges = owner_raw_edges(kind, oid, bytes(captured), limits['edges'])
                    edge_count += len(edges); require(edge_count <= limits['edges'], 'raw history edge bound exceeded')
                    graph[oid] = [child for child, _ in edges]
                    for child, child_kind in edges:
                        if child in objects: require(objects[child] == child_kind, 'raw object type conflict')
                        else:
                            require(len(objects) < limits['objects'], 'raw history object bound exceeded')
                            objects[child] = child_kind; queue.append(child)
                require(not buffer, 'unexpected raw object stream suffix')
                process.stdin.close()
                require(process.wait(timeout=remaining()) == 0, 'raw object reader failed')
                owner_export_git_child_guard()
                require(process.stdout.read(1) == b'', 'unexpected raw object stream suffix')
            finally:
                try: owner_export_git_cleanup(process)
                finally:
                    if not process.stdin.closed: process.stdin.close()
                    process.stdout.close()
        states = {}; pending = [(request['expectedCommit'], False)]
        while pending:
            remaining(); oid, finished = pending.pop()
            if finished: states[oid] = 2; continue
            if states.get(oid) == 2: continue
            require(states.get(oid) != 1, 'raw history object cycle')
            states[oid] = 1; pending.append((oid, True))
            pending.extend((child, False) for child in reversed(graph[oid]))
        expected = {oid.encode() for oid in objects}
        pack_fd = os.open(private / 'verified.pack', os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            # Explicit verified OIDs, never revision traversal or source names.
            owner_export_git('/proc/self/fd/' + str(source_fd),
                ['pack-objects', '--stdout', '--delta-base-offset', '--threads=1', '--window-memory=64m'], env,
                payload=b''.join(oid + b'\n' for oid in sorted(expected)), file_limit=OWNER_EXPORT_BUNDLE_LIMIT,
                pass_fds=(source_fd,), timeout=remaining(), output_fd=pack_fd)
            sealed = checkout_input_fingerprint(os.fstat(pack_fd))
            checksum = owner_raw_pack_checksum(pack_fd, len(expected), remaining)
            os.lseek(pack_fd, 0, os.SEEK_SET)
            require(bare('index-pack', '--stdin', '--max-input-size=' + str(OWNER_EXPORT_BUNDLE_LIMIT), '--threads=1',
                         input_fd=pack_fd) == ('pack\t' + checksum + '\n').encode(), 'raw pack import checksum differs')
            require(checkout_input_fingerprint(os.fstat(pack_fd)) == sealed, 'raw pack descriptor changed during import')
        finally: os.close(pack_fd)
        bare('update-ref', request['sourceRef'], request['expectedCommit'])
        require(owner_raw_bundle_inventory(bare, request['expectedCommit']) == expected,
                'raw scratch contains incomplete or unadmitted history')
        bare('bundle', 'create', str(temporary / 'source.bundle'), request['sourceRef'])
        remaining()
        return expected


def owner_export_state(source_fd, source, common, gitdir, request, env):
    git = lambda *args: owner_export_git('/proc/self/fd/' + str(source_fd), list(args), env, pass_fds=(source_fd,))
    require(git('rev-parse', '--show-toplevel').decode().strip() == str(source))
    require(git('rev-parse', '--path-format=absolute', '--git-common-dir').decode().strip() == str(common))
    require(git('rev-parse', '--absolute-git-dir').decode().strip() == str(gitdir))
    require(git('symbolic-ref', '-q', 'HEAD').decode().strip() == request['sourceRef'])
    require(git('rev-parse', '--show-object-format').strip() == b'sha1')
    replacements = owner_replace_inventory(git)
    if request['schema'] >= 3:
        require(hashlib.sha256(encoded(replacements)).hexdigest() == request['replacementRefsSha256'],
                'replacement reference inventory differs from reviewed raw-object admission')
    else:
        require(not replacements, 'legacy owner export refuses replacement references')
    metadata = {}
    for root, prefix, names in [(common, 'common', ['config', 'packed-refs', 'info/exclude',
                'info/grafts', 'objects/info/alternates', 'objects/info/http-alternates', 'shallow']),
                (gitdir, 'worktree', ['HEAD', 'index', 'config.worktree'])]:
        fd = review_open_directory(root, os.getuid())
        try:
            for name in names:
                value = review_read_entry(fd, name, OWNER_REPLACE_REF_BYTES if name == 'shallow' else OWNER_EXPORT_LIMIT,
                                          uid=os.getuid() if name == 'shallow' else None)
                if name in {'info/grafts', 'objects/info/alternates', 'objects/info/http-alternates'} or name == 'shallow' and request['schema'] < 4:
                    require(value is None or value['size'] == 0, 'unsupported repository ancestry or alternate object state')
                if name == 'shallow' and request['schema'] == 4: shallow = owner_shallow_inventory(value)
                metadata[prefix + '/' + name] = None if value is None else {k: v for k, v in value.items() if k != 'data'}
        finally: os.close(fd)
    if request['schema'] == 4:
        require(hashlib.sha256(encoded(shallow)).hexdigest() == request['shallowRefsSha256'],
                'shallow inventory differs from reviewed raw-object admission')
    require(not list((common / 'objects/pack').glob('*.promisor')))
    # Config reads return names only, never values, and cannot execute helpers.
    config_keys = git('config', '--includes', '--name-only', '--list').decode().lower().splitlines()
    require(not any(k == 'extensions.partialclone' or k.startswith('remote.') and k.endswith('.promisor')
                    or k == 'include.path' or k.startswith('includeif.') and k.endswith('.path') for k in config_keys))
    require(git('rev-parse', '--verify', 'HEAD^{commit}').decode().strip() == request['expectedCommit'])
    require(git('rev-parse', '--verify', request['sourceRef'] + '^{commit}').decode().strip() == request['expectedCommit'])
    if request['schema'] >= 3: raw_commit = owner_raw_commit(git, request['expectedCommit'])
    baseline = {}
    for item in git('ls-tree', '-r', '-z', request['expectedCommit']).split(b'\0'):
        if not item: continue
        header, raw_name = item.split(b'\t', 1); mode, kind, oid = header.decode().split()
        require(kind == 'blob' and mode in {'100644', '100755', '120000'})
        baseline[raw_name.decode('utf-8')] = {'mode': mode, 'oid': oid}
    index = {}
    for entry in git('ls-files', '--stage', '--sparse', '-v', '-z').split(b'\0'):
        if not entry: continue
        header, raw_name = entry.split(b'\t', 1)
        flag, mode, oid, stage = header.decode().split()
        require(flag == 'H' and stage == '0' and mode in {'100644', '100755', '120000'} and re.fullmatch('[a-f0-9]{40}', oid))
        name = raw_name.decode('utf-8'); review_export_path(name, classify=False); require(name not in index)
        index[name] = {'mode': mode, 'oid': oid}
        if baseline.get(name) != index[name]:
            review_export_path(name, git('cat-file', 'blob', oid))
    require(len(index) <= 30000)
    untracked = sorted(x.decode('utf-8') for x in git('ls-files', '--others', '--exclude-standard', '-z').split(b'\0') if x)
    require(untracked == sorted(request['untracked']) and len(untracked) <= 256,
            'owner export requires the complete explicitly reviewed nonignored untracked file list')
    for name in untracked: review_export_path(name, classify=False)
    entries = {}; changed = {}; total = 0
    for name in sorted(set(index) | set(untracked)):
        indexed_blob = index.get(name)
        value = review_read_entry(source_fd, name, min(OWNER_EXPORT_LIMIT, OWNER_EXPORT_SCAN_LIMIT - total), links=name in index,
                                  indexed_blob=indexed_blob if indexed_blob and indexed_blob['mode'] in {'100644', '100755'} else None)
        if value is not None: total += value['size']
        require(total <= OWNER_EXPORT_SCAN_LIMIT)
        entries[name] = None if value is None else {k: v for k, v in value.items() if k != 'data'}
        if name in untracked:
            require(value is not None and value['mode'] in {'100644', '100755'})
        if value is not None and (name not in index or {k: value[k] for k in ('mode', 'oid')} != index[name]):
            changed[name] = value['data']
        if value is not None and baseline.get(name) != {k: value[k] for k in ('mode', 'oid')}:
            review_export_path(name, value['data'])
    require(sum(map(len, changed.values())) <= OWNER_EXPORT_LIMIT)
    capture = {'index': index, 'entries': entries, 'metadata': metadata, 'untracked': untracked}
    if request['schema'] >= 3: capture.update(replacementRefs=replacements, rawCommit=raw_commit)
    if request['schema'] == 4:
        capture['shallow'] = shallow
    return capture, changed


def owner_evidence_capture(fleet, request):
    evidence = request.get('evidence', [])
    require(type(evidence) is list and len(evidence) <= 512)
    fd = review_open_directory(fleet, os.getuid())
    result = {}; total = 0
    try:
        for item in evidence:
            require(type(item) is dict and set(item) == {'name', 'path', 'sha256'})
            name, path = item['name'], item['path']
            require(type(name) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,127}', name) and name not in result)
            require(type(path) is str and path.startswith('.jv/docs/audits/'))
            review_export_path(path, classify=False)
            require(type(item['sha256']) is str and re.fullmatch('[a-f0-9]{64}', item['sha256']))
            value = review_read_entry(fd, path, OWNER_EXPORT_LIMIT - total, uid=os.getuid())
            require(value is not None and value['mode'] in {'100644', '100755'} and value['sha256'] == item['sha256'])
            total += value['size']; require(total <= OWNER_EXPORT_LIMIT)
            result[name] = {'path': path, 'sha256': value['sha256'], 'size': value['size'],
                            'metadata': value['metadata'], 'contentBase64': base64.b64encode(value['data']).decode()}
        return result
    finally: os.close(fd)


def owner_export_result(request, identifier, provenance):
    prefix = 'review-owner-exports/' + identifier + '/'
    hashes = {**provenance['artifactSha256'], 'provenance.json': identifier}
    return {'schema': 1, 'exportId': identifier, 'repository': request['repository'],
            'sourceRef': request['sourceRef'], 'expectedCommit': request['expectedCommit'],
            'bundleSha256': provenance['bundleSha256'], 'bundleSource': {'role': 'operator', 'path': prefix + 'source.bundle'},
            'inputs': [{'name': name, 'source': {'role': 'operator', 'path': prefix + name}, 'sha256': value}
                       for name, value in sorted(hashes.items())],
            'hostedIdentityVerified': False, 'secretContentValidated': False, 'sourceChanges': False}


def review_owner_export(request_path, expected, engine=None, request_data=None, existing_export=None):
    policy, _ = review_runtime(engine); uid = policy['operatorUid']; operator = pwd.getpwuid(uid)
    require(os.getuid() == os.geteuid() == uid != 0, 'owner export must run unprivileged as the configured operator')
    data = request_data if request_data is not None else candidate_read(Path(request_path).parent, Path(request_path).name, limit=OWNER_REVIEW_REQUEST_LIMIT)
    require(type(data) is bytes and len(data) <= OWNER_REVIEW_REQUEST_LIMIT)
    require(hashlib.sha256(data).hexdigest() == expected)
    request = owner_export_request(json.loads(data, object_pairs_hook=unique_object))
    os.umask(0o077)
    fleet = Path(policy['operatorHome']) / 'revealfleet'; source = Path(request['sourceRoot'])
    require(source.is_absolute() and source.is_relative_to(fleet) and source != fleet and '..' not in source.parts)
    source_fd = review_open_directory(source, uid)
    env = {'PATH': PATH, 'HOME': operator.pw_dir, 'LANG': 'C.UTF-8', 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_REPLACE_OBJECTS': '1',
           'GIT_NO_LAZY_FETCH': '1', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_ATTR_NOSYSTEM': '1'}
    try:
        git = lambda *args: owner_export_git('/proc/self/fd/' + str(source_fd), list(args), env, pass_fds=(source_fd,))
        common = fleet / REVIEW_REPOSITORIES[request['repository']] / '.git'
        fd = review_open_directory(common, uid); os.close(fd)
        gitdir = Path(git('rev-parse', '--absolute-git-dir').decode().strip())
        require(gitdir == common or gitdir.is_relative_to(common / 'worktrees'))
        first, working_bytes = owner_export_state(source_fd, source, common, gitdir, request, env)
        evidence = owner_evidence_capture(fleet, request)
        if existing_export is not None:
            # Pack bytes are not canonical. Consume the exact reviewed artifact,
            # while separately proving its source/evidence still match live work.
            require(type(existing_export) is str and re.fullmatch('[a-f0-9]{64}', existing_export))
            prefix = 'review-owner-exports/' + existing_export + '/'
            provenance = json.loads(operator_export_read(prefix + 'provenance.json', OWNER_EXPORT_LIMIT, policy), object_pairs_hook=unique_object)
            owner_raw_provenance(provenance)
            require(provenance['request'] == request and provenance['capture'] == json.loads(encoded(first)),
                    'owner source differs from the planned snapshot')
            names = OWNER_EXPORT_FILES if request['schema'] == 1 else OWNER_EVIDENCE_FILES
            for name in sorted(names - {'provenance.json'}):
                value = operator_export_read(prefix + name, OWNER_EXPORT_BUNDLE_LIMIT if name == 'source.bundle' else OWNER_EXPORT_LIMIT, policy)
                if name == 'evidence.json': require(value == encoded(evidence), 'review evidence differs from the planned snapshot')
            second, _ = owner_export_state(source_fd, source, common, gitdir, request, env)
            require(first == second and evidence == owner_evidence_capture(fleet, request),
                    'source or evidence changed during pinned export verification')
            print(json.dumps(owner_export_result(request, existing_export, provenance), sort_keys=True))
            return
        exports = fleet / 'review-owner-exports'
        if not exports.exists() and not exports.is_symlink(): exports.mkdir(mode=0o700)
        info = exports.lstat(); require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700)
        with tempfile.TemporaryDirectory(prefix='.export-', dir=exports) as temporary:
            temporary = Path(temporary); bundle = temporary / 'source.bundle'
            raw_objects = None
            if request['schema'] == 4:
                raw_objects = owner_export_raw_bundle(source_fd, env, temporary, request)
            else:
                owner_export_git('/proc/self/fd/' + str(source_fd), ['bundle', 'create', str(bundle), request['sourceRef']],
                                 env, file_limit=OWNER_EXPORT_BUNDLE_LIMIT, pass_fds=(source_fd,))
            require(bundle.stat().st_size <= OWNER_EXPORT_BUNDLE_LIMIT)
            require(owner_export_git(source, ['bundle', 'list-heads', str(bundle)], env).decode().splitlines()
                    == [request['expectedCommit'] + ' ' + request['sourceRef']])
            scratch = temporary / 'validation.git'
            owner_export_git(temporary, ['init', '--bare', '--template=', str(scratch)], env)
            def bare(*args, payload=None):
                return owner_export_git(temporary, ['--git-dir=' + str(scratch), *args], env, payload,
                                        file_limit=OWNER_EXPORT_BUNDLE_LIMIT)
            bare('bundle', 'verify', str(bundle))
            if request['schema'] >= 3:
                # Import the entire bundle pack before fetching its selected head,
                # so extra unreachable objects cannot hide outside fetched history.
                bare('bundle', 'unbundle', str(bundle))
            bare('-c', 'protocol.file.allow=always', 'fetch', '--no-tags', str(bundle), request['expectedCommit'])
            if request['schema'] >= 3:
                reachable = (raw_objects if raw_objects is not None else
                             set(git('rev-list', '--objects', '--no-object-names', request['expectedCommit']).splitlines()))
                require(owner_raw_bundle_inventory(bare, request['expectedCommit']) == reachable,
                        'bundle contains objects outside admitted raw history')
                require(owner_raw_commit(lambda *a: bare(*a), request['expectedCommit']) == first['rawCommit'])
            head_tree = bare('rev-parse', request['expectedCommit'] + '^{tree}').decode().strip()
            head_entries = {}
            for item in bare('ls-tree', '-r', '-z', head_tree).split(b'\0'):
                if not item: continue
                header, name = item.split(b'\t', 1); mode, kind, oid = header.decode().split()
                require(kind == 'blob' and mode in {'100644', '100755', '120000'})
                head_entries[name.decode('utf-8')] = {'mode': mode, 'oid': oid}
            for name, entry in first['index'].items():
                if head_entries.get(name) != entry:
                    blob = git('cat-file', 'blob', entry['oid'])
                    require(hashlib.sha1(b'blob ' + str(len(blob)).encode() + b'\0' + blob).hexdigest() == entry['oid'])
                    require(bare('hash-object', '-w', '--stdin', '--no-filters', payload=blob).decode().strip() == entry['oid'])
            def tree(entries):
                bare('read-tree', '--empty')
                records = b''.join((entry['mode'] + ' ' + entry['oid'] + '\t').encode() + name.encode() + b'\0'
                                   for name, entry in sorted(entries.items()))
                if records: bare('update-index', '-z', '--index-info', payload=records)
                return bare('write-tree').decode().strip()
            staged_tree = tree(first['index'])
            work_entries = {}
            for name in first['index']:
                value = first['entries'][name]
                if value is not None:
                    work_entries[name] = {k: value[k] for k in ('mode', 'oid')}
                    if name in working_bytes:
                        require(bare('hash-object', '-w', '--stdin', '--no-filters', payload=working_bytes[name]).decode().strip() == value['oid'])
            working_tree = tree(work_entries)
            def diff(before, after): return bare('diff-tree', '-p', '--binary', '--no-commit-id', '--no-ext-diff', '--no-textconv', before, after, '--')
            staged_patch = diff(head_tree, staged_tree); worktree_patch = diff(staged_tree, working_tree)
            bare('read-tree', head_tree)
            for patch, expected_tree in [(staged_patch, staged_tree), (worktree_patch, working_tree)]:
                if patch: bare('apply', '--cached', '--binary', '--whitespace=nowarn', '-', payload=patch)
                require(bare('write-tree').decode().strip() == expected_tree, 'dirty patch reproduction mismatch')
            second, _ = owner_export_state(source_fd, source, common, gitdir, request, env)
            require(first == second, 'owner work changed during export; retry without modifying source')
            require(evidence == owner_evidence_capture(fleet, request), 'review evidence changed during export')
            untracked = {name: {**first['entries'][name], 'contentBase64': base64.b64encode(working_bytes[name]).decode()}
                         for name in first['untracked']}
            payloads = {'staged.patch': staged_patch, 'worktree.patch': worktree_patch, 'untracked.json': encoded(untracked)}
            if request['schema'] >= 2: payloads['evidence.json'] = encoded(evidence)
            export_files = OWNER_EVIDENCE_FILES if request['schema'] >= 2 else OWNER_EXPORT_FILES
            provenance = {'schema': request['schema'], 'request': request, 'capture': first, 'headTree': head_tree,
                          'stagedTree': staged_tree, 'workingTree': working_tree, 'bundleSha256': digest(bundle),
                          'artifactSha256': {name: hashlib.sha256(value).hexdigest() for name, value in payloads.items()},
                          'hostedIdentityVerified': False, 'secretContentValidated': False}
            owner_raw_provenance(provenance)
            payloads['provenance.json'] = encoded(provenance)
            require(sum(map(len, payloads.values())) <= OWNER_EXPORT_LIMIT)
            identifier = hashlib.sha256(payloads['provenance.json']).hexdigest(); target = exports / identifier
            shutil.rmtree(scratch)
            for name, value in payloads.items():
                with (temporary / name).open('xb') as stream:
                    stream.write(value); stream.flush(); os.fsync(stream.fileno())
            with bundle.open('rb') as stream: os.fsync(stream.fileno())
            sync_directory(temporary)
            libc = ctypes.CDLL(None, use_errno=True)
            result = libc.renameat2(-100, os.fsencode(temporary), -100, os.fsencode(target), 1)
            if result != 0:
                require(ctypes.get_errno() == 17)
                fd = review_open_directory(target, uid)
                try:
                    require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700)
                    require(set(os.listdir(fd)) == export_files)
                    for name, value in payloads.items(): require(review_read_entry(fd, name, OWNER_EXPORT_LIMIT)['data'] == value)
                    require(digest(target / 'source.bundle') == provenance['bundleSha256'])
                finally: os.close(fd)
            sync_directory(exports)
            print(json.dumps(owner_export_result(request, identifier, provenance), sort_keys=True))
    finally: os.close(source_fd)


def review_source_request(source, policy=None):
    """An owner-reviewed file grant, never a directory or credential-home grant."""
    require(type(source) is dict and set(source) == {'role', 'path'})
    require(type(source['role']) is str and source['role'] in {*ROLES, 'operator'})
    path = source['path']
    require(type(path) is str and 0 < len(path) <= 1024)
    require(not path.startswith('/') and all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', p)
                                            and p not in {'.', '..'} for p in path.split('/')))
    if source['role'] == 'operator':
        parts = path.split('/')
        require(len(parts) == 3 and parts[0] == 'review-owner-exports' and
                re.fullmatch('[a-f0-9]{64}', parts[1]) and parts[2] in OWNER_EVIDENCE_FILES)
        policy = policy if policy is not None else load()[0]
        return Path(policy['operatorHome']) / 'revealfleet' / path
    return home(source['role']) / 'revealfleet' / path


def operator_export_read(relative, limit, policy):
    path = review_source_request({'role': 'operator', 'path': relative}, policy)
    identifier = path.parent.name
    uid = policy['operatorUid']
    fd = review_open_directory(path.parent, uid)
    try:
        require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700)
        inventory = set(os.listdir(fd))
        require(inventory in (OWNER_EXPORT_FILES, OWNER_EVIDENCE_FILES))
        for name in inventory:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1 and
                    stat.S_IMODE(info.st_mode) == 0o600 and
                    info.st_size <= (OWNER_EXPORT_BUNDLE_LIMIT if name == 'source.bundle' else OWNER_EXPORT_LIMIT))
        provenance = review_read_entry(fd, 'provenance.json', OWNER_EXPORT_LIMIT)
        require(provenance['sha256'] == identifier)
        record = json.loads(provenance['data'], object_pairs_hook=unique_object)
        owner_raw_provenance(record)
        require(inventory == (OWNER_EXPORT_FILES if record['schema'] == 1 else OWNER_EVIDENCE_FILES))
        hashes = record['artifactSha256']
        require(type(hashes) is dict and set(hashes) == inventory - {'source.bundle', 'provenance.json'})
        hashes = {**hashes, 'source.bundle': record['bundleSha256'], 'provenance.json': identifier}
        require(all(type(value) is str and re.fullmatch('[a-f0-9]{64}', value) for value in hashes.values()))
        value = provenance if path.name == 'provenance.json' else review_read_entry(fd, path.name, limit)
        require(value['size'] <= limit and value['sha256'] == hashes[path.name])
        return value['data']
    finally: os.close(fd)


def review_source_child(role, relative, limit, engine=None, input_grant=False):
    policy, _ = review_runtime(engine)
    kernel(role, policy)
    path = review_source_request({'role': role, 'path': relative}, policy)
    if input_grant:
        require(role in ROLES and limit == OWNER_EXPORT_LIMIT)
        review_export_path(relative)
        require(not any(p.lower() in {'vault', 'revvault', 'secrets', 'secret', 'vault.json'}
                        for p in relative.split('/')), 'private store is not an evidence artifact')
        raw = sys.stdin.buffer.read(OWNER_REVIEW_REQUEST_LIMIT + 1)
        require(len(raw) <= OWNER_REVIEW_REQUEST_LIMIT)
        envelope = json.loads(raw, object_pairs_hook=unique_object)
        require(type(envelope) is dict and set(envelope) == {'schema', 'mode', 'pin'} and
                type(envelope['schema']) is int and envelope['schema'] == 2 and envelope['mode'] in {'plan', 'read'})
        require(envelope['pin'] is None if envelope['mode'] == 'plan' else input_grant_pin(envelope['pin']))
        root = home(role) / 'revealfleet'; descriptors = [review_open_directory(root, os.getuid())]; links = []
        try:
            require(not os.fstat(descriptors[0]).st_mode & 0o022)
            identity = lambda info: (info.st_dev, info.st_ino, info.st_uid, info.st_mode)
            root_identity = identity(os.fstat(descriptors[0]))
            parts = relative.split('/'); require(len(parts) <= 64)
            for part in parts[:-1]:
                parent = descriptors[-1]
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                descriptors.append(child)
                info = os.fstat(child)
                require(info.st_uid == os.getuid() and not info.st_mode & 0o022)
                links.append((parent, part, child, identity(info)))
            value = review_read_entry(descriptors[-1], parts[-1], limit, uid=os.getuid())
            require(value is not None and not value['metadata'][2] & 0o133)
            pin = {key: value[key] for key in ('sha256', 'size', 'mode', 'metadata')}
            pin = json.loads(encoded(pin)); input_grant_pin(pin)
            for parent, name, child, initial in links:
                before = os.fstat(child); after = os.stat(name, dir_fd=parent, follow_symlinks=False)
                require(identity(before) == identity(after) == initial and
                        before.st_uid == os.getuid() and not before.st_mode & 0o022)
            current = review_open_directory(root, os.getuid())
            try:
                require(identity(os.fstat(current)) == identity(os.fstat(descriptors[0])) == root_identity and
                        not os.fstat(current).st_mode & 0o022)
            finally: os.close(current)
            if envelope['mode'] == 'plan': sys.stdout.buffer.write(encoded(pin))
            else:
                require(pin == envelope['pin'], 'evidence artifact changed since plan')
                sys.stdout.buffer.write(value['data'])
        finally:
            for descriptor in reversed(descriptors): os.close(descriptor)
        return
    # Traverse and read as the owning private UID, never as root. Bound the
    # descriptor read before any bytes cross the privilege boundary.
    payload = operator_export_read(relative, limit, policy) if role == 'operator' else candidate_read(path.parent, path.name, limit=limit)
    sys.stdout.buffer.write(payload)


def source_bundle_custody(create=False):
    """Preserve accepted private custody and legacy traversal-only modes."""
    immutable(STATE)
    path = STATE / 'source-bundles'
    try:
        info = path.lstat()
    except FileNotFoundError:
        if not create: return path
        ensure_dir(path, mode=0o700)
        info = path.lstat()
    immutable(path)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
            stat.S_IMODE(info.st_mode) in {0o700, 0o755}, 'source bundle custody ownership or mode differs')
    return path


def checkout_sources(request, policy, dry_run=False, engine=None):
    """Stage only exact granted bytes through the existing root custody owner."""
    source_bundle_custody()
    custody = STATE / 'review-inputs' / (hashlib.sha256(encoded(request)).hexdigest() + '.json')
    if custody.exists():
        bundle_path = immutable(request['bundlePath'])
        require(bundle_path.is_file() and bundle_path.stat().st_nlink == 1
                and stat.S_IMODE(bundle_path.stat().st_mode) == 0o600
                and bundle_path.stat().st_size <= 256 * 1024 * 1024
                and digest(bundle_path) == request['bundleSha256'])
        inputs = json.loads(immutable(custody).read_bytes())
        require(type(inputs) is dict and set(inputs) == {item['name'] for item in request['inputs']})
        total = 0
        for item in request['inputs']:
            payload = base64.b64decode(inputs[item['name']], validate=True)
            total += len(payload)
            require(hashlib.sha256(payload).hexdigest() == item['sha256'])
        require(total <= 16 * 1024 * 1024)
        return inputs
    def read(source, expected, limit):
        review_source_request(source, policy)
        role = source['role']
        uid = policy['operatorUid'] if role == 'operator' else policy['agents'][role]['uid']
        gid = pwd.getpwuid(uid).pw_gid if role == 'operator' else uid
        source_home = Path(policy['operatorHome']) if role == 'operator' else home(role)
        result = subprocess.run(review_child_command(engine, 'review-source-child', role, source['path'], limit),
                                cwd=source_home / 'revealfleet', env=environment(policy, role), stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=60,
                                preexec_fn=lambda: drop_identity(uid, gid))
        require(result.returncode == 0 and len(result.stdout) <= limit)
        require(hashlib.sha256(result.stdout).hexdigest() == expected)
        return result.stdout
    bundle = read(request['bundleSource'], request['bundleSha256'], 256 * 1024 * 1024)
    inputs = {}
    total = 0
    for item in request['inputs']:
        payload = read(item['source'], item['sha256'], 16 * 1024 * 1024)
        total += len(payload)
        require(total <= 16 * 1024 * 1024)
        inputs[item['name']] = base64.b64encode(payload).decode('ascii')
    if not dry_run:
        source_bundle_custody(create=True)
        publish(Path(request['bundlePath']), bundle, 0o600)
        ensure_dir(STATE / 'review-inputs', mode=0o700)
        publish(custody, encoded(inputs), 0o600)
    return inputs


def checkout_private_parents(role, target):
    fleet = home(role) / 'revealfleet'
    private_dir(fleet, os.getuid())
    fd = review_open_directory(fleet, os.getuid())
    try:
        checkout_input_directory_identity(fd)
        for name in ('.reviews', target.parent.name):
            try: os.mkdir(name, mode=0o700, dir_fd=fd)
            except FileExistsError: pass
            require(stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode))
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            try:
                checkout_input_directory_identity(child)
                os.fsync(child); os.fsync(fd)
            except BaseException:
                os.close(child); raise
            os.close(fd); fd = child
    finally: os.close(fd)


def checkout_input_directory_identity(fd):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
    return info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode)


def checkout_input_fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def checkout_input_replay(fd, name, payload, mode):
    """Read and sync the exact single-link winner through the held directory."""
    try:
        child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    except FileNotFoundError: return False
    try:
        before = os.fstat(child)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and before.st_nlink == 1
                and stat.S_IMODE(before.st_mode) == mode and before.st_size == len(payload))
        with os.fdopen(os.dup(child), 'rb') as stream: data = stream.read(len(payload) + 1)
        require(data == payload)
        os.fsync(child); os.fsync(fd)
        require(checkout_input_fingerprint(os.fstat(child)) == checkout_input_fingerprint(before)
                == checkout_input_fingerprint(os.stat(name, dir_fd=fd, follow_symlinks=False)))
        return True
    finally: os.close(child)


def checkout_input_publish(fd, name, payload, mode=0o600):
    """Shared input publication: atomic no-replace, durable exact replay."""
    checkout_input_directory_identity(fd)
    require(type(name) is str and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}', name)
            and type(payload) is bytes and len(payload) <= OWNER_EXPORT_LIMIT and mode in {0o600, 0o644})
    if checkout_input_replay(fd, name, payload, mode): return
    temporary = '.input-' + secrets.token_hex(16)
    child = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=fd)
    # Never clean up by a mutable path on error. A death or ambiguous namespace
    # leaves a hidden partial, not a multi-link or partially written final input.
    with os.fdopen(child, 'wb') as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(payload); stream.flush(); os.fsync(stream.fileno())
        staged = os.fstat(stream.fileno())
        require(stat.S_ISREG(staged.st_mode) and staged.st_uid == os.getuid() and staged.st_nlink == 1)
    os.fsync(fd)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(fd, os.fsencode(temporary), fd, os.fsencode(name), 1) != 0:
        error = ctypes.get_errno()
        if error != 17: raise OSError(error, 'atomic input publication failed')
        require(checkout_input_replay(fd, name, payload, mode), 'input publication winner disappeared')
        # The losing stage may have been replaced by private work. Even a
        # matching stat followed by unlink would introduce a replacement race.
        # Retain it without cleanup, just as for a concurrent evidence stage.
    require(checkout_input_replay(fd, name, payload, mode), 'published input disappeared')


def checkout_input_evidence(fd, evidence):
    """Decoded evidence uses the same writer and preserves legacy 0644 files."""
    require(type(evidence) is dict and len(evidence) <= 512)
    def verify(child):
        checkout_input_directory_identity(child)
        names = set()
        with os.scandir(child) as entries:
            for entry in entries:
                require(len(names) < len(evidence) and entry.name in evidence and entry.name not in names,
                        'unexpected private evidence entry')
                names.add(entry.name)
        require(names == set(evidence))
        for name, value in evidence.items():
            require(checkout_input_replay(child, name, value, 0o644))
        os.fsync(child)
    try:
        child = os.open('evidence', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    except FileNotFoundError:
        temporary = '.evidence-' + secrets.token_hex(16)
        os.mkdir(temporary, mode=0o700, dir_fd=fd); os.fsync(fd)
        child = os.open(temporary, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        try:
            for name, value in evidence.items(): checkout_input_publish(child, name, value, 0o644)
            verify(child)
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.renameat2(fd, os.fsencode(temporary), fd, b'evidence', 1) != 0:
                error = ctypes.get_errno()
                if error != 17: raise OSError(error, 'atomic evidence publication failed')
                # Retain our private stage on a concurrent winner; never traverse
                # a replacement directory for cleanup.
        finally: os.close(child)
        os.fsync(fd)
        child = os.open('evidence', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        verify(child); os.fsync(fd)
        require(checkout_input_directory_identity(child)[:2] ==
                (lambda info: (info.st_dev, info.st_ino))(os.stat('evidence', dir_fd=fd, follow_symlinks=False)))
    finally: os.close(child)


def checkout_inputs_child(role, repository, checkout_id, engine=None, snapshot_sha=None, input_grant=False):
    policy, _ = review_runtime(engine)
    kernel(role, policy)
    target = checkout_target(role, repository, checkout_id)
    if input_grant:
        checkout_input_grant_child(target, snapshot_sha)
        return
    checkout_private_parents(role, target)
    directory = target.parent / (target.name + '-inputs')
    raw = sys.stdin.buffer.read(24 * 1024 * 1024 + 1)
    require(len(raw) <= 24 * 1024 * 1024)
    inputs = json.loads(raw, object_pairs_hook=unique_object)
    require(type(inputs) is dict and len(inputs) <= 32)
    payloads = {}; total = 0
    for name, value in inputs.items():
        require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}', name))
        require(type(value) is str)
        payloads[name] = base64.b64decode(value, validate=True)
        total += len(payloads[name]); require(total <= OWNER_EXPORT_LIMIT)
    evidence = None
    if snapshot_sha is not None:
        provenance = payloads['provenance.json']
        require(hashlib.sha256(provenance).hexdigest() == snapshot_sha)
        record = json.loads(provenance, object_pairs_hook=unique_object)
        owner_raw_provenance(record)
        if record['schema'] >= 2:
            data = payloads['evidence.json']
            require(hashlib.sha256(data).hexdigest() == record['artifactSha256']['evidence.json'])
            evidence = owner_evidence_decode(record, data)
    parent = review_open_directory(target.parent, os.getuid())
    fd = None
    try:
        parent_identity = checkout_input_directory_identity(parent)
        try: os.mkdir(directory.name, mode=0o700, dir_fd=parent)
        except FileExistsError: pass
        os.fsync(parent)
        require(stat.S_ISDIR(os.stat(directory.name, dir_fd=parent, follow_symlinks=False).st_mode))
        fd = os.open(directory.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        identity = checkout_input_directory_identity(fd)
        for name, payload in payloads.items(): checkout_input_publish(fd, name, payload)
        if evidence is not None: checkout_input_evidence(fd, evidence)
        os.fsync(fd); os.fsync(parent)
        current_parent = review_open_directory(target.parent, os.getuid())
        try:
            require(checkout_input_directory_identity(current_parent) == parent_identity,
                    'input parent namespace changed')
            current = os.open(directory.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current_parent)
            try: require(checkout_input_directory_identity(current) == identity, 'input directory namespace changed')
            finally: os.close(current)
        finally: os.close(current_parent)
    finally:
        if fd is not None: os.close(fd)
        os.close(parent)
    print('inputs-preserved')


def review_write_raw(root_fd, name, data, mode):
    review_export_path(name, classify=False)
    require(mode in {'100644', '100755', '120000'} and type(data) is bytes and len(data) <= OWNER_EXPORT_LIMIT)
    fd = os.dup(root_fd)
    try:
        parts = name.split('/')
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
                os.fsync(fd)
            except FileExistsError: pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd); fd = child
        if mode == '120000':
            os.symlink(os.fsdecode(data), parts[-1], dir_fd=fd)
        else:
            child = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
            with os.fdopen(child, 'wb') as stream:
                stream.write(data); stream.flush(); os.fchmod(stream.fileno(), 0o755 if mode == '100755' else 0o644)
                os.fsync(stream.fileno())
        os.fsync(fd)
    finally: os.close(fd)


def review_flush_directories(fd):
    """Seal staged regular files and directory entries without following links."""
    for name in sorted(os.listdir(fd)):
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            try: review_flush_directories(child)
            finally: os.close(child)
        elif stat.S_ISREG(info.st_mode):
            child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
            try:
                current = os.fstat(child)
                require(stat.S_ISREG(current.st_mode) and current.st_nlink == 1
                        and (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino))
                os.fsync(child)
            finally: os.close(child)
        else:
            require(stat.S_ISLNK(info.st_mode), 'unsupported validation stage entry')
    os.fsync(fd)


def owner_evidence_decode(record, data):
    evidence = json.loads(data); declared = {item['name']: item for item in record['request']['evidence']}
    require(type(evidence) is dict and len(declared) == len(record['request']['evidence']) and set(evidence) == set(declared))
    result = {}; total = 0
    for name, item in evidence.items():
        require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,127}', name))
        require(item['path'] == declared[name]['path'] and item['path'].startswith('.jv/docs/audits/'))
        review_export_path(item['path'], classify=False)
        value = base64.b64decode(item['contentBase64'], validate=True)
        require(item['sha256'] == declared[name]['sha256'] == hashlib.sha256(value).hexdigest() and len(value) == item['size'])
        total += len(value); require(total <= OWNER_EXPORT_LIMIT)
        result[name] = value
    return result


def owner_checkout_blobs(checkout, entries, capture, env):
    """One bounded Git batch; each yielded blob retains its admitted identity."""
    require(type(entries) is list and len(entries) <= 30000)
    total = 0
    for name, mode, oid in entries:
        expected = capture[name]
        require(mode in {'100644', '100755', '120000'} and re.fullmatch('[a-f0-9]{40}', oid)
                and expected is not None and expected['mode'] == mode and expected['oid'] == oid
                and type(expected['size']) is int and 0 <= expected['size'] <= OWNER_EXPORT_LIMIT)
        total += expected['size']; require(total <= OWNER_EXPORT_SCAN_LIMIT)
    if not entries: return
    # A fixed header and separator allowance per request keeps disk output
    # bounded independently of what Git returns. No process or pipe per blob.
    output_limit = total + len(entries) * 128
    with tempfile.TemporaryDirectory(prefix='.revealfleet-blobs-', dir=checkout.parent) as temporary:
        # Retain one link as required by the existing private descriptor owner.
        descriptor = os.open(Path(temporary) / 'batch', os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'w+b') as output:
            owner_export_git(checkout, ['cat-file', '--batch'], env,
                             payload=b''.join(oid.encode() + b'\n' for _, _, oid in entries),
                             file_limit=output_limit, output_fd=output.fileno())
            output.seek(0)
            for name, mode, oid in entries:
                expected = capture[name]; size = expected['size']
                header = (oid + ' blob ' + str(size) + '\n').encode()
                require(output.readline(len(header) + 1) == header, 'checkout blob batch identity or size differs')
                value = output.read(size)
                require(len(value) == size and output.read(1) == b'\n', 'checkout blob batch is truncated')
                require(hashlib.sha1(b'blob ' + str(size).encode() + b'\0' + value).hexdigest() == oid
                        and hashlib.sha256(value).hexdigest() == expected['sha256'],
                        'checkout blob batch content differs')
                yield name, mode, value
            require(output.read(1) == b'', 'checkout blob batch has trailing output')


def owner_checkout_reconstruct(checkout, inputs, snapshot_sha, repository, source_ref, commit, env):
    """Pure-index reconstruction, raw files, fresh private stage only."""
    require(type(snapshot_sha) is str and re.fullmatch('[a-f0-9]{64}', snapshot_sha))
    data = candidate_read(inputs, 'provenance.json', OWNER_EXPORT_LIMIT)
    require(hashlib.sha256(data).hexdigest() == snapshot_sha)
    record = json.loads(data, object_pairs_hook=unique_object); request = record['request']; capture = record['capture']
    owner_raw_provenance(record)
    require(request['schema'] == record['schema'])
    require(request['repository'] == repository and request['sourceRef'] == source_ref and request['expectedCommit'] == commit)
    names = (OWNER_EXPORT_FILES if record['schema'] == 1 else OWNER_EVIDENCE_FILES) - {'source.bundle', 'provenance.json'}
    require(set(record['artifactSha256']) == names)
    payloads = {name: candidate_read(inputs, name, OWNER_EXPORT_LIMIT) for name in names}
    require(sum(map(len, payloads.values())) + len(data) <= OWNER_EXPORT_LIMIT)
    for name, payload in payloads.items(): require(hashlib.sha256(payload).hexdigest() == record['artifactSha256'][name])
    def git(*args, payload=None, working=False):
        selected = {**env, **({'GIT_INDEX_FILE': str(checkout.parent / 'working.index')} if working else {})}
        return owner_export_git(checkout, list(args), selected, payload, file_limit=OWNER_EXPORT_BUNDLE_LIMIT)
    require(git('rev-parse', commit + '^{tree}').decode().strip() == record['headTree'])
    if record['schema'] >= 3:
        for name in ('shallow', 'info/grafts', 'objects/info/alternates', 'objects/info/http-alternates'):
            path = checkout / '.git' / name
            require(not path.exists() and not path.is_symlink(), 'raw receiver contains unexpected ancestry authority')
        require(not git('for-each-ref', '--format=%(refname)', 'refs/replace').strip())
        require(owner_raw_commit(git, commit) == capture['rawCommit'])
    git('read-tree', record['headTree'])
    if payloads['staged.patch']: git('apply', '--cached', '--binary', '--whitespace=nowarn', '-', payload=payloads['staged.patch'])
    require(git('write-tree').decode().strip() == record['stagedTree'])
    expected_index = {}
    for item in git('ls-files', '--stage', '-z').split(b'\0'):
        if not item: continue
        header, name = item.split(b'\t', 1); mode, oid, stage = header.decode().split()
        require(stage == '0' and mode in {'100644', '100755', '120000'})
        expected_index[name.decode()] = {'mode': mode, 'oid': oid}
    require(expected_index == capture['index'])
    git('read-tree', record['stagedTree'], working=True)
    if payloads['worktree.patch']:
        git('apply', '--cached', '--binary', '--whitespace=nowarn', '-', payload=payloads['worktree.patch'], working=True)
    require(git('write-tree', working=True).decode().strip() == record['workingTree'])
    untracked = json.loads(payloads['untracked.json'])
    require(type(untracked) is dict and set(untracked) == set(request['untracked']) == set(capture['untracked']))
    require(len(untracked) <= 256 and len(expected_index) <= 30000 and not set(untracked) & set(expected_index))
    require(set(capture['entries']) == set(expected_index) | set(untracked))
    fd = review_open_directory(checkout, os.getuid()); total = 0; written = set()
    try:
        entries = []; selected = set()
        for item in git('ls-tree', '-r', '-z', record['workingTree']).split(b'\0'):
            if not item: continue
            header, raw_name = item.split(b'\t', 1); mode, kind, oid = header.decode().split(); name = raw_name.decode()
            require(kind == 'blob' and name in expected_index and name not in selected)
            entries.append((name, mode, oid)); selected.add(name)
        for name, mode, value in owner_checkout_blobs(checkout, entries, capture['entries'], env):
            total += len(value); require(total <= OWNER_EXPORT_SCAN_LIMIT)
            review_write_raw(fd, name, value, mode); written.add(name)
        require(written == {name for name in expected_index if capture['entries'][name] is not None})
        for name, item in untracked.items():
            require(item['mode'] in {'100644', '100755'})
            value = base64.b64decode(item['contentBase64'], validate=True)
            expected = capture['entries'][name]
            require(all(item[key] == expected[key] for key in ('mode', 'sha256', 'size', 'oid')))
            require(len(value) == item['size'] and hashlib.sha256(value).hexdigest() == item['sha256'])
            require(hashlib.sha1(b'blob ' + str(len(value)).encode() + b'\0' + value).hexdigest() == item['oid'])
            total += len(value); require(total <= OWNER_EXPORT_SCAN_LIMIT)
            review_write_raw(fd, name, value, item['mode'])
        for name, expected in capture['entries'].items():
            actual = review_read_entry(fd, name, OWNER_EXPORT_LIMIT, links=name in expected_index)
            require(actual is None if expected is None else actual is not None and
                    all(actual[key] == expected[key] for key in ('mode', 'sha256', 'size', 'oid')))
    finally: os.close(fd)
    require(git('write-tree').decode().strip() == record['stagedTree'])
    if record['schema'] >= 2:
        owner_evidence_decode(record, payloads['evidence.json'])
    return record


# Existing dependency owners select these native distributions. This constructor
# verifies explicitly reviewed descriptors; it never installs or runs either tool.
VALIDATION_TOOLS = {
    'node': Path('/opt/revealfleet/toolchains/node-v24.21.0-linux-x64/bin/node'),
    'pnpm': Path('/opt/revealfleet/toolchains/pnpm-12.12.1/pnpm'),
}


def review_owner_validation(request_path, expected, mode, engine=None):
    """Same-operator exact exported snapshot preparation; no dependency execution."""
    policy, _ = review_runtime(engine)
    uid = policy['operatorUid']
    require(os.getuid() == os.geteuid() == uid != 0,
            'validation preparation requires the configured unprivileged operator')
    require(type(mode) is str and mode in {'plan', 'materialize'})
    require(type(expected) is str and re.fullmatch('[a-f0-9]{64}', expected))
    data = candidate_read(Path(request_path).parent, Path(request_path).name, OWNER_REVIEW_REQUEST_LIMIT)
    require(hashlib.sha256(data).hexdigest() == expected)
    request = json.loads(data, object_pairs_hook=unique_object)
    require(type(request) is dict and set(request) == {'schema', 'validationId', 'repository', 'sourceRef',
            'expectedCommit', 'exportId', 'bundleSha256', 'provenanceSha256', 'toolchain'})
    require(type(request['schema']) is int and request['schema'] == 1 and data == encoded(request))
    review_identifier(request['validationId']); review_ref(request['sourceRef'])
    require(type(request['repository']) is str and request['repository'] in REVIEW_REPOSITORIES)
    require(type(request['expectedCommit']) is str and re.fullmatch('[a-f0-9]{40}', request['expectedCommit']))
    for key in ('exportId', 'bundleSha256', 'provenanceSha256'):
        require(type(request[key]) is str and re.fullmatch('[a-f0-9]{64}', request[key]))
    require(request['exportId'] == request['provenanceSha256'])
    bindings = request['toolchain']
    require(type(bindings) is dict and set(bindings) == set(VALIDATION_TOOLS))
    with contextlib.ExitStack() as tools:
        for name, path in VALIDATION_TOOLS.items():
            binding = bindings[name]
            require(type(binding) is dict and set(binding) == {'path', 'sha256'} and binding['path'] == str(path))
            tools.callback(os.close, open_reviewed_native_tool(binding))
        prefix = 'review-owner-exports/' + request['exportId'] + '/'
        provenance = operator_export_read(prefix + 'provenance.json', OWNER_EXPORT_LIMIT, policy)
        record = json.loads(provenance, object_pairs_hook=unique_object)
        source = owner_export_request(record['request']); capture = record['capture']
        require(all(source[k] == request[k] for k in ('repository', 'sourceRef', 'expectedCommit')))
        require(record['bundleSha256'] == request['bundleSha256'])
        require(not any('node_modules' in Path(name).parts for name in capture['entries']),
                'validation source cannot import a dependency installation')
        dependency_inputs = {}
        for name, entry in capture['entries'].items():
            if entry is not None and (Path(name).name in {'package.json', 'pnpm-workspace.yaml', 'pnpm-lock.yaml',
                    '.npmrc', '.pnpmfile.cjs', 'pnpmfile.cjs'} or name.startswith('patches/')):
                require(entry['mode'] in {'100644', '100755'}, 'dependency input must be a regular source file')
                dependency_inputs[name] = entry['sha256']
        require({'package.json', 'pnpm-workspace.yaml', 'pnpm-lock.yaml'} <= set(dependency_inputs))
        names = OWNER_EXPORT_FILES if record['schema'] == 1 else OWNER_EVIDENCE_FILES
        payloads = {'provenance.json': provenance}
        for name in sorted(names - {'provenance.json'}):
            payloads[name] = operator_export_read(prefix + name,
                OWNER_EXPORT_BUNDLE_LIMIT if name == 'source.bundle' else OWNER_EXPORT_LIMIT, policy)
        require(sum(len(value) for name, value in payloads.items() if name != 'source.bundle') <= OWNER_EXPORT_LIMIT)
        require(hashlib.sha256(payloads['source.bundle']).hexdigest() == request['bundleSha256'])
        fleet = Path(policy['operatorHome']) / 'revealfleet'
        parent = fleet / 'validation-checkouts'; target = parent / request['validationId']
        slug = REVIEW_REPOSITORIES[request['repository']]; checkout = target / slug
        marker = {'schema': 1, 'requestSha256': expected, 'request': request,
                  'engineSourceSha256': engine if engine is not None else policy['sourceSha256'],
                  'headTree': record['headTree'], 'stagedTree': record['stagedTree'], 'workingTree': record['workingTree'],
                  'sourceInventorySha256': source_digest(capture['entries']), 'dependencyInputs': dependency_inputs}
        require(len(encoded(marker)) <= OWNER_REVIEW_REQUEST_LIMIT)
        result = {'schema': 1, 'status': 'planned', 'requestSha256': expected, 'checkout': str(checkout),
                  'snapshotSha256': request['exportId'], 'dependencyInputs': dependency_inputs,
                  'snapshotVerified': False, 'installationAuthorized': False, 'dependenciesValidated': False,
                  'registeredServiceAdmitted': False, 'databaseAdmitted': False}
        if mode == 'plan':
            print(json.dumps(result)); return
        os.umask(0o077)
        fleet_fd = review_open_directory(fleet, uid)
        try:
            try: os.mkdir('validation-checkouts', mode=0o700, dir_fd=fleet_fd); os.fsync(fleet_fd)
            except FileExistsError: pass
            parent_fd = os.open('validation-checkouts', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fleet_fd)
        finally: os.close(fleet_fd)
        try:
            info = os.fstat(parent_fd)
            require(info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700)
            def replay():
                fd = review_open_directory(target, uid)
                try:
                    require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700)
                    saved = review_read_entry(fd, '.revealfleet-validation.json', OWNER_REVIEW_REQUEST_LIMIT, uid=uid)
                    require(saved is not None and saved['data'] == encoded(marker), 'unknown validation custody cannot be adopted')
                    private_dir(checkout, uid); private_dir(checkout / '.git', uid)
                    directory = review_open_directory(checkout / '.git', uid); os.close(directory)
                    mark_fd = os.open('.revealfleet-validation.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try: os.fsync(mark_fd)
                    finally: os.close(mark_fd)
                    os.fsync(fd); os.fsync(parent_fd)
                finally: os.close(fd)
            if target.exists() or target.is_symlink():
                replay(); print(json.dumps({**result, 'status': 'preserved'})); return
            entry = pwd.getpwuid(uid)
            env = {'PATH': '/usr/bin:/bin', 'HOME': entry.pw_dir, 'LANG': 'C.UTF-8',
                   'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_SYSTEM': '/dev/null', 'GIT_CONFIG_GLOBAL': '/dev/null',
                   'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_NO_LAZY_FETCH': '1',
                   'GIT_OPTIONAL_LOCKS': '0', 'GIT_ATTR_NOSYSTEM': '1'}
            # Retain interrupted/losing private stages; never path-delete unknown work.
            stage_name = '.validation-' + secrets.token_hex(16)
            os.mkdir(stage_name, mode=0o700, dir_fd=parent_fd)
            stage = parent / stage_name
            project = stage / slug; project.mkdir(mode=0o700)
            inputs = stage / 'inputs'; inputs.mkdir(mode=0o700)
            for name, value in payloads.items():
                with (inputs / name).open('xb') as stream:
                    stream.write(value); stream.flush(); os.fsync(stream.fileno())
            def git(*args): return owner_export_git(project, list(args), env, file_limit=OWNER_EXPORT_BUNDLE_LIMIT)
            git('init', '-q', '--template=')
            bundle = inputs / 'source.bundle'
            require(git('bundle', 'list-heads', str(bundle)).decode().splitlines() ==
                    [request['expectedCommit'] + ' ' + request['sourceRef']])
            git('bundle', 'verify', str(bundle)); git('bundle', 'unbundle', str(bundle))
            owner_raw_bundle_inventory(git, request['expectedCommit'], 'validation bundle contains unadmitted objects')
            raw = owner_raw_commit(git, request['expectedCommit'])
            require(raw['tree'] == record['headTree'])
            if record['schema'] >= 3: require(raw == capture['rawCommit'])
            git('symbolic-ref', 'HEAD', request['sourceRef'])
            git('update-ref', request['sourceRef'], request['expectedCommit'])
            owner_checkout_reconstruct(project, inputs, request['exportId'], request['repository'],
                                       request['sourceRef'], request['expectedCommit'], env)
            with (stage / '.revealfleet-validation.json').open('xb') as stream:
                stream.write(encoded(marker)); stream.flush(); os.fsync(stream.fileno())
            stage_fd = review_open_directory(stage, uid)
            try:
                review_flush_directories(stage_fd)
                fresh_parent = review_open_directory(parent, uid)
                try:
                    fresh = os.fstat(fresh_parent)
                    require((fresh.st_dev, fresh.st_ino) == (info.st_dev, info.st_ino))
                finally: os.close(fresh_parent)
                staged = os.fstat(stage_fd)
                named = os.stat(stage.name, dir_fd=parent_fd, follow_symlinks=False)
                require(stat.S_ISDIR(named.st_mode) and
                        (named.st_dev, named.st_ino) == (staged.st_dev, staged.st_ino))
                libc = ctypes.CDLL(None, use_errno=True)
                moved = libc.renameat2(parent_fd, os.fsencode(stage.name), parent_fd, os.fsencode(request['validationId']), 1)
                if moved != 0:
                    require(ctypes.get_errno() == 17)
                    replay(); print(json.dumps({**result, 'status': 'preserved'})); return
                published = os.stat(request['validationId'], dir_fd=parent_fd, follow_symlinks=False)
                require(stat.S_ISDIR(published.st_mode) and
                        (published.st_dev, published.st_ino) == (staged.st_dev, staged.st_ino))
                os.fsync(parent_fd)
            finally: os.close(stage_fd)
            visible_parent = review_open_directory(parent, uid)
            try:
                visible = os.fstat(visible_parent)
                require((visible.st_dev, visible.st_ino) == (info.st_dev, info.st_ino),
                        'validation namespace changed before acknowledgement')
                visible_target = os.open(request['validationId'], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                         dir_fd=visible_parent)
                try:
                    visible = os.fstat(visible_target)
                    require((visible.st_dev, visible.st_ino) == (staged.st_dev, staged.st_ino),
                            'validation target changed before acknowledgement')
                finally: os.close(visible_target)
            finally: os.close(visible_parent)
            print(json.dumps({**result, 'status': 'materialized', 'snapshotVerified': True}))
        finally: os.close(parent_fd)


def checkout_child(role, commit, resume, source_url=None, repository='RevealUIStudio/revealui', checkout_id=None, source_ref=None, work_pid=None, engine=None, snapshot_sha=None):
    require(checkout_id is None and source_ref is None or checkout_id is not None and review_ref(source_ref))
    policy, engine_root = review_runtime(engine)
    kernel(role, policy)
    require(len(commit) == 40 and all(c in '0123456789abcdef' for c in commit))
    require(source_url in {None, 'https://github.com/RevealUIStudio/revealui.git'})
    target = checkout_target(role, repository, checkout_id)
    if resume == 'work':
        require(checkout_id is not None and type(work_pid) is int and work_pid > 0)
        require(work_process(work_pid)[0] == os.getuid())
        # Private process metadata is checked by its own kernel UID. Root
        # admission never requires ptrace capability across a UID boundary.
        require(Path(os.readlink(f'/proc/{work_pid}/cwd')).is_relative_to(target))
        resume = 'resume'
    else:
        require(work_pid is None)
    env = environment(policy, role)
    env.update({'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_SYSTEM': '/dev/null',
                'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0',
                'GIT_NO_REPLACE_OBJECTS': '1'})
    def git(directory, *args):
        result = subprocess.run(['/usr/bin/git', '-c', 'core.hooksPath=/dev/null',
                                 '-c', 'protocol.allow=never', '-c', 'protocol.file.allow=always',
                                 '-c', 'protocol.https.allow=always' if source_url else 'protocol.https.allow=never',
                                 '-c', 'credential.helper=', '-c', 'http.extraHeader=',
                                 '-c', 'http.followRedirects=false',
                                 '-C', str(directory), *args], env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=120)
        require(result.returncode == 0)
        return result.stdout.strip()
    if checkout_id is not None:
        require(source_url is None)
        if resume in {'identity', 'hooks-plan', 'hooks-stage', 'hooks-apply', 'hooks-verify', 'hooks-inspect'}:
            fleet = home(role) / 'revealfleet'
            descriptors = []
            attachments = []
            try:
                fd = review_open_directory(fleet, os.getuid())
                descriptors.append(fd)
                root_info = os.fstat(fd)
                require(stat.S_IMODE(root_info.st_mode) == 0o700)
                for name in ('.reviews', target.parent.name, target.name, '.git'):
                    parent = fd
                    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=parent)
                    descriptors.append(fd)
                    info = os.fstat(fd)
                    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                            and not info.st_mode & 0o022)
                    if name != '.git': require(stat.S_IMODE(info.st_mode) == 0o700)
                    attachments.append((parent, name, info))
                identity = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_uid, row.st_gid)
                require(identity(fleet.lstat()) == identity(root_info))
                for parent, name, info in attachments:
                    require(identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == identity(info))
                target_info, git_info = (attachments[-2][2], attachments[-1][2])
                observed_identity = {'device': target_info.st_dev, 'inode': target_info.st_ino,
                                     'gitDevice': git_info.st_dev, 'gitInode': git_info.st_ino}
                if resume == 'identity':
                    print(json.dumps(observed_identity)); return
                raw = sys.stdin.buffer.read(8193)
                require(len(raw) <= 8192)
                value = json.loads(raw, object_pairs_hook=unique_object)
                require(type(value) is dict and set(value) == {'schema', 'beforeSourceSha256',
                        'afterSourceSha256', 'targetIdentity', 'hookUpdate', 'hookStageIdentity', 'requestSha256'}
                        and type(value['schema']) is int and value['schema'] == 1
                        and value['afterSourceSha256'] == policy['sourceSha256']
                        and value['targetIdentity'] == observed_identity)
                helper = instruction_context_helper(engine_root)
                try:
                    if resume == 'hooks-plan':
                        require(value['hookUpdate'] is value['hookStageIdentity'] is None)
                        output, _, _ = helper.hook_config_projection(target, value['beforeSourceSha256'], value['afterSourceSha256'],
                            target_fd=descriptors[-2], git_fd=descriptors[-1])
                    elif resume == 'hooks-inspect':
                        path = helper.inspect_git_hooks(target, target_fd=descriptors[-2])
                        require(path == value['hookUpdate']['afterHooksPath'])
                        output = {'gitHooksPath': path}
                    else:
                        require(value['hookUpdate']['beforeSourceSha256'] == value['beforeSourceSha256']
                                and value['hookUpdate']['afterSourceSha256'] == value['afterSourceSha256'])
                        output = helper.update_git_hooks(target, value['hookUpdate'], value['requestSha256'],
                            resume.removeprefix('hooks-'), value['hookStageIdentity'],
                            target_fd=descriptors[-2], git_fd=descriptors[-1])
                except (helper.ContextDenied, OSError, ValueError, KeyError, UnicodeError) as error:
                    if resume != 'hooks-plan':
                        raise Denied('reviewed Git hook metadata transition refused') from error
                    states = {
                        'included local Git config requires separate review': 'nonlocal',
                        'managed Git hook setting is foreign or ambiguous': 'foreign-or-ambiguous',
                        'initial hook delivery requires explicitly unconfigured Git hooks': 'configured-or-foreign',
                        'hook update changes unrelated Git configuration': 'unsupported-config-transform'}
                    output = {'status': 'hook-policy-blocked', 'state': states.get(str(error), 'unavailable')}
                require(identity(fleet.lstat()) == identity(root_info))
                for parent, name, info in attachments:
                    require(identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == identity(info))
                current_target, current_git = target.lstat(), (target / '.git').lstat()
                require(observed_identity == {'device': current_target.st_dev, 'inode': current_target.st_ino,
                    'gitDevice': current_git.st_dev, 'gitInode': current_git.st_ino})
                print(json.dumps(output)); return
            finally:
                for fd in reversed(descriptors): os.close(fd)
        checkout_private_parents(role, target)
    if target.exists() or target.is_symlink():
        require(resume in {'resume', 'preserve'} and not target.is_symlink() and target.is_dir())
        if checkout_id is not None:
            private_dir(target, os.getuid())
            metadata = target / '.git'
            require(metadata.is_dir() and not metadata.is_symlink())
            require(git(target, 'rev-parse', '--absolute-git-dir') == str(metadata))
        if snapshot_sha is not None and resume == 'resume':
            require((metadata / 'revealfleet-review.json').exists(),
                    'pending review target lacks its admitted snapshot completion marker')
            marker = json.loads(candidate_read(metadata, 'revealfleet-review.json', 65536))
            require(marker['snapshotSha256'] == snapshot_sha and marker['repository'] == repository and
                    marker['sourceRef'] == source_ref and marker['expectedCommit'] == commit,
                    'pending review target lacks its admitted snapshot completion marker')
        elif resume != 'preserve':
            require(git(target, 'rev-parse', 'HEAD') == commit)
        require(git(target, 'rev-parse', '--show-toplevel') == str(target))
        # Resume never resets private data, refs, index or local configuration.
        print('preserved')
        return
    require(resume in {'fresh', 'resume', 'validate'})
    require(resume != 'preserve')
    with tempfile.TemporaryDirectory(prefix='.revealfleet-checkout-', dir=target.parent) as stage:
        stage = Path(stage)
        checkout = stage / 'checkout'
        checkout.mkdir(mode=0o700)
        git(checkout, 'init', '-q', '--template=')
        if source_url:
            git(checkout, 'fetch', '--depth=1', '--no-tags', source_url, commit)
        else:
            bundle = stage / 'source.bundle'
            with bundle.open('xb') as stream:
                shutil.copyfileobj(sys.stdin.buffer, stream)
            git(checkout, 'bundle', 'verify', str(bundle))
            if checkout_id is not None:
                require(git(checkout, 'bundle', 'list-heads', str(bundle)).splitlines()
                        == [commit + ' ' + source_ref],
                        'review bundle must contain exactly the selected branch at the accepted commit')
            if snapshot_sha is not None:
                provenance = candidate_read(target.parent / (target.name + '-inputs'), 'provenance.json', OWNER_EXPORT_LIMIT)
                require(hashlib.sha256(provenance).hexdigest() == snapshot_sha)
                record = json.loads(provenance, object_pairs_hook=unique_object); owner_raw_provenance(record)
                if record['schema'] >= 3:
                    # Import the entire pack into this EMPTY receiver before
                    # fetch can hide an unadvertised extra object.
                    def raw_git(*args): return owner_export_git(checkout, list(args), env, file_limit=OWNER_EXPORT_BUNDLE_LIMIT)
                    raw_git('bundle', 'unbundle', str(bundle))
                    owner_raw_bundle_inventory(raw_git, commit)
            git(checkout, 'fetch', '--no-tags', str(bundle), commit)
        require(git(checkout, 'rev-parse', 'FETCH_HEAD^{commit}') == commit)
        branch = source_ref.removeprefix('refs/heads/') if checkout_id is not None else 'test'
        if snapshot_sha is None:
            git(checkout, 'checkout', '-q', '-b', branch, commit)
        else:
            require(checkout_id is not None and source_url is None)
            git(checkout, 'symbolic-ref', 'HEAD', 'refs/heads/' + branch)
            git(checkout, 'update-ref', 'refs/heads/' + branch, commit)
            snapshot = owner_checkout_reconstruct(checkout, target.parent / (target.name + '-inputs'), snapshot_sha,
                                                 repository, source_ref, commit, env)
            marker = {'schema': 1, 'snapshotSha256': snapshot_sha, 'repository': repository, 'sourceRef': source_ref,
                      'expectedCommit': commit, **{key: snapshot[key] for key in ('headTree', 'stagedTree', 'workingTree')}}
            for path in (checkout / '.git').rglob('*'):
                if path.is_file() and not path.is_symlink():
                    with path.open('rb') as stream: os.fsync(stream.fileno())
            flush_fd = review_open_directory(checkout, os.getuid())
            try: review_flush_directories(flush_fd)
            finally: os.close(flush_fd)
            with (checkout / '.git/revealfleet-review.json').open('xb') as stream:
                stream.write(encoded(marker)); stream.flush(); os.fsync(stream.fileno())
            sync_directory(checkout / '.git'); sync_directory(checkout)
        require(git(checkout, 'rev-parse', 'HEAD') == commit)
        if resume == 'validate':
            print('validated')
            return
        # Under the coding UID: never privileged path traversal, and never
        # overwrite/adopt an existing private directory, even if empty.
        libc = ctypes.CDLL(None, use_errno=True)
        require(libc.renameat2(-100, os.fsencode(checkout), -100, os.fsencode(target), 1) == 0)
        sync_directory(target.parent)
    print('materialized')


def checkout_provision(policy_path, dry_run=False, expected=None, engine=None):
    require(sys.platform == 'linux' and os.getuid() == os.geteuid() == 0)
    if expected is None:
        request = json.loads(immutable(policy_path).read_text())
    else:
        data = candidate_read(Path(policy_path).parent, Path(policy_path).name)
        require(hashlib.sha256(data).hexdigest() == expected)
        request = json.loads(data)
    policy, _ = review_runtime(engine)
    target = checkout_request(request, policy)
    require(engine is None or request['schema'] == 5)
    def binding(current):
        if request['schema'] == 5:
            require(request['activeSourceSha256'] == current['sourceSha256'])
            require(request['reviewEngineSourceSha256'] == (engine or current['sourceSha256']))
            require(request['targetUid'] == current['agents'][request['role']]['uid'])
    binding(policy)
    immutable('/usr/bin/git')
    policy, _ = review_runtime(engine)
    inputs = None
    if 'SUDO_UID' in os.environ:
        require(os.environ['SUDO_UID'] == str(policy['operatorUid']) and expected is not None
                and request['schema'] in {3, 4, 5}, 'operator transport requires scoped reviewed checkout request')
    if request['schema'] in {4, 5}:
        # A mutable caller request is accepted only by its independently
        # reviewed digest; immutable owner policy is already authenticated.
        inputs = checkout_sources(request, policy, dry_run, engine)
    bundle = None
    if request['schema'] in {1, 3, 4, 5}:
        if dry_run and request['schema'] in {4, 5}:
            print(json.dumps({'status': 'reviewed', 'credentialChanges': 'none', 'checkoutChanges': 'none'}))
            return
        bundle = immutable(request['bundlePath'])
        require(bundle.is_file() and bundle.stat().st_nlink == 1 and digest(bundle) == request['bundleSha256'])
        require(bundle.stat().st_size <= 256 * 1024 * 1024)
    else:
        require(request['sourceUrl'] == 'https://github.com/RevealUIStudio/revealui.git')
    policy, _ = review_runtime(engine)
    if dry_run:
        print(json.dumps({'status': 'reviewed', 'credentialChanges': 'none', 'checkoutChanges': 'none'}))
        return
    lock = immutable(POLICY.parent / 'provision.lock')
    with lock.open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        policy, _ = review_runtime(engine)
        binding(policy)
        role = request['role']
        directory = POLICY.parent / 'checkouts'
        ensure_dir(directory, mode=0o700)
        if request['schema'] in {3, 4, 5}:
            directory = directory / role
            ensure_dir(directory, mode=0o700)
            directory = directory / request['checkoutId']
            ensure_dir(directory, mode=0o700)
            name = target.name + '.json'
        else:
            name = role + '.json'
        record = directory / name
        pending = {'request': request, 'sourceSha256': policy['sourceSha256'], 'state': 'pending'}
        if engine is not None: pending['reviewEngineSourceSha256'] = engine
        env = environment(policy, role)
        def child_run(mode):
            if request['schema'] == 5:
                command = ['checkout-owner-child', role, request['repository'], request['checkoutId'],
                           request['expectedCommit'], request['sourceRef'], mode, request['ownerSnapshotSha256']]
            elif request['schema'] in {3, 4, 5}:
                command = ['checkout-child-review', role, request['repository'],
                           request['checkoutId'], request['expectedCommit'], request['sourceRef'], mode]
            else:
                command = ['checkout-child', role, request['expectedCommit'], mode,
                           *([request['sourceUrl']] if not bundle else [])]
            with (bundle.open('rb') if bundle else contextlib.nullcontext(subprocess.DEVNULL)) as source:
                started = time.monotonic()
                try:
                    result = subprocess.run(review_child_command(engine, *command),
                                            cwd=home(role) / 'revealfleet', env=env, stdin=source,
                                            capture_output=True, text=True, timeout=180,
                                            preexec_fn=lambda: drop_identity(policy['agents'][role]['uid']))
                except (OSError, subprocess.SubprocessError) as error:
                    raise Denied(runtime_failure(error) + ' phase=checkout-' + mode
                                 + ' elapsedMs=' + str(int((time.monotonic() - started) * 1000))
                                 + ' budgetSeconds=180 descendantRetirement=unverified') from error
                require(result.returncode == 0, 'checkout private child refused phase=' + mode
                        + ' returncode=' + str(result.returncode) + ' descendantRetirement=unverified')
                return result
        def deliver():
            command = review_child_command(engine, 'checkout-inputs-child', role, request['repository'], request['checkoutId'],
                                           *([request['ownerSnapshotSha256']] if request['schema'] == 5 else []))
            result = subprocess.run(command, cwd=home(role) / 'revealfleet', env=env, input=encoded(inputs),
                                    capture_output=True, timeout=60,
                                    preexec_fn=lambda: drop_identity(policy['agents'][role]['uid']))
            require(result.returncode == 0 and result.stdout.strip() == b'inputs-preserved')
        resume = 'fresh'
        if record.exists():
            previous = json.loads(immutable(record).read_text())
            require(previous['request'] == request and previous['state'] in {'pending', 'complete'})
            if previous['state'] == 'complete':
                # Private work is mutable and deliberately preserved. Completion
                # records provenance, not current head validation/publication.
                if request['schema'] in {3, 4, 5}:
                    preserved = child_run('preserve')
                    require(preserved.returncode == 0 and preserved.stdout.strip() == 'preserved')
                else:
                    private_dir(target, policy['agents'][role]['uid'])
                checkout_visible_receipt(request, previous, policy)
                print(json.dumps({'status': 'preserved', 'credentialChanges': 'none'}))
                return
            require(previous == pending)
            resume = 'resume'
            if request['schema'] == 5: deliver()
        else:
            if request['schema'] not in {3, 4, 5}:
                require(not target.exists() and not target.is_symlink())
            if request['schema'] == 5: deliver()
            validated = child_run('validate')
            require(validated.returncode == 0 and validated.stdout.strip() == 'validated')
            publish(record, encoded(pending), 0o600)
        child = child_run(resume)
        require(child.returncode == 0 and child.stdout.strip() in {'materialized', 'preserved'})
        if inputs is not None and request['schema'] != 5:
            deliver()
        complete = {**pending, 'state': 'complete'}
        replace_published(record, encoded(complete), hashlib.sha256(encoded(pending)).hexdigest())
        checkout_visible_receipt(request, complete, policy)
        print(json.dumps({'status': child.stdout.strip(), 'credentialChanges': 'none'}))


def input_grant_pin(pin):
    require(type(pin) is dict and set(pin) == {'sha256', 'size', 'mode', 'metadata'})
    require(type(pin['sha256']) is str and re.fullmatch('[a-f0-9]{64}', pin['sha256']))
    require(type(pin['size']) is int and 0 <= pin['size'] <= OWNER_EXPORT_LIMIT and pin['mode'] == '100644')
    info = pin['metadata']
    require(type(info) is list and len(info) == 9 and all(type(v) is int and v >= 0 for v in info))
    require(stat.S_ISREG(info[2]) and not info[2] & 0o133 and info[3] == pin['size'] and info[8] == 1)
    return True


def checkout_input_grant_child(target, snapshot):
    """Observe/deliver ONLY an existing admitted input directory as its UID."""
    raw = sys.stdin.buffer.read(24 * 1024 * 1024 + 1)
    require(len(raw) <= 24 * 1024 * 1024)
    request = json.loads(raw, object_pairs_hook=unique_object)
    require(type(request) is dict and set(request) == {'schema', 'mode', 'identity', 'expected', 'payloads'} and
            type(request['schema']) is int and request['schema'] == 2 and request['mode'] in {'inspect', 'verify', 'deliver'})
    require(type(snapshot) is str and re.fullmatch('[a-f0-9]{64}', snapshot))
    expected = request['expected']; payloads = request['payloads']
    if request['mode'] == 'inspect':
        require(request['identity'] is None and expected == {} and payloads is None)
    else:
        require(type(expected) is dict and 0 < len(expected) <= 32)
        for name, item in expected.items():
            require(type(name) is str and re.fullmatch(r'supplemental-[a-f0-9]{64}-(?:[0-9]{3}|manifest\.json)', name))
            require(type(item) is dict and set(item) == {'sha256', 'size'} and
                    type(item['sha256']) is str and re.fullmatch('[a-f0-9]{64}', item['sha256']) and
                    type(item['size']) is int and 0 <= item['size'] <= OWNER_EXPORT_LIMIT)
        require(sum(item['size'] for item in expected.values()) <= OWNER_EXPORT_LIMIT)
        if request['mode'] == 'deliver':
            require(type(payloads) is dict and set(payloads) == set(expected))
            payloads = {name: base64.b64decode(value, validate=True) for name, value in payloads.items()}
            for name, data in payloads.items():
                require(len(data) == expected[name]['size'] and hashlib.sha256(data).hexdigest() == expected[name]['sha256'])
        else: require(payloads is None)
    parent = review_open_directory(target.parent, os.getuid()); inputs = checkout = metadata = None
    try:
        identity = {'parent': list(checkout_input_directory_identity(parent))}
        checkout = os.open(target.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        identity['checkout'] = list(checkout_input_directory_identity(checkout))
        metadata = os.open('.git', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=checkout)
        info = os.fstat(metadata); require(info.st_uid == os.getuid() and not info.st_mode & 0o022)
        metadata_identity = info.st_dev, info.st_ino, info.st_uid, info.st_mode
        marker = review_read_entry(metadata, 'revealfleet-review.json', 65536, uid=os.getuid())
        require(marker is not None)
        marker_sha = marker['sha256']
        marker = json.loads(marker['data'], object_pairs_hook=unique_object)
        require(type(marker) is dict and set(marker) == {'schema', 'snapshotSha256', 'repository', 'sourceRef',
                'expectedCommit', 'headTree', 'stagedTree', 'workingTree'} and
                type(marker['schema']) is int and marker['schema'] == 1)
        inputs_name = target.name + '-inputs'
        inputs = os.open(inputs_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        identity['inputs'] = list(checkout_input_directory_identity(inputs))
        if request['mode'] != 'inspect': require(request['identity'] == identity, 'admitted input namespace changed')
        def provenance():
            current_marker = review_read_entry(metadata, 'revealfleet-review.json', 65536, uid=os.getuid())
            require(current_marker is not None and current_marker['sha256'] == marker_sha)
            value = review_read_entry(inputs, 'provenance.json', OWNER_EXPORT_LIMIT, uid=os.getuid())
            require(value is not None and value['sha256'] == snapshot)
            record = json.loads(value['data'], object_pairs_hook=unique_object); owner_raw_provenance(record)
            require(marker['snapshotSha256'] == snapshot and all(marker[key] == record['request'][key]
                    for key in ('repository', 'sourceRef', 'expectedCommit')))
            require(all(marker[key] == record[key] for key in ('headTree', 'stagedTree', 'workingTree')))
        provenance()
        if request['mode'] == 'deliver':
            for name, data in payloads.items(): checkout_input_publish(inputs, name, data)
        complete = True
        for name, item in expected.items():
            value = review_read_entry(inputs, name, OWNER_EXPORT_LIMIT, uid=os.getuid())
            if value is None: complete = False; continue
            require(value['sha256'] == item['sha256'] and value['size'] == item['size'])
            require(checkout_input_replay(inputs, name, value['data'], 0o600))
        require(request['mode'] != 'deliver' or complete)
        provenance(); os.fsync(inputs); os.fsync(parent)
        current = review_open_directory(target.parent, os.getuid())
        try:
            require(list(checkout_input_directory_identity(current)) == identity['parent'])
            for name, key in ((inputs_name, 'inputs'), (target.name, 'checkout')):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current)
                try: require(list(checkout_input_directory_identity(child)) == identity[key])
                finally: os.close(child)
            info = os.stat('.git', dir_fd=checkout, follow_symlinks=False); held = os.fstat(metadata)
            require((info.st_dev, info.st_ino, info.st_uid, info.st_mode) ==
                    (held.st_dev, held.st_ino, held.st_uid, held.st_mode) == metadata_identity and
                    held.st_uid == os.getuid() and not held.st_mode & 0o022)
        finally: os.close(current)
        print(json.dumps({'identity': identity, 'complete': complete}))
    finally:
        for fd in (metadata, checkout, inputs, parent):
            if fd is not None: os.close(fd)


def checkout_input_grant(request, request_sha):
    """Additive per-file authority in the existing reviewed checkout owner."""
    require(os.getuid() == os.geteuid() == 0 and hashlib.sha256(encoded(request)).hexdigest() == request_sha)
    require(type(request) is dict and set(request) == {'schema', 'mode', 'engineSourceSha256', 'activeSourceSha256',
            'target', 'targetIdentity', 'files'} and type(request['schema']) is int and request['schema'] == 2)
    require(request['mode'] in {'input-plan', 'input-admit'})
    engine = request['engineSourceSha256']; policy, _ = review_runtime(engine)
    require(request['activeSourceSha256'] == policy['sourceSha256'])
    target = request['target']
    require(type(target) is dict and set(target) == {'role', 'uid', 'repository', 'checkoutId',
            'snapshotSha256', 'completedRootRecordSha256'})
    role = target['role']; require(type(role) is str and role in ROLES)
    uid = target['uid']; require(type(uid) is int and uid == policy['agents'][role]['uid'])
    destination = checkout_target(role, target['repository'], target['checkoutId'])
    for key in ('snapshotSha256', 'completedRootRecordSha256'):
        require(type(target[key]) is str and re.fullmatch('[a-f0-9]{64}', target[key]))
    files = request['files']; require(type(files) is list and 0 < len(files) <= 31)
    names = set(); paths = set()
    for item in files:
        require(type(item) is dict and set(item) == {'name', 'source', 'pin'})
        name = item['name']; require(type(name) is str and re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}', name))
        require(name not in names); names.add(name)
        source = item['source']; review_source_request(source, policy)
        require(source['role'] == role, 'input grant requires the same admitted private principal')
        review_export_path(source['path'])
        require(source['path'] not in paths); paths.add(source['path'])
        if request['mode'] == 'input-plan': require(item['pin'] is None)
        else: input_grant_pin(item['pin']); require(item['pin']['metadata'][6] == uid)
    if request['mode'] == 'input-plan': require(request['targetIdentity'] is None)
    else:
        identity = request['targetIdentity']
        require(type(identity) is dict and set(identity) == {'parent', 'inputs', 'checkout'})
        for item in identity.values():
            require(type(item) is list and len(item) == 4 and all(type(v) is int and v >= 0 for v in item) and
                    item[2:] == [uid, 0o700])
    root_record = POLICY.parent / 'checkouts' / role / target['checkoutId'] / (destination.name + '.json')
    def binding():
        current, _ = review_runtime(engine)
        require(current == policy and current['sourceSha256'] == request['activeSourceSha256'])
        path = immutable(root_record); info = path.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600 and
                info.st_size <= OWNER_REVIEW_REQUEST_LIMIT)
        data = path.read_bytes(); require(hashlib.sha256(data).hexdigest() == target['completedRootRecordSha256'])
        record = json.loads(data, object_pairs_hook=unique_object)
        require(set(record) == {'request', 'sourceSha256', 'reviewEngineSourceSha256', 'state'} and record['state'] == 'complete')
        original = record['request']; require(original['schema'] == 5)
        require(checkout_request(original, current) == destination and original['targetUid'] == uid and
                all(original[key] == target[key] for key in ('role', 'repository', 'checkoutId')) and
                original['ownerSnapshotSha256'] == target['snapshotSha256'] and
                original['reviewEngineSourceSha256'] == record['reviewEngineSourceSha256'] and
                original['activeSourceSha256'] == record['sourceSha256'])
    def source(item, mode):
        raw = encoded({'schema': 2, 'mode': mode, 'pin': item['pin']})
        result = subprocess.run(review_child_command(engine, 'review-source-child', role, item['source']['path'],
                                OWNER_EXPORT_LIMIT, 'input-grant'), input=raw, capture_output=True, timeout=60,
                                env=environment(policy, role), cwd=home(role) / 'revealfleet',
                                preexec_fn=lambda: drop_identity(uid))
        require(result.returncode == 0 and len(result.stdout) <= (65536 if mode == 'plan' else OWNER_EXPORT_LIMIT),
                'private evidence source refused')
        if mode == 'read':
            require(len(result.stdout) == item['pin']['size'] and hashlib.sha256(result.stdout).hexdigest() == item['pin']['sha256'])
            return result.stdout
        pin = json.loads(result.stdout, object_pairs_hook=unique_object); input_grant_pin(pin)
        require(pin['metadata'][6] == uid); return pin
    def observe(mode, expected=None, payloads=None):
        envelope = {'schema': 2, 'mode': mode, 'identity': None if mode == 'inspect' else request['targetIdentity'],
                    'expected': expected or {}, 'payloads': payloads}
        raw = encoded(envelope); require(len(raw) <= 24 * 1024 * 1024)
        result = subprocess.run(review_child_command(engine, 'checkout-inputs-child', role, target['repository'],
                                target['checkoutId'], target['snapshotSha256'], 'input-grant'), input=raw,
                                capture_output=True, timeout=60, env=environment(policy, role), cwd=home(role) / 'revealfleet',
                                preexec_fn=lambda: drop_identity(uid))
        require(result.returncode == 0 and len(result.stdout) <= 65536, 'admitted input custody refused')
        result = json.loads(result.stdout, object_pairs_hook=unique_object)
        require(type(result) is dict and set(result) == {'identity', 'complete'} and type(result['complete']) is bool)
        return result
    def manifest(admitted, grant_sha):
        entries = [{**item, 'destination': 'supplemental-' + grant_sha + '-' + str(index).zfill(3)}
                   for index, item in enumerate(admitted['files'])]
        data = encoded({'schema': 1, 'grantSha256': grant_sha, 'target': target, 'files': entries})
        name = 'supplemental-' + grant_sha + '-manifest.json'
        expected = {entry['destination']: {key: entry['pin'][key] for key in ('sha256', 'size')} for entry in entries}
        expected[name] = {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}
        require(sum(item['size'] for item in expected.values()) <= OWNER_EXPORT_LIMIT)
        return entries, name, data, expected
    lock = immutable(POLICY.parent / 'provision.lock')
    with lock.open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX); binding()
        if request['mode'] == 'input-plan':
            identity = observe('inspect')['identity']
            planned = []; total = 0
            for item in files:
                pin = source(item, 'plan'); total += pin['size']; require(total <= OWNER_EXPORT_LIMIT)
                planned.append({**item, 'pin': pin})
            admitted = {**request, 'mode': 'input-admit', 'targetIdentity': identity,
                        'files': planned}
            digest = hashlib.sha256(encoded(admitted)).hexdigest(); manifest(admitted, digest); binding()
            print(json.dumps({'status': 'input-planned', 'admission': admitted, 'admissionRequestSha256': digest,
                              'accessGranted': False, 'installationChanged': False}))
            return
        entries, manifest_name, data, expected = manifest(request, request_sha)
        directory = POLICY.parent / 'input-grants'; ensure_dir(directory, mode=0o700)
        journal = directory / (request_sha + '.json')
        pending = {'schema': 1, 'request': request, 'state': 'pending'}
        complete = {**pending, 'state': 'complete'}
        if journal.exists():
            path = immutable(journal); info = path.stat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600 and
                    info.st_size <= OWNER_REVIEW_REQUEST_LIMIT + 1024)
            previous = json.loads(path.read_bytes(), object_pairs_hook=unique_object)
            require(previous in (pending, complete))
            if previous == complete:
                replace_published(journal, encoded(complete), hashlib.sha256(encoded(complete)).hexdigest()); binding()
                print(json.dumps({'status': 'input-preserved', 'grantSha256': request_sha,
                                  'currentAccessVerified': False, 'installationChanged': False})); return
        # Existing exact pending bytes need the same file+parent durability as
        # first publication before any target/source operation can follow.
        publish(journal, encoded(pending), 0o600)
        observed = observe('verify', expected)
        require(observed['identity'] == request['targetIdentity'])
        if not observed['complete']:
            payloads = {item['destination']: base64.b64encode(source(item, 'read')).decode() for item in entries}
            payloads[manifest_name] = base64.b64encode(data).decode(); binding()
            delivered = observe('deliver', expected, payloads)
            require(delivered['identity'] == request['targetIdentity'] and delivered['complete'])
        binding(); replace_published(journal, encoded(complete), hashlib.sha256(encoded(pending)).hexdigest())
        print(json.dumps({'status': 'input-admitted', 'grantSha256': request_sha,
                          'currentAccessVerified': True, 'installationChanged': False, 'servicesChanged': False}))


# A renewal is a new admission of an existing target, never a source delivery.
CHECKOUT_RENEWAL_PLAN_FIELDS = {'schema', 'mode', 'priorAdmissionSha256', 'engineSourceSha256',
                                'activeSourceSha256', 'sourceTransitionReceipts'}
CHECKOUT_RENEWAL_PINS = ('activePolicySha256', 'priorBindingSha256', 'priorCompletionSha256',
                         'priorVisibleCompletionSha256', 'priorInstructionPolicySha256',
                         'priorInstructionPolicyRevision', 'targetIdentity', 'hookUpdate', 'priorRenewalHistorySha256')
CHECKOUT_RENEWAL_FIELDS = {'schema', 'mode', 'engineSourceSha256', 'activeSourceSha256',
    'role', 'uid', 'checkoutId', 'exportRequest', 'expectedExportId', 'expectedBundleSha256',
    'priorAdmissionSha256', 'sourceTransitionReceipts', *CHECKOUT_RENEWAL_PINS}


def checkout_binding(request, checkout, binding_bytes, completion_bytes, target):
    return {'outerRequestSha256': hashlib.sha256(encoded(request)).hexdigest(),
            'innerRequestSha256': hashlib.sha256(encoded(checkout)).hexdigest(),
            'bindingRecordSha256': hashlib.sha256(binding_bytes).hexdigest(),
            'completionRecordSha256': hashlib.sha256(completion_bytes).hexdigest(),
            'activeSourceSha256': request['activeSourceSha256'],
            'reviewEngineSourceSha256': request['engineSourceSha256'],
            'ownerSnapshotSha256': checkout['ownerSnapshotSha256'],
            'role': request['role'], 'uid': request['uid'], 'repository': checkout['repository'],
            'checkoutId': checkout['checkoutId'], 'target': str(target)}


def checkout_renewal_shape(request):
    require(type(request) is dict and set(request) == CHECKOUT_RENEWAL_FIELDS)
    require(type(request['schema']) is int and request['schema'] == 3
            and request['mode'] in {'renewal-plan', 'renewal-admit'})
    for key in ('engineSourceSha256', 'activeSourceSha256', 'priorAdmissionSha256'):
        require(type(request[key]) is str and re.fullmatch('[a-f0-9]{64}', request[key]))
    require(request['role'] == 'codex' and type(request['uid']) is int)
    review_identifier(request['checkoutId'])
    owner_export_request(request['exportRequest'])
    for key in ('expectedExportId', 'expectedBundleSha256'):
        require(type(request[key]) is str and re.fullmatch('[a-f0-9]{64}', request[key]))
    chain = request['sourceTransitionReceipts']
    require(type(chain) is list and 0 < len(chain) <= 16)
    require(all(type(value) is str and re.fullmatch('[a-f0-9]{64}', value) for value in chain)
            and len(set(chain)) == len(chain))
    if request['mode'] == 'renewal-plan':
        require(all(request[key] is None for key in CHECKOUT_RENEWAL_PINS))
    else:
        for key in CHECKOUT_RENEWAL_PINS[:6]:
            require(type(request[key]) is str and re.fullmatch('[a-f0-9]{64}', request[key]))
        checkout_identity_shape(request['targetIdentity'])
        checkout_hook_projection_shape(request['hookUpdate'])
        require(request['priorRenewalHistorySha256'] is None or type(request['priorRenewalHistorySha256']) is str
                and re.fullmatch('[a-f0-9]{64}', request['priorRenewalHistorySha256']))


def checkout_identity_shape(value):
    require(type(value) is dict and set(value) == {'device', 'inode', 'gitDevice', 'gitInode'}
            and all(type(v) is int and v > 0 for v in value.values()),
            'private checkout identity projection differs')
    return value


def checkout_renewal_identity(request, checkout, policy):
    command = review_child_command(request['engineSourceSha256'], 'checkout-owner-child',
        request['role'], checkout['repository'], request['checkoutId'], checkout['expectedCommit'],
        checkout['sourceRef'], 'identity', checkout['ownerSnapshotSha256'])
    result = subprocess.run(command, cwd=home(request['role']) / 'revealfleet',
        env=environment(policy, request['role']), stdin=subprocess.DEVNULL,
        capture_output=True, timeout=30,
        preexec_fn=lambda: drop_identity(policy['agents'][request['role']]['uid']))
    require(result.returncode == 0 and len(result.stdout) <= 1024,
            'existing private checkout custody unavailable')
    return checkout_identity_shape(json.loads(result.stdout, object_pairs_hook=unique_object))


def checkout_hook_projection_shape(value):
    require(type(value) is dict and set(value) == {'schema', 'state', 'beforeSourceSha256',
        'afterSourceSha256', 'beforeHooksPath', 'afterHooksPath', 'configIdentity', 'beforeSha256', 'afterSha256'})
    require(type(value['schema']) is int and value['schema'] == 1
            and value['state'] in {'managed', 'unconfigured'})
    for key in ('beforeSha256', 'afterSha256', 'afterSourceSha256'):
        require(type(value[key]) is str and re.fullmatch('[a-f0-9]{64}', value[key]))
    require(value['beforeSourceSha256'] is None and value['state'] == 'unconfigured' or
            type(value['beforeSourceSha256']) is str and re.fullmatch('[a-f0-9]{64}', value['beforeSourceSha256'])
            and value['state'] == 'managed')
    require(value['afterHooksPath'] == str(POLICY.parent / 'git-hooks' / value['afterSourceSha256'])
            and value['beforeHooksPath'] == (None if value['beforeSourceSha256'] is None else
                str(POLICY.parent / 'git-hooks' / value['beforeSourceSha256'])))
    identity = value['configIdentity']
    require(type(identity) is dict and set(identity) == {'device', 'inode', 'mode', 'uid', 'gid'}
            and all(type(v) is int and 0 <= v < 2**64 for v in identity.values())
            and identity['device'] > 0 and identity['inode'] > 0 and identity['mode'] in {0o600, 0o640, 0o644})
    return value


def checkout_hook_stage_shape(value):
    require(type(value) is dict and set(value) == {'device', 'inode', 'mode', 'uid', 'gid', 'sha256'}
            and all(type(value[k]) is int and 0 <= value[k] < 2**64 for k in ('device', 'inode', 'mode', 'uid', 'gid'))
            and value['device'] > 0 and value['inode'] > 0 and value['mode'] in {0o600, 0o640, 0o644}
            and type(value['sha256']) is str and re.fullmatch('[a-f0-9]{64}', value['sha256']))
    return value


def checkout_instruction_hooks(request, checkout, policy, operation, *, identity, before_source,
                               hook_update=None, stage=None, request_sha=None):
    require(operation in {'plan', 'stage', 'apply', 'verify', 'inspect'})
    command = review_child_command(request['engineSourceSha256'], 'checkout-owner-child',
        request['role'], checkout['repository'], request['checkoutId'], checkout['expectedCommit'],
        checkout['sourceRef'], 'hooks-' + operation, checkout['ownerSnapshotSha256'])
    payload = {'schema': 1, 'beforeSourceSha256': before_source,
        'afterSourceSha256': policy['sourceSha256'], 'targetIdentity': identity,
        'hookUpdate': hook_update, 'hookStageIdentity': stage,
        'requestSha256': request_sha or hashlib.sha256(encoded(request)).hexdigest()}
    result = subprocess.run(command, cwd=home(request['role']) / 'revealfleet',
        env=environment(policy, request['role']), input=encoded(payload), capture_output=True,
        timeout=60, preexec_fn=lambda: drop_identity(policy['agents'][request['role']]['uid']))
    require(result.returncode == 0 and len(result.stdout) <= 8192,
            'private Git hook setting is unavailable, foreign, ambiguous or changed')
    output = json.loads(result.stdout, object_pairs_hook=unique_object)
    if operation == 'plan':
        if type(output) is dict and set(output) == {'status', 'state'} and output['status'] == 'hook-policy-blocked':
            require(output['state'] in {'nonlocal', 'foreign-or-ambiguous', 'configured-or-foreign',
                                       'unsupported-config-transform', 'unavailable'})
            raise CheckoutHookBlocked(output['state'])
        checkout_hook_projection_shape(output)
        require((output['beforeSourceSha256'] == before_source or
                 output['beforeSourceSha256'] is None and output['state'] == 'unconfigured')
                and output['afterSourceSha256'] == policy['sourceSha256']
                and output['configIdentity']['uid'] == request['uid'])
    elif operation == 'inspect':
        require(type(output) is dict and set(output) == {'gitHooksPath'}
                and output['gitHooksPath'] == hook_update['afterHooksPath'])
    else:
        checkout_hook_stage_shape(output)
        require(output['sha256'] == hook_update['afterSha256'] and output['uid'] == request['uid']
                and output['mode'] == hook_update['configIdentity']['mode']
                and output['gid'] == hook_update['configIdentity']['gid'])
        if stage is not None: require(output == stage)
    return output


def checkout_renewal_lineage(request, prior_source, current):
    previous = None
    first = None
    seen_sources = {prior_source}
    for identifier in request['sourceTransitionReceipts']:
        raw = work_execution_read(POLICY.parent / 'source-transitions' / (identifier + '.json'),
                                  limit=2 * 1024 * 1024)
        require(hashlib.sha256(raw).hexdigest() == identifier)
        receipt = json.loads(raw, object_pairs_hook=unique_object)
        require(type(receipt) is dict and set(receipt) == {'status', 'requestSha256', 'request'}
                and receipt['status'] == 'complete' and raw == encoded(receipt))
        transition = receipt['request']
        require(type(transition) is dict and set(transition) == {'schema', 'mode', 'direction',
            'engineSourceSha256', 'transitionNonce', 'sourceRoot', 'sourceFiles', 'before', 'after',
            'beforeTransport', 'afterTransport', 'rollbackOf'})
        require(type(transition['schema']) is int and transition['schema'] == 1
                and transition['mode'] == 'source-only' and transition['direction'] == 'forward'
                and transition['rollbackOf'] is None
                and hashlib.sha256(encoded(transition)).hexdigest() == receipt['requestSha256'],
                'renewal requires completed forward source-only lineage')
        before, after = transition['before'], transition['after']
        require(type(before) is dict and type(after) is dict
                and set(before) == set(after) == {'policy', 'files', 'executableSha256'})
        require(previous is None or before == previous, 'renewal source lineage is discontinuous')
        require(before != after and before['executableSha256'] == after['executableSha256'])
        if before['policy']['sourceSha256'] != after['policy']['sourceSha256']:
            require(after['policy']['sourceSha256'] not in seen_sources,
                    'renewal source lineage revisits an earlier generation')
            seen_sources.add(after['policy']['sourceSha256'])
        source_policy_identity(before['policy'], after['policy'], False)
        for value in (before, after):
            require(source_digest(value['files']) == value['policy']['sourceSha256'])
            require(all(value['policy'][key] == current['policy'][key]
                        for key in ('operatorUid', 'operatorHome', 'agents'))
                    and value['executableSha256'] == current['executableSha256'],
                    'renewal principal or vendor bindings changed')
        require(transition['sourceFiles'] == after['files']
                and transition['engineSourceSha256'] == after['policy']['sourceSha256'])
        if first is None: first = before
        previous = after
    require(first['policy']['sourceSha256'] == prior_source and previous == current
            and prior_source != current['policy']['sourceSha256'],
            'renewal lineage does not bind prior and current generation')


def checkout_renewal_history(raw):
    """Existing review custody holds bounded, content-addressed old bytes."""
    value = {'schema': 1, 'kind': 'checkout-renewal-history',
             'recordSha256': hashlib.sha256(raw).hexdigest(),
             'contentBase64': base64.b64encode(raw).decode('ascii')}
    data = encoded(value)
    require(len(data) <= OWNER_REVIEW_REQUEST_LIMIT)
    return POLICY.parent / 'review-requests' / (hashlib.sha256(data).hexdigest() + '.json'), data


def instruction_delivery_entry(path, request, checkout, binding, policy):
    raw = work_execution_read(path, limit=OWNER_REVIEW_REQUEST_LIMIT)
    require(published_replay(path, raw, 0o600, gid=0))
    value = json.loads(raw, object_pairs_hook=unique_object)
    helper = instruction_context_helper(INSTALL / 'agent-runtime' / policy['sourceSha256'])
    reader = lambda path,limit,mode=0o644:work_execution_read(path,limit=limit,mode=mode)
    snapshot_raw = reader(helper.policy_path(binding,POLICY.parent),helper.MAX_POLICY)
    instruction_delivery_record(value,binding,hashlib.sha256(snapshot_raw).hexdigest())
    try:
        helper.policy_payload(json.loads(snapshot_raw,object_pairs_hook=unique_object),binding,
                              reader=reader,policy_dir=POLICY.parent)
        helper.verify_hooks(binding,reader=reader,policy_dir=POLICY.parent)
    except helper.ContextDenied as error:
        raise Denied('initial instruction policy or hooks differ') from error
    child_request={'engineSourceSha256':policy['sourceSha256'],'role':'codex','uid':binding['uid'],
                   'checkoutId':binding['checkoutId']}
    require(checkout_renewal_identity(child_request,checkout,policy)==value['targetIdentity'])
    checkout_instruction_hooks(child_request,checkout,policy,'inspect',identity=value['targetIdentity'],
        before_source=value['hookUpdate']['beforeSourceSha256'],hook_update=value['hookUpdate'],
        stage=value['hookStageIdentity'],request_sha=value['requestSha256'])


def checkout_renewal_entry(request, checkout, binding, complete, policy):
    """Ordinary entry never consumes an unfinished renewal transaction."""
    base = POLICY.parent / 'checkouts' / request['role'] / request['checkoutId']
    raw = work_execution_read(base / 'renewal.json', limit=OWNER_REVIEW_REQUEST_LIMIT)
    renewal = json.loads(raw, object_pairs_hook=unique_object)
    require(published_replay(base / 'renewal.json', raw, 0o600, gid=0),
            'renewal completion durability unavailable')
    require(type(renewal) is dict and set(renewal) == {'schema', 'kind', 'state', 'requestSha256',
            'request', 'bindingRecordSha256', 'completionRecordSha256', 'visibleCompletionSha256',
            'instructionPolicySha256', 'targetIdentity', 'hookStageIdentity'} and type(renewal['schema']) is int
            and renewal['schema'] == 1 and renewal['kind'] == 'checkout-renewal' and renewal['state'] == 'complete'
            and raw == encoded(renewal) and renewal['request'] == request
            and renewal['requestSha256'] == binding['outerRequestSha256']
            and renewal['bindingRecordSha256'] == binding['bindingRecordSha256']
            and renewal['completionRecordSha256'] == binding['completionRecordSha256']
            and renewal['visibleCompletionSha256'] == binding['completionRecordSha256']
            and renewal['targetIdentity'] == request['targetIdentity'], 'checkout renewal is incomplete')
    require(hashlib.sha256(work_execution_read(POLICY, limit=65536, mode=0o644)).hexdigest()
            == request['activePolicySha256'], 'renewed runtime policy changed')
    target = Path(binding['target'])
    visible = INSTALL / 'checkout-receipts' / str(request['uid']) / request['checkoutId'] / (target.name + '.json')
    info = immutable(visible).lstat()
    require(info.st_gid == request['uid'] and stat.S_IMODE(info.st_mode) == 0o440
            and work_execution_read(visible, limit=OWNER_REVIEW_REQUEST_LIMIT, mode=0o440,
                                    gid=request['uid']) == encoded(complete),
            'renewed visible completion differs')
    helper = instruction_context_helper(INSTALL / 'agent-runtime' / policy['sourceSha256'])
    reader = lambda path, limit, mode=0o644: work_execution_read(path, limit=limit, mode=mode)
    policy_bytes = reader(helper.policy_path(binding, POLICY.parent), helper.MAX_POLICY)
    require(hashlib.sha256(policy_bytes).hexdigest() == renewal['instructionPolicySha256'])
    snapshot = json.loads(policy_bytes, object_pairs_hook=unique_object)
    try:
        helper.policy_payload(snapshot, binding, reader=reader, policy_dir=POLICY.parent)
        helper.verify_hooks(binding, reader=reader, policy_dir=POLICY.parent)
    except helper.ContextDenied as error:
        raise Denied('renewed instruction policy or hooks differ') from error
    require(snapshot['policyRevision'] == request['priorInstructionPolicyRevision'])
    # The launch owner subsequently holds the target descriptor; this child
    # validates that renewal still names the originally admitted private inode.
    require(checkout_renewal_identity(request, checkout, policy) == request['targetIdentity'])
    checkout_hook_stage_shape(renewal['hookStageIdentity'])
    checkout_instruction_hooks(request, checkout, policy, 'inspect', identity=request['targetIdentity'],
        before_source=request['hookUpdate']['beforeSourceSha256'], hook_update=request['hookUpdate'],
        stage=renewal['hookStageIdentity'])


def checkout_review_renewal(request, expected):
    require(os.getuid() == os.geteuid() == 0, 'root checkout renewal required')
    require(type(expected) is str and re.fullmatch('[a-f0-9]{64}', expected)
            and hashlib.sha256(encoded(request)).hexdigest() == expected)
    if request.get('mode') == 'renewal-plan':
        require(set(request) == CHECKOUT_RENEWAL_PLAN_FIELDS and type(request['schema']) is int and request['schema'] == 3)
        require(type(request['priorAdmissionSha256']) is str and re.fullmatch('[a-f0-9]{64}', request['priorAdmissionSha256']))
        prior_raw = work_execution_read(POLICY.parent / 'review-requests' /
            (request['priorAdmissionSha256'] + '.json'), limit=OWNER_REVIEW_REQUEST_LIMIT)
        prior_value = json.loads(prior_raw, object_pairs_hook=unique_object)
        require(type(prior_value) is dict and set(prior_value) == {'request', 'checkout'}
                and type(prior_value['request']) is dict)
        inherited = prior_value['request']
        request = {**request, **{key: inherited[key] for key in
            ('role', 'uid', 'checkoutId', 'exportRequest', 'expectedExportId', 'expectedBundleSha256')},
            **{key: None for key in CHECKOUT_RENEWAL_PINS}}
    checkout_renewal_shape(request)
    engine = request['engineSourceSha256']
    policy, root = review_runtime(engine)
    require(request['engineSourceSha256'] == request['activeSourceSha256'] == policy['sourceSha256']
            and request['uid'] == policy['agents']['codex']['uid'],
            'renewal requires the current installed engine and principal')
    require(os.environ.get('SUDO_UID') == str(policy['operatorUid']),
            'authenticated operator required for renewal')
    helper = instruction_context_helper(root)
    reader = lambda path, limit, mode=0o644: work_execution_read(path, limit=limit, mode=mode)
    def read(path):
        if path.is_relative_to(INSTALL / 'checkout-receipts'):
            return work_execution_read(path, limit=OWNER_REVIEW_REQUEST_LIMIT, mode=0o440, gid=request['uid'])
        return work_execution_read(path, limit=OWNER_REVIEW_REQUEST_LIMIT)
    directory = POLICY.parent / 'review-requests'
    with immutable(POLICY.parent / 'provision.lock').open('rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current_bytes = work_execution_read(POLICY, limit=65536, mode=0o644)
        current = json.loads(current_bytes, object_pairs_hook=unique_object)
        require(current['policy'] == policy and not UPGRADE.exists())
        prior_bytes = read(directory / (request['priorAdmissionSha256'] + '.json'))
        prior_binding = json.loads(prior_bytes, object_pairs_hook=unique_object)
        require(type(prior_binding) is dict and set(prior_binding) == {'request', 'checkout'})
        prior, old_checkout = prior_binding['request'], prior_binding['checkout']
        require(hashlib.sha256(encoded(prior)).hexdigest() == request['priorAdmissionSha256'])
        require(type(prior['schema']) is int and
                (prior['schema'] == 1 and prior['mode'] == 'admit' or
                 prior['schema'] == 3 and prior['mode'] == 'renewal-admit'))
        require(all(prior[key] == request[key] for key in
            ('role', 'uid', 'checkoutId', 'exportRequest', 'expectedExportId', 'expectedBundleSha256')),
            'renewal checkout identity or owner snapshot changed')
        target = checkout_request(old_checkout, policy)
        require(old_checkout['schema'] == 5 and old_checkout['role'] == request['role']
                and old_checkout['targetUid'] == request['uid']
                and old_checkout['checkoutId'] == request['checkoutId']
                and old_checkout['activeSourceSha256'] == prior['activeSourceSha256']
                and old_checkout['reviewEngineSourceSha256'] == prior['engineSourceSha256']
                and old_checkout['ownerSnapshotSha256'] == prior['expectedExportId']
                and old_checkout['bundleSha256'] == prior['expectedBundleSha256']
                and all(old_checkout[key] == prior['exportRequest'][key]
                        for key in ('repository', 'sourceRef', 'expectedCommit')))
        checkout_renewal_lineage(request, prior['activeSourceSha256'], current)
        base = POLICY.parent / 'checkouts' / request['role'] / request['checkoutId']
        record = base / (target.name + '.json')
        visible = INSTALL / 'checkout-receipts' / str(request['uid']) / request['checkoutId'] / record.name
        transaction_path = base / 'renewal.json'
        transaction = json.loads(read(transaction_path), object_pairs_hook=unique_object) if transaction_path.exists() else None
        replay = transaction is not None and transaction.get('requestSha256') == expected
        if transaction is not None:
            require(replay or transaction.get('state') == 'complete', 'different checkout renewal pending')
        old_complete = {'request': old_checkout, 'sourceSha256': prior['activeSourceSha256'],
                        'reviewEngineSourceSha256': prior['engineSourceSha256'], 'state': 'complete'}
        old_complete_bytes = encoded(old_complete)
        old_context_binding = checkout_binding(prior, old_checkout, prior_bytes, old_complete_bytes, target)
        old_policy_path = helper.policy_path(old_context_binding, POLICY.parent)
        if not old_policy_path.exists():
            require(request['mode'] == 'renewal-plan', 'prior instruction policy missing; renewal denied')
            print(json.dumps({'status': 'renewal-blocked',
                'missingPrerequisite': 'prior-instruction-policy',
                'priorAdmissionSha256': request['priorAdmissionSha256'],
                'owningOperation': 'instruction-policy-provision',
                'installationChanged': False, 'accessGranted': False}))
            return
        old_policy_bytes = reader(old_policy_path, helper.MAX_POLICY)
        old_policy = json.loads(old_policy_bytes, object_pairs_hook=unique_object)
        try:
            helper.policy_payload(old_policy, old_context_binding, reader=reader, policy_dir=POLICY.parent)
        except helper.ContextDenied as error:
            raise Denied('prior instruction policy unavailable for renewal') from error
        identity = checkout_renewal_identity(request, old_checkout, policy)
        if request['mode'] == 'renewal-admit':
            require(request['targetIdentity'] == identity, 'reviewed private target inode changed')
        old_transaction = transaction
        if replay:
            if request['priorRenewalHistorySha256'] is None:
                old_transaction = None
            else:
                archived_raw = read(directory / (request['priorRenewalHistorySha256'] + '.json'))
                require(hashlib.sha256(archived_raw).hexdigest() == request['priorRenewalHistorySha256'])
                archived = json.loads(archived_raw, object_pairs_hook=unique_object)
                require(type(archived) is dict and set(archived) == {'schema', 'kind', 'recordSha256', 'contentBase64'}
                        and type(archived['schema']) is int and archived['schema'] == 1
                        and archived['kind'] == 'checkout-renewal-history')
                old_raw = base64.b64decode(archived['contentBase64'], validate=True)
                require(hashlib.sha256(old_raw).hexdigest() == archived['recordSha256'])
                old_transaction = json.loads(old_raw, object_pairs_hook=unique_object)
        old_final = None
        if prior['schema'] == 3:
            checkout_renewal_shape(prior)
            require(type(old_transaction) is dict)
            checkout_hook_stage_shape(old_transaction['hookStageIdentity'])
            old_final = {'schema': 1, 'kind': 'checkout-renewal', 'state': 'complete', 'requestSha256': request['priorAdmissionSha256'],
                'request': prior, 'bindingRecordSha256': hashlib.sha256(prior_bytes).hexdigest(),
                'completionRecordSha256': hashlib.sha256(old_complete_bytes).hexdigest(),
                'visibleCompletionSha256': hashlib.sha256(old_complete_bytes).hexdigest(),
                'instructionPolicySha256': hashlib.sha256(old_policy_bytes).hexdigest(),
                'targetIdentity': prior['targetIdentity'], 'hookStageIdentity': old_transaction['hookStageIdentity']}
            require(prior['targetIdentity'] == identity and old_transaction == old_final,
                    'prior renewed private checkout or completion changed')
        else:
            if old_transaction is not None:
                instruction_delivery_record(old_transaction, old_context_binding,
                    hashlib.sha256(old_policy_bytes).hexdigest())
                require(old_transaction['targetIdentity'] == identity)
                old_final = old_transaction
        history_sha = None if old_final is None else checkout_renewal_history(encoded(old_final))[0].stem
        try:
            hook_update = request['hookUpdate'] if replay else checkout_instruction_hooks(
                request, old_checkout, policy, 'plan', identity=identity, before_source=prior['activeSourceSha256'])
        except CheckoutHookBlocked as error:
            if request['mode'] != 'renewal-plan': raise
            print(json.dumps({'status':'renewal-blocked','missingPrerequisite':'managed-git-hooks',
                'hookState':error.state,'priorAdmissionSha256':request['priorAdmissionSha256'],
                'installationChanged':False,'accessGranted':False}))
            return
        require((hook_update['beforeSourceSha256'] == prior['activeSourceSha256'] or
                 hook_update['beforeSourceSha256'] is None and hook_update['state'] == 'unconfigured')
                and hook_update['afterSourceSha256'] == policy['sourceSha256'])
        pins = {'activePolicySha256': hashlib.sha256(current_bytes).hexdigest(),
                'priorBindingSha256': hashlib.sha256(prior_bytes).hexdigest(),
                'priorCompletionSha256': hashlib.sha256(old_complete_bytes).hexdigest(),
                'priorVisibleCompletionSha256': hashlib.sha256(old_complete_bytes).hexdigest(),
                'priorInstructionPolicySha256': hashlib.sha256(old_policy_bytes).hexdigest(),
                'priorInstructionPolicyRevision': old_policy['policyRevision'], 'targetIdentity': identity,
                'hookUpdate': hook_update, 'priorRenewalHistorySha256': history_sha}
        if not replay:
            require(read(record) == old_complete_bytes and read(visible) == old_complete_bytes,
                    'renewal prior root or visible completion changed')
        if request['mode'] == 'renewal-plan':
            require(not replay)
            admission = {**request, **pins, 'mode': 'renewal-admit'}
            checkout_transaction_limit(admission, {'request':admission,'checkout':{**old_checkout,
                'activeSourceSha256':policy['sourceSha256'],'reviewEngineSourceSha256':engine}})
            print(json.dumps({'status': 'renewal-planned', 'admission': admission,
                'admissionRequestSha256': hashlib.sha256(encoded(admission)).hexdigest(),
                'installationChanged': False, 'accessGranted': False}))
            return
        require(all(request[key] == value for key, value in pins.items()), 'renewal reviewed pins changed')
        checkout = {**old_checkout, 'activeSourceSha256': policy['sourceSha256'],
                    'reviewEngineSourceSha256': engine}
        binding_bytes = encoded({'request': request, 'checkout': checkout})
        complete = {'request': checkout, 'sourceSha256': policy['sourceSha256'],
                    'reviewEngineSourceSha256': engine, 'state': 'complete'}
        complete_bytes = encoded(complete)
        new_binding = checkout_binding(request, checkout, binding_bytes, complete_bytes, target)
        snapshot = {**old_policy, 'binding': new_binding}
        new_policy_bytes = encoded(snapshot)
        pending = {'schema': 1, 'kind': 'checkout-renewal', 'state': 'pending', 'requestSha256': expected, 'request': request,
                   'bindingRecordSha256': hashlib.sha256(binding_bytes).hexdigest(),
                   'completionRecordSha256': hashlib.sha256(complete_bytes).hexdigest(),
                   'visibleCompletionSha256': hashlib.sha256(complete_bytes).hexdigest(),
                   'instructionPolicySha256': hashlib.sha256(new_policy_bytes).hexdigest(),
                   'targetIdentity': identity,
                   'hookStageIdentity': transaction.get('hookStageIdentity') if replay else None}
        if pending['hookStageIdentity'] is not None: checkout_hook_stage_shape(pending['hookStageIdentity'])
        final = {**pending, 'state': 'complete'}
        checkout_transaction_limit({'request':request,'checkout':checkout},complete,pending,final,
                                   {**final,'hookStageIdentity':checkout_stage_bound()})
        if replay:
            require(transaction in (pending, final), 'renewal transaction differs from exact request')
            for raw in (old_complete_bytes, old_policy_bytes,
                        *([encoded(old_final)] if old_final is not None else [])):
                path, archived = checkout_renewal_history(raw)
                require(read(path) == archived, 'renewal archive missing or changed')
        else:
            archives = [checkout_renewal_history(raw) for raw in (old_complete_bytes, old_policy_bytes,
                        *([encoded(transaction)] if transaction is not None else []))]
            for path, archived in archives:
                publish(path, archived, 0o600)
            publish(directory / (expected + '.json'), binding_bytes, 0o600)
            if transaction is None: publish(transaction_path, encoded(pending), 0o600)
            else: replace_published(transaction_path, encoded(pending), hashlib.sha256(encoded(transaction)).hexdigest())
        require(read(directory / (expected + '.json')) == binding_bytes)
        require(checkout_renewal_identity(request, checkout, policy) == identity)
        require(read(record) in (old_complete_bytes, complete_bytes)
                and read(visible) in (old_complete_bytes, complete_bytes), 'renewal completion drift')
        replace_published(record, complete_bytes, pins['priorCompletionSha256'])
        checkout_visible_receipt(checkout, complete, policy, previous=pins['priorVisibleCompletionSha256'])
        def private_binding(relative, admission):
            require(relative == str(Path(request['exportRequest']['sourceRoot']).relative_to(
                Path(policy['operatorHome']) / 'revealfleet')) and admission == expected)
            require(work_execution_read(POLICY, limit=65536, mode=0o644) == current_bytes
                    and read(record) == complete_bytes and read(visible) == complete_bytes
                    and read(directory / (expected + '.json')) == binding_bytes
                    and read(transaction_path) in (encoded(pending), encoded(final)),
                    'renewal transaction binding changed')
            return new_binding
        provision = {'schema': 1, 'kind': 'codex-instruction-policy-provision',
            'outerRequestSha256': expected,
            'ownerRelativeSource': str(Path(request['exportRequest']['sourceRoot']).relative_to(
                Path(policy['operatorHome']) / 'revealfleet')),
            'activeSourceSha256': policy['sourceSha256'], 'reviewEngineSourceSha256': engine,
            'ownerSnapshotSha256': checkout['ownerSnapshotSha256'], 'repository': checkout['repository'],
            'targetUid': request['uid'], 'sources': []}
        for row in old_policy['sources']:
            body = reader(POLICY.parent / 'instruction-sources' / old_policy['policyRevision'] / row['name'], helper.MAX_SOURCE)
            provision['sources'].append({**row, 'contentBase64': base64.b64encode(body).decode('ascii')})
        try:
            result = helper.provision(provision, policy, private_binding, reader=reader,
                                      publish=publish, ensure_dir=ensure_dir, policy_dir=POLICY.parent)
        except helper.ContextDenied as error:
            raise Denied('renewed instruction policy publication refused') from error
        require(result['policyRevision'] == request['priorInstructionPolicyRevision']
                and result['policySnapshotSha256'] == pending['instructionPolicySha256'])
        require(reader(helper.policy_path(new_binding, POLICY.parent), helper.MAX_POLICY) == new_policy_bytes)
        private_binding(provision['ownerRelativeSource'], expected)
        require(checkout_renewal_identity(request, checkout, policy) == identity)
        if pending['hookStageIdentity'] is None:
            stage = checkout_instruction_hooks(request, checkout, policy, 'stage', identity=identity,
                before_source=hook_update['beforeSourceSha256'], hook_update=hook_update)
            staged = {**pending, 'hookStageIdentity': stage}
            replace_published(transaction_path, encoded(staged), hashlib.sha256(encoded(pending)).hexdigest())
            pending = staged
            final = {**pending, 'state': 'complete'}
        # A successful durable root CAS is mandatory before conventional lock
        # or private config publication. Exact readback repairs lost fsync ACK.
        require(published_replay(transaction_path, encoded(final if replay and transaction.get('state') == 'complete' else pending), 0o600, gid=0))
        operations = ('inspect',) if replay and transaction['state'] == 'complete' else ('apply','verify')
        for operation in operations:
            checkout_instruction_hooks(request, checkout, policy, operation, identity=identity,
                before_source=hook_update['beforeSourceSha256'], hook_update=hook_update,
                stage=pending['hookStageIdentity'])
        require(checkout_renewal_identity(request, checkout, policy) == identity)
        replace_published(transaction_path, encoded(final), hashlib.sha256(encoded(pending)).hexdigest())
        print(json.dumps({'status': 'renewal-complete', 'admissionRequestSha256': expected,
                          'target': str(target), 'activeSourceSha256': policy['sourceSha256'],
                          'policySnapshotSha256': pending['instructionPolicySha256'],
                          'privateWorkChanged': False, 'gitHooksPathChanged': True, 'otherGrantsRenewed': False}))


def checkout_review_provision(request_path, expected):
    """Pinned plan/admission through existing checkout custody, no activation."""
    require(os.getuid() == os.geteuid() == 0)
    data = candidate_read(Path(request_path).parent, Path(request_path).name, OWNER_REVIEW_REQUEST_LIMIT)
    require(type(expected) is str and re.fullmatch('[a-f0-9]{64}', expected) and hashlib.sha256(data).hexdigest() == expected)
    request = json.loads(data, object_pairs_hook=unique_object)
    if type(request) is dict and type(request.get('schema')) is int and request['schema'] == 3:
        require(data == encoded(request))
        return checkout_review_renewal(request, expected)
    if type(request) is dict and type(request.get('schema')) is int and request['schema'] == 2:
        require(data == encoded(request))
        return checkout_input_grant(request, expected)
    require(type(request) is dict and set(request) == {'schema', 'mode', 'engineSourceSha256', 'activeSourceSha256',
            'role', 'uid', 'checkoutId', 'exportRequest', 'expectedExportId', 'expectedBundleSha256'})
    require(type(request['schema']) is int and request['schema'] == 1 and request['mode'] in {'plan', 'admit'})
    engine = request['engineSourceSha256']
    policy, _ = review_runtime(engine)
    require(request['activeSourceSha256'] == policy['sourceSha256'])
    role = request['role']; require(type(role) is str and role in ROLES)
    require(type(request['uid']) is int and request['uid'] == policy['agents'][role]['uid'])
    review_identifier(request['checkoutId'])
    export = owner_export_request(request['exportRequest']); require(export['schema'] in {2, 3, 4})
    if request['mode'] == 'plan':
        require(request['expectedExportId'] is request['expectedBundleSha256'] is None)
    else:
        for name in ('expectedExportId', 'expectedBundleSha256'):
            require(type(request[name]) is str and re.fullmatch('[a-f0-9]{64}', request[name]))
    directory = POLICY.parent / 'review-requests'
    binding_path = directory / (expected + '.json')
    checkout = None
    if request['mode'] == 'admit' and binding_path.exists():
        binding = json.loads(immutable(binding_path).read_bytes())
        require(binding['request'] == request)
        checkout = binding['checkout']
    if checkout is None:
        export_data = encoded(export); require(len(export_data) <= OWNER_REVIEW_REQUEST_LIMIT)
        uid = policy['operatorUid']; gid = pwd.getpwuid(uid).pw_gid
        result = subprocess.run(review_child_command(engine, 'owner-export', hashlib.sha256(export_data).hexdigest(),
                                *([request['expectedExportId']] if request['mode'] == 'admit' else [])),
                                env=environment(policy, 'operator'), cwd=Path(policy['operatorHome']) / 'revealfleet',
                                input=export_data, capture_output=True, timeout=600, preexec_fn=lambda: drop_identity(uid, gid))
        require(result.returncode == 0 and len(result.stdout) <= 65536, 'operator review export refused; installation unchanged')
        exported = json.loads(result.stdout)
        for name in ('repository', 'sourceRef', 'expectedCommit'): require(exported[name] == export[name])
        if request['mode'] == 'plan':
            admission = {**request, 'mode': 'admit', 'expectedExportId': exported['exportId'],
                         'expectedBundleSha256': exported['bundleSha256']}
            print(json.dumps({'status': 'review-planned', 'admission': admission,
                              'admissionRequestSha256': hashlib.sha256(encoded(admission)).hexdigest(),
                              'installationChanged': False, 'accessGranted': False}))
            return
        require(exported['exportId'] == request['expectedExportId'] and exported['bundleSha256'] == request['expectedBundleSha256'],
                'owner snapshot differs from the reviewed admission plan')
        checkout = {'schema': 5, 'role': role, 'repository': export['repository'], 'checkoutId': request['checkoutId'],
                    'sourceRef': export['sourceRef'], 'expectedCommit': export['expectedCommit'],
                    'targetUid': request['uid'], 'activeSourceSha256': request['activeSourceSha256'], 'reviewEngineSourceSha256': engine,
                    'ownerSnapshotSha256': exported['exportId'], 'bundleSource': exported['bundleSource'],
                    'bundleSha256': exported['bundleSha256'], 'inputs': exported['inputs'],
                    'bundlePath': str(STATE / 'source-bundles' / (exported['bundleSha256'] + '.bundle'))}
        checkout_request(checkout, policy)
        ensure_dir(directory, mode=0o700)
        publish(binding_path, encoded({'request': request, 'checkout': checkout}), 0o600)
    require(checkout['ownerSnapshotSha256'] == request['expectedExportId'] and checkout['bundleSha256'] == request['expectedBundleSha256'])
    checkout_request(checkout, policy)
    path = directory / (hashlib.sha256(encoded(checkout)).hexdigest() + '.json')
    publish(path, encoded(checkout), 0o600)
    checkout_provision(path, expected=hashlib.sha256(encoded(checkout)).hexdigest(), engine=engine)
    print(json.dumps({'status': 'review-admitted', 'role': role, 'uid': request['uid'],
                      'target': str(checkout_target(role, export['repository'], request['checkoutId'])),
                      'snapshotSha256': request['expectedExportId'], 'engineSourceSha256': engine,
                      'activeSourceSha256': policy['sourceSha256'], 'installationChanged': False,
                      'peerReviewCompleted': False, 'servicesChanged': False, 'publication': False}))



WORK_ARTIFACT_BYTES = 128 * 1024 * 1024
WORK_ARTIFACT_REQUEST_BYTES = 4 * 1024 * 1024
WORK_ARTIFACT_ENTRIES = 32768
# Explicit daemon data profile: measured 342084775 runtime bytes and 5922815
# manifest bytes. Never expand the generic execution profile implicitly.
DAEMON_ARTIFACT_BYTES = 384 * 1024 * 1024
DAEMON_MANIFEST_BYTES = 8 * 1024 * 1024
DAEMON_ARTIFACT_REQUEST_BYTES = 8 * 1024 * 1024
DAEMON_ARTIFACT_ENTRIES = 20000
DAEMON_ARTIFACT_FILE_BYTES = 128 * 1024 * 1024
# Schema3 operator audience release durably copies roughly 16,000 files.
# Share one fixed bounded I/O budget across its lifecycle lock, source
# rechecks, fsyncs and publication; execution/model/ELF budgets are separate.
DAEMON_ARTIFACT_RELEASE_IO_SECONDS = 300


def work_artifact_limits(request):
    require(type(request) is dict and type(request.get('schema')) is int)
    if request['schema'] == 1:
        return WORK_ARTIFACT_BYTES, WORK_ARTIFACT_REQUEST_BYTES, WORK_ARTIFACT_ENTRIES
    require(request['schema'] == 2 and request.get('profile') == 'daemon-runtime'
            and request.get('repository') == 'revealui-studio/revdev', 'unknown artifact profile')
    return DAEMON_ARTIFACT_BYTES + DAEMON_MANIFEST_BYTES, DAEMON_ARTIFACT_REQUEST_BYTES, DAEMON_ARTIFACT_ENTRIES


def checkout_visible_receipt(request, record, policy, *, previous=None):
    """Owning checkout completion projection; private journal remains 0700/0600."""
    if request['schema'] not in {3, 4, 5}: return
    require(os.getuid() == os.geteuid() == 0)
    uid = policy['agents'][request['role']]['uid']
    target = checkout_target(request['role'], request['repository'], request['checkoutId'])
    require(record['state'] == 'complete' and record['request'] == request)
    directory = INSTALL / 'checkout-receipts'; ensure_dir(directory)
    directory = directory / str(uid); ensure_dir(directory, mode=0o750, gid=uid)
    directory = directory / request['checkoutId']; ensure_dir(directory, mode=0o750, gid=uid)
    path = directory / (target.name + '.json')
    if previous is None:
        publish(path, encoded(record), 0o440, gid=uid)
    else:
        info = immutable(path).lstat()
        require(info.st_gid == uid and stat.S_IMODE(info.st_mode) == 0o440)
        replace_published(path, encoded(record), previous)


def work_artifact_checkout(request, policy, *, deadline=None):
    if deadline is not None: require(time.monotonic() < deadline)
    target = checkout_target(request['role'], request['repository'], request['checkoutId'])
    expected = request['checkoutRequestSha256']
    require(type(expected) is str and re.fullmatch('[a-f0-9]{64}', expected))
    uid = policy['agents'][request['role']]['uid']
    path = immutable(INSTALL / 'checkout-receipts' / str(uid) / request['checkoutId'] / (target.name + '.json'))
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_gid == uid and stat.S_IMODE(info.st_mode) == 0o440)
    raw = candidate_read(path.parent, path.name, 1024 * 1024, expected=info, deadline=deadline)
    record = json.loads(raw, object_pairs_hook=unique_object)
    require(type(record) is dict and set(record) in ({'request', 'sourceSha256', 'state'},
            {'request', 'sourceSha256', 'state', 'reviewEngineSourceSha256'}) and record['state'] == 'complete'
            and type(record['sourceSha256']) is str and re.fullmatch('[a-f0-9]{64}', record['sourceSha256']))
    if 'reviewEngineSourceSha256' in record:
        require(type(record['reviewEngineSourceSha256']) is str and re.fullmatch('[a-f0-9]{64}', record['reviewEngineSourceSha256']))
    require(raw == encoded(record))
    require(checkout_request(record['request'], policy) == target)
    require(all(record['request'][key] == request[key] for key in ('role', 'repository', 'checkoutId')))
    require(hashlib.sha256(encoded(record['request'])).hexdigest() == expected)
    return target


def work_artifact_daemon_plan(binding, policy):
    """Source-UID data plan using the same admission and bounded inventory owner."""
    require(type(binding) is dict and set(binding) == {'schema', 'role', 'repository', 'checkoutId',
            'checkoutRequestSha256', 'sourcePath'} and type(binding['schema']) is int and binding['schema'] == 1
            and binding['repository'] == 'revealui-studio/revdev' and policy['schema'] in {3, 4})
    require(type(binding['sourcePath']) is str and binding['sourcePath'])
    review_export_path(binding['sourcePath'], classify=False)
    kernel(binding['role'], policy)
    root = work_artifact_checkout(binding, policy) / binding['sourcePath']
    inventory = artifact_files(root, custody=False, bounded=True, profile='daemon-custody')
    request = {**binding, 'schema': 2, 'profile': 'daemon-runtime', 'files': {}, 'sizes': {}}
    for name, entry in inventory.items():
        request['files'][name] = entry if 'link' in entry else {'mode': 0o550, 'directory': True} if 'directory' in entry else {
            'mode': 0o550 if entry['mode'] & 0o100 else 0o440, 'sha256': entry['sha256']}
        if 'sha256' in entry: request['sizes'][name] = entry['size']
    request['artifactSha256'] = source_digest(request['files'])
    work_artifact_request(request, policy)
    work_artifact_daemon_manifest(root, request)
    return request


def work_artifact_daemon_manifest(root, request, *, deadline=None):
    """Validate held captured DATA, never a new source or loader authority."""
    if deadline is not None: require(time.monotonic() < deadline)
    body = candidate_read(root, 'manifest.json', DAEMON_MANIFEST_BYTES, deadline=deadline)
    require(hashlib.sha256(body).hexdigest() == request['files']['manifest.json']['sha256'])
    value = json.loads(body, object_pairs_hook=unique_object)
    require(type(value) is dict and type(value.get('schema')) is int and value['schema'] == 1
            and value.get('status') == 'candidate-production-deployment'
            and value.get('custodyAccepted') is False and value.get('completeRuntimeClosureAccepted') is False)
    inventory = value.get('inventory')
    require(type(inventory) is dict and inventory.get('custodyAccepted') is False
            and type(inventory.get('files')) is dict and 0 < len(inventory['files']) <= DAEMON_ARTIFACT_ENTRIES
            and source_digest(inventory['files']) == inventory.get('artifactSha256'))
    expected = {'runtime': {'mode': 0o550, 'directory': True},
                'manifest.json': request['files']['manifest.json'],
                'deployment.log': {'mode': 0o440, 'sha256': value.get('deploymentLogSha256')}}
    total = 0
    for name, entry in inventory['files'].items():
        if deadline is not None: require(time.monotonic() < deadline)
        review_export_path(name, classify=False)
        require((root / 'runtime' / name).resolve(strict=True).is_relative_to(root / 'runtime'))
        require(type(entry) is dict)
        if set(entry) == {'link'}:
            normalized = entry
        elif set(entry) == {'directory', 'mode'}:
            require(entry['directory'] is True and type(entry['mode']) is int and entry['mode'] in {0o755, 0o550})
            normalized = {'directory': True, 'mode': 0o550}
        else:
            require(set(entry) == {'mode', 'size', 'sha256'} and type(entry['mode']) is int
                    and entry['mode'] in {0o644, 0o755, 0o440, 0o550}
                    and type(entry['size']) is int and 0 <= entry['size'] <= DAEMON_ARTIFACT_FILE_BYTES)
            total += entry['size']; require(total <= DAEMON_ARTIFACT_BYTES)
            normalized = {'mode': 0o550 if entry['mode'] & 0o100 else 0o440, 'sha256': entry['sha256']}
            require((root / 'runtime' / name).stat().st_size == entry['size'])
        expected['runtime/' + name] = normalized
    require(request['files'] == expected, 'daemon manifest does not bind the complete frozen inventory')
    require('runtime/bin/node' in expected and 'runtime/package/dist/index.js' in expected)
    tools = value.get('tools'); require(type(tools) is dict and type(tools.get('node')) is dict)
    require(tools['node'].get('sha256') == expected['runtime/bin/node'].get('sha256'))
    return value


def work_artifact_write(fd, body, *, deadline=None):
    offset = 0
    while offset < len(body):
        if deadline is not None: require(time.monotonic() < deadline)
        count = os.write(fd, body[offset:]); require(count > 0); offset += count
        if deadline is not None: require(time.monotonic() < deadline)


def work_artifact_stream_header(name, size):
    return json.dumps({'name': name, 'size': size}, separators=(',', ':')).encode()


def work_artifact_stream_size(request):
    total = 0
    for name, size in request['sizes'].items():
        header = work_artifact_stream_header(name, size); require(0 < len(header) <= 2048)
        total += 4 + len(header) + size
    return total


def work_artifact_stream_payloads(fd, request, *, deadline=None):
    """Chunked reads from a borrowed sealed FD; no duplicated descriptor."""
    seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) == seals)
    total_limit, _, entries = work_artifact_limits(request)
    length = os.fstat(fd).st_size
    require(length == work_artifact_stream_size(request) and length <= total_limit + entries * 2052)
    offset = 0; seen = set(); total = 0
    def read(size):
        nonlocal offset
        if deadline is not None: require(time.monotonic() < deadline)
        body = os.pread(fd, size, offset); require(len(body) == size); offset += size
        if deadline is not None: require(time.monotonic() < deadline)
        return body
    while offset < length:
        size = struct.unpack('!I', read(4))[0]; require(0 < size <= 2048)
        header = read(size); row = json.loads(header, object_pairs_hook=unique_object)
        require(type(row) is dict and set(row) == {'name', 'size'} and type(row['name']) is str
                and row['name'] not in seen and type(row['size']) is int)
        name = row['name']; entry = request['files'].get(name)
        require(type(entry) is dict and 'sha256' in entry and row['size'] == request['sizes'][name])
        require(header == work_artifact_stream_header(name, row['size']))
        limit = DAEMON_MANIFEST_BYTES if name == 'manifest.json' else DAEMON_ARTIFACT_FILE_BYTES
        require(0 <= row['size'] <= limit); total += row['size']; require(total <= total_limit)
        consumed = 0; hashed = hashlib.sha256()
        def chunks():
            nonlocal consumed
            while consumed < row['size']:
                part = read(min(16384, row['size'] - consumed))
                consumed += len(part); hashed.update(part); yield part
        seen.add(name)
        yield name, chunks()
        require(consumed == row['size'] and hashed.hexdigest() == entry['sha256'], 'captured artifact payload differs')
    require(offset == length and seen == {name for name, entry in request['files'].items() if 'sha256' in entry},
            'incomplete artifact stream')


def work_artifact_stage_payload(stage, name, entry, chunks, uid, remaining, *, deadline=None):
    # Same private stage/publication transaction for both profiles. Fresh inodes
    # are never shared with the source UID, including any preexisting mmap.
    owner = SimpleNamespace(fd=None); hashed = hashlib.sha256(); total = 0
    try:
        if deadline is not None: require(time.monotonic() < deadline)
        owner.fd = os.open(stage / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        for body in chunks:
            total += len(body); require(total <= remaining)
            hashed.update(body); work_artifact_write(owner.fd, body, deadline=deadline)
        require(hashed.hexdigest() == entry['sha256'])
        if deadline is not None: require(time.monotonic() < deadline)
        os.fchown(owner.fd, 0, uid); os.fchmod(owner.fd, entry['mode']); os.fsync(owner.fd)
        if deadline is not None: require(time.monotonic() < deadline)
    except BaseException as error:
        try: work_close_descriptors(owner, ('fd',))
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise
    work_close_descriptors(owner, ('fd',))
    return total


def work_artifact_request(request, policy, *, deadline=None):
    if deadline is not None: require(time.monotonic() < deadline)
    _, request_limit, entry_limit = work_artifact_limits(request)
    require(type(request) is dict and set(request) == {'schema', 'role', 'repository', 'checkoutId',
        'checkoutRequestSha256', 'sourcePath', 'files', 'artifactSha256'} | ({'profile', 'sizes'} if request['schema'] == 2 else set()))
    require(len(encoded(request)) <= request_limit)
    require(policy['schema'] in {3, 4}, 'reviewed tool custody required for work artifacts')
    target = checkout_target(request['role'], request['repository'], request['checkoutId'])
    require(type(request['sourcePath']) is str)
    if request['sourcePath']: review_export_path(request['sourcePath'], classify=False)
    for key in ('checkoutRequestSha256', 'artifactSha256'):
        require(type(request[key]) is str and re.fullmatch(r'[a-f0-9]{64}', request[key]))
    files = request['files']
    require(type(files) is dict and 0 < len(files) <= entry_limit)
    if request['schema'] == 2:
        require(type(files.get('manifest.json')) is dict and set(files['manifest.json']) == {'mode', 'sha256'}
                and files['manifest.json']['mode'] == 0o440)
    for name, entry in files.items():
        review_export_path(name, classify=False)
        require(len(Path(name).parts) <= 64 and type(entry) is dict)
        if set(entry) == {'link'}:
            link = entry['link']
            require(type(link) is str and 0 < len(link) <= 1024 and '\x00' not in link and not link.startswith('/'))
            resolved = os.path.normpath(str(Path(name).parent / link))
            require(resolved != '..' and not resolved.startswith('../'))
        elif set(entry) == {'mode', 'directory'}:
            require(type(entry['mode']) is int and entry['mode'] == 0o550 and entry['directory'] is True)
        else:
            require(set(entry) == {'mode', 'sha256'} and type(entry['mode']) is int and entry['mode'] in {0o440, 0o550})
            require(type(entry['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}', entry['sha256']))
        for parent in Path(name).parents:
            if str(parent) != '.': require(files.get(str(parent)) == {'mode': 0o550, 'directory': True})
    for name, entry in files.items():
        if 'link' not in entry: continue
        current = name; seen = set()
        for _ in range(40):
            require(current not in seen, 'execution artifact link cycle')
            seen.add(current)
            if current == '.': break
            parts = current.split('/'); changed = False
            for index in range(len(parts)):
                prefix = '/'.join(parts[:index + 1]); member = files.get(prefix)
                require(member is not None, 'execution artifact link target is not admitted')
                if 'link' in member:
                    current = os.path.normpath(str(Path(prefix).parent / member['link'] / '/'.join(parts[index + 1:])))
                    require(current != '..' and not current.startswith('../'))
                    changed = True; break
                if index < len(parts) - 1: require(member.get('directory') is True)
            if not changed: break
        else: require(False, 'execution artifact link depth exceeded')
    require(source_digest(files) == request['artifactSha256'])
    if request['schema'] == 2:
        sizes = request['sizes']
        require(type(sizes) is dict and set(sizes) == {name for name, entry in files.items() if 'sha256' in entry})
        require(all(type(size) is int and 0 <= size <=
                    (DAEMON_MANIFEST_BYTES if name == 'manifest.json' else DAEMON_ARTIFACT_FILE_BYTES)
                    for name, size in sizes.items()))
        require(sum(size for name, size in sizes.items() if name != 'manifest.json') <= DAEMON_ARTIFACT_BYTES)
        require(work_artifact_stream_size(request) <= DAEMON_ARTIFACT_BYTES + DAEMON_MANIFEST_BYTES + DAEMON_ARTIFACT_ENTRIES * 2052)
    require(work_artifact_checkout(request, policy, deadline=deadline) == target)
    return target


def work_artifact_capture(request, policy, stream=None):
    """Complete, bounded capture in the source UID; no root checkout traversal."""
    role = request['role']; kernel(role, policy)
    target = work_artifact_request(request, policy) / request['sourcePath']
    byte_limit, _, entry_limit = work_artifact_limits(request)
    require((stream is None) == (request['schema'] == 1))
    uid = policy['agents'][role]['uid']
    root_fd = review_open_directory(target, uid)
    files = {}; payloads = {}; total = 0; visited = 0
    try:
        def walk(fd, prefix='', depth=0):
            nonlocal total, visited
            require(depth <= 64)
            names = []
            with os.scandir(fd) as entries:
                for entry in entries:
                    visited += 1; require(visited <= entry_limit)
                    names.append(entry.name)
            for name in sorted(names):
                if name == '.git': continue
                relative = prefix + name
                review_export_path(relative, classify=False)
                require(relative in request['files'] and len(files) < entry_limit)
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                require(info.st_uid == uid)
                if stat.S_ISDIR(info.st_mode):
                    require(not info.st_mode & 0o7022)
                    files[relative] = {'mode': 0o550, 'directory': True}
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try:
                        require(os.fstat(child) == info)
                        walk(child, relative + '/', depth + 1)
                    finally: os.close(child)
                else:
                    limit = byte_limit - total
                    if stream is not None:
                        limit = min(limit, DAEMON_MANIFEST_BYTES if relative == 'manifest.json' else DAEMON_ARTIFACT_FILE_BYTES)
                    consumer = None; certificate = bytearray()
                    if stream is not None and stat.S_ISREG(info.st_mode):
                        require(type(stream) is int and info.st_size == request['sizes'][relative])
                        header = work_artifact_stream_header(relative, info.st_size)
                        require(len(header) <= 2048)
                        work_artifact_write(stream, struct.pack('!I', len(header)) + header)
                        def consume(part):
                            work_artifact_write(stream, part)
                            if Path(relative).suffix.lower() == '.pem':
                                require(len(certificate) + len(part) <= 1024 * 1024); certificate.extend(part)
                        consumer = consume
                    value = review_read_entry(root_fd, relative, limit, links=True, uid=uid, consumer=consumer)
                    require(value is not None)
                    review_export_path(relative, bytes(certificate) if consumer is not None else value['data'])
                    total += value['size']; require(total <= byte_limit)
                    if value['mode'] == '120000':
                        files[relative] = {'link': os.fsdecode(value['data'])}
                    else:
                        require(not info.st_mode & 0o7022)
                        files[relative] = {'mode': 0o550 if value['mode'] == '100755' else 0o440,
                                           'sha256': value['sha256']}
                        if stream is None: payloads[relative] = base64.b64encode(value['data']).decode()
                        else:
                            require(value['size'] == request['sizes'][relative])
                            require(value['data'] is None)
                require(files[relative] == request['files'][relative], 'execution artifact source differs from explicit manifest')
        walk(root_fd)
        require(files == request['files'], 'execution artifact inventory is incomplete')
    finally: os.close(root_fd)
    return {'files': files, 'payloads': payloads}


def work_artifact_verify(root, request, uid, *, deadline=None):
    if deadline is not None: require(time.monotonic() < deadline)
    immutable(root)
    info = root.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_gid == uid and stat.S_IMODE(info.st_mode) == 0o550)
    if deadline is None: files = artifact_files(root)
    else:
        files = artifact_files(root, bounded=True, deadline=deadline, profile='daemon-custody')
        files = {name: {key: value for key, value in entry.items() if key != 'size'} for name, entry in files.items()}
    require(files == request['files'])
    for item in root.rglob('*'):
        if deadline is not None: require(time.monotonic() < deadline)
        info = item.lstat()
        require(info.st_gid == uid and (not stat.S_ISREG(info.st_mode) or info.st_nlink == 1))
    if request['schema'] in {2, 3}:
        for name, size in request['sizes'].items(): require((root / name).stat().st_size == size)
        work_artifact_daemon_manifest(root, request, deadline=deadline)
    return root


def work_artifact_visible_receipt(directory, expected, request):
    """Publish the completed DATA record to its owning UID, atomically."""
    if request['schema'] != 2: return
    uid = directory.lstat().st_gid
    publish(directory / (expected + '.json'), encoded({'state': 'complete', 'request': request}), 0o440, gid=uid)


def work_artifact_operator_custody(identifier, policy, *, deadline):
    """Same DATA reader for operator consumption and the root lifecycle owner.

    The caller owns its active-policy validation or exact locked policy CAS;
    this reader authenticates no new source, grant or executable authority.
    """
    require(type(identifier) is str and re.fullmatch('[a-f0-9]{64}',identifier))
    require(type(deadline) in {int,float} and time.monotonic()<deadline<float('inf'))
    operator=account('operator',policy['operatorUid'])
    require(os.getuid()==os.geteuid() and os.getuid() in {0,operator.pw_uid})
    if os.getuid()!=0:require(os.getgid()==os.getegid()==operator.pw_gid)
    directory=INSTALL/'work-artifacts/operators'/str(operator.pw_uid)
    path=immutable(directory/(identifier+'.json'));info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_gid==operator.pw_gid
            and stat.S_IMODE(info.st_mode)==0o440)
    body=candidate_read(path.parent,path.name,4096,expected=info,deadline=deadline)
    record=json.loads(body,object_pairs_hook=unique_object)
    require(type(record) is dict and set(record)=={'state','request'} and record['state']=='complete' and body==encoded(record))
    release=record['request'];work_artifact_release_shape(release,policy)
    require(hashlib.sha256(encoded(release)).hexdigest()==identifier)
    root=directory/identifier
    # No private source/journal reads and no rewritten supplier manifest.
    inventory=artifact_files(root,bounded=True,deadline=deadline,profile='daemon-custody')
    files={name:{k:v for k,v in row.items() if k!='size'} for name,row in inventory.items()}
    require(source_digest(files)==release['artifactSha256']
            and files.get('manifest.json')=={'mode':0o440,'sha256':release['manifestSha256']})
    request={**release,'files':files,'sizes':{name:row['size'] for name,row in inventory.items() if 'sha256' in row}}
    work_artifact_verify(root,request,operator.pw_gid,deadline=deadline)
    require(account('operator',operator.pw_uid)==operator)
    require(candidate_read(path.parent,path.name,4096,expected=info,deadline=deadline)==body)
    require(time.monotonic()<deadline)
    return root,request,hashlib.sha256(body).hexdigest()


def work_artifact_custody(identifier, *, deadline):
    """Authenticate the current UID's immutable DATA, never a grant."""
    require(type(identifier) is str and re.fullmatch('[a-f0-9]{64}', identifier))
    require(type(deadline) in {int, float} and time.monotonic() < deadline < float('inf'))
    policy, _ = load()
    roles = [role for role, row in policy['agents'].items() if row['uid'] == os.getuid()]
    if not roles and os.getuid()==policy['operatorUid']:
        root,request,receipt_sha=work_artifact_operator_custody(identifier,policy,deadline=deadline)
        require(load()[0]==policy and time.monotonic()<deadline)
        return policy,root,request,receipt_sha
    require(len(roles) == 1)
    role = roles[0]; kernel(role, policy); uid = policy['agents'][role]['uid']
    directory = INSTALL / 'work-artifacts' / str(uid)
    path = immutable(directory / (identifier + '.json')); info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_gid == uid
            and stat.S_IMODE(info.st_mode) == 0o440)
    body = candidate_read(path.parent, path.name, DAEMON_ARTIFACT_REQUEST_BYTES * 2, expected=info, deadline=deadline)
    record = json.loads(body, object_pairs_hook=unique_object)
    require(type(record) is dict and set(record) == {'state', 'request'} and record['state'] == 'complete')
    request = record['request']; work_artifact_request(request, policy, deadline=deadline)
    require(request['schema'] == 2 and request['role'] == role
            and hashlib.sha256(encoded(request)).hexdigest() == identifier and body == encoded(record))
    root = directory / identifier; work_artifact_verify(root, request, uid, deadline=deadline)
    return policy, root, request, hashlib.sha256(body).hexdigest()


def work_artifact_elf_closure(identifier):
    deadline = time.monotonic() + 60
    policy, root, request, receipt_sha = work_artifact_custody(identifier, deadline=deadline)
    files = {}
    for name, entry in request['files'].items():
        if name.startswith('runtime/'):
            files[name[8:]] = {**entry, **({'size': request['sizes'][name]} if 'sha256' in entry else {})}
    expected = source_digest(files)
    result = artifact_elf_closure(str(root / 'runtime'), expected, deadline=deadline)
    manifest = work_artifact_daemon_manifest(root, request, deadline=deadline)
    result['status'] = 'immutable-daemon-elf-provider-closure'
    result['custodyAccepted'] = True
    result['engineSourceSha256'] = policy['sourceSha256']
    result['custody'] = {'requestSha256': identifier, 'receiptSha256': receipt_sha,
        'artifactRoot': str(root), 'runtimeRoot': str(root / 'runtime'), 'manifest': str(root / 'manifest.json'),
        'manifestSha256': request['files']['manifest.json']['sha256'],
        'sourceArtifactSha256': manifest['inventory']['artifactSha256'], 'frozenArtifactSha256': expected}
    # A complete root receipt is necessary before/after provider reads; it is
    # not a service admission, launcher change or complete initialization test.
    again = work_artifact_custody(identifier, deadline=deadline)
    require(again[0] == policy and again[1] == root and again[2] == request and again[3] == receipt_sha)
    require(time.monotonic() < deadline)
    return result


def work_artifact_engine(policy):
    executing = immutable(Path(__file__).resolve())
    body = candidate_read(executing.parent, executing.name, 1024 * 1024)
    root = immutable(INSTALL / 'agent-runtime' / policy['sourceSha256'])
    files = source_files(root)
    require(source_digest(files) == policy['sourceSha256']
            and hashlib.sha256(body).hexdigest() == files['shell/lib/agent-runtime.py'])
    return str(executing), body


def work_artifact_capture_stream(request, policy, data, expected, owner, *, custody_root=None, deadline=None):
    """Existing source-UID child, bounded spool; seal before parent parses DATA."""
    require(owner.fd is None and owner.source is None)
    try:
        owner.fd = os.memfd_create('revealfleet-artifact', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        byte_limit, _, entries = work_artifact_limits(request)
        length = work_artifact_stream_size(request)
        require(length <= byte_limit + entries * 2052)
        os.ftruncate(owner.fd, length)
        fcntl.fcntl(owner.fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK)
        if custody_root is not None:
            # Release only already immutable root DATA. The same sealed stream
            # and fresh-inode writer serve both capture and audience release.
            require(os.getuid() == os.geteuid() == 0 and request['schema'] == 2
                    and deadline is not None)
            immutable(custody_root)
            for name, size in request['sizes'].items():
                path = immutable(custody_root / name); info = path.lstat()
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size)
                header = work_artifact_stream_header(name, size)
                work_artifact_write(owner.fd, struct.pack('!I', len(header)) + header, deadline=deadline)
                candidate_read(custody_root, name, size, expected=info, deadline=deadline,
                    consumer=lambda part: work_artifact_write(owner.fd, part, deadline=deadline))
            require(os.lseek(owner.fd, 0, os.SEEK_CUR) == length)
            seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
            fcntl.fcntl(owner.fd, fcntl.F_ADD_SEALS, seals)
            require(fcntl.fcntl(owner.fd, fcntl.F_GET_SEALS) == seals)
            return owner
        path, body = work_artifact_engine(policy)
        lifecycle_code_seal(owner, 'source', body)
        loader = ('import os,sys,hashlib,fcntl;'
                  'fd=int(sys.argv[1]);body=os.pread(fd,1048577,0);'
                  'assert fcntl.fcntl(fd,fcntl.F_GET_SEALS)==15;'
                  'assert hashlib.sha256(body).hexdigest()==sys.argv[2];'
                  'path=sys.argv[3];sys.argv=[path,*sys.argv[4:]];'
                  'exec(compile(body,path,"exec"),{"__name__":"__main__","__file__":path,"__package__":None})')
        uid = policy['agents'][request['role']]['uid']
        def identity():
            import resource
            resource.setrlimit(resource.RLIMIT_FSIZE, (byte_limit + entries * 2052,) * 2)
            drop_identity(uid)
        child = subprocess.run(['/usr/bin/python3', '-I', '-c', loader, str(owner.source), hashlib.sha256(body).hexdigest(),
            path, 'work-artifact-child', expected, str(owner.fd)],
            input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300,
            cwd=home(request['role']) / 'revealfleet', env=environment(policy, request['role']),
            pass_fds=(owner.fd, owner.source), preexec_fn=identity)
        require(child.returncode == 0, 'source UID artifact capture failed')
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        # A surviving writable mmap makes sealing fail closed. A leaked writable
        # FD cannot change bytes after this succeeds, even from another process.
        fcntl.fcntl(owner.fd, fcntl.F_ADD_SEALS, seals)
        require(fcntl.fcntl(owner.fd, fcntl.F_GET_SEALS) == seals)
    except BaseException as error:
        try: work_close_descriptors(owner, ('source', 'fd'))
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise
    return owner


def work_artifact_materialize(directory, root, request, uid, payloads, *, deadline=None):
    with contextlib.ExitStack() as cleanup:
        total = 0; byte_limit, _, _ = work_artifact_limits(request)
        temporary = cleanup.enter_context(tempfile.TemporaryDirectory(prefix='.execution-', dir=directory))
        stage = Path(temporary)
        for name, entry in sorted(request['files'].items(), key=lambda item: (len(Path(item[0]).parts), item[0])):
            path = stage / name
            if 'directory' in entry:
                if deadline is not None: require(time.monotonic() < deadline)
                ensure_dir(path, mode=0o750, gid=uid)
        for name, chunks in payloads:
            if deadline is not None: require(time.monotonic() < deadline)
            total += work_artifact_stage_payload(stage, name, request['files'][name], chunks, uid, byte_limit - total, deadline=deadline)
        for name, entry in request['files'].items():
            if 'link' in entry:
                if deadline is not None: require(time.monotonic() < deadline)
                path = stage / name; path.symlink_to(entry['link']); os.chown(path, 0, uid, follow_symlinks=False)
        for path in sorted([stage, *[p for p in stage.rglob('*') if p.is_dir() and not p.is_symlink()]],
                           key=lambda p: len(p.parts), reverse=True):
            if deadline is not None: require(time.monotonic() < deadline)
            os.chown(path, 0, uid); path.chmod(0o550); sync_directory(path)
        work_artifact_verify(stage, request, uid, deadline=deadline)
        # Root-only publication parent and hidden stage prevent source
        # UID replacement; never merge into or replace existing custody.
        libc = ctypes.CDLL(None, use_errno=True)
        if deadline is not None: require(time.monotonic() < deadline)
        result = libc.renameat2(-100, os.fsencode(stage), -100, os.fsencode(root), 1)
        require(result == 0, 'execution artifact publication collision')
        sync_directory(directory)
        if deadline is not None: require(time.monotonic() < deadline)


def work_artifact_release_shape(request, policy):
    """Exact reviewed audience release; never authorize execution or adoption."""
    require(type(request) is dict and set(request) == {'schema', 'profile', 'sourceRole',
        'sourceRequestSha256', 'sourceReceiptSha256', 'operatorUid', 'operatorGid', 'artifactSha256', 'manifestSha256'})
    require(type(request['schema']) is int and request['schema'] == 3
            and request['profile'] == 'daemon-runtime-release')
    require(type(request['operatorUid']) is int and request['operatorUid'] == policy['operatorUid'] != 0)
    role = request['sourceRole']; require(type(role) is str and role in ROLES and role in policy['agents'])
    uid = policy['agents'][role]['uid']; require(uid != request['operatorUid'])
    operator = account('operator', policy['operatorUid'])
    require(type(request['operatorGid']) is int and request['operatorGid'] == operator.pw_gid
            and operator.pw_gid not in {row['uid'] for row in policy['agents'].values()})
    for key in ('sourceRequestSha256', 'sourceReceiptSha256', 'artifactSha256', 'manifestSha256'):
        require(type(request[key]) is str and re.fullmatch('[a-f0-9]{64}', request[key]))
    return role, uid


def work_artifact_release_source(request, policy, *, deadline):
    role, uid = work_artifact_release_shape(request, policy)
    identifier = request['sourceRequestSha256']
    path = immutable(POLICY.parent / 'work-artifacts' / (identifier + '.json')); info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)
    body = candidate_read(path.parent, path.name, DAEMON_ARTIFACT_REQUEST_BYTES * 2, expected=info, deadline=deadline)
    require(hashlib.sha256(body).hexdigest() == request['sourceReceiptSha256'])
    record = json.loads(body, object_pairs_hook=unique_object)
    require(type(record) is dict and set(record) == {'state', 'request'} and record['state'] == 'complete'
            and body == encoded(record))
    source = record['request']
    work_artifact_request(source, policy, deadline=deadline)
    require(source['schema'] == 2 and source['role'] == role
            and hashlib.sha256(encoded(source)).hexdigest() == identifier
            and source['artifactSha256'] == request['artifactSha256']
            and source['files']['manifest.json']['sha256'] == request['manifestSha256'])
    root = INSTALL / 'work-artifacts' / str(uid) / identifier
    work_artifact_verify(root, source, uid, deadline=deadline)
    return root, source


def work_artifact_release_plan(identifier):
    deadline = time.monotonic() + 60
    policy, _, source, receipt_sha = work_artifact_custody(identifier, deadline=deadline)
    require(source['schema'] == 2)
    require(policy['operatorUid'] != policy['agents'][source['role']]['uid'])
    operator = account('operator', policy['operatorUid'])
    require(operator.pw_gid not in {row['uid'] for row in policy['agents'].values()})
    return {'schema': 3, 'profile': 'daemon-runtime-release', 'sourceRole': source['role'],
        'sourceRequestSha256': identifier, 'sourceReceiptSha256': receipt_sha,
        'operatorUid': policy['operatorUid'], 'operatorGid': operator.pw_gid, 'artifactSha256': source['artifactSha256'],
        'manifestSha256': source['files']['manifest.json']['sha256']}


def work_artifact_release(request, expected, policy, *, deadline):
    # This is a DATA publication within the existing artifact transaction, not
    # an installer or launcher. Source parents and journals remain private.
    source_root, source = work_artifact_release_source(request, policy, deadline=deadline)
    operator = account('operator', policy['operatorUid'])
    require(operator.pw_uid == request['operatorUid'] and operator.pw_dir == policy['operatorHome'])
    base = INSTALL / 'work-artifacts'; ensure_dir(base)
    audiences = base / 'operators'; ensure_dir(audiences)
    directory = audiences / str(operator.pw_uid); ensure_dir(directory, mode=0o750, gid=operator.pw_gid)
    metadata = POLICY.parent / 'work-artifacts'; ensure_dir(metadata)
    lock = metadata / (expected + '.lock'); publish(lock, b'', 0o600)
    with immutable(lock).open('rb') as stream:
        work_lock_acquire(stream, deadline=deadline)
        require(time.monotonic() < deadline)
        require(load()[0] == policy and account('operator', operator.pw_uid) == operator, 'release policy drift')
        root = directory / expected; record_path = metadata / (expected + '.json')
        pending = {'state': 'pending', 'request': request}; complete = {'state': 'complete', 'request': request}
        completed = False
        if record_path.exists():
            record = json.loads(immutable(record_path).read_bytes()); require(record in [pending, complete])
            completed = record == complete
        else:
            require(not root.exists() and not root.is_symlink(), 'unregistered audience artifact cannot be adopted')
            publish(record_path, encoded(pending), 0o600)
        if root.exists() or root.is_symlink():
            work_artifact_verify(root, source, operator.pw_gid, deadline=deadline)
        else:
            require(not completed, 'completed audience artifact is missing')
            with contextlib.ExitStack() as capture:
                spool = SimpleNamespace(fd=None, source=None)
                capture.callback(work_close_descriptors, spool, ('source', 'fd'))
                work_artifact_capture_stream(source, policy, None, None, spool,
                                             custody_root=source_root, deadline=deadline)
                payloads = work_artifact_stream_payloads(spool.fd, source, deadline=deadline); capture.callback(payloads.close)
                work_artifact_materialize(directory, root, source, operator.pw_gid, payloads, deadline=deadline)
        require(work_artifact_release_source(request, policy, deadline=deadline) == (source_root, source))
        work_artifact_verify(root, source, operator.pw_gid, deadline=deadline)
        require(load()[0] == policy and account('operator', operator.pw_uid) == operator, 'release policy drift')
        require(time.monotonic() < deadline)
        if not completed:
            replace_published(record_path, encoded(complete), hashlib.sha256(encoded(pending)).hexdigest())
        require(time.monotonic() < deadline)
        publish(directory / (expected + '.json'), encoded(complete), 0o440, gid=operator.pw_gid)
        require(account('operator', operator.pw_uid) == operator, 'release audience drift')
        require(time.monotonic() < deadline)
        print(json.dumps({'status': 'preserved' if completed else 'materialized', 'requestSha256': expected,
            'sourceRequestSha256': request['sourceRequestSha256'], 'artifactSha256': request['artifactSha256'],
            'artifactRoot': str(root), 'operatorUid': operator.pw_uid, 'operatorGid': operator.pw_gid, 'executionAuthorized': False,
            'completeRuntimeClosureAccepted': False, 'servicesChanged': False, 'credentialDelivery': False}))


def work_artifact_provision(request_path, expected):
    require(os.getuid() == os.geteuid() == 0)
    data = candidate_read(Path(request_path).parent, Path(request_path).name,
                          limit=max(WORK_ARTIFACT_REQUEST_BYTES, DAEMON_ARTIFACT_REQUEST_BYTES))
    require(type(expected) is str and re.fullmatch(r'[a-f0-9]{64}', expected) and hashlib.sha256(data).hexdigest() == expected)
    request = json.loads(data, object_pairs_hook=unique_object); policy, _ = load()
    if 'SUDO_UID' in os.environ: require(os.environ['SUDO_UID'] == str(policy['operatorUid']))
    if type(request) is dict and type(request.get('schema')) is int and request['schema'] == 3:
        require(len(data) <= 4096)
        # Serialize the audience decision with the existing policy/source
        # lifecycle. Artifact locks then serialize publication and replay.
        deadline = time.monotonic() + DAEMON_ARTIFACT_RELEASE_IO_SECONDS
        with immutable(POLICY.parent / 'provision.lock').open('rb') as lifecycle_lock:
            work_lock_acquire(lifecycle_lock, deadline=deadline)
            require(load()[0] == policy, 'release policy drift')
            work_artifact_release(request, expected, policy, deadline=deadline)
        return
    require(len(data) <= work_artifact_limits(request)[1])
    work_artifact_request(request, policy)
    role = request['role']; uid = policy['agents'][role]['uid']
    base = INSTALL / 'work-artifacts'; ensure_dir(base)
    directory = base / str(uid); ensure_dir(directory, mode=0o750, gid=uid)
    metadata = POLICY.parent / 'work-artifacts'; ensure_dir(metadata)
    lock = metadata / (expected + '.lock'); publish(lock, b'', 0o600)
    with immutable(lock).open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        root = directory / expected; record_path = metadata / (expected + '.json')
        pending = {'state': 'pending', 'request': request}; complete = {'state': 'complete', 'request': request}
        if record_path.exists():
            record = json.loads(immutable(record_path).read_bytes()); require(record in [pending, complete])
            if record == complete:
                work_artifact_verify(root, request, uid)
                work_artifact_visible_receipt(directory, expected, request)
                print(json.dumps({'status': 'preserved', 'requestSha256': expected, 'artifactSha256': request['artifactSha256'],
                                  'artifactRoot': str(root), 'credentialDelivery': False}))
                return
        else:
            require(not root.exists() and not root.is_symlink(), 'unregistered existing execution artifact cannot be adopted')
            publish(record_path, encoded(pending), 0o600)
        if root.exists():
            work_artifact_verify(root, request, uid)
        else:
            with contextlib.ExitStack() as capture:
                if request['schema'] == 2:
                    spool = SimpleNamespace(fd=None, source=None)
                    capture.callback(work_close_descriptors, spool, ('source', 'fd'))
                    work_artifact_capture_stream(request, policy, data, expected, spool)
                    payloads = work_artifact_stream_payloads(spool.fd, request)
                else:
                    child = subprocess.run(['/usr/bin/python3', '-I', str(BROKER), 'work-artifact-child', expected],
                        input=data, capture_output=True, timeout=300, cwd=home(role) / 'revealfleet',
                        env=environment(policy, role), preexec_fn=lambda: drop_identity(uid))
                    require(child.returncode == 0 and len(child.stdout) <= WORK_ARTIFACT_BYTES * 4 // 3 + WORK_ARTIFACT_REQUEST_BYTES * 2)
                    captured = json.loads(child.stdout, object_pairs_hook=unique_object)
                    require(type(captured) is dict and set(captured) == {'files', 'payloads'} and captured['files'] == request['files'])
                    require(type(captured['payloads']) is dict and set(captured['payloads']) ==
                            {name for name, entry in request['files'].items() if 'sha256' in entry})
                    payloads = ((name, (base64.b64decode(body, validate=True),)) for name, body in captured['payloads'].items())
                capture.callback(payloads.close)
                work_artifact_materialize(directory, root, request, uid, payloads)
        work_artifact_verify(root, request, uid)
        replace_published(record_path, encoded(complete), hashlib.sha256(encoded(pending)).hexdigest())
        work_artifact_visible_receipt(directory, expected, request)
        print(json.dumps({'status': 'materialized', 'requestSha256': expected, 'artifactSha256': request['artifactSha256'],
                          'artifactRoot': str(root), 'credentialDelivery': False}))


# Intents are exact source-only plans. They cannot attest a live child, acquire a
# service hold or mint the later supervisor's immutable child identity/proof.
WORK_EXECUTION_BYTES = 65536
WORK_EXECUTION_PHASE_BYTES = 4096
WORK_MANAGER_START_USEC = 5_000_000
WORK_MANAGER_STOP_USEC = 5_000_000
WORK_MANAGER_UNIT_OBSERVATIONS = frozenset({'Id', 'Transient', 'InvocationID', 'MainPID', 'ControlGroup',
    'ActiveState', 'SubState', 'ExecMainStartTimestampMonotonic', 'ActiveEnterTimestampMonotonic',
    'DropInPaths', 'JobRunningTimeoutUSec'})


def native_review_request_shape(value):
    """Closed request DATA. Only verified bootstrap custody can grant authority."""
    fields = {'schema', 'kind', 'allocationId', 'generation', 'nonce', 'componentSha256',
        'brokerSourceSha256', 'artifactDirectory', 'artifactRequestSha256', 'artifactReceiptSha256',
        'imageSha256', 'seedSha256', 'operatorUid', 'bootId', 'deadlineMonotonicUSec'}
    require(type(value) is dict and set(value) == fields)
    require(type(value['schema']) is int and (value['schema'], value['kind']) in {
        (1, 'native-review-checkouts'), (2, 'native-review-backend-check')})
    for name in ('allocationId', 'nonce', 'componentSha256', 'brokerSourceSha256', 'artifactRequestSha256',
                 'artifactReceiptSha256', 'imageSha256', 'seedSha256'):
        require(type(value[name]) is str and re.fullmatch('[a-f0-9]{64}', value[name])
                and value[name] != '0' * 64)
    require(type(value['generation']) is str and re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', value['generation']))
    require(type(value['bootId']) is str and re.fullmatch('[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', value['bootId']))
    require(type(value['operatorUid']) is int and 0 < value['operatorUid'] < 2**31
            and type(value['deadlineMonotonicUSec']) is int and 0 < value['deadlineMonotonicUSec'] < 2**63)
    path = value['artifactDirectory']
    require(type(path) is str and len(path) <= 4096 and Path(path).is_absolute()
            and str(Path(path)) == path and '..' not in Path(path).parts
            and Path(path).parts[-6:] == ('.local', 'share', 'revealfleet', 'work-services',
                                         'native-artifacts', value['artifactRequestSha256']))
    require(value['allocationId'] == source_digest({k: v for k, v in value.items() if k != 'allocationId'}),
            'native allocation identity differs')
    return value


def native_review_namespace():
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0,
            'native capability requires real root custody')
    maps = {}
    for name in ('uid_map', 'gid_map'):
        data = Path('/proc/self/' + name).read_text()
        require(data.split() == ['0', '0', '4294967295'], 'native capability requires initial root mapping')
        maps[name] = data
    for name in ('pid', 'user', 'mnt', 'cgroup'):
        own = os.stat('/proc/self/ns/' + name); init = os.stat('/proc/1/ns/' + name)
        require((own.st_dev, own.st_ino) == (init.st_dev, init.st_ino), 'native capability namespace differs')
        maps[name] = [own.st_dev, own.st_ino]
    return maps


class NativeConsoleResult:
    """Bounded guest console DATA, never native acceptance or cleanup proof.

    The root controller must supply bindings from its original verified
    capsule, feed only its original console, and finish only at stream EOF.
    A result is withheld until EOF; any parsing fault permanently poisons this
    instance, including faults after an apparently passing frame.
    """
    PREFIX = b'REVEALFLEET_NATIVE_RESULT '
    LIMIT = 16 * 1024 * 1024
    LINE = 16384
    BINDINGS = frozenset({'schema', 'kind', 'nonce', 'requestSha256', 'capsuleSha256',
        'ownerSnapshotSha256', 'runtimeSourceSha256', 'fixtureSha256', 'producerSha256'})

    def __init__(self, bindings):
        require(type(bindings) is dict and set(bindings) == self.BINDINGS
                and type(bindings['schema']) is int and bindings['schema'] == 1
                and bindings['kind'] == 'revealfleet-native-review-result')
        for key in self.BINDINGS - {'schema', 'kind'}:
            require(type(bindings[key]) is str and re.fullmatch('[a-f0-9]{64}', bindings[key])
                    and bindings[key] != '0' * 64)
        self._bindings = dict(bindings)
        self._digest = hashlib.sha256()
        self._size = 0
        self._line = bytearray()
        self._frame = self._frame_sha = None
        self._closed = False

    def _parse(self, line):
        if line.endswith(b'\r'): line = line[:-1]  # serial CRLF only
        require(len(line) <= self.LINE)
        if not line.startswith(self.PREFIX): return
        require(len(line) + 1 <= self.LINE, 'native guest frame byte budget exceeded')
        require(self._frame is None, 'duplicate native guest frame')
        body = line[len(self.PREFIX):]
        try:
            value = json.loads(body, object_pairs_hook=unique_object)
            canonical = json.dumps(value, sort_keys=True, separators=(',', ':'),
                                   ensure_ascii=True, allow_nan=False).encode('ascii')
        except (ValueError, TypeError, UnicodeError) as error:
            raise Denied('invalid native guest frame') from error
        require(body == canonical and type(value) is dict and set(value) == self.BINDINGS | {
            'exitCode', 'status', 'failure', 'fixtureResult', 'stdoutSha256', 'stderrSha256',
            'stdoutBytes', 'stderrBytes'})
        require(all(type(value[key]) is type(expected) and value[key] == expected
                    for key, expected in self._bindings.items()), 'native guest source binding differs')
        require(type(value['exitCode']) is int and value['exitCode'] == 0
                and value['status'] == 'passed' and value['failure'] is None,
                'native guest fixture failed')
        for key in ('stdoutSha256', 'stderrSha256'):
            require(type(value[key]) is str and re.fullmatch('[a-f0-9]{64}', value[key]))
        for key in ('stdoutBytes', 'stderrBytes'):
            require(type(value[key]) is int and 0 <= value[key] <= 1024 * 1024)
        require(value['stdoutBytes'] + value['stderrBytes'] <= 1024 * 1024)
        fixture = value['fixtureResult']
        require(type(fixture) is dict and set(fixture) == {
            'scope', 'hostActivation', 'bundleSha256', 'commit', 'sourceSha256'}
            and fixture['scope'] == 'synthetic checkout broker boundary in disposable VM'
            and fixture['hostActivation'] == 'held'
            and fixture['sourceSha256'] == self._bindings['runtimeSourceSha256'])
        require(type(fixture['bundleSha256']) is str and re.fullmatch('[a-f0-9]{64}', fixture['bundleSha256'])
                and type(fixture['commit']) is str and re.fullmatch('[a-f0-9]{40}', fixture['commit']))
        self._frame, self._frame_sha = value, hashlib.sha256(body).hexdigest()

    def feed(self, data):
        require(not self._closed, 'native console reader is closed')
        try:
            require(type(data) is bytes and len(data) <= self.LIMIT - self._size,
                    'native console byte budget exceeded')
            self._digest.update(data); self._size += len(data)
            start = 0
            while start < len(data):
                end = data.find(b'\n', start)
                stop = end if end >= 0 else len(data)
                # Bound allocation before copying even one oversized line.
                require(len(self._line) + stop - start <= self.LINE + 1,
                        'native console line budget exceeded')
                self._line.extend(data[start:stop])
                if end < 0:
                    require(len(self._line) <= self.LINE or self._line[-1:] == b'\r')
                    break
                self._parse(bytes(self._line)); self._line.clear()
                start = end + 1
        except BaseException:
            self._closed = True
            raise

    def finish(self):
        require(not self._closed, 'native console reader is closed')
        self._closed = True
        require(not self._line and self._frame is not None, 'incomplete native guest console')
        return {'schema': 1, 'kind': 'native-console-observation', 'consoleSha256': self._digest.hexdigest(),
                'consoleBytes': self._size, 'frameSha256': self._frame_sha, 'frame': self._frame}


class NativeReviewCapability:
    """Internal narrow authority from verified bootstrap, never caller JSON.

    This does not admit a private worker, credentials, a registered service or
    database. The normal manager constructor still requires installed schema4.
    """
    __slots__ = ('_request', '_context', '_namespace', '_policy_sha', '_tool_bindings', '_sealed')

    def __init__(self, *args, **kwargs):
        raise Denied('native authority requires verified bootstrap custody')

    def __setattr__(self, name, value):
        require(not getattr(self, '_sealed', False), 'native authority is immutable')
        object.__setattr__(self, name, value)

    @classmethod
    def _from_bootstrap(cls, request_path, expected_request_sha):
        require(os.getuid() == os.geteuid() == 0 and type(globals().get('__revealfleet_native_components__')) is dict,
                'verified native bootstrap context required')
        raw = candidate_read(Path(request_path).parent, Path(request_path).name, WORK_EXECUTION_BYTES)
        return cls._from_original_bytes(raw, expected_request_sha)

    @classmethod
    def _from_root_intent(cls, identifier, expected_request_sha):
        require(os.getuid() == os.geteuid() == 0)
        root, intent, _ = work_execution_paths(identifier, kind='native-review')
        raw = work_execution_read(root / 'requests' / (identifier + '.json'))
        result = cls._from_original_bytes(raw, expected_request_sha)
        require(result.request()['allocationId'] == identifier
                and work_execution_read(intent) == encoded(_work_execution_native_intent(result)),
                'original native root intent/policy differs')
        return result

    @classmethod
    def _from_original_bytes(cls, raw, expected_request_sha):
        """One issuer for held request bytes; never a caller JSON capability."""
        require(os.getuid() == os.geteuid() == 0)
        context = globals().get('__revealfleet_native_components__')
        require(type(context) is dict and set(context) == {'componentSha256', 'manifest', 'brokerBytes',
                'helperBytes', 'brokerPath', 'helperPath', 'intakeProgram', 'producerBytes', 'producerPath',
                'rustProfile', 'rustProfileSha256', 'rustPath'}
                and type(context['intakeProgram']) is str, 'verified native bootstrap context required')
        namespaces = native_review_namespace()
        component = context['componentSha256']; work_execution_identifier(component)
        root = NATIVE_COMPONENTS / component
        require(Path(__file__) == context['brokerPath'] == root / 'broker/shell/lib/agent-runtime.py'
                and context['helperPath'] == root / 'helper/shell/bin/work-services.py'
                and context['producerPath'] == root / 'producer/tests/run-agent-runtime-native.py'
                and context['rustPath'] == root / 'rust/revealfleet-native-child')
        immutable(root)
        manifest = context['manifest']
        require(source_digest(manifest) == component and manifest['kind'] == 'native-review-components'
                and type(manifest['schema']) is int and manifest['schema'] == 4,
                'new native authority requires complete Rust and producer custody')
        require(source_digest(context['rustProfile']) == context['rustProfileSha256'] == manifest['rust']['profile']['sha256']
                and context['rustProfile']['artifact']['sha256'] == manifest['rust']['artifact']['sha256']
                and context['rustProfile']['artifact']['externalLoader'] is False)
        require(type(context['brokerBytes']) is bytes and type(context['helperBytes']) is bytes
                and hashlib.sha256(context['brokerBytes']).hexdigest() == manifest['broker']['files']['shell/lib/agent-runtime.py']['sha256']
                and hashlib.sha256(context['helperBytes']).hexdigest() == manifest['helper']['sha256']
                and type(context['producerBytes']) is bytes
                and manifest['producer']['path'] == 'tests/run-agent-runtime-native.py'
                and hashlib.sha256(context['producerBytes']).hexdigest() == manifest['producer']['sha256']
                and len(context['producerBytes']) == manifest['producer']['size'])
        policy, _, policy_capture = installed_runtime(BROKER, with_capture=True)
        require(type(policy_capture) is dict and set(policy_capture) == {'schema', 'policySha256'}
                and type(policy_capture['schema']) is int and policy_capture['schema'] == 1)
        work_execution_identifier(policy_capture['policySha256'])
        work_execution_identifier(expected_request_sha)
        require(type(raw) is bytes and 0 < len(raw) <= WORK_EXECUTION_BYTES
                and hashlib.sha256(raw).hexdigest() == expected_request_sha)
        request = native_review_request_shape(json.loads(raw, object_pairs_hook=unique_object))
        require(raw == json.dumps(request, sort_keys=True, separators=(',', ':')).encode())
        require(request['componentSha256'] == component
                and request['brokerSourceSha256'] == manifest['broker']['sourceSha256']
                and request['operatorUid'] == policy['operatorUid']
                and request['bootId'] == work_execution_boot()
                and request['artifactDirectory'] == str(Path(policy['operatorHome']) / '.local/share/revealfleet/work-services/native-artifacts' / request['artifactRequestSha256']))
        paths = native_review_tool_paths(component)
        bindings = {name: {'path': str(path), 'sha256':
                    manifest['firmware']['sha256'] if name == 'firmware' else NATIVE_REVIEW_TOOL_SHA[name]}
                    for name, path in paths.items()}
        tool_bindings(bindings, 'native-review', component_sha=component)
        resources = SimpleNamespace(**{name: None for name in bindings})
        try:
            for name, binding in bindings.items():
                setattr(resources, name, open_reviewed_native_tool(binding,
                    profile='native-review', name=name, component_sha=component))
        except BaseException as error:
            try: work_close_descriptors(resources, tuple(bindings))
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        work_close_descriptors(resources, tuple(bindings))
        result = object.__new__(cls)
        result._request = raw
        result._context = dict(context)
        result._context['manifest'] = json.loads(json.dumps(manifest))
        result._namespace = namespaces
        result._policy_sha = policy_capture['policySha256']
        result._tool_bindings = json.loads(json.dumps(bindings))
        result._sealed = True
        result._current()
        return result

    def request(self):
        return json.loads(self._request)

    def _operation_deadline(self, stricter=None):
        # One absolute window, established before any operation I/O. Nested
        # consumers may shorten this same limit, never renew it.
        require(type(stricter) in {int, float, type(None)}
                and (stricter is None or 0 < stricter < float('inf')))
        now = time.monotonic()
        deadline = min(now + 4, self.request()['deadlineMonotonicUSec'] / 1_000_000)
        if stricter is not None: deadline = min(deadline, stricter)
        require(now < deadline, 'native operation budget exhausted')
        return deadline

    def _artifact_producer(self):
        """Load the same held verified maintained verifier, never artifact code."""
        self._current()
        body = self._context['producerBytes']
        require(hashlib.sha256(body).hexdigest() == self._context['manifest']['producer']['sha256'])
        path = self._context['producerPath']
        namespace = {'__name__': 'revealfleet_native_artifact_verifier', '__file__': str(path),
                     '__revealfleet_native_artifact_capability__': self,
                     '__revealfleet_native_artifact_capability_type__': NativeReviewCapability}
        exec(compile(body, str(path), 'exec'), namespace)
        return namespace

    def _volume_path(self):
        return STATE / 'native-reviews/volumes' / self._current()['allocationId']

    def _current(self):
        require(type(self) is NativeReviewCapability and self._sealed)
        require(native_review_namespace() == self._namespace and digest(immutable(POLICY)) == self._policy_sha
                and self.request()['bootId'] == work_execution_boot(), 'native authority changed')
        return self.request()

    def _before_mutation(self, reserve_usec=30_000_000):
        request = self._current()
        now = int(time.monotonic() * 1_000_000)
        require(type(reserve_usec) is int and reserve_usec >= 30_000_000
                and reserve_usec < request['deadlineMonotonicUSec'] - now <= 900_000_000,
                'native original deadline exhausted or unsupported')
        return request


def native_review_manager_contract(capability, claimed_usec):
    require(type(capability) is NativeReviewCapability)
    request = capability._current()
    require(type(claimed_usec) is int and 0 < claimed_usec <= int(time.monotonic() * 1_000_000))
    runtime = request['deadlineMonotonicUSec'] - claimed_usec - WORK_MANAGER_START_USEC - 30_000_000
    require(0 < runtime <= 900_000_000 - WORK_MANAGER_START_USEC - 30_000_000)
    program = capability._context['intakeProgram']
    intent = work_execution_paths(request['allocationId'], kind='native-review')[0] / 'requests' / (request['allocationId'] + '.json')
    worker = 'native-backend-worker' if request['kind'] == 'native-review-backend-check' else 'native-review-worker'
    argv = ['/usr/bin/python3', '-I', '-c', program, 'native-custody-exec',
            request['componentSha256'], worker, str(intent),
            hashlib.sha256(capability._request).hexdigest()]
    require(len(json.dumps(argv).encode()) <= 32768, 'native intake manager argument budget exceeded')
    props = {}
    for name, value in {'Description': 'revealfleet disposable native review ' + request['allocationId'],
            'Type': 'exec', 'ExitType': 'main', 'Restart': 'no', 'KillMode': 'control-group',
            'User': 'root', 'Group': 'root', 'WorkingDirectory': '/', 'StandardInput': 'null',
            'StandardOutput': 'journal', 'StandardError': 'journal'}.items():
        props[name] = {'type': 's', 'value': value}
    for name, value in {'RemainAfterExit': False, 'SendSIGKILL': True, 'Delegate': False,
                       'NoNewPrivileges': True, 'ProtectControlGroups': False}.items():
        props[name] = {'type': 'b', 'value': value}
    for name, value in {'TimeoutStartUSec': WORK_MANAGER_START_USEC, 'TimeoutStopUSec': 30_000_000,
            'JobTimeoutUSec': WORK_MANAGER_START_USEC, 'RuntimeRandomizedExtraUSec': 0,
            'RuntimeMaxUSec': runtime}.items():
        props[name] = {'type': 't', 'value': value}
    props['UMask'] = {'type': 'u', 'value': 0o077}
    if request['kind'] == 'native-review-backend-check':
        props.update(TasksMax={'type': 't', 'value': 8},
                     MemoryMax={'type': 't', 'value': 512 * 1024 * 1024},
                     CPUWeight={'type': 't', 'value': 10})
    props['ExecStart'] = {'type': 'a(sasb)', 'value': [[argv[0], argv, False]]}
    props['Environment'] = {'type': 'as', 'value': ['PATH=/usr/bin:/bin', 'HOME=/root', 'LANG=C.UTF-8']}
    props['UnsetEnvironment'] = {'type': 'as', 'value': ['LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT',
        'PYTHONPATH', 'PYTHONHOME', 'GCONV_PATH', 'BASH_ENV', 'ENV', 'NODE_OPTIONS',
        'LIBVIRT_DEFAULT_URI', 'LIBVIRT_AUTH_FILE', 'LIBVIRT_DEBUG', 'LIBVIRT_LOG_OUTPUTS']}
    return {'schema': 1, 'kind': 'native-review-manager', 'allocationId': request['allocationId'],
            'componentSha256': request['componentSha256'], 'requestSha256': hashlib.sha256(capability._request).hexdigest(),
            'unit': 'revealfleet-native-review-' + request['allocationId'] + '.service',
            'claimedMonotonicUSec': claimed_usec, 'deadlineMonotonicUSec': request['deadlineMonotonicUSec'],
            'worker': argv, 'properties': props}


def native_review_scope_name(capability, domain_id):
    require(type(capability) is NativeReviewCapability and type(domain_id) is int and 0 < domain_id < 2**31)
    request = capability._current()
    # libvirt v10 domain_driver.c privileged qemu machine-name algorithm. This
    # fixed ASCII domain name needs neither normalization nor truncation.
    machine = 'qemu-' + str(domain_id) + '-revealfleet-native-' + request['nonce'][:24]
    require(len(machine) <= 64)
    return 'machine-' + machine.replace('-', '\\x2d') + '.scope'


def native_review_unit_definition(capability, kind, domain_id=None, contract=None):
    require(type(capability) is NativeReviewCapability and type(kind) is str
            and kind in {'keeper', 'scope', 'daemon'})
    request = capability._current()
    common = {'Id', 'Transient', 'InvocationID', 'ActiveState', 'SubState', 'ActiveEnterTimestampMonotonic'}
    if kind == 'keeper':
        require(domain_id is None and type(contract) is dict and 'claimedMonotonicUSec' in contract
                and encoded(contract) == encoded(native_review_manager_contract(capability, contract['claimedMonotonicUSec'])))
        unit = contract['unit']
        properties = common | set(contract['properties']) | {'MainPID', 'ControlGroup', 'ExecMainStartTimestampMonotonic'}
        if request['schema'] == 2 and request['kind'] == 'native-review-backend-check':
            properties |= {'DropInPaths', 'JobRunningTimeoutUSec'}
    elif kind == 'scope':
        require(contract is None)
        unit = native_review_scope_name(capability, domain_id)
        properties = common | {'ControlGroup', 'Delegate'}
    else:
        require(contract is None and domain_id is None)
        unit = 'libvirtd.service'
        properties = common | {'MainPID', 'ControlGroup', 'ExecMainStartTimestampMonotonic', 'ExecStart'}
    require(kind != 'keeper' or unit == 'revealfleet-native-review-' + request['allocationId'] + '.service')
    return unit, properties


class NativeManagerObservation:
    """Original authenticated observation DATA; never a current lifetime proof."""
    __slots__ = ('_capability', '_data')

    def __init__(self, *args, **kwargs):
        raise Denied('native observation requires the authenticated owning connection')

    @classmethod
    def _capture(cls, capability, data):
        require(type(capability) is NativeReviewCapability)
        capability._current()
        result = object.__new__(cls)
        result._capability = capability
        result._data = encoded(data)
        require(len(result._data) <= WORK_EXECUTION_BYTES)
        return result

    def binding(self, capability):
        require(type(self) is NativeManagerObservation and self._capability is capability)
        capability._current()
        return json.loads(self._data)


def work_manager_contract(identifier, source_sha, submission_nonce=None):
    """Closed manager plan only. No bus call, worker launch or child authority."""
    work_execution_identifier(identifier); work_execution_identifier(source_sha)
    engine = str(INSTALL / 'agent-runtime' / source_sha / 'shell/lib/agent-runtime.py')
    worker = ['/usr/bin/python3', '-I', engine, 'work-execution-worker', identifier]
    finalizer = ['/usr/bin/python3', '-I', engine, 'work-execution-finalize', identifier]
    if submission_nonce is not None:
        work_execution_identifier(submission_nonce)
        require(submission_nonce != '0' * 64)
        worker.append(submission_nonce); finalizer.append(submission_nonce)
    props = {}
    for name, value in {'Description': 'revealfleet registered execution ' + identifier,
        'Type': 'exec', 'ExitType': 'main', 'Restart': 'no', 'KillMode': 'control-group',
        'User': 'root', 'Group': 'root', 'WorkingDirectory': '/', 'StandardInput': 'null',
        'StandardOutput': 'null', 'StandardError': 'null'}.items():
        props[name] = {'type': 's', 'value': value}
    for name, value in {'RemainAfterExit': False, 'SendSIGKILL': True, 'Delegate': False,
                         'NoNewPrivileges': True, 'ProtectControlGroups': True}.items():
        props[name] = {'type': 'b', 'value': value}
    for name, value in {'TimeoutStartUSec': WORK_MANAGER_START_USEC, 'TimeoutStopUSec': WORK_MANAGER_STOP_USEC,
        'JobTimeoutUSec': WORK_MANAGER_START_USEC, 'RuntimeRandomizedExtraUSec': 0}.items():
        props[name] = {'type': 't', 'value': value}
    props['UMask'] = {'type': 'u', 'value': 0o077}
    props.update(TasksMax={'type': 't', 'value': 8},
                 MemoryMax={'type': 't', 'value': 512 * 1024 * 1024},
                 CPUWeight={'type': 't', 'value': 10})
    for name, argv in (('ExecStart', worker), ('ExecStopPost', finalizer)):
        props[name] = {'type': 'a(sasb)', 'value': [[argv[0], argv, False]]}
    props['Environment'] = {'type': 'as', 'value': ['PATH=/usr/bin:/bin', 'LANG=C.UTF-8']}
    props['UnsetEnvironment'] = {'type': 'as', 'value': ['LD_PRELOAD', 'LD_LIBRARY_PATH', 'PYTHONPATH',
        'PYTHONHOME', 'BASH_ENV', 'ENV', 'NODE_OPTIONS']}
    return {'schema': 2 if submission_nonce is not None else 1,
            **({'submissionNonce': submission_nonce} if submission_nonce is not None else {}),
            'unit': 'revealfleet-work-execution-' + identifier + '.service',
            'sourceSha256': source_sha, 'worker': worker, 'properties': props}


def work_manager_claim_shape(record):
    require(type(record) is dict and type(record.get('schema')) is int and record['schema'] in {1, 2, 3})
    require(set(record) == {'schema', 'executionId', 'intentSha256', 'manager',
        'managerSha256', 'bootId', 'claimedMonotonicUSec', 'deadlineMonotonicUSec', 'properties', 'unit'} |
        ({'managerIdentity', 'managerIdentitySha256'} if record['schema'] >= 2 else set()) |
        ({'submissionNonce', 'baseManagerSha256'} if record['schema'] == 3 else set()))
    for key in ('executionId', 'intentSha256', 'managerSha256'): work_execution_identifier(record[key])
    manager = record['manager']; require(type(manager) is dict and 'sourceSha256' in manager)
    nonce = record['submissionNonce'] if record['schema'] == 3 else None
    if record['schema'] == 3: work_execution_identifier(nonce)
    require(encoded(manager) == encoded(work_manager_contract(record['executionId'], manager['sourceSha256'], nonce))
            and record['unit'] == manager['unit']
            and record['managerSha256'] == hashlib.sha256(encoded(manager)).hexdigest())
    if record['schema'] == 3:
        base = work_manager_contract(record['executionId'], manager['sourceSha256'])
        require(record['baseManagerSha256'] == hashlib.sha256(encoded(base)).hexdigest())
    require(type(record['bootId']) is str and re.fullmatch('[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', record['bootId']))
    for key in ('claimedMonotonicUSec', 'deadlineMonotonicUSec'):
        require(type(record[key]) is int and 0 < record[key] < 2**63)
    runtime = record['deadlineMonotonicUSec'] - record['claimedMonotonicUSec'] - WORK_MANAGER_START_USEC - WORK_MANAGER_STOP_USEC
    require(0 < runtime <= 3600_000_000)
    expected = {**manager['properties'], 'RuntimeMaxUSec': {'type': 't', 'value': runtime}}
    require(type(record['properties']) is dict and encoded(record['properties']) == encoded(expected),
            'manager properties differ from closed execution contract')
    if record['schema'] >= 2:
        identity = work_manager_identity_shape(record['managerIdentity'])
        require(identity['bootId'] == record['bootId'] and
                hashlib.sha256(encoded(identity)).hexdigest() == record['managerIdentitySha256'])
    return record


def work_manager_start_arguments(record):
    """Render reviewed protocol DATA. Never submit until full worker protection exists."""
    work_manager_claim_shape(record)
    require(record['schema'] == 3, 'historical manager plan cannot acquire transport authority')
    arguments = ['/usr/bin/busctl', '--system', '--json=short', '--no-pager', '--auto-start=no',
        '--allow-interactive-authorization=no', '--timeout=5s', 'call', record['managerIdentity']['owner'],
        '/org/freedesktop/systemd1', 'org.freedesktop.systemd1.Manager', 'StartTransientUnit',
        'ssa(sv)a(sa(sv))', record['unit'], 'fail', str(len(record['properties']))]
    return [*arguments, *work_manager_property_arguments(record['properties']), '0']


def work_manager_property_arguments(properties):
    """Shared typed serializer; callers must bind the closed owning contract."""
    arguments = []
    for name, variant in sorted(properties.items()):
        kind, value = variant['type'], variant['value']; arguments.extend((name, kind))
        if kind == 's': arguments.append(value)
        elif kind == 'b': arguments.append('true' if value else 'false')
        elif kind in {'t', 'u'}: arguments.append(str(value))
        elif kind == 'as': arguments.extend((str(len(value)), *value))
        elif kind == 'a(sasb)':
            arguments.append(str(len(value)))
            for path, argv, ignored in value:
                arguments.extend((path, str(len(argv)), *argv, 'true' if ignored else 'false'))
        else: raise Denied('unsupported closed manager property')
    return arguments


def native_review_job_timeout_guard(capability, unit, *, effective=None):
    """Read-only configuration admission, never a stored-owner reconstruction.

    The host owner stages this unique runtime drop-in and refreshes the manager
    cache before the original capability is issued. systemd255's broken D-Bus
    setter is omitted only while this exact queued+running timeout is in custody.
    """
    require(type(capability) is NativeReviewCapability)
    request = capability._current()
    require(request['schema'] == 2 and request['kind'] == 'native-review-backend-check'
            and WORK_MANAGER_START_USEC == 5_000_000)
    work_execution_identifier(request['allocationId'])
    require(unit == 'revealfleet-native-review-' + request['allocationId'] + '.service')
    directory = immutable(Path('/run/systemd/system') / (unit + '.d'))
    expected = b'[Unit]\nJobTimeoutSec=5s\nJobRunningTimeoutSec=5s\n'
    leaf = '50-revealfleet-job-timeout.conf'
    parent = review_open_directory(directory, 0)
    fd = None
    try:
        info = os.fstat(parent)
        require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o755
                and info.st_uid == info.st_gid == 0 and os.listdir(parent) == [leaf])
        fd = os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        info = os.fstat(fd); capture = checkout_input_fingerprint(info)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644
                and info.st_uid == info.st_gid == 0 and info.st_nlink == 1 and info.st_size == len(expected))
        require(os.pread(fd, len(expected) + 1, 0) == expected
                and checkout_input_fingerprint(os.fstat(fd)) == capture
                == checkout_input_fingerprint(os.stat(leaf, dir_fd=parent, follow_symlinks=False)))
        capability._current()
        path = str(directory / leaf)
        if effective is not None:
            require(type(effective) is dict and effective.get('DropInPaths') == [path]
                    and type(effective.get('JobTimeoutUSec')) is int
                    and effective['JobTimeoutUSec'] == WORK_MANAGER_START_USEC
                    and type(effective.get('JobRunningTimeoutUSec')) is int
                    and effective['JobRunningTimeoutUSec'] == WORK_MANAGER_START_USEC,
                    'native effective startup timeout differs')
        return path
    finally:
        try:
            if fd is not None: os.close(fd)
        finally: os.close(parent)


def _work_manager_native_start_tail(capability, claim):
    _work_execution_native_manager_shape(capability, claim['intentSha256'], claim)
    properties = claim['contract']['properties']
    request = capability._current()
    if request['schema'] == 2 and request['kind'] == 'native-review-backend-check':
        native_review_job_timeout_guard(capability, claim['contract']['unit'])
        require(properties['JobTimeoutUSec'] == {'type': 't', 'value': WORK_MANAGER_START_USEC})
        properties = {name: value for name, value in properties.items() if name != 'JobTimeoutUSec'}
    return [claim['managerIdentity']['owner'], '/org/freedesktop/systemd1',
        'org.freedesktop.systemd1.Manager', 'StartTransientUnit', 'ssa(sv)a(sa(sv))',
        claim['contract']['unit'], 'fail', str(len(properties)),
        *work_manager_property_arguments(properties), '0']


def _work_execution_native_start_window(capability, claim):
    capability._before_mutation()
    now = int(time.monotonic() * 1_000_000)
    claimed = claim['contract']['claimedMonotonicUSec']
    require(claimed <= now < claimed + WORK_MANAGER_START_USEC,
            'native original startup window exhausted')


def work_manager_readback_shape(record, observed):
    """Historical contract data validation, without a current-liveness claim."""
    work_manager_claim_shape(record)
    require(type(observed) is dict and set(observed) == {'managerVersion', 'id', 'transient', 'invocationId',
        'mainPid', 'controlGroup', 'activeState', 'subState', 'execMainStartMonotonicUSec',
        'activeEnterMonotonicUSec', 'properties'})
    version = observed['managerVersion']
    require(type(version) is str and len(version) <= 256)
    parsed = re.fullmatch(r'([0-9]{3})(?:[. +~\-][^\x00-\x1f\x7f]*)?', version)
    require(parsed is not None and int(parsed[1]) >= 252, 'supported manager features required')
    require(observed['id'] == record['unit'] and observed['transient'] is True
            and observed['controlGroup'] == '/system.slice/' + record['unit']
            and observed['activeState'] == 'active' and observed['subState'] == 'running'
            and type(observed['mainPid']) is int and 0 < observed['mainPid'] < 2**31
            and type(observed['invocationId']) is str and re.fullmatch('[a-f0-9]{32}', observed['invocationId'])
            and observed['invocationId'] != '0' * 32)
    require(type(observed['properties']) is dict and encoded(observed['properties']) == encoded(record['properties']))
    for key in ('execMainStartMonotonicUSec', 'activeEnterMonotonicUSec'):
        anchor = observed[key]
        require(type(anchor) is int and record['claimedMonotonicUSec'] <= anchor
                <= record['claimedMonotonicUSec'] + WORK_MANAGER_START_USEC
                and anchor + record['properties']['RuntimeMaxUSec']['value'] + WORK_MANAGER_STOP_USEC
                <= record['deadlineMonotonicUSec'], 'manager activation exceeds sealed deadline')
    require(observed['execMainStartMonotonicUSec'] <= observed['activeEnterMonotonicUSec'])
    return observed


def work_manager_readback(record, observed):
    """Validate current observation data; never grant execution authority."""
    work_manager_readback_shape(record, observed)
    now = int(time.monotonic() * 1_000_000)
    require(observed['execMainStartMonotonicUSec'] <= observed['activeEnterMonotonicUSec'] <= now,
            'manager activation timestamps are future or out of order')
    require(record['bootId'] == work_execution_boot() and now < record['deadlineMonotonicUSec'],
            'manager observation expired or from another boot')
    return {'manager': 'contract-observed', 'launchAuthority': False, 'active': False, 'reaped': False}


def work_manager_unit_path(unit, *, profile='registered'):
    require(type(profile) is str and profile in {'registered', 'native-review'} and type(unit) is str)
    if profile == 'registered':
        require(re.fullmatch(r'revealfleet-work-execution-[a-f0-9]{64}\.service', unit))
    else:
        require(re.fullmatch(r'(?:revealfleet-native-review-[a-f0-9]{64}\.service|libvirtd\.service|'
            r'machine-qemu\\x2d[1-9][0-9]{0,9}\\x2drevealfleet\\x2dnative\\x2d[a-f0-9]{24}\.scope)', unit))
    return '/org/freedesktop/systemd1/unit/' + ''.join(c if c.isascii() and c.isalnum() else '_%02x' % ord(c) for c in unit)


def work_manager_unit_interface(name, *, profile='registered', unit_kind=None):
    unit = {'Description', 'JobTimeoutUSec', 'JobRunningTimeoutUSec', 'DropInPaths', 'Id', 'Transient', 'InvocationID', 'ActiveState',
            'SubState', 'ActiveEnterTimestampMonotonic'}
    service = set(work_manager_contract('0'*64, '0'*64)['properties']) - unit
    service |= {'RuntimeMaxUSec', 'MainPID', 'ControlGroup', 'ExecMainStartTimestampMonotonic'}
    if profile == 'native-review' and unit_kind == 'keeper':
        service |= {'CPUWeight', 'MemoryMax', 'TasksMax'}
    require(type(name) is str and name in unit | service)
    require(type(profile) is str and profile in {'registered', 'native-review'})
    if profile == 'registered':
        require(unit_kind is None)
        interface = 'Unit' if name in unit else 'Service'
    else:
        require(unit_kind in {'keeper', 'daemon', 'scope'})
        interface = 'Unit' if name in unit else 'Scope' if unit_kind == 'scope' else 'Service'
    return 'org.freedesktop.systemd1.' + interface


def work_manager_unit_observation(claim, observation):
    """Closed historical data shape; process/cgroup custody is checked separately."""
    require(type(observation) is dict and set(observation) == {'objectPath', 'snapshot', 'commands'})
    require(observation['objectPath'] == work_manager_unit_path(claim['unit']))
    snapshot = work_manager_readback_shape(claim, observation['snapshot'])
    commands = observation['commands']
    require(type(commands) is dict and set(commands) == {'ExecStart', 'ExecStopPost'})
    fields = {'command', 'startRealtimeUSec', 'startMonotonicUSec', 'exitRealtimeUSec',
              'exitMonotonicUSec', 'pid', 'exitCode', 'exitStatus'}
    for name, command in commands.items():
        require(type(command) is dict and set(command) == fields)
        require(command['command'] == claim['properties'][name]['value'][0])
        row = [*command['command'], *(command[k] for k in ('startRealtimeUSec', 'startMonotonicUSec',
                'exitRealtimeUSec', 'exitMonotonicUSec', 'pid', 'exitCode', 'exitStatus'))]
        work_manager_value([row], 'a(sasbttttuii)')
        if name == 'ExecStart':
            require(command['pid'] == snapshot['mainPid'] and command['startRealtimeUSec'] > 0
                    and command['startMonotonicUSec'] == snapshot['execMainStartMonotonicUSec'])
            require(all(command[k] == 0 for k in ('exitRealtimeUSec', 'exitMonotonicUSec', 'exitCode', 'exitStatus')))
        else:
            require(all(command[k] == 0 for k in fields - {'command'}), 'finalizer has already run')
    require(len(encoded(observation)) <= WORK_EXECUTION_BYTES)
    return observation


def work_manager_decode_readback(record, payload):
    """Bound normalized snapshot bytes, not raw busctl output or live authority."""
    return work_manager_readback(record, work_manager_json(payload))


def work_manager_native_arguments(native_command):
    require(type(native_command) is tuple and len(native_command) == 2)
    capability, contract = native_command
    native_review_unit_definition(capability, 'keeper', contract=contract)
    return contract['worker']


def work_manager_json(payload, *, native_command=None):
    """The shared bounded JSON reader for normalized and typed manager data."""
    require(type(payload) is bytes and 0 < len(payload) <= WORK_EXECUTION_BYTES)
    def integer_only(value): raise Denied('manager JSON requires finite integer values')
    try:
        observed = json.loads(payload, object_pairs_hook=unique_object,
                              parse_float=integer_only, parse_constant=integer_only)
    except (ValueError, RecursionError):
        raise Denied('malformed manager snapshot') from None
    expected = None if native_command is None else work_manager_native_arguments(native_command)[3]
    pending = [(observed, 0)]; count = 0; long_strings = 0
    while pending:
        value, depth = pending.pop(); count += 1
        require(depth <= 16 and count <= 2048, 'manager snapshot structure exceeds budget')
        if type(value) is dict: pending.extend((v, depth + 1) for v in value.values())
        elif type(value) is list: pending.extend((v, depth + 1) for v in value)
        elif type(value) is str:
            if len(value) > 8192:
                long_strings += 1
                require(expected is not None and value == expected and long_strings == 1,
                        'manager string exceeds generic or exact native argument budget')
        else: require(type(value) in {int, bool, type(None)})
    return observed


def work_manager_value(value, signature, *, native_command=None):
    native_argv = None
    if native_command is not None:
        require(signature == 'a(sasbttttuii)')
        native_argv = work_manager_native_arguments(native_command)
    if signature in {'s', 'o'}:
        require(type(value) is str and len(value) <= 8192 and '\x00' not in value)
        if signature == 'o': require(re.fullmatch(r'/(?:[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*)?', value))
    elif signature == 'b': require(type(value) is bool)
    elif signature in {'u', 't', 'i'}:
        lower, upper = {'u': (0, 2**32), 't': (0, 2**64), 'i': (-2**31, 2**31)}[signature]
        require(type(value) is int and lower <= value < upper)
    elif signature == 'as':
        require(type(value) is list and len(value) <= 128)
        for item in value: work_manager_value(item, 's')
    elif signature == 'ay':
        require(type(value) is list and len(value) == 16
                and all(type(v) is int and 0 <= v <= 255 for v in value) and any(value))
    elif signature == 'a(sasbttttuii)':
        require(type(value) is list and len(value) == 1)
        row = value[0]; require(type(row) is list and len(row) == 10)
        for index, (item, kind) in enumerate(zip(row, ('s','as','b','t','t','t','t','u','i','i'))):
            if native_argv is not None and index == 1:
                require(type(item) is list and item == native_argv, 'native keeper argv differs')
                for argument_index, argument in enumerate(item):
                    if argument_index == 3:
                        require(type(argument) is str and '\x00' not in argument and len(argument.encode()) <= 32768)
                    else: work_manager_value(argument, 's')
            else: work_manager_value(item, kind)
    else: raise Denied('unsupported fixed manager signature')
    return value


def work_manager_reply(payload, signature):
    require(signature in {'s', 'u', 'o'})
    reply = work_manager_json(payload)
    require(type(reply) is dict and set(reply) == {'type', 'data'} and reply['type'] == signature
            and type(reply['data']) is list and len(reply['data']) == 1)
    return work_manager_value(reply['data'][0], signature)


def work_manager_fdstore_reply(payload):
    """Exact systemd255.4 dump, whose path strings are diagnostic DATA only."""
    value = work_manager_json(payload)
    require(type(value) is dict and set(value) == {'type', 'data'} and value['type'] == 'a(suuutuusu)'
            and type(value['data']) is list and len(value['data']) == 1)
    rows = value['data'][0]
    require(type(rows) is list and len(rows) <= 32)
    seen = set()
    for row in rows:
        require(type(row) is list and len(row) == 9)
        for item, kind in zip(row, ('s', 'u', 'u', 'u', 't', 'u', 'u', 's', 'u')):
            work_manager_value(item, kind)
        require(re.fullmatch('[A-Za-z0-9_.-]{1,128}', row[0]) and row[0] not in seen
                and len(row[7]) <= 4096)
        seen.add(row[0])
    return sorted(rows, key=lambda row: row[0])


def work_manager_fdstore_profile(version):
    require(platform.machine() == 'x86_64' and sys.maxsize > 2**32
            and type(version) is str and re.fullmatch(r'255\.4(?:[ +~\-][^\x00-\x1f\x7f]*)?', version),
            'unsupported manager descriptor dump ABI')


@contextlib.contextmanager
def work_manager_fdstore_originals(originals):
    """Sole temporary ownership of atomic copies; all caller FDs are borrowed."""
    require(type(originals) is dict and len(originals) <= 32
            and all(type(n) is str and re.fullmatch('[A-Za-z0-9_.-]{1,128}', n) for n in originals)
            and all(type(fd) is int and fd >= 3 for fd in originals.values())
            and len(set(originals.values())) == len(originals))
    names = sorted(originals); slots = ['fd' + str(i) for i in range(len(names))]
    owner = SimpleNamespace(**{slot: None for slot in slots})
    try:
        for name, slot in zip(names, slots): setattr(owner, slot, fcntl.fcntl(originals[name], fcntl.F_DUPFD_CLOEXEC, 3))
        yield {name: getattr(owner, slot) for name, slot in zip(names, slots)}
    except BaseException as error:
        try: work_close_descriptors(owner, slots)
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise
    work_close_descriptors(owner, slots)


def work_manager_fdstore_metadata(name, fd):
    require(platform.machine() == 'x86_64' and sys.maxsize > 2**32, 'unsupported original descriptor flag ABI')
    require(type(name) is str and re.fullmatch('[A-Za-z0-9_.-]{1,128}', name)
            and type(fd) is int and fd >= 3)
    info = os.fstat(fd); filesystem = (ctypes.c_long * 32)()
    require(ctypes.CDLL(None, use_errno=True).fstatfs(fd, ctypes.byref(filesystem)) == 0)
    magic = filesystem[0]
    kind = stat.S_IFMT(info.st_mode)
    require((kind in {stat.S_IFREG, stat.S_IFDIR} and magic != 0x09041934)
            or (kind == 0 and magic == 0x50494446 and sys.maxsize > 2**32),
            'unsupported original descriptor type')
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    # systemd's RAW_O_LARGEFILE is an ABI bit, not Python O_LARGEFILE=0.
    return {'name': name, 'mode': info.st_mode, 'deviceMajor': os.major(info.st_dev),
            'deviceMinor': os.minor(info.st_dev), 'inode': info.st_ino,
            'rdevMajor': os.major(info.st_rdev), 'rdevMinor': os.minor(info.st_rdev),
            'flags': flags & ~0x8000, 'filesystemMagic': magic, 'uid': info.st_uid, 'gid': info.st_gid}


def work_manager_fdstore_header(claim, invocation):
    work_manager_claim_shape(claim); require(claim['schema'] == 3)
    work_execution_invocation_shape(invocation, claim)
    work_manager_fdstore_profile(claim['managerIdentity']['managerVersion'])
    return {'schema': 1, 'kind': 'revealfleet-manager-fdstore-originals',
            'executionId': claim['executionId'], 'intentSha256': claim['intentSha256'],
            'invocationId': invocation['observation']['snapshot']['invocationId'],
            'managerIdentitySha256': claim['managerIdentitySha256']}


def work_manager_fdstore_binding(claim, invocation, originals):
    """Capture original DATA; its digest must be authenticated outside this API."""
    header = work_manager_fdstore_header(claim, invocation)
    with work_manager_fdstore_originals(originals) as held:
        entries = [work_manager_fdstore_metadata(n, fd) for n, fd in held.items()]
        require(entries == [work_manager_fdstore_metadata(n, fd) for n, fd in held.items()])
        data = encoded({**header, 'entries': entries}); require(len(data) <= 16384)
        return data


def work_manager_fdstore_expected(data, anchor, claim, invocation):
    require(type(data) is bytes and 0 < len(data) <= 16384 and type(anchor) is str
            and re.fullmatch('[a-f0-9]{64}', anchor) and hashlib.sha256(data).hexdigest() == anchor)
    value = work_manager_json(data); header = work_manager_fdstore_header(claim, invocation)
    require(type(value) is dict and set(value) == set(header) | {'entries'} and encoded(value) == data
            and all(encoded(value[k]) == encoded(v) for k, v in header.items()))
    entries = value['entries']; require(type(entries) is list and len(entries) <= 32)
    names = []
    for entry in entries:
        require(type(entry) is dict and set(entry) == {'name', 'mode', 'deviceMajor', 'deviceMinor', 'inode',
            'rdevMajor', 'rdevMinor', 'flags', 'filesystemMagic', 'uid', 'gid'})
        name = entry['name']; require(type(name) is str and re.fullmatch('[A-Za-z0-9_.-]{1,128}', name))
        names.append(name)
        for key, item in entry.items():
            if key == 'name': continue
            require(type(item) is int and 0 <= item < (2**64 if key in {'inode', 'filesystemMagic'} else 2**32))
        require(entry['inode'] > 0 and entry['mode'] <= 0xffff and not entry['flags'] & 0x8000)
    require(names == sorted(set(names)))
    return entries


def work_manager_property(payload, name, *, native_command=None):
    # Read signatures are not the write signatures. In particular ExecStart
    # includes status fields, and a variant's data is its value, not [value].
    kinds = {k: v['type'] for k, v in work_manager_contract('0'*64, '0'*64)['properties'].items()}
    kinds.update(CPUWeight='t', MemoryMax='t', TasksMax='t', Version='s', RuntimeMaxUSec='t', JobRunningTimeoutUSec='t', DropInPaths='as', Id='s', Transient='b', InvocationID='ay', MainPID='u', ControlGroup='s',
                 ActiveState='s', SubState='s', ExecMainStartTimestampMonotonic='t',
                 ActiveEnterTimestampMonotonic='t', ExecStart='a(sasbttttuii)', ExecStopPost='a(sasbttttuii)')
    require(type(name) is str and name in kinds)
    require(native_command is None or name == 'ExecStart')
    reply = work_manager_json(payload, native_command=native_command)
    require(type(reply) is dict and set(reply) == {'type', 'data'} and reply['type'] == 'v'
            and type(reply['data']) is list and len(reply['data']) == 1)
    variant = reply['data'][0]
    require(type(variant) is dict and set(variant) == {'type', 'data'} and variant['type'] == kinds[name])
    return work_manager_value(variant['data'], kinds[name], native_command=native_command)


def work_manager_command(rows, *, native_command=None):
    work_manager_value(rows, 'a(sasbttttuii)', native_command=native_command)
    row = rows[0]
    return {'command': row[:3], 'startRealtimeUSec': row[3], 'startMonotonicUSec': row[4],
            'exitRealtimeUSec': row[5], 'exitMonotonicUSec': row[6], 'pid': row[7],
            'exitCode': row[8], 'exitStatus': row[9]}


def work_manager_identity_shape(value):
    require(type(value) is dict and set(value) == {'schema','busId','owner','managerVersion','pid','birth',
        'bootId','endpoint','namespaces','busctlSha256'})
    require(type(value['schema']) is int and value['schema'] == 1 and type(value['pid']) is int and value['pid'] == 1)
    require(type(value['busId']) is str and re.fullmatch('[a-f0-9]{32}', value['busId'])
            and type(value['owner']) is str and re.fullmatch(r':[0-9]{1,20}\.[0-9]{1,20}', value['owner']))
    work_execution_identifier(value['busctlSha256'])
    require(type(value['bootId']) is str and re.fullmatch('[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', value['bootId'])
            and type(value['birth']) is str and re.fullmatch(re.escape(value['bootId']) + ':[0-9]{1,24}', value['birth']))
    version = value['managerVersion']
    require(type(version) is str and len(version) <= 256)
    match = re.fullmatch(r'([0-9]{3})(?:[. +~\-][^\x00-\x1f\x7f]*)?', version)
    require(match is not None and int(match[1]) >= 252)
    for name, keys in [('endpoint', {'device','inode','ctimeNs','parentDevice','parentInode'}),
                       ('namespaces', {'pidDevice','pidInode','mountDevice','mountInode','initMountDevice','initMountInode'})]:
        data = value[name]; require(type(data) is dict and set(data) == keys
            and all(type(v) is int and v >= 0 for v in data.values()))
    return value


def work_manager_registered_identity_matches(actual, expected):
    """Same kernel manager across registered observers' private mount views.

    ProtectControlGroups creates an observer mount namespace. It is pinned
    exactly within each connection by identity(); its own inode is not the
    identity of PID1/system manager. All manager, endpoint, PID/initial mount
    namespace, boot, tool and owner facts remain exact across observers.
    """
    work_manager_identity_shape(actual); work_manager_identity_shape(expected)
    def manager_facts(value):
        return {**value, 'namespaces': {key: item for key, item in value['namespaces'].items()
            if key not in {'mountDevice', 'mountInode'}}}
    return manager_facts(actual) == manager_facts(expected)


def work_manager_registered_job_timeout_guard(*, effective=None):
    """Fixed existing prefix drop-in, staged/reloaded separately by the owner.

    No write or manager reload is permitted here. The broken systemd255 D-Bus
    setter is omitted only while exact root custody is held. Worker/root-query
    readback must additionally prove the effective queued and running bounds.
    """
    require(WORK_MANAGER_START_USEC == 5_000_000)
    directory = immutable(Path('/etc/systemd/system/revealfleet-work-execution-.service.d'))
    leaf = '50-revealfleet-job-timeout.conf'
    expected = b'[Unit]\nJobTimeoutSec=5s\nJobRunningTimeoutSec=5s\n'
    parent = review_open_directory(directory, 0)
    try:
        original = checkout_input_fingerprint(os.fstat(parent))
        require(stat.S_ISDIR(os.fstat(parent).st_mode) and os.fstat(parent).st_uid == os.fstat(parent).st_gid == 0
                and stat.S_IMODE(os.fstat(parent).st_mode) == 0o755)
        with os.scandir(parent) as entries:
            names = []
            for entry in entries:
                names.append(entry.name); require(len(names) <= 1)
        require(names == [leaf], 'registered timeout prefix drop-in inventory differs')
        before = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        require(work_execution_read(directory / leaf, 1024, 0o644, parent=parent, expected=before) == expected,
                'registered startup timeout drop-in bytes differ')
        require(checkout_input_fingerprint(os.fstat(parent)) == original
                == checkout_input_fingerprint(immutable(directory).lstat())
                and checkout_input_fingerprint(os.stat(leaf, dir_fd=parent, follow_symlinks=False))
                    == checkout_input_fingerprint(before), 'registered timeout custody changed')
        path = str(directory / leaf)
        if effective is not None:
            require(type(effective) is dict and effective.get('DropInPaths') == [path]
                    and type(effective.get('JobTimeoutUSec')) is int
                    and effective['JobTimeoutUSec'] == WORK_MANAGER_START_USEC
                    and type(effective.get('JobRunningTimeoutUSec')) is int
                    and effective['JobRunningTimeoutUSec'] == WORK_MANAGER_START_USEC,
                    'registered effective startup timeout differs')
        return path
    finally: os.close(parent)



def work_manager_owned_capture(command, *, executable, pass_fds, environment, remaining, credentials=None):
    """Shared bounded original-child IO owner; callers enforce closed grammar."""
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and len(os.listdir('/proc/self/task')) == 1, 'owned child reaping contract unavailable')
    identity = {} if credentials is None else {'user': credentials[0], 'group': credentials[1], 'extra_groups': ()}
    child = subprocess.Popen(command, executable=executable, pass_fds=pass_fds,
        cwd='/', env=environment, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, **identity)
    pidfd = None
    try:
        pidfd = os.pidfd_open(child.pid, 0)
        output = [bytearray(), bytearray()]
        with selectors.DefaultSelector() as selector:
            for index, pipe in enumerate((child.stdout, child.stderr)):
                os.set_blocking(pipe.fileno(), False); selector.register(pipe, selectors.EVENT_READ, index)
            while selector.get_map():
                for key, _ in selector.select(remaining('poll')):
                    try: data = os.read(key.fd, 4096)
                    except BlockingIOError: continue
                    if not data: selector.unregister(key.fileobj); continue
                    output[key.data].extend(data)
                    require(len(output[0]) <= WORK_EXECUTION_BYTES and len(output[1]) <= 4096
                            and sum(map(len, output)) <= WORK_EXECUTION_BYTES + 4096,
                            'manager response exceeds budget')
        status = child.wait(timeout=remaining('wait'))
        remaining('complete')
        return status, bytes(output[0]), bytes(output[1])
    finally:
        # A pidfd remains tied to this owned unreaped child even if its PID
        # is later recycled. No caller-PID, UID or process-group cleanup.
        try:
            if pidfd is not None:
                try: signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError: pass
            else:
                # SIGCHLD default and this single-thread owner keep its
                # child unreaped: this cannot target a recycled PID.
                child.kill()
        finally:
            try:
                try: child.stdout.close()
                finally: child.stderr.close()
            finally:
                try: child.wait(timeout=1)
                finally:
                    if pidfd is not None: os.close(pidfd)


class WorkManagerConnection:
    """Authenticated fixed observations and original native one-use submission.

    Four seconds covers custody, authentication, every subprocess and final
    identity rechecks. Failure cleanup may take one additional bounded second.
    No environment, address, executable or method override is available.
    """
    def __init__(self, policy):
        self._initialise(policy, None)

    @classmethod
    def for_native_review(cls, capability, expected_identity=None, *, deadline=None):
        require(type(capability) is NativeReviewCapability)
        deadline = capability._operation_deadline(deadline)
        capability._current()
        if expected_identity is not None: work_manager_identity_shape(expected_identity)
        result = cls.__new__(cls)
        result._initialise(None, capability, deadline=deadline)
        try:
            require(re.fullmatch(r'255\.4(?:[ +~\-][^\x00-\x1f\x7f]*)?', result.version),
                    'native manager requires the reviewed systemd255.4 profile')
            if expected_identity is not None:
                require(result.identity() == expected_identity, 'original native manager differs')
        except BaseException as error:
            try: result.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        return result

    def _initialise(self, policy, native_capability, *, deadline=None):
        self.deadline = (time.monotonic() + 4 if native_capability is None
                         else native_capability._operation_deadline(deadline))
        self.closed = False
        self.resources = contextlib.ExitStack(); self.dirfd = self.tool = None
        self._native_capability = native_capability
        try:
            self._remaining()
            require(os.getuid() == os.geteuid() == 0)
            require(callable(getattr(signal, 'pidfd_send_signal', None)))
            if native_capability is None:
                require(type(policy) is dict and type(policy.get('schema')) is int and policy['schema'] == 4,
                        'explicit reviewed manager tool binding required')
                self.binding = tool_bindings(policy.get('tools'), 4)['busctl']['sha256']
                self.tool = open_reviewed_tool(policy, 'busctl')
            else:
                require(policy is None and type(native_capability) is NativeReviewCapability)
                native_capability._current()
                binding = native_capability._tool_bindings['busctl']
                self.binding = binding['sha256']
                self.tool = open_reviewed_native_tool(binding, profile='native-review', name='busctl',
                    component_sha=native_capability.request()['componentSha256'])
            self.resources.callback(os.close, self.tool)
            self._remaining(); self._open_endpoint()
            self._remaining(); self.namespaces = self._namespaces()
            self._remaining(); self.init = self.resources.enter_context(WorkProcessHandle(1))
            self._remaining(); self.birth = self.init.observe(); require(self.birth[0] == 0)
            self.bus_id = self._dbus('GetId')
            self.owner = self._dbus('GetNameOwner')
            require(re.fullmatch('[a-f0-9]{32}', self.bus_id)
                    and re.fullmatch(r':[0-9]{1,20}\.[0-9]{1,20}', self.owner))
            self._owner_credentials()
            self.version = self._version()
            self.identity()  # Close initial authentication with fresh facts.
        except BaseException as error:
            try: self.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    def _remaining(self):
        require(not self.closed, 'manager connection closed')
        remaining = getattr(self, '_native_operation_deadline', self.deadline) - time.monotonic()
        if not remaining > 0:
            frame = sys._getframe(1)
            try: context = {'caller': frame.f_code.co_name, 'line': frame.f_lineno}
            finally: del frame
            require(False, 'manager observation budget exhausted: ' + json.dumps(context, sort_keys=True, separators=(',', ':')))
        return remaining

    def _open_endpoint(self):
        parent = immutable('/run/dbus')
        self.dirfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.resources.callback(os.close, self.dirfd)
        self.endpoint = self._endpoint()

    def _endpoint(self):
        current = immutable('/run/dbus').stat(); held = os.fstat(self.dirfd)
        require((current.st_dev, current.st_ino) == (held.st_dev, held.st_ino))
        info = os.stat('system_bus_socket', dir_fd=self.dirfd, follow_symlinks=False)
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1)
        return {'device': info.st_dev, 'inode': info.st_ino, 'ctimeNs': info.st_ctime_ns,
                'parentDevice': held.st_dev, 'parentInode': held.st_ino}

    def _namespaces(self):
        require(Path('/proc/self/uid_map').read_text().split() == ['0','0','4294967295'],
                'manager observation requires initial UID mapping')
        require(Path('/proc/self/gid_map').read_text().split() == ['0','0','4294967295'])
        own_pid = os.stat('/proc/self/ns/pid'); init_pid = os.stat('/proc/1/ns/pid')
        require((own_pid.st_dev, own_pid.st_ino) == (init_pid.st_dev, init_pid.st_ino))
        mount = os.stat('/proc/self/ns/mnt'); init_mount = os.stat('/proc/1/ns/mnt')
        return {'pidDevice': own_pid.st_dev, 'pidInode': own_pid.st_ino,
                'mountDevice': mount.st_dev, 'mountInode': mount.st_ino,
                'initMountDevice': init_mount.st_dev, 'initMountInode': init_mount.st_ino}

    def _run(self, tail):
        def remaining(boundary):
            try: return self._remaining()
            except Denied as error:
                if not str(error).startswith('revealfleet_agent_runtime_denied: manager observation budget exhausted: '): raise
                context = {'boundary': boundary,
                    'scope': 'retained-operation' if hasattr(self, '_native_operation_deadline') else 'initial'}
                if type(tail) is list and len(tail) >= 4:
                    if type(tail[3]) is str and tail[3] in {'GetId','GetNameOwner','GetConnectionUnixUser',
                            'GetConnectionUnixProcessID','Get','GetUnit','StartTransientUnit','DumpUnitFileDescriptorStore'}:
                        context['method'] = tail[3]
                    if type(tail[2]) is str and tail[2] in {'org.freedesktop.DBus',
                            'org.freedesktop.DBus.Properties','org.freedesktop.systemd1.Manager'}:
                        context['interface'] = tail[2]
                    if type(tail[3]) is str and tail[3] == 'Get' and type(tail[-1]) is str and tail[-1] in WORK_MANAGER_UNIT_OBSERVATIONS | {'Version','ExecStart','Delegate','CPUWeight','TasksMax','MemoryMax','DropInPaths','JobTimeoutUSec','JobRunningTimeoutUSec','Description','Type','ExitType','Restart','KillMode','User','Group','WorkingDirectory','StandardInput','StandardOutput','StandardError','RemainAfterExit','SendSIGKILL','NoNewPrivileges','ProtectControlGroups','TimeoutStartUSec','TimeoutStopUSec','RuntimeRandomizedExtraUSec','RuntimeMaxUSec','UMask','Environment','UnsetEnvironment'}:
                        context['property'] = tail[-1]
                query = getattr(self, '_native_query', None)
                if type(query) is tuple and len(query) == 3 and type(query[0]) is str and query[0] in {'daemon','keeper','scope'}:
                    context['queryKind'] = query[0]
                frame = sys._getframe(2)
                try:
                    callers = []
                    for _ in range(4):
                        if frame is None: break
                        callers.append({'caller': frame.f_code.co_name, 'line': frame.f_lineno})
                        frame = frame.f_back
                    context['callers'] = callers
                finally: del frame
                raise Denied(str(error) + ' manager query context: ' + json.dumps(context, sort_keys=True, separators=(',', ':'))) from error
        remaining('entry')
        dbus = ['org.freedesktop.DBus','/org/freedesktop/DBus','org.freedesktop.DBus']
        allowed = [dbus + ['GetId'], dbus + ['GetNameOwner','s','org.freedesktop.systemd1']]
        owner = getattr(self, 'owner', None)
        if type(owner) is str and re.fullmatch(r':[0-9]{1,20}\.[0-9]{1,20}', owner):
            allowed.extend(dbus + [name,'s',owner] for name in ('GetConnectionUnixUser','GetConnectionUnixProcessID'))
            allowed.append([owner,'/org/freedesktop/systemd1','org.freedesktop.DBus.Properties',
                'Get','ss','org.freedesktop.systemd1.Manager','Version'])
            submission = getattr(self, '_native_submission', None)
            if submission is not None:
                require(type(submission) is NativeReviewSubmission and submission._capability is self._native_capability
                        and submission._submitting and submission._attempted)
                allowed.append(_work_manager_native_start_tail(self._native_capability, submission.evidence()))
            registered = getattr(self, '_registered_submission', None)
            if registered is not None:
                require(type(registered) is RegisteredWorkSubmission and self._native_capability is None
                        and registered._submitting and registered._attempted
                        and registered._claim['managerIdentity']['owner'] == owner)
                allowed.append(_work_manager_registered_start_tail(registered.evidence()))
            query = getattr(self, '_native_query', None)
            if query is not None:
                capability = self._native_capability
                require(type(capability) is NativeReviewCapability and type(query) is tuple and len(query) == 3)
                unit, names = native_review_unit_definition(capability, *query)
                path = work_manager_unit_path(unit, profile='native-review')
                allowed.append([owner, '/org/freedesktop/systemd1', 'org.freedesktop.systemd1.Manager', 'GetUnit', 's', unit])
                for name in names:
                    allowed.append([owner, path, 'org.freedesktop.DBus.Properties', 'Get', 'ss',
                        work_manager_unit_interface(name, profile='native-review', unit_kind=query[0]), name])
            dump_claim = getattr(self, '_fdstore_claim', None)
            if dump_claim is not None:
                work_manager_claim_shape(dump_claim); require(dump_claim['schema'] == 3)
                allowed.append([owner, '/org/freedesktop/systemd1', 'org.freedesktop.systemd1.Manager',
                                'DumpUnitFileDescriptorStore', 's', dump_claim['unit']])
            claim = getattr(self, '_unit_claim', None)
            if claim is not None:
                work_manager_claim_shape(claim); require(claim['schema'] == 3)
                allowed.append([owner, '/org/freedesktop/systemd1', 'org.freedesktop.systemd1.Manager',
                                'GetUnit', 's', claim['unit']])
                if getattr(self, '_unit_path', None) == work_manager_unit_path(claim['unit']):
                    for name in set(claim['properties']) | WORK_MANAGER_UNIT_OBSERVATIONS:
                        allowed.append([owner, self._unit_path, 'org.freedesktop.DBus.Properties', 'Get', 'ss',
                                        work_manager_unit_interface(name), name])
        require(type(tail) is list and tail in allowed, 'manager operation outside fixed read-only grammar')
        require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
                'manager child ownership requires default child reaping')
        require(len(os.listdir('/proc/self/task')) == 1, 'manager child ownership requires a single-thread owner')
        command = ['/usr/bin/busctl', '--system', '--json=short', '--no-pager', '--auto-start=no',
            '--allow-interactive-authorization=no', '--timeout=' + str(max(1, int(remaining('prelaunch')*1_000_000))) + 'us',
            '--', 'call', *tail]
        submission = getattr(self, '_native_submission', None)
        if submission is not None and tail == _work_manager_native_start_tail(self._native_capability, submission.evidence()):
            _work_execution_native_start_window(self._native_capability, submission.evidence())
        registered = getattr(self, '_registered_submission', None)
        if registered is not None and tail == _work_manager_registered_start_tail(registered.evidence()):
            registered._start_current()  # Original pending owner, immediately before the sole mutator.
        # Execute the verified held ELF, not a replacement at /usr/bin/busctl.
        status, output, errors = work_manager_owned_capture(command,
            executable='/proc/self/fd/' + str(self.tool), pass_fds=(self.tool,),
            environment={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}, remaining=remaining)
        if status != 0:
            failure = {'objectPath': tail[1], 'interface': tail[2], 'method': tail[3],
                       'exitCode': status, 'stderr': errors.decode('utf-8', errors='replace')}
            if tail[3] == 'Get': failure['property'] = tail[-1]
            raise Denied('fixed manager operation failed: ' + json.dumps(failure, sort_keys=True, separators=(',', ':')))
        if hasattr(self, '_fdstore_bytes'):
            self._fdstore_bytes += len(output)
            require(self._fdstore_bytes <= WORK_EXECUTION_BYTES, 'descriptor readback response budget exceeded')
        return output

    def _dbus(self, method):
        require(method in {'GetId','GetNameOwner','GetConnectionUnixUser','GetConnectionUnixProcessID'})
        if method == 'GetId': args, signature = [], 's'
        elif method == 'GetNameOwner': args, signature = ['s','org.freedesktop.systemd1'], 's'
        else:
            require(re.fullmatch(r':[0-9]{1,20}\.[0-9]{1,20}', self.owner))
            args, signature = ['s',self.owner], 'u'
        return work_manager_reply(self._run(['org.freedesktop.DBus','/org/freedesktop/DBus',
            'org.freedesktop.DBus',method,*args]), signature)

    def _owner_credentials(self):
        require(self._dbus('GetConnectionUnixUser') == 0 and self._dbus('GetConnectionUnixProcessID') == 1,
                'system manager must be root PID1')

    def _version(self):
        return work_manager_property(self._run([self.owner,'/org/freedesktop/systemd1',
            'org.freedesktop.DBus.Properties','Get','ss','org.freedesktop.systemd1.Manager','Version']), 'Version')

    def identity(self):
        self._remaining()
        require(self._endpoint() == self.endpoint and self._namespaces() == self.namespaces
                and self.init.observe() == self.birth)
        require(self._dbus('GetId') == self.bus_id and self._dbus('GetNameOwner') == self.owner)
        self._owner_credentials()
        require(self._version() == self.version)
        require(self._endpoint() == self.endpoint and self._namespaces() == self.namespaces
                and self.init.observe() == self.birth)
        self._remaining()
        return work_manager_identity_shape({'schema':1,'busId':self.bus_id,'owner':self.owner,
            'managerVersion':self.version,'pid':1,'birth':self.birth[1], 'bootId':work_execution_boot(),
            'endpoint':dict(self.endpoint),'namespaces':dict(self.namespaces),'busctlSha256':self.binding})

    def start_native(self, submission):
        """Only the original consumed native submission object, fail-mode once."""
        require(type(submission) is NativeReviewSubmission and submission._capability is self._native_capability
                and submission._submitting and submission._attempted and not hasattr(self, '_native_submission'))
        claim = submission.evidence()
        require(self.identity() == claim['managerIdentity'])
        _work_execution_native_start_window(self._native_capability, claim)
        self._native_submission = submission
        try:
            job = work_manager_reply(self._run(_work_manager_native_start_tail(self._native_capability, claim)), 'o')
            require(type(job) is str and re.fullmatch('/org/freedesktop/systemd1/job/[1-9][0-9]{0,19}', job))
            require(self.identity() == claim['managerIdentity'])
            return job  # ACK DATA only; never original worker or guest proof.
        finally: del self._native_submission

    def start_registered(self, submission):
        """One exact Start from an original, already-consumed root owner."""
        require(type(submission) is RegisteredWorkSubmission and self._native_capability is None
                and submission._submitting and submission._attempted
                and not hasattr(self, '_registered_submission'))
        claim = submission.evidence()
        require(work_manager_registered_identity_matches(self.identity(), claim['managerIdentity']))
        submission._start_current()
        self._registered_submission = submission
        try:
            job = work_manager_reply(self._run(_work_manager_registered_start_tail(claim)), 'o')
            require(type(job) is str and re.fullmatch('/org/freedesktop/systemd1/job/[1-9][0-9]{0,19}', job))
            require(work_manager_registered_identity_matches(self.identity(), claim['managerIdentity']))
            return job  # ACK data only. Failure or lost ACK never permits another Start.
        finally: del self._registered_submission

    def native_snapshot(self, kind, domain_id=None, contract=None, *, expected=None):
        capability = getattr(self, '_native_capability', None)
        require(type(capability) is NativeReviewCapability and not hasattr(self, '_native_query'))
        unit, names = native_review_unit_definition(capability, kind, domain_id, contract)
        manager = self.identity()
        self._native_query = (kind, domain_id, None if contract is None else json.loads(encoded(contract)))
        total = 0
        def payload(tail):
            nonlocal total
            body = self._run(tail); total += len(body)
            require(total <= WORK_EXECUTION_BYTES, 'native unit response budget exceeded')
            return body
        try:
            path = work_manager_reply(payload([self.owner, '/org/freedesktop/systemd1',
                'org.freedesktop.systemd1.Manager', 'GetUnit', 's', unit]), 'o')
            require(path == work_manager_unit_path(unit, profile='native-review'), 'native unit object differs')
            values = {name: work_manager_property(payload([self.owner, path,
                'org.freedesktop.DBus.Properties', 'Get', 'ss',
                work_manager_unit_interface(name, profile='native-review', unit_kind=kind), name]), name,
                native_command=(capability, contract) if kind == 'keeper' and name == 'ExecStart' else None)
                for name in sorted(names)}
            require(values['Id'] == unit and values['Transient'] is (kind != 'daemon')
                    and values['ActiveState'] == 'active' and values['SubState'] == 'running')
            invocation = bytes(values['InvocationID']).hex()
            require(len(invocation) == 32 and invocation != '0' * 32)
            now = int(time.monotonic() * 1_000_000)
            require(0 < values['ActiveEnterTimestampMonotonic'] <= now)
            expected_cgroup = ('/machine.slice/' if kind == 'scope' else '/system.slice/') + unit
            require(values['ControlGroup'] == expected_cgroup)
            if kind == 'scope':
                require(values['Delegate'] is True, 'native libvirt scope profile differs')
            else:
                require(type(values['MainPID']) is int and 1 < values['MainPID'] < 2**31
                        and 0 < values['ExecMainStartTimestampMonotonic'] <= values['ActiveEnterTimestampMonotonic'])
                command = work_manager_command(values['ExecStart'], native_command=(capability, contract) if kind == 'keeper' else None)
                require(command['pid'] == values['MainPID'] and command['exitCode'] == command['exitStatus'] == 0
                        and command['exitRealtimeUSec'] == command['exitMonotonicUSec'] == 0,
                        'native unit command is not original running main')
                values['ExecStart'] = [command['command']]
                if kind == 'keeper':
                    for name, variant in contract['properties'].items():
                        require(values[name] == variant['value'], 'native keeper property differs')
                    request = capability._current()
                    if request['schema'] == 2 and request['kind'] == 'native-review-backend-check':
                        native_review_job_timeout_guard(capability, unit, effective=values)
                    claimed = contract['claimedMonotonicUSec']
                    require(claimed <= values['ExecMainStartTimestampMonotonic'] <= values['ActiveEnterTimestampMonotonic']
                            <= claimed + WORK_MANAGER_START_USEC)
                    require(values['ActiveEnterTimestampMonotonic'] + contract['properties']['RuntimeMaxUSec']['value']
                            + contract['properties']['TimeoutStopUSec']['value'] <= contract['deadlineMonotonicUSec'])
            require(self.identity() == manager, 'native manager incarnation changed')
            data = {'schema': 1, 'kind': kind, 'allocationId': capability.request()['allocationId'],
                    'domainId': domain_id, 'unit': unit, 'managerIdentity': manager,
                    'invocationId': invocation, 'values': values}
            if expected is not None:
                require(type(expected) is NativeManagerObservation
                        and encoded(expected.binding(capability)) == encoded(data), 'original native observation differs')
            return NativeManagerObservation._capture(capability, data)
        finally:
            del self._native_query

    def unit_snapshot(self, claim):
        """Read only one sealed unit, with no caller path/property/method grammar."""
        work_manager_claim_shape(claim); require(claim['schema'] == 3)
        require(not hasattr(self, '_unit_claim'), 'nested unit observation refused')
        require(work_manager_registered_identity_matches(self.identity(), claim['managerIdentity']))
        self._unit_claim = json.loads(encoded(claim))
        total = 0
        def payload(tail):
            nonlocal total
            self._remaining(); data = self._run(tail); total += len(data)
            require(total <= WORK_EXECUTION_BYTES, 'unit observation exceeds total byte budget')
            self._remaining(); return data
        def read(name):
            return work_manager_property(payload([self.owner, self._unit_path,
                'org.freedesktop.DBus.Properties', 'Get', 'ss', work_manager_unit_interface(name), name]), name)
        try:
            path = work_manager_reply(payload([self.owner, '/org/freedesktop/systemd1',
                'org.freedesktop.systemd1.Manager', 'GetUnit', 's', claim['unit']]), 'o')
            require(path == work_manager_unit_path(claim['unit']), 'manager returned unrelated unit object')
            self._unit_path = path
            values = {name: read(name) for name in sorted(set(claim['properties']) | WORK_MANAGER_UNIT_OBSERVATIONS)}
            work_manager_registered_job_timeout_guard(effective=values)
            commands = {name: work_manager_command(values[name]) for name in ('ExecStart', 'ExecStopPost')}
            props = {name: {'type': kind['type'], 'value':
                [commands[name]['command']] if name in commands else values[name]}
                for name, kind in claim['properties'].items()}
            snapshot = {'managerVersion': self.version, 'id': values['Id'], 'transient': values['Transient'],
                'invocationId': bytes(values['InvocationID']).hex(), 'mainPid': values['MainPID'],
                'controlGroup': values['ControlGroup'], 'activeState': values['ActiveState'], 'subState': values['SubState'],
                'execMainStartMonotonicUSec': values['ExecMainStartTimestampMonotonic'],
                'activeEnterMonotonicUSec': values['ActiveEnterTimestampMonotonic'], 'properties': props}
            observation = {'objectPath': path, 'snapshot': snapshot, 'commands': commands}
            work_manager_unit_observation(claim, observation); work_manager_readback(claim, snapshot)
            for name in sorted(set(claim['properties']) | WORK_MANAGER_UNIT_OBSERVATIONS):
                require(read(name) == values[name], 'unit changed during observation')
            require(work_manager_registered_identity_matches(self.identity(), claim['managerIdentity']))
            self._remaining(); return observation
        finally:
            del self._unit_claim
            if hasattr(self, '_unit_path'): del self._unit_path

    def fd_store_readback(self, claim, invocation, expected_binding_bytes, expected_binding_sha256, originals):
        """Compare original FD metadata DATA only, never FDSTORE/restore authority.

        Expected digest and ORIGINAL invocation must come from authenticated
        original custody. No self-hash, name or diagnostic path supplies that.
        Existing exec/no-restart contract and its gates remain unchanged.
        """
        self._remaining()
        require(not hasattr(self, '_fdstore_claim') and not hasattr(self, '_unit_claim'), 'nested descriptor readback')
        work_manager_fdstore_profile(self.version)
        expected = work_manager_fdstore_expected(expected_binding_bytes, expected_binding_sha256, claim, invocation)
        claim = json.loads(encoded(claim)); invocation = json.loads(encoded(invocation))
        require(type(originals) is dict and set(originals) == {entry['name'] for entry in expected})
        with work_manager_fdstore_originals(originals) as held:
            def local():
                return [work_manager_fdstore_metadata(name, fd) for name, fd in held.items()]
            require(local() == expected, 'original descriptor metadata differs')
            self._fdstore_claim = json.loads(encoded(claim)); self._fdstore_bytes = 0
            try:
                require(self.identity() == claim['managerIdentity'])
                require(self.unit_snapshot(claim) == invocation['observation'], 'original invocation differs')
                require(local() == expected)
                rows = work_manager_fdstore_reply(self._run([self.owner, '/org/freedesktop/systemd1',
                    'org.freedesktop.systemd1.Manager', 'DumpUnitFileDescriptorStore', 's', claim['unit']]))
                keys = ('name', 'mode', 'deviceMajor', 'deviceMinor', 'inode', 'rdevMajor', 'rdevMinor', 'flags')
                actual = [{key: row[index] for key, index in zip(keys, (0, 1, 2, 3, 4, 5, 6, 8))} for row in rows]
                require(actual == [{k: entry[k] for k in keys} for entry in expected], 'descriptor store differs')
                require(local() == expected)
                require(self.unit_snapshot(claim) == invocation['observation'], 'original invocation changed')
                require(self.identity() == claim['managerIdentity'] and local() == expected)
                self._remaining()
                result = {'schema': 1, 'kind': 'manager-fdstore-readback', 'executionId': claim['executionId'],
                    'intentSha256': claim['intentSha256'], 'originalInvocationId': invocation['observation']['snapshot']['invocationId'],
                    'managerIdentitySha256': claim['managerIdentitySha256'], 'expectedBindingSha256': expected_binding_sha256,
                    'comparison': 'matches-held-originals', 'rows': rows}
                require(len(encoded(result)) <= WORK_EXECUTION_BYTES)
                return result
            finally:
                del self._fdstore_claim; del self._fdstore_bytes

    @staticmethod
    def _native_fd_symbols(library):
        """Closed source ABI DATA; returned C strings never auto-convert."""
        kinds = {'p': ctypes.c_void_p, 'i': ctypes.c_int, 'c': ctypes.c_char_p,
            'P': ctypes.POINTER(ctypes.c_void_p), 'U': ctypes.POINTER(ctypes.c_uint64),
            'b': ctypes.c_char, 'B': ctypes.POINTER(ctypes.c_uint8),
            'z': ctypes.POINTER(ctypes.c_size_t), 'v': None}
        declarations = json.loads(r'''{"sd_bus_new":["P","i"],"sd_bus_set_address":["pc","i"],"sd_bus_start":["p","i"],"sd_bus_is_ready":["p","i"],"sd_bus_get_fd":["p","i"],"sd_bus_get_events":["p","i"],"sd_bus_get_timeout":["pU","i"],"sd_bus_get_n_queued_read":["pU","i"],"sd_bus_get_unique_name":["pP","i"],"sd_bus_process":["pP","i"],"sd_bus_message_new_method_call":["pPcccc","i"],"sd_bus_message_append_basic":["pbp","i"],"sd_bus_send":["ppU","i"],"sd_bus_message_get_type":["pB","i"],"sd_bus_message_get_reply_cookie":["pU","i"],"sd_bus_message_get_signature":["pi","p"],"sd_bus_message_read_basic":["pbp","i"],"sd_bus_message_read_array":["pbPz","i"],"sd_bus_message_enter_container":["pbc","i"],"sd_bus_message_exit_container":["p","i"],"sd_bus_message_at_end":["pi","i"],"sd_bus_message_unref":["p","p"],"sd_bus_close":["p","v"],"sd_bus_unref":["p","p"],"sd_bus_set_bus_client":["pi","i"],"sd_bus_set_watch_bind":["pi","i"],"sd_bus_set_exit_on_disconnect":["pi","i"],"sd_bus_set_allow_interactive_authorization":["pi","i"],"sd_bus_negotiate_fds":["pi","i"],"sd_bus_message_set_expect_reply":["pi","i"],"sd_bus_message_set_auto_start":["pi","i"],"sd_bus_message_set_allow_interactive_authorization":["pi","i"],"sd_bus_message_get_sender":["p","p"],"sd_bus_message_get_path":["p","p"],"sd_bus_message_get_interface":["p","p"],"sd_bus_message_get_member":["p","p"]}''')
        api = SimpleNamespace()
        for name, (arguments, result) in declarations.items():
            function = getattr(library, name)
            function.argtypes = [kinds[value] for value in arguments]; function.restype = kinds[result]
            setattr(api, name, function)
        return api

    @staticmethod
    def _native_fd_mapping_rows(body):
        require(type(body) is bytes and 0 < len(body) <= 262144 and body.endswith(b'\n'),
                'native library maps exceed bounded complete profile')
        rows = []
        for line in body.splitlines():
            fields = line.split(None, 5)
            require(len(fields) >= 5)
            address, permissions, offset, device, inode = fields[:5]
            require(re.fullmatch(rb'[0-9a-f]+-[0-9a-f]+', address)
                    and re.fullmatch(rb'[r-][w-][x-][ps]', permissions)
                    and re.fullmatch(rb'[0-9a-f]+', offset)
                    and re.fullmatch(rb'[0-9a-f]+:[0-9a-f]+', device)
                    and re.fullmatch(rb'[0-9]+', inode))
            start, end = (int(value, 16) for value in address.split(b'-'))
            major, minor = (int(value, 16) for value in device.split(b':'))
            require(0 <= start < end < 2**64 and (not rows or rows[-1][1] <= start),
                    'native library maps overlap or are malformed')
            rows.append((start, end, permissions, major, minor, int(inode)))
            require(len(rows) <= 4096)
        return rows

    def _native_fd_loaded(self, state):
        state.daemon._controller._local_current()
        require(os.getpid() == state.origin and not os.get_inheritable(state.library)
                and checkout_input_fingerprint(os.fstat(state.library)) == state.capture)
        body = WorkProcessHandle._read_file(state.daemon._controller._process.procfd, 'maps', 262144)
        rows = self._native_fd_mapping_rows(body)
        info = os.fstat(state.library); captures = {}
        for name, function in vars(state.api).items():
            pointer = ctypes.cast(function, ctypes.c_void_p).value
            require(type(pointer) is int and pointer > 0)
            matches = [row for row in rows if row[0] <= pointer < row[1]]
            require(len(matches) == 1 and matches[0][2] == b'r-xp'
                    and matches[0][3:] == (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
                    and info.st_ino > 0, 'public native symbol differs from original verified library')
            captures[name] = [pointer, *matches[0][:2], *matches[0][3:]]
        if state.mappings is None: state.mappings = captures
        else: require(captures == state.mappings, 'original loaded native library mapping changed')
        require(checkout_input_fingerprint(os.fstat(state.library)) == state.capture)
        state.daemon._controller._local_current(); self._remaining()

    def _native_fd_invoke(self, state, name, *arguments):
        def remaining(boundary):
            try: self._remaining()
            except Denied as error:
                if not str(error).startswith('revealfleet_agent_runtime_denied: manager observation budget exhausted:'): raise
                api = name if (type(name) is str and re.fullmatch(r'sd_bus_[a-z_]{1,64}', name)
                    and type(state.api) is SimpleNamespace and name in vars(state.api)) else 'unavailable'
                raise Denied(str(error) + ' ' + json.dumps({'api': api, 'boundary': boundary}, sort_keys=True, separators=(',', ':'))) from None
        remaining('before')
        require(os.getpid() == state.origin and len(os.listdir('/proc/self/task')) == 1
                and checkout_input_fingerprint(os.fstat(state.library)) == state.capture
                and not os.get_inheritable(state.library), 'native C transport context changed')
        result = getattr(state.api, name)(*arguments)
        remaining('after')
        require(os.getpid() == state.origin
                and checkout_input_fingerprint(os.fstat(state.library)) == state.capture)
        return result

    def _native_fd_local(self, state):
        self._remaining()
        require(self._endpoint() == self.endpoint and self._namespaces() == self.namespaces
                and self.init.observe() == self.birth)
        state.daemon._process_current(); state.daemon._paths_current()
        fd = self._native_fd_invoke(state, 'sd_bus_get_fd', state.bus)
        require(type(fd) is int and fd >= 0 and stat.S_ISSOCK(os.fstat(fd).st_mode)
                and not os.get_inheritable(fd) and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK)
        capture = (fd, checkout_input_fingerprint(os.fstat(fd)))
        if state.socket_capture is None: state.socket_capture = capture
        else: require(capture == state.socket_capture, 'original C manager socket changed')
        queued = ctypes.c_uint64()
        require(self._native_fd_invoke(state, 'sd_bus_get_n_queued_read', state.bus, ctypes.byref(queued)) >= 0
                and queued.value <= 1, 'native C manager queue exceeds profile')

    def _native_fd_string(self, state, pointer, limit):
        require(type(pointer) is int and pointer > 0 and 0 < limit <= 8192)
        self._remaining()
        length = state.strnlen(pointer, limit + 1)
        require(length <= limit, 'native C manager string exceeds profile')
        state.copied += length + 1; require(state.copied <= WORK_EXECUTION_BYTES)
        try: value = ctypes.string_at(pointer, length).decode('ascii')
        except UnicodeError: raise Denied('native C manager string is not ASCII') from None
        require(not any(ord(char) < 32 or ord(char) == 127 for char in value))
        self._remaining(); return value

    def _native_fd_pidfd_current(self, state):
        state.daemon._process_current()
        WorkProcessHandle._filesystem(state.pidfd, 0x50494446)
        require(checkout_input_fingerprint(os.fstat(state.pidfd)) == state.pidfd_capture
                == checkout_input_fingerprint(os.fstat(state.daemon._process.pidfd))
                and not os.get_inheritable(state.pidfd), 'original copied daemon PIDFD differs')

    def _native_fd_retire(self, state, name):
        pointer = getattr(state, name); value = pointer.value; pointer.value = None
        if value: require(state.api.sd_bus_message_unref(value) is None, 'native message unref failed')

    def _native_fd_poll(self, state):
        self._native_fd_local(state)
        events = self._native_fd_invoke(state, 'sd_bus_get_events', state.bus)
        require(type(events) is int and events >= 0 and not events & ~(select.POLLIN | select.POLLOUT))
        timeout = ctypes.c_uint64()
        require(self._native_fd_invoke(state, 'sd_bus_get_timeout', state.bus, ctypes.byref(timeout)) >= 0)
        remaining = self._remaining()
        if timeout.value != 2**64 - 1:
            remaining = min(remaining, max(0, timeout.value / 1_000_000 - time.monotonic()))
        poller = select.poll(); poller.register(state.socket_capture[0], events | select.POLLERR | select.POLLHUP)
        replies = poller.poll(max(0, min(100, int(remaining * 1000))))
        require(not any(mask & (select.POLLERR | select.POLLHUP | select.POLLNVAL) for _, mask in replies),
                'native C manager socket failed')
        self._native_fd_local(state)

    def _native_fd_basic(self, state, kind):
        value = ctypes.c_uint32() if kind == b'u' else ctypes.c_void_p()
        require(self._native_fd_invoke(state, 'sd_bus_message_read_basic', state.receive, kind, ctypes.byref(value)) == 1)
        return value.value if kind == b'u' else self._native_fd_string(state, value.value, 8192)

    def _native_fd_startup_signal(self, state):
        # Only this connection's exact bus-daemon NameAcquired is dispensable.
        for suffix, expected in (('sender', 'org.freedesktop.DBus'), ('path', '/org/freedesktop/DBus'),
                                 ('interface', 'org.freedesktop.DBus'), ('member', 'NameAcquired')):
            pointer = self._native_fd_invoke(state, 'sd_bus_message_get_' + suffix, state.receive)
            require(self._native_fd_string(state, pointer, 256) == expected)
        pointer = self._native_fd_invoke(state, 'sd_bus_message_get_signature', state.receive, 1)
        require(self._native_fd_string(state, pointer, 8) == 's')
        unique = ctypes.c_void_p()
        require(self._native_fd_invoke(state, 'sd_bus_get_unique_name', state.bus, ctypes.byref(unique)) >= 0)
        name = self._native_fd_string(state, unique.value, 64)
        require(re.fullmatch(r':[0-9]{1,20}\.[0-9]{1,20}', name)
                and self._native_fd_basic(state, b's') == name
                and self._native_fd_invoke(state, 'sd_bus_message_at_end', state.receive, 1) == 1)
        state.unsolicited += 1; require(state.unsolicited <= 64)

    def _native_fd_process(self, state, *, cookie=None, sender=None):
        while True:
            self._native_fd_local(state); state.turns += 1
            require(state.turns <= 4096 and not state.receive.value)
            code = self._native_fd_invoke(state, 'sd_bus_process', state.bus, ctypes.byref(state.receive))
            require(code >= 0, 'native C manager processing failed')
            if state.receive.value:
                kind = ctypes.c_uint8()
                require(self._native_fd_invoke(state, 'sd_bus_message_get_type', state.receive, ctypes.byref(kind)) >= 0)
                if kind.value == 4:
                    self._native_fd_startup_signal(state); self._native_fd_retire(state, 'receive')
                else:
                    require(cookie is not None and kind.value == 2, 'unexpected native C manager message')
                    reply = ctypes.c_uint64()
                    require(self._native_fd_invoke(state, 'sd_bus_message_get_reply_cookie', state.receive, ctypes.byref(reply)) >= 0
                            and reply.value == cookie)
                    pointer = self._native_fd_invoke(state, 'sd_bus_message_get_sender', state.receive)
                    require(self._native_fd_string(state, pointer, 64) == sender)
                    return
            if cookie is None:
                ready = self._native_fd_invoke(state, 'sd_bus_is_ready', state.bus)
                require(ready >= 0)
                if ready: return
            if code == 0: self._native_fd_poll(state)

    def _native_fd_call(self, state, operation):
        # No caller-controlled destination, path, method, signature or argument.
        dbus = b'org.freedesktop.DBus'
        if operation in {'GetId', 'GetNameOwner', 'GetConnectionUnixUser', 'GetConnectionUnixProcessID'}:
            destination, path, interface = dbus, b'/org/freedesktop/DBus', dbus
            member = operation.encode(); signature = 'u' if operation.startswith('GetConnection') else 's'
            arguments = [] if operation == 'GetId' else [(b's', b'org.freedesktop.systemd1' if operation == 'GetNameOwner' else self.owner.encode())]
        else:
            require(operation in {'Version', 'GetUnitByPIDFD'})
            destination, path = self.owner.encode(), b'/org/freedesktop/systemd1'
            if operation == 'Version':
                interface, member, signature = b'org.freedesktop.DBus.Properties', b'Get', 'v'
                arguments = [(b's', b'org.freedesktop.systemd1.Manager'), (b's', b'Version')]
            else:
                interface, member, signature = b'org.freedesktop.systemd1.Manager', b'GetUnitByPIDFD', 'osay'
                self._native_fd_pidfd_current(state)
                arguments = [(b'h', ctypes.c_int(state.pidfd))]
        require(not state.send.value and not state.receive.value)
        require(self._native_fd_invoke(state, 'sd_bus_message_new_method_call', state.bus, ctypes.byref(state.send),
                destination, path, interface, member) >= 0 and state.send.value)
        for name, value in (('expect_reply', 1), ('auto_start', 0), ('allow_interactive_authorization', 0)):
            require(self._native_fd_invoke(state, 'sd_bus_message_set_' + name, state.send, value) >= 0)
        for kind, argument in arguments:
            if kind == b'h': self._native_fd_pidfd_current(state)
            value = ctypes.byref(argument) if kind == b'h' else ctypes.c_char_p(argument)
            require(self._native_fd_invoke(state, 'sd_bus_message_append_basic', state.send, kind, value) >= 0)
            state.copied += ctypes.sizeof(argument) if kind == b'h' else len(argument) + 1
        require(state.copied <= WORK_EXECUTION_BYTES)
        cookie = ctypes.c_uint64()
        require(self._native_fd_invoke(state, 'sd_bus_send', state.bus, state.send, ctypes.byref(cookie)) >= 0
                and cookie.value > 0)
        self._native_fd_retire(state, 'send')
        self._native_fd_process(state, cookie=cookie.value, sender=destination.decode())
        pointer = self._native_fd_invoke(state, 'sd_bus_message_get_signature', state.receive, 1)
        require(self._native_fd_string(state, pointer, 8) == signature)
        if operation == 'Version':
            require(self._native_fd_invoke(state, 'sd_bus_message_enter_container', state.receive, b'v', b's') == 1)
            result = self._native_fd_basic(state, b's')
            require(self._native_fd_invoke(state, 'sd_bus_message_exit_container', state.receive) == 1)
        elif operation == 'GetUnitByPIDFD':
            path = self._native_fd_basic(state, b'o'); name = self._native_fd_basic(state, b's')
            pointer, length = ctypes.c_void_p(), ctypes.c_size_t()
            require(self._native_fd_invoke(state, 'sd_bus_message_read_array', state.receive, b'y',
                    ctypes.byref(pointer), ctypes.byref(length)) == 1 and pointer.value and length.value == 16)
            state.copied += 16; require(state.copied <= WORK_EXECUTION_BYTES)
            result = (path, name, ctypes.string_at(pointer.value, 16).hex())
        else: result = self._native_fd_basic(state, b'u' if signature == 'u' else b's')
        require(self._native_fd_invoke(state, 'sd_bus_message_at_end', state.receive, 1) == 1)
        self._native_fd_retire(state, 'receive'); return result

    def _native_fd_identity(self, state):
        for name, expected in (('GetId', self.bus_id), ('GetNameOwner', self.owner),
                               ('GetConnectionUnixUser', 0), ('GetConnectionUnixProcessID', 1), ('Version', self.version)):
            require(self._native_fd_call(state, name) == expected, 'original manager differs on C connection')

    def _native_fd_cleanup(self, state):
        errors = []
        for name in ('receive', 'send'):
            try: self._native_fd_retire(state, name)
            except BaseException as error: errors.append(error)
        bus = state.bus.value; state.bus.value = None
        if bus:
            try: state.api.sd_bus_close(bus)
            except BaseException as error: errors.append(error)
            try: require(state.api.sd_bus_unref(bus) is None, 'native bus unref failed')
            except BaseException as error: errors.append(error)
        try: work_close_descriptors(state, ('pidfd', 'library'))
        except BaseException as error: errors.append(error)
        state.api = state.cdll = state.strnlen = None
        if errors: raise WorkResourceError(errors)

    def native_daemon_unit(self, daemon, *, _retain=None):
        """Actual original PIDFD unit comparison DATA, no connection permit.

        Public255.4 sd-bus may allocate up to128MiB per message,64KiB during
        authentication and1024 received FDs before our bounded DATA checks.
        This is not the busctl64KiB wire-allocation profile. The original
        four-second deadline is checked at nonblocking C/poll boundaries;
        it cannot preempt a C instruction or kernel operation.
        """
        cap = self._native_capability
        require(type(cap) is NativeReviewCapability and type(daemon) is NativeReviewDaemon
                and daemon._capability is cap and type(daemon._controller) is NativeReviewController
                and daemon._controller._sealed and daemon._controller._daemon is daemon and not daemon._closed
                and not getattr(self, '_native_fd_attempted', False)
                and (_retain is None or _retain is daemon._controller))
        self._remaining(); cap._before_mutation()
        if _retain is not None:
            require(not getattr(_retain, '_daemon_manager_attempted', False))
            _retain._daemon_manager_attempted = True; _retain._daemon_manager = self
        state = SimpleNamespace(library=None, pidfd=None, bus=ctypes.c_void_p(), send=ctypes.c_void_p(),
            receive=ctypes.c_void_p(), api=None, cdll=None, strnlen=None, capture=None, mappings=None,
            socket_capture=None, pidfd_capture=None, origin=os.getpid(), daemon=daemon, turns=0, unsolicited=0, copied=0)
        self._native_fd_attempted = True; self._native_fd_owner = state
        retained = False
        try:
            self.resources.callback(self._native_fd_release_retained, state)
            require(os.getuid() == os.geteuid() == 0 and len(os.listdir('/proc/self/task')) == 1
                    and daemon._controller._process.pid == state.origin)
            daemon._process_current(); daemon._paths_current()
            observation = daemon._observation.binding(cap)
            require(self.identity() == observation['managerIdentity'])
            self.native_snapshot('daemon', expected=daemon._observation)
            binding = daemon._process.transfer_binding()
            state.pidfd = fcntl.fcntl(daemon._process.pidfd, fcntl.F_DUPFD_CLOEXEC, 3)
            WorkProcessHandle._filesystem(state.pidfd, 0x50494446)
            require(os.fstat(state.pidfd).st_dev == os.fstat(daemon._process.pidfd).st_dev
                    and os.fstat(state.pidfd).st_ino == os.fstat(daemon._process.pidfd).st_ino
                    and not os.get_inheritable(state.pidfd))
            state.pidfd_capture = checkout_input_fingerprint(os.fstat(state.pidfd))
            self._native_fd_pidfd_current(state)
            state.library, state.capture = open_reviewed_native_tool(cap._tool_bindings['libsystemd'],
                profile='native-review', name='libsystemd', component_sha=cap.request()['componentSha256'], with_capture=True)
            cap._before_mutation(); daemon._controller._local_current(); self._remaining()
            require(checkout_input_fingerprint(os.fstat(state.library)) == state.capture)
            state.cdll = ctypes.CDLL('/proc/' + str(state.origin) + '/fd/' + str(state.library), mode=os.RTLD_NOW | os.RTLD_LOCAL)
            state.api = self._native_fd_symbols(state.cdll)
            self._native_fd_loaded(state)  # No sd-bus symbol may execute before this check.
            libc = ctypes.CDLL(None); state.strnlen = libc.strnlen
            state.strnlen.argtypes = [ctypes.c_void_p, ctypes.c_size_t]; state.strnlen.restype = ctypes.c_size_t
            require(self._native_fd_invoke(state, 'sd_bus_new', ctypes.byref(state.bus)) >= 0 and state.bus.value)
            require(self._native_fd_invoke(state, 'sd_bus_set_address', state.bus, b'unix:path=/run/dbus/system_bus_socket') >= 0)
            for name, value in (('set_bus_client', 1), ('set_watch_bind', 0), ('set_exit_on_disconnect', 0),
                                ('set_allow_interactive_authorization', 0), ('negotiate_fds', 1)):
                require(self._native_fd_invoke(state, 'sd_bus_' + name, state.bus, value) >= 0)
            require(self._native_fd_invoke(state, 'sd_bus_start', state.bus) >= 0)
            self._native_fd_process(state)
            self._native_fd_identity(state)
            compared = self._native_fd_call(state, 'GetUnitByPIDFD')
            self._native_fd_pidfd_current(state)
            require(compared == (work_manager_unit_path('libvirtd.service', profile='native-review'),
                    'libvirtd.service', observation['invocationId']), 'original daemon PIDFD unit differs')
            self._native_fd_identity(state)
            self.native_snapshot('daemon', expected=daemon._observation)
            require(self.identity() == observation['managerIdentity'] and daemon._process.transfer_binding() == binding)
            daemon._process_current(); daemon._paths_current(); self._native_fd_loaded(state)
            self._native_fd_pidfd_current(state)
            self._native_fd_local(state); cap._before_mutation()
            request = cap.request()
            result = {'schema': 1, 'kind': 'native-review-daemon-pidfd-unit',
                **{name: request[name] for name in ('allocationId', 'generation', 'componentSha256', 'brokerSourceSha256')},
                'requestSha256': hashlib.sha256(cap._request).hexdigest(),
                'managerIdentitySha256': hashlib.sha256(encoded(observation['managerIdentity'])).hexdigest(),
                'daemonObservationSha256': hashlib.sha256(encoded(observation)).hexdigest(),
                'processBinding': json.loads(binding), 'processBindingSha256': hashlib.sha256(binding).hexdigest(),
                'unitPath': compared[0], 'unit': compared[1], 'invocationId': compared[2],
                'endpointAuthenticated': False, 'backendAdmitted': False}
            state.unit = compared; state.record = encoded(result)
            require(len(state.record) <= WORK_EXECUTION_BYTES)
        except BaseException as error:
            try: self._native_fd_cleanup(state)
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        else:
            if _retain is None: self._native_fd_cleanup(state)
            else: retained = True
            self._remaining()
            if retained: state.observation_ready = True
            return result
        finally:
            if not retained: self._native_fd_owner = None

    def _native_fd_release_retained(self, state):
        if self._native_fd_owner is state:
            self._native_fd_owner = None
            self._native_fd_cleanup(state)

    @contextlib.contextmanager
    def _native_observation(self, controller, *, deadline=None):
        """One later observation on the original proven C connection; never reconnect."""
        cap = self._native_capability
        state = getattr(self, '_native_fd_owner', None)
        require(not self.closed and type(cap) is NativeReviewCapability
                and type(controller) is NativeReviewController and controller._sealed and not controller._closed
                and controller._capability is cap
                and getattr(controller, '_daemon_manager', None) is self
                and state is not None and getattr(state, 'observation_ready', False) is True
                and state.daemon._controller is controller and controller._daemon is state.daemon
                and state.daemon._capability is cap and not state.daemon._closed)
        previous = getattr(self, '_native_operation_deadline', None)
        window = cap._operation_deadline(deadline)
        if previous is not None: window = min(window, previous)
        self._native_operation_deadline = window
        try:
            self._remaining()
            yield state
            self._remaining()
        finally:
            if previous is None: del self._native_operation_deadline
            else: self._native_operation_deadline = previous

    def native_daemon_retained(self, controller, *, deadline=None):
        """Original manager/unit observation only; no CONNECT or backend permit."""
        with self._native_observation(controller, deadline=deadline) as state:
            self._remaining(); self._native_fd_loaded(state); self._native_fd_pidfd_current(state)
            self._native_fd_identity(state)
            require(self._native_fd_call(state, 'GetUnitByPIDFD') == state.unit)
            self.native_snapshot('daemon', expected=state.daemon._observation)
            self._native_fd_identity(state); self._native_fd_pidfd_current(state)
            self._native_fd_loaded(state)
            self._remaining(); return json.loads(state.record)

    def close(self):
        self.closed = True
        self.resources.close(); self.dirfd = self.tool = None

    def __enter__(self): self._remaining(); return self
    def __exit__(self, exc_type, error, traceback):
        try: self.close()
        except BaseException as cleanup:
            if error is not None: raise WorkResourceError((error, cleanup)) from cleanup
            raise


def work_execution_manager_current(policy, record, *, _validated_policy=None):
    """Revalidate the existing execution owner; never inspect a private lease."""
    require(_validated_policy is None or _validated_policy is policy,
            'original manager validation policy differs')
    request = record['request']; admission = record['admission']
    require(request['runtimeSourceSha256'] == policy['sourceSha256'])
    require(work_execution_policy() == policy, 'runtime policy changed during manager observation')
    require(record['bootId'] == work_execution_boot() and time.monotonic() < record['deadlineMonotonic']
            and time.time() < request['deadline'], 'execution reservation expired')
    if _validated_policy is None:
        require(work_admission(request['admissionId']) == admission)
        fresh = work_execution_context(request['admissionId'])
    else:
        require(work_admission(request['admissionId'], _validated_policy=policy) == admission)
        fresh = work_execution_context(request['admissionId'], _validated_policy=policy)
    require(fresh['context']['admission'] == admission and fresh['peer'] == record['context']['peer']
            and all(fresh['context'][key] == request[key] for key in ('generation', 'incarnation')))
    require(time.monotonic() < record['deadlineMonotonic'] and time.time() < request['deadline'])
    require(work_execution_policy() == policy, 'runtime policy changed during manager observation')


def work_execution_manager_reserve(identifier):
    """Reserve exact manager bytes after read-only authentication; no manager start.

    Internal only until worker, same-lease protection and native cleanup pass.
    A reservation never makes a prepared execution active or reaped.
    """
    policy = work_execution_policy()
    require(policy['schema'] == 4, 'authenticated manager reservation requires explicit manager binding')
    with work_execution_lock(identifier):
        record, intent_sha, phase = work_execution_record(identifier)
        require(record['schema'] == 3 and phase is not None and phase['phase'] == 'prepared')
        request = record['request']; admission = record['admission']
        require(request['runtimeSourceSha256'] == policy['sourceSha256'])
        def current(): work_execution_manager_current(policy, record)
        current()
        with WorkManagerConnection(policy) as manager:
            identity = manager.identity()
            root = work_execution_paths(identifier)[0] / 'manager'; ensure_dir(root, mode=0o700)
            path = root / (identifier + '.json')
            if path.exists():
                claim = work_manager_claim_shape(work_execution_json(path))
                require(claim['schema'] == 3 and claim['managerIdentity'] == identity
                        and claim['executionId'] == identifier and claim['intentSha256'] == intent_sha
                        and claim['baseManagerSha256'] == record['managerSha256']
                        and claim['manager'] == work_manager_contract(identifier, policy['sourceSha256'], claim['submissionNonce'])
                        and claim['bootId'] == record['bootId']
                        and claim['deadlineMonotonicUSec'] <= int(record['deadlineMonotonic'] * 1_000_000))
            else:
                require(not path.is_symlink(), 'unknown manager reservation custody')
                now = time.monotonic(); wall_remaining = request['deadline'] - time.time()
                nonce = secrets.token_hex(32)
                sealed = work_manager_contract(identifier, policy['sourceSha256'], nonce)
                claim = {'schema': 3, 'submissionNonce': nonce, 'baseManagerSha256': record['managerSha256'],
                    'managerIdentity': identity,
                    'managerIdentitySha256': hashlib.sha256(encoded(identity)).hexdigest(), 'executionId': identifier, 'intentSha256': intent_sha,
                    'manager': sealed, 'managerSha256': hashlib.sha256(encoded(sealed)).hexdigest(), 'bootId': record['bootId'],
                    'claimedMonotonicUSec': int(now * 1_000_000),
                    'deadlineMonotonicUSec': int(min(record['deadlineMonotonic'], now + wall_remaining) * 1_000_000),
                    'properties': {}, 'unit': record['manager']['unit']}
                duration = claim['deadlineMonotonicUSec'] - claim['claimedMonotonicUSec'] - WORK_MANAGER_START_USEC - WORK_MANAGER_STOP_USEC
                claim['properties'] = {**sealed['properties'], 'RuntimeMaxUSec': {'type': 't', 'value': duration}}
                work_manager_claim_shape(claim)
            require(int(time.monotonic() * 1_000_000) < claim['claimedMonotonicUSec'] + WORK_MANAGER_START_USEC,
                    'manager reservation cannot be retried after its fixed startup window')
            current()
            require(manager.identity() == identity)
            publish(path, encoded(claim), 0o600)
            current()
            require(manager.identity() == identity)
            require(int(time.monotonic() * 1_000_000) < claim['claimedMonotonicUSec'] + WORK_MANAGER_START_USEC)
            result = work_execution_observation(identifier, record, intent_sha, phase)
            print(json.dumps({**result, 'manager': 'reserved', 'managerReservationSha256': hashlib.sha256(encoded(claim)).hexdigest()}))


def work_execution_submission_prepare(identifier, reservation_sha):
    """Fence possible submission in the existing journal. Never send or retry.

    Internal dependency only: no CLI, dispatch token, worker or Start caller.
    Pending publication is deliberately uncertain even if no IPC took place.
    """
    work_execution_identifier(reservation_sha)
    policy = work_execution_policy()
    require(policy['schema'] == 4)
    with work_execution_lock(identifier):
        record, intent_sha, phase = work_execution_record(identifier)
        require(record['schema'] == 3 and phase is not None)
        _, _, phase_path = work_execution_paths(identifier)
        if phase['schema'] == 2:
            # Complete a lost durability acknowledgement, then deny any retry.
            publish(phase_path, encoded(phase), 0o600)
            raise Denied('submission outcome uncertain; reconciliation required')
        require(phase['phase'] == 'prepared')
        claim_path = work_execution_paths(identifier)[0] / 'manager' / (identifier + '.json')
        data = work_execution_read(claim_path)
        claim = work_manager_claim_shape(json.loads(data, object_pairs_hook=unique_object))
        require(claim['schema'] == 3 and data == encoded(claim)
                and hashlib.sha256(data).hexdigest() == reservation_sha
                and claim['executionId'] == identifier and claim['intentSha256'] == intent_sha
                and claim['baseManagerSha256'] == record['managerSha256']
                and claim['manager']['sourceSha256'] == policy['sourceSha256']
                and claim['bootId'] == record['bootId']
                and claim['deadlineMonotonicUSec'] <= int(record['deadlineMonotonic'] * 1_000_000))
        def current():
            work_execution_manager_current(policy, record)
            now = int(time.monotonic() * 1_000_000)
            require(claim['claimedMonotonicUSec'] <= now <
                    claim['claimedMonotonicUSec'] + WORK_MANAGER_START_USEC,
                    'submission startup window expired or clock rewound')
        current()
        with WorkManagerConnection(policy) as manager:
            require(manager.identity() == claim['managerIdentity'])
            current()
            # Re-sync immutable reservation bytes before the phase can reference them.
            publish(claim_path, data, 0o600)
            current()
            require(manager.identity() == claim['managerIdentity'])
            pending = {'schema': 2, 'executionId': identifier, 'intentSha256': intent_sha,
                       'phase': 'pending-submission', 'sequence': 1, 'reservationSha256': reservation_sha}
            work_execution_phase(identifier, intent_sha, pending)
            replace_published(phase_path, encoded(pending), hashlib.sha256(encoded(phase)).hexdigest())
            current()
            require(manager.identity() == claim['managerIdentity'])
            print(json.dumps(work_execution_observation(identifier, record, intent_sha, pending)))


def _work_manager_registered_start_tail(claim):
    work_manager_claim_shape(claim)
    require(claim['schema'] == 3)
    work_manager_registered_job_timeout_guard()
    require(claim['properties']['JobTimeoutUSec'] == {'type': 't', 'value': WORK_MANAGER_START_USEC})
    properties = {name: value for name, value in claim['properties'].items() if name != 'JobTimeoutUSec'}
    # Effective queued/running bounds come from the exact prefix drop-in; the
    # readonly running field is never added to the setter property grammar.
    return [claim['managerIdentity']['owner'], '/org/freedesktop/systemd1',
        'org.freedesktop.systemd1.Manager', 'StartTransientUnit', 'ssa(sv)a(sa(sv))',
        claim['unit'], 'fail', str(len(properties)), *work_manager_property_arguments(properties), '0']


class RegisteredWorkSubmission:
    """Original root owner, never reconstructed from stored reservation DATA.

    The existing journal is the sole durable fence. Remote daemon and manager
    observations always occur outside its lock. An uncertain publication or
    transport result consumes the attempt and retains all evidence.
    """
    def __init__(self, *args, **kwargs):
        raise Denied('registered submission requires original root custody')

    @classmethod
    def prepare(cls, identifier):
        require(cls is RegisteredWorkSubmission)
        work_execution_identifier(identifier)
        policy = work_execution_policy(); work_execution_operator(policy)
        validated, _ = load()
        require(validated == policy, 'registered full validation policy changed')
        policy = validated
        require(policy['schema'] == 4)
        work_manager_registered_job_timeout_guard()
        result = object.__new__(cls)
        result._process = None
        result._origin = os.getpid(); result._identifier = identifier; result._policy = policy
        result._closed = result._prepared = result._attempted = result._submitting = False
        try:
            result._process = WorkProcessHandle(result._origin)
            result._birth = result._process.observe()
            require(result._birth[0] == 0 and len(os.listdir('/proc/self/task')) == 1)
            with work_execution_lock(identifier):
                record, intent_sha, phase = work_execution_record(identifier)
                require(record['schema'] in {3, 4} and phase is not None
                        and (phase['schema'], phase['phase']) == (1, 'prepared'),
                        'registered submission already consumed or unknown')
                claim_path = work_execution_paths(identifier)[0] / 'manager' / (identifier + '.json')
                require(not claim_path.exists() and not claim_path.is_symlink(),
                        'existing manager reservation cannot create a new submission owner')
                if record['schema'] == 4:
                    require(not registered_artifact_native().cancelled_identifier(identifier), 'artifact submission already cancelled')
                result._record, result._intent_sha, result._previous = record, intent_sha, phase
            # This performs daemon IPC, deliberately with no journal lock held.
            work_execution_manager_current(policy, record, _validated_policy=policy)
            with WorkManagerConnection(policy) as manager: identity = manager.identity()
            work_execution_manager_current(policy, record, _validated_policy=policy)
            now = time.monotonic(); nonce = secrets.token_hex(32)
            contract = work_manager_contract(identifier, policy['sourceSha256'], nonce)
            deadline = int(min(record['deadlineMonotonic'], now + record['request']['deadline'] - time.time()) * 1_000_000)
            claim = {'schema': 3, 'executionId': identifier, 'intentSha256': intent_sha,
                'submissionNonce': nonce, 'baseManagerSha256': record['managerSha256'],
                'manager': contract, 'managerSha256': hashlib.sha256(encoded(contract)).hexdigest(),
                'managerIdentity': identity, 'managerIdentitySha256': hashlib.sha256(encoded(identity)).hexdigest(),
                'bootId': record['bootId'], 'claimedMonotonicUSec': int(now * 1_000_000),
                'deadlineMonotonicUSec': deadline, 'unit': contract['unit'], 'properties': {}}
            claim['properties'] = {**contract['properties'], 'RuntimeMaxUSec': {'type': 't',
                'value': deadline - claim['claimedMonotonicUSec'] - WORK_MANAGER_START_USEC - WORK_MANAGER_STOP_USEC}}
            work_manager_claim_shape(claim)
            result._claim = claim; result._claim_bytes = encoded(claim)
            result._pending = {'schema': 2, 'executionId': identifier, 'intentSha256': intent_sha,
                'phase': 'pending-submission', 'sequence': 1,
                'reservationSha256': hashlib.sha256(result._claim_bytes).hexdigest()}
            with work_execution_lock(identifier):
                result._local_current(phase)
                require(not claim_path.exists() and not claim_path.is_symlink(),
                        'concurrent manager reservation consumes submission')
                ensure_dir(claim_path.parent, mode=0o700)
                publish(claim_path, result._claim_bytes, 0o600)
                # A surviving reservation alone also prevents any fresh owner.
                result._local_current(phase)
                work_execution_phase(identifier, intent_sha, result._pending)
                replace_published(work_execution_paths(identifier)[2], encoded(result._pending),
                                  hashlib.sha256(encoded(phase)).hexdigest())
                result._local_current(result._pending)
            result._prepared = True
            return result
        except BaseException as error:
            try: result.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    def _local_current(self, expected_phase=None):
        require(type(self) is RegisteredWorkSubmission and not self._closed
                and self._process is not None and os.getpid() == self._origin == self._process.pid
                and self._process.observe() == self._birth and self._birth[0] == 0
                and len(os.listdir('/proc/self/task')) == 1, 'original registered submitter differs')
        require(work_execution_policy() == self._policy
                and work_execution_boot() == self._record['bootId']
                and time.monotonic() < self._record['deadlineMonotonic']
                and time.time() < self._record['request']['deadline']
                and work_admission(self._record['request']['admissionId'], _validated_policy=self._policy) == self._record['admission'])
        record, intent_sha, phase = work_execution_record(self._identifier)
        require(record == self._record and intent_sha == self._intent_sha)
        if record['schema'] == 4:
            require(not registered_artifact_native().cancelled_identifier(self._identifier), 'artifact submission cancelled')
        if expected_phase is not None:
            require(phase == expected_phase, 'registered submission phase CAS differs')
        return phase

    def evidence(self):
        self._local_current()
        path = work_execution_paths(self._identifier)[0] / 'manager' / (self._identifier + '.json')
        require(work_execution_read(path) == self._claim_bytes, 'original reservation bytes differ')
        return json.loads(self._claim_bytes, object_pairs_hook=unique_object)

    def _start_current(self):
        with work_execution_lock(self._identifier):
            self._local_current(self._pending)
            self.evidence()
            work_manager_registered_job_timeout_guard()
            now = int(time.monotonic() * 1_000_000)
            require(self._claim['claimedMonotonicUSec'] <= now <
                    self._claim['claimedMonotonicUSec'] + WORK_MANAGER_START_USEC,
                    'registered original startup window expired')

    def submit(self):
        require(type(self) is RegisteredWorkSubmission and self._prepared and not self._closed
                and not self._attempted and not self._submitting)
        self._start_current()
        # No root lock across daemon context IPC, including revalidation.
        work_execution_manager_current(self._policy, self._record, _validated_policy=self._policy)
        self._start_current()
        self._attempted = self._submitting = True  # Consume BEFORE connect/call.
        try:
            with WorkManagerConnection(self._policy) as manager:
                require(work_manager_registered_identity_matches(manager.identity(), self._claim['managerIdentity']))
                return manager.start_registered(self)
        finally: self._submitting = False

    def close(self):
        require(type(self) is RegisteredWorkSubmission)
        if self._closed: return
        self._closed = True
        process = self._process; self._process = None
        if process is not None: process.close()

    def __enter__(self):
        try:
            self._local_current(); return self
        except BaseException:
            self.close(); raise

    def __exit__(self, *ignored): self.close()


def work_execution_submit(identifier):
    with RegisteredWorkSubmission.prepare(identifier) as submission:
        job = submission.submit()
    print(json.dumps({'executionId': identifier, 'submission': 'attempted', 'job': job,
                      'launchAuthority': False, 'reaped': False}))


def work_execution_native_failure_summary(error, action):
    """Bounded coordinates only; never error text, traceback rendering or locals."""
    require(action in {'worker', 'finalize'} and isinstance(error, BaseException))
    engine = Path(__file__)
    generation = engine.parent.parent.parent
    source = generation.name
    work_execution_identifier(source)
    require(engine == INSTALL / 'agent-runtime' / source / 'shell/lib/agent-runtime.py')
    names = {'agent-runtime.py', 'registered-blocked-owner.py', 'registered-work-native.py',
             *[name for _, name in REGISTERED_ARTIFACT_MODULES]}
    accepted = {str(engine.parent / name): name.removesuffix('.py') for name in names}
    classes = {'Denied', 'Held', 'Refused', 'RuntimeError', 'PermissionError', 'FileNotFoundError',
               'TypeError', 'KeyError', 'ValueError', 'AssertionError', 'OSError', 'TimeoutError',
               'MemoryError', 'RecursionError', 'WorkResourceError', 'WorkChildConstructionError',
               'WorkChildCleanupPending', 'SystemExit', 'KeyboardInterrupt'}
    label = type(error).__name__
    result = {'schema': 1, 'kind': 'registered-native-failure-diagnostic/v1',
              'engineSourceSha256': source, 'action': action,
              'exceptionClass': label if label in classes else 'OtherBaseException',
              'frames': [], 'unclassifiedFrames': 0, 'framesTruncated': False,
              'messagePublished': False, 'localsPublished': False, 'diagnosticOnly': True,
              'outcomeOrReleaseProved': False}
    trace = error.__traceback__
    count = 0
    while trace is not None and count < 64:
        count += 1
        name = accepted.get(trace.tb_frame.f_code.co_filename)
        number = trace.tb_lineno
        if name is not None and type(number) is int and 0 < number < 2**31:
            result['frames'].append({'source': name, 'line': number})
            if len(result['frames']) > 16:
                result['frames'].pop(0)
                result['framesTruncated'] = True
        else:
            result['unclassifiedFrames'] += 1
        trace = trace.tb_next
    result['framesTruncated'] = result['framesTruncated'] or trace is not None
    if isinstance(error, OSError) and type(error.errno) is int and error.errno in {
            1, 2, 5, 6, 9, 11, 12, 13, 16, 17, 20, 21, 22, 24, 28, 30, 32, 38, 40, 110, 111, 116}:
        result['errno'] = error.errno
    return result


def work_execution_native_failure_record(identifier, nonce, action, error):
    """One root-private diagnostic, separate from all execution authority records."""
    require(os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0)
            and 'SUDO_UID' not in os.environ and sys.flags.isolated and not sys.flags.optimize)
    require(all(Path('/proc/self', name).read_text().split() == ['0', '0', '4294967295']
                for name in ('uid_map', 'gid_map')))
    work_execution_identifier(identifier)
    work_execution_identifier(nonce)
    require(action in {'worker', 'finalize'} and sys.argv == [str(Path(__file__)),
            'work-execution-' + action, identifier, nonce])
    result = work_execution_native_failure_summary(error, action)
    result.update(executionId=identifier, writerPid=os.getpid())
    raw = encoded(result)
    require(len(raw) <= 16384)
    directory = POLICY.parent / 'work-execution-diagnostics'
    ensure_dir(directory, mode=0o700)
    path = directory / (identifier + '.' + action + '.json')
    require(not os.path.lexists(path), 'original native diagnostic already exists')
    publish(path, raw, 0o600, gid=0)


def work_execution_native_dispatch(identifier, nonce, action):
    """The unchanged native entry runs once; failure diagnostics grant no retry."""
    try:
        return work_execution_native_entry(identifier, nonce, action)
    except Exception as error:
        try:
            work_execution_native_failure_record(identifier, nonce, action, error)
        except BaseException:
            # An unavailable diagnostic cannot hide a failure or print secrets.
            pass
        raise SystemExit(1) from None


def work_execution_native_entry(identifier, nonce, action):
    """Only exact root manager worker/finalizer argv, never sudo caller input."""
    work_execution_identifier(identifier); work_execution_identifier(nonce)
    require(action in {'worker', 'finalize'} and os.getresuid() == (0, 0, 0)
            and os.getresgid() == (0, 0, 0) and 'SUDO_UID' not in os.environ)
    if action == 'finalize':
        if _registered_artifact_record_header(identifier):
            return registered_artifact_native_for_finalize(identifier, nonce).finalize(identifier, nonce)
        return registered_work_native_for_finalize(identifier, nonce).finalize(identifier, nonce)
    policy = work_execution_policy()
    engine = INSTALL / 'agent-runtime' / policy['sourceSha256'] / 'shell/lib/agent-runtime.py'
    require(sys.argv == [str(engine), 'work-execution-' + action, identifier, nonce],
            'only exact immutable manager engine argv is admitted')
    with work_execution_lock(identifier):
        record, intent_sha, phase = work_execution_record(identifier)
        claim = work_manager_claim_shape(work_execution_json(
            work_execution_paths(identifier)[0] / 'manager' / (identifier + '.json')))
        require(claim['schema'] == 3 and claim['executionId'] == identifier
                and claim['intentSha256'] == intent_sha and claim['submissionNonce'] == nonce
                and claim['manager']['sourceSha256'] == policy['sourceSha256']
                and sys.argv == (claim['manager']['worker'][2:] if action == 'worker' else
                    claim['properties']['ExecStopPost']['value'][0][1][2:]))
    adapter = registered_artifact_native() if record['schema'] == 4 else registered_work_native()
    return adapter.worker(identifier, nonce)


def work_execution_invocation_shape(value, claim):
    """Immutable observation data only; never a recoverable process handle or lease."""
    require(type(value) is dict and set(value) == {'schema', 'executionId', 'intentSha256',
        'reservationSha256', 'submissionNonce', 'runtimeSourceSha256', 'managerIdentity',
        'managerIdentitySha256', 'bootId', 'unit', 'worker', 'cgroup', 'observation', 'deadlineMonotonicUSec'})
    require(type(value['schema']) is int and value['schema'] == 1 and claim['schema'] == 3)
    require(value['reservationSha256'] == hashlib.sha256(encoded(claim)).hexdigest()
            and value['runtimeSourceSha256'] == claim['manager']['sourceSha256'])
    for key in ('executionId', 'intentSha256', 'submissionNonce', 'managerIdentity', 'managerIdentitySha256',
                'bootId', 'unit', 'deadlineMonotonicUSec'):
        require(encoded(value[key]) == encoded(claim[key]))
    worker = value['worker']; require(type(worker) is dict and set(worker) == {'uid', 'pid', 'birth'})
    require(type(worker['uid']) is int and worker['uid'] == 0 and type(worker['pid']) is int and 1 < worker['pid'] < 2**31
            and type(worker['birth']) is str and re.fullmatch(re.escape(value['bootId']) + ':[0-9]{1,24}', worker['birth']))
    work_manager_unit_observation(claim, value['observation'])
    require(value['observation']['snapshot']['mainPid'] == worker['pid'])
    group = value['cgroup']
    require(type(group) is dict and set(group) == {'schema', 'path', 'bootId', 'namespace', 'root', 'slice', 'group'}
            and type(group['schema']) is int and group['schema'] == 1
            and group['path'] == '/system.slice/' + claim['unit'] and group['bootId'] == claim['bootId'])
    for label in ('namespace', 'root', 'slice', 'group'):
        inode = group[label]
        require(type(inode) is dict and set(inode) == {'device', 'inode'}
                and type(inode['device']) is int and inode['device'] >= 0
                and type(inode['inode']) is int and inode['inode'] > 0)
    require(group['root']['device'] == group['slice']['device'] == group['group']['device'])
    require(len(encoded(value)) <= WORK_EXECUTION_BYTES)
    return value


def work_execution_invocation_claim(identifier, nonce):
    """Future fixed worker's self observation. No CLI, child, Start or live authority.

    Locks protect journal revisions; all daemon/manager IPC occurs unlocked.
    An interrupted publication retains immutable evidence, never a retry grant.
    """
    work_execution_identifier(nonce)
    policy = work_execution_policy(); require(policy['schema'] == 4)
    with work_execution_lock(identifier):
        record, intent_sha, phase = work_execution_record(identifier)
        require(record['schema'] in {3, 4} and phase is not None and
                (phase['schema'], phase['phase']) in {(2, 'pending-submission'), (3, 'invocation-observed')})
        root = work_execution_paths(identifier)[0]
        data = work_execution_read(root / 'manager' / (identifier + '.json'))
        claim = work_manager_claim_shape(json.loads(data, object_pairs_hook=unique_object))
        require(claim['schema'] == 3 and data == encoded(claim)
                and hashlib.sha256(data).hexdigest() == phase['reservationSha256']
                and claim['submissionNonce'] == nonce and claim['executionId'] == identifier
                and claim['intentSha256'] == intent_sha and claim['baseManagerSha256'] == record['managerSha256']
                and claim['bootId'] == record['bootId']
                and claim['deadlineMonotonicUSec'] <= int(record['deadlineMonotonic'] * 1_000_000))
        require(sys.argv == claim['manager']['worker'][2:], 'only the exact fixed worker may observe itself')
    # Current context is evidence at this point, not a lease valid forever after
    # returning. Later worker/protection owners must obtain their own authority.
    work_execution_manager_current(policy, record)
    with WorkProcessHandle(os.getpid()) as worker, WorkManagerConnection(policy) as manager:
        birth = worker.observe(); require(birth[0] == 0)
        with WorkCgroupHandle(identifier, worker) as group:
            binding = group.observe(worker)
            observation = manager.unit_snapshot(claim)
            work_manager_unit_observation(claim, observation)
            work_manager_readback(claim, observation['snapshot'])
            require(observation['snapshot']['mainPid'] == worker.pid == os.getpid()
                    and work_manager_registered_identity_matches(manager.identity(), claim['managerIdentity']))
            work_execution_manager_current(policy, record)
            require(worker.observe() == birth and group.observe(worker) == binding)
            invocation = {'schema': 1, 'reservationSha256': phase['reservationSha256'],
                'runtimeSourceSha256': claim['manager']['sourceSha256'],
                **{key: claim[key] for key in ('executionId', 'intentSha256', 'submissionNonce', 'managerIdentity',
                    'managerIdentitySha256', 'bootId', 'unit', 'deadlineMonotonicUSec')},
                'worker': {'uid': 0, 'pid': worker.pid, 'birth': birth[1]}, 'cgroup': binding, 'observation': observation}
            work_execution_invocation_shape(invocation, claim)
            invocation_sha = hashlib.sha256(encoded(invocation)).hexdigest()
            observed = {'schema': 3, 'executionId': identifier, 'intentSha256': intent_sha,
                'reservationSha256': phase['reservationSha256'], 'invocationSha256': invocation_sha,
                'phase': 'invocation-observed', 'sequence': 2}
            def local_current(expected_phase):
                fresh_record, fresh_sha, fresh_phase = work_execution_record(identifier)
                require((fresh_record, fresh_sha, fresh_phase) == (record, intent_sha, expected_phase),
                        'execution revision changed during invocation observation')
                require(work_execution_policy() == policy and work_execution_boot() == record['bootId']
                        and work_admission(record['request']['admissionId']) == record['admission']
                        and time.time() < record['request']['deadline']
                        and int(time.monotonic()*1_000_000) < claim['deadlineMonotonicUSec'])
                require(worker.observe() == birth and group.observe(worker) == binding)
            with work_execution_lock(identifier):
                local_current(phase)
                destination = root / 'invocations'; ensure_dir(destination, mode=0o700)
                publish(destination / (identifier + '.json'), encoded(invocation), 0o600)
                local_current(phase)
                if phase['schema'] == 3: require(phase == observed)
                work_execution_phase(identifier, intent_sha, observed)
                replace_published(work_execution_paths(identifier)[2], encoded(observed),
                                  hashlib.sha256(encoded(phase)).hexdigest())
                local_current(observed)
            # A final remote failure leaves only observation evidence, never a
            # terminal or active assertion. Cancellation can win at every wait.
            require(work_manager_registered_identity_matches(manager.identity(), claim['managerIdentity']))
            with work_execution_lock(identifier):
                local_current(observed)
                print(json.dumps({**work_execution_observation(identifier, record, intent_sha, observed),
                                  'invocationSha256': invocation_sha, 'manager': 'invocation-observed'}))


def work_execution_shape(request):
    require(type(request) is dict and set(request) == {'schema', 'admissionId', 'generation', 'incarnation',
        'runtimeSourceSha256', 'artifactRequestSha256', 'artifactSha256', 'tools', 'entrypoint', 'cwd',
        'argv', 'environment', 'deadline'})
    require(type(request['schema']) is int and request['schema'] == 1)
    for key in ('admissionId', 'runtimeSourceSha256', 'artifactRequestSha256', 'artifactSha256'):
        require(type(request[key]) is str and re.fullmatch('[a-f0-9]{64}', request[key]))
    for key in ('generation', 'incarnation'):
        require(type(request[key]) is str and re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', request[key]))
    require(type(request['tools']) is dict and set(request['tools']) == set(TOOLS))
    require(all(type(v) is str and re.fullmatch('[a-f0-9]{64}', v) for v in request['tools'].values()))
    for key in ('entrypoint', 'cwd'):
        value = request[key]
        require(type(value) is str and 0 < len(value) <= 1024)
        if key == 'cwd' and value == '.': continue
        review_export_path(value, classify=False)
        require(str(Path(value)) == value)
    require(request['entrypoint'].endswith(('.js', '.cjs', '.mjs')))
    require(type(request['argv']) is list and len(request['argv']) <= 64)
    # Node options never precede the fixed script. This intent channel accepts
    # nonsecret tokens, not shell/SQL/URL input or arbitrary environment loaders.
    require(all(type(v) is str and re.fullmatch('[A-Za-z0-9_./:=@,+-]{1,256}', v)
                and '://' not in v and '..' not in Path(v).parts for v in request['argv']))
    require(type(request['environment']) is dict and request['environment'] == {'NODE_ENV': 'test', 'TZ': 'UTC'})
    require(type(request['deadline']) is int and request['deadline'] > 0)
    return request


def work_execution_read(path, limit=WORK_EXECUTION_BYTES, mode=0o600, *, parent=None, expected=None, gid=0):
    """Bounded root metadata only; never traverse a principal's private source."""
    path = immutable(path)
    require(type(gid) is int and (gid == 0 or mode == 0o440
            and checkout_provenance_path(path)
            and path.is_relative_to(INSTALL / 'checkout-receipts')
            and path.relative_to(INSTALL / 'checkout-receipts').parts[0] == str(gid)))
    require((parent is None and expected is None) or
            (type(parent) is int and parent >= 0 and type(expected) is os.stat_result))
    resources = SimpleNamespace(leaf=None)
    resources.leaf = os.open(path if parent is None else path.name,
                 os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    try:
        before = os.fstat(resources.leaf)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_gid == gid
                and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == mode and before.st_size <= limit)
        def identity(info):
            return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                    info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if expected is not None: require(identity(before) == identity(expected), 'execution metadata custody changed before read')
        data = work_read_regular_descriptor(resources.leaf, limit)
        after = os.fstat(resources.leaf)
        require(len(data) == before.st_size and len(data) <= limit and
                identity(before) == identity(after) and after.st_uid == 0 and after.st_gid == gid)
    except BaseException as error:
        try: work_close_descriptors(resources, ('leaf',))
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise
    work_close_descriptors(resources, ('leaf',))
    return data


def work_execution_json(path, limit=WORK_EXECUTION_BYTES, mode=0o600, *, parent=None, expected=None):
    return json.loads(work_execution_read(path, limit, mode, parent=parent, expected=expected), object_pairs_hook=unique_object)


def work_execution_identifier(identifier):
    require(type(identifier) is str and re.fullmatch('[a-f0-9]{64}', identifier))
    return identifier


def work_execution_paths(identifier, *, kind='registered'):
    identifier = work_execution_identifier(identifier)
    require(type(kind) is str and kind in {'registered', 'native-review'})
    root = POLICY.parent / ('work-executions' if kind == 'registered' else 'native-reviews')
    return root, root / (identifier + '.json'), root / 'phases' / (identifier + '.json')


def work_execution_operator(policy):
    require(os.getuid() == os.geteuid() == 0)
    if 'SUDO_UID' in os.environ: require(os.environ['SUDO_UID'] == str(policy['operatorUid']))


def work_lock_acquire(fd, *, deadline=None):
    require(deadline is None or type(deadline) in {int, float} and 0 < deadline < float('inf'))
    # Shared existing lock retry bound also survives a stopped test clock.
    for _ in range(1000):
        if deadline is not None: require(time.monotonic() < deadline, 'lock deadline exhausted')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if deadline is not None: require(time.monotonic() < deadline, 'lock deadline exhausted')
            return
        except BlockingIOError:
            time.sleep(0.01)
    raise Denied('execution intent lock unavailable')


@contextlib.contextmanager
def work_execution_lock(identifier, *, kind='registered', deadline=None):
    def budget():
        require(deadline is None or type(deadline) in {int, float}
                and 0 < deadline < float('inf') and time.monotonic() < deadline, 'lock deadline exhausted')
    budget()
    root, _, _ = work_execution_paths(identifier, kind=kind)
    for directory in (root, root / 'phases', root / 'locks'):
        budget(); ensure_dir(directory, mode=0o700); budget()
    # Every unresolved native allocation shares one original lock. Per-ID
    # locking would allow two distinct reservations to pass the empty scan.
    path = root / 'locks' / ('allocation.lock' if kind == 'native-review' else identifier + '.lock')
    publish(path, b'', 0o600); budget()
    fd = os.open(immutable(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        budget()
        original = checkout_input_fingerprint(os.fstat(fd))
        def current():
            budget()
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                    and info.st_size == 0 and checkout_input_fingerprint(info) == original
                    and checkout_input_fingerprint(immutable(path).lstat()) == original,
                    'execution lock original custody differs')
            budget()
        current()
        work_lock_acquire(fd, deadline=deadline)
        current()
        yield
        current()
    except BaseException as error:
        try: os.close(fd)
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise
    else: os.close(fd)


NATIVE_EXECUTION_PROGRESS = ('staging', 'unit-submission-pending', 'controller-bound', 'reserved',
    'create-pending', 'paused-bound', 'devices-bound', 'resume-pending', 'running')
NATIVE_EXECUTION_EVIDENCE = frozenset({'volumesSha256', 'managerClaimSha256', 'invocationSha256',
    'childSha256', 'daemonSha256', 'pausedSha256', 'devicesSha256', 'resumeSha256',
    'terminalSha256', 'releaseSha256'})


def work_execution_phase(identifier, intent_sha, phase, *, kind='registered', native_capability=None):
    """Validate closed phase DATA only; never issue a mutator/terminal permit."""
    require(type(kind) is str and kind in {'registered', 'native-review'})
    if kind == 'native-review':
        require(type(native_capability) is NativeReviewCapability)
        request = native_capability._current()
        work_execution_identifier(intent_sha)
        require(identifier == request['allocationId'])
        fields = {'schema', 'kind', 'allocationId', 'intentSha256', 'generation', 'componentSha256',
            'requestSha256', 'phase', 'sequence', 'previousPhaseSha256', 'progress', 'cancelRequested',
            'stopReason', 'terminalKind', 'evidence'}
        require(type(phase) is dict and set(phase) == fields
                and type(phase['schema']) is int and phase['schema'] == 2
                and phase['kind'] == 'native-review-phase'
                and phase['allocationId'] == identifier and phase['intentSha256'] == intent_sha
                and phase['generation'] == request['generation']
                and phase['componentSha256'] == request['componentSha256']
                and phase['requestSha256'] == hashlib.sha256(native_capability._request).hexdigest())
        sequence = phase['sequence']; progress = phase['progress']; name = phase['phase']
        require(type(sequence) is int and 0 <= sequence <= 16
                and type(progress) is int and 0 <= progress <= 8
                and type(name) is str and name in {*NATIVE_EXECUTION_PROGRESS, 'stopping', 'retained-unknown', 'terminal', 'released'}
                and type(phase['cancelRequested']) is bool)
        if sequence == 0:
            require(name == 'staging' and progress == 0 and phase['previousPhaseSha256'] is None
                    and phase['cancelRequested'] is False)
        else:
            work_execution_identifier(phase['previousPhaseSha256'])
            require(name != 'staging' and sequence >= progress)
        if name in NATIVE_EXECUTION_PROGRESS:
            require(NATIVE_EXECUTION_PROGRESS[progress] == name and phase['stopReason'] is None
                    and phase['cancelRequested'] is False)
        else:
            require(type(phase['stopReason']) is str
                    and phase['stopReason'] in {'cancel', 'deadline', 'failure', 'result', 'authority-change'}
                    and phase['cancelRequested'] == (phase['stopReason'] == 'cancel'))
        if name in {'terminal', 'released'}:
            require(phase['terminalKind'] == ('unstarted' if progress < 4 else 'original-target'))
        else: require(phase['terminalKind'] is None)
        evidence = phase['evidence']
        require(type(evidence) is dict and set(evidence) == NATIVE_EXECUTION_EVIDENCE)
        required = set()
        for step, keys in ((1, ('managerClaimSha256',)), (2, ('invocationSha256',)), (3, ('volumesSha256',)),
                (4, ('childSha256', 'daemonSha256')), (5, ('pausedSha256',)), (6, ('devicesSha256',)),
                (7, ('resumeSha256',))):
            if progress >= step: required.update(keys)
        if name in {'terminal', 'released'}: required.add('terminalSha256')
        if name == 'released': required.add('releaseSha256')
        for key, value in evidence.items():
            if key in required: work_execution_identifier(value)
            else: require(value is None, 'premature native phase evidence')
        return phase
    require(native_capability is None)
    if type(phase) is dict and type(phase.get('schema')) is int and phase['schema'] == 5:
        return registered_artifact_native().validate_phase(identifier, intent_sha, phase)
    if type(phase) is dict and type(phase.get('schema')) is int and phase['schema'] == 4:
        return registered_work_native().validate_phase(identifier, intent_sha, phase)
    require(type(phase) is dict and type(phase.get('schema')) is int and phase['schema'] in {1, 2, 3})
    require(set(phase) == {'schema', 'executionId', 'intentSha256', 'phase', 'sequence'} |
            ({'reservationSha256'} if phase['schema'] >= 2 else set()) |
            ({'invocationSha256'} if phase['schema'] == 3 else set()))
    require(phase['executionId'] == identifier
            and phase['intentSha256'] == intent_sha and type(phase['sequence']) is int and type(phase['phase']) is str)
    allowed = {1: {('prepared', 0), ('cancelled', 1)},
               2: {('pending-submission', 1), ('cancelling', 2)},
               3: {('invocation-observed', 2), ('cancelling', 3)}}[phase['schema']]
    require((phase['phase'], phase['sequence']) in allowed,
            'live execution phases require the owning descendant supervisor')
    if phase['schema'] >= 2:
        work_execution_identifier(phase['reservationSha256'])
        data = work_execution_read(work_execution_paths(identifier)[0] / 'manager' / (identifier + '.json'))
        claim = work_manager_claim_shape(json.loads(data, object_pairs_hook=unique_object))
        require(claim['schema'] == 3 and data == encoded(claim)
                and hashlib.sha256(data).hexdigest() == phase['reservationSha256']
                and claim['executionId'] == identifier and claim['intentSha256'] == intent_sha)
        if phase['schema'] == 3:
            work_execution_identifier(phase['invocationSha256'])
            data = work_execution_read(work_execution_paths(identifier)[0] / 'invocations' / (identifier + '.json'))
            value = work_execution_invocation_shape(json.loads(data, object_pairs_hook=unique_object), claim)
            require(data == encoded(value) and hashlib.sha256(data).hexdigest() == phase['invocationSha256'])
    return phase


def _work_execution_native_intent(capability):
    require(type(capability) is NativeReviewCapability)
    request = capability._current(); manifest = capability._context['manifest']
    return {'schema': 1, 'kind': 'native-review-intent', 'request': request,
        'requestSha256': hashlib.sha256(capability._request).hexdigest(),
        'policySha256': capability._policy_sha, 'producerSha256': manifest['producer']['sha256'],
        'helperSha256': manifest['helper']['sha256'], 'firmwareSha256': manifest['firmware']['sha256']}


def _work_execution_native_adjacent(previous, proposed):
    """Closed metadata adjacency only, never a terminal or backend permit."""
    require(proposed['sequence'] == previous['sequence'] + 1
            and proposed['previousPhaseSha256'] == hashlib.sha256(encoded(previous)).hexdigest())
    fixed = {'schema', 'kind', 'allocationId', 'intentSha256', 'generation', 'componentSha256', 'requestSha256'}
    require(all(previous[key] == proposed[key] for key in fixed))
    require(not previous['cancelRequested'] or proposed['cancelRequested'])
    require(all(proposed['evidence'][key] == value for key, value in previous['evidence'].items() if value is not None))
    before, after = previous['phase'], proposed['phase']
    if before in NATIVE_EXECUTION_PROGRESS and after in NATIVE_EXECUTION_PROGRESS:
        require(proposed['progress'] == previous['progress'] + 1)
    else:
        allowed = ((before in NATIVE_EXECUTION_PROGRESS and after in {'stopping', 'retained-unknown'})
            or (before == 'stopping' and after == 'retained-unknown')
            or (before == 'retained-unknown' and after == 'stopping')
            or (before in {'stopping', 'retained-unknown'} and after == 'terminal'
                and previous['progress'] in {1, 2, 3}))
        require(allowed and proposed['progress'] == previous['progress'], 'native phase cannot reset or release')
        if previous['stopReason'] is not None: require(proposed['stopReason'] == previous['stopReason'])


NATIVE_VOLUME_FINGERPRINT = ('device', 'inode', 'uid', 'gid', 'mode', 'nlink', 'size', 'mtimeNS', 'ctimeNS')
# Exact header of the already signature/hash-admitted noble-20260926 image.
# QEMU v8.2.2 docs/interop/qcow2.txt: fixed v3/default compression, no backing,
# encryption, snapshots or feature bits. This never substitutes for full SHA.
NATIVE_VOLUME_QCOW_HEADER = bytes.fromhex(
    '514649fb000000030000000000000000000000000000001000000000e0000000'
    '0000000000000007000000000003000000000000000100000000000100000000'
    '0000000000000000000000000000000000000000000000000000000000000000'
    '00000004000000700000000000000000')


def _work_execution_native_unsubmitted_shape(capability, intent_sha, value, phase):
    """Never-submitted terminal DATA; only the original submitter can issue it."""
    request = capability._current()
    require(type(value) is dict and set(value) == {'schema', 'kind', 'allocationId', 'intentSha256',
        'requestSha256', 'componentSha256', 'managerClaimSha256', 'submitterBindingSha256', 'stopReason', 'startAttempted'}
        and type(value['schema']) is int and value['schema'] == 1
        and value['kind'] == 'native-review-unsubmitted-terminal'
        and value['allocationId'] == request['allocationId'] and value['intentSha256'] == intent_sha
        and value['requestSha256'] == hashlib.sha256(capability._request).hexdigest()
        and value['componentSha256'] == request['componentSha256']
        and value['managerClaimSha256'] == phase['evidence']['managerClaimSha256']
        and value['stopReason'] == phase['stopReason'] == 'cancel'
        and value['startAttempted'] is False
        and phase['progress'] == 1 and phase['phase'] == 'terminal'
        and phase['terminalKind'] == 'unstarted')
    work_execution_identifier(value['submitterBindingSha256'])
    return value


def _work_execution_native_keeper_terminal_shape(capability, intent_sha, value, phase, claim, invocation):
    """Closed retired-keeper DATA, never reconstruction or release authority."""
    request = capability._current()
    fields = {'schema', 'kind', 'allocationId', 'intentSha256', 'requestSha256', 'componentSha256',
        'managerClaimSha256', 'submitterBindingSha256', 'invocationSha256', 'stopReason',
        'originalBinding', 'originalBindingSha256', 'observerBinding', 'observerBindingSha256',
        'scopeBinding', 'scopeBindingSha256', 'originalProcessReaped', 'originalScopeRetired',
        'backendAdmitted', 'volumeReleaseAuthorized'}
    if phase['progress'] == 3:
        fields |= {'childObservation', 'childObservationSha256', 'childObserverBinding', 'childObserverBindingSha256', 'originalChildReaped'}
    require(type(value) is dict and set(value) == fields and type(value['schema']) is int and value['schema'] == phase['progress'] - 1
            and value['kind'] == 'native-review-retired-keeper-terminal'
            and phase['phase'] == 'terminal' and phase['progress'] in {2, 3} and phase['terminalKind'] == 'unstarted'
            and value['intentSha256'] == intent_sha
            and all(value[key] == request[key] for key in ('allocationId', 'componentSha256'))
            and value['requestSha256'] == hashlib.sha256(capability._request).hexdigest()
            and value['managerClaimSha256'] == phase['evidence']['managerClaimSha256'] == hashlib.sha256(encoded(claim)).hexdigest()
            and value['submitterBindingSha256'] == claim['submitterBindingSha256']
            and value['invocationSha256'] == phase['evidence']['invocationSha256'] == hashlib.sha256(encoded(invocation)).hexdigest()
            and value['stopReason'] == phase['stopReason']
            and value['stopReason'] in {'cancel', 'deadline', 'failure', 'authority-change'}
            and value['originalProcessReaped'] is True and value['originalScopeRetired'] is True
            and value['backendAdmitted'] is False and value['volumeReleaseAuthorized'] is False)
    require(encoded(value['originalBinding']) == encoded(invocation['processBinding'])
            and value['originalBindingSha256'] == invocation['processBindingSha256'])
    observer = WorkProcessHandle._decode_transfer(encoded(value['observerBinding']), value['observerBindingSha256'])
    original = invocation['processBinding']
    require(set(observer) == set(original) and all(observer[key] == original[key] for key in original if key != 'observer')
            and observer['observer'] == str(claim['submitterBinding']['pid'])
            and observer['observer'] != str(original['pid']))
    require(hashlib.sha256(encoded(value['scopeBinding'])).hexdigest() == value['scopeBindingSha256'])
    WorkCgroupHandle._controller_record_shape(value['scopeBinding'], capability, claim, invocation, observer)
    if phase['progress'] == 3:
        child = _work_execution_native_child_shape(capability, claim, invocation, phase, value['childObservation'])
        external = WorkProcessHandle._decode_transfer(encoded(value['childObserverBinding']), value['childObserverBindingSha256'])
        require(value['originalChildReaped'] is True
                and hashlib.sha256(encoded(child)).hexdigest() == value['childObservationSha256']
                and external['observer'] == str(claim['submitterBinding']['pid'])
                and encoded({**external, 'observer': child['processBinding']['observer']}) == encoded(child['processBinding']))
    return value


def _work_execution_native_volume_shape(capability, intent_sha, value):
    """Closed source/inode provenance DATA; never reconstruct a ready owner."""
    intent = _work_execution_native_intent(capability); request = intent['request']
    require(type(value) is dict and set(value) == {'schema', 'kind', 'allocationId', 'intentSha256',
        'requestSha256', 'componentSha256', 'producerSha256', 'artifactReceiptSha256', 'directory', 'files'}
        and type(value['schema']) is int and value['schema'] == 1 and value['kind'] == 'native-review-volumes')
    require(value['intentSha256'] == intent_sha and value['requestSha256'] == intent['requestSha256']
            and value['producerSha256'] == intent['producerSha256']
            and all(value[key] == request[key] for key in ('allocationId', 'componentSha256', 'artifactReceiptSha256')))
    directory = value['directory']
    require(type(directory) is dict and set(directory) == {'device', 'inode', 'mode', 'uid', 'gid'}
            and all(type(v) is int and 0 <= v < 2**64 for v in directory.values())
            and directory['inode'] > 0 and directory['mode'] == stat.S_IFDIR | 0o700
            and directory['uid'] == directory['gid'] == 0)
    files = value['files']; require(type(files) is dict and set(files) == {'disk.qcow2', 'seed.iso'})
    for name, source, access, sha_key, limit in (
            ('disk.qcow2', 'noble-server-cloudimg-amd64.img', 'read-write', 'imageSha256', 2 * 1024**3),
            ('seed.iso', 'seed.iso', 'read-only', 'seedSha256', 32 * 1024**2)):
        row = files[name]
        require(type(row) is dict and set(row) == {'admittedInputName', 'inputSha256', 'inputSize', 'access', 'initialFingerprint'}
                and row['admittedInputName'] == source and row['inputSha256'] == request[sha_key]
                and row['access'] == access and type(row['inputSize']) is int and 0 < row['inputSize'] <= limit)
        fingerprint = row['initialFingerprint']
        require(type(fingerprint) is dict and set(fingerprint) == set(NATIVE_VOLUME_FINGERPRINT)
                and all(type(v) is int and 0 <= v < 2**64 for v in fingerprint.values())
                and fingerprint['device'] == directory['device'] and fingerprint['inode'] > 0
                and fingerprint['mode'] == stat.S_IFREG | 0o600 and fingerprint['uid'] == fingerprint['gid'] == 0
                and fingerprint['nlink'] == 1 and fingerprint['size'] == row['inputSize'])
    return value


def _work_execution_native_manager_shape(capability, intent_sha, value):
    intent = _work_execution_native_intent(capability); request = intent['request']
    require(type(value) is dict and set(value) == {'schema', 'kind', 'allocationId', 'intentSha256',
        'requestSha256', 'componentSha256', 'policySha256', 'bootId', 'contract', 'managerIdentity', 'managerIdentitySha256',
        'submitterBinding', 'submitterBindingSha256'}
        and type(value['schema']) is int and value['schema'] == 1 and value['kind'] == 'native-review-manager-claim')
    require(value['intentSha256'] == intent_sha and value['requestSha256'] == intent['requestSha256']
            and value['policySha256'] == intent['policySha256']
            and all(value[key] == request[key] for key in ('allocationId', 'componentSha256', 'bootId')))
    process = WorkProcessHandle._decode_transfer(encoded(value['submitterBinding']), value['submitterBindingSha256'])
    require(process['identity'][0] == 0 and process['bootId'] == request['bootId']
            and process['observer'] == str(process['pid']))
    for name in ('uid_map', 'gid_map'):
        require(process['context'][name].split() == ['0', '0', '4294967295'])
    for name in ('pid', 'user'):
        require([process['context'][name]['device'], process['context'][name]['inode']] == capability._namespace[name])
    contract = value['contract']
    require(type(contract) is dict and type(contract.get('claimedMonotonicUSec')) is int
            and encoded(contract) == encoded(native_review_manager_contract(capability, contract['claimedMonotonicUSec'])))
    identity = work_manager_identity_shape(value['managerIdentity'])
    require(identity['bootId'] == request['bootId'] and identity['busctlSha256'] == capability._tool_bindings['busctl']['sha256']
            and re.fullmatch(r'255\.4(?:[ +~\-][^\x00-\x1f\x7f]*)?', identity['managerVersion'])
            and value['managerIdentitySha256'] == hashlib.sha256(encoded(identity)).hexdigest())
    require(len(encoded(value)) <= WORK_EXECUTION_BYTES)
    return value


def _work_execution_native_invocation_shape(capability, intent_sha, claim, value):
    _work_execution_native_manager_shape(capability, intent_sha, claim)
    require(type(value) is dict and set(value) == {'schema', 'kind', 'allocationId', 'intentSha256',
        'requestSha256', 'componentSha256', 'managerClaimSha256', 'controller', 'processBinding', 'processBindingSha256'}
        and type(value['schema']) is int and value['schema'] == 1 and value['kind'] == 'native-review-invocation')
    request = capability.request()
    require(value['intentSha256'] == intent_sha and value['requestSha256'] == claim['requestSha256']
            and all(value[key] == request[key] for key in ('allocationId', 'componentSha256'))
            and value['managerClaimSha256'] == hashlib.sha256(encoded(claim)).hexdigest())
    process = WorkProcessHandle._decode_transfer(encoded(value['processBinding']), value['processBindingSha256'])
    require(process['identity'][0] == 0 and process['bootId'] == request['bootId']
            and process['observer'] == str(process['pid']))
    for name in ('uid_map', 'gid_map'):
        require(process['context'][name].split() == ['0', '0', '4294967295'])
    for name in ('pid', 'user'):
        require([process['context'][name]['device'], process['context'][name]['inode']] == capability._namespace[name])
    observed = value['controller']; contract = claim['contract']
    unit, names = native_review_unit_definition(capability, 'keeper', contract=contract)
    require(type(observed) is dict and set(observed) == {'schema', 'kind', 'allocationId', 'domainId', 'unit',
        'managerIdentity', 'invocationId', 'values'} and type(observed['schema']) is int and observed['schema'] == 1
        and observed['kind'] == 'keeper' and observed['allocationId'] == request['allocationId']
        and observed['domainId'] is None and observed['unit'] == unit
        and encoded(observed['managerIdentity']) == encoded(claim['managerIdentity']))
    values = observed['values']
    require(type(values) is dict and set(values) == names and values['Id'] == unit and values['Transient'] is True
            and values['ActiveState'] == 'active' and values['SubState'] == 'running'
            and type(values['MainPID']) is int and values['MainPID'] == process['pid']
            and values['ControlGroup'] == '/system.slice/' + unit)
    invocation = values['InvocationID']
    require(type(invocation) is list and len(invocation) == 16
            and all(type(v) is int and 0 <= v <= 255 for v in invocation)
            and bytes(invocation).hex() == observed['invocationId'] != '0' * 32)
    for name, variant in contract['properties'].items():
        require(encoded(values[name]) == encoded(variant['value']))
    start, active = values['ExecMainStartTimestampMonotonic'], values['ActiveEnterTimestampMonotonic']
    require(type(start) is int and type(active) is int and contract['claimedMonotonicUSec'] <= start <= active
            <= contract['claimedMonotonicUSec'] + WORK_MANAGER_START_USEC
            and active + contract['properties']['RuntimeMaxUSec']['value']
                + contract['properties']['TimeoutStopUSec']['value'] <= request['deadlineMonotonicUSec'])
    require(len(encoded(value)) <= WORK_EXECUTION_BYTES)
    return value


def _work_execution_native_child_shape(capability, claim, invocation, phase, value):
    """Keeper-observed inert child DATA, never a Rust self-frame or owner."""
    require(type(value) is dict and 'processBinding' in value and 'processBindingSha256' in value)
    process = WorkProcessHandle._decode_transfer(encoded(value['processBinding']), value['processBindingSha256'])
    request = capability._current(); parent = invocation['processBinding']
    expected = {'schema': 1, 'kind': 'native-review-child-observation',
        **{key: request[key] for key in ('allocationId', 'generation', 'componentSha256')},
        'requestSha256': hashlib.sha256(capability._request).hexdigest(),
        'managerClaimSha256': hashlib.sha256(encoded(claim)).hexdigest(),
        'invocationSha256': hashlib.sha256(encoded(invocation)).hexdigest(),
        'volumesSha256': phase['evidence']['volumesSha256'],
        'processBinding': process, 'processBindingSha256': hashlib.sha256(encoded(process)).hexdigest(),
        'backendAdmitted': False, 'terminalAuthority': False, 'volumeReleaseAuthorized': False}
    require(encoded(value) == encoded(expected) and phase['progress'] == 3
            and phase['phase'] in {'reserved', 'stopping', 'retained-unknown', 'terminal'}
            and process['observer'] == str(parent['pid'])
            and process['pid'] not in {parent['pid'], claim['submitterBinding']['pid']}
            and process['identity'][0] == 0 and process['bootId'] == request['bootId']
            and encoded(process['context']) == encoded(parent['context']))
    return value


def _work_execution_native_backend_shape(capability, claim, invocation, phase, value):
    """Closed original-attempt DATA; never reconstruct a child, manager or socket."""
    require(type(value) is dict and set(value) == {'child', 'daemon'} and 4 <= phase['progress'] <= 8)
    # Retain the exact progress3 child observation. This projection is solely
    # for its DATA grammar and is never submitted to a phase mutator.
    reserved = dict(phase, phase='reserved', progress=3)
    child = _work_execution_native_child_shape(capability, claim, invocation, reserved, value['child'])
    daemon = value['daemon']; request = capability._current()
    require(type(daemon) is dict and set(daemon) == {'observation', 'listener', 'configuration', 'publicDependencies'})
    observation = daemon['observation']
    require(type(observation) is dict and set(observation) == {'schema', 'kind', 'allocationId', 'generation',
        'componentSha256', 'brokerSourceSha256', 'requestSha256', 'controllerInvocationSha256', 'association',
        'daemon', 'processBinding', 'processBindingSha256', 'executable', 'context', 'socketPath',
        'endpointAuthenticated', 'backendAdmitted'} and type(observation['schema']) is int and observation['schema'] == 1
        and observation['kind'] == 'native-review-daemon-observation'
        and all(observation[key] == request[key] for key in ('allocationId','generation','componentSha256','brokerSourceSha256'))
        and observation['requestSha256'] == hashlib.sha256(capability._request).hexdigest()
        and observation['controllerInvocationSha256'] == hashlib.sha256(encoded(invocation)).hexdigest()
        and observation['association'] == 'numeric-mainpid-repeated-original-unit-data-only'
        and observation['endpointAuthenticated'] is observation['backendAdmitted'] is False)
    process = WorkProcessHandle._decode_transfer(encoded(observation['processBinding']), observation['processBindingSha256'])
    require(process['identity'][0] == 0 and process['bootId'] == request['bootId']
        and process['pid'] not in {child['processBinding']['pid'], invocation['processBinding']['pid'], claim['submitterBinding']['pid']}
        and process['observer'] == str(invocation['processBinding']['pid'])
        and encoded(process['context']) == encoded(invocation['processBinding']['context']))
    listener = daemon['listener']; config = daemon['configuration']; public = daemon['publicDependencies']
    require(type(listener) is dict and set(listener) == {'schema','kind','daemonObservationSha256','pidfdUnitComparison',
        'socketCapture','descriptor','socket','listenerIdentityVerified','connectedEndpointAuthenticated','backendAdmitted'}
        and type(listener['schema']) is int and listener['schema'] == 1 and listener.get('kind') == 'native-review-daemon-listener'
        and listener.get('daemonObservationSha256') == hashlib.sha256(encoded(observation)).hexdigest()
        and listener.get('listenerIdentityVerified') is True and listener.get('connectedEndpointAuthenticated') is False
        and listener.get('backendAdmitted') is False)
    require(type(config) is dict and set(config) == {'files','rootCapture','hooksAbsent','currentConfigurationOnly',
        'loadedConfigurationAuthenticated','connectedEndpointAuthenticated','backendAdmitted'}
        and set(config['files']) == {'libvirtd.conf','qemu.conf','libvirt.conf'}
        and config['currentConfigurationOnly'] is True and config['loadedConfigurationAuthenticated'] is False
        and config['connectedEndpointAuthenticated'] is config['backendAdmitted'] is False)
    require(type(public) is dict and set(public) == {'schema','kind','allocationId','generation','componentSha256',
        'brokerSourceSha256','requestSha256','invocationSha256','libvirtBinding','profileSha256','rootCapture','ancestors','files',
        'runtimeClosureAuthenticated','loadedLibraryAuthenticated','childReadGrantsAdded','backendAdmitted'}
        and type(public['schema']) is int and public['schema'] == 1
        and all(public[key] is False for key in ('runtimeClosureAuthenticated','loadedLibraryAuthenticated','childReadGrantsAdded','backendAdmitted'))
        and public.get('kind') == 'native-review-public-dependencies'
        and public.get('allocationId') == request['allocationId'] and public.get('generation') == request['generation']
        and public.get('componentSha256') == request['componentSha256']
        and public.get('requestSha256') == hashlib.sha256(capability._request).hexdigest()
        and public.get('invocationSha256') == hashlib.sha256(encoded(invocation)).hexdigest()
        and public.get('profileSha256') == hashlib.sha256(encoded(NATIVE_REVIEW_PUBLIC_ELF)).hexdigest())
    require(phase['evidence']['childSha256'] == hashlib.sha256(encoded(child)).hexdigest()
        and phase['evidence']['daemonSha256'] == hashlib.sha256(encoded(daemon)).hexdigest()
        and len(encoded(value)) <= WORK_EXECUTION_BYTES)
    return value


def _work_execution_native_record(identifier, capability, *, child=False):
    expected = _work_execution_native_intent(capability)
    require(identifier == expected['request']['allocationId'])
    root, path, phase_path = work_execution_paths(identifier, kind='native-review')
    held = SimpleNamespace(root=None, phases=None, history=None, allocation=None, volumes=None, requests=None,
                          manager=None, invocations=None, terminals=None, children=None, backends=None)
    names = ('backends', 'children', 'terminals', 'invocations', 'manager', 'requests', 'volumes', 'allocation', 'history', 'phases', 'root')
    observed = {}
    def directory_current(fd, path):
        info = os.fstat(fd); named = immutable(path).lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) == 0o700
                and (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid) ==
                    (named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid))
    def read(path, parent, *, original_request=False):
        before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        key = parent, path.name; fingerprint = checkout_input_fingerprint(before)
        require(key not in observed or observed[key] == fingerprint, 'native metadata original replaced')
        observed[key] = fingerprint
        data = work_execution_read(path, parent=parent, expected=before)
        require(checkout_input_fingerprint(before) == checkout_input_fingerprint(
            os.stat(path.name, dir_fd=parent, follow_symlinks=False)), 'native metadata named original changed')
        value = json.loads(data, object_pairs_hook=unique_object)
        require(data == (capability._request if original_request else encoded(value)), 'native metadata must be canonical')
        return value, data
    try:
        held.root = review_open_directory(immutable(root), 0); directory_current(held.root, root)
        held.phases = os.open('phases', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.root)
        directory_current(held.phases, root / 'phases')
        record, raw = read(path, held.root)
        require(raw == encoded(expected), 'native immutable intent differs')
        intent_sha = hashlib.sha256(raw).hexdigest()
        held.requests = os.open('requests', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.root)
        directory_current(held.requests, root / 'requests')
        read(root / 'requests' / path.name, held.requests, original_request=True)
        phase, phase_raw = read(phase_path, held.phases)
        work_execution_phase(identifier, intent_sha, phase, kind='native-review', native_capability=capability)
        if phase['progress'] >= 1:
            held.manager = os.open('manager', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.root)
            directory_current(held.manager, root / 'manager')
            claim, claim_raw = read(root / 'manager' / path.name, held.manager)
            _work_execution_native_manager_shape(capability, intent_sha, claim)
            require(hashlib.sha256(claim_raw).hexdigest() == phase['evidence']['managerClaimSha256'])
        if phase['progress'] >= 2:
            held.invocations = os.open('invocations', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.root)
            directory_current(held.invocations, root / 'invocations')
            invocation, invocation_raw = read(root / 'invocations' / path.name, held.invocations)
            _work_execution_native_invocation_shape(capability, intent_sha, claim, invocation)
            require(hashlib.sha256(invocation_raw).hexdigest() == phase['evidence']['invocationSha256'])
        if child or phase['phase'] == 'terminal' and phase['progress'] == 3:
            require(phase['progress'] == 3)
            held.children = os.open('children', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.root)
            directory_current(held.children, root / 'children')
            observation, _ = read(root / 'children' / path.name, held.children)
            _work_execution_native_child_shape(capability, claim, invocation, phase, observation)
        if phase['progress'] >= 4:
            held.backends = os.open('backends', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.root)
            directory_current(held.backends, root / 'backends')
            backend, _ = read(root / 'backends' / path.name, held.backends)
            _work_execution_native_backend_shape(capability, claim, invocation, phase, backend)
        if phase['phase'] in {'terminal', 'released'}:
            require(phase['phase'] == 'terminal' and phase['progress'] in {1, 2, 3},
                    'native terminal requires implemented original evidence owner')
            held.terminals = os.open('terminals', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.root)
            directory_current(held.terminals, root / 'terminals')
            terminal, terminal_raw = read(root / 'terminals' / path.name, held.terminals)
            if phase['progress'] == 1:
                _work_execution_native_unsubmitted_shape(capability, intent_sha, terminal, phase)
            else:
                _work_execution_native_keeper_terminal_shape(capability, intent_sha, terminal, phase, claim, invocation)
                if phase['progress'] == 3: require(encoded(terminal['childObservation']) == encoded(observation))
            require(hashlib.sha256(terminal_raw).hexdigest() == phase['evidence']['terminalSha256']
                    and terminal['submitterBindingSha256'] == claim['submitterBindingSha256'])
        if phase['progress'] >= 3:
            held.volumes = os.open('volumes', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.root)
            directory_current(held.volumes, root / 'volumes')
            volume, volume_raw = read(root / 'volumes' / path.name, held.volumes)
            _work_execution_native_volume_shape(capability, intent_sha, volume)
            require(hashlib.sha256(volume_raw).hexdigest() == phase['evidence']['volumesSha256'])
        previous = None; history_entries = None
        held.history = os.open('history', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.root)
        directory_current(held.history, root / 'history')
        try:
            held.allocation = os.open(identifier, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.history)
        except FileNotFoundError: require(phase['sequence'] == 0, 'native phase history missing')
        else:
            directory_current(held.allocation, root / 'history' / identifier)
            entries = os.listdir(held.allocation)
            history_entries = set(entries)
            expected_entries = {str(sequence) + '.json' for sequence in range(phase['sequence'])}
            interrupted = str(phase['sequence']) + '.json'
            require(len(entries) <= 17 and history_entries in (expected_entries, expected_entries | {interrupted}),
                    'unexpected or incomplete native phase history')
            for sequence in range(phase['sequence']):
                value, _ = read(root / 'history' / identifier / (str(sequence) + '.json'), held.allocation)
                work_execution_phase(identifier, intent_sha, value, kind='native-review', native_capability=capability)
                require(value['sequence'] == sequence)
                if previous is not None: _work_execution_native_adjacent(previous, value)
                previous = value
            if previous is not None: _work_execution_native_adjacent(previous, phase)
            if interrupted in history_entries:
                require(read(root / 'history' / identifier / interrupted, held.allocation)[1] == phase_raw,
                        'interrupted native predecessor differs from exact current phase')
            require(set(os.listdir(held.allocation)) == history_entries)
            directory_current(held.allocation, root / 'history' / identifier)
        directory_current(held.history, root / 'history')
        require(read(path, held.root)[1] == raw and read(phase_path, held.phases)[1] == phase_raw,
                'native intent or phase changed during observation')
        directory_current(held.phases, root / 'phases'); directory_current(held.root, root)
        directory_current(held.requests, root / 'requests')
        if held.volumes is not None: directory_current(held.volumes, root / 'volumes')
        if held.manager is not None: directory_current(held.manager, root / 'manager')
        if held.invocations is not None: directory_current(held.invocations, root / 'invocations')
        if held.terminals is not None: directory_current(held.terminals, root / 'terminals')
        if held.children is not None: directory_current(held.children, root / 'children')
        if held.backends is not None: directory_current(held.backends, root / 'backends')
        if history_entries is not None: require(set(os.listdir(held.allocation)) == history_entries)
        else:
            try: os.stat(identifier, dir_fd=held.history, follow_symlinks=False)
            except FileNotFoundError: pass
            else: raise Denied('native history appeared during absence observation')
        for (parent, name), fingerprint in observed.items():
            require(checkout_input_fingerprint(os.stat(name, dir_fd=parent, follow_symlinks=False)) == fingerprint,
                    'native original metadata changed after read')
    except BaseException as error:
        try: work_close_descriptors(held, names)
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise
    work_close_descriptors(held, names)
    return (record, intent_sha, phase, observation) if child else (record, intent_sha, phase)


def _work_execution_native_empty(directory, expected):
    """Bounded original private namespace scan; no cleanup or adoption."""
    held = SimpleNamespace(fd=None)
    try:
        held.fd = review_open_directory(immutable(directory), 0)
        before = os.fstat(held.fd)
        require(before.st_uid == before.st_gid == 0 and stat.S_IMODE(before.st_mode) == 0o700)
        entries = os.listdir(held.fd)
        require(len(entries) <= 256 and set(entries) == expected,
                'unresolved, orphan or incomplete native allocation blocks admission')
        after = immutable(directory).lstat()
        require((before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid) ==
                (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid)
                and set(os.listdir(held.fd)) == expected, 'native allocation namespace changed')
    except BaseException as error:
        try: work_close_descriptors(held, ('fd',))
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise
    work_close_descriptors(held, ('fd',))


def _work_execution_native_durable(path, expected):
    """Exact same-row durability readback; never retry an external effect."""
    held = SimpleNamespace(parent=None, file=None)
    try:
        held.parent = review_open_directory(immutable(path.parent), 0)
        parent = os.fstat(held.parent)
        require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == parent.st_gid == 0
                and stat.S_IMODE(parent.st_mode) == 0o700)
        before = os.stat(path.name, dir_fd=held.parent, follow_symlinks=False)
        held.file = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=held.parent)
        info = os.fstat(held.file); original = checkout_input_fingerprint(info)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and info.st_size <= WORK_EXECUTION_BYTES and original == checkout_input_fingerprint(before))
        require(work_execution_read(path, parent=held.parent, expected=before) == expected)
        require(checkout_input_fingerprint(os.stat(path.name, dir_fd=held.parent, follow_symlinks=False)) == original)
        require(work_read_regular_descriptor(held.file, WORK_EXECUTION_BYTES) == expected)
        os.fsync(held.file); os.fsync(held.parent)
        require(checkout_input_fingerprint(os.fstat(held.file)) == original
                and checkout_input_fingerprint(os.stat(path.name, dir_fd=held.parent, follow_symlinks=False)) == original)
        named = immutable(path.parent).lstat()
        require((named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid) ==
                (parent.st_dev, parent.st_ino, parent.st_mode, parent.st_uid, parent.st_gid))
    except BaseException as error:
        try: work_close_descriptors(held, ('file', 'parent'))
        except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
        raise
    work_close_descriptors(held, ('file', 'parent'))


def work_execution_native_reserve(capability):
    """Reserve only immutable root intent. No unit/child/backend is started.

    A partial intent, unknown allocation or surviving stage blocks admission.
    There is deliberately no automatic crash reconstruction or release here.
    """
    intent = _work_execution_native_intent(capability)
    capability._before_mutation()
    identifier = intent['request']['allocationId']
    root, path, phase_path = work_execution_paths(identifier, kind='native-review')
    with work_execution_lock(identifier, kind='native-review'):
        capability._before_mutation()
        for directory in (root / 'history', root / 'requests', STATE / 'native-reviews', STATE / 'native-reviews/volumes'):
            ensure_dir(directory, mode=0o700)
        # Include orphan volume/staging namespaces, not just complete intents.
        _work_execution_native_empty(STATE / 'native-reviews', {'volumes'})
        _work_execution_native_empty(STATE / 'native-reviews/volumes', set())
        _work_execution_native_empty(root / 'locks', {'allocation.lock'})
        _work_execution_native_empty(root / 'history', set())
        existing = path.exists() or path.is_symlink()
        _work_execution_native_empty(root, {'phases', 'locks', 'history', 'requests'} | ({path.name} if existing else set()))
        _work_execution_native_empty(root / 'phases', {path.name} if existing else set())
        _work_execution_native_empty(root / 'requests', {path.name} if existing else set())
        if existing:
            record, intent_sha, phase = work_execution_record(identifier, kind='native-review', native_capability=capability)
            require(phase['phase'] == 'staging' and phase['sequence'] == 0)
        else:
            raw = encoded(intent); intent_sha = hashlib.sha256(raw).hexdigest()
            phase = {'schema': 2, 'kind': 'native-review-phase', 'allocationId': identifier,
                'intentSha256': intent_sha, 'generation': intent['request']['generation'],
                'componentSha256': intent['request']['componentSha256'], 'requestSha256': intent['requestSha256'],
                'phase': 'staging', 'sequence': 0, 'previousPhaseSha256': None, 'progress': 0,
                'cancelRequested': False, 'stopReason': None, 'terminalKind': None,
                'evidence': dict.fromkeys(NATIVE_EXECUTION_EVIDENCE)}
            work_execution_phase(identifier, intent_sha, phase, kind='native-review', native_capability=capability)
            # If interrupted between these writes, missing phase remains blocking.
            publish(root / 'requests' / path.name, capability._request, 0o600)
            publish(path, raw, 0o600); publish(phase_path, encoded(phase), 0o600)
            record = intent
        _work_execution_native_durable(path, encoded(record))
        _work_execution_native_durable(phase_path, encoded(phase))
        _work_execution_native_durable(root / 'requests' / path.name, capability._request)
        return record, intent_sha, phase


def _work_execution_native_cas(capability, expected_phase_sha, proposed, *, _volumes=None, _submission=None, _controller=None, _terminal=None, _backend=None):
    """Internal original-owner persistence only. No public phase setter.

    Fixed controller owners must establish the corresponding original evidence
    before invoking this primitive. Returning DATA never executes/retries a
    manager/backend operation or grants release authority.
    """
    intent = _work_execution_native_intent(capability)
    identifier = intent['request']['allocationId']; work_execution_identifier(expected_phase_sha)
    # Forward progress remains disabled until each fixed evidence owner and
    # actual typed controller binding is integrated. Hash DATA is insufficient.
    require(type(proposed) is dict and type(proposed.get('phase')) is str)
    owners = sum(value is not None for value in (_volumes, _submission, _controller, _terminal, _backend))
    require(owners <= 1)
    if not owners: require(proposed['phase'] in {'stopping', 'retained-unknown'})
    elif _volumes is not None:
        require(type(_volumes) is NativeReviewVolumes and _volumes._capability is capability
                and _volumes._copy_phase_sha == expected_phase_sha and proposed['phase'] == 'reserved')
    elif _submission is not None:
        require(type(_submission) is NativeReviewSubmission and _submission._capability is capability
                and _submission._phase_sha == expected_phase_sha and proposed['phase'] == 'unit-submission-pending')
    elif _controller is not None:
        require(type(_controller) is NativeReviewController and _controller._capability is capability
                and _controller._phase_sha == expected_phase_sha and proposed['phase'] == 'controller-bound')
    elif _backend is not None:
        require(type(_backend) is WorkBlockedChild and _backend._native_backend_mode
            and _backend._native_controller._capability is capability
            and _backend._native_controller._backend_child is _backend and _backend._native_bound
            and _backend._native_backend_attempted and not _backend._native_connect_attempted
            and not _backend.closed and not _backend.cleanup_done
            and _backend._native_backend_phase_sha == expected_phase_sha and proposed['phase'] == 'create-pending')
    else:
        require(type(_terminal) is NativeReviewSubmission and _terminal._capability is capability
                and _terminal._prepared and _terminal._attempted and not _terminal._submitting
                and not _terminal._closed and proposed['phase'] == 'terminal'
                and (proposed.get('progress') == 1 and _terminal._cancelled
                     or proposed.get('progress') in {2, 3} and not _terminal._cancelled and _terminal._controller_scope_sealed))
    with work_execution_lock(identifier, kind='native-review'):
        record, intent_sha, previous = work_execution_record(identifier, kind='native-review', native_capability=capability)
        work_execution_phase(identifier, intent_sha, proposed, kind='native-review', native_capability=capability)
        root, _, phase_path = work_execution_paths(identifier, kind='native-review')
        raw = encoded(proposed)
        source = None
        def source_row():
            if _backend is not None: return source._native_backend_evidence()
            return source._terminal_evidence(proposed) if _terminal is not None else source.evidence()
        if _volumes is not None:
            volume = _volumes.evidence()
            _work_execution_native_volume_shape(capability, intent_sha, volume)
            require(proposed['progress'] == 3 and proposed['sequence'] == 3
                    and proposed['evidence']['volumesSha256'] == hashlib.sha256(encoded(volume)).hexdigest())
            source = _volumes; evidence = volume; category = 'volumes'; progress = 3
        elif _submission is not None:
            evidence = _submission.evidence()
            _work_execution_native_manager_shape(capability, intent_sha, evidence)
            require(proposed['progress'] == proposed['sequence'] == 1
                    and proposed['evidence']['managerClaimSha256'] == hashlib.sha256(encoded(evidence)).hexdigest())
            source = _submission; category = 'manager'; progress = 1
        elif _controller is not None:
            evidence = _controller.evidence()
            _work_execution_native_invocation_shape(capability, intent_sha, _controller._claim, evidence)
            require(proposed['progress'] == proposed['sequence'] == 2
                    and proposed['evidence']['invocationSha256'] == hashlib.sha256(encoded(evidence)).hexdigest())
            source = _controller; category = 'invocations'; progress = 2
        elif _backend is not None:
            evidence = _backend._native_backend_evidence()
            _work_execution_native_backend_shape(capability, _backend._native_controller._claim,
                json.loads(_backend._native_controller._invocation_bytes), proposed, evidence)
            require(proposed['progress'] == proposed['sequence'] == 4)
            source = _backend; category = 'backends'; progress = 4
        elif _terminal is not None:
            evidence = _terminal._terminal_evidence(proposed)
            if proposed['progress'] == 1:
                _work_execution_native_unsubmitted_shape(capability, intent_sha, evidence, proposed)
            else:
                _work_execution_native_keeper_terminal_shape(capability, intent_sha, evidence, proposed,
                    _terminal.evidence(), json.loads(_terminal._controller_invocation))
            require(proposed['evidence']['terminalSha256'] == hashlib.sha256(encoded(evidence)).hexdigest()
                    and evidence['managerClaimSha256'] == previous['evidence']['managerClaimSha256'])
            source = _terminal; category = 'terminals'; progress = proposed['progress']
        if encoded(previous) == raw:
            # prepare() never returns an owner after an uncertain publication.
            # A new prepare must not mint submission authority from equal DATA,
            # even for the same actor and monotonic timestamp.
            require(_submission is None, 'native submission already claimed')
            # The original caller may have lost publication/fsync ACK. Prove
            # exact-row durability, but do not run its side effect a second time.
            require(proposed['previousPhaseSha256'] == expected_phase_sha)
            _work_execution_native_durable(phase_path, raw)
            if source is not None:
                require(encoded(source_row()) == encoded(evidence))
                if _terminal is not None:
                    _work_execution_native_durable(root / category / (identifier + '.json'), encoded(evidence))
                    require(encoded(source_row()) == encoded(evidence))
            return previous
        require(hashlib.sha256(encoded(previous)).hexdigest() == expected_phase_sha, 'stale native phase CAS')
        _work_execution_native_adjacent(previous, proposed)
        if source is not None:
            if _terminal is not None:
                require(previous['phase'] in {'stopping', 'retained-unknown'} and previous['progress'] == progress
                        and previous['stopReason'] == proposed['stopReason'])
            else:
                require(previous['phase'] == NATIVE_EXECUTION_PROGRESS[progress - 1]
                        and previous['progress'] == previous['sequence'] == progress - 1)
            ensure_dir(root / category, mode=0o700)
            publish(root / category / (identifier + '.json'), encoded(evidence), 0o600)
            _work_execution_native_durable(root / category / (identifier + '.json'), encoded(evidence))
            require(encoded(source_row()) == encoded(evidence))
        if proposed['phase'] in NATIVE_EXECUTION_PROGRESS: capability._before_mutation()
        history = root / 'history' / identifier
        ensure_dir(history, mode=0o700)
        publish(history / (str(previous['sequence']) + '.json'), encoded(previous), 0o600)
        if source is not None: require(encoded(source_row()) == encoded(evidence))
        replace_published(phase_path, raw, expected_phase_sha)
        if source is not None: require(encoded(source_row()) == encoded(evidence))
        _work_execution_native_durable(phase_path, raw)
        require(work_execution_record(identifier, kind='native-review', native_capability=capability)[2] == proposed)
        if source is not None: require(encoded(source_row()) == encoded(evidence))
        return proposed


class NativeReviewSubmission:
    """One original root submission owner; never reconstruct from a claim."""
    def __init__(self, *args, **kwargs):
        raise Denied('native submission requires original source and manager custody')

    @classmethod
    def prepare(cls, capability):
        require(type(capability) is NativeReviewCapability)
        capability._before_mutation()
        result = object.__new__(cls)
        result._process = None; result._capability = capability
        result._closed = result._prepared = result._attempted = result._submitting = False
        result._cancelled = False
        result._controller_capture_attempted = result._controller_capture_sealed = False
        result._controller_process = result._controller_terminal = None
        result._controller_binding = result._controller_invocation = None
        result._controller_scope_attempted = result._controller_scope_sealed = False
        result._controller_scope = result._controller_scope_terminal = result._controller_scope_binding = None
        result._controller_finish_evidence = None
        result._child_capture_attempted = False
        result._volume_capture_attempted = result._volume_capture_sealed = False
        result._volume_handles = SimpleNamespace(parent=None, directory=None, disk=None, seed=None)
        result._volume_record = None
        result._child_process = result._child_terminal = result._child_observation = result._child_binding = None
        try:
            result._process = WorkProcessHandle(os.getpid())
            result._birth = result._process.observe(); require(result._birth[0] == 0)
            WorkProcessHandle._filesystem(result._process.pidfd, 0x50494446)
            require(len(os.listdir('/proc/self/task')) == 1)
            request = capability.request()
            _, intent_sha, previous = work_execution_record(request['allocationId'], kind='native-review', native_capability=capability)
            require(previous['phase'] == 'staging' and previous['sequence'] == previous['progress'] == 0)
            result._phase_sha = hashlib.sha256(encoded(previous)).hexdigest()
            with WorkManagerConnection.for_native_review(capability) as manager: identity = manager.identity()
            contract = native_review_manager_contract(capability, int(time.monotonic() * 1_000_000))
            binding = result._process.transfer_binding()
            claim = {'schema': 1, 'kind': 'native-review-manager-claim', 'allocationId': request['allocationId'],
                'intentSha256': intent_sha, 'requestSha256': hashlib.sha256(capability._request).hexdigest(),
                'componentSha256': request['componentSha256'], 'policySha256': capability._policy_sha,
                'bootId': request['bootId'], 'contract': contract, 'managerIdentity': identity,
                'managerIdentitySha256': hashlib.sha256(encoded(identity)).hexdigest(),
                'submitterBinding': json.loads(binding), 'submitterBindingSha256': hashlib.sha256(binding).hexdigest()}
            _work_execution_native_manager_shape(capability, intent_sha, claim)
            result._claim_bytes = encoded(claim)
            proposed = json.loads(encoded(previous))
            proposed.update(phase='unit-submission-pending', progress=1, sequence=1, previousPhaseSha256=result._phase_sha)
            proposed['evidence']['managerClaimSha256'] = hashlib.sha256(result._claim_bytes).hexdigest()
            _work_execution_native_cas(capability, result._phase_sha, proposed, _submission=result)
            result._prepared = True
            return result
        except BaseException as error:
            try: result.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    def _local_current(self):
        self._capability._current()
        require(not self._closed and self._process is not None and self._process.pid == os.getpid()
                and self._process.observe() == self._birth and len(os.listdir('/proc/self/task')) == 1,
                'original native submitter differs')

    def evidence(self):
        self._local_current()
        value = json.loads(self._claim_bytes, object_pairs_hook=unique_object)
        _work_execution_native_manager_shape(self._capability, value['intentSha256'], value)
        require(self._process.transfer_binding() == encoded(value['submitterBinding']),
                'original native submitter binding differs')
        return value

    def submit(self):
        require(self._prepared and not self._attempted and not self._submitting and not self._cancelled)
        self._local_current(); self._capability._before_mutation()
        claim = self.evidence()
        _work_execution_native_start_window(self._capability, claim)
        _, _, phase = work_execution_record(claim['allocationId'], kind='native-review', native_capability=self._capability)
        require(phase['phase'] == 'unit-submission-pending'
                and phase['evidence']['managerClaimSha256'] == hashlib.sha256(self._claim_bytes).hexdigest())
        self._attempted = self._submitting = True  # Consume BEFORE connect/call; never retry uncertain ACK.
        try:
            with WorkManagerConnection.for_native_review(self._capability, claim['managerIdentity']) as manager:
                return manager.start_native(self)
        finally: self._submitting = False

    def capture_controller(self):
        """One live acquisition by the original submitter, never PID recovery.

        Authenticate the original running unit and sealed self binding before
        opening its PIDFS/proc handles, then compare every object/birth/context
        fact and authenticate again. Failed acquisition cannot be retried;
        acquired originals stay attached until explicit close. No scope or
        terminal authority is granted by this process-only observation.
        """
        require(type(self) is NativeReviewSubmission and self._prepared and self._attempted
                and not self._cancelled and not self._closed and not self._submitting
                and self._process is not None and self._process.pid == os.getpid()
                and not self._controller_capture_attempted)
        self._controller_capture_attempted = True
        cap = self._capability; deadline = cap._operation_deadline()
        def current():
            require(time.monotonic() < deadline, 'controller capture deadline exhausted')
            self._local_current()
            require(time.monotonic() < deadline, 'controller capture deadline exhausted')
        current(); request = cap._before_mutation(); claim = self.evidence(); current()
        _, intent_sha, phase = work_execution_record(request['allocationId'], kind='native-review', native_capability=cap)
        current()
        require(phase['phase'] in {'controller-bound', 'reserved'} and phase['progress'] in {2, 3}
                and phase['evidence']['managerClaimSha256'] == hashlib.sha256(self._claim_bytes).hexdigest())
        root = work_execution_paths(request['allocationId'], kind='native-review')[0]
        raw = work_execution_read(root / 'invocations' / (request['allocationId'] + '.json')); current()
        invocation = _work_execution_native_invocation_shape(cap, intent_sha, claim,
            json.loads(raw, object_pairs_hook=unique_object))
        require(raw == encoded(invocation) and hashlib.sha256(raw).hexdigest() == phase['evidence']['invocationSha256'])
        original = invocation['processBinding']
        require(original['pid'] != self._process.pid, 'controller observer must be external')
        expected = NativeManagerObservation._capture(cap, invocation['controller']); current()
        with WorkManagerConnection.for_native_review(cap, claim['managerIdentity'], deadline=deadline) as manager:
            observed = manager.native_snapshot('keeper', contract=claim['contract'], expected=expected)
            current()
            # This is the sole initial lookup, performed only while the exact
            # authenticated original is live. Never reopen it after failure.
            self._controller_process = WorkProcessHandle(original['pid'], deadline=deadline)
            process = self._controller_process; current()
            captured = process.transfer_binding(); current()
            actual = json.loads(captured)
            require(all(actual[key] == original[key] for key in original if key != 'observer')
                    and set(actual) == set(original)
                    and process.observe() == tuple(original['identity'])
                    and process.cgroup() == invocation['controller']['values']['ControlGroup'],
                    'original controller process binding differs')
            current()
            manager.native_snapshot('keeper', contract=claim['contract'], expected=observed)
            current()
            require(process.transfer_binding() == captured, 'original controller changed during capture')
            _, _, final = work_execution_record(request['allocationId'], kind='native-review', native_capability=cap)
            current()
            require(final['phase'] in {'controller-bound', 'reserved'} and final['progress'] in {2, 3}
                    and final['evidence']['invocationSha256'] == hashlib.sha256(raw).hexdigest()
                    and final['evidence']['managerClaimSha256'] == hashlib.sha256(self._claim_bytes).hexdigest())
            process.observe(); current()
        current()
        self._controller_binding = captured; self._controller_invocation = raw
        result = self._controller_observation_data()
        current()
        self._controller_capture_sealed = True
        return result

    def _captured_controller_current(self):
        require(self._controller_capture_sealed and self._controller_process is not None)
        self._local_current()
        process = self._controller_process
        require(process.boot == work_execution_boot()
                and encoded(process._transfer_snapshot()) == self._controller_binding,
                'retained original controller handles differ')
        self._local_current()

    def _controller_observation_data(self):
        invocation = json.loads(self._controller_invocation)
        return {'schema': 1, 'kind': 'native-review-controller-observer',
            **{key: invocation[key] for key in ('allocationId', 'requestSha256', 'componentSha256', 'managerClaimSha256')},
            'invocationSha256': hashlib.sha256(self._controller_invocation).hexdigest(),
            'originalBinding': invocation['processBinding'],
            'originalBindingSha256': invocation['processBindingSha256'],
            'observerBinding': json.loads(self._controller_binding),
            'observerBindingSha256': hashlib.sha256(self._controller_binding).hexdigest(),
            'scopeRetirementProven': False, 'terminalAuthority': False}

    def controller_observation(self):
        """Retained process association DATA, never unit/scope retirement."""
        self._captured_controller_current()
        return self._controller_observation_data()

    def controller_original_reaped(self):
        """Kernel retirement of the captured task only; no unit/release proof."""
        self._captured_controller_current()
        process = self._controller_process
        if self._controller_terminal is None:
            poll = select.poll(); poll.register(process.pidfd, select.POLLIN | select.POLLHUP)
            events = poll.poll(0)
            require(len(events) <= 1 and all(fd == process.pidfd and not flags & ~(select.POLLIN | select.POLLHUP)
                                            for fd, flags in events))
            if not events or not events[0][1] & select.POLLHUP: return False
            self._controller_terminal = WorkProcessHandle.from_transferred(self._controller_binding,
                hashlib.sha256(self._controller_binding).hexdigest(), pidfd=process.pidfd,
                procfd=process.procfd, rootfd=process.rootfd, mode='terminal')
        return self._controller_terminal.original_reaped()

    def _controller_scope_profile(self):
        return WorkCgroupHandle._controller_profile(self._capability, json.loads(self._claim_bytes),
            json.loads(self._controller_invocation), json.loads(self._controller_binding))

    def capture_controller_scope(self):
        """Capture only the fixed original keeper cgroup, once while live."""
        require(type(self) is NativeReviewSubmission and self._controller_capture_sealed
                and not self._controller_scope_attempted and not self._closed
                and self._process is not None and self._process.pid == os.getpid())
        self._controller_scope_attempted = True
        cap = self._capability; deadline = cap._operation_deadline()
        def current():
            require(time.monotonic() < deadline, 'keeper scope capture deadline exhausted')
            self._captured_controller_current(); self._controller_process.observe()
            require(time.monotonic() < deadline, 'keeper scope capture deadline exhausted')
        current(); cap._before_mutation(); claim = self.evidence(); current()
        invocation = json.loads(self._controller_invocation)
        expected = NativeManagerObservation._capture(cap, invocation['controller']); current()
        with WorkManagerConnection.for_native_review(cap, claim['managerIdentity'], deadline=deadline) as manager:
            observed = manager.native_snapshot('keeper', contract=claim['contract'], expected=expected); current()
            scope = WorkCgroupHandle._for_native_controller(self, deadline)
            current(); raw = scope.transfer_binding(); current()
            manager.native_snapshot('keeper', contract=claim['contract'], expected=observed); current()
            require(scope.transfer_binding() == raw, 'original keeper scope changed during capture'); current()
            _, _, phase = work_execution_record(claim['allocationId'], kind='native-review', native_capability=cap)
            current()
            require(phase['phase'] in {'controller-bound', 'reserved'} and phase['progress'] in {2, 3}
                    and phase['evidence']['invocationSha256'] == hashlib.sha256(self._controller_invocation).hexdigest())
        current()
        self._controller_scope_binding = raw; self._controller_scope_sealed = True
        return json.loads(raw)

    def controller_scope_original_retired(self):
        """Original keeper core retirement only, never terminal/release authority."""
        require(self._controller_scope_sealed and self._controller_scope is not None)
        if not self.controller_original_reaped(): return False
        if self._controller_scope_terminal is None:
            self._controller_scope_terminal = WorkCgroupHandle._from_controller_terminal(self)
        return self._controller_scope_terminal.original_retired()

    def capture_child(self):
        """One live acquisition from the original keeper's custody ledger."""
        require(type(self) is NativeReviewSubmission and not self._child_capture_attempted
                and self._controller_scope_sealed and not self._closed)
        self._child_capture_attempted = True
        cap = self._capability; deadline = cap._operation_deadline(); claim = self.evidence()
        def current():
            require(time.monotonic() < deadline, 'child capture deadline exhausted')
            self._captured_controller_current(); self._controller_process.observe()
            require(time.monotonic() < deadline, 'child capture deadline exhausted')
        current(); cap._before_mutation()
        _, _, phase, value = _work_execution_native_record(claim['allocationId'], cap, child=True); current()
        require(phase['phase'] == 'reserved' and value['invocationSha256'] == hashlib.sha256(self._controller_invocation).hexdigest())
        invocation = json.loads(self._controller_invocation)
        expected = NativeManagerObservation._capture(cap, invocation['controller']); current()
        with WorkManagerConnection.for_native_review(cap, claim['managerIdentity'], deadline=deadline) as manager:
            observed = manager.native_snapshot('keeper', contract=claim['contract'], expected=expected); current()
            self._child_process = WorkProcessHandle(value['processBinding']['pid'], deadline=deadline)
            process = self._child_process; current(); process.observe(); current()
            binding = process.transfer_binding(); current(); actual = json.loads(binding); original = value['processBinding']
            require(encoded({key: actual[key] for key in actual if key != 'observer'}) ==
                    encoded({key: original[key] for key in original if key != 'observer'})
                    and actual['observer'] == str(os.getpid()))
            group = process.cgroup(); current()
            require(group == invocation['controller']['values']['ControlGroup'])
            parents = re.findall(rb'^PPid:\s*([0-9]+)$', process._read('status'), re.MULTILINE); current()
            require(parents == [str(self._controller_process.pid).encode()], 'original child parent differs')
            process.observe(); current()
            manager.native_snapshot('keeper', contract=claim['contract'], expected=observed); current()
            final = _work_execution_native_record(claim['allocationId'], cap, child=True)
            require(final[2]['phase'] == 'reserved' and final[3] == value)
            process.observe(); current(); require(process.transfer_binding() == binding); current()
        current()
        self._child_binding = binding; self._child_observation = encoded(value)
        return json.loads(self._child_observation)

    def _volume_custody_current(self, *, deadline=None, live=False):
        """Observe retained pre-backend volumes; never delete or renew authority."""
        def budget():
            if deadline is not None: require(time.monotonic() < deadline, 'volume capture deadline exhausted')
        def probe(function, *args, **kwargs):
            budget(); value = function(*args, **kwargs); budget(); return value
        probe(self._captured_controller_current)
        if live: probe(self._controller_process.observe)
        cap = self._capability; claim = probe(self.evidence)
        _, _, phase = probe(work_execution_record, claim['allocationId'], kind='native-review', native_capability=cap)
        require(phase['progress'] == 3 and phase['phase'] in {'reserved', 'stopping', 'retained-unknown', 'terminal'}
                and (not live or phase['phase'] == 'reserved')
                and phase['evidence']['managerClaimSha256'] == hashlib.sha256(self._claim_bytes).hexdigest()
                and phase['evidence']['invocationSha256'] == hashlib.sha256(self._controller_invocation).hexdigest())
        root = work_execution_paths(claim['allocationId'], kind='native-review')[0]
        raw = probe(work_execution_read, root / 'volumes' / (claim['allocationId'] + '.json'))
        require(raw == self._volume_record and hashlib.sha256(raw).hexdigest() == phase['evidence']['volumesSha256'])
        value = json.loads(raw, object_pairs_hook=unique_object)
        _work_execution_native_volume_shape(cap, claim['intentSha256'], value)
        handles = self._volume_handles; path = cap._volume_path()
        if handles.parent is not None:
            parent = probe(NativeReviewVolumes._directory_binding, handles.parent)
            require(parent == self._volume_parent_binding)
            info = probe(lambda: immutable(path.parent).lstat())
            require(parent == {key: getattr(info, 'st_' + key) for key in ('mode', 'uid', 'gid')} |
                    {'device': info.st_dev, 'inode': info.st_ino})
        if handles.directory is not None:
            require(probe(NativeReviewVolumes._directory_binding, handles.directory) == value['directory'])
            info = probe(os.stat, path.name, dir_fd=handles.parent, follow_symlinks=False)
            require(value['directory'] == {'device': info.st_dev, 'inode': info.st_ino,
                    'mode': info.st_mode, 'uid': info.st_uid, 'gid': info.st_gid})
            require(set(probe(os.listdir, handles.directory)) == {'disk.qcow2', 'seed.iso'})
        for name, slot in (('disk.qcow2', 'disk'), ('seed.iso', 'seed')):
            fd = getattr(handles, slot)
            if fd is None: continue
            expected = tuple(value['files'][name]['initialFingerprint'][key] for key in NATIVE_VOLUME_FINGERPRINT)
            handles._directory = value['directory']
            probe(NativeReviewVolumes._file_current, handles, name, fd, expected)
            require(probe(fcntl.fcntl, fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
                    and not probe(os.get_inheritable, fd), 'observed volume access differs')
        probe(self._captured_controller_current)
        if live: probe(self._controller_process.observe)
        return value

    def capture_volume_custody(self):
        """One live original acquisition for later release integration, not release."""
        require(type(self) is NativeReviewSubmission and not self._volume_capture_attempted
                and self._controller_scope_sealed and not self._closed)
        self._volume_capture_attempted = True
        cap = self._capability; deadline = cap._operation_deadline()
        def probe(function, *args, **kwargs):
            cap._operation_deadline(deadline)
            value = function(*args, **kwargs)
            cap._operation_deadline(deadline)
            return value
        probe(self._captured_controller_current); probe(cap._before_mutation)
        claim = probe(self.evidence); invocation = json.loads(self._controller_invocation)
        _, _, phase = probe(work_execution_record, claim['allocationId'], kind='native-review', native_capability=cap)
        require(phase['phase'] == 'reserved' and phase['progress'] == 3)
        root = work_execution_paths(claim['allocationId'], kind='native-review')[0]
        raw = probe(work_execution_read, root / 'volumes' / (claim['allocationId'] + '.json'))
        require(hashlib.sha256(raw).hexdigest() == phase['evidence']['volumesSha256'])
        value = json.loads(raw, object_pairs_hook=unique_object)
        require(raw == encoded(value))
        probe(_work_execution_native_volume_shape, cap, claim['intentSha256'], value)
        self._volume_record = raw
        def current():
            self._volume_custody_current(deadline=deadline, live=True)
        expected = probe(NativeManagerObservation._capture, cap, invocation['controller'])
        with WorkManagerConnection.for_native_review(cap, claim['managerIdentity'], deadline=deadline) as manager:
            observed = manager.native_snapshot('keeper', contract=claim['contract'], expected=expected)
            current()
            handles = self._volume_handles; path = cap._volume_path()
            handles.parent = review_open_directory(immutable(path.parent), 0)
            self._volume_parent_binding = probe(NativeReviewVolumes._directory_binding, handles.parent)
            current()
            handles.directory = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=handles.parent)
            current()
            for name, slot in (('disk.qcow2', 'disk'), ('seed.iso', 'seed')):
                current()
                setattr(handles, slot, os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=handles.directory))
                current()
            manager.native_snapshot('keeper', contract=claim['contract'], expected=observed)
            current()
        current()
        self._volume_evidence = encoded({'schema': 1, 'kind': 'native-review-original-volume-observer',
            'managerClaimSha256': hashlib.sha256(self._claim_bytes).hexdigest(),
            'invocationSha256': hashlib.sha256(self._controller_invocation).hexdigest(),
            'volumesSha256': hashlib.sha256(raw).hexdigest(), 'volumeRecord': value,
            'backendAdmitted': False, 'terminalAuthority': False, 'volumeReleaseAuthorized': False})
        self._volume_capture_sealed = True
        return self.volume_custody_evidence()

    def volume_custody_evidence(self):
        require(self._volume_capture_sealed and not self._closed)
        self._volume_custody_current()
        value = json.loads(self._volume_evidence)
        self._volume_custody_current()
        return value

    def child_original_reaped(self):
        """Only the captured original child, never cached parent cleanup DATA."""
        self._captured_controller_current()
        require(self._child_observation is not None and self._child_process is not None)
        process = self._child_process
        require(encoded(process._transfer_snapshot()) == self._child_binding)
        if self._child_terminal is None:
            poll = select.poll(); poll.register(process.pidfd, select.POLLIN | select.POLLHUP)
            events = poll.poll(0)
            require(len(events) <= 1 and all(fd == process.pidfd and not flags & ~(select.POLLIN | select.POLLHUP)
                                            for fd, flags in events))
            if not events or not events[0][1] & select.POLLHUP: return False
            self._child_terminal = WorkProcessHandle.from_transferred(self._child_binding,
                hashlib.sha256(self._child_binding).hexdigest(), pidfd=process.pidfd,
                procfd=process.procfd, rootfd=process.rootfd, mode='terminal')
        return self._child_terminal.original_reaped()

    def _unsubmitted_terminal_evidence(self):
        require(self._prepared and self._cancelled and self._attempted and not self._submitting)
        claim = self.evidence()  # Original process and exact claim, not restored JSON.
        return {'schema': 1, 'kind': 'native-review-unsubmitted-terminal',
            **{key: claim[key] for key in ('allocationId', 'intentSha256', 'requestSha256', 'componentSha256',
                                          'submitterBindingSha256')},
            'managerClaimSha256': hashlib.sha256(self._claim_bytes).hexdigest(),
            'stopReason': 'cancel', 'startAttempted': False}

    def cancel_unsubmitted(self):
        """Terminal only for this original owner which never attempted Start.

        Consume local submission before observations/publication; failures may
        retry exact metadata durability but can never submit or release data.
        Running or uncertain Start attempts require original retirement proof.
        """
        require(type(self) is NativeReviewSubmission and self._prepared and not self._closed
                and not self._submitting and self._process is not None and self._process.pid == os.getpid())
        require(self._cancelled or not self._attempted, 'native Start already attempted or uncertain')
        self._cancelled = self._attempted = True
        evidence = self._unsubmitted_terminal_evidence()
        capability = self._capability; identifier = evidence['allocationId']
        _, _, row = work_execution_record(identifier, kind='native-review', native_capability=capability)
        require(row['progress'] == 1 and row['evidence']['managerClaimSha256'] == evidence['managerClaimSha256']
                and row['stopReason'] in {None, 'cancel'})
        if row['phase'] == 'unit-submission-pending':
            proposed = json.loads(encoded(row)); expected = hashlib.sha256(encoded(row)).hexdigest()
            proposed.update(phase='stopping', sequence=row['sequence'] + 1, previousPhaseSha256=expected,
                            stopReason='cancel', cancelRequested=True)
            row = _work_execution_native_cas(capability, expected, proposed)
        require(row['phase'] in {'stopping', 'retained-unknown', 'terminal'} and row['stopReason'] == 'cancel')
        if row['phase'] == 'terminal':
            proposed = row; expected = row['previousPhaseSha256']
        else:
            proposed = json.loads(encoded(row)); expected = hashlib.sha256(encoded(row)).hexdigest()
            proposed.update(phase='terminal', sequence=row['sequence'] + 1,
                            previousPhaseSha256=expected, terminalKind='unstarted')
            proposed['evidence']['terminalSha256'] = hashlib.sha256(encoded(evidence)).hexdigest()
        return _work_execution_native_cas(capability, expected, proposed, _terminal=self)

    def _terminal_retired(self, progress):
        return self.controller_scope_original_retired() and (progress == 2 or progress == 3 and self.child_original_reaped())

    def _terminal_evidence(self, proposed):
        if proposed['progress'] == 1: return self._unsubmitted_terminal_evidence()
        progress = proposed['progress']
        require(progress in {2, 3} and not self._cancelled and self._controller_scope_sealed)
        claim = self.evidence(); cap = self._capability
        require(self._terminal_retired(progress), 'original task/core retirement unconfirmed')
        record = (_work_execution_native_record(claim['allocationId'], cap, child=True) if progress == 3 else
                  work_execution_record(claim['allocationId'], kind='native-review', native_capability=cap))
        current = record[2]
        if progress == 3:
            require(encoded(record[3]) == self._child_observation)
            root = work_execution_paths(claim['allocationId'], kind='native-review')[0]
            _work_execution_native_durable(root / 'children' / (claim['allocationId'] + '.json'), self._child_observation)
        require(current['progress'] == progress and current['phase'] in {'stopping', 'retained-unknown', 'terminal'}
                and current['stopReason'] == proposed['stopReason']
                and current['evidence']['managerClaimSha256'] == proposed['evidence']['managerClaimSha256']
                and current['evidence']['invocationSha256'] == proposed['evidence']['invocationSha256'],
                'original pre-child terminal phase changed')
        if proposed['stopReason'] == 'deadline':
            require(int(time.monotonic() * 1_000_000) >= cap.request()['deadlineMonotonicUSec'])
        invocation = json.loads(self._controller_invocation)
        value = {'schema': progress - 1, 'kind': 'native-review-retired-keeper-terminal',
            **{key: claim[key] for key in ('allocationId', 'intentSha256', 'requestSha256', 'componentSha256',
                                          'submitterBindingSha256')},
            'managerClaimSha256': hashlib.sha256(self._claim_bytes).hexdigest(),
            'invocationSha256': hashlib.sha256(self._controller_invocation).hexdigest(),
            'stopReason': proposed['stopReason'], 'originalBinding': invocation['processBinding'],
            'originalBindingSha256': invocation['processBindingSha256'],
            'observerBinding': json.loads(self._controller_binding),
            'observerBindingSha256': hashlib.sha256(self._controller_binding).hexdigest(),
            'scopeBinding': json.loads(self._controller_scope_binding),
            'scopeBindingSha256': hashlib.sha256(self._controller_scope_binding).hexdigest(),
            'originalProcessReaped': True, 'originalScopeRetired': True,
            'backendAdmitted': False, 'volumeReleaseAuthorized': False}
        if progress == 3:
            value.update(childObservation=json.loads(self._child_observation),
                childObservationSha256=hashlib.sha256(self._child_observation).hexdigest(),
                childObserverBinding=json.loads(self._child_binding),
                childObserverBindingSha256=hashlib.sha256(self._child_binding).hexdigest(), originalChildReaped=True)
        _work_execution_native_keeper_terminal_shape(cap, claim['intentSha256'], value, proposed, claim, invocation)
        raw = encoded(value)
        if self._controller_finish_evidence is None: self._controller_finish_evidence = raw
        require(raw == self._controller_finish_evidence, 'original terminal evidence changed')
        require(self._terminal_retired(progress), 'original task/core retirement changed')
        return json.loads(self._controller_finish_evidence)

    def finish_controller(self):
        """Pre-backend terminal with retained keeper/core and any child proof; no release."""
        require(type(self) is NativeReviewSubmission and self._prepared and self._attempted
                and not self._closed and not self._submitting and not self._cancelled
                and self._controller_scope_sealed)
        claim = self.evidence(); cap = self._capability
        require(self.controller_scope_original_retired(), 'original keeper retirement unconfirmed')
        _, _, row = work_execution_record(claim['allocationId'], kind='native-review', native_capability=cap)
        require(row['progress'] in {2, 3} and self._terminal_retired(row['progress'])
                and row['evidence']['managerClaimSha256'] == hashlib.sha256(self._claim_bytes).hexdigest()
                and row['evidence']['invocationSha256'] == hashlib.sha256(self._controller_invocation).hexdigest(),
                'terminal requires original pre-child progress2')
        if row['phase'] in {'controller-bound', 'reserved'}:
            proposed = json.loads(encoded(row)); expected = hashlib.sha256(encoded(row)).hexdigest()
            proposed.update(phase='stopping', sequence=row['sequence'] + 1, previousPhaseSha256=expected,
                            stopReason='failure', cancelRequested=False)
            row = _work_execution_native_cas(cap, expected, proposed)
        require(row['phase'] in {'stopping', 'retained-unknown', 'terminal'}
                and row['stopReason'] in {'cancel', 'deadline', 'failure', 'authority-change'})
        if row['phase'] == 'terminal':
            proposed = row; expected = row['previousPhaseSha256']
        else:
            proposed = json.loads(encoded(row)); expected = hashlib.sha256(encoded(row)).hexdigest()
            proposed.update(phase='terminal', sequence=row['sequence'] + 1,
                            previousPhaseSha256=expected, terminalKind='unstarted')
            proposed['evidence']['terminalSha256'] = hashlib.sha256(encoded(self._terminal_evidence(proposed))).hexdigest()
        return _work_execution_native_cas(cap, expected, proposed, _terminal=self)

    def close(self):
        require(not self._submitting, 'native submission still in flight')
        self._closed = True
        errors = []
        try: work_close_descriptors(self._volume_handles, ('seed', 'disk', 'directory', 'parent'))
        except BaseException as error: errors.append(error)
        for name in ('_child_terminal', '_child_process', '_controller_scope_terminal', '_controller_scope', '_controller_terminal', '_controller_process', '_process'):
            process = getattr(self, name, None); setattr(self, name, None)
            if process is not None:
                try: process.close()
                except BaseException as error: errors.append(error)
        if errors: raise WorkResourceError(errors) from errors[-1]


class NativeReviewController:
    """Original one-use root unit claimant; owns copy/backend lifetime locally."""
    def __init__(self, *args, **kwargs):
        raise Denied('native controller requires original self invocation')

    @classmethod
    def claim(cls, capability):
        require(type(capability) is NativeReviewCapability)
        capability._before_mutation()
        result = object.__new__(cls)
        result._capability = capability
        for name in '_process _volumes _backend_child _child_observation_bytes _stop_reason _daemon _public_dependencies'.split():
            setattr(result, name, None)
        result._closed = result._sealed = result._copy_attempted = False
        result._child_attempted = False
        result._child_observation_attempted = False
        result._daemon_attempted = False
        result._public_dependencies_attempted = False
        try:
            result._process = WorkProcessHandle(os.getpid())
            result._birth = result._process.observe(); require(result._birth[0] == 0)
            WorkProcessHandle._filesystem(result._process.pidfd, 0x50494446)
            require(len(os.listdir('/proc/self/task')) == 1)
            request = capability.request()
            _, intent_sha, previous = work_execution_record(request['allocationId'], kind='native-review', native_capability=capability)
            require(previous['phase'] == 'unit-submission-pending' and previous['progress'] == previous['sequence'] == 1,
                    'native original worker nonce already consumed or stopped')
            result._phase_sha = hashlib.sha256(encoded(previous)).hexdigest()
            root = work_execution_paths(request['allocationId'], kind='native-review')[0]
            claim_raw = work_execution_read(root / 'manager' / (request['allocationId'] + '.json'))
            result._claim = _work_execution_native_manager_shape(capability, intent_sha,
                json.loads(claim_raw, object_pairs_hook=unique_object))
            require(claim_raw == encoded(result._claim)
                    and hashlib.sha256(claim_raw).hexdigest() == previous['evidence']['managerClaimSha256'])
            with WorkManagerConnection.for_native_review(capability, result._claim['managerIdentity']) as manager:
                result._observation = manager.native_snapshot('keeper', contract=result._claim['contract'])
            observed = result._observation.binding(capability)
            require(observed['values']['MainPID'] == result._process.pid == os.getpid()
                    and result._process.observe() == result._birth, 'native worker is not original unit main')
            require(result._process.cgroup() == observed['values']['ControlGroup'],
                    'native worker cgroup differs from original unit')
            binding = result._process.transfer_binding()
            invocation = {'schema': 1, 'kind': 'native-review-invocation', 'allocationId': request['allocationId'],
                'intentSha256': intent_sha, 'requestSha256': result._claim['requestSha256'],
                'componentSha256': request['componentSha256'], 'managerClaimSha256': hashlib.sha256(claim_raw).hexdigest(),
                'controller': observed, 'processBinding': json.loads(binding), 'processBindingSha256': hashlib.sha256(binding).hexdigest()}
            _work_execution_native_invocation_shape(capability, intent_sha, result._claim, invocation)
            result._invocation_bytes = encoded(invocation)
            proposed = json.loads(encoded(previous))
            proposed.update(phase='controller-bound', progress=2, sequence=2, previousPhaseSha256=result._phase_sha)
            proposed['evidence']['invocationSha256'] = hashlib.sha256(result._invocation_bytes).hexdigest()
            _work_execution_native_cas(capability, result._phase_sha, proposed, _controller=result)
            result._sealed = True
            result.fence()
            return result
        except BaseException as error:
            try: result.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    def _local_current(self):
        self._capability._current()
        require(not self._closed and self._process is not None and self._process.pid == os.getpid()
                and self._process.observe() == self._birth and len(os.listdir('/proc/self/task')) == 1,
                'original native controller differs')
        invocation = json.loads(self._invocation_bytes)
        require(self._process.transfer_binding() == encoded(invocation['processBinding']))
        require(self._process.cgroup() == invocation['controller']['values']['ControlGroup'],
                'native worker cgroup differs from original unit')

    def evidence(self):
        self._local_current()
        value = json.loads(self._invocation_bytes, object_pairs_hook=unique_object)
        _work_execution_native_invocation_shape(self._capability, value['intentSha256'], self._claim, value)
        return value

    def fence(self, *, deadline=None):
        """Fresh authenticated unit read outside the allocation lock."""
        deadline = self._capability._operation_deadline(deadline)
        require(self._sealed and self._stop_reason is None, 'native controller is stopping')
        self._local_current(); self._capability._before_mutation()
        _, _, phase = work_execution_record(self._claim['allocationId'], kind='native-review', native_capability=self._capability)
        require(phase['phase'] in NATIVE_EXECUTION_PROGRESS and phase['progress'] >= 2
                and phase['evidence']['invocationSha256'] == hashlib.sha256(self._invocation_bytes).hexdigest())
        with WorkManagerConnection.for_native_review(self._capability, self._claim['managerIdentity'], deadline=deadline) as manager:
            manager.native_snapshot('keeper', contract=self._claim['contract'], expected=self._observation)
        self._local_current(); require(time.monotonic() < deadline, 'native operation budget exhausted')

    def stop(self, reason):
        """Stop only this original pre-backend controller's child.

        Journal durability precedes cleanup. Failure to persist stopping must
        not strand the owned child. Uncertain cleanup retains the original
        owner and marks uncertainty when the journal is still available.
        Neither a reaped child nor this return value is terminal/release proof.
        Cleanup does not renew the expired execution's mutation window.
        """
        require(type(reason) is str and reason in {'cancel', 'deadline', 'failure'})
        require(type(self) is NativeReviewController and self._sealed and not self._closed)
        require(self._process is not None and self._process.pid == os.getpid(),
                'native stop requires original controller process')
        child = self._backend_child
        require(child is None or type(child) is WorkBlockedChild and child._native_controller is self,
                'native stop child is not original controller allocation')
        capability = self._capability; request = capability.request()
        if reason == 'deadline':
            require(int(time.monotonic() * 1_000_000) >= request['deadlineMonotonicUSec'],
                    'original native deadline has not elapsed')
        require(self._stop_reason is None or self._stop_reason == reason,
                'original native stop reason cannot change')
        self._stop_reason = reason
        errors = []; previous = None

        def current():
            self._local_current()
            _, _, row = work_execution_record(request['allocationId'], kind='native-review',
                                              native_capability=capability)
            require(row['progress'] in {2, 3}
                    and row['evidence']['invocationSha256'] == hashlib.sha256(self._invocation_bytes).hexdigest()
                    and row['phase'] in {'controller-bound', 'reserved', 'stopping', 'retained-unknown'},
                    'native stop requires original pre-backend controller')
            require(row['stopReason'] in {None, reason}, 'native stop already has another cause')
            return row

        def transition(row, phase):
            if row['phase'] == phase:
                # Equal metadata is insufficient after a lost durability ACK.
                path = work_execution_paths(request['allocationId'], kind='native-review')[2]
                _work_execution_native_durable(path, encoded(row))
                return row
            proposed = json.loads(encoded(row))
            expected = hashlib.sha256(encoded(row)).hexdigest()
            proposed.update(phase=phase, sequence=row['sequence'] + 1,
                previousPhaseSha256=expected, stopReason=reason, cancelRequested=reason == 'cancel')
            self._local_current()
            return _work_execution_native_cas(capability, expected, proposed)

        try:
            previous = current()
            transition(previous, 'retained-unknown' if previous['phase'] == 'retained-unknown' else 'stopping')
        except BaseException as error: errors.append(error)
        if child is not None:
            try: child.close()
            except BaseException as error: errors.append(error)
            if not child.cleanup_done:
                errors.append(Denied('original native child cleanup unconfirmed'))
        if not errors:
            try:
                row = current()
                require(row['phase'] in {'stopping', 'retained-unknown'} and row['stopReason'] == reason
                        and row['evidence'] == previous['evidence'])
            except BaseException as error: errors.append(error)
        if errors:
            try:
                row = current()
                if previous is not None:
                    require(row['progress'] == previous['progress'] and row['evidence'] == previous['evidence'])
                transition(row, 'retained-unknown')
            except BaseException as error: errors.append(error)
            raise WorkResourceError(errors) from errors[-1]
        # Keep the original child and volume owners attached even when reaped.
        return row

    def child_observation(self):
        """Publish only this keeper's original live BOUND child, once."""
        require(type(self) is NativeReviewController and not self._closed
                and (not self._child_observation_attempted or self._child_observation_bytes is not None))
        self._child_observation_attempted = True
        cap = self._capability; child = self._backend_child; deadline = cap._operation_deadline()
        def current(*, authenticate=True):
            def owner_current():
                if authenticate: self.fence(deadline=deadline)
                else:
                    self._local_current(); cap._before_mutation()
                    require(self._sealed and self._stop_reason is None and time.monotonic() < deadline)
            owner_current()
            require(type(child) is WorkBlockedChild and self._backend_child is child
                    and child._native_controller is self and child._native_volumes is self._volumes
                    and child._native_bound and not child.closed and not child.cleanup_done)
            child._native_channel_current(); require(time.monotonic() < deadline)
            child.observe(); require(time.monotonic() < deadline)
            claim = self._claim; invocation = json.loads(self._invocation_bytes); request = cap.request()
            require(encoded(child._native_context) == encoded({
                **{key: request[key] for key in ('allocationId', 'generation', 'componentSha256')},
                'requestSha256': hashlib.sha256(cap._request).hexdigest(),
                'invocationSha256': hashlib.sha256(self._invocation_bytes).hexdigest()}))
            _, _, phase = work_execution_record(claim['allocationId'], kind='native-review', native_capability=cap)
            require(time.monotonic() < deadline)
            require(phase['evidence']['managerClaimSha256'] == hashlib.sha256(encoded(claim)).hexdigest()
                    and phase['evidence']['invocationSha256'] == hashlib.sha256(self._invocation_bytes).hexdigest()
                    and phase['evidence']['volumesSha256'] == hashlib.sha256(encoded(self._volumes.evidence())).hexdigest())
            require(time.monotonic() < deadline)
            process = child.handle.transfer_binding(); require(time.monotonic() < deadline)
            value = {'schema': 1, 'kind': 'native-review-child-observation',
                **{key: request[key] for key in ('allocationId', 'generation', 'componentSha256')},
                'requestSha256': hashlib.sha256(cap._request).hexdigest(),
                'managerClaimSha256': hashlib.sha256(encoded(claim)).hexdigest(),
                'invocationSha256': hashlib.sha256(self._invocation_bytes).hexdigest(),
                'volumesSha256': phase['evidence']['volumesSha256'],
                'processBinding': json.loads(process), 'processBindingSha256': hashlib.sha256(process).hexdigest(),
                'backendAdmitted': False, 'terminalAuthority': False, 'volumeReleaseAuthorized': False}
            _work_execution_native_child_shape(cap, claim, invocation, phase, value)
            owner_current(); child.observe()
            require(time.monotonic() < deadline)
            return encoded(value)
        raw = current()
        if self._child_observation_bytes is None: self._child_observation_bytes = raw
        require(raw == self._child_observation_bytes, 'original child observation changed')
        with work_execution_lock(self._claim['allocationId'], kind='native-review', deadline=deadline):
            require(current(authenticate=False) == raw)
            root = work_execution_paths(self._claim['allocationId'], kind='native-review')[0]
            ensure_dir(root / 'children', mode=0o700)
            path = root / 'children' / (self._claim['allocationId'] + '.json')
            publish(path, raw, 0o600); _work_execution_native_durable(path, raw)
            require(current(authenticate=False) == raw)
            require(encoded(_work_execution_native_record(self._claim['allocationId'], cap, child=True)[3]) == raw)
            require(current(authenticate=False) == raw)
        require(current() == raw)
        return json.loads(raw)

    def _public_dependency_profile(self, deadline):
        require(type(deadline) in {int, float} and 0 < deadline < float('inf') and time.monotonic() < deadline)
        profile = NATIVE_REVIEW_PUBLIC_ELF
        require(type(profile) is dict and set(profile) == {'libvirt'}
                and type(profile['libvirt']) is tuple and len(profile['libvirt']) == 55)
        selected=elf_dependency_graph(profile['libvirt'],('libvirt.so.0',),deadline)
        require(len(selected)==55,'public ELF graph has unreachable entries')
        core=next(entry for entry in selected if entry['soname']=='libvirt.so.0')
        require(self._capability._tool_bindings['libvirt']=={'path':core['path'],'sha256':core['sha256']})
        return encoded(profile)

    @staticmethod
    def _public_elf_metadata(body, deadline):
        return elf_metadata(body,deadline)

    def _public_dependencies_retire(self):
        state = self._public_dependencies
        if state is None: return
        state.invalid = True; state.evidence = None
        child = self._backend_child
        require(child is None or child.cleanup_done,
                'original native child still retains public dependency lifetime')
        # Borrowed process/controller/volume FDs never enter this shared owner.
        retire_public_elf_profile(state)

    def _public_dependencies_failure(self, primary):
        self._public_dependencies_attempted = True
        try: self._public_dependencies_retire()
        except BaseException as cleanup: raise WorkResourceError((primary, cleanup)) from cleanup
        raise primary

    def _public_dependencies_fence(self, state, deadline, *, _child=None):
        require(type(self) is NativeReviewController and self._sealed and not self._closed
                and self._public_dependencies is state and not state.invalid
                and (not self._child_attempted and self._backend_child is None and _child is None
                    or type(_child) is WorkBlockedChild and self._backend_child is _child
                    and _child._native_controller is self and getattr(_child, '_native_backend_mode', False)
                    and not _child.closed and not _child.cleanup_done)
                and type(self._capability) is NativeReviewCapability
                and self._capability._context['manifest']['schema'] == 4)
        self.fence(deadline=deadline)
        _, _, phase = work_execution_record(self._claim['allocationId'], kind='native-review',
                                             native_capability=self._capability)
        require(((phase['phase'], phase['progress']) in {('controller-bound', 2), ('reserved', 3)} if _child is None
                 else (phase['phase'] in NATIVE_EXECUTION_PROGRESS and 4 <= phase['progress'] <= 8
                    or phase['phase'] == 'reserved' and phase['progress'] == 3 and not _child._native_connected))
                and self._public_dependency_profile(deadline) == state.profile
                and time.monotonic() < deadline, 'public dependency original context differs')
        if state.root is not None:
            require(review_directory_custody(state.root) == state.root_capture)
        for directory in state.directories:
            require(time.monotonic() < deadline)
            require(review_directory_custody(directory.fd) == directory.capture)
            if directory.name is not None:
                info = os.stat(directory.name, dir_fd=directory.parent, follow_symlinks=False)
                require([info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid] == directory.capture)
        for leaf in state.leaves:
            require(time.monotonic() < deadline)
            if leaf.fd is None: continue
            held = checkout_input_fingerprint(os.fstat(leaf.fd))
            require(time.monotonic() < deadline)
            named = checkout_input_fingerprint(os.stat(leaf.name, dir_fd=leaf.parent, follow_symlinks=False))
            require(held == leaf.capture == named,
                    'original public dependency changed')
        self.fence(deadline=deadline); require(time.monotonic() < deadline)

    def capture_public_dependencies(self):
        """Fixed source-pinned public ELF custody DATA, no loader permission."""
        require(type(self) is NativeReviewController and not self._public_dependencies_attempted)
        self._public_dependencies_attempted = True
        state = SimpleNamespace(root=None, root_capture=None, directories=[], leaves=[],
                                profile=None, evidence=None, invalid=False)
        self._public_dependencies = state
        try:
            deadline = self._capability._operation_deadline()
            state.profile = self._public_dependency_profile(deadline)
            self._public_dependencies_fence(state, deadline)
            entries = json.loads(state.profile)['libvirt']
            rows=read_public_elf_profile(entries,state,deadline)
            self._public_dependencies_fence(state, deadline)
            request = self._capability.request()
            evidence = {'schema': 1, 'kind': 'native-review-public-dependencies',
                **{key: request[key] for key in ('allocationId', 'generation', 'componentSha256', 'brokerSourceSha256')},
                'requestSha256': hashlib.sha256(self._capability._request).hexdigest(),
                'invocationSha256': hashlib.sha256(self._invocation_bytes).hexdigest(),
                'libvirtBinding': self._capability._tool_bindings['libvirt'],
                'profileSha256': hashlib.sha256(state.profile).hexdigest(), 'rootCapture': state.root_capture,
                'ancestors': [directory.capture for directory in state.directories], 'files': rows,
                'runtimeClosureAuthenticated': False, 'loadedLibraryAuthenticated': False,
                'childReadGrantsAdded': False, 'backendAdmitted': False}
            state.evidence = encoded(evidence); require(len(state.evidence) <= 65536)
            self._public_dependencies_fence(state, deadline)
            result = json.loads(state.evidence)
            self._public_dependencies_fence(state, deadline)
            return result
        except BaseException as error: self._public_dependencies_failure(error)

    def public_dependencies_evidence(self):
        try:
            deadline = self._capability._operation_deadline()
            state = self._public_dependencies
            require(state is not None and not state.invalid and state.evidence is not None)
            self._public_dependencies_fence(state, deadline)
            result = json.loads(state.evidence)
            self._public_dependencies_fence(state, deadline)
            return result
        except BaseException as error: self._public_dependencies_failure(error)

    def close(self):
        require(self._volumes is None or not self._volumes._active, 'original native copy still active')
        errors = []
        child = self._backend_child
        if child is not None:
            try: child.close()
            except BaseException as error: errors.append(error)
            # Never detach originals while the child can retain their copies.
            if not child.cleanup_done:
                if errors: raise WorkResourceError(errors)
                raise Denied('original native child cleanup unconfirmed')
            self._backend_child = None
        try: self._public_dependencies_retire()
        except BaseException as error: errors.append(error)
        manager = getattr(self, '_daemon_manager', None); self._daemon_manager = None
        if manager is not None:
            try: manager.close()
            except BaseException as error: errors.append(error)
        daemon, self._daemon = self._daemon, None
        if daemon is not None:
            try: daemon.close()
            except BaseException as error: errors.append(error)
        self._closed = True
        volumes, self._volumes = self._volumes, None
        if volumes is not None:
            try: volumes.close()
            except BaseException as error: errors.append(error)
        process, self._process = self._process, None
        if process is not None:
            try: process.close()
            except BaseException as error: errors.append(error)
        if errors: raise WorkResourceError(errors)


def _native_backend_check_request(capability):
    """Only the explicit review request can select this finite acceptance path."""
    require(type(capability) is NativeReviewCapability)
    request = capability._current()
    require(request['schema'] == 2 and request['kind'] == 'native-review-backend-check',
            'explicit backend acceptance request required')
    return request


def _native_backend_check_result(capability, value):
    """Validate acceptance DATA; never construct an actor or release capability."""
    request = _native_backend_check_request(capability)
    fields = {'schema', 'kind', 'allocationId', 'generation', 'nonce', 'bootId',
        'componentSha256', 'brokerSourceSha256', 'requestSha256', 'rustArtifactSha256',
        'rustProfileSha256', 'invocationSha256', 'childSha256', 'daemonSha256',
        'connectionClosed', 'originalChildReaped', 'originalChildCleanupComplete',
        'controllerCleanupComplete', 'terminalAuthority', 'volumeReleaseAuthorized',
        'guestExecuted', 'allocationRetained', 'volumeStateRetained'}
    require(type(value) is dict and set(value) == fields and type(value['schema']) is int
            and value['schema'] == 1 and value['kind'] == 'native-review-backend-check-result')
    for name in ('allocationId', 'generation', 'nonce', 'bootId', 'componentSha256', 'brokerSourceSha256'):
        require(value[name] == request[name])
    require(value['requestSha256'] == hashlib.sha256(capability._request).hexdigest()
            and value['rustArtifactSha256'] == capability._context['rustProfile']['artifact']['sha256']
            and value['rustProfileSha256'] == capability._context['rustProfileSha256'])
    for name in ('invocationSha256', 'childSha256', 'daemonSha256'):
        work_execution_identifier(value[name])
    for name in ('connectionClosed', 'originalChildReaped', 'originalChildCleanupComplete',
                 'controllerCleanupComplete', 'allocationRetained', 'volumeStateRetained'):
        require(value[name] is True)
    for name in ('terminalAuthority', 'volumeReleaseAuthorized', 'guestExecuted'):
        require(value[name] is False)
    _, _, phase = work_execution_record(request['allocationId'], kind='native-review', native_capability=capability)
    require(phase['phase'] == 'create-pending' and phase['progress'] == phase['sequence'] == 4)
    for name in ('invocationSha256', 'childSha256', 'daemonSha256'):
        require(phase['evidence'][name] == value[name])
    return value


def native_backend_check_worker(capability):
    """One verified manager worker, one original backend connection and close.

    No guest command, phase4 terminal transition, deletion, recovery or public
    provision dispatch is supplied. Any error withholds the acceptance receipt.
    """
    request = _native_backend_check_request(capability)
    capability._before_mutation()
    controller = NativeReviewController.claim(capability)
    primary = None; result = None
    try:
        volumes = NativeReviewVolumes._allocate(capability, controller)
        volumes.prepare(); volumes.commit()
        daemon = NativeReviewDaemon.capture(controller)
        manager = WorkManagerConnection.for_native_review(capability, controller._claim['managerIdentity'])
        try:
            manager.native_daemon_unit(daemon, _retain=controller)
        except BaseException:
            # The retention primitive attaches before its first effect. If it
            # rejects before attachment, this frame still owns its connection.
            if getattr(controller, '_daemon_manager', None) is not manager: manager.close()
            raise
        daemon.capture_listener(); daemon.capture_current_config()
        controller.capture_public_dependencies()
        child = WorkBlockedChild._for_native_review(controller, volumes, _connect=True, _backend=True)
        child._native_backend_connect_once()
        child._native_close_exchange()
        # A successful C close acknowledgement is still not reaping proof.
        child.close()
        require(child.reaped and child.cleanup_done)
        controller._local_current()
        _, _, phase = work_execution_record(request['allocationId'], kind='native-review', native_capability=capability)
        require(phase['phase'] == 'create-pending' and phase['progress'] == phase['sequence'] == 4)
        result = {'schema': 1, 'kind': 'native-review-backend-check-result',
            **{name: request[name] for name in ('allocationId', 'generation', 'nonce', 'bootId',
                                               'componentSha256', 'brokerSourceSha256')},
            'requestSha256': hashlib.sha256(capability._request).hexdigest(),
            'rustArtifactSha256': capability._context['rustProfile']['artifact']['sha256'],
            'rustProfileSha256': capability._context['rustProfileSha256'],
            **{name: phase['evidence'][name] for name in ('invocationSha256', 'childSha256', 'daemonSha256')},
            'connectionClosed': True, 'originalChildReaped': True, 'originalChildCleanupComplete': True,
            'controllerCleanupComplete': True, 'terminalAuthority': False, 'volumeReleaseAuthorized': False,
            'guestExecuted': False, 'allocationRetained': True, 'volumeStateRetained': True}
    except BaseException as error:
        primary = error
    try:
        # Retire through the original owner, including child-on-entry faults;
        # never relax progress4's deliberately absent terminal/release owners.
        controller.close()
    except BaseException as cleanup:
        if primary is not None: raise WorkResourceError((primary, cleanup)) from cleanup
        raise
    if primary is not None: raise primary
    _native_backend_check_result(capability, result)
    root = work_execution_paths(request['allocationId'], kind='native-review')[0]
    path = root / 'backends' / (request['allocationId'] + '.backend-check.json')
    with work_execution_lock(request['allocationId'], kind='native-review',
                             deadline=request['deadlineMonotonicUSec'] / 1_000_000 - 30):
        _native_backend_check_result(capability, result)
        raw = encoded(result); require(len(raw) <= WORK_EXECUTION_BYTES)
        publish(path, raw, 0o600)
        _work_execution_native_durable(path, raw)
    return result


def native_backend_check_submit(capability):
    """Original submitter only; no repeated Start after an uncertain result."""
    request = _native_backend_check_request(capability)
    capability._before_mutation()
    work_execution_native_reserve(capability)
    submission = NativeReviewSubmission.prepare(capability)
    primary = None; result = None
    try:
        submission.submit()
        root = work_execution_paths(request['allocationId'], kind='native-review')[0]
        path = root / 'backends' / (request['allocationId'] + '.backend-check.json')
        deadline = request['deadlineMonotonicUSec'] / 1_000_000 - 30
        while True:
            capability._current(); submission._local_current()
            require(time.monotonic() < deadline, 'backend acceptance result not confirmed before original deadline')
            try: raw = work_execution_read(path)
            except FileNotFoundError: time.sleep(.1); continue
            value = json.loads(raw, object_pairs_hook=unique_object)
            require(raw == encoded(value))
            result = _native_backend_check_result(capability, value)
            require(time.monotonic() < deadline, 'backend acceptance result arrived after original cutoff')
            break
    except BaseException as error:
        primary = error
    try: submission.close()
    except BaseException as cleanup:
        if primary is not None: raise WorkResourceError((primary, cleanup)) from cleanup
        raise
    if primary is not None: raise primary
    return result


class NativeReviewDaemon:
    """Read-only original process/path custody, never endpoint authority.

    Initial association is numeric MainPID plus repeated original unit DATA;
    systemd's exec timestamp is NOT kernel birth. No connection, service start,
    backend permit, phase advance or shared-daemon cleanup is exposed here.
    """
    def __init__(self, *args, **kwargs):
        raise Denied('native daemon observation requires original controller')

    @classmethod
    def capture(cls, controller):
        require(type(controller) is NativeReviewController and controller._sealed and not controller._daemon_attempted)
        controller.fence(); cap = controller._capability; request = cap._before_mutation()
        result = object.__new__(cls)
        result._controller = controller; result._capability = cap
        for name in '_process tool executable parent node controller_net _observation _binding_bytes _evidence_bytes _listener _config'.split():
            setattr(result, name, None)
        result.namespaces = SimpleNamespace(**dict.fromkeys(('pid', 'user', 'mnt', 'cgroup', 'net')))
        result._closed = False
        result._listener_attempted = result._listener_sealed = False
        result._config_attempted = result._config_sealed = False
        controller._daemon_attempted = True; controller._daemon = result
        try:
            with WorkManagerConnection.for_native_review(cap, controller._claim['managerIdentity']) as manager:
                result._observation = manager.native_snapshot('daemon')
            data = result._observation.binding(cap); values = data['values']
            argv = [cap._tool_bindings['libvirtd']['path'], '--timeout', '120']
            require(values['ExecStart'] == [[argv[0], argv, False]]
                    and values['MainPID'] != controller._process.pid, 'unsupported native daemon command')
            result._process = WorkProcessHandle(values['MainPID'])
            WorkProcessHandle._filesystem(result._process.pidfd, 0x50494446)
            result._birth = result._process.observe(); require(result._birth[0] == 0)
            result._maps = {name: WorkProcessHandle._read_file(result._process.procfd, name, 4096).decode('ascii')
                            for name in ('uid_map', 'gid_map')}
            require(all(value.split() == ['0', '0', '4294967295'] for value in result._maps.values()))
            result._namespace_capture = {}
            for name in ('pid', 'user', 'mnt', 'cgroup', 'net'):
                fd = os.open('ns/' + name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=result._process.procfd)
                setattr(result.namespaces, name, fd)
                WorkProcessHandle._filesystem(fd, 0x6e736673)
                info = os.fstat(fd); result._namespace_capture[name] = [info.st_dev, info.st_ino, info.st_mode]
                if name != 'net': require([info.st_dev, info.st_ino] == cap._namespace[name])
            result.controller_net = os.open('ns/net', os.O_RDONLY | os.O_CLOEXEC, dir_fd=controller._process.procfd)
            WorkProcessHandle._filesystem(result.controller_net, 0x6e736673)
            info = os.fstat(result.controller_net)
            result._controller_net = [info.st_dev, info.st_ino, info.st_mode]
            require(result._controller_net == result._namespace_capture['net'], 'native daemon net context differs')
            result.tool, result._tool_capture = open_reviewed_native_tool(cap._tool_bindings['libvirtd'],
                profile='native-review', name='libvirtd', component_sha=request['componentSha256'], with_capture=True)
            require(result._tool_capture[4] == stat.S_IFREG | 0o755, 'native daemon executable mode differs')
            # Only this retained procfs task's kernel executable link is followed.
            result.executable = os.open('exe', os.O_RDONLY | os.O_CLOEXEC, dir_fd=result._process.procfd)
            result.parent = review_open_directory(immutable(NATIVE_LIBVIRT_DIRECTORY), 0)
            result._parent_capture = result._directory_capture(result.parent)
            result.node = os.open('libvirt-sock', os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=result.parent)
            result._node_capture = checkout_input_fingerprint(os.fstat(result.node))
            result._process_current(); result._paths_current()
            result._binding_bytes = result._process.transfer_binding()
            result.fence()
            result._evidence_bytes = encoded({'schema': 1, 'kind': 'native-review-daemon-observation',
                'allocationId': request['allocationId'], 'generation': request['generation'],
                'componentSha256': request['componentSha256'], 'brokerSourceSha256': request['brokerSourceSha256'],
                'requestSha256': hashlib.sha256(cap._request).hexdigest(),
                'controllerInvocationSha256': hashlib.sha256(controller._invocation_bytes).hexdigest(),
                'association': 'numeric-mainpid-repeated-original-unit-data-only',
                'daemon': data, 'processBinding': json.loads(result._binding_bytes),
                'processBindingSha256': hashlib.sha256(result._binding_bytes).hexdigest(),
                'executable': {'binding': cap._tool_bindings['libvirtd'], 'fingerprint': list(result._tool_capture)},
                'context': {'maps': result._maps, 'namespaces': result._namespace_capture, 'controllerNet': result._controller_net},
                'socketPath': {'parent': result._parent_capture, 'node': list(result._node_capture)},
                'endpointAuthenticated': False, 'backendAdmitted': False})
            require(len(result._evidence_bytes) <= WORK_EXECUTION_BYTES)
            result.fence()
            return result
        except BaseException as error:
            try: result.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    @staticmethod
    def _directory_capture(fd):
        info = os.fstat(fd)
        require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o755 and info.st_uid == info.st_gid == 0)
        # Sibling files and subdirectories belong to active work; their changes
        # must not mutate or be mistaken for this original directory identity.
        return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid]

    def _process_current(self):
        require(not self._closed and self._process is not None and self._process.observe() == self._birth)
        cap = self._capability; cap._before_mutation(); self._controller._local_current()
        require(self._process.cgroup() == '/system.slice/libvirtd.service')
        for name, original in self._maps.items():
            require(WorkProcessHandle._read_file(self._process.procfd, name, 4096).decode('ascii') == original)
        for name, original in self._namespace_capture.items():
            fd = getattr(self.namespaces, name); held = os.fstat(fd)
            named = os.stat('ns/' + name, dir_fd=self._process.procfd)
            require([held.st_dev, held.st_ino, held.st_mode] == original
                    == [named.st_dev, named.st_ino, named.st_mode] and not os.get_inheritable(fd))
        held = os.fstat(self.controller_net); named = os.stat('ns/net', dir_fd=self._controller._process.procfd)
        require([held.st_dev, held.st_ino, held.st_mode] == self._controller_net
                == [named.st_dev, named.st_ino, named.st_mode] == self._namespace_capture['net']
                and not os.get_inheritable(self.controller_net))
        tool = cap._tool_bindings['libvirtd']; argv = [tool['path'], '--timeout', '120']
        for fd in (self.tool, self.executable):
            require(checkout_input_fingerprint(os.fstat(fd)) == self._tool_capture and not os.get_inheritable(fd))
        require(os.readlink('exe', dir_fd=self._process.procfd) == tool['path'])
        require(WorkProcessHandle._read_file(self._process.procfd, 'cmdline', 16384) == b'\0'.join(
            value.encode() for value in argv) + b'\0')
        if self._binding_bytes is not None: require(self._process.transfer_binding() == self._binding_bytes)
        require(self._process.observe() == self._birth)

    def _paths_current(self):
        require(not self._closed and self._directory_capture(self.parent) == self._parent_capture
                and not os.get_inheritable(self.parent))
        named = immutable(NATIVE_LIBVIRT_DIRECTORY).lstat()
        require([named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid] == self._parent_capture)
        held = os.fstat(self.node); named = os.stat('libvirt-sock', dir_fd=self.parent, follow_symlinks=False)
        require(stat.S_ISSOCK(held.st_mode) and held.st_uid == 0 and held.st_gid == 122
                and stat.S_IMODE(held.st_mode) == 0o660 and held.st_nlink == 1
                and checkout_input_fingerprint(held) == self._node_capture == checkout_input_fingerprint(named)
                and fcntl.fcntl(self.node, fcntl.F_GETFL) & os.O_PATH and not os.get_inheritable(self.node))

    @staticmethod
    def _listener_cleanup(state, *, persistent=False):
        errors = []
        for name in ('iterator', 'query'):
            owned = getattr(state, name); setattr(state, name, None)
            if owned is not None:
                try: owned.close()
                except BaseException as error: errors.append(error)
        for name in list(state.census):
            fd, capture = state.census.pop(name)
            if fd is not None:
                try: os.close(fd)
                except BaseException as error: errors.append(error)
        try: work_close_descriptors(state, ('candidate', 'listener', 'directory') if persistent else ('candidate',))
        except BaseException as error: errors.append(error)
        if errors:
            state.valid = False
            raise WorkResourceError(errors)

    def _listener_budget(self, operation):
        require(not self._closed and time.monotonic() < operation.deadline
                and operation.waits <= 128 and operation.queries <= 1032,
                'native listener operation budget exhausted')

    def _listener_names(self, operation):
        state = self._listener; self._listener_budget(operation)
        require(state.iterator is None)
        state.iterator = os.scandir(state.directory)
        names = []
        try:
            for entry in state.iterator:
                self._listener_budget(operation)
                require(len(names) < 1024 and re.fullmatch(r'(?:0|[1-9][0-9]{0,9})', entry.name)
                        and int(entry.name) < 2**31, 'native daemon descriptor census differs')
                names.append(entry.name)
        except BaseException as error:
            iterator, state.iterator = state.iterator, None
            try: iterator.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        iterator, state.iterator = state.iterator, None; iterator.close()
        self._listener_budget(operation)
        return sorted(names, key=int)

    def _listener_census_current(self, operation, names):
        state = self._listener
        require(self._listener_names(operation) == names)
        for name, (fd, capture) in state.census.items():
            self._listener_budget(operation)
            held = state.listener if fd is None else fd
            require(self._listener_directory_capture(os.fstat(held)) == capture
                    == self._listener_directory_capture(os.stat(name, dir_fd=state.directory)))

    def _listener_socket(self, fd):
        WorkProcessHandle._filesystem(fd, 0x534f434b)
        info = os.fstat(fd)
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == info.st_gid == 0
                and info.st_nlink == 1 and 0 < info.st_ino < 2**32
                and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH and not os.get_inheritable(fd))
        return checkout_input_fingerprint(info)

    def _listener_directory_current(self):
        state = self._listener
        WorkProcessHandle._filesystem(state.directory, 0x9fa0)
        held = os.fstat(state.directory)
        named = os.stat('fd', dir_fd=self._process.procfd, follow_symlinks=False)
        require(stat.S_ISDIR(held.st_mode) and held.st_uid == held.st_gid == 0
                and not os.get_inheritable(state.directory)
                and self._listener_directory_capture(held) == state.directory_capture
                == self._listener_directory_capture(named))

    @staticmethod
    def _listener_directory_capture(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)

    @staticmethod
    def _listener_decode(raw, request, port, sequence, inode, cookie, *, discovery):
        require(type(raw) is bytes and 32 <= len(raw) <= 4096)
        length, kind, flags, seq, recipient = struct.unpack_from('=IHHII', raw)
        require(length == len(raw) and flags == 0 and seq == sequence and recipient == port,
                'native listener kernel reply header differs')
        if kind == 2:
            require(discovery and cookie == (0xffffffff, 0xffffffff)
                    and raw[16:20] == struct.pack('=i', -errno.ENOENT) and raw[20:] == request,
                    'native listener kernel error differs')
            return None
        require(kind == 20)
        family, typ, state, pad, observed, first, second = struct.unpack_from('=BBBBIII', raw, 16)
        require(family == socket.AF_UNIX and typ in {1, 2, 5} and 0 < state <= 12 and pad == 0
                and observed == inode and (first, second) not in {(0, 0), (0xffffffff, 0xffffffff)}
                and (discovery or (first, second) == cookie), 'native listener kernel socket differs')
        attributes = {}; offset = 32
        while offset < len(raw):
            require(offset + 4 <= len(raw))
            size, key = struct.unpack_from('=HH', raw, offset); aligned = (size + 3) & ~3
            require(size >= 4 and offset + aligned <= len(raw) and key in {0, 1, 6}
                    and key not in attributes and raw[offset + size:offset + aligned] == b'\0' * (aligned - size))
            attributes[key] = raw[offset + 4:offset + size]; offset += aligned
        require(offset == len(raw) and 6 in attributes and len(attributes[6]) == 1
                and attributes[6][0] <= 3 and (0 not in attributes or 0 < len(attributes[0]) <= 108)
                and (1 not in attributes or len(attributes[1]) == 8))
        return {'type': typ, 'state': state, 'cookie': (first, second), 'attributes': attributes}

    def _listener_query(self, fd, cookie, operation, *, discovery=False):
        state = self._listener; self._listener_budget(operation)
        capture = self._listener_socket(fd); inode = capture[1]
        require(type(discovery) is bool and type(cookie) is tuple and len(cookie) == 2
                and all(type(value) is int and 0 <= value < 2**32 for value in cookie)
                and (cookie == (0xffffffff, 0xffffffff)) == discovery)
        self._process_current(); self._controller._local_current(); self._listener_budget(operation)
        if state.query is None:
            state.query = socket.socket(socket.AF_NETLINK,
                socket.SOCK_RAW | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC, 4)
            state.query.bind((0, 0))
        channel = state.query; port, groups = channel.getsockname()
        require(0 < port < 2**32 and groups == 0 and not channel.get_inheritable()
                and not channel.getblocking())
        operation.queries += 1; sequence = operation.queries
        self._listener_budget(operation)
        body = struct.pack('=BBHIIIII', socket.AF_UNIX, 0, 0, 0xffffffff, inode, 3, *cookie)
        request = struct.pack('=IHHII', 16 + len(body), 20, 1, sequence, port) + body
        require(channel.sendto(request, (0, 0)) == len(request))
        ready = select.poll(); ready.register(channel, select.POLLIN)
        ready.register(self._process.pidfd, select.POLLIN | select.POLLHUP)
        while True:
            self._listener_budget(operation)
            operation.waits += 1; self._listener_budget(operation)
            observed = ready.poll(max(1, min(100, int((operation.deadline - time.monotonic()) * 1000))))
            self._process_current(); self._listener_budget(operation)
            if any(number == channel.fileno() for number, _ in observed): break
        ancillary = None; errors = []; result = None; width = struct.calcsize('i')
        try:
            raw, ancillary, flags, sender = channel.recvmsg(4096, socket.CMSG_SPACE(253 * width), socket.MSG_CMSG_CLOEXEC)
            require(not ancillary and not flags & ~socket.MSG_CMSG_CLOEXEC and sender == (0, 0),
                    'native listener kernel sender or ancillary differs')
            self._listener_budget(operation)
            result = self._listener_decode(raw, request, port, sequence, inode, cookie, discovery=discovery)
            require(self._listener_socket(fd) == capture)
            self._process_current(); self._controller._local_current(); self._listener_budget(operation)
        except BaseException as error: errors.append(error)
        finally:
            if ancillary is not None:
                for level, kind, data in ancillary:
                    if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS: continue
                    for offset in range(0, len(data) - len(data) % width, width):
                        number = int.from_bytes(data[offset:offset + width], sys.byteorder, signed=True)
                        try: os.close(number)
                        except BaseException as error: errors.append(error)
            if len(errors) > 1: raise WorkResourceError(errors) from errors[-1]
            if errors: raise errors[0]
        return result

    def _listener_matches(self, row):
        if row is None or row['type'] != 1 or row['state'] != 10: return False
        attributes = row['attributes']
        if set(attributes) != {0, 1, 6}: return False
        inode, device = struct.unpack('=II', attributes[1]); node = os.fstat(self.node)
        require(0 < node.st_ino < 2**32, 'native listener filesystem inode exceeds kernel ABI')
        return (attributes[0] == os.fsencode(str(NATIVE_LIBVIRT_DIRECTORY) + '/libvirt-sock') + b'\0'
                and attributes[6] == b'\0' and inode == node.st_ino
                and (device >> 20, device & ((1 << 20) - 1)) == (os.major(node.st_dev), os.minor(node.st_dev)))

    def _listener_current(self, operation):
        state = self._listener; self._listener_budget(operation)
        self._listener_directory_current()
        require(self._listener_socket(state.listener) == state.capture
                == checkout_input_fingerprint(os.stat(state.name, dir_fd=state.directory)))
        row = self._listener_query(state.listener, state.cookie, operation)
        require(self._listener_matches(row) and encoded(self._listener_row(row)) == state.row,
                'original native listener differs')
        require(self._listener_socket(state.listener) == state.capture
                == checkout_input_fingerprint(os.stat(state.name, dir_fd=state.directory)))
        self._listener_budget(operation)

    @staticmethod
    def _listener_row(row):
        return {'type': row['type'], 'state': row['state'], 'cookie': list(row['cookie']),
                'attributes': {str(key): value.hex() for key, value in row['attributes'].items()}}

    def capture_listener(self):
        require(type(self) is NativeReviewDaemon and not self._closed and not self._listener_attempted
                and self._controller._daemon is self and self._controller._sealed)
        self._listener_attempted = True
        original = getattr(self._controller, '_daemon_manager', None)
        operation = SimpleNamespace(deadline=self._capability._operation_deadline(), queries=0, waits=0)
        state = SimpleNamespace(directory=None, listener=None, candidate=None, iterator=None, query=None, census={}, valid=False)
        self._listener = state
        try:
            require(re.fullmatch(r'6\.18(?:[.-][A-Za-z0-9._+-]+)?', platform.release()),
                    'unsupported native listener kernel profile')
            self._base_fence(operation.deadline)
            state.directory = os.open('fd', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                      dir_fd=self._process.procfd)
            state.directory_capture = self._listener_directory_capture(os.fstat(state.directory))
            self._listener_directory_current()
            names = self._listener_names(operation)
            for name in names:
                self._listener_budget(operation)
                state.candidate = os.open(name, os.O_PATH | os.O_CLOEXEC, dir_fd=state.directory)
                info = os.fstat(state.candidate)
                if stat.S_ISSOCK(info.st_mode):
                    capture = self._listener_socket(state.candidate)
                    require(capture == checkout_input_fingerprint(os.stat(name, dir_fd=state.directory)))
                    row = self._listener_query(state.candidate, (0xffffffff, 0xffffffff), operation, discovery=True)
                    if self._listener_matches(row):
                        require(state.listener is None, 'native daemon listener is ambiguous')
                        state.listener, state.candidate = state.candidate, None
                        state.name = name; state.capture = capture; state.cookie = row['cookie']
                        state.row = encoded(self._listener_row(row))
                state.census[name] = (state.candidate, self._listener_directory_capture(info))
                state.candidate = None  # Keep every original O_PATH pin until final census check.
            require(state.listener is not None, 'original native listener not found')
            self._listener_census_current(operation, names)
            self._listener_current(operation)
            with WorkManagerConnection.for_native_review(self._capability,
                    self._controller._claim['managerIdentity'], deadline=operation.deadline) as manager:
                proof = (original.native_daemon_retained(self._controller, deadline=operation.deadline) if original is not None
                         else manager.native_daemon_unit(self))
            observation = self._observation.binding(self._capability)
            binding = self._process.transfer_binding(); request = self._capability.request()
            expected = {'schema': 1, 'kind': 'native-review-daemon-pidfd-unit',
                **{key: request[key] for key in ('allocationId', 'generation', 'componentSha256', 'brokerSourceSha256')},
                'requestSha256': hashlib.sha256(self._capability._request).hexdigest(),
                'managerIdentitySha256': hashlib.sha256(encoded(observation['managerIdentity'])).hexdigest(),
                'daemonObservationSha256': hashlib.sha256(encoded(observation)).hexdigest(),
                'processBinding': json.loads(binding), 'processBindingSha256': hashlib.sha256(binding).hexdigest(),
                'unitPath': work_manager_unit_path('libvirtd.service', profile='native-review'),
                'unit': 'libvirtd.service', 'invocationId': observation['invocationId'],
                'endpointAuthenticated': False, 'backendAdmitted': False}
            require(type(proof) is dict and encoded(proof) == encoded(expected),
                    'original listener PIDFD unit comparison differs')
            self._base_fence(operation.deadline); self._listener_current(operation)
            self._listener_census_current(operation, names)
            self._base_fence(operation.deadline)
            value = {'schema': 1, 'kind': 'native-review-daemon-listener',
                'daemonObservationSha256': hashlib.sha256(self._evidence_bytes).hexdigest(),
                'pidfdUnitComparison': proof, 'socketCapture': list(state.capture),
                'descriptor': int(state.name), 'socket': json.loads(state.row),
                'listenerIdentityVerified': True, 'connectedEndpointAuthenticated': False, 'backendAdmitted': False}
            state.evidence = encoded(value); require(len(state.evidence) <= WORK_EXECUTION_BYTES)
            self._listener_budget(operation)
        except BaseException as error:
            try: self._listener_cleanup(state, persistent=True)
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        self._listener_cleanup(state)
        self._listener_budget(operation)
        state.valid = self._listener_sealed = True
        return json.loads(state.evidence)

    def listener_evidence(self):
        try:
            deadline = self._capability._operation_deadline()
            self.fence(deadline=deadline)
            require(self._listener_sealed and self._listener.valid)
            value = json.loads(self._listener.evidence)
            self.fence(deadline=deadline)
            return value
        except BaseException as error:
            self._evidence_failure(error)
            raise

    def _evidence_failure(self, error):
        """Retire all captured observations before cleanup, including entry faults."""
        errors = [error]
        if self._config_attempted:
            self._config_sealed = False
            if self._config is not None:
                self._config.valid = False
                try: self._config_cleanup(self._config)
                except BaseException as cleanup: errors.append(cleanup)
        if self._listener_attempted:
            self._listener_sealed = False
            if self._listener is not None:
                self._listener.valid = False
                try: self._listener_cleanup(self._listener)
                except BaseException as cleanup: errors.append(cleanup)
        if len(errors) > 1: raise WorkResourceError(errors) from error

    @staticmethod
    def _config_semantics(name, data):
        """Closed current-file profile; no evaluation, defaults or raw output."""
        require(type(data) is bytes and len(data) <= 65536
                and all(byte in {9, 10} or 32 <= byte <= 126 for byte in data), 'unsupported current configuration')
        lines = data.split(b'\n'); require(len(lines) - (data.endswith(b'\n')) <= 1024,
                                           'current configuration line limit')
        profiles = {
            'libvirtd.conf': {'auth_unix_rw': b'"none"', 'auth_unix_ro': b'"none"',
                             'unix_sock_group': b'"libvirt"', 'unix_sock_rw_perms': b'"0660"',
                             'unix_sock_ro_perms': b'"0660"'},
            'qemu.conf': {'user': b'"libvirt-qemu"', 'group': b'"kvm"',
                          'dynamic_ownership': b'0', 'remember_owner': b'0',
                          'swtpm_user': b'"swtpm"', 'swtpm_group': b'"swtpm"'},
            'libvirt.conf': {}}
        require(name in profiles)
        result = {}
        for line in lines:
            if not line.strip() or line.lstrip(b' \t').startswith(b'#'): continue
            matched = re.fullmatch(rb'[ \t]*([a-z_][a-z0-9_]*)[ \t]*=[ \t]*("[^"\\]*"|[0-9]+)[ \t]*(?:#[ -~\t]*)?', line)
            require(matched is not None, 'unsupported current configuration')
            key = matched[1].decode('ascii')
            require(key in profiles[name] and key not in result and matched[2] == profiles[name][key],
                    'unsupported current configuration')
            result[key] = matched[2].decode('ascii')
        return result

    @staticmethod
    def _config_cleanup(state):
        errors = []
        iterator, state.iterator = state.iterator, None
        if iterator is not None:
            try: iterator.close()
            except BaseException as error: errors.append(error)
        leaves, state.leaves = state.leaves, []
        directories, state.directories = state.directories, []
        for owner in [*reversed(leaves), *reversed(directories), state]:
            name = 'root' if owner is state else 'fd'
            try: work_close_descriptors(owner, (name,))
            except BaseException as error: errors.append(error)
        if errors: raise WorkResourceError(errors)

    def _config_current(self, deadline):
        state = self._config
        require(state is not None and state.root is not None and time.monotonic() < deadline)
        named = os.stat('root', dir_fd=self._process.procfd)
        require(review_directory_custody(state.root) == state.root_capture
                == [named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid])
        for owner in state.directories:
            require(review_directory_custody(owner.fd) == owner.capture)
            if owner.name is None:
                require(review_directory_custody(owner.parent) == owner.capture)
            else:
                named = os.stat(owner.name, dir_fd=owner.parent, follow_symlinks=False)
                require(owner.capture == [named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid])
        for owner in state.leaves:
            if owner.fd is None:
                try: os.stat(owner.name, dir_fd=owner.parent, follow_symlinks=False)
                except FileNotFoundError: pass
                else: raise Denied('current configuration absence changed')
            else:
                require(not os.get_inheritable(owner.fd)
                        and checkout_input_fingerprint(os.fstat(owner.fd)) == owner.capture
                        == checkout_input_fingerprint(os.stat(owner.name, dir_fd=owner.parent, follow_symlinks=False)))
        if state.hooks is not None:
            state.iterator = os.scandir(state.hooks)
            try: require(next(state.iterator, None) is None, 'unsupported current configuration hooks')
            except BaseException as error:
                iterator, state.iterator = state.iterator, None
                try: iterator.close()
                except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
                raise
            iterator, state.iterator = state.iterator, None; iterator.close()
        else:
            try: os.stat('hooks', dir_fd=state.parent, follow_symlinks=False)
            except FileNotFoundError: pass
            else: raise Denied('current configuration hooks absence changed')
        require(time.monotonic() < deadline, 'native operation budget exhausted')

    def capture_current_config(self):
        require(type(self) is NativeReviewDaemon and not self._config_attempted)
        self._config_attempted = True
        state = self._config = SimpleNamespace(root=None, root_capture=None, directories=[], leaves=[],
                                               iterator=None, hooks=None, parent=None, valid=False, evidence=None)
        try:
            deadline = self._capability._operation_deadline()
            require(self._listener_sealed and self._listener.valid)
            self._base_fence(deadline)
            operation = SimpleNamespace(deadline=deadline, queries=0, waits=0)
            self._listener_current(operation); self._base_fence(deadline)
            self._listener_cleanup(self._listener)
            # This is the kernel root link under the original held proc handle,
            # intentionally followed. All descendants use the strict shared walk.
            state.root = os.open('root', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=self._process.procfd)
            state.root_capture = review_directory_custody(state.root)
            state.parent = review_open_directory('etc/libvirt', 0, held_base=state.root, retained=state.directories)
            files = {}
            for name in ('libvirtd.conf', 'qemu.conf', 'libvirt.conf'):
                require(time.monotonic() < deadline, 'native operation budget exhausted')
                leaf = SimpleNamespace(fd=None, parent=None, name=None, capture=None); state.leaves.append(leaf)
                record = review_read_entry(state.parent, name, 65536, uid=0, retained=leaf)
                files[name] = {'absent': True} if record is None else {
                    'sha256': record['sha256'], 'capture': record['capture'],
                    'semantics': self._config_semantics(name, record['data'])}
            try: hooks = os.stat('hooks', dir_fd=state.parent, follow_symlinks=False)
            except FileNotFoundError: hooks = None
            if hooks is not None:
                state.hooks = review_open_directory('hooks', 0, held_base=state.parent, retained=state.directories)
            self._config_current(deadline)
            self._base_fence(deadline); self._listener_current(operation); self._base_fence(deadline)
            self._listener_cleanup(self._listener)
            self._config_current(deadline)
            state.evidence = encoded({'files': files, 'rootCapture': state.root_capture,
                                      'hooksAbsent': state.hooks is None, 'currentConfigurationOnly': True,
                                      'loadedConfigurationAuthenticated': False,
                                      'connectedEndpointAuthenticated': False, 'backendAdmitted': False})
            require(len(state.evidence) <= WORK_EXECUTION_BYTES)
            state.valid = self._config_sealed = True
            self.fence(deadline=deadline)
            return json.loads(state.evidence)
        except BaseException as error:
            self._config_sealed = state.valid = False
            errors = [error]
            try: self._config_cleanup(state)
            except BaseException as cleanup: errors.append(cleanup)
            if self._listener is not None:
                try: self._listener_cleanup(self._listener)
                except BaseException as cleanup: errors.append(cleanup)
            if len(errors) > 1: raise WorkResourceError(errors) from error
            raise

    def current_config_evidence(self):
        try:
            deadline = self._capability._operation_deadline()
            self.fence(deadline=deadline)
            require(self._config_sealed and self._config.valid)
            value = json.loads(self._config.evidence)
            self.fence(deadline=deadline)
            return value
        except BaseException as error:
            self._evidence_failure(error)
            raise

    def _base_fence(self, deadline):
        require(not self._closed and type(self._observation) is NativeManagerObservation)
        self._controller.fence(deadline=deadline); self._process_current(); self._paths_current()
        with WorkManagerConnection.for_native_review(self._capability, self._controller._claim['managerIdentity'], deadline=deadline) as manager:
            manager.native_snapshot('daemon', expected=self._observation)
            self._process_current(); self._paths_current()
            manager.native_snapshot('daemon', expected=self._observation)
        self._process_current(); self._paths_current(); self._controller._local_current()

    def fence(self, *, deadline=None):
        try:
            if self._listener_attempted:
                require(self._listener_sealed and self._listener.valid, 'original listener capture unconfirmed')
            if self._config_attempted:
                require(self._config_sealed and self._config.valid, 'original current configuration capture unconfirmed')
            deadline = self._capability._operation_deadline(deadline)
            original = getattr(self._controller, '_daemon_manager', None)
            if original is not None: original.native_daemon_retained(self._controller, deadline=deadline)
            self._base_fence(deadline)
            if self._listener_attempted:
                operation = SimpleNamespace(deadline=deadline, queries=0, waits=0)
                self._listener_current(operation)
                self._base_fence(deadline)
                self._listener_cleanup(self._listener)
            if self._config_attempted:
                self._config_current(deadline)
                self._base_fence(deadline)
            if original is not None: original.native_daemon_retained(self._controller, deadline=deadline)
            require(time.monotonic() < deadline, 'native operation budget exhausted')
        except BaseException as error:
            self._evidence_failure(error)
            raise

    def evidence(self):
        try:
            require(self._evidence_bytes is not None)
            deadline = self._capability._operation_deadline()
            self.fence(deadline=deadline)
            value = json.loads(self._evidence_bytes, object_pairs_hook=unique_object)
            self.fence(deadline=deadline)
            return value
        except BaseException as error:
            self._evidence_failure(error)
            raise

    def close(self):
        self._closed = True; errors = []
        if self._config is not None:
            self._config.valid = self._config_sealed = False
            try: self._config_cleanup(self._config)
            except BaseException as error: errors.append(error)
        if self._listener is not None:
            self._listener.valid = False
            try: self._listener_cleanup(self._listener, persistent=True)
            except BaseException as error: errors.append(error)
        process, self._process = self._process, None
        if process is not None:
            try: process.close()
            except BaseException as error: errors.append(error)
        try: work_close_descriptors(self.namespaces, ('net', 'cgroup', 'mnt', 'user', 'pid'))
        except BaseException as error: errors.append(error)
        try: work_close_descriptors(self, ('controller_net', 'node', 'parent', 'executable', 'tool'))
        except BaseException as error: errors.append(error)
        if errors: raise WorkResourceError(errors)


class NativeReviewVolumes:
    """Original copy owner; no public constructor, adoption or deletion path.

    Cancellation only marks the journal. It cannot close/delete an active
    writer, and no JSON record can reconstruct this in-process ready owner.
    """
    def __init__(self, *args, **kwargs):
        raise Denied('native volumes require original journal and copy custody')

    @classmethod
    def _allocate(cls, capability, controller):
        require(type(capability) is NativeReviewCapability and type(controller) is NativeReviewController
                and controller._capability is capability and controller._sealed and not controller._copy_attempted)
        controller.fence()
        request = capability._before_mutation()
        require(len(os.listdir('/proc/self/task')) == 1)
        result = object.__new__(cls)
        result.parent = result.directory = result.disk = result.seed = result.seed_write = None
        result._writer = None
        result._capability = capability
        result._controller = controller
        result._active = result._ready = result._attempted = result._closed = False
        result._evidence_bytes = None
        try:
            controller._copy_attempted = True
            result._writer = controller._process  # Borrowed; controller owns this original for the whole lifetime.
            require(result._writer.observe()[0] == 0)
            WorkProcessHandle._filesystem(result._writer.pidfd, 0x50494446)
            result._writer_birth = result._writer.observe()
            with work_execution_lock(request['allocationId'], kind='native-review'):
                _, result._intent_sha, phase = work_execution_record(request['allocationId'],
                    kind='native-review', native_capability=capability)
                require(phase['phase'] == 'controller-bound' and phase['sequence'] == phase['progress'] == 2
                        and phase['evidence']['invocationSha256'] == hashlib.sha256(controller._invocation_bytes).hexdigest())
                result._copy_phase_sha = hashlib.sha256(encoded(phase)).hexdigest()
                path = capability._volume_path()
                _work_execution_native_empty(path.parent, set())
                result.parent = review_open_directory(immutable(path.parent), 0)
                result._parent_binding = cls._directory_binding(result.parent)
                os.mkdir(path.name, 0o700, dir_fd=result.parent)  # Exclusive; never adopt.
                result.directory = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                           dir_fd=result.parent)
                result._directory = cls._directory_binding(result.directory)
                result._directories_current()
                os.fsync(result.directory); os.fsync(result.parent)
            controller._volumes = result
            return result
        except BaseException as error:
            try: result.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    @staticmethod
    def _directory_binding(fd):
        info = os.fstat(fd)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) == 0o700)
        return {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode, 'uid': info.st_uid, 'gid': info.st_gid}

    def _directories_current(self):
        require(not self._closed)
        path = self._capability._volume_path()
        require(self._directory_binding(self.parent) == self._parent_binding
                and self._directory_binding(self.directory) == self._directory)
        for original, named in ((self._parent_binding, path.parent), (self._directory, path)):
            info = immutable(named).lstat()
            require({'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode,
                     'uid': info.st_uid, 'gid': info.st_gid} == original, 'native copy directory replaced')
        require(os.readlink('/proc/self/fd/' + str(self.directory)) == str(path))

    def _writer_current(self):
        self._capability._current()
        require(not self._closed and self._writer is not None and self._writer.pid == os.getpid()
                and self._writer.observe() == self._writer_birth
                and len(os.listdir('/proc/self/task')) == 1, 'original native copy owner differs')
        self._directories_current()
        self._controller._local_current()

    def _file_current(self, name, fd, fingerprint):
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_dev == self._directory['device']
                and checkout_input_fingerprint(info) == fingerprint
                and checkout_input_fingerprint(os.stat(name, dir_fd=self.directory, follow_symlinks=False)) == fingerprint,
                'original native copied file changed')

    def _copy_file(self, name, destination, source, record):
        original = checkout_input_fingerprint(os.fstat(source))
        size = record['size']; expected = record['sha256']
        require(type(size) is int and 0 < size <= (2 * 1024**3 if name == 'disk.qcow2' else 32 * 1024**2))
        if name == 'disk.qcow2':
            require(os.pread(source, 112, 0) == NATIVE_VOLUME_QCOW_HEADER, 'admitted native QCOW2 header differs')
        digest = hashlib.sha256(); offset = 0
        while offset < size:
            self._capability._before_mutation()
            wanted = min(1024**2, size - offset); chunk = os.pread(source, wanted, offset)
            require(len(chunk) == wanted, 'native original input read incomplete')
            require(os.pwrite(destination, chunk, offset) == len(chunk), 'native root copy write incomplete')
            digest.update(chunk); offset += len(chunk)
        require(digest.hexdigest() == expected and os.pread(source, 1, size) == b''
                and checkout_input_fingerprint(os.fstat(source)) == original, 'native input changed during copy')
        os.fsync(destination)
        # Capture INSIDE the destination hash transaction, never after a
        # verified owner returns. Source context must also exit successfully.
        capture = checkout_input_fingerprint(os.fstat(destination))
        self._file_current(name, destination, capture)
        digest = hashlib.sha256(); offset = 0
        while offset < size:
            wanted = min(1024**2, size - offset); chunk = os.pread(destination, wanted, offset)
            require(len(chunk) == wanted, 'native copied file read incomplete')
            digest.update(chunk); offset += len(chunk)
        require(os.fstat(destination).st_size == size and digest.hexdigest() == expected)
        self._file_current(name, destination, capture)
        return capture

    def prepare(self):
        require(not self._attempted and not self._active and not self._ready)
        self._writer_current(); self._attempted = self._active = True
        try:
            self._controller.fence()
            producer = self._capability._artifact_producer()
            request = self._capability.request(); records = {}
            require(producer['IMAGE_NAME'] == 'noble-server-cloudimg-amd64.img')
            with producer['root_validated_artifact_files'](self._capability, self.directory) as held:
                require(set(os.listdir(self.directory)) == set(), 'native copy directory not empty')
                for name, source_name, slot, sha_key in (
                        ('disk.qcow2', producer['IMAGE_NAME'], 'disk', 'imageSha256'),
                        ('seed.iso', 'seed.iso', 'seed_write', 'seedSha256')):
                    source_record = held['records'][source_name]
                    require(source_record['sha256'] == request[sha_key])
                    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 0o600, dir_fd=self.directory)
                    setattr(self, slot, fd)
                    capture = self._copy_file(name, fd, held['files'][source_name], source_record)
                    records[name] = {'admittedInputName': source_name, 'inputSha256': request[sha_key],
                        'inputSize': source_record['size'], 'access': 'read-write' if name == 'disk.qcow2' else 'read-only',
                        'initialFingerprint': dict(zip(NATIVE_VOLUME_FINGERPRINT, capture))}
                self.seed = os.open('seed.iso', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.directory)
                self._file_current('seed.iso', self.seed,
                    tuple(records['seed.iso']['initialFingerprint'][key] for key in NATIVE_VOLUME_FINGERPRINT))
                work_close_descriptors(self, ('seed_write',))
                os.fsync(self.directory); os.fsync(self.parent)
            # Full producer verifier, including its cleanup, has now returned.
            self._writer_current(); self._capability._before_mutation()
            self._controller.fence()
            require(set(os.listdir(self.directory)) == {'disk.qcow2', 'seed.iso'})
            evidence = {'schema': 1, 'kind': 'native-review-volumes', 'allocationId': request['allocationId'],
                'intentSha256': self._intent_sha, 'requestSha256': hashlib.sha256(self._capability._request).hexdigest(),
                'componentSha256': request['componentSha256'], 'producerSha256':
                    self._capability._context['manifest']['producer']['sha256'],
                'artifactReceiptSha256': request['artifactReceiptSha256'], 'directory': self._directory, 'files': records}
            _work_execution_native_volume_shape(self._capability, self._intent_sha, evidence)
            self._evidence_bytes = encoded(evidence)
            for name, slot in (('disk.qcow2', 'disk'), ('seed.iso', 'seed')):
                self._file_current(name, getattr(self, slot), tuple(records[name]['initialFingerprint'][key] for key in NATIVE_VOLUME_FINGERPRINT))
        finally:
            self._active = False
        self._ready = True
        return self.evidence()

    def evidence(self):
        require(self._ready and not self._active and not self._closed)
        self._writer_current()
        value = json.loads(self._evidence_bytes, object_pairs_hook=unique_object)
        _work_execution_native_volume_shape(self._capability, self._intent_sha, value)
        require(set(os.listdir(self.directory)) == {'disk.qcow2', 'seed.iso'})
        for name, slot, access in (('disk.qcow2', 'disk', os.O_RDWR), ('seed.iso', 'seed', os.O_RDONLY)):
            fd = getattr(self, slot)
            require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == access and not os.get_inheritable(fd))
            self._file_current(name, fd, tuple(value['files'][name]['initialFingerprint'][key] for key in NATIVE_VOLUME_FINGERPRINT))
        return value

    def commit(self):
        self._controller.fence()
        value = self.evidence()
        _, _, previous = work_execution_record(value['allocationId'], kind='native-review', native_capability=self._capability)
        if previous['phase'] == 'reserved': proposed = previous
        else:
            require(previous['phase'] == 'controller-bound' and hashlib.sha256(encoded(previous)).hexdigest() == self._copy_phase_sha)
            proposed = json.loads(encoded(previous))
            proposed.update(phase='reserved', sequence=3, progress=3, previousPhaseSha256=self._copy_phase_sha)
            proposed['evidence']['volumesSha256'] = hashlib.sha256(self._evidence_bytes).hexdigest()
        return _work_execution_native_cas(self._capability, self._copy_phase_sha, proposed, _volumes=self)

    def close(self):
        require(not self._active, 'active native copy owner cannot close or delete')
        child = self._controller._backend_child
        require(child is None or child.cleanup_done, 'original native child still owns volume descriptors')
        self._closed = True; errors = []
        writer, self._writer = self._writer, None
        # Borrowed original writer remains owned by the controller.
        try: work_close_descriptors(self, ('seed_write', 'seed', 'disk', 'directory', 'parent'))
        except BaseException as error: errors.append(error)
        if errors: raise WorkResourceError(errors)


def work_execution_record(identifier, *, kind='registered', native_capability=None):
    require(type(kind) is str and kind in {'registered', 'native-review'})
    if kind == 'native-review': return _work_execution_native_record(identifier, native_capability)
    require(native_capability is None)
    root, path, phase_path = work_execution_paths(identifier)
    data = work_execution_read(path); record = json.loads(data, object_pairs_hook=unique_object)
    if (type(record) is dict and type(record.get('schema')) is int and record['schema'] == 4
            and record.get('kind') == 'registered-artifact-root-intent/v1'):
        return registered_artifact_native().record(identifier)
    require(type(record) is dict and type(record.get('schema')) is int and record['schema'] in {1, 2, 3})
    require(set(record) == {'schema', 'request', 'admission', 'artifactRoot', 'deadlineMonotonic', 'bootId'} |
            ({'context', 'contextSha256'} if record['schema'] >= 2 else set()) |
            ({'manager', 'managerSha256'} if record['schema'] == 3 else set()))
    request = work_execution_shape(record['request'])
    require(hashlib.sha256(encoded(request)).hexdigest() == identifier)
    require(type(record['deadlineMonotonic']) in {int, float} and 0 < record['deadlineMonotonic'] < float('inf'))
    require(type(record['bootId']) is str and re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', record['bootId']))
    admission = record['admission']
    require(type(admission) is dict and admission.get('admissionId') == request['admissionId']
            and admission.get('runtimeSourceSha256') == request['runtimeSourceSha256']
            and type(admission.get('uid')) is int and admission['uid'] > 0
            and type(admission.get('expiresAt')) is int and request['deadline'] <= admission['expiresAt'])
    require(record['artifactRoot'] == str(INSTALL / 'work-artifacts' / str(admission['uid']) / request['artifactRequestSha256']))
    if record['schema'] >= 2:
        context = record['context']
        require(type(context) is dict and set(context) == {'context', 'peer'}
                and hashlib.sha256(encoded(context)).hexdigest() == record['contextSha256'])
        work_execution_context_peer_shape(context['peer'])
        observed = context['context']; work_execution_context_shape(observed, admission, observed['nonce'])
        require(all(observed[k] == request[k] for k in ('generation', 'incarnation')))
    if record['schema'] == 3:
        manager = work_manager_contract(identifier, request['runtimeSourceSha256'])
        require(encoded(record['manager']) == encoded(manager)
                and record['managerSha256'] == hashlib.sha256(encoded(manager)).hexdigest())
    intent_sha = hashlib.sha256(data).hexdigest()
    with contextlib.ExitStack() as custody:
        root_fd = review_open_directory(immutable(root), 0); custody.callback(os.close, root_fd)
        root_info = os.fstat(root_fd)
        require(root_info.st_uid == root_info.st_gid == 0 and stat.S_IMODE(root_info.st_mode) == 0o700)
        directories = {}; absent = set(); empty = []

        def directory(name, missing=False):
            try: before = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                require(missing)
                absent.add(name)
                return None
            require(stat.S_ISDIR(before.st_mode))
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
            custody.callback(os.close, fd)
            info = os.fstat(fd)
            require((info.st_dev, info.st_ino) == (before.st_dev, before.st_ino)
                    and info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o700)
            directories[name] = (info.st_dev, info.st_ino), fd
            return fd

        phase_fd = directory('phases')
        try: before = os.stat(phase_path.name, dir_fd=phase_fd, follow_symlinks=False)
        except FileNotFoundError:
            # Only an absent leaf in held root custody can be initial interrupted
            # publication. Any later owner evidence makes reconstruction unsafe.
            for category in ('manager', 'invocations'):
                fd = directory(category, missing=True)
                if fd is None: continue
                try: os.stat(path.name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError: pass
                else: raise Denied('execution phase missing with surviving later custody')
                empty.append(fd)
            try: os.stat(phase_path.name, dir_fd=phase_fd, follow_symlinks=False)
            except FileNotFoundError: phase = None
            else: raise Denied('execution phase changed during absence observation')
        else:
            value = work_execution_json(phase_path, WORK_EXECUTION_PHASE_BYTES, parent=phase_fd, expected=before)
            after = os.stat(phase_path.name, dir_fd=phase_fd, follow_symlinks=False)
            require((before.st_dev, before.st_ino) == (after.st_dev, after.st_ino), 'execution phase custody changed')
            # Referenced manager/invocation loss is NEVER initial phase absence.
            phase = work_execution_phase(identifier, intent_sha, value)
        visible_root = immutable(root).lstat()
        require((visible_root.st_dev, visible_root.st_ino) == (root_info.st_dev, root_info.st_ino))
        for name, (identity, fd) in directories.items():
            visible = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            require((visible.st_dev, visible.st_ino) == identity and stat.S_ISDIR(visible.st_mode))
        for fd in (root_fd, *[fd for _, fd in directories.values()]):
            info = os.fstat(fd)
            require(info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o700)
        for name in absent:
            try: os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError: pass
            else: raise Denied('execution metadata changed during absence observation')
        for fd in empty:
            try: os.stat(path.name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError: pass
            else: raise Denied('execution evidence changed during absence observation')
    return record, intent_sha, phase


def work_execution_boot():
    value = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    require(re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', value))
    return value


def work_execution_policy():
    # Status must not rehash vendor trees, call helpers, or load an old engine.
    # Validate only bounded current root custody and the actual executing bytes.
    stored = work_execution_json(POLICY, mode=0o644)
    require(type(stored) is dict and set(stored) == {'policy', 'files', 'executableSha256'})
    policy = stored['policy']; files = stored['files']
    require(type(policy) is dict and type(policy.get('schema')) is int and policy['schema'] in {3, 4}
            and type(policy.get('operatorUid')) is int)
    require(type(files) is dict and 0 < len(files) <= 64
            and all(type(k) is str and len(k) <= 256 and type(v) is str and re.fullmatch('[a-f0-9]{64}', v) for k, v in files.items())
            and source_digest(files) == policy.get('sourceSha256'))
    executing = Path(__file__)
    require(executing in {BROKER, INSTALL / 'agent-runtime' / policy['sourceSha256'] / 'shell/lib/agent-runtime.py'})
    # Both source transitions and initial publication install Python code as
    # root0644; the fixed isolated interpreter executes these data files.
    mode = 0o644
    require(hashlib.sha256(work_execution_read(executing, 1024 * 1024, mode)).hexdigest() == files.get('shell/lib/agent-runtime.py'))
    work_execution_operator(policy)
    return policy


def work_execution_observation(identifier, record, intent_sha, phase):
    request = record['request']
    return {'schema': 1, 'executionId': identifier, 'requestSha256': identifier, 'intentSha256': intent_sha,
            'phase': phase['phase'] if phase is not None else 'interrupted',
            'admissionId': request['admissionId'], 'generation': request['generation'], 'incarnation': request['incarnation'],
            'deadline': request['deadline'],
            'expired': record['bootId'] != work_execution_boot() or time.time() >= request['deadline'] or time.monotonic() >= record['deadlineMonotonic'],
            'launchAuthority': False, 'active': False, 'reaped': False, 'credentialDelivery': False, 'databaseAdmitted': False}


def work_execution_status(identifier):
    work_execution_policy()
    if _registered_artifact_record_header(identifier):
        print(json.dumps(registered_artifact_native().status(identifier)))
        return
    record, intent_sha, phase = work_execution_record(identifier)
    print(json.dumps(work_execution_observation(identifier, record, intent_sha, phase)))


_registered_work_native_cache = None


def registered_work_native():
    """Load only the two modules in the current immutable source manifest.

    There is no caller-selected plugin, executable or import search path.
    An original worker retains this adapter for unconditional child cleanup;
    subsequent entrypoints must authenticate the currently installed source.
    """
    global _registered_work_native_cache
    policy = work_execution_policy()
    stored = work_execution_json(POLICY, mode=0o644)
    require(stored['policy'] == policy)
    source = policy['sourceSha256']
    root = INSTALL / 'agent-runtime' / source / 'shell/lib'
    captured = []
    for name in ('registered-blocked-owner.py', 'registered-work-native.py'):
        key = 'shell/lib/' + name
        require(key in stored['files'])
        raw = work_execution_read(root / name, 256 * 1024, 0o644)
        require(hashlib.sha256(raw).hexdigest() == stored['files'][key],
                'registered native module source differs')
        captured.append((name, raw))
    require(work_execution_json(POLICY, mode=0o644) == stored,
            'registered native source changed during load')
    if _registered_work_native_cache is not None:
        cached_source, adapter = _registered_work_native_cache
        require(cached_source == source, 'registered native process source changed')
        return adapter
    modules = []
    try:
        for index, (name, raw) in enumerate(captured):
            module_name = '_revealfleet_registered_' + str(index) + '_' + source
            require(module_name not in sys.modules, 'registered module already partly loaded')
            module = ModuleType(module_name)
            module.__file__ = str(root / name)
            sys.modules[module_name] = module
            modules.append((module_name, module))
            exec(compile(raw, module.__file__, 'exec'), module.__dict__)
        adapter = modules[1][1].configure(sys.modules[__name__], modules[0][1])
        require(work_execution_json(POLICY, mode=0o644) == stored)
        _registered_work_native_cache = (source, adapter)
        return adapter
    except BaseException:
        for module_name, module in reversed(modules):
            if sys.modules.get(module_name) is module:
                del sys.modules[module_name]
        raise


_registered_artifact_native_cache = None


def _registered_artifact_record_header(identifier):
    work_execution_identifier(identifier)
    raw = work_execution_read(work_execution_paths(identifier)[1])
    record = json.loads(raw, object_pairs_hook=unique_object)
    return (type(record) is dict and type(record.get('schema')) is int and record['schema'] == 4
            and record.get('kind') == 'registered-artifact-root-intent/v1')


def _registered_artifact_execute(source, root, payloads, names, label):
    # Names are a fixed private composition subset, never caller paths/plugins.
    require(label in {'active', 'finalize'} and tuple(names) == (
        tuple(key for key, _ in REGISTERED_ARTIFACT_MODULES) if label == 'active' else
        ('owner', 'intent', 'journal', 'custody', 'native')))
    modules = {}; registered = []
    try:
        filenames = dict(REGISTERED_ARTIFACT_MODULES)
        for key in names:
            filename = filenames[key]; module_name = '_revealfleet_artifact_' + label + '_' + key + '_' + source
            require(module_name not in sys.modules, 'artifact module already partly loaded')
            module = ModuleType(module_name); module.__file__ = str(root / filename)
            sys.modules[module_name] = module; registered.append((module_name, module))
            exec(compile(payloads['shell/lib/' + filename], module.__file__, 'exec'), module.__dict__)
            modules[key] = module
        return modules, registered
    except BaseException:
        for name, module in reversed(registered):
            if sys.modules.get(name) is module: del sys.modules[name]
        raise


def registered_artifact_native():
    """Only the current hash-accepted fixed modules; no blocked fallback."""
    global _registered_artifact_native_cache
    policy = work_execution_policy(); stored = work_execution_json(POLICY, mode=0o644)
    require(stored['policy'] == policy and set(stored['files']) == REGISTERED_ARTIFACT_ALL_FILES,
            'complete fixed artifact source inventory required')
    source = policy['sourceSha256']; root = INSTALL / 'agent-runtime' / source / 'shell/lib'
    payloads = {}
    for key in sorted(REGISTERED_ARTIFACT_EXTRA_FILES):
        limit = 65536 if key in REGISTERED_ARTIFACT_DATA_FILES else 256 * 1024
        raw = work_execution_read(root / Path(key).name, limit, 0o644)
        require(hashlib.sha256(raw).hexdigest() == stored['files'][key], 'accepted artifact component differs')
        payloads[key] = raw
    require(work_execution_json(POLICY, mode=0o644) == stored, 'artifact source changed before import')
    if _registered_artifact_native_cache is not None:
        cached_source, adapter = _registered_artifact_native_cache
        require(cached_source == source, 'artifact process source changed')
        return adapter
    # The exact unchanged blocked model provides shared Binding/RootWorker types,
    # but its blocked owner/worker is never selected for schema2 artifact work.
    model = registered_work_native().m
    modules, registered = _registered_artifact_execute(source, root, payloads,
        tuple(key for key, _ in REGISTERED_ARTIFACT_MODULES), 'active')
    try:
        adapter = modules['native'].configure(sys.modules[__name__], model=model,
            owner=modules['owner'], intent=modules['intent'], mapper=modules['mapper'],
            capsule=modules['capsule'], kernel=modules['kernel'], journal=modules['journal'],
            custody=modules['custody'], queries=modules['queries'], authority=modules['authority'],
            rpc=modules['rpc'], worker=modules['worker'])
        require(work_execution_json(POLICY, mode=0o644) == stored, 'artifact source changed during composition')
        _registered_artifact_native_cache = (source, adapter)
        return adapter
    except BaseException:
        for name, module in reversed(registered):
            if sys.modules.get(name) is module: del sys.modules[name]
        raise


def registered_work_root_authority(identifier, operation, challenge, scope):
    work_execution_identifier(identifier); work_execution_identifier(challenge)
    require(type(operation) is str and operation in {'verify', 'authenticate', 'reaped',
        'helper-active', 'helper-cleanup', 'task-context', 'task-natural-outcome'}
        and type(scope) is str, 'closed registered authority operation/scope required')
    if operation in {'authenticate', 'task-context', 'task-natural-outcome'}:
        work_execution_identifier(scope)
    elif operation in {'verify', 'reaped'}:
        require(re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', scope),
                'exact daemon incarnation scope syntax required')
    else:
        require(scope == 'lease', 'fixed helper lease scope required')
    if operation in {'task-context', 'task-natural-outcome'}:
        return registered_artifact_native().rootAuthorityView(identifier, operation, challenge, scope)
    if _registered_artifact_record_header(identifier):
        return registered_artifact_native().rootAuthorityView(identifier, operation, challenge, scope)
    return registered_work_native().rootAuthorityView(identifier, operation, challenge, scope)


def _registered_work_historical_source(source):
    """Bounded immutable generation DATA, no vendor tree or policy rollback."""
    work_execution_identifier(source)
    root = immutable(INSTALL / 'agent-runtime' / source)
    deadline = time.monotonic() + 4
    captures = {}; entries = 0
    names = [Path('bootstrap.sh'), *[Path('shell/bin') / name for name in (*ROLES.values(), *HELPERS)],
             Path('shell/grok-home/AGENTS.md')]
    pending = [root / 'shell/lib']
    while pending:
        directory = immutable(pending.pop())
        require(time.monotonic() < deadline)
        captures[directory] = checkout_input_fingerprint(directory.lstat())
        with os.scandir(directory) as listing:
            for entry in listing:
                entries += 1
                require(entries <= 256 and time.monotonic() < deadline)
                path = Path(entry.path); info = path.lstat()
                require(not stat.S_ISLNK(info.st_mode) and info.st_uid == info.st_gid == 0
                        and not info.st_mode & 0o022)
                if stat.S_ISDIR(info.st_mode):
                    require(len(path.relative_to(root).parts) <= 8)
                    if path.name != '__pycache__': pending.append(path)
                else:
                    require(stat.S_ISREG(info.st_mode))
                    relative = path.relative_to(root)
                    if path.suffix in {'.sh', '.py'} or str(relative) in REGISTERED_ARTIFACT_DATA_FILES:
                        names.append(relative)
    require(len(names) <= 64 and len(set(names)) == len(names))
    artifact = any(str(name) in REGISTERED_ARTIFACT_EXTRA_FILES for name in names)
    require(set(map(str, names)) == (REGISTERED_ARTIFACT_ALL_FILES if artifact else REGISTERED_ARTIFACT_BASE_FILES),
            'historical source inventory is partial or unknown')
    files = {}; payloads = {}; total = 0
    for name in sorted(names):
        require(time.monotonic() < deadline)
        path = immutable(root / name); captures[path] = checkout_input_fingerprint(path.lstat())
        mode = 0o755 if str(name).startswith('shell/bin/') else 0o644
        raw = work_execution_read(path, 1024 * 1024, mode)
        total += len(raw); require(total <= 16 * 1024 * 1024)
        files[str(name)] = hashlib.sha256(raw).hexdigest()
        if str(name) in {'shell/lib/registered-blocked-owner.py', 'shell/lib/registered-work-native.py'} | REGISTERED_ARTIFACT_PY_FILES:
            require(len(raw) <= 256 * 1024); payloads[str(name)] = raw
        if str(name) == 'shell/lib/agent-runtime.py':
            require(Path(__file__) == path and sys.argv[0] == str(path),
                    'historical finalizer must execute its exact immutable engine')
    require(source_digest(files) == source and len(payloads) == (14 if artifact else 2),
            'historical generation digest or native components differ')
    for path, capture in captures.items():
        require(checkout_input_fingerprint(immutable(path).lstat()) == capture)
    require(time.monotonic() < deadline)
    return root, payloads


@contextlib.contextmanager
def _registered_work_existing_lock(identifier):
    """Historical read-only lock: absent metadata is never reconstructed."""
    work_execution_identifier(identifier)
    deadline = time.monotonic() + 4
    root = POLICY.parent / 'work-executions'
    for path in (root, root / 'phases', root / 'locks'):
        info = immutable(path).lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) == 0o700)
    path = root / 'locks' / (identifier + '.lock')
    fd = os.open(immutable(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        original = checkout_input_fingerprint(os.fstat(fd))
        def current():
            info = os.fstat(fd)
            require(time.monotonic() < deadline and stat.S_ISREG(info.st_mode)
                    and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                    and info.st_size == 0 and stat.S_IMODE(info.st_mode) == 0o600
                    and checkout_input_fingerprint(info) == original
                    and checkout_input_fingerprint(immutable(path).lstat()) == original,
                    'historical execution lock custody differs')
        current(); work_lock_acquire(fd, deadline=deadline); current()
        yield
        current()
    finally: os.close(fd)


def registered_work_native_for_finalize(identifier, nonce):
    """Exact old-engine finalizer only. This never enables worker or submit."""
    work_execution_identifier(identifier); work_execution_identifier(nonce)
    require(os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0)
            and 'SUDO_UID' not in os.environ)
    engine = Path(__file__)
    require(engine.name == 'agent-runtime.py' and engine.parent.name == 'lib'
            and engine.parent.parent.name == 'shell')
    generation = engine.parent.parent.parent; source = generation.name
    work_execution_identifier(source)
    require(generation == INSTALL / 'agent-runtime' / source
            and sys.argv == [str(engine), 'work-execution-finalize', identifier, nonce])
    # Historical fixed contract and root journal authenticate code selection
    # before importing either module. No current-source admission is inferred.
    root = POLICY.parent / 'work-executions'
    with _registered_work_existing_lock(identifier):
        intent_raw = work_execution_read(root / (identifier + '.json'))
        record = json.loads(intent_raw, object_pairs_hook=unique_object)
        claim_raw = work_execution_read(root / 'manager' / (identifier + '.json'))
        claim = work_manager_claim_shape(json.loads(claim_raw, object_pairs_hook=unique_object))
        require(intent_raw == encoded(record) and claim_raw == encoded(claim)
                and record['schema'] == 3 and hashlib.sha256(encoded(work_execution_shape(record['request']))).hexdigest() == identifier
                and record['request']['runtimeSourceSha256'] == source
                and claim['schema'] == 3 and claim['executionId'] == identifier
                and claim['intentSha256'] == hashlib.sha256(intent_raw).hexdigest()
                and claim['baseManagerSha256'] == record['managerSha256']
                and claim['bootId'] == record['bootId'] and claim['submissionNonce'] == nonce
                and claim['manager']['sourceSha256'] == source
                and claim['properties']['ExecStopPost']['value'][0][1][2:] == sys.argv)
    generation, payloads = _registered_work_historical_source(source)
    modules = []
    try:
        for index, name in enumerate(('registered-blocked-owner.py', 'registered-work-native.py')):
            module_name = '_revealfleet_registered_finalize_' + str(index) + '_' + source
            require(module_name not in sys.modules)
            module = ModuleType(module_name); module.__file__ = str(generation / 'shell/lib' / name)
            sys.modules[module_name] = module; modules.append((module_name, module))
            exec(compile(payloads['shell/lib/' + name], module.__file__, 'exec'), module.__dict__)
        with _registered_work_existing_lock(identifier):
            require(work_execution_read(root / (identifier + '.json')) == intent_raw
                    and work_execution_read(root / 'manager' / (identifier + '.json')) == claim_raw)
        return modules[1][1].configure(sys.modules[__name__], modules[0][1])
    except BaseException:
        for name, module in reversed(modules):
            if sys.modules.get(name) is module: del sys.modules[name]
        raise


def registered_artifact_native_for_finalize(identifier, nonce):
    """Immutable historical generation, exposing read-only finalize only."""
    work_execution_identifier(identifier); work_execution_identifier(nonce)
    require(os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0) and 'SUDO_UID' not in os.environ)
    engine = Path(__file__); generation = engine.parent.parent.parent; source = generation.name
    work_execution_identifier(source)
    require(engine == INSTALL / 'agent-runtime' / source / 'shell/lib/agent-runtime.py'
            and sys.argv == [str(engine), 'work-execution-finalize', identifier, nonce])
    root = POLICY.parent / 'work-executions'
    with _registered_work_existing_lock(identifier):
        intent_raw = work_execution_read(root / (identifier + '.json'))
        record = json.loads(intent_raw, object_pairs_hook=unique_object)
        claim_raw = work_execution_read(root / 'manager' / (identifier + '.json'))
        claim = work_manager_claim_shape(json.loads(claim_raw, object_pairs_hook=unique_object))
        require(intent_raw == encoded(record) and claim_raw == encoded(claim)
                and type(record.get('schema')) is int and record['schema'] == 4
                and record.get('kind') == 'registered-artifact-root-intent/v1'
                and type(record['request'].get('schema')) is int and record['request']['schema'] == 2
                and hashlib.sha256(encoded(record['request'])).hexdigest() == identifier
                and record['request']['runtimeSourceSha256'] == source
                and claim['schema'] == 3 and claim['executionId'] == identifier
                and claim['intentSha256'] == hashlib.sha256(intent_raw).hexdigest()
                and claim['baseManagerSha256'] == record['managerSha256']
                and claim['bootId'] == record['bootId'] and claim['submissionNonce'] == nonce
                and claim['manager']['sourceSha256'] == source
                and claim['properties']['ExecStopPost']['value'][0][1][2:] == sys.argv)
    generation, payloads = _registered_work_historical_source(source)
    require(REGISTERED_ARTIFACT_PY_FILES <= set(payloads), 'historical artifact components absent')
    model_name = '_revealfleet_artifact_finalize_model_' + source
    require(model_name not in sys.modules)
    model = ModuleType(model_name); model.__file__ = str(generation / 'shell/lib/registered-blocked-owner.py')
    sys.modules[model_name] = model; registered = [(model_name, model)]
    try:
        exec(compile(payloads['shell/lib/registered-blocked-owner.py'], model.__file__, 'exec'), model.__dict__)
        modules, loaded = _registered_artifact_execute(source, generation / 'shell/lib', payloads,
            ('owner', 'intent', 'journal', 'custody', 'native'), 'finalize')
        registered.extend(loaded)
        with _registered_work_existing_lock(identifier):
            require(work_execution_read(root / (identifier + '.json')) == intent_raw
                    and work_execution_read(root / 'manager' / (identifier + '.json')) == claim_raw)
        return modules['native'].configure_for_finalize(sys.modules[__name__], model=model,
            owner=modules['owner'], intent=modules['intent'], journal=modules['journal'], custody=modules['custody'])
    except BaseException:
        for name, module in reversed(registered):
            if sys.modules.get(name) is module: del sys.modules[name]
        raise


def registered_work_daemon_rpc(binding, action, authorization_sha, progress):
    """One fixed root-principal message to the ORIGINAL owner daemon.

    No ordinary identity, key, proxy method, address override or retry exists.
    The worker callback checks cancellation/deadline at every <=100ms socket
    boundary and may publish terminal evidence then abort this pending call.
    A missing/late acknowledgement never creates another execution claim.
    """
    require(action in {'prepare', 'bind', 'release'} and callable(progress))
    work_execution_identifier(authorization_sha)
    cached = _registered_work_native_cache
    require(cached is not None and cached[0] == binding.runtime_source_sha256,
            'only the original retained adapter may send root operations')
    adapter = cached[1]; binding.validate(); adapter.trust.worker(binding)
    state = adapter._state(binding.execution_id)
    require(state['binding'] == binding)
    raw, authorization = adapter._read(adapter._path(authorization_sha, 'operations'))
    require(hashlib.sha256(raw).hexdigest() == authorization_sha and authorization['action'] == action)
    adapter._validate_authorization(authorization, state)
    adapter._stable(state['reads'])
    # Read current principal/address DATA without demanding current source for
    # historical release. The original kernel peer and birth remain mandatory.
    runtime = work_execution_json(POLICY, limit=65536, mode=0o644)
    policy = runtime['policy']; work_execution_operator(policy)
    peer = work_execution_context_peer_shape(state['record']['context']['peer'])
    require(peer['uid'] == policy['operatorUid'] and type(policy['operatorHome']) is str
            and Path(policy['operatorHome']).is_absolute())
    path = Path(policy['operatorHome']) / '.local/share/revealui/harness.sock'
    node = path.lstat()
    require(stat.S_ISSOCK(node.st_mode) and node.st_uid == peer['uid'] and node.st_nlink == 1)
    node_capture = checkout_input_fingerprint(node)
    deadline = time.monotonic() + 40
    with WorkProcessHandle(peer['pid']) as original, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.setblocking(False)
        def current():
            progress()  # No root journal lock is held by this transport.
            require(time.monotonic() < deadline, 'registered daemon RPC budget exhausted')
            require(original.observe() == (peer['uid'], peer['birth']), 'original daemon peer changed')
            require(checkout_input_fingerprint(path.lstat()) == node_capture,
                    'original daemon socket changed')
            fresh = work_execution_json(POLICY, limit=65536, mode=0o644)['policy']
            require(fresh['operatorUid'] == policy['operatorUid'] and fresh['operatorHome'] == policy['operatorHome'])
        def ready(read=False, write=False):
            while True:
                current()
                readable, writable, exceptional = select.select([connection] if read else [],
                    [connection] if write else [], [connection], min(.1, max(0, deadline - time.monotonic())))
                current()
                require(not exceptional, 'registered daemon RPC socket failed')
                if readable or writable: return
        current()
        status = connection.connect_ex(str(path))
        require(status in {0, errno.EINPROGRESS, errno.EAGAIN, errno.EWOULDBLOCK})
        if status != 0:
            ready(write=True)
            require(connection.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0)
        credentials = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
        require(credentials[0] == peer['pid'] and credentials[1] == peer['uid'],
                'kernel daemon principal differs from original registration peer')
        current()
        message_id = secrets.token_hex(32)
        request = {'jsonrpc': '2.0', 'id': message_id, 'method': 'work.execution.' + action,
            'params': {'executionId': binding.execution_id, 'authorizationSha256': authorization_sha}}
        payload = json.dumps(request, separators=(',', ':'), allow_nan=False).encode() + b'\n'
        offset = 0
        while offset < len(payload):
            ready(write=True)
            try: sent = connection.send(payload[offset:])
            except BlockingIOError: continue
            require(sent > 0); offset += sent
        response = bytearray()
        while b'\n' not in response:
            ready(read=True)
            try: chunk = connection.recv(4096)
            except BlockingIOError: continue
            require(chunk and len(response) + len(chunk) <= 65536, 'registered daemon RPC reply unavailable or oversized')
            response.extend(chunk)
        line, rest = bytes(response).split(b'\n', 1)
        require(not rest, 'multiple daemon replies refused')
        reply = json.loads(line, object_pairs_hook=unique_object)
        require(type(reply) is dict and set(reply) == {'jsonrpc', 'id', 'result'}
                and reply['jsonrpc'] == '2.0' and reply['id'] == message_id,
                'registered daemon RPC refused or acknowledgement uncertain')
        result = reply['result']
        require(type(result) is dict and set(result) == {'executionId', 'generation', 'phase', 'launchAuthority'}
                and result['executionId'] == binding.execution_id and result['generation'] == binding.generation
                and result['phase'] == {'prepare': 'preparing', 'bind': 'bound', 'release': 'released'}[action]
                and result['launchAuthority'] is False, 'registered daemon acknowledgement tuple differs')
        current()
        return result


def work_execution_provision(request_path, expected):
    require(os.getuid() == os.geteuid() == 0)
    data = candidate_read(Path(request_path).parent, Path(request_path).name, WORK_EXECUTION_BYTES)
    require(type(expected) is str and re.fullmatch('[a-f0-9]{64}', expected) and hashlib.sha256(data).hexdigest() == expected)
    parsed = json.loads(data, object_pairs_hook=unique_object)
    if type(parsed) is dict and type(parsed.get('schema')) is int and parsed['schema'] == 2:
        print(json.dumps(registered_artifact_native().provision(request_path, expected)))
        return
    request = work_execution_shape(parsed)
    require(data == encoded(request), 'canonical execution intent bytes required')
    identifier = expected
    policy, _ = load(); work_execution_operator(policy)
    require(type(policy.get('schema')) is int and policy['schema'] in {3, 4})
    admission = work_admission(request['admissionId'])
    require(request['runtimeSourceSha256'] == policy['sourceSha256'] == admission['runtimeSourceSha256'])
    require(time.time() < request['deadline'] <= admission['expiresAt'])
    ack = work_execution_json(POLICY.parent / 'work-admissions' / 'acknowledged' / (request['admissionId'] + '.json'), mode=0o644)
    require(ack == {'admissionId': request['admissionId'], 'generation': request['generation'], 'expiresAt': admission['expiresAt'],
            'runtimeSourceSha256': request['runtimeSourceSha256'], 'checkoutRequestSha256': admission['checkoutRequestSha256']})
    context = work_execution_context(request['admissionId'])
    def current_context():
        observed = work_execution_context(request['admissionId'])
        require(all(observed['context'][key] == request[key] for key in ('generation', 'incarnation'))
                and observed['context']['admission'] == admission and observed['peer'] == context['peer']
                and time.time() < request['deadline'], 'registered execution context changed or expired')
    require(all(context['context'][key] == request[key] for key in ('generation', 'incarnation')),
            'registered execution context differs from request')
    with contextlib.ExitStack() as tools:
        for name in TOOLS:
            require(request['tools'][name] == tool_bindings(policy.get('tools'), policy['schema'])[name]['sha256'])
            fd = open_reviewed_tool(policy, name); tools.callback(os.close, fd)
        artifact = work_execution_json(POLICY.parent / 'work-artifacts' / (request['artifactRequestSha256'] + '.json'), WORK_ARTIFACT_REQUEST_BYTES)
        require(type(artifact) is dict and set(artifact) == {'state', 'request'} and artifact['state'] == 'complete')
        artifact_request = artifact['request']; work_artifact_request(artifact_request, policy)
        require(artifact_request['schema'] == 1, 'daemon data custody does not grant registered execution')
        require(hashlib.sha256(encoded(artifact_request)).hexdigest() == request['artifactRequestSha256']
                and artifact_request['artifactSha256'] == request['artifactSha256'])
        require(all(artifact_request[k] == admission[k] for k in ('role', 'repository', 'checkoutId', 'checkoutRequestSha256')))
        files = artifact_request['files']
        require(type(files.get(request['entrypoint'])) is dict and set(files[request['entrypoint']]) == {'mode', 'sha256'})
        require(request['cwd'] == '.' or files.get(request['cwd']) == {'mode': 0o550, 'directory': True})
        artifact_root = INSTALL / 'work-artifacts' / str(admission['uid']) / request['artifactRequestSha256']
        work_artifact_verify(artifact_root, artifact_request, admission['uid'])
        with work_execution_lock(identifier):
            _, path, phase_path = work_execution_paths(identifier)
            # Revalidate authority after waiting, and again before acknowledging.
            require(work_admission(request['admissionId']) == admission and time.time() < request['deadline'])
            require(work_execution_json(POLICY.parent / 'work-admissions' / 'acknowledged' / (request['admissionId'] + '.json'), mode=0o644) == ack)
            current_context()
            if path.exists():
                record, intent_sha, phase = work_execution_record(identifier)
                require(record['schema'] == 3 and record['context']['peer'] == context['peer'],
                        'legacy or different-peer intent cannot be upgraded')
                require(record['request'] == request and record['admission'] == admission and record['artifactRoot'] == str(artifact_root)
                        and record['bootId'] == work_execution_boot() and time.monotonic() < record['deadlineMonotonic'])
                require(phase is None or phase['phase'] == 'prepared', 'cancelled intent is consumed')
            else:
                require(not path.is_symlink() and not phase_path.exists() and not phase_path.is_symlink(), 'unknown execution custody cannot be adopted')
                grant_record = work_execution_json(POLICY.parent / 'work-admissions' / (request['admissionId'] + '.json'), mode=0o644)
                manager = work_manager_contract(identifier, request['runtimeSourceSha256'])
                record = {'schema': 3, 'request': request, 'admission': admission, 'artifactRoot': str(artifact_root),
                          'context': context, 'contextSha256': hashlib.sha256(encoded(context)).hexdigest(),
                          'manager': manager, 'managerSha256': hashlib.sha256(encoded(manager)).hexdigest(),
                          'bootId': work_execution_boot(), 'deadlineMonotonic': min(grant_record['deadlineMonotonic'], time.monotonic() + request['deadline'] - time.time())}
                publish(path, encoded(record), 0o600)
                intent_sha = hashlib.sha256(encoded(record)).hexdigest()
                phase = None
            if phase is None:
                phase = {'schema': 1, 'executionId': identifier, 'intentSha256': intent_sha, 'phase': 'prepared', 'sequence': 0}
            # Replay completes file/directory durability; it never renews expiry.
            publish(path, encoded(record), 0o600); publish(phase_path, encoded(phase), 0o600)
            require(work_admission(request['admissionId']) == admission and time.time() < request['deadline'] and time.monotonic() < record['deadlineMonotonic'])
            require(work_execution_json(POLICY.parent / 'work-admissions' / 'acknowledged' / (request['admissionId'] + '.json'), mode=0o644) == ack)
            current_context()
            require(time.monotonic() < record['deadlineMonotonic'])
            require(work_execution_json(POLICY.parent / 'work-admissions' / 'acknowledged' / (request['admissionId'] + '.json'), mode=0o644) == ack)
            print(json.dumps(work_execution_observation(identifier, record, intent_sha, phase)))


def work_execution_cancel(identifier):
    policy = work_execution_policy(); work_execution_operator(policy)
    with work_execution_lock(identifier):
        record, intent_sha, phase = work_execution_record(identifier)
        owned = phase is not None and phase['schema'] in {2, 3, 4}
    if record['schema'] == 4:
        print(json.dumps(registered_artifact_native().request_cancel(identifier)))
        return
    if owned:
        # The native adapter publishes a derivative cancellation request. The
        # original worker owns phase changes/wait evidence; never overwrite it
        # with an inferred legacy cancelling phase or hold its lock over IPC.
        print(json.dumps(registered_work_native().request_cancel(identifier)))
        return
    with work_execution_lock(identifier):
        fresh_record, fresh_sha, fresh_phase = work_execution_record(identifier)
        require((fresh_record, fresh_sha, fresh_phase) == (record, intent_sha, phase),
                'execution changed before legacy cancellation')
        _, path, phase_path = work_execution_paths(identifier)
        intent_data = work_execution_read(path)
        require(hashlib.sha256(intent_data).hexdigest() == intent_sha)
        publish(path, intent_data, 0o600)  # Complete lost intent durability before its cancellation phase.
        cancelled = {'schema': 1, 'executionId': identifier, 'intentSha256': intent_sha, 'phase': 'cancelled', 'sequence': 1}
        if phase is None: publish(phase_path, encoded(cancelled), 0o600)
        else: replace_published(phase_path, encoded(cancelled), hashlib.sha256(encoded(phase)).hexdigest())
        print(json.dumps(work_execution_observation(identifier, record, intent_sha, cancelled)))


class WorkResourceError(Denied):
    """Internal cleanup causes, never a serialized ownership claim."""
    def __init__(self, errors):
        super().__init__('revealfleet_agent_runtime_denied: owned resource cleanup unconfirmed')
        self.errors = tuple(errors)


def work_close_descriptors(owner, names):
    """Detach every owned FD before closing; attempt all, never retry an FD."""
    errors = []
    for name in names:
        fd = getattr(owner, name)
        setattr(owner, name, None)
        if fd is not None:
            try: os.close(fd)
            except BaseException as error: errors.append(error)
    if len(errors) == 1: raise errors[0]
    if errors: raise WorkResourceError(errors) from errors[-1]


class WorkProcessHandle:
    """Pinned process identity only, never descendant or launch authority.

    Acquire the pidfd before opening proc metadata. If the numeric PID is
    recycled in between, the old pidfd reports exit, so new metadata cannot be
    accepted as belonging to the old task. All later reads use the held proc
    directory, never another lookup of the numeric PID. No path-only fallback.
    """
    def __init__(self, pid, *, deadline=None):
        self._initialise(pid, deadline=deadline)

    def _initialise(self, pid, *, native_scope=None, deadline=None, lifecycle_identity=None):
        self.pidfd = self.procfd = self.infofd = self.rootfd = None
        self.native_exe = self.native_tool = None
        self._native_tool_binding = None
        self._native_scope = native_scope
        self._native_capability = None if native_scope is None else native_scope._native_capability
        self._native_profile = None
        self._root_identity = self._observer_pid = None
        self._identity = None
        self._lifecycle_identity = lifecycle_identity
        self._terminal_only = False
        self._transfer_record = None
        require(type(pid) is int and 0 < pid < 2**31)
        require(deadline is None or type(deadline) in {int, float} and 0 < deadline < float('inf'))
        def budget():
            require(deadline is None or time.monotonic() < deadline, 'process acquisition deadline exhausted')
        require(callable(getattr(os, 'pidfd_open', None)), 'kernel process handles unavailable')
        self.pid = pid
        self.boot = None
        try:
            budget()
            self._native_profile = None if native_scope is None else native_scope._native_process_profile()
            budget()
            self.boot = work_execution_boot()
            budget()
            self.pidfd = os.pidfd_open(pid, 0)
            budget()
            if native_scope is not None:
                self._filesystem(self.pidfd, 0x50494446)  # This native host profile requires genuine PIDFS.
                budget()
            self._alive()
            budget()
            self.rootfd = os.open('/proc', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            budget()
            info = os.fstat(self.rootfd)
            self._root_identity = info.st_dev, info.st_ino
            budget()
            self._observer()  # Verify retained procfs before opening task metadata.
            budget()
            self.procfd = os.open(str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=self.rootfd)
            budget()
            require(os.fstat(self.procfd).st_dev == self._root_identity[0])
            budget()
            self._observer_pid, self.infofd = self._open_observer_info()
            budget()
            self._alive()
            budget()
            self._identity = self.observe()
            budget()
        except BaseException as error:
            try: self.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    @classmethod
    def for_lifecycle_handoff(cls, pid, request, *, root_child=False, deadline):
        # Observation only: exact installer operator or fixed root stop child.
        require(os.getuid() == os.geteuid() == 0 and request['slot'] == 'work-services')
        identity = (0, 0) if root_child else (request['operatorUid'], request['operatorGid'])
        result = object.__new__(cls)
        result._initialise(pid, deadline=deadline, lifecycle_identity=identity)
        return result

    @classmethod
    def for_native_review(cls, capability, scope):
        require(type(capability) is NativeReviewCapability and type(scope) is WorkCgroupHandle
                and getattr(scope, '_native_capability', None) is capability and scope.worker is None)
        capability._current()
        original = scope.native_census()
        result = object.__new__(cls)
        result._initialise(original['tgid'], native_scope=scope)
        try:
            require(scope.native_census() == original and result.observe() == result._identity,
                    'native original process census changed during acquisition')
            return result
        except BaseException as error:
            try: result.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    def _native_snapshot(self):
        """Closed managed credentials plus original executable/namespace/argv."""
        require(type(self._native_scope) is WorkCgroupHandle
                and self._native_profile == self._native_scope._native_process_profile())
        self._native_scope._native_current()
        for name in ('uid_map', 'gid_map'):
            require(self._read_file(self.procfd, name, 4096).split() == [b'0', b'0', b'4294967295'],
                    'managed native process namespace map differs')
        held = SimpleNamespace(directory=None, pid=None, user=None, executable=None)
        try:
            held.directory = os.open('ns', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.procfd)
            for name, kind in (('pid', 0x20000000), ('user', 0x10000000)):
                fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=held.directory)
                setattr(held, name, fd)
                self._filesystem(fd, 0x6e736673)
                require(fcntl.ioctl(fd, 0xb703) == kind)
                expected = os.stat('/proc/1/ns/' + name); actual = os.fstat(fd)
                require((expected.st_dev, expected.st_ino) == (actual.st_dev, actual.st_ino),
                        'managed native process namespace differs')
            profile = self._native_profile
            # Following exe is intentional: this is the kernel link beneath
            # retained original procfs, never a caller-provided executable.
            held.executable = os.open('exe', os.O_RDONLY | os.O_CLOEXEC, dir_fd=self.procfd)
            require(os.readlink('exe', dir_fd=self.procfd) == profile['qemuPath'], 'managed native executable path differs')
            if self.native_tool is None:
                cap = self._native_scope._native_capability
                self.native_tool, self._native_tool_binding = open_reviewed_native_tool(cap._tool_bindings['qemu'],
                    profile='native-review', name='qemu', component_sha=cap.request()['componentSha256'], with_capture=True)
            require(checkout_input_fingerprint(os.fstat(held.executable)) ==
                    checkout_input_fingerprint(os.fstat(self.native_tool)) == self._native_tool_binding,
                    'managed native executable inode differs from original reviewed tool')
            if self.native_exe is None:
                self.native_exe, held.executable = held.executable, None
            else:
                require(checkout_input_fingerprint(os.fstat(self.native_exe)) == checkout_input_fingerprint(os.fstat(held.executable)),
                        'managed native executable changed')
            raw = self._read_file(self.procfd, 'cmdline', 65536)
            require(raw.endswith(b'\0'))
            argv = raw[:-1].split(b'\0')
            require(0 < len(argv) <= 1024 and all(0 < len(arg) <= 8192 for arg in argv)
                    and argv[0] == profile['qemuPath'].encode())
            for flag, value in ((b'-uuid', profile['generation'].encode()),
                    (b'-name', ('guest=revealfleet-native-' + profile['nonce'][:24] + ',debug-threads=on').encode())):
                require(argv.count(flag) == 1 and argv.index(flag) + 1 < len(argv)
                        and argv[argv.index(flag) + 1] == value, 'managed native UUID or name differs')
        except BaseException as error:
            try: work_close_descriptors(held, ('executable', 'user', 'pid', 'directory'))
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        work_close_descriptors(held, ('executable', 'user', 'pid', 'directory'))

    @staticmethod
    def _filesystem(fd, magic):
        filesystem = (ctypes.c_long * 32)()
        require(ctypes.CDLL(None, use_errno=True).fstatfs(fd, ctypes.byref(filesystem)) == 0
                and filesystem[0] == magic, 'transferred descriptor filesystem differs')

    @staticmethod
    def _transfer_inode(fd):
        info = os.fstat(fd)
        return {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode}

    def _transfer_context(self):
        """Observe only fixed kernel namespace links below retained procfs.

        Following these two namespace links is intentional; arbitrary paths
        and namespace entry (setns/unshare) are never accepted here.
        """
        observer = self._observer()
        resources = SimpleNamespace(own=None, ns=None, pid=None, user=None)
        names = ('user', 'pid', 'ns', 'own')
        try:
            resources.own = os.open(observer, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=self.rootfd)
            resources.ns = os.open('ns', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                   dir_fd=resources.own)
            context = {}
            for name, kind in (('pid', 0x20000000), ('user', 0x10000000)):
                fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=resources.ns)
                setattr(resources, name, fd)
                self._filesystem(fd, 0x6e736673)  # nsfs
                require(fcntl.ioctl(fd, 0xb703) == kind, 'namespace type differs')  # NS_GET_NSTYPE
                context[name] = self._transfer_inode(fd)
            for name in ('uid_map', 'gid_map'):
                value = self._read_file(resources.own, name, 4096)
                require(value and value.isascii(), 'invalid namespace map')
                context[name] = value.decode('ascii')
            require(observer == self._observer(), 'transfer observer changed')
        except BaseException as error:
            try: work_close_descriptors(resources, names)
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        work_close_descriptors(resources, names)
        return observer, context

    def _transfer_snapshot(self):
        native = getattr(self, '_native_profile', None)
        if native is not None:
            self._validate_native_profile(native, self._native_capability)
        require(sys.maxsize > 2**32, '64-bit PIDFS transfer required')
        self._filesystem(self.pidfd, 0x50494446)
        self._filesystem(self.rootfd, 0x9fa0)
        self._filesystem(self.procfd, 0x9fa0)
        descriptors = {name: self._transfer_inode(getattr(self, name))
                       for name in ('pidfd', 'procfd', 'rootfd')}
        require(stat.S_IFMT(descriptors['pidfd']['mode']) == 0
                and all(stat.S_ISDIR(descriptors[name]['mode']) for name in ('procfd', 'rootfd')))
        observer, context = self._transfer_context()
        record = {'schema': 1, 'kind': 'revealfleet-process-transfer', 'pid': self.pid,
                'bootId': self.boot, 'identity': list(self._identity),
                'observer': observer, 'context': context, 'descriptors': descriptors}
        if native is not None:
            require(self._identity[0] == 64055)
            record.update(schema=2, kind='revealfleet-native-process-transfer', nativeProfile=native)
        return record

    @staticmethod
    def _validate_native_profile(profile, capability):
        require(type(capability) is NativeReviewCapability)
        request = capability._current()
        require(type(profile) is dict and set(profile) == {'schema', 'kind', 'allocationId',
            'componentSha256', 'generation', 'nonce', 'scopeSha256', 'qemuPath', 'qemuSha256', 'uid', 'gid'})
        require(type(profile['schema']) is int and profile['schema'] == 1 and profile['kind'] == 'native-qemu'
                and type(profile['uid']) is int and profile['uid'] == 64055
                and type(profile['gid']) is int and profile['gid'] == 108)
        require(all(profile[key] == request[key] for key in ('allocationId', 'componentSha256', 'generation', 'nonce')))
        tool = capability._tool_bindings['qemu']
        require(profile['qemuPath'] == tool['path'] and profile['qemuSha256'] == tool['sha256']
                and type(profile['scopeSha256']) is str and re.fullmatch('[a-f0-9]{64}', profile['scopeSha256']))

    def transfer_binding(self):
        """Export live identity DATA, not transport authentication or authority.

        The caller must retain this binding's digest independently of incoming
        SCM_RIGHTS data, authenticate its transport, and own sender/receiver ACK.
        """
        identity = self.observe()
        first = self._transfer_snapshot()
        require(first == self._transfer_snapshot() and self.observe() == identity)
        data = encoded(first)
        require(len(data) <= 16384)
        return data

    def transfer_association(self):
        """Canonical ORIGINAL binding DATA; never replace its source observer."""
        if self._transfer_record is None: return self.transfer_binding()
        if self._terminal_only:
            require(self.original_reaped())
            data = encoded(self._transfer_record)
            require(self.original_reaped())
        else:
            self.observe(); self._verify_transfer()
            data = encoded(self._transfer_record)
            self._verify_transfer(); self.observe()
        return data

    @staticmethod
    def _decode_transfer(data, anchor, *, _native_capability=None):
        require(type(data) is bytes and 0 < len(data) <= 16384 and type(anchor) is str
                and re.fullmatch('[a-f0-9]{64}', anchor)
                and hashlib.sha256(data).hexdigest() == anchor, 'transfer anchor differs')
        try: record = json.loads(data, object_pairs_hook=unique_object)
        except (ValueError, UnicodeError) as error: raise Denied('invalid transfer record') from error
        fields = {'schema', 'kind', 'pid', 'bootId', 'identity', 'observer', 'context', 'descriptors'}
        native = _native_capability is not None
        if native: fields.add('nativeProfile')
        require(type(record) is dict and encoded(record) == data and set(record) == fields)
        if native: WorkProcessHandle._validate_native_profile(record['nativeProfile'], _native_capability)
        require(type(record['schema']) is int and record['schema'] == (2 if native else 1)
                and record['kind'] == ('revealfleet-native-process-transfer' if native else 'revealfleet-process-transfer')
                and type(record['pid']) is int and 0 < record['pid'] < 2**31
                and type(record['bootId']) is str
                and re.fullmatch('[a-f0-9-]{36}', record['bootId'])
                and type(record['observer']) is str and re.fullmatch('[1-9][0-9]{0,9}', record['observer']))
        identity = record['identity']
        require(type(identity) is list and len(identity) == 2 and type(identity[0]) is int
                and 0 <= identity[0] < 2**32 and type(identity[1]) is str
                and re.fullmatch(re.escape(record['bootId']) + ':[0-9]{1,20}', identity[1]))
        if native: require(identity[0] == 64055)
        descriptors = record['descriptors']; context = record['context']
        require(type(descriptors) is dict and set(descriptors) == {'pidfd', 'procfd', 'rootfd'}
                and type(context) is dict and set(context) == {'pid', 'user', 'uid_map', 'gid_map'})
        for inode in [*descriptors.values(), context['pid'], context['user']]:
            require(type(inode) is dict and set(inode) == {'device', 'inode', 'mode'}
                    and all(type(v) is int and 0 <= v < 2**64 for v in inode.values())
                    and inode['inode'] > 0 and inode['mode'] <= 0xffff)
        for name in ('uid_map', 'gid_map'):
            require(type(context[name]) is str and 0 < len(context[name]) <= 4096 and context[name].isascii())
        return record

    @classmethod
    def from_transferred(cls, binding_bytes, expected_binding_sha256, *, pidfd, procfd, rootfd, mode):
        """Duplicate borrowed originals; never acquire a target by PID or path.

        The anchor MUST come from authenticated original custody, independently
        of this incoming record. This API does not authenticate the caller,
        transport, manager or root namespace. Caller FDs are never consumed.
        """
        record = cls._decode_transfer(binding_bytes, expected_binding_sha256)
        return cls._restore_transfer(record, pidfd=pidfd, procfd=procfd, rootfd=rootfd, mode=mode)

    @classmethod
    def from_native_terminal(cls, capability, binding_bytes, expected_binding_sha256, *, pidfd, procfd, rootfd):
        """Restore only terminal originals under the same native capability.

        Binding digest must already be held by the owning controller. This is
        neither transport authentication nor a native live recovery path.
        """
        require(type(capability) is NativeReviewCapability)
        record = cls._decode_transfer(binding_bytes, expected_binding_sha256, _native_capability=capability)
        return cls._restore_transfer(record, pidfd=pidfd, procfd=procfd, rootfd=rootfd,
                                     mode='terminal', native_capability=capability)

    @classmethod
    def _restore_transfer(cls, record, *, pidfd, procfd, rootfd, mode, native_capability=None):
        originals = (pidfd, procfd, rootfd)
        require(mode in ('live', 'terminal') and type(mode) is str
                and all(type(fd) is int and fd >= 3 for fd in originals) and len(set(originals)) == 3)
        result = cls.__new__(cls)
        result.pidfd = result.procfd = result.rootfd = result.infofd = None
        result.native_exe = result.native_tool = result._native_scope = None
        result._native_tool_binding = None
        result._native_capability = native_capability
        result._native_profile = record.get('nativeProfile')
        result.pid, result.boot = record['pid'], record['bootId']
        result._identity = tuple(record['identity'])
        result._root_identity = (record['descriptors']['rootfd']['device'], record['descriptors']['rootfd']['inode'])
        result._observer_pid = None
        result._terminal_only = mode == 'terminal'
        result._transfer_record = record
        try:
            for name, fd in zip(('pidfd', 'procfd', 'rootfd'), originals):
                setattr(result, name, fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3))
            result._verify_transfer()
            result._observer_pid, result.infofd = result._open_observer_info()
            if result._terminal_only:
                require(result.original_reaped(), 'original process not reaped')
            else:
                require(result.observe() == result._identity)
                result._verify_transfer()
                require(result.observe() == result._identity)
            return result
        except BaseException as error:
            try: result.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    def _verify_transfer(self):
        require(all(getattr(self, name) is not None for name in ('pidfd', 'procfd', 'rootfd')),
                'process handle closed')
        require(self.boot == work_execution_boot(), 'transfer boot differs')
        require(all(self._transfer_inode(getattr(self, name)) == expected
                    for name, expected in self._transfer_record['descriptors'].items()),
                'original descriptor association differs')
        actual = self._transfer_snapshot()
        expected = self._transfer_record
        # The original sender PID is provenance. Namespace/map association must
        # remain exact, while the receiving observer has its own kernel PID.
        require(all(actual[key] == expected[key] for key in expected if key != 'observer'),
                'original transfer association differs')

    def original_reaped(self):
        """Only original task reaping; no descendant/resource cleanup proof."""
        require(self._terminal_only, 'terminal-only process handle required')
        require(self._observer() == self._observer_pid,
                'process observer changed; transferred receiver required')
        self._verify_transfer()
        for _ in range(2):
            poll = select.poll(); poll.register(self.pidfd, select.POLLIN | select.POLLHUP)
            events = poll.poll(0)
            require(len(events) <= 1 and all(fd == self.pidfd and not flags & ~(select.POLLIN | select.POLLHUP)
                                          for fd, flags in events), 'invalid original process poll')
            if not events or not events[0][1] & select.POLLHUP: return False
            self._verify_transfer()
        return True

    def _observer(self):
        require(self.rootfd is not None, 'process handle closed')
        info = os.fstat(self.rootfd)
        filesystem = (ctypes.c_long * 32)()
        require(stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == self._root_identity and
                ctypes.CDLL(None, use_errno=True).fstatfs(self.rootfd, ctypes.byref(filesystem)) == 0
                and filesystem[0] == 0x9fa0, 'process metadata must be retained procfs')
        # The kernel magic link identifies the observer in this ORIGINAL
        # mount's PID namespace. It is not the target PID or os.getpid().
        observer = os.readlink('self', dir_fd=self.rootfd)
        require(re.fullmatch('[1-9][0-9]{0,9}', observer))
        return observer

    def _open_observer_info(self):
        own = info = None
        try:
            observer = self._observer()
            own = os.open(observer, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=self.rootfd)
            require(os.fstat(own).st_dev == self._root_identity[0])
            info = os.open('fdinfo', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=own)
            require(os.fstat(info).st_dev == self._root_identity[0] and self._observer() == observer)
            fd, own = own, None; os.close(fd)
            result, info = info, None
            return observer, result
        except BaseException as error:
            errors = [error]
            # Detach temporaries before close; never retry a reused FD.
            descriptors = (info, own); info = own = None
            for fd in descriptors:
                if fd is not None:
                    try: os.close(fd)
                    except BaseException as cleanup: errors.append(cleanup)
            if len(errors) > 1: raise WorkResourceError(errors) from errors[-1]
            raise

    def rebind_after_fork(self):
        """Transfer only observer metadata on this live inherited object.

        No target FD, PID, path or serialized record is accepted or reopened.
        Failure retires this process's copies, never the parent's copies.
        This remains observation only, not recovery or execution authority.
        """
        new_info = old_info = None
        try:
            require(not self._terminal_only, 'terminal-only process handle')
            require(self._identity is not None and self.procfd is not None and self.infofd is not None)
            observer = self._observer()
            require(observer != self._observer_pid, 'explicit rebind requires a different fork observer')
            self._alive()
            new_observer, new_info = self._open_observer_info()
            require(new_observer == observer)
            # Validate the ACTUAL inherited pidfd against the original target
            # before replacing any observer field. Parent fdinfo is not used.
            require(self._observe_with(new_observer, new_info) == self._identity)
            old_info, self.infofd = self.infofd, new_info; new_info = None
            self._observer_pid = new_observer
            fd, old_info = old_info, None; os.close(fd)
            self.observe()
        except BaseException as error:
            errors = [error]
            descriptors = (new_info, old_info); new_info = old_info = None
            for fd in descriptors:
                if fd is not None:
                    try: os.close(fd)
                    except BaseException as cleanup: errors.append(cleanup)
            try: self.close()
            except BaseException as cleanup: errors.append(cleanup)
            if len(errors) > 1: raise WorkResourceError(errors) from errors[-1]
            raise

    def _alive(self):
        require(not self._terminal_only, 'terminal-only process handle')
        require(self.pidfd is not None, 'process handle closed')
        poll = select.poll(); poll.register(self.pidfd, select.POLLIN)
        require(not poll.poll(0), 'pinned process exited')

    def _read(self, name):
        require(self.procfd is not None and name in {'stat', 'status'})
        return self._read_file(self.procfd, name, 65536)

    @staticmethod
    def _read_file(directory, name, limit):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        try:
            result = work_read_regular_descriptor(fd, limit)
        except BaseException as error:
            # Linux close may already have released the descriptor on EINTR.
            # Retire it once, preserving the primary metadata failure too.
            try: os.close(fd)
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        os.close(fd)
        return result

    def _binding(self, observer, infofd):
        require(infofd is not None and self.pidfd is not None, 'process handle closed')
        require(self._observer() == observer, 'process observer changed; explicit fork rebind required')
        info = self._read_file(infofd, str(self.pidfd), 4096)
        pids = [line.partition(b':')[2].strip() for line in info.splitlines() if line.partition(b':')[0] == b'Pid']
        # fdinfo renders this pidfd's task in the SAME procfs mount's PID
        # namespace. A different/hidden/dead task cannot bind the proc dirfd.
        require(pids == [str(self.pid).encode()], 'pidfd and procfs process binding differs')

    @staticmethod
    def _stat_birth(raw, pid):
        require(b'(' in raw and b')' in raw, 'invalid process stat')
        prefix, fields = raw.rsplit(b')', 1)
        require(prefix.split(b'(', 1)[0].strip() == str(pid).encode())
        fields = fields.split()
        require(len(fields) > 19 and fields[0] not in {b'Z', b'X', b'x'}
                and re.fullmatch(b'[0-9]+', fields[19]), 'invalid process birth')
        return fields[19].decode('ascii')

    def _snapshot(self):
        started = self._stat_birth(self._read('stat'), self.pid)
        identity = {}
        for line in self._read('status').splitlines():
            key, separator, value = line.partition(b':')
            if separator and key in {b'Uid', b'Gid'}:
                require(key not in identity, 'duplicate process identity')
                tokens = value.split()
                require(len(tokens) == 4 and all(re.fullmatch(b'[0-9]+', v) for v in tokens))
                identity[key] = [int(v) for v in tokens]
        require(set(identity) == {b'Uid', b'Gid'})
        if getattr(self, '_lifecycle_identity', None) is not None:
            uid, gid = self._lifecycle_identity
            require(identity[b'Uid'] == [uid]*4 and identity[b'Gid'] == [gid]*4,
                    'lifecycle process credentials differ')
        elif getattr(self, '_native_profile', None) is None:
            require(len(set(identity[b'Uid'] + identity[b'Gid'])) == 1, 'process credentials differ')
        else:
            require(identity[b'Uid'] == [64055] * 4 and identity[b'Gid'] == [108] * 4,
                    'managed native credentials differ')
            self._native_snapshot()
        return identity[b'Uid'][0], self.boot + ':' + started

    def _observe_with(self, observer, infofd):
        self._alive()
        self._binding(observer, infofd)
        first = self._snapshot(); second = self._snapshot()
        self._binding(observer, infofd)
        self._alive()
        require(first == second and (self._identity is None or first == self._identity),
                'pinned process identity changed')
        return first

    def observe(self):
        return self._observe_with(self._observer_pid, self.infofd)

    def cgroup(self):
        """Bounded unified membership from the same pinned procfs task.

        This is membership data, not cgroup ownership or descendant proof.
        A reader in another cgroup namespace must not compare its own paths.
        """
        identity = self.observe()
        first = self._read_file(self.procfd, 'cgroup', 4096)
        second = self._read_file(self.procfd, 'cgroup', 4096)
        require(first == second and self.observe() == identity,
                'pinned process cgroup changed')
        require(first.startswith(b'0::/') and first.endswith(b'\n') and first.count(b'\n') == 1)
        require(first.isascii())
        path = first[3:-1].decode('ascii')
        require(len(path) <= 1024 and not any(ord(c) < 32 or ord(c) == 127 for c in path)
                and str(Path(path)) == path and '..' not in Path(path).parts)
        return path

    def close(self):
        names = tuple(name for name in ('native_exe', 'native_tool') if hasattr(self, name))
        work_close_descriptors(self, (*names, 'infofd', 'procfd', 'rootfd', 'pidfd'))

    def __enter__(self):
        self._alive()
        return self

    def __exit__(self, exc_type, error, traceback):
        try: self.close()
        except BaseException as cleanup:
            if error is not None: raise WorkResourceError((error, cleanup)) from cleanup
            raise


def work_process(pid):
    with WorkProcessHandle(pid) as handle: return handle.observe()


class WorkCgroupHandle:
    """Read-only retained cgroup-v2 custody, never an invocation/reaping proof.

    The eventual authenticated worker supplies the execution ID and its held
    process handle. No caller path, alternate mount or control write exists.
    Same-lease protection and manager invocation binding remain separate gates.
    """
    def __init__(self, identifier, worker):
        work_execution_identifier(identifier)
        self.root = self.slice = self.group = self.events = None
        self.closed = self._terminal_only = False
        self._transfer_record = None
        self.path = '/system.slice/revealfleet-work-execution-' + identifier + '.service'
        self.worker = worker
        try:
            self.birth = worker.observe(); require(self.birth[0] == 0)
            self.namespace = self._namespace()
            self.root = self._directory(immutable('/sys/fs/cgroup'))
            self.slice = self._directory('system.slice', self.root)
            self.group = self._directory(self.path.rsplit('/', 1)[1], self.slice)
            self.binding = {'schema': 1, 'path': self.path, 'bootId': work_execution_boot(),
                'namespace': self.namespace, 'root': self._inode(self.root),
                'slice': self._inode(self.slice), 'group': self._inode(self.group)}
            self.events = os.open('cgroup.events', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                  dir_fd=self.group)
            self._events_binding = self._event_inode()
            self.observe(worker)
        except BaseException as error:
            try: self.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    @classmethod
    def _for_native_controller(cls, submission, deadline):
        """Private keeper role, never a caller-supplied path or guest profile."""
        require(type(submission) is NativeReviewSubmission and submission._controller_capture_sealed
                and submission._controller_scope_attempted and submission._controller_scope is None)
        require(type(deadline) in {int, float} and 0 < deadline < float('inf')
                and deadline <= min(time.monotonic() + 4,
                    submission._capability.request()['deadlineMonotonicUSec'] / 1_000_000))
        result = object.__new__(cls)
        result.root = result.slice = result.group = result.events = None
        result.closed = result._terminal_only = False; result._transfer_record = None
        result._native_capability = None; result._keeper_submission = submission
        result.worker = submission._controller_process
        result.path = '/system.slice/' + json.loads(submission._claim_bytes)['contract']['unit']
        submission._controller_scope = result  # Retain partial originals on every failure.
        def budget():
            require(time.monotonic() < deadline, 'keeper scope acquisition deadline exhausted')
        budget(); submission._captured_controller_current(); budget()
        result.birth = result.worker.observe(); require(result.birth[0] == 0); budget()
        result._kernel_profile(); budget(); result.namespace = result._namespace(); budget()
        require(result.namespace == dict(zip(('device', 'inode'), submission._capability._namespace['cgroup'])))
        result.root = result._directory(immutable('/sys/fs/cgroup')); budget()
        result.slice = result._directory('system.slice', result.root); budget()
        result.group = result._directory(result.path.rsplit('/', 1)[1], result.slice); budget()
        boot = work_execution_boot(); budget()
        root = result._inode(result.root); budget()
        parent = result._inode(result.slice); budget()
        group = result._inode(result.group); budget()
        result.binding = {'schema': 2, 'path': result.path, 'bootId': boot,
            'namespace': result.namespace, 'root': root, 'slice': parent, 'group': group,
            'keeper': submission._controller_scope_profile()}
        budget()
        result.events = os.open('cgroup.events', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                dir_fd=result.group); budget()
        result._events_binding = result._event_inode(); budget()
        result.observe(result.worker); budget()
        return result

    def _keeper_current(self):
        submission = self._keeper_submission
        require(type(submission) is NativeReviewSubmission and not self.closed)
        submission._captured_controller_current()
        require(self.binding['keeper'] == submission._controller_scope_profile()
                and self.path == '/system.slice/' + json.loads(submission._claim_bytes)['contract']['unit'])
        if self._terminal_only:
            require(submission._controller_scope_sealed and self.worker is submission._controller_terminal
                    and self._transfer_record == json.loads(submission._controller_scope_binding))
        else:
            require(submission._controller_scope is self and self.worker is submission._controller_process)

    @staticmethod
    def _controller_profile(capability, claim, invocation, observer):
        request = capability.request()
        return {'schema': 1, 'kind': 'native-review-keeper-scope',
            **{key: request[key] for key in ('allocationId', 'componentSha256', 'generation')},
            'requestSha256': hashlib.sha256(capability._request).hexdigest(),
            'managerClaimSha256': hashlib.sha256(encoded(claim)).hexdigest(),
            'invocationSha256': hashlib.sha256(encoded(invocation)).hexdigest(),
            'observerBindingSha256': hashlib.sha256(encoded(observer)).hexdigest()}

    @classmethod
    def _controller_record_shape(cls, record, capability, claim, invocation, observer):
        """Keeper frame DATA validation only; it cannot restore any owner."""
        request = capability._current()
        require(type(record) is dict and set(record) == {'schema', 'kind', 'kernelRelease', 'identifier',
            'binding', 'worker', 'descriptors'} and type(record['schema']) is int and record['schema'] == 2
            and record['kind'] == 'revealfleet-keeper-cgroup-transfer'
            and record['identifier'] == request['allocationId'] and record['kernelRelease'] == cls._kernel_profile())
        binding = record['binding']
        require(type(binding) is dict and set(binding) == {'schema', 'path', 'bootId', 'namespace', 'root', 'slice', 'group', 'keeper'}
                and type(binding['schema']) is int and binding['schema'] == 2
                and binding['path'] == '/system.slice/' + claim['contract']['unit']
                and binding['path'] == invocation['controller']['values']['ControlGroup']
                and binding['bootId'] == request['bootId']
                and encoded(binding['keeper']) == encoded(cls._controller_profile(capability, claim, invocation, observer))
                and binding['namespace'] == dict(zip(('device', 'inode'), capability._namespace['cgroup']))
                and encoded(record['worker']) == encoded({'sha256': hashlib.sha256(encoded(observer)).hexdigest(),
                                                          'identity': observer['identity']}))
        for name in ('namespace', 'root', 'slice', 'group'):
            inode = binding[name]
            require(type(inode) is dict and set(inode) == {'device', 'inode'}
                    and all(type(v) is int and 0 <= v < 2**64 for v in inode.values()) and inode['inode'] > 0)
        descriptors = record['descriptors']
        require(type(descriptors) is dict and set(descriptors) == {'root', 'slice', 'group', 'events'})
        for name, inode in descriptors.items():
            require(type(inode) is dict and set(inode) == {'device', 'inode', 'mode', 'uid', 'gid'}
                    and all(type(v) is int and 0 <= v < 2**64 for v in inode.values())
                    and inode['inode'] > 0 and inode['mode'] <= 0xffff
                    and inode['uid'] == inode['gid'] == 0 and not inode['mode'] & 0o022)
            require(stat.S_ISREG(inode['mode']) if name == 'events' else stat.S_ISDIR(inode['mode']))
        # Validate every descriptor before using another descriptor's fields.
        # Malformed root DATA must be denied regardless of dictionary order.
        for name, inode in descriptors.items():
            require(inode['device'] == descriptors['root']['device'])
            if name != 'events':
                require(binding[name] == {key: inode[key] for key in ('device', 'inode')})
        return record

    @classmethod
    def _from_controller_terminal(cls, submission):
        """Restore only this original submitter's retained keeper objects."""
        require(type(submission) is NativeReviewSubmission and submission._controller_scope_sealed
                and submission.controller_original_reaped())
        scope = submission._controller_scope
        require(type(scope) is cls and scope._keeper_submission is submission and not scope.closed)
        scope._keeper_current()
        raw = submission._controller_scope_binding; record = json.loads(raw, object_pairs_hook=unique_object)
        require(raw == encoded(record) and record['binding'] == scope.binding)
        cls._controller_record_shape(record, submission._capability, json.loads(submission._claim_bytes),
            json.loads(submission._controller_invocation), json.loads(submission._controller_binding))
        for name, inode in record['descriptors'].items():
            require(cls._descriptor(getattr(scope, name)) == inode, 'retained keeper descriptor differs')
        return cls._restore_transfer(record, rootfd=scope.root, slicefd=scope.slice, groupfd=scope.group,
            eventsfd=scope.events, worker=submission._controller_terminal, mode='terminal', _keeper_submission=submission)

    _NATIVE_NODES = {'libvirt': 'native_libvirt', 'libvirt/emulator': 'native_emulator',
                     'libvirt/vcpu0': 'native_vcpu0', 'libvirt/vcpu1': 'native_vcpu1'}
    _NATIVE_LIMITS = {'memory.max': ('native_memory', b'2147483648\n'),
                      'pids.max': ('native_pids', b'256\n'),
                      'cpu.max': ('native_cpu', b'200000 100000\n')}

    @classmethod
    def for_native_review(cls, capability, observation):
        """Retain only the original authenticated libvirt domain Scope.

        No caller path, PID, UID, scope name, control value or delegation write
        is accepted. This first profile is root/libvirt/{emulator,vcpu0,vcpu1}.
        """
        require(type(capability) is NativeReviewCapability and type(observation) is NativeManagerObservation)
        request = capability._current(); original = observation.binding(capability)
        require(original['kind'] == 'scope' and original['allocationId'] == request['allocationId'])
        unit = native_review_scope_name(capability, original['domainId'])
        path = '/machine.slice/' + unit
        require(original['unit'] == unit and original['values']['Id'] == unit
                and original['values']['ControlGroup'] == path and original['values']['Delegate'] is True)
        result = object.__new__(cls)
        result.root = result.slice = result.group = result.events = None
        for name in (*cls._NATIVE_NODES.values(), 'native_proc', 'native_memory', 'native_pids', 'native_cpu', 'native_kill'):
            setattr(result, name, None)
        result.closed = result._terminal_only = False
        result._transfer_record = None
        result._native_capability = capability
        result._native_owns_worker = True
        result._native_observation = original
        result._native_bind_attempted = False
        result._native_kill_attempted = False
        result.worker = result.birth = None
        result.path = path
        result._native_control_bindings = {}
        try:
            result._kernel_profile()
            result.namespace = result._namespace()
            result.root = result._directory(immutable('/sys/fs/cgroup'))
            result.slice = result._directory('machine.slice', result.root)
            result.group = result._directory(unit, result.slice)
            result.binding = {'schema': 2, 'path': path, 'bootId': work_execution_boot(),
                'namespace': result.namespace, 'root': result._inode(result.root),
                'slice': result._inode(result.slice), 'group': result._inode(result.group),
                'allocationId': request['allocationId'], 'componentSha256': request['componentSha256'],
                'domainId': original['domainId'], 'scopeObservationSha256': hashlib.sha256(encoded(original)).hexdigest(),
                'nativeNodes': {}}
            result.events = os.open('cgroup.events', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                    dir_fd=result.group)
            result._events_binding = result._event_inode()
            require(result._native_children(result.group) == {'libvirt'}, 'unsupported native root topology')
            result.native_libvirt = result._directory('libvirt', result.group)
            children = result._native_children(result.native_libvirt)
            require(children <= {'emulator', 'vcpu0', 'vcpu1'}, 'unsupported native thread topology')
            for name in sorted(children):
                setattr(result, cls._NATIVE_NODES['libvirt/' + name], result._directory(name, result.native_libvirt))
            result.binding['nativeNodes'] = {name: result._inode(getattr(result, slot))
                for name, slot in cls._NATIVE_NODES.items() if getattr(result, slot) is not None}
            result.native_proc = os.open(immutable('/proc'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            WorkProcessHandle._filesystem(result.native_proc, 0x9fa0)
            result._native_proc_identity = WorkProcessHandle._transfer_inode(result.native_proc)
            for name, slot in [(name, row[0]) for name, row in cls._NATIVE_LIMITS.items()] + [('cgroup.kill', 'native_kill')]:
                setattr(result, slot, os.open(name, (os.O_WRONLY if name == 'cgroup.kill' else os.O_RDWR)
                    | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=result.group))
                result._native_control_bindings[name] = result._native_control_inode(name, slot)
            result._native_current()
            require(result._parse_events(result._events_read())[b'populated'] == b'1')
            return result
        except BaseException as error:
            try: result.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    def _native_children(self, directory):
        entries = os.listdir(directory)
        require(len(entries) <= 256)
        children = set()
        for name in entries:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode), 'unsupported native cgroup entry')
            if stat.S_ISDIR(info.st_mode): children.add(name)
        return children

    def _native_read(self, directory, name):
        require(name in {'cgroup.type', 'cgroup.controllers', 'cgroup.subtree_control', 'cgroup.threads'})
        owner = SimpleNamespace(fd=None)
        try:
            owner.fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
            info = os.fstat(owner.fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                    and not info.st_mode & 0o022 and info.st_dev == os.fstat(directory).st_dev)
            WorkProcessHandle._filesystem(owner.fd, 0x63677270)
            value = work_read_regular_descriptor(owner.fd, 65536)
        except BaseException as error:
            try: work_close_descriptors(owner, ('fd',))
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        work_close_descriptors(owner, ('fd',))
        return value

    def _native_control_inode(self, name, slot):
        fd = getattr(self, slot)
        value = self._descriptor(fd)
        named = os.stat(name, dir_fd=self.group, follow_symlinks=False)
        require(stat.S_ISREG(value['mode']) and value['uid'] == value['gid'] == 0
                and not value['mode'] & 0o022 and value['device'] == os.fstat(self.group).st_dev
                and (named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid) ==
                    (value['device'], value['inode'], value['mode'], value['uid'], value['gid']),
                'original native control replaced or delegated')
        WorkProcessHandle._filesystem(fd, 0x63677270)
        return value

    def _native_current(self):
        require(not self.closed and not self._terminal_only
                and type(getattr(self, '_native_capability', None)) is NativeReviewCapability)
        request = self._native_capability._current()
        require(request['allocationId'] == self.binding['allocationId']
                and self._namespace() == self.namespace and work_execution_boot() == self.binding['bootId'])
        for label in ('root', 'slice', 'group'):
            require(self._inode(getattr(self, label)) == self.binding[label])
        named_root = immutable('/sys/fs/cgroup').stat()
        require({'device': named_root.st_dev, 'inode': named_root.st_ino} == self.binding['root'])
        for name, parent, label in (('machine.slice', self.root, 'slice'), (self.path.rsplit('/', 1)[1], self.slice, 'group')):
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISDIR(info.st_mode) and {'device': info.st_dev, 'inode': info.st_ino} == self.binding[label])
        require(self._native_read(self.group, 'cgroup.type') == b'domain\n'
                and self._native_children(self.group) == {'libvirt'}, 'native root domain topology differs')
        active = {name for name, slot in self._NATIVE_NODES.items() if getattr(self, slot) is not None}
        require(set(self.binding['nativeNodes']) == active)
        for name in sorted(active):
            fd = getattr(self, self._NATIVE_NODES[name])
            require(self._inode(fd) == self.binding['nativeNodes'][name])
            parent = self.group if name == 'libvirt' else self.native_libvirt
            info = os.stat(name.rsplit('/', 1)[-1], dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISDIR(info.st_mode) and
                    {'device': info.st_dev, 'inode': info.st_ino} == self.binding['nativeNodes'][name])
            children = self._native_children(fd)
            if name == 'libvirt':
                require(children == {item.split('/')[1] for item in active if '/' in item})
                require(self._native_read(fd, 'cgroup.type') == (b'domain threaded\n' if children else b'domain\n'))
            else:
                require(not children and self._native_read(fd, 'cgroup.type') == b'threaded\n')
            for control in ('cgroup.procs', 'cgroup.threads', 'cgroup.subtree_control'):
                info = os.stat(control, dir_fd=fd, follow_symlinks=False)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                        and not info.st_mode & 0o022 and info.st_dev == os.fstat(fd).st_dev)
        controllers = self._native_read(self.group, 'cgroup.controllers').split()
        enabled = self._native_read(self.group, 'cgroup.subtree_control').split()
        supported = {b'cpu', b'cpuset', b'io', b'memory', b'pids', b'hugetlb', b'rdma', b'misc', b'dmem'}
        require(len(controllers) == len(set(controllers)) and set(controllers) <= supported
                and {b'cpu', b'memory', b'pids'} <= set(controllers)
                and len(enabled) == len(set(enabled)) and set(enabled) <= set(controllers))
        self._controls(); self._events_current(named=True)
        require(WorkProcessHandle._transfer_inode(self.native_proc) == self._native_proc_identity)
        WorkProcessHandle._filesystem(self.native_proc, 0x9fa0)
        for name, expected in self._native_control_bindings.items():
            slot = 'native_kill' if name == 'cgroup.kill' else self._NATIVE_LIMITS[name][0]
            require(self._native_control_inode(name, slot) == expected)

    def _native_census_once(self):
        self._native_current()
        tids = set()
        for directory in (self.group, *(getattr(self, slot) for slot in self._NATIVE_NODES.values() if getattr(self, slot) is not None)):
            tokens = self._native_read(directory, 'cgroup.threads').split()
            require(len(tokens) <= 4096 and all(re.fullmatch(b'[1-9][0-9]{0,9}', token) and int(token) < 2**31 for token in tokens))
            tids.update(int(token) for token in tokens)
            require(len(tids) <= 4096)
        require(tids, 'native scope has no original process census')
        rows = []
        paths = {self.path, *(self.path + '/' + name for name in self.binding['nativeNodes'])}
        for tid in sorted(tids):
            owner = SimpleNamespace(fd=None)
            try:
                owner.fd = os.open(str(tid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.native_proc)
                require(os.fstat(owner.fd).st_dev == os.fstat(self.native_proc).st_dev)
                WorkProcessHandle._filesystem(owner.fd, 0x9fa0)
                metadata = {}
                for line in WorkProcessHandle._read_file(owner.fd, 'status', 65536).splitlines():
                    key, separator, value = line.partition(b':')
                    if key not in {b'Pid', b'Tgid'}: continue
                    require(separator and key not in metadata and re.fullmatch(b'[1-9][0-9]{0,9}', value.strip()))
                    metadata[key] = int(value.strip())
                require(set(metadata) == {b'Pid', b'Tgid'} and metadata[b'Pid'] == tid and metadata[b'Tgid'] < 2**31)
                started = WorkProcessHandle._stat_birth(WorkProcessHandle._read_file(owner.fd, 'stat', 65536), tid)
                membership = WorkProcessHandle._read_file(owner.fd, 'cgroup', 4096)
                require(membership.startswith(b'0::') and membership.endswith(b'\n') and membership.count(b'\n') == 1)
                path = membership[3:-1].decode('ascii')
                require(path in paths, 'native thread outside original retained scope')
                rows.append({'tid': tid, 'tgid': metadata[b'Tgid'], 'birth': self.binding['bootId'] + ':' + started, 'path': path})
            except BaseException as error:
                try: work_close_descriptors(owner, ('fd',))
                except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
                raise
            work_close_descriptors(owner, ('fd',))
        processes = {row['tgid'] for row in rows}
        require(len(processes) == 1, 'native scope contains another process or helper')
        pid = next(iter(processes)); require(pid in tids, 'native original leader absent')
        self._native_current()
        return {'tgid': pid, 'threads': rows}

    def native_census(self):
        require(type(getattr(self, '_native_capability', None)) is NativeReviewCapability)
        first = self._native_census_once(); second = self._native_census_once()
        require(first == second, 'original native thread census drifted')
        if self.worker is not None:
            require(self.worker.observe() == self.birth and first['tgid'] == self.worker.pid)
        return first

    def _native_process_profile(self):
        self._native_current()
        request = self._native_capability.request()
        tool = self._native_capability._tool_bindings['qemu']
        return {'schema': 1, 'kind': 'native-qemu', 'allocationId': request['allocationId'],
            'componentSha256': request['componentSha256'], 'generation': request['generation'],
            'nonce': request['nonce'], 'scopeSha256': hashlib.sha256(encoded(self.binding)).hexdigest(),
            'qemuPath': tool['path'], 'qemuSha256': tool['sha256'], 'uid': 64055, 'gid': 108}

    def bind_native_process(self):
        require(type(getattr(self, '_native_capability', None)) is NativeReviewCapability
                and not self._native_bind_attempted and self.worker is None)
        self._native_bind_attempted = True
        worker = WorkProcessHandle.for_native_review(self._native_capability, self)
        self.worker = worker
        self.birth = worker.observe()
        self.observe(worker)
        return worker  # Borrowed; this native scope owns and closes the handle.

    def native_limits(self):
        require(self.worker is not None and type(self._native_capability) is NativeReviewCapability)
        self._native_capability._before_mutation()
        self.observe(self.worker)
        for name, (slot, value) in self._NATIVE_LIMITS.items():
            self._native_current()
            fd = getattr(self, slot)
            os.lseek(fd, 0, os.SEEK_SET)
            self._native_capability._before_mutation()
            require(os.write(fd, value) == len(value), 'native original limit write incomplete')
            os.lseek(fd, 0, os.SEEK_SET)
            require(os.read(fd, len(value) + 1) == value, 'native original limit readback differs')
            self._native_current()
        self.observe(self.worker)

    def native_cleanup_kill(self):
        """One cleanup attempt on the retained original root kill control.

        A successful write is not retirement or release evidence. Cleanup may
        run after the launch deadline; policy, custody and original scope must
        still be current. No path, PID, value or target override is accepted.
        """
        self._native_current()
        require(not self._native_kill_attempted and type(self.worker) is WorkProcessHandle
                and self.worker._native_scope is self and self.worker._identity == self.birth)
        WorkProcessHandle._validate_native_profile(self.worker._native_profile, self._native_capability)
        require(self.worker._native_profile['scopeSha256'] == hashlib.sha256(encoded(self.binding)).hexdigest())
        self._native_kill_attempted = True
        os.lseek(self.native_kill, 0, os.SEEK_SET)
        require(os.write(self.native_kill, b'1\n') == 2, 'original native kill write incomplete')
        self._native_current()

    @staticmethod
    def _kernel_profile():
        release = platform.release()
        require(type(release) is str and len(release) <= 256 and release.isascii()
                and re.fullmatch(r'6\.(?:8|18)(?:[.-][A-Za-z0-9._+-]+)?', release),
                'unsupported original cgroup events kernel profile')
        return release

    @staticmethod
    def _descriptor(fd):
        info = os.fstat(fd)
        return {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode,
                'uid': info.st_uid, 'gid': info.st_gid}

    def _event_inode(self):
        value = self._descriptor(self.events)
        require(stat.S_ISREG(value['mode']) and value['uid'] == value['gid'] == 0
                and not value['mode'] & 0o022 and value['device'] == os.fstat(self.group).st_dev,
                'original events custody differs')
        WorkProcessHandle._filesystem(self.events, 0x63677270)
        return value

    def _events_current(self, named):
        require(self._event_inode() == self._events_binding, 'original events descriptor differs')
        if named:
            info = os.stat('cgroup.events', dir_fd=self.group, follow_symlinks=False)
            require({'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode,
                     'uid': info.st_uid, 'gid': info.st_gid} == self._events_binding,
                    'original events leaf replaced')

    def _events_read(self, terminal=False):
        require(not self.closed and type(terminal) is bool and terminal == self._terminal_only,
                'events read mode differs')
        self._events_current(named=not terminal)
        os.lseek(self.events, 0, os.SEEK_SET)  # A seek error is NEVER retirement.
        data = bytearray()
        while True:
            try: part = os.read(self.events, min(4096, 65537 - len(data)))
            except OSError as error:
                if terminal and error.errno == errno.ENODEV and not data: return None
                raise
            if not part: break
            data.extend(part); require(len(data) <= 65536, 'cgroup observation exceeds budget')
        self._events_current(named=not terminal)
        return bytes(data)

    @staticmethod
    def _parse_events(data):
        require(type(data) is bytes and data and data.endswith(b'\n'))
        result = {}
        for line in data.splitlines():
            values = line.split(); require(len(values) == 2 and values[0] not in result)
            require(values[0] in {b'populated', b'frozen'} and values[1] in {b'0', b'1'}
                    and line == b' '.join(values), 'invalid original events')
            result[values[0]] = values[1]
        require(set(result) == {b'populated', b'frozen'}, 'incomplete original events')
        return result

    def _worker_association(self):
        require(type(self.worker) is WorkProcessHandle, 'original process handle required')
        if self._terminal_only:
            require(self.worker._terminal_only and self.worker.original_reaped())
        else: require(self.worker.observe() == self.birth)
        capability = getattr(self, '_native_capability', None)
        if capability is not None:
            require(type(capability) is NativeReviewCapability and self.worker._native_capability is capability)
            WorkProcessHandle._validate_native_profile(self.worker._native_profile, capability)
            require(self.worker._native_profile['scopeSha256'] == hashlib.sha256(encoded(self.binding)).hexdigest())
        require(self.worker._identity == self.birth and self.birth[0] == (64055 if capability is not None else 0))
        return {'sha256': hashlib.sha256(self.worker.transfer_association()).hexdigest(),
                'identity': list(self.birth)}

    def transfer_binding(self):
        capability = getattr(self, '_native_capability', None)
        require(not self._terminal_only, 'terminal-only cgroup handle')
        self.observe(self.worker)
        record = {'schema': 1, 'kind': 'revealfleet-cgroup-transfer',
                  'kernelRelease': self._kernel_profile(), 'identifier': self.path.split('-')[-1][:-8],
                  'binding': self.binding, 'worker': self._worker_association(),
                  'descriptors': {name: self._descriptor(getattr(self, name))
                                  for name in ('root', 'slice', 'group', 'events')}}
        if capability is not None:
            require(type(capability) is NativeReviewCapability)
            record.update(schema=2, kind='revealfleet-native-cgroup-transfer',
                          identifier=capability._current()['allocationId'])
        elif getattr(self, '_keeper_submission', None) is not None:
            self._keeper_current()
            record.update(schema=2, kind='revealfleet-keeper-cgroup-transfer',
                          identifier=self._keeper_submission._capability.request()['allocationId'])
        self.observe(self.worker)
        require(record['worker'] == self._worker_association())
        for name, value in record['descriptors'].items():
            require(value == self._descriptor(getattr(self, name)))
        data = encoded(record); require(len(data) <= 16384)
        return data

    @staticmethod
    def _decode_transfer(data, anchor, *, _native_capability=None):
        require(type(data) is bytes and 0 < len(data) <= 16384 and type(anchor) is str
                and re.fullmatch('[a-f0-9]{64}', anchor) and hashlib.sha256(data).hexdigest() == anchor)
        try: record = json.loads(data, object_pairs_hook=unique_object)
        except (ValueError, UnicodeError) as error: raise Denied('invalid cgroup transfer') from error
        require(type(record) is dict and encoded(record) == data and set(record) == {
            'schema', 'kind', 'kernelRelease', 'identifier', 'binding', 'worker', 'descriptors'})
        native = _native_capability is not None
        require(type(record['schema']) is int and record['schema'] == (2 if native else 1)
                and record['kind'] == ('revealfleet-native-cgroup-transfer' if native else 'revealfleet-cgroup-transfer'))
        work_execution_identifier(record['identifier'])
        require(type(record['kernelRelease']) is str and record['kernelRelease'] == WorkCgroupHandle._kernel_profile())
        binding = record['binding']; worker = record['worker']; descriptors = record['descriptors']
        fields = {'schema', 'path', 'bootId', 'namespace', 'root', 'slice', 'group'}
        nodes = []
        if native:
            require(type(_native_capability) is NativeReviewCapability)
            request = _native_capability._current()
            fields.update(('allocationId', 'componentSha256', 'domainId', 'scopeObservationSha256', 'nativeNodes'))
        require(type(binding) is dict and set(binding) == fields
                and type(binding['schema']) is int and binding['schema'] == (2 if native else 1)
                and binding['bootId'] == work_execution_boot())
        if native:
            require(binding['allocationId'] == request['allocationId'] == record['identifier']
                    and binding['componentSha256'] == request['componentSha256']
                    and binding['path'] == '/machine.slice/' + native_review_scope_name(_native_capability, binding['domainId'])
                    and type(binding['scopeObservationSha256']) is str
                    and re.fullmatch('[a-f0-9]{64}', binding['scopeObservationSha256']))
            require(type(binding['nativeNodes']) is dict and 'libvirt' in binding['nativeNodes']
                    and set(binding['nativeNodes']) <= set(WorkCgroupHandle._NATIVE_NODES))
            nodes = list(binding['nativeNodes'].values())
        else:
            require(binding['path'] == '/system.slice/revealfleet-work-execution-' + record['identifier'] + '.service')
        for value in (binding['namespace'], binding['root'], binding['slice'], binding['group'], *nodes):
            require(type(value) is dict and set(value) == {'device', 'inode'}
                    and all(type(v) is int and 0 <= v < 2**64 for v in value.values()) and value['inode'] > 0)
        require(type(worker) is dict and set(worker) == {'sha256', 'identity'}
                and type(worker['sha256']) is str and re.fullmatch('[a-f0-9]{64}', worker['sha256'])
                and type(worker['identity']) is list and len(worker['identity']) == 2
                and type(worker['identity'][0]) is int and worker['identity'][0] == (64055 if native else 0)
                and type(worker['identity'][1]) is str
                and re.fullmatch(re.escape(binding['bootId']) + ':[0-9]{1,20}', worker['identity'][1]))
        require(type(descriptors) is dict and set(descriptors) == {'root', 'slice', 'group', 'events'})
        for value in descriptors.values():
            require(type(value) is dict and set(value) == {'device', 'inode', 'mode', 'uid', 'gid'}
                    and all(type(v) is int and 0 <= v < 2**64 for v in value.values())
                    and value['inode'] > 0 and value['mode'] <= 0xffff and value['uid'] == value['gid'] == 0)
        return record

    @classmethod
    def from_transferred(cls, binding_bytes, expected_binding_sha256, *, rootfd, slicefd, groupfd, eventsfd, worker, mode):
        """Borrow original objects and an authenticated external DATA anchor.

        No transport/root authentication or resource release authority is
        supplied by this primitive. The caller retains all FDs and worker.
        """
        record = cls._decode_transfer(binding_bytes, expected_binding_sha256)
        return cls._restore_transfer(record, rootfd=rootfd, slicefd=slicefd, groupfd=groupfd,
                                     eventsfd=eventsfd, worker=worker, mode=mode)

    @classmethod
    def from_native_terminal(cls, capability, binding_bytes, expected_binding_sha256, *,
                             rootfd, slicefd, groupfd, eventsfd, worker):
        """Borrow terminal original root-scope FDs; never reopen named nodes."""
        require(type(capability) is NativeReviewCapability)
        record = cls._decode_transfer(binding_bytes, expected_binding_sha256, _native_capability=capability)
        return cls._restore_transfer(record, rootfd=rootfd, slicefd=slicefd, groupfd=groupfd,
            eventsfd=eventsfd, worker=worker, mode='terminal', native_capability=capability)

    @classmethod
    def _restore_transfer(cls, record, *, rootfd, slicefd, groupfd, eventsfd, worker, mode, native_capability=None,
                          _keeper_submission=None):
        originals = (rootfd, slicefd, groupfd, eventsfd)
        require(type(mode) is str and mode in ('live', 'terminal') and type(worker) is WorkProcessHandle
                and all(type(fd) is int and fd >= 3 for fd in originals) and len(set(originals)) == 4)
        result = cls.__new__(cls)
        result.root = result.slice = result.group = result.events = None
        result._native_capability = native_capability
        if _keeper_submission is not None:
            require(native_capability is None and type(_keeper_submission) is NativeReviewSubmission)
            result._keeper_submission = _keeper_submission
        if native_capability is not None:
            result._native_owns_worker = False
            for name in (*cls._NATIVE_NODES.values(), 'native_proc', 'native_memory', 'native_pids', 'native_cpu', 'native_kill'):
                setattr(result, name, None)
        result.closed = False; result._terminal_only = mode == 'terminal'
        result.worker = worker; result.birth = tuple(record['worker']['identity'])
        result.binding = record['binding']; result.namespace = result.binding['namespace']
        result.path = result.binding['path']; result._transfer_record = record
        result._events_binding = record['descriptors']['events']
        try:
            for name, fd in zip(('root', 'slice', 'group', 'events'), originals):
                setattr(result, name, fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3))
            result._verify_transfer()
            if result._terminal_only:
                require(result.worker.original_reaped())
                result._verify_transfer()
            else: result.observe(worker); result._verify_transfer(); result.observe(worker)
            return result
        except BaseException as error:
            try: result.close()
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise

    def _verify_transfer(self):
        if getattr(self, '_keeper_submission', None) is not None: self._keeper_current()
        require(not self.closed and self._kernel_profile() == self._transfer_record['kernelRelease']
                and work_execution_boot() == self.binding['bootId'] and self._namespace() == self.namespace)
        for name, expected in self._transfer_record['descriptors'].items():
            require(self._descriptor(getattr(self, name)) == expected, 'original cgroup descriptor differs')
        for name in ('root', 'slice', 'group'):
            require(self._inode(getattr(self, name)) == self.binding[name])
        self._events_current(named=False)
        require(self._worker_association() == self._transfer_record['worker'], 'original cgroup worker differs')

    def original_retired(self):
        """Original core-node retirement only; never descendant reaping/release."""
        require(self._terminal_only, 'terminal-only cgroup handle required')
        for _ in range(2):
            self._verify_transfer()
            data = self._events_read(terminal=True)
            self._verify_transfer()
            if data is not None:
                self._parse_events(data)
                return False  # Including populated0: snapshots are not terminal.
        return True

    @staticmethod
    def _namespace():
        own = os.stat('/proc/self/ns/cgroup'); init = os.stat('/proc/1/ns/cgroup')
        require((own.st_dev, own.st_ino) == (init.st_dev, init.st_ino),
                'cgroup reader must share the system manager namespace')
        return {'device': own.st_dev, 'inode': own.st_ino}

    @staticmethod
    def _inode(fd):
        info = os.fstat(fd)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022 and info.st_nlink > 0,
                'cgroup directory custody changed')
        filesystem = (ctypes.c_long * 32)()
        require(ctypes.CDLL(None, use_errno=True).fstatfs(fd, ctypes.byref(filesystem)) == 0
                and filesystem[0] == 0x63677270, 'cgroup-v2 filesystem required')
        return {'device': info.st_dev, 'inode': info.st_ino}

    def _directory(self, name, parent=None):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            self._inode(fd)
            if parent is not None:
                require(os.fstat(fd).st_dev == os.fstat(parent).st_dev, 'cgroup mount substituted')
        except BaseException as error:
            try: os.close(fd)
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        return fd

    def _read(self, name):
        require(name in {'cgroup.type', 'cgroup.subtree_control', 'cgroup.events', 'cgroup.procs'})
        require(not self.closed and not self._terminal_only, 'terminal-only or closed cgroup handle')
        if name == 'cgroup.events': return self._events_read()
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=self.group)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                    and not info.st_mode & 0o022 and info.st_dev == os.fstat(self.group).st_dev)
            data = bytearray()
            while True:
                part = os.read(fd, min(4096, 65537-len(data)))
                if not part: break
                data.extend(part); require(len(data) <= 65536, 'cgroup observation exceeds budget')
            result = bytes(data)
        except BaseException as error:
            try: os.close(fd)
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        os.close(fd)
        return result

    def _controls(self):
        # No delegation through a writable migration or subtree control file.
        # ACL write masks are reflected in the group mode bits checked here.
        for directory in (self.root, self.slice, self.group):
            names = ('cgroup.procs', 'cgroup.threads', 'cgroup.subtree_control')
            if directory == self.group: names += ('cgroup.kill', 'cgroup.freeze')
            for name in names:
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                        and not info.st_mode & 0o022 and info.st_dev == os.fstat(directory).st_dev,
                        'cgroup control delegated or substituted')

    def _current(self):
        if getattr(self, '_keeper_submission', None) is not None: self._keeper_current()
        if getattr(self, '_native_capability', None) is not None:
            self._native_current()
            return
        require(not self.closed and not self._terminal_only, 'cgroup handle closed or terminal-only')
        require(self._namespace() == self.namespace and work_execution_boot() == self.binding['bootId'])
        for label, fd in (('root', self.root), ('slice', self.slice), ('group', self.group)):
            require(self._inode(fd) == self.binding[label])
        # Compare each fixed name with the held descriptor. Renames, removal,
        # recreated names and parent replacements never adopt a new group.
        current_root = immutable('/sys/fs/cgroup').stat()
        require({'device': current_root.st_dev, 'inode': current_root.st_ino} == self.binding['root'])
        for name, parent, label in (('system.slice', self.root, 'slice'),
                (self.path.rsplit('/', 1)[1], self.slice, 'group')):
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISDIR(info.st_mode) and
                    {'device': info.st_dev, 'inode': info.st_ino} == self.binding[label])
        require(self._read('cgroup.type') == b'domain\n' and not self._read('cgroup.subtree_control').strip(),
                'nondelegated domain cgroup required')
        self._controls()
        self._events_current(named=True)

    def observe(self, member):
        if getattr(self, '_native_capability', None) is not None:
            self._native_current()
            require(type(member) is WorkProcessHandle and member is self.worker
                    and member._native_scope is self and member.observe() == self.birth)
            census = self.native_census()
            require(census['tgid'] == member.pid and member.cgroup() in
                    {self.path, *(self.path + '/' + name for name in self.binding['nativeNodes'])})
            require(self._parse_events(self._events_read())[b'populated'] == b'1')
            self._native_current()
            return json.loads(encoded(self.binding))
        self._current()
        require(self.worker.observe() == self.birth)
        birth = member.observe()
        require(member.cgroup() == self.path and self.worker.cgroup() == self.path,
                'pinned process outside retained cgroup')
        # Kernel membership reads may duplicate PIDs. They do not list zombies
        # and can never prove that descendants have been waited/reaped.
        tokens = self._read('cgroup.procs').split()
        require(len(tokens) <= 4096 and all(re.fullmatch(b'[1-9][0-9]{0,9}', n) for n in tokens))
        require(str(member.pid).encode() in tokens and str(self.worker.pid).encode() in tokens)
        parsed = self._parse_events(self._read('cgroup.events'))
        require(parsed.get(b'populated') == b'1')
        require(member.observe() == birth and member.cgroup() == self.path
                and self.worker.observe() == self.birth and self.worker.cgroup() == self.path)
        self._current()
        return json.loads(encoded(self.binding))

    def close(self):
        self.closed = True
        if getattr(self, '_native_capability', None) is not None:
            errors = []
            worker, self.worker = self.worker, None
            if worker is not None and self._native_owns_worker:
                try: worker.close()
                except BaseException as error: errors.append(error)
            try:
                work_close_descriptors(self, (*self._NATIVE_NODES.values(), 'native_proc',
                    'native_memory', 'native_pids', 'native_cpu', 'native_kill', 'events', 'group', 'slice', 'root'))
            except BaseException as error: errors.append(error)
            if errors: raise WorkResourceError(errors)
            return
        work_close_descriptors(self, ('events', 'group', 'slice', 'root'))

    def __enter__(self): self._current(); return self
    def __exit__(self, *args): self.close()


class WorkChildConstructionError(WorkResourceError):
    """Internal nonserializable construction failures, retaining every cause."""


class WorkChildCleanupPending(WorkChildConstructionError):
    """Internal ownership transfer for unconfirmed constructor cleanup only.

    The fixed supervisor must retain this owner and retry exact cleanup. It is
    not a serializable proof, PID grant or permission to release protection.
    """
    def __init__(self, owner, errors):
        super().__init__(errors)
        self.owner = owner


class _NativeBackendNotification(ctypes.Structure):
    _fields_ = [('id',ctypes.c_uint64),('pid',ctypes.c_uint32),('flags',ctypes.c_uint32),
        ('nr',ctypes.c_int32),('arch',ctypes.c_uint32),('ip',ctypes.c_uint64),('args',ctypes.c_uint64*6)]


class _NativeBackendResponse(ctypes.Structure):
    _fields_ = [('id',ctypes.c_uint64),('value',ctypes.c_int64),('error',ctypes.c_int32),('flags',ctypes.c_uint32)]


class _NativeBackendAddFd(ctypes.Structure):
    _fields_ = [('id',ctypes.c_uint64),('flags',ctypes.c_uint32),('source',ctypes.c_uint32),
        ('target',ctypes.c_uint32),('fdFlags',ctypes.c_uint32)]


class NativeReviewBackendSocket:
    """Original child's two-operation socket adoption; never a general syscall broker.

    This owner is unavailable to inert/CONNECT-only launches. A backend launch
    must first durably bind its original child/daemon at progress4, authenticate
    the exact library closure, and supply its original listener/socket pair.
    The backend issuer and Rust counterpart remain separate integration gates.
    """
    def __init__(self, *args, **kwargs):
        raise Denied('backend socket requires original sealed child')

    @classmethod
    def capture(cls, child):
        require(type(child) is WorkBlockedChild and getattr(child,'_native_backend_mode',False)
                and child._native_bound and child._native_connected
                and getattr(child,'_native_backend_socket',None) is None)
        result = object.__new__(cls)
        result._child = child; result._ancillary = None; result.peerpidfd = None
        result._socket_capture = result._listener_capture = None
        result._stage = 'receiving'; result._closed = False; result._ids = set()
        result.deadline = child._native_controller._daemon._capability._operation_deadline(child.deadline)
        child._native_backend_socket = result  # Partial handles remain attached on every entry fault.
        result._api = ctypes.CDLL(None,use_errno=True)
        result._api.ioctl.argtypes = [ctypes.c_int,ctypes.c_ulong,ctypes.c_void_p]
        result._api.ioctl.restype = ctypes.c_int
        result._api.getsockopt.argtypes = [ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_void_p,
                                           ctypes.POINTER(ctypes.c_uint32)]
        result._api.getsockopt.restype = ctypes.c_int
        require((ctypes.sizeof(_NativeBackendNotification),ctypes.sizeof(_NativeBackendResponse),
                 ctypes.sizeof(_NativeBackendAddFd)) == (80,24,24))
        result._source_fence()
        child._native_channel_current(); child._alive()
        poll = select.poll(); poll.register(child._native_channel,select.POLLIN|select.POLLHUP)
        poll.register(child.pidfd,select.POLLIN|select.POLLHUP)
        while True:
            require(time.monotonic()<result.deadline)
            ready = poll.poll(max(1,min(100,int((result.deadline-time.monotonic())*1000))))
            require(not any(fd==child.pidfd for fd,flags in ready),'original child exited during backend handoff')
            if any(fd==child._native_channel.fileno() for fd,flags in ready): break
        raw,result._ancillary,flags,_ = child._native_channel.recvmsg(WORK_EXECUTION_BYTES,
            socket.CMSG_SPACE(12)+socket.CMSG_SPACE(253*struct.calcsize('i')),socket.MSG_CMSG_CLOEXEC)
        # The raw ancillary list is the custody ledger before any parsing. It
        # survives rejected credentials, malformed JSON, extra rights and ACK loss.
        credentials=[];rights=[];unknown=False
        for level,kind,body in result._ancillary:
            if level==socket.SOL_SOCKET and kind==socket.SCM_CREDENTIALS and len(body)==12:
                credentials.append(struct.unpack('3i',body))
            elif level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS: rights.append(body)
            else: unknown=True
        require(not flags & ~socket.MSG_CMSG_CLOEXEC and not unknown
                and credentials==[(child.pid,0,0)] and len(rights)==1 and len(rights[0])==8
                and 0<len(raw)<=WORK_EXECUTION_BYTES,'backend original handoff differs')
        value=json.loads(raw,object_pairs_hook=unique_object)
        require(raw==json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode())
        require(type(value) is dict and value.get('kind')=='native-review-backend-message'
                and value.get('profile')=='revealfleet-rust-libvirt-guest-v1')
        inert={key:item for key,item in value.items() if key!='profile'}
        inert['kind']='native-review-child-message'
        require(child._native_message_shape(child._native_context,inert,3,'socket-handoff')=={})
        listener,stream=struct.unpack('2i',rights[0]);require(listener>=3 and stream>=3 and listener!=stream)
        require(not os.get_inheritable(listener) and not os.get_inheritable(stream))
        WorkProcessHandle._filesystem(listener,0x09041934)
        result._listener_capture=checkout_input_fingerprint(os.fstat(listener))
        result._socket_capture=checkout_input_fingerprint(os.fstat(stream))
        result._option(77,ctypes.c_int(-1))  # Kernel-owned original SO_PEERPIDFD; no numeric lookup.
        result._stage='received';result._fence()
        return result

    def _descriptor(self,index):
        require(type(self) is NativeReviewBackendSocket and not self._closed and type(index) is int and index in {0,1})
        rows=[body for level,kind,body in self._ancillary
              if level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS]
        require(len(rows)==1 and len(rows[0])==8)
        return struct.unpack('2i',rows[0])[index]

    def _source_fence(self):
        child=self._child;require(type(self) is NativeReviewBackendSocket and not self._closed
            and type(child) is WorkBlockedChild and child._native_backend_socket is self
            and getattr(child,'_native_backend_mode',False) and child._native_bound and child._native_connected
            and not child.closed and not child.cleanup_done and time.monotonic()<self.deadline)
        child._native_connect_fence(deadline=self.deadline);child._native_channel_current();child._alive()
        controller=child._native_controller;state=controller._public_dependencies
        _,_,phase=work_execution_record(controller._claim['allocationId'],kind='native-review',
                                         native_capability=controller._capability)
        require(phase['phase']=='create-pending' and phase['progress']==4
                and phase['evidence']['invocationSha256']==hashlib.sha256(controller._invocation_bytes).hexdigest(),
                'backend socket requires original durable child/daemon phase')
        require(state is not None and state.evidence is not None)
        controller._public_dependencies_fence(state,self.deadline,_child=child)
        require(child.handle.observe()==child.birth)
        threads=re.findall(rb'^Threads:\s*([0-9]+)$',child.handle._read('status'),re.MULTILINE)
        require(threads==[b'1'] and time.monotonic()<self.deadline,'original backend child changed')

    def _option(self,name,value):
        require(name in {3,17,30,39,77} and time.monotonic()<self.deadline)
        size=ctypes.c_uint32(ctypes.sizeof(value))
        status=self._api.getsockopt(self._descriptor(1),socket.SOL_SOCKET,name,ctypes.byref(value),ctypes.byref(size))
        if status==0 and name==77 and value.value>=0:
            require(self.peerpidfd is None)
            self.peerpidfd=value.value  # Adopt before any subsequent size/deadline check.
        require(status==0 and size.value==ctypes.sizeof(value) and time.monotonic()<self.deadline)
        return value

    def _fence(self):
        self._source_fence();daemon=self._child._native_controller._daemon
        require(checkout_input_fingerprint(os.fstat(self._descriptor(0)))==self._listener_capture
                and checkout_input_fingerprint(os.fstat(self._descriptor(1)))==self._socket_capture
                and stat.S_ISSOCK(os.fstat(self._descriptor(1)).st_mode))
        for name,expected in ((39,socket.AF_UNIX),(3,socket.SOCK_STREAM),(30,0)):
            require(self._option(name,ctypes.c_int()).value==expected)
        require(list(self._option(17,(ctypes.c_int*3)()))==[daemon._process.pid,0,0])
        require(self.peerpidfd is not None and not os.get_inheritable(self.peerpidfd))
        WorkProcessHandle._filesystem(self.peerpidfd,0x50494446)
        require(WorkProcessHandle._transfer_inode(self.peerpidfd)==WorkProcessHandle._transfer_inode(daemon._process.pidfd))
        poll=select.poll();poll.register(self._descriptor(1),select.POLLIN|select.POLLRDHUP)
        require(all(not flags & (select.POLLERR|select.POLLHUP|select.POLLRDHUP|select.POLLNVAL)
                    for fd,flags in poll.poll(0)) and time.monotonic()<self.deadline)

    @staticmethod
    def _alarm(number,frame):
        raise Denied('original backend notification deadline expired')

    def _ioctl(self,operation,record):
        shapes={'receive':(0xc0502100,_NativeBackendNotification),'valid':(0x40082102,ctypes.c_uint64),
                'inject':(0x40182103,_NativeBackendAddFd),'reply':(0xc0182101,_NativeBackendResponse)}
        require(type(self) is NativeReviewBackendSocket and not self._closed and operation in shapes
                and type(record) is shapes[operation][1] and time.monotonic()<self.deadline
                and self._stage in {'inject-attempted','connect-attempted'}
                and signal.getsignal(signal.SIGALRM)==signal.SIG_DFL
                and signal.getitimer(signal.ITIMER_REAL)==(0.0,0.0)
                and signal.SIGALRM not in signal.sigpending() and len(os.listdir('/proc/self/task'))==1)
        if operation=='receive':require(bytes(record)==bytes(ctypes.sizeof(record)))
        elif operation=='valid':require(record.value in self._ids)
        elif operation=='inject':
            require(self._stage=='inject-attempted' and record.id in self._ids and record.flags==3
                    and record.source==self._descriptor(1) and record.target==512 and record.fdFlags==os.O_CLOEXEC)
        else:
            require(self._stage=='connect-attempted' and record.id in self._ids
                    and record.value==record.error==record.flags==0)
        before=signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGALRM})
        if signal.SIGALRM in before:
            signal.pthread_sigmask(signal.SIG_SETMASK,before)
            raise Denied('backend notification original alarm is blocked')
        primary=None;cleanup=[];result=None
        try:
            require(signal.SIGALRM not in signal.sigpending())
            signal.signal(signal.SIGALRM,self._alarm);signal.siginterrupt(signal.SIGALRM,True)
            remaining=self.deadline-time.monotonic();require(0<remaining<=4)
            signal.setitimer(signal.ITIMER_REAL,remaining,0)
            signal.pthread_sigmask(signal.SIG_SETMASK,before)
            result=self._api.ioctl(self._descriptor(0),shapes[operation][0],ctypes.byref(record))
            number=ctypes.get_errno()
            if result<0: raise OSError(number,os.strerror(number))
            require(time.monotonic()<self.deadline)
        except BaseException as error:primary=error
        finally:
            for action in (lambda:signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGALRM}),
                           lambda:signal.setitimer(signal.ITIMER_REAL,0,0)):
                try:action()
                except BaseException as error:cleanup.append(error)
            if signal.SIGALRM in signal.sigpending():
                try:
                    observed=signal.sigtimedwait({signal.SIGALRM},0)
                    require(observed is not None and observed.si_signo==signal.SIGALRM)
                    if primary is None:primary=Denied('backend notification completed after original alarm')
                except BaseException as error:cleanup.append(error)
            for action in (lambda:signal.signal(signal.SIGALRM,signal.SIG_DFL),
                           lambda:signal.pthread_sigmask(signal.SIG_SETMASK,before)):
                try:action()
                except BaseException as error:cleanup.append(error)
        if cleanup:raise WorkResourceError(([primary] if primary is not None else [])+cleanup)
        if primary is not None:raise primary
        require(result==(512 if operation=='inject' else 0))
        return result

    def _notification(self,nr):
        record=_NativeBackendNotification();self._ioctl('receive',record)
        require(record.id>0 and record.id not in self._ids and record.pid==self._child.pid
                and record.flags==0 and record.arch==0xc000003e and record.nr==nr)
        self._ids.add(record.id)
        # The syscall instruction must be in the retained source-pinned libc
        # executable mapping. No tracee pointer or pathname is read or continued.
        controller=self._child._native_controller;state=controller._public_dependencies
        entries=json.loads(state.profile)['libvirt']
        matches=[leaf for entry,leaf in zip(entries,state.leaves) if entry['soname']=='libc.so.6']
        require(len(matches)==1);held=os.fstat(matches[0].fd)
        raw=WorkProcessHandle._read_file(self._child.handle.procfd,'maps',65536)
        found=[]
        for line in raw.splitlines():
            row=re.fullmatch(rb'([0-9a-f]+)-([0-9a-f]+) ([rwxps-]{4}) ([0-9a-f]+) ([0-9a-f]+):([0-9a-f]+) ([0-9]+)(?: +.*)?',line)
            require(row is not None,'backend mapping syntax differs')
            lo,hi=int(row[1],16),int(row[2],16);require(lo<hi and not (b'w' in row[3] and b'x' in row[3]))
            if lo<=record.ip<hi:
                found.append((row[3],int(row[5],16),int(row[6],16),int(row[7])))
        require(found==[(b'r-xp',os.major(held.st_dev),os.minor(held.st_dev),held.st_ino)])
        self._fence()
        self._ioctl('valid',ctypes.c_uint64(record.id))
        return record

    def inject_once(self):
        require(self._stage=='received');self._stage='inject-attempted'
        self._fence();record=self._notification(41)
        require(record.args[0]==socket.AF_UNIX and record.args[2]==0 and record.args[1] in {
            socket.SOCK_STREAM,socket.SOCK_STREAM|socket.SOCK_CLOEXEC,
            socket.SOCK_STREAM|socket.SOCK_NONBLOCK,socket.SOCK_STREAM|socket.SOCK_CLOEXEC|socket.SOCK_NONBLOCK})
        try:os.stat('fd/512',dir_fd=self._child.handle.procfd)
        except FileNotFoundError:pass
        else:raise Denied('backend original target descriptor is occupied')
        self._fence()
        self._ioctl('inject',_NativeBackendAddFd(record.id,3,self._descriptor(1),512,os.O_CLOEXEC))
        # A lost/late ADDFD result never retries. Both original handles remain
        # held until the original child is reaped, whether injection happened or not.
        self._fence();self._stage='injected'

    def acknowledge_connect_once(self):
        require(self._stage=='injected');self._stage='connect-attempted'
        self._fence();record=self._notification(42)
        require(record.args[0]==512 and record.args[2]==110)
        remote=os.stat('fd/512',dir_fd=self._child.handle.procfd)
        held=os.fstat(self._descriptor(1))
        require((remote.st_dev,remote.st_ino,remote.st_mode)==(held.st_dev,held.st_ino,held.st_mode))
        self._fence()
        self._ioctl('reply',_NativeBackendResponse(record.id,0,0,0))  # Never CONTINUE.
        self._fence();self._stage='connected'

    def close(self):
        if self._closed:return
        require(type(self._child) is WorkBlockedChild and self._child.reaped and self._child.cleanup_done,
                'original backend child retirement unconfirmed')
        self._closed=True;ancillary,self._ancillary=self._ancillary,None;errors=[]
        if ancillary is not None:
            width=struct.calcsize('i')
            for level,kind,body in ancillary:
                if level!=socket.SOL_SOCKET or kind!=socket.SCM_RIGHTS:continue
                for offset in range(0,len(body)-len(body)%width,width):
                    fd=int.from_bytes(body[offset:offset+width],sys.byteorder,signed=True)
                    try:os.close(fd)
                    except BaseException as error:errors.append(error)
        try:work_close_descriptors(self,('peerpidfd',))
        except BaseException as error:errors.append(error)
        if errors:raise WorkResourceError(errors)


class WorkBlockedChild:
    """Root-owned trusted fork kept blocked, with no target-code release path.

    No callback, argv, artifact, environment or working directory is accepted.
    This internal primitive confers no service, invocation or proof authority.
    """
    @classmethod
    def _for_native_review(cls, controller, volumes, *, _connect=False, _backend=False):
        """Original fixed root fork; optional original-daemon CONNECT, never guest authority."""
        require(type(_connect) is bool and type(_backend) is bool and (not _backend or _connect))
        require(type(controller) is NativeReviewController and type(volumes) is NativeReviewVolumes
                and controller._volumes is volumes and volumes._controller is controller
                and volumes._capability is controller._capability and not controller._child_attempted)
        controller.fence(); evidence = volumes.evidence(); cap = controller._capability
        request = cap._before_mutation()
        _, _, phase = work_execution_record(request['allocationId'], kind='native-review', native_capability=cap)
        require(phase['phase'] == 'reserved' and phase['progress'] == 3
                and phase['evidence']['volumesSha256'] == hashlib.sha256(encoded(evidence)).hexdigest())
        require(os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0)
                and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL and len(os.listdir('/proc/self/task')) == 1)
        status = controller._process._read('status')
        effective = re.findall(rb'^CapEff:\s*([0-9a-fA-F]{1,16})$', status, re.MULTILINE)
        require(len(effective) == 1 and int(effective[0], 16) & (1 << 19),
                'native parent cannot observe original nondumpable child')
        result = object.__new__(cls)
        result.pid = result.pidfd = result.gate = result.handle = None
        result.reaped = result.closed = result.cleanup_done = result.numeric_signal_attempted = False
        result.deadline = request['deadlineMonotonicUSec'] / 1_000_000
        result._native_controller = controller; result._native_volumes = volumes
        result._native_channel = None; result._native_bound = False; result._native_close_attempted = False
        result._native_connect_mode = _connect; result._native_connect_attempted = result._native_connected = False
        result._native_backend_mode = False; result._native_backend_socket = None
        result._native_context = {key: request[key] for key in ('allocationId', 'generation', 'componentSha256')}
        result._native_context.update(requestSha256=hashlib.sha256(cap._request).hexdigest(),
            invocationSha256=hashlib.sha256(controller._invocation_bytes).hexdigest())
        child_endpoint = None; launch = SimpleNamespace(executable=None, packet=None, null=None,
            channel=None, parentPidfd=None, parentProc=None, parentRoot=None, disk=None, seed=None)
        if _backend:
            state = controller._public_dependencies
            require(state is not None and state.evidence is not None)
            controller._public_dependencies_fence(state, result.deadline)
        result._native_backend_mode = _backend
        result._native_backend_attempted = result._native_backend_connected = False
        result._native_backend_phase_sha = result._native_backend_evidence_bytes = None
        controller._child_attempted = True; controller._backend_child = result
        try:
            for fd in (0, 1, 2): os.fstat(fd)
            require(os.execve in os.supports_fd, 'descriptor execution unavailable')
            binding = {'path':str(cap._context['rustPath']), 'sha256':cap._context['rustProfile']['artifact']['sha256']}
            original, capture = open_reviewed_native_tool(binding, with_capture=True)
            launch.executable = original
            # Keep every exec source away from the fixed child capsule slot3.
            if original < 4:
                launch.executable = fcntl.fcntl(original,fcntl.F_DUPFD_CLOEXEC,4)
                os.close(original)
            launch.null = os.open('/dev/null',os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
            if launch.null < 4:
                original, launch.null = launch.null, fcntl.fcntl(launch.null,fcntl.F_DUPFD_CLOEXEC,4)
                os.close(original)
            result._native_channel, child_endpoint = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
            for endpoint in (result._native_channel, child_endpoint):
                endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1); endpoint.setblocking(False)
            result._native_socket_binding = checkout_input_fingerprint(os.fstat(result._native_channel.fileno()))
            originals = {'channel':child_endpoint.fileno(),'parentPidfd':controller._process.pidfd,
                'parentProc':controller._process.procfd,'parentRoot':controller._process.rootfd,
                'disk':volumes.disk,'seed':volumes.seed}
            if _connect:
                result._native_connect_fence()
                daemon = controller._daemon
                originals.update(daemonPidfd=daemon._process.pidfd, daemonProc=daemon._process.procfd,
                    daemonDirectory=daemon.parent, daemonNode=daemon.node, daemonExecutable=daemon.executable)
            if _backend:
                controller._public_dependencies_fence(state, result.deadline, _child=result)
                require(len(state.leaves) == 55 and all(leaf.fd is not None for leaf in state.leaves))
                originals.update({'library'+str(index):leaf.fd for index,leaf in enumerate(state.leaves)})
            for name, fd in originals.items(): setattr(launch,name,fcntl.fcntl(fd,fcntl.F_DUPFD_CLOEXEC,4))
            facts = result._native_launch_facts(launch,controller._process,controller._birth,cap)
            if _connect:
                daemon = controller._daemon; request = cap._current()
                facts = {'schema':1, 'kind':'native-review-connect-launch', 'parent':facts,
                    'daemon':{'schema':1, 'kind':'native-review-daemon-handoff', 'binding':dict(result._native_context),
                        'daemon':{'pid':daemon._process.pid, 'birthTicks':int(daemon._birth[1].split(':')[1]),
                            'bootId':request['bootId']},
                        'descriptors':{name:result._native_descriptor(getattr(launch,slot)) for name,slot in (
                            ('pidfd','daemonPidfd'),('proc','daemonProc'),('directory','daemonDirectory'),
                            ('node','daemonNode'),('executable','daemonExecutable'))}}}
            if _backend:
                facts = {'schema':1, 'kind':'native-review-backend-launch', 'connect':facts,
                    'libraries':[result._native_descriptor(getattr(launch,'library'+str(index))) for index in range(55)]}
                controller._public_dependencies_fence(state, result.deadline, _child=result)
            raw = json.dumps(facts,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
            require(0 < len(raw) <= WORK_EXECUTION_BYTES)
            lifecycle_code_seal(launch,'packet',raw)
            packet_sha = hashlib.sha256(raw).hexdigest()
            controller.fence(); require(volumes.evidence() == evidence)
            if _connect: result._native_connect_fence()
            require(checkout_input_fingerprint(os.fstat(launch.executable)) == capture)
            result.pid = os.fork()
            if result.pid == 0:
                try:
                    # Only fixed async-safe descriptor wiring and fd exec here;
                    # all hardening/parsing/confinement runs in the cold Rust ELF.
                    for name in originals: os.set_inheritable(getattr(launch,name),True)
                    for fd in (0,1,2): os.dup2(launch.null,fd,inheritable=True)
                    os.dup2(launch.packet,3,inheritable=True)
                    os.execve(launch.executable,['revealfleet-native-child','--sealed-launch',packet_sha],{})
                except BaseException: os._exit(77)
                os._exit(78)
            result.pidfd = os.pidfd_open(result.pid, 0)
            endpoint, child_endpoint = child_endpoint, None; endpoint.close()
            work_close_descriptors(launch,tuple(vars(launch)))
            result._alive()
            result.handle = WorkProcessHandle(result.pid); result.birth = result.handle.observe()
            WorkProcessHandle._filesystem(result.pidfd, 0x50494446)
            require(result.birth[0] == 0 and result.handle.cgroup() == json.loads(
                controller._invocation_bytes)['controller']['values']['ControlGroup'])
            result._native_channel_current()
            reply = result._native_wire_receive(result._native_channel, result.handle, result.birth,
                min(result.deadline, time.monotonic()+4))
            result._native_validate_bound(reply,_connect=_connect,_backend=_backend)
            result._native_channel_current(); controller.fence(); require(volumes.evidence() == evidence)
            if _connect: result._native_connect_fence()
            result._native_bound = True
            return result
        except BaseException as initial:
            errors = [initial]
            if child_endpoint is not None:
                endpoint, child_endpoint = child_endpoint, None
                try: endpoint.close()
                except BaseException as error: errors.append(error)
            try: work_close_descriptors(launch,tuple(vars(launch)))
            except BaseException as error: errors.append(error)
            try: result.close()
            except BaseException as error: errors.append(error)
            if not result.cleanup_done: raise WorkChildCleanupPending(result, errors) from errors[-1]
            if len(errors) > 1: raise WorkChildConstructionError(errors) from errors[-1]
            raise

    def _native_connect_fence(self, *, deadline=None):
        """Fresh privileged original manager, daemon, listener and configuration checks."""
        controller = self._native_controller
        require(type(controller) is NativeReviewController and controller._backend_child is self
                and not self.closed and time.monotonic() < self.deadline)
        daemon = controller._daemon; manager = getattr(controller, '_daemon_manager', None)
        require(type(daemon) is NativeReviewDaemon and daemon._controller is controller
                and type(manager) is WorkManagerConnection and daemon._listener_sealed and daemon._config_sealed)
        deadline = daemon._capability._operation_deadline(deadline)
        deadline = min(deadline, self.deadline)
        original = getattr(self, '_native_backend_socket', None)
        if original is not None:
            require(type(original) is NativeReviewBackendSocket and original._child is self
                    and type(original.deadline) in {int, float} and 0 < original.deadline < float('inf'))
            deadline = min(deadline, original.deadline)
        require(time.monotonic() < deadline, 'native operation budget exhausted')
        manager.native_daemon_retained(controller, deadline=deadline)
        daemon.fence(deadline=deadline)
        self._native_volumes.evidence()
        manager.native_daemon_retained(controller, deadline=deadline)
        require(time.monotonic() < deadline, 'native operation budget exhausted')

    def _native_backend_evidence(self):
        """Live original-attempt audit snapshot, frozen before the first CONNECT."""
        require(type(self) is WorkBlockedChild and self._native_backend_mode and self._native_bound
            and self._native_backend_attempted and not self._native_connect_attempted
            and not self.closed and not self.cleanup_done)
        controller = self._native_controller; state = controller._public_dependencies
        self._native_connect_fence(); self._native_channel_current(); self._alive()
        if controller._child_observation_bytes is None: controller.child_observation()
        child = json.loads(controller._child_observation_bytes, object_pairs_hook=unique_object)
        require(encoded(child['processBinding']) == self.handle.transfer_binding())
        controller._public_dependencies_fence(state, self.deadline, _child=self)
        daemon = controller._daemon
        value = {'child':child, 'daemon':{'observation':daemon.evidence(), 'listener':daemon.listener_evidence(),
            'configuration':daemon.current_config_evidence(), 'publicDependencies':json.loads(state.evidence)}}
        controller._public_dependencies_fence(state, self.deadline, _child=self)
        self._native_connect_fence(); self._alive()
        raw = encoded(value); require(len(raw) <= WORK_EXECUTION_BYTES)
        if self._native_backend_evidence_bytes is None: self._native_backend_evidence_bytes = raw
        require(raw == self._native_backend_evidence_bytes, 'original backend audit snapshot changed')
        return value

    def _native_backend_connect_once(self):
        """Original source issuer, durable phase4, two kernel notifications, one ACK."""
        require(type(self) is WorkBlockedChild and self._native_backend_mode and self._native_bound
            and not self._native_backend_attempted and not self._native_connect_attempted
            and not self._native_close_attempted and not self.closed)
        self._native_backend_attempted = True
        controller = self._native_controller; cap = controller._capability
        _, _, previous = work_execution_record(self._native_context['allocationId'], kind='native-review', native_capability=cap)
        require(previous['phase'] == 'reserved' and previous['sequence'] == previous['progress'] == 3)
        self._native_backend_phase_sha = hashlib.sha256(encoded(previous)).hexdigest()
        value = self._native_backend_evidence()
        proposed = json.loads(encoded(previous)); proposed.update(phase='create-pending', sequence=4, progress=4,
            previousPhaseSha256=self._native_backend_phase_sha)
        proposed['evidence'].update(childSha256=hashlib.sha256(encoded(value['child'])).hexdigest(),
            daemonSha256=hashlib.sha256(encoded(value['daemon'])).hexdigest())
        _work_execution_native_cas(cap, self._native_backend_phase_sha, proposed, _backend=self)
        self._native_connect_once()
        original = NativeReviewBackendSocket.capture(self)
        original.inject_once(); original.acknowledge_connect_once()
        reply = self._native_wire_receive(self._native_channel, self.handle, self.birth, original.deadline)
        payload = self._native_backend_shape(reply, 4, 'backend-connected')
        require(set(payload) == {'backendInitialized','managerAuthenticated','volumeReleaseAuthorized'}
            and payload['backendInitialized'] is True and payload['managerAuthenticated'] is False
            and payload['volumeReleaseAuthorized'] is False)
        original._fence(); self._native_connect_fence(); self._native_channel_current(); self._alive()
        self._native_backend_connected = True

    def _native_backend_message(self, sequence, op):
        require((sequence,op) == (5,'close'))
        value = self._native_message(self._native_context,sequence,op,{})
        value.update(kind='native-review-backend-message',profile='revealfleet-rust-libvirt-guest-v1')
        return value

    def _native_backend_shape(self, value, sequence, op):
        require(type(value) is dict and value.get('kind') == 'native-review-backend-message'
            and value.get('profile') == 'revealfleet-rust-libvirt-guest-v1'
            and (sequence,op) in {(4,'backend-connected'),(6,'closed')})
        inert = {key:item for key,item in value.items() if key != 'profile'}
        inert['kind'] = 'native-review-child-message'
        return self._native_message_shape(self._native_context,inert,sequence,op)

    def _native_connect_once(self):
        """Single raw endpoint connection; does not initialize a libvirt C ABI connection."""
        require(self._native_connect_mode and self._native_bound and not self._native_connect_attempted
                and not self._native_close_attempted)
        self._native_connect_attempted = True
        self._native_connect_fence(); self._native_channel_current(); self._alive()
        self._native_wire_send(self._native_channel,self._native_connect_message(1,'connect'))
        reply = self._native_wire_receive(self._native_channel,self.handle,self.birth,min(self.deadline,time.monotonic()+4))
        payload = self._native_connect_shape(reply,2,'connected')
        require(set(payload) == {'kernelPeerBound','managerAuthenticated','backendInitialized','volumeReleaseAuthorized'}
                and payload['kernelPeerBound'] is True and all(payload[name] is False for name in (
                    'managerAuthenticated','backendInitialized','volumeReleaseAuthorized')))
        self._native_connect_fence(); self._native_channel_current(); self._alive()
        self._native_connected = True

    def _native_connect_message(self, sequence, op):
        value = self._native_message(self._native_context,sequence,op,{})
        value.update(kind='native-review-connect-message',profile='revealfleet-rust-fixed-connect-close-v1')
        return value

    @staticmethod
    def _native_descriptor(fd):
        info = os.fstat(fd)
        return {'number':fd,'device':info.st_dev,'inode':info.st_ino,'mode':info.st_mode,
            'uid':info.st_uid,'gid':info.st_gid,'nlink':info.st_nlink,'size':info.st_size,
            'access':fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE,'mtimeNS':info.st_mtime_ns,'ctimeNS':info.st_ctime_ns}

    def _native_validate_bound(self, reply, *, _connect=False, _backend=False):
        """Validate attestation DATA against this owner's retained process.

        This sets no bound/terminal/lease state; authenticated transport and
        controller/volume fencing remain mandatory in the allocating caller.
        """
        require(type(_connect) is bool and type(_backend) is bool and (not _backend or _connect))
        if _connect:
            payload = self._native_connect_shape(reply, 0, 'ready')
            require(set(payload) == {'connectionAttempted', 'managerAuthenticated', 'backendInitialized',
                    'volumeReleaseAuthorized', 'attestation'}
                    and all(payload[name] is False for name in ('connectionAttempted', 'managerAuthenticated',
                        'backendInitialized', 'volumeReleaseAuthorized')))
            payload = payload['attestation']
        else:
            payload = self._native_message_shape(self._native_context, reply, 0, 'bound')
        require(type(payload) is dict and set(payload) == {'processBinding', 'processBindingSha256',
                'backendInitialized', 'filesystemRestricted', 'landlockAbi',
                'syscallRestricted', 'syscallProfile'}
                and payload['backendInitialized'] is False and payload['filesystemRestricted'] is True
                and type(payload['landlockAbi']) is int and 5 <= payload['landlockAbi'] <= 7
                and payload['syscallRestricted'] is True
                and payload['syscallProfile'] == ('revealfleet-rust-libvirt-guest-v1' if _backend else
                    'revealfleet-rust-fixed-connect-close-v1' if _connect else self._native_syscall_profile()))
        process = WorkProcessHandle._decode_transfer(encoded(payload['processBinding']), payload['processBindingSha256'])
        own = json.loads(self.handle.transfer_binding())
        require(process['observer'] == str(self.pid)
                and all(process[key] == own[key] for key in set(own) - {'observer'}),
                'native BOUND does not describe original fork')

    def _native_connect_shape(self, value, sequence, op):
        """Closed CONNECT frame DATA; does not establish manager or backend authority."""
        require(type(value) is dict and set(value) == set(self._native_context) |
                {'schema', 'kind', 'profile', 'sequence', 'op', 'payload'}
                and value['kind'] == 'native-review-connect-message'
                and value['profile'] == 'revealfleet-rust-fixed-connect-close-v1')
        inert = {key: item for key, item in value.items() if key != 'profile'}
        inert['kind'] = 'native-review-child-message'
        return self._native_message_shape(self._native_context, inert, sequence, op)

    def _native_channel_current(self):
        require(self._native_channel is not None and self._native_channel.family == socket.AF_UNIX
                and self._native_channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_SEQPACKET
                and self._native_channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
                and not self._native_channel.get_inheritable()
                and checkout_input_fingerprint(os.fstat(self._native_channel.fileno())) == self._native_socket_binding,
                'native original channel changed')

    def _native_close_exchange(self):
        require(self._native_bound and not self._native_close_attempted)
        if getattr(self,'_native_backend_mode',False):
            require(self._native_backend_connected and self._native_backend_socket is not None)
            self._native_backend_socket._fence(); self._native_connect_fence(); self._alive()
            self._native_close_attempted = True
            self._native_wire_send(self._native_channel,self._native_backend_message(5,'close'))
            reply = self._native_wire_receive(self._native_channel,self.handle,self.birth,
                min(self.deadline,self._native_backend_socket.deadline))
            payload = self._native_backend_shape(reply,6,'closed')
            require(set(payload) == {'connectionClosed','backendInitialized','volumeReleaseAuthorized'}
                and payload['connectionClosed'] is True and payload['backendInitialized'] is False
                and payload['volumeReleaseAuthorized'] is False)
            # The stream may now be shut down by libvirt. Keep the parent's
            # original duplicate until actual child reaping, not this ACK.
            self._native_connect_fence(); self._native_channel_current()
            return
        if getattr(self,'_native_connect_mode',False):
            require(self._native_connected)
            self._native_connect_fence(); self._native_channel_current(); self._alive()
            self._native_close_attempted = True
            self._native_wire_send(self._native_channel,self._native_connect_message(3,'close'))
            reply = self._native_wire_receive(self._native_channel,self.handle,self.birth,min(self.deadline,time.monotonic()+1))
            payload = self._native_connect_shape(reply,4,'closed')
            require(set(payload) == {'connectionClosed','backendInitialized','volumeReleaseAuthorized'}
                    and payload['connectionClosed'] is True and payload['backendInitialized'] is False
                    and payload['volumeReleaseAuthorized'] is False)
            self._native_connect_fence(); self._native_channel_current()
            return
        self._native_controller._local_current(); self._native_channel_current(); self._alive()
        self._native_close_attempted = True
        self._native_wire_send(self._native_channel, self._native_message(self._native_context, 1, 'close', {}))
        reply = self._native_wire_receive(self._native_channel, self.handle, self.birth,
            min(self.deadline, time.monotonic()+1))
        self._native_validate_closed(reply)
        self._native_channel_current()

    def _native_validate_closed(self, reply):
        """Validate finite ACK DATA only; never establishes original reaping."""
        payload = self._native_message_shape(self._native_context, reply, 1, 'closed')
        require(set(payload) == {'closed', 'backendInitialized'}
                and payload['closed'] is True and payload['backendInitialized'] is False)

    def _native_launch_facts(self, originals, parent, birth, capability):
        """Describe held originals only; never reconstruct controller authority."""
        require(type(parent) is WorkProcessHandle and parent.observe() == birth and birth[0] == 0)
        request = capability._current()
        require(type(birth[1]) is str and birth[1].startswith(request['bootId']+':'))
        rows = {}
        for name in ('channel','parentPidfd','parentProc','parentRoot','disk','seed'):
            fd = getattr(originals,name); info=os.fstat(fd)
            rows[name] = {'number':fd,'device':info.st_dev,'inode':info.st_ino,'mode':info.st_mode,
                'uid':info.st_uid,'gid':info.st_gid,'nlink':info.st_nlink,'size':info.st_size,
                'access':fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE,'mtimeNS':info.st_mtime_ns,'ctimeNS':info.st_ctime_ns}
        require(len({r['number'] for r in rows.values()})==6 and all(r['number']>=4 for r in rows.values()))
        require(parent.observe()==birth)
        return {'schema':1,'kind':'native-review-inert-launch','binding':dict(self._native_context),
            'parent':{'pid':parent.pid,'birthTicks':int(birth[1].split(':')[1]),'bootId':request['bootId']},
            'namespaces':{name:{'device':capability._namespace[name][0],'inode':capability._namespace[name][1]}
                for name in ('pid','user','mnt','cgroup')},
            'deadlineMonotonicUSec':request['deadlineMonotonicUSec'],'descriptors':rows}

    @staticmethod
    def _native_syscall_profile():
        # Versioned source contract; the enclosing admitted broker digest binds
        # the implementation. This is child attestation, not a kernel dump.
        return 'revealfleet-inert-rust-x86_64-bound-close-v1'

    def __init__(self, uid, gid, deadline):
        started = time.monotonic()
        require(os.getuid() == os.geteuid() == 0 and os.getpid() > 1)
        require(type(uid) is int and 0 < uid < 2**31 and type(gid) is int and gid == uid)
        require(type(deadline) in {int, float} and time.monotonic() < deadline <= time.monotonic()+3600)
        startup_deadline = min(deadline, started+4)
        require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL and len(os.listdir('/proc/self/task')) == 1)
        require(callable(getattr(signal, 'pidfd_send_signal', None)))
        for fd in (0, 1, 2): os.fstat(fd)  # Keep private pipes above the fixed streams.
        self._dumpable_transition()
        require(time.monotonic() < startup_deadline, 'trusted child startup window exhausted')
        self.pid = self.pidfd = self.gate = self.handle = None
        self.reaped = False; self.closed = False; self.cleanup_done = False; self.deadline = deadline
        self.numeric_signal_attempted = False
        read_gate = ready_read = ready_write = parentfd = None
        def finish_temporaries():
            nonlocal read_gate, ready_read, ready_write, parentfd
            descriptors = (read_gate, ready_read, ready_write, parentfd)
            read_gate = ready_read = ready_write = parentfd = None
            errors = []
            for fd in descriptors:
                if fd is None: continue
                try: os.close(fd)
                except BaseException as error: errors.append(error)
            if errors: raise WorkChildConstructionError(errors) from errors[-1]
        try:
            read_gate, self.gate = os.pipe2(os.O_CLOEXEC)
            ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
            parent = os.getpid(); parentfd = os.pidfd_open(parent, 0)
            require(time.monotonic() < startup_deadline, 'trusted child startup window exhausted')
            self.pid = os.fork()
            if self.pid == 0:
                try: self._child(uid, gid, parent, parentfd, read_gate, ready_write, deadline)
                except BaseException: os._exit(77)
                os._exit(78)  # The trusted wait loop must never return.
            self.pidfd = os.pidfd_open(self.pid, 0)
            fd, read_gate = read_gate, None; os.close(fd)
            fd, ready_write = ready_write, None; os.close(fd)
            fd, parentfd = parentfd, None; os.close(fd)
            self._alive()
            poll = select.poll(); poll.register(ready_read, select.POLLIN | select.POLLHUP)
            require(time.monotonic() < startup_deadline, 'trusted child startup window exhausted')
            require(poll.poll(max(0, int((startup_deadline-time.monotonic())*1000))) and os.read(ready_read, 2) == b'B',
                    'trusted child did not acknowledge blocked custody')
            require(time.monotonic() < startup_deadline, 'trusted child startup window exhausted')
            self._alive()
            # Credential-stable handle is acquired only after the child drops.
            # Raw pidfd checks around it bind the ready message to this fork.
            self.handle = WorkProcessHandle(self.pid)
            self.birth = self.handle.observe()
            require(self.birth[0] == uid)
            self._alive(); self.observe()
            require(time.monotonic() < startup_deadline, 'trusted child startup window exhausted')
            finish_temporaries()
        except BaseException as initial_error:
            errors = [initial_error]
            # Detach before close, attempt every remaining descriptor, and
            # never retry close(EINTR) on a possibly recycled Linux FD.
            try: finish_temporaries()
            except BaseException as temporary_error: errors.append(temporary_error)
            try: self.close()
            except BaseException as cleanup_error:
                errors.append(cleanup_error)
                if not self.cleanup_done:
                    raise WorkChildCleanupPending(self, errors) from cleanup_error
                raise WorkChildConstructionError(errors) from cleanup_error
            if len(errors) > 1:
                raise WorkChildConstructionError(errors) from errors[-1]
            raise

    @staticmethod
    def _dumpable_transition():
        # setresgid/setresuid can reset dumpability. Refuse a kernel policy
        # which could expose even one instruction at the target UID before
        # the final PR_SET_DUMPABLE. Never alter the host sysctl here.
        held = SimpleNamespace(directory=None)
        try:
            held.directory = os.open(immutable('/proc/sys/fs'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            WorkProcessHandle._filesystem(held.directory, 0x9fa0)
            info = os.stat('suid_dumpable', dir_fd=held.directory, follow_symlinks=False)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022)
            value = WorkProcessHandle._read_file(held.directory, 'suid_dumpable', 16)
            require(value == b'0\n', 'credential transition cannot remain nondumpable')
        except BaseException as error:
            try: work_close_descriptors(held, ('directory',))
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        work_close_descriptors(held, ('directory',))

    @staticmethod
    def _capability_status(data, *, native=False):
        require(type(native) is bool and type(data) is bytes and len(data) <= 65536)
        wanted = {b'CapInh', b'CapPrm', b'CapEff', b'CapAmb'}
        if native: wanted.add(b'CapBnd')
        found = set()
        for line in data.splitlines():
            key, separator, value = line.partition(b':')
            if key not in wanted: continue
            require(separator and key not in found and re.fullmatch(b'[0-9a-fA-F]{1,16}', value.strip())
                    and int(value.strip(), 16) == 0, 'blocked child retained capabilities')
            found.add(key)
        require(found == wanted, 'blocked child capability metadata incomplete')

    @staticmethod
    def _capabilities(*, native=False):
        require(type(native) is bool)
        held = SimpleNamespace(root=None, directory=None)
        try:
            held.root = os.open(immutable('/proc'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            WorkProcessHandle._filesystem(held.root, 0x9fa0)
            own = os.readlink('self', dir_fd=held.root)
            require(own == str(os.getpid()))
            held.directory = os.open(own, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.root)
            require(os.fstat(held.directory).st_dev == os.fstat(held.root).st_dev)
            status = WorkProcessHandle._read_file(held.directory, 'status', 65536)
            if native: WorkBlockedChild._capability_status(status, native=True)
            else: WorkBlockedChild._capability_status(status)
        except BaseException as error:
            try: work_close_descriptors(held, ('directory', 'root'))
            except BaseException as cleanup: raise WorkResourceError((error, cleanup)) from cleanup
            raise
        work_close_descriptors(held, ('directory', 'root'))

    @staticmethod
    def _native_peer_current(peer, birth, deadline, *, parent=False):
        require(type(parent) is bool and type(peer) is WorkProcessHandle and type(birth) is tuple
                and birth[0] == 0 and time.monotonic() < deadline)
        if parent: WorkBlockedChild._native_parent_current(peer, birth, deadline)
        else: require(peer.observe() == birth, 'native original child differs')

    @staticmethod
    def _native_wire_send(endpoint, value):
        raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
        require(0 < len(raw) <= WORK_EXECUTION_BYTES, 'native child message exceeds budget')
        require(endpoint.send(raw) == len(raw), 'native child message short send')

    @staticmethod
    def _native_wire_receive(endpoint, peer, birth, deadline, *, parent=False):
        # Every installed descriptor, including rejected SCM_RIGHTS, is owned
        # immediately. The protocol never accepts descriptor delivery.
        WorkBlockedChild._native_peer_current(peer, birth, deadline, parent=parent)
        poll = select.poll(); poll.register(endpoint, select.POLLIN | select.POLLHUP)
        poll.register(peer.pidfd, select.POLLIN | select.POLLHUP)
        while True:
            WorkBlockedChild._native_peer_current(peer, birth, deadline, parent=parent)
            ready = poll.poll(max(1, min(100, int((deadline-time.monotonic())*1000))))
            if any(fd == endpoint.fileno() for fd, _ in ready): break
        # No rights are ever accepted. Retain the complete raw ancillary
        # records as the ownership ledger, BEFORE decoding any credential. A
        # failed credential parse cannot hide rights later in that same list.
        ancillary = None; errors = []; width = struct.calcsize('i'); byteorder = sys.byteorder
        try:
            raw, ancillary, flags, _ = endpoint.recvmsg(WORK_EXECUTION_BYTES,
                socket.CMSG_SPACE(12) + socket.CMSG_SPACE(253 * width), socket.MSG_CMSG_CLOEXEC)
            credentials = []; unexpected = False
            for level, kind, data in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(data) == 12:
                    credentials.append(struct.unpack('3i', data))
                else: unexpected = True
            require(not unexpected and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                    and credentials == [(peer.pid, 0, 0)] and 0 < len(raw) <= WORK_EXECUTION_BYTES,
                    'native child credentials, ancillary or framing differs')
            WorkBlockedChild._native_peer_current(peer, birth, deadline, parent=parent)
            def nonfinite(value): raise Denied('native child numeric grammar differs')
            value = json.loads(raw, object_pairs_hook=unique_object, parse_constant=nonfinite, parse_float=nonfinite)
            require(raw == json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode(),
                    'native child message must be canonical')
            return value
        except BaseException as error: errors.append(error)
        finally:
            if ancillary is not None:
                for level, kind, data in ancillary:
                    if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS: continue
                    for offset in range(0, len(data) - len(data) % width, width):
                        # Independent of the primary credential decoder and any
                        # incremental ledger append; each delivered FD retires once.
                        fd = int.from_bytes(data[offset:offset+width], byteorder, signed=True)
                        try: os.close(fd)
                        except BaseException as error: errors.append(error)
            if len(errors) > 1: raise WorkResourceError(errors) from errors[-1]
            if errors: raise errors[0]

    @staticmethod
    def _native_message(context, sequence, op, payload):
        return {**context, 'schema': 1, 'kind': 'native-review-child-message',
                'sequence': sequence, 'op': op, 'payload': payload}

    @staticmethod
    def _native_message_shape(context, value, sequence, op):
        require(type(value) is dict and set(value) == set(context) | {'schema', 'kind', 'sequence', 'op', 'payload'}
                and type(value['schema']) is int and value['schema'] == 1
                and value['kind'] == 'native-review-child-message'
                and type(value['sequence']) is int and value['sequence'] == sequence and value['op'] == op
                and all(value[key] == expected for key, expected in context.items())
                and type(value['payload']) is dict,
                'native child context or sequence differs')
        return value['payload']

    @staticmethod
    def _native_parent_current(parent, birth, deadline):
        require(type(parent) is WorkProcessHandle and type(birth) is tuple and len(birth) == 2
                and birth[0] == 0 and parent.pid == os.getppid() > 1
                and parent.pid != os.getpid() and time.monotonic() < deadline,
                'native original parent or deadline differs')
        require(parent.observe() == birth, 'native original parent birth differs')
        require(parent.pid == os.getppid() and time.monotonic() < deadline,
                'native original parent lost')

    @staticmethod
    def _child(uid, gid, parent, parentfd, gate, ready, deadline):
        keep = {parentfd, gate, ready}
        # Close inherited locks, cgroup handles, artifacts, pipe write ends,
        # secret-bearing descriptors and streams before the target UID exists.
        for entry in os.listdir('/proc/self/fd'):
            fd = int(entry)
            if fd > 2 and fd not in keep:
                try: os.close(fd)
                except OSError as error:
                    if error.errno != 9: raise
        null = os.open('/dev/null', os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            for fd in (0, 1, 2): os.dup2(null, fd, inheritable=False)
        finally:
            if null > 2: os.close(null)
        for number in signal.valid_signals() - {signal.SIGKILL, signal.SIGSTOP}:
            signal.signal(number, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_SETMASK, set())
        libc = ctypes.CDLL(None, use_errno=True)
        require(libc.prctl(4, 0, 0, 0, 0) == 0 and libc.prctl(3, 0, 0, 0, 0) == 0)
        WorkBlockedChild._dumpable_transition()
        drop_identity(uid, gid)
        require(os.getresuid() == (uid, uid, uid) and os.getresgid() == (gid, gid, gid)
                and os.getgroups() == [])
        # Credential changes clear PDEATHSIG and may reset dumpability. Both
        # invariants must be set AFTER the final credential transition.
        require(libc.prctl(3, 0, 0, 0, 0) == 0 and libc.prctl(4, 0, 0, 0, 0) == 0)
        WorkBlockedChild._dumpable_transition()
        require(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0)
        require(libc.prctl(38, 1, 0, 0, 0) == 0 and libc.prctl(39, 0, 0, 0, 0) == 1)
        WorkBlockedChild._capabilities()
        parent_poll = select.poll(); parent_poll.register(parentfd, select.POLLIN)
        require(os.getppid() == parent and not parent_poll.poll(0) and time.monotonic() < deadline)
        os.write(ready, b'B'); os.close(ready)
        gate_poll = select.poll(); gate_poll.register(gate, select.POLLIN | select.POLLHUP)
        while True:
            remaining = deadline-time.monotonic()
            if remaining <= 0: os._exit(75)
            if parent_poll.poll(0) or os.getppid() != parent: os._exit(74)
            if gate_poll.poll(max(1, min(100, int(remaining*1000)))):
                value = os.read(gate, 1)
                os._exit(76 if value else 0)

    def _alive(self):
        require(not self.closed and self.pidfd is not None, 'blocked child handle closed')
        poll = select.poll(); poll.register(self.pidfd, select.POLLIN)
        require(not poll.poll(0), 'owned blocked child exited')

    def observe(self):
        self._alive()
        require(time.monotonic() < self.deadline and self.handle.observe() == self.birth)
        self._alive()
        return {'uid': self.birth[0], 'pid': self.pid, 'birth': self.birth[1],
                'launchAuthority': False, 'credentialDelivery': False, 'databaseAdmitted': False}

    def close(self):
        if self.cleanup_done: return
        errors = []
        def attempt(operation):
            try: operation()
            except BaseException as error: errors.append(error)
        if getattr(self, '_native_bound', False) and not self._native_close_attempted:
            attempt(self._native_close_exchange)
        self.closed = True
        if hasattr(self, '_native_channel'):
            channel, self._native_channel = self._native_channel, None
            if channel is not None: attempt(channel.close)
        attempt(lambda: work_close_descriptors(self, ('gate',)))
        # Reaping is a permanent fence. A retry after descriptor disposal
        # errors must never signal or wait on this now-reusable numeric PID.
        if self.pid and not self.reaped:
            def terminate():
                if self.pidfd is not None:
                    try: signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
                    except ProcessLookupError: pass
                elif not self.numeric_signal_attempted:
                    # Only our unreaped fork, under SIGCHLD default and a
                    # single-thread owner. No uncertain numeric signal retry.
                    self.numeric_signal_attempted = True
                    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
                            and len(os.listdir('/proc/self/task')) == 1)
                    try: os.kill(self.pid, signal.SIGKILL)
                    except ProcessLookupError: pass
            attempt(terminate)
            def reap():
                until = time.monotonic()+1
                while True:
                    waited, _ = os.waitpid(self.pid, os.WNOHANG)
                    if waited == self.pid: self.reaped = True; break
                    require(time.monotonic() < until, 'owned child reaping unconfirmed')
                    time.sleep(.005)
            attempt(reap)
        # Unknown wait outcome keeps exact owned handles for retry, with all
        # observations closed. Disposal errors cannot resurrect child work.
        if self.reaped or not self.pid:
            handle, self.handle = self.handle, None
            if handle is not None: attempt(handle.close)
            attempt(lambda: work_close_descriptors(self, ('pidfd',)))
            self.cleanup_done = True
            backend=getattr(self,'_native_backend_socket',None)
            if backend is not None:attempt(backend.close)
        if len(errors) == 1: raise errors[0]
        if errors: raise WorkResourceError(errors) from errors[-1]

    def __enter__(self): self.observe(); return self
    def __exit__(self, *args): self.close()


def work_request(request, policy, now):
    require(type(request) is dict and set(request) == {
        'schema', 'role', 'pid', 'processBirth', 'checkoutId', 'repository',
        'checkoutRequestSha256', 'runtimeSourceSha256', 'issuedAt', 'expiresAt', 'service', 'database'})
    require(type(request['schema']) is int and request['schema'] == 1)
    role = request['role']
    require(type(role) is str and role in ROLES)
    target = checkout_target(role, request['repository'], request['checkoutId'])
    require(type(request['pid']) is int and request['pid'] > 0)
    require(type(request['processBirth']) is str and re.fullmatch(r'[0-9a-f-]{36}:[0-9]+', request['processBirth']))
    for name in ('checkoutRequestSha256', 'runtimeSourceSha256'):
        require(type(request[name]) is str and re.fullmatch(r'[0-9a-f]{64}', request[name]))
    require(request['runtimeSourceSha256'] == policy['sourceSha256'])
    issued, expires = request['issuedAt'], request['expiresAt']
    require(type(issued) is int and type(expires) is int and issued <= now < expires
            and 0 < expires - issued <= 3600)
    service = request['service']
    require(type(service) is dict and set(service) == {'root', 'container', 'compose_project', 'containerId'})
    # The approved Docker project lives in demo-fleet; the private checkout
    # remains independently bound by checkout_target and checkoutRequestSha256.
    service_project = ('demo-fleet' if service['container'] == 'docker-postgres-1'
                       and service['compose_project'] == 'docker' else 'revealfleet')
    require(service['root'] == str(Path(policy['operatorHome']) / service_project))
    for name in ('container', 'compose_project'):
        require(type(service[name]) is str and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}', service[name]))
    require(type(service['containerId']) is str and re.fullmatch(r'[0-9a-f]{64}', service['containerId']))
    database = request['database']
    if database is not None:
        require(type(database) is dict and set(database) == {'environment', 'name', 'ownerRole', 'runtimeRole', 'operations'})
        require(database['environment'] == 'nonproduction')
        require(type(database['name']) is str and (database['name'] == 'revealfleet-publisher'
                or re.fullmatch(r'revealfleet_test_[a-z0-9_]{1,40}', database['name'])))
        for name in ('ownerRole', 'runtimeRole'):
            require(type(database[name]) is str and re.fullmatch(r'revealfleet_test_[a-z0-9_]{1,40}', database[name]))
        require(database['ownerRole'] != database['runtimeRole'])
        operations = database['operations']
        require(type(operations) is list and 0 < len(operations) <= 4
                and all(type(v) is str and v in {'migration', 'snapshot', 'read-only', 'concurrent-write'} for v in operations)
                and len(set(operations)) == len(operations))
    return target


def work_admission(identifier, own_uid=False, *, _validated_policy=None):
    """Shared verifier; only live root callbacks may reuse checked policy."""
    require(type(identifier) is str and re.fullmatch(r'[0-9a-f]{64}', identifier))
    if _validated_policy is None:
        policy, _ = load()
    else:
        # A full verifier already checked immutable source/vendor custody before
        # the bounded RPC. Recheck actual code/policy and the upgrade fence here;
        # keep every grant/checkout/revocation/process/deadline check below.
        require(os.getuid() == os.geteuid() == 0 and type(_validated_policy) is dict
                and not UPGRADE.exists() and _validated_policy == work_execution_policy(),
                'root callback policy changed or source transition pending')
        policy = _validated_policy
    require(type(own_uid) is bool)
    caller = os.getuid()
    if own_uid:
        require(caller == os.geteuid() == os.getgid() == os.getegid()
                and caller in {profile['uid'] for profile in policy['agents'].values()}
                and set(os.getgroups()) <= {caller})
    else:
        require(caller in {0, policy['operatorUid']})
    root = POLICY.parent / 'work-admissions'
    require(not (root / 'revoked' / (identifier + '.json')).exists())
    path = immutable(root / (identifier + '.json'))
    require(path.is_file() and path.stat().st_nlink == 1 and path.stat().st_size <= 65536)
    record = json.loads(path.read_bytes())
    require(type(record) is dict and set(record) == {'request', 'checkout', 'deadlineMonotonic'})
    require(type(record['deadlineMonotonic']) in {int, float} and time.monotonic() < record['deadlineMonotonic'])
    request = record['request']
    if own_uid:
        require(type(request) is dict and type(request.get('role')) is str
                and request['role'] in policy['agents']
                and caller == policy['agents'][request['role']]['uid'])
    require(hashlib.sha256(encoded(request)).hexdigest() == identifier)
    target = work_request(request, policy, time.time())
    checkout = record['checkout']
    checkout_request(checkout, policy)
    require(hashlib.sha256(encoded(checkout)).hexdigest() == request['checkoutRequestSha256'])
    require(checkout['schema'] in {3, 4, 5} and all(checkout[k] == request[k] for k in ('role', 'repository', 'checkoutId')))
    require(work_process(request['pid']) == (policy['agents'][request['role']]['uid'], request['processBirth']))
    return {**request, 'admissionId': identifier, 'sessionId': 'revealfleet-work-' + identifier,
            'uid': policy['agents'][request['role']]['uid'], 'workDir': str(target),
            'sourceRef': checkout['sourceRef'], 'expectedCommit': checkout['expectedCommit'],
            'bundleSha256': checkout['bundleSha256']}


def work_admission_provision(request_path, expected):
    require(os.getuid() == os.geteuid() == 0)
    data = candidate_read(Path(request_path).parent, Path(request_path).name, limit=65536)
    require(hashlib.sha256(data).hexdigest() == expected)
    request = json.loads(data)
    policy, _ = load()
    if 'SUDO_UID' in os.environ:
        require(os.environ['SUDO_UID'] == str(policy['operatorUid']))
    target = work_request(request, policy, time.time())
    record_path = POLICY.parent / 'checkouts' / request['role'] / request['checkoutId'] / (target.name + '.json')
    checked = json.loads(immutable(record_path).read_bytes())
    require(checked['state'] == 'complete')
    checkout = checked['request']
    checkout_request(checkout)
    require(checkout['schema'] in {3, 4, 5} and all(checkout[k] == request[k] for k in ('role', 'repository', 'checkoutId')))
    require(hashlib.sha256(encoded(checkout)).hexdigest() == request['checkoutRequestSha256'])
    role = request['role']
    identity = (policy['agents'][role]['uid'], request['processBirth'])
    with WorkProcessHandle(request['pid']) as parent_handle:
        require(work_process(request['pid']) == identity and parent_handle.observe() == identity)
        validated = subprocess.run(['/usr/bin/python3', '-I', str(BROKER), 'checkout-child-review',
                                    role, request['repository'], request['checkoutId'], checkout['expectedCommit'],
                                    checkout['sourceRef'], 'work', str(request['pid'])],
                                   cwd=home(role) / 'revealfleet', env=environment(policy, role),
                                   stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                                   preexec_fn=lambda: drop_identity(policy['agents'][role]['uid']))
        require(validated.returncode == 0 and validated.stdout.strip() == 'preserved')
        require(work_process(request['pid']) == identity and parent_handle.observe() == identity)
        identifier = hashlib.sha256(encoded(request)).hexdigest()
        root = POLICY.parent / 'work-admissions'
        ensure_dir(root)
        ensure_dir(root / 'revoked')
        require(not (root / 'revoked' / (identifier + '.json')).exists())
        if (root / (identifier + '.json')).exists():
            work_admission(identifier)  # Replay never renews the sealed monotonic deadline.
        else:
            publish(root / (identifier + '.json'), encoded({'request': request, 'checkout': checkout,
                    'deadlineMonotonic': time.monotonic() + request['expiresAt'] - time.time()}))
        require(parent_handle.observe() == identity, 'work parent changed during admission publication')
        print(json.dumps({'status': 'admitted', 'admissionId': identifier,
                          'sessionId': 'revealfleet-work-' + identifier, 'serviceStarted': False}))


def work_admission_revoke(identifier):
    require(os.getuid() == os.geteuid() == 0)
    require(type(identifier) is str and re.fullmatch(r'[0-9a-f]{64}', identifier))
    policy, _ = load()
    if 'SUDO_UID' in os.environ:
        require(os.environ['SUDO_UID'] == str(policy['operatorUid']))
    root = immutable(POLICY.parent / 'work-admissions')
    immutable(root / (identifier + '.json'))
    ensure_dir(root / 'revoked')
    publish(root / 'revoked' / (identifier + '.json'), encoded({'admissionId': identifier, 'state': 'revoked'}))
    print(json.dumps({'status': 'revoked', 'admissionId': identifier, 'activeWork': 'preserved'}))


def work_acknowledgment(identifier):
    """Own-UID observation of root-attested registration, never a lease grant."""
    admission = work_admission(identifier, own_uid=True)
    path = immutable(POLICY.parent / 'work-admissions' / 'acknowledged' / (identifier + '.json'))
    info = path.stat()
    require(path.is_file() and info.st_nlink == 1 and info.st_size <= 4096)
    data = path.read_bytes(); record = json.loads(data)
    require(type(record) is dict and set(record) == {
        'admissionId', 'generation', 'expiresAt', 'runtimeSourceSha256', 'checkoutRequestSha256'})
    require(type(record['generation']) is str and re.fullmatch(
        r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', record['generation']))
    require(record == {'admissionId': identifier, 'generation': record['generation'],
        'expiresAt': admission['expiresAt'], 'runtimeSourceSha256': admission['runtimeSourceSha256'],
        'checkoutRequestSha256': admission['checkoutRequestSha256']})
    require(work_admission(identifier, own_uid=True) == admission and path.read_bytes() == data,
            'work authority changed during acknowledgment observation')
    return {**admission, 'generation': record['generation'], 'registrationAcknowledged': True,
            'liveServiceVerified': False, 'credentialDelivery': False, 'databaseAdmitted': False}


def work_register(identifier):
    require(os.getuid() == os.geteuid() == 0)
    admission = work_admission(identifier)
    policy, _ = load()
    if 'SUDO_UID' in os.environ:
        require(os.environ['SUDO_UID'] == str(policy['operatorUid']))
    root = POLICY.parent / 'work-admissions'
    ensure_dir(root / 'registration-locks')
    lock = root / 'registration-locks' / (identifier + '.lock')
    publish(lock, b'', 0o600)
    with immutable(lock).open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        work_register_locked(identifier)


def work_register_locked(identifier):
    # Serialize the transport and root attestation together, so a delayed
    # response cannot replace an acknowledgment from a newer registration.
    require(os.getuid() == os.geteuid() == 0)
    admission = work_admission(identifier)
    policy, _ = load()
    operator = pwd.getpwuid(policy['operatorUid'])
    child = subprocess.run(['/usr/bin/python3', '-I', str(BROKER), 'work-register-child', identifier],
                           cwd=operator.pw_dir, env={'PATH': PATH, 'HOME': operator.pw_dir, 'LANG': 'C.UTF-8'},
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=150,
                           preexec_fn=lambda: drop_identity(operator.pw_uid))
    require(child.returncode == 0 and len(child.stdout) <= 65536)
    work_admission(identifier)
    result = json.loads(child.stdout)
    require(set(result) == {'admissionId', 'sessionId', 'generation', 'expiresAt'})
    require(result['admissionId'] == identifier and result['sessionId'] == admission['sessionId']
            and result['expiresAt'] == admission['expiresAt'])
    require(type(result['generation']) is str and re.fullmatch(
        r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', result['generation']))
    acknowledgment = encoded({'admissionId': identifier, 'generation': result['generation'],
        'expiresAt': admission['expiresAt'], 'runtimeSourceSha256': admission['runtimeSourceSha256'],
        'checkoutRequestSha256': admission['checkoutRequestSha256']})
    root = POLICY.parent / 'work-admissions' / 'acknowledged'; ensure_dir(root)
    path = root / (identifier + '.json')
    if path.exists():
        previous = immutable(path).read_bytes()
        replace_published(path, acknowledgment, hashlib.sha256(previous).hexdigest())
    else:
        publish(path, acknowledgment)
    print(json.dumps(result))


def work_database_preparation_admission(admission):
    database = admission.get('database')
    require(type(database) is dict and database.get('environment') == 'nonproduction'
            and type(database.get('operations')) is list and 'migration' in database['operations']
            and all(type(database.get(key)) is str and re.fullmatch('revealfleet_test_[a-z0-9_]{1,40}', database[key])
                    for key in ('name', 'ownerRole', 'runtimeRole'))
            and database['ownerRole'] != database['runtimeRole'], 'explicit closed database preparation denied')


def work_register_child(identifier, context_nonce=None, service_status=False, database_prepare=False):
    require(type(service_status) is bool and type(database_prepare) is bool and not (service_status and database_prepare)
            and (not (service_status or database_prepare) or context_nonce is not None))
    admission = work_admission(identifier)
    if database_prepare: work_database_preparation_admission(admission)
    policy, _ = load()
    uid = policy['operatorUid']
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == uid and not os.getgroups())
    # This is a single fixed registered-admission message, not a socket/RPC proxy.
    request = {'jsonrpc': '2.0', 'id': identifier, 'method': 'session.register',
               'params': {'runtimeAdmission': identifier}}
    if context_nonce is not None:
        require(type(context_nonce) is str and re.fullmatch('[a-f0-9]{64}', context_nonce))
        request['params'].update({('prepareDatabase' if database_prepare else 'observeServiceStatus' if service_status else 'observeExecutionContext'): True, 'nonce': context_nonce})
    with contextlib.ExitStack() as peers, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout((35 if service_status or database_prepare else 5) if context_nonce is not None else 140)
        connection.connect(str(Path(policy['operatorHome']) / '.local/share/revealui/harness.sock'))
        peer = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
        require(peer[1] == uid)
        if context_nonce is not None:
            peer_handle = peers.enter_context(WorkProcessHandle(peer[0]))
            require(peer_handle.observe()[0] == uid)
        def exchange(message):
            connection.sendall(json.dumps(message).encode() + b'\n')
            response = bytearray()
            while b'\n' not in response:
                chunk = connection.recv(4096)
                require(chunk and len(response) + len(chunk) <= 65536)
                response.extend(chunk)
            reply = json.loads(response.split(b'\n', 1)[0], object_pairs_hook=unique_object)
            require(reply.get('id') == message['id'] and 'error' not in reply)
            return reply['result']
        hello = exchange({'jsonrpc': '2.0', 'id': identifier + '-capability', 'method': 'ping', 'params': {}})
        require(hello.get('registeredWorkAdmission') == 1,
                'registered lifecycle owner capability unavailable')
        if context_nonce is not None:
            capability = ('registeredWorkDatabasePreparation' if database_prepare else
                          'registeredWorkServiceStatus' if service_status else 'registeredWorkExecutionContext')
            require(type(hello.get(capability)) is int and hello[capability] == 1,
                    'registered execution context capability unavailable')
        # Old daemons must refuse before their ordinary registration handler
        # can mint an anonymous identity for an unknown parameter.
        result = exchange(request)
        if context_nonce is not None:
            work_execution_context_shape(result, admission, context_nonce, service_status=service_status, database_prepare=database_prepare)
            owner_uid, birth = peer_handle.observe(); require(owner_uid == uid)
            print(json.dumps({'context': result, 'peer': {'uid': uid, 'pid': peer[0], 'birth': birth}}))
            return
    require(set(result) == {'admissionId', 'sessionId', 'generation', 'expiresAt'}
            and result['admissionId'] == identifier and result['sessionId'] == admission['sessionId'])
    print(json.dumps(result))


def work_execution_context_shape(value, admission, nonce, service_status=False, database_prepare=False):
    require(type(service_status) is bool and type(database_prepare) is bool and not (service_status and database_prepare))
    require(type(value) is dict and set(value) == {'schema', 'nonce', 'admission', 'generation', 'incarnation',
            'observedAt', 'launchAuthority', 'liveServiceVerified', 'credentialDelivery', 'databaseAdmitted'} |
            ({'serviceStatus'} if service_status else {'databasePreparation'} if database_prepare else set()))
    require(type(value['schema']) is int and value['schema'] == 1 and value['nonce'] == nonce
            and type(nonce) is str and re.fullmatch('[a-f0-9]{64}', nonce))
    require(type(value['admission']) is dict and encoded(value['admission']) == encoded(admission))
    for key in ('generation', 'incarnation'):
        require(type(value[key]) is str and re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', value[key]))
    require(type(value['observedAt']) is int and value['observedAt'] > 0)
    for key in ('launchAuthority', 'liveServiceVerified', 'credentialDelivery', 'databaseAdmitted'):
        require(value[key] is False)
    if service_status:
        row = value['serviceStatus']
        require(type(row) is dict and set(row) == {'status', 'admissionId', 'generation', 'containerId',
            'serviceReady', 'reason', 'databaseAdmitted'})
        require(row['status'] == 'observed' and row['admissionId'] == admission['admissionId']
                and row['generation'] == value['generation'] and row['containerId'] == admission['service']['containerId']
                and type(row['serviceReady']) is bool and row['databaseAdmitted'] is False
                and type(row['reason']) is str and row['reason'] in {'accepting', 'not-running', 'unhealthy', 'not-accepting'}
                and row['serviceReady'] == (row['reason'] == 'accepting'))
    if database_prepare:
        work_database_preparation_admission(admission)
        row = value['databasePreparation']
        require(type(row) is dict and set(row) == {'status', 'admissionId', 'generation', 'containerId',
                'preparationSha256', 'database', 'databaseAdmitted', 'credentialDelivery', 'loginEnabled'})
        require(row['status'] == 'prepared-closed' and row['admissionId'] == admission['admissionId']
                and row['generation'] == value['generation'] and row['containerId'] == admission['service']['containerId']
                and type(row['preparationSha256']) is str and re.fullmatch('[a-f0-9]{64}', row['preparationSha256'])
                and row['database'] == admission['database']['name'] and row['databaseAdmitted'] is False
                and row['credentialDelivery'] is False and row['loginEnabled'] is False)
    return value


def work_execution_context_peer_shape(peer):
    require(type(peer) is dict and set(peer) == {'uid', 'pid', 'birth'} and type(peer['uid']) is int
            and peer['uid'] > 0 and type(peer['pid']) is int and 0 < peer['pid'] < 2**31
            and type(peer['birth']) is str and re.fullmatch('[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}:[0-9]{1,24}', peer['birth']))
    return peer


def work_execution_context(identifier, service_status=False, database_prepare=False, *, _validated_policy=None):
    require(type(service_status) is bool and type(database_prepare) is bool and not (service_status and database_prepare))
    if _validated_policy is None:
        admission = work_admission(identifier); policy, _ = load()
    else:
        # The original root submitter performed a full load before its first
        # reservation. Keep every grant/parent/checkout/deadline check here;
        # ordinary/default/own-UID calls still take the full validation path.
        policy = _validated_policy
        require(os.getuid() == os.geteuid() == 0 and type(policy) is dict
                and not UPGRADE.exists() and policy == work_execution_policy(),
                'root context policy changed or source transition pending')
        admission = work_admission(identifier, _validated_policy=policy)
    work_execution_operator(policy)
    if database_prepare: work_database_preparation_admission(admission)
    nonce = os.urandom(32).hex(); started = int(time.time()); operator = pwd.getpwuid(policy['operatorUid'])
    child = subprocess.run(['/usr/bin/python3', '-I', str(BROKER),
        'work-database-prepare-child' if database_prepare else 'work-service-status-child' if service_status else 'work-execution-context-child', identifier, nonce],
        cwd=operator.pw_dir, env={'PATH': PATH, 'HOME': operator.pw_dir, 'LANG': 'C.UTF-8'},
        stdin=subprocess.DEVNULL, capture_output=True, timeout=40 if service_status or database_prepare else 15, preexec_fn=lambda: drop_identity(operator.pw_uid))
    require(child.returncode == 0 and len(child.stdout) <= 65536, 'registered execution context unavailable')
    envelope = json.loads(child.stdout, object_pairs_hook=unique_object)
    require(type(envelope) is dict and set(envelope) == {'context', 'peer'})
    value = work_execution_context_shape(envelope['context'], admission, nonce, service_status=service_status, database_prepare=database_prepare)
    require(started <= value['observedAt'] <= time.time() + 1)
    peer = work_execution_context_peer_shape(envelope['peer'])
    require(peer['uid'] == policy['operatorUid'])
    with WorkProcessHandle(peer['pid']) as peer_handle:
        expected = peer['uid'], peer['birth']
        require(peer_handle.observe() == expected)
        current = (work_admission(identifier) if _validated_policy is None else
                   work_admission(identifier, _validated_policy=policy))
        require(current == admission, 'work authority changed during context observation')
        require(peer_handle.observe() == expected, 'registered peer changed during authority recheck')
    return envelope


# The update gate supplies a synthetic Responses endpoint inside a network
# namespace. It proves native AGENTS.md discovery without a model account,
# private checkout, vault, external model call or policy overlay.
CODEX_COMPATIBILITY = r'''
import http.server, json, os, subprocess, sys, threading
from pathlib import Path
assert os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 65534
status = dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert status['NoNewPrivs'].strip() == '1'
assert all(int(status[name].strip(),16) == 0 for name in ['CapInh','CapPrm','CapEff','CapAmb'])
sentinel = 'REVEALUI_NATIVE_COMPATIBILITY_7e924da4'
project = Path('/tmp/project'); project.mkdir()
(project / '.revealui').mkdir()
(project / '.revealui/manager.json').write_text('{"compatibilityFixture":true}')
(project / 'AGENTS.md').write_text('Project policy sentinel: ' + sentinel)
Path('/tmp/home/.codex').mkdir(parents=True)
seen = []
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        if length > 2000000: self.send_error(413); return
        body = json.loads(self.rfile.read(length)); seen.append(body)
        response = {'id':'resp_fixture','object':'response','status':'completed',
          'output':[{'id':'msg_fixture','type':'message','status':'completed',
                     'role':'assistant','content':[{'type':'output_text','text':'COMPATIBILITY_OK','annotations':[]}]}],
          'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}
        events = [
          {'type':'response.created','response':{**response,'status':'in_progress','output':[]}},
          {'type':'response.output_item.added','output_index':0,'item':{**response['output'][0],'content':[]}},
          {'type':'response.content_part.added','item_id':'msg_fixture','output_index':0,'content_index':0,
           'part':{'type':'output_text','text':'','annotations':[]}},
          {'type':'response.output_text.delta','item_id':'msg_fixture','output_index':0,'content_index':0,'delta':'COMPATIBILITY_OK'},
          {'type':'response.output_text.done','item_id':'msg_fixture','output_index':0,'content_index':0,'text':'COMPATIBILITY_OK'},
          {'type':'response.output_item.done','output_index':0,'item':response['output'][0]},
          {'type':'response.completed','response':response}]
        payload = ''.join('event: '+e['type']+'\ndata: '+json.dumps(e)+'\n\n' for e in events).encode()
        self.send_response(200); self.send_header('Content-Type','text/event-stream')
        self.send_header('Content-Length',str(len(payload))); self.end_headers(); self.wfile.write(payload)
server = http.server.HTTPServer(('127.0.0.1',0),Handler)
threading.Thread(target=server.serve_forever,daemon=True).start()
exe = sys.argv[1]
env = {'PATH':'/usr/bin:/bin','HOME':'/tmp/home','CODEX_HOME':'/tmp/home/.codex','LANG':'C.UTF-8'}
def run(args):
    r = subprocess.run([exe,*args],cwd=project,env=env,capture_output=True,text=True,timeout=45)
    if r.returncode: raise RuntimeError('compatibility command rejected')
    return r.stdout
version = run(['--version']).strip()
contracts = [(['--help'],['--sandbox','--ask-for-approval','--config']),
             (['exec','--help'],['--json','--sandbox','--skip-git-repo-check']),
             (['login','--help'],['--device-auth']),
             (['mcp','--help'],['list'])]
for args, flags in contracts:
    help_text = run(args)
    if not all(flag in help_text for flag in flags): raise RuntimeError('launcher CLI contract changed')
mcp = json.loads(run(['-c','mcp_servers.revealui.url="https://api.revealui.com/api/mcp"',
                     '-c','mcp_servers.revealui.bearer_token_env_var="REVEALUI_MCP_TOKEN"',
                     '-c','mcp_servers.revealui.startup_timeout_sec=45',
                     '-c','mcp_servers.revealui.tool_timeout_sec=120','mcp','list','--json']))
if len(mcp) != 1 or mcp[0]['name'] != 'revealui': raise RuntimeError('RevealUI MCP configuration missing')
transport = mcp[0]['transport']
if transport.get('url') != 'https://api.revealui.com/api/mcp' or transport.get('bearer_token_env_var') != 'REVEALUI_MCP_TOKEN':
    raise RuntimeError('RevealUI MCP credential contract changed')
args = ['--sandbox','read-only','--ask-for-approval','never',
        '-c','model_provider="revealfleet"',
        '-c','model_providers.revealfleet.name="Compatibility fixture"',
        '-c',f'model_providers.revealfleet.base_url="http://127.0.0.1:{server.server_port}/v1"',
        '-c','model_providers.revealfleet.wire_api="responses"',
        '-c','model_providers.revealfleet.requires_openai_auth=false',
        'exec','--skip-git-repo-check','--json','--model','compatibility-fixture',
        'Reply COMPATIBILITY_OK without using any tools.']
result = run(args)
server.shutdown()
if len(seen) != 1 or sentinel not in json.dumps(seen[0]): raise RuntimeError('native project instructions missing')
if 'COMPATIBILITY_OK' not in result: raise RuntimeError('synthetic model turn did not complete')
if (project/'AGENTS.md').read_text() != 'Project policy sentinel: '+sentinel: raise RuntimeError('native policy overwritten')
if (project/'.revealui/manager.json').read_text() != '{"compatibilityFixture":true}': raise RuntimeError('native manager overwritten')
print(json.dumps({'version':version,'cliContract':'PASS','mcpConfiguration':'PASS','nativeInstructions':'PASS',
                  'syntheticModelTurn':'PASS','externalNetwork':False,'credentialsUsed':False}))
'''


def compatibility_probe(profile):
    """Run a verified vendor without root, host homes, credentials or network."""
    require(platform.machine() == 'x86_64' and sys.platform == 'linux')
    immutable('/usr/bin/bwrap')
    artifact = immutable(profile['artifactRoot'])
    require(artifact_digest(artifact) == profile['artifactSha256'])
    executable = Path(profile['executable']).relative_to(artifact)
    command = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
               '--uid', '65534', '--gid', '65534', '--cap-drop', 'ALL',
               '--ro-bind', '/usr', '/usr']
    for directory in ['/lib', '/lib64', '/bin']:
        if Path(directory).exists():
            command += ['--ro-bind', directory, directory]
    command += ['--ro-bind', str(artifact), '/vendor', '--tmpfs', '/tmp',
                '--proc', '/proc', '--dev', '/dev', '--chdir', '/tmp',
                '/usr/bin/python3', '-I', '-c', CODEX_COMPATIBILITY, '/vendor/' + str(executable)]
    def no_new_privileges():
        require(ctypes.CDLL(None,use_errno=True).prctl(38,1,0,0,0) == 0)
    result = subprocess.run(command, env={'PATH': PATH, 'LANG': 'C.UTF-8'},
                            capture_output=True, text=True, timeout=210,preexec_fn=no_new_privileges)
    require(result.returncode == 0, 'vendor compatibility rejected; active runtime preserved')
    proof = json.loads(result.stdout)
    require(set(proof) == {'version', 'cliContract', 'mcpConfiguration', 'nativeInstructions', 'syntheticModelTurn',
                           'externalNetwork', 'credentialsUsed'})
    require(all(proof[k] == 'PASS' for k in ['cliContract', 'mcpConfiguration', 'nativeInstructions', 'syntheticModelTurn']))
    require(proof['externalNetwork'] is False and proof['credentialsUsed'] is False)
    version_tuple(proof['version'].removeprefix('codex-cli '))
    return proof


def version_tuple(version):
    require(type(version) is str and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version),
            'only stable numeric vendor releases are supported')
    return tuple(int(part) for part in version.split('.'))


def public_download(url, limit):
    """Anonymous upstream intake; fixed suppliers, TLS, bounded bytes/redirects."""
    allowed = {'api.github.com', 'github.com', 'release-assets.githubusercontent.com',
               'objects.githubusercontent.com'}
    class Redirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, fp, code, message, headers, target):
            parsed = urllib.parse.urlsplit(target)
            require(parsed.scheme == 'https' and parsed.hostname in allowed
                    and not parsed.username and not parsed.password)
            return super().redirect_request(request, fp, code, message, headers, target)
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == 'https' and parsed.hostname in {'api.github.com', 'github.com'}
            and not parsed.username and not parsed.password)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirect())
    accept = 'application/vnd.github+json' if parsed.hostname == 'api.github.com' else 'application/octet-stream'
    with opener.open(urllib.request.Request(url, headers={'User-Agent':'revealfleet-agent-runtime',
                                                         'Accept':accept}), timeout=45) as response:
        payload = response.read(limit + 1)
    require(len(payload) <= limit, 'vendor intake exceeds supported size')
    return payload


def codex_release():
    release = json.loads(public_download('https://api.github.com/repos/openai/codex/releases/latest', 2000000))
    require(release.get('draft') is False and release.get('prerelease') is False)
    tag = release['tag_name']
    require(type(tag) is str and tag.startswith('rust-v'))
    version = tag.removeprefix('rust-v'); version_tuple(version)
    name = 'codex-package-x86_64-unknown-linux-musl.tar.gz'
    matches = [asset for asset in release['assets'] if asset['name'] == name]
    require(len(matches) == 1)
    asset = matches[0]
    url = 'https://github.com/openai/codex/releases/download/' + tag + '/' + name
    require(asset['browser_download_url'] == url)
    sha = asset.get('digest', '')
    require(re.fullmatch(r'sha256:[0-9a-f]{64}', sha) is not None,
            'upstream release has no supported SHA256 binding')
    require(type(asset['size']) is int and 0 < asset['size'] <= 300000000)
    return {'supplier':'https://github.com/openai/codex', 'version':version,
            'url':url, 'sha256':sha[7:], 'size':asset['size']}


def unpack_vendor(payload, target):
    """No tar.extract: admit the whole distribution before writing any member."""
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as archive:
        entries = archive.getmembers()
        require(0 < len(entries) <= 20000)
        admitted = {}; total = 0
        for entry in entries:
            path = Path(entry.name)
            require(not path.is_absolute() and '..' not in path.parts and path.parts)
            name = str(path)
            require(name not in admitted and (entry.isfile() or entry.isdir() or entry.issym()))
            require(not entry.mode & 0o7022 and entry.size >= 0)
            total += entry.size
            require(total <= 1000000000)
            if entry.issym():
                link = Path(entry.linkname)
                require(not link.is_absolute())
                require((target / path.parent / link).resolve().is_relative_to(target))
            admitted[name] = entry
        for name in admitted:
            require(not any(str(parent) in admitted and not admitted[str(parent)].isdir()
                            for parent in Path(name).parents if str(parent) != '.'))
        for name, entry in admitted.items():
            destination = target / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            if entry.isdir():
                destination.mkdir(exist_ok=True); destination.chmod(entry.mode)
            elif entry.isfile():
                with archive.extractfile(entry) as stream:
                    destination.write_bytes(stream.read())
                destination.chmod(entry.mode)
        for name, entry in admitted.items():
            if entry.issym():
                (target / name).symlink_to(entry.linkname)
        require((target / 'bin/codex').is_file() and not (target / 'bin/codex').is_symlink())
        # Reject dangling/cyclic links and bind every resource, mode and alias.
        return artifact_files(target)


def record_update(value):
    data = encoded(value)
    if UPDATE_STATUS.exists():
        replace_published(UPDATE_STATUS, data, digest(UPDATE_STATUS))
    else:
        publish(UPDATE_STATUS, data)


def vendor_transition(before, profile, release, proof, expected_updates=None):
    """A vendor update exchanges only the activation policy, never project data."""
    require(os.getuid() == os.geteuid() == 0 and not UPGRADE.exists())
    after = json.loads(json.dumps(before))
    require(profile['uid'] == before['policy']['agents']['codex']['uid'])
    after['policy']['agents']['codex'] = profile
    after['executableSha256']['codex'] = digest(profile['executable'])
    validate_input(after['policy'])
    require(before['files'] == after['files'])
    lock = immutable(POLICY.parent / 'provision.lock')
    with lock.open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        require(not UPGRADE.exists())
        require(POLICY.read_bytes() == encoded(before), 'stale vendor upgrade; active runtime preserved')
        if expected_updates is not None:
            require(digest(immutable(UPDATES)) == expected_updates,
                    'automatic upgrade policy changed; active runtime preserved')
        ensure_dir(UPDATE_HISTORY)
        receipt = {'schema':1, 'before':before, 'after':after, 'release':release,
                   'compatibility':proof, 'projectWrites':False, 'credentialChanges':'none'}
        receipt_sha = hashlib.sha256(encoded(receipt)).hexdigest()
        publish(UPDATE_HISTORY / (receipt_sha + '.json'), encoded(receipt))
        replace_published(POLICY, encoded(after), digest(POLICY))
    record_update({'status':'rolled-back' if 'rollbackOf' in release else 'upgraded', 'role':'codex', 'release':release,
                   'compatibility':proof, 'receiptSha256':receipt_sha,
                   'projectWrites':False, 'credentialChanges':'none'})
    return receipt_sha


def updates_config(value):
    require(type(value) is dict and set(value) == {'schema', 'roles'})
    require(type(value['schema']) is int and value['schema'] == 1)
    require(type(value['roles']) is dict and set(value['roles']) == {'codex'})
    role = value['roles']['codex']
    require(type(role) is dict and set(role) == {'enabled', 'channel', 'major'})
    require(type(role['enabled']) is bool and role['channel'] == 'stable'
            and type(role['major']) is int and role['major'] >= 0)
    return value


def updates_policy(path, expected):
    require(os.getuid() == os.geteuid() == 0)
    load()  # Active reviewed broker/source, accounts and vendor custody required.
    require(Path(__file__).resolve() == BROKER, 'install the reviewed runtime source before enabling updates')
    payload = candidate_read(path.parent, path.name)
    require(hashlib.sha256(payload).hexdigest() == expected)
    config = updates_config(json.loads(payload))
    require(platform.machine() == 'x86_64' and sys.platform == 'linux')
    immutable('/usr/bin/bwrap'); immutable('/usr/bin/systemctl')
    # Existing same-maintained units may be upgraded through this explicit mode;
    # custom units are collisions, never overwritten/adopted.
    service = ('[Unit]\nDescription=revealfleet verified agent upgrades\nAfter=network-online.target\n'
               'Wants=network-online.target\n[Service]\nType=oneshot\n'
               'ExecStart=/usr/bin/python3 -I /usr/local/lib/revkit/agent-runtime.py updates-run\n'
               'UMask=0022\nTimeoutStartSec=900\n').encode()
    timer = ('[Unit]\nDescription=revealfleet agent compatibility checks\n[Timer]\n'
             'OnBootSec=15min\nOnUnitActiveSec=6h\nRandomizedDelaySec=10min\n'
             '[Install]\nWantedBy=timers.target\n').encode()
    for destination, data in [(UPDATE_SERVICE,service),(UPDATE_TIMER,timer)]:
        publish(destination,data)
    with immutable(POLICY.parent/'provision.lock').open('rb') as stream:
        fcntl.flock(stream,fcntl.LOCK_EX)
        if UPDATES.exists():
            replace_published(UPDATES, encoded(config), digest(UPDATES))
        else:
            publish(UPDATES, encoded(config))
    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True,env={'PATH':PATH})
    action = 'enable' if config['roles']['codex']['enabled'] else 'disable'
    subprocess.run(['/usr/bin/systemctl',action,'--now',UPDATE_TIMER.name],check=True,env={'PATH':PATH})
    print(json.dumps({'status':'configured','roles':config['roles'],'intervalHours':6}))


def updates_run():
    require(os.getuid() == os.geteuid() == 0)
    require(Path(__file__).resolve() == BROKER, 'updates require the accepted installed broker')
    policy, _ = load()
    config_bytes = immutable(UPDATES).read_bytes()
    config = updates_config(json.loads(config_bytes))
    if not config['roles']['codex']['enabled']:
        print(json.dumps({'status':'disabled'})); return
    # Serialize downloads/gates as well as activation. Source CAS still uses
    # its original lock; activation rechecks the entire prior state under it.
    ensure_dir(UPDATE_HISTORY)
    lock = UPDATE_HISTORY / 'run.lock'
    publish(lock,b'',0o600)
    with lock.open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        before = json.loads(immutable(POLICY).read_text())
        require(before['policy'] == policy, 'runtime changed before update check')
        try:
            current = compatibility_probe(policy['agents']['codex'])
            active_version = current['version'].removeprefix('codex-cli ')
            release = codex_release()
            require(version_tuple(release['version'])[0] == config['roles']['codex']['major'],
                    'new vendor major requires reviewed compatibility policy')
            if version_tuple(release['version']) <= version_tuple(active_version):
                record_update({'status':'current','role':'codex','version':active_version,
                               'compatibility':current,'projectWrites':False})
                print(json.dumps({'status':'current','version':active_version})); return
            failure_key = hashlib.sha256(encoded({'release':release,'source':policy['sourceSha256']})).hexdigest()
            failure = UPDATE_HISTORY / ('rejected-' + failure_key + '.json')
            require(not failure.exists(), 'candidate previously rejected; active runtime preserved')
            payload = public_download(release['url'],300000000)
            require(len(payload) == release['size'] and hashlib.sha256(payload).hexdigest() == release['sha256'])
            rejection_cacheable = True
            # Stage in immutable root custody. Never execute/extract as an agent
            # in its actual home; all vendor execution is in the disposable gate.
            ensure_dir(INSTALL / 'vendor-artifacts')
            with tempfile.TemporaryDirectory(prefix='.intake-',dir=INSTALL/'vendor-artifacts') as directory:
                stage = Path(directory); stage.chmod(0o755)
                files = unpack_vendor(payload,stage)
                artifact = INSTALL / 'vendor-artifacts' / source_digest(files)
                if artifact.exists():
                    require(artifact_files(artifact) == files)
                else:
                    os.rename(stage,artifact); sync_directory(artifact.parent)
                profile = {'uid':policy['agents']['codex']['uid'],'executable':str(artifact/'bin/codex'),
                           'artifactRoot':str(artifact),'artifactSha256':source_digest(files)}
            proof = compatibility_probe(profile)
            require(proof['version'] == 'codex-cli ' + release['version'])
            receipt = vendor_transition(before,profile,release,proof,hashlib.sha256(config_bytes).hexdigest())
            print(json.dumps({'status':'upgraded','version':release['version'],'receiptSha256':receipt}))
        except (Denied, OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError, subprocess.SubprocessError) as error:
            # Fixed failure text only; subprocess bodies, credentials and private
            # project contents must never enter unattended status/log output.
            status = {'status':'held','role':'codex','reason':str(error) if isinstance(error,Denied)
                      else 'upstream intake or compatibility gate failed', 'projectWrites':False,
                      'durableOwner':'revkit/shell/lib/agent-runtime.py',
                      'durableTarget':'Restore verified supplier intake and native RevealUI/CLI/MCP compatibility in the shared runtime',
                      'validationRequired':['native runtime regressions','isolated Codex compatibility gate'],
                      'trackedFollowUp':str(failure) if locals().get('rejection_cacheable') else str(UPDATE_STATUS)}
            if 'release' in locals(): status['release'] = release
            if locals().get('rejection_cacheable') and not failure.exists(): publish(failure,encoded(status))
            record_update(status)
            print(json.dumps(status))
            raise Denied('automatic upgrade held; last accepted runtime preserved')


def vendor_rollback(receipt_sha):
    require(os.getuid() == os.geteuid() == 0 and Path(__file__).resolve() == BROKER)
    load()
    require(re.fullmatch(r'[0-9a-f]{64}',receipt_sha) is not None)
    path = immutable(UPDATE_HISTORY / (receipt_sha + '.json'))
    require(digest(path) == receipt_sha)
    receipt = json.loads(path.read_text())
    require(json.loads(POLICY.read_text()) == receipt['after'], 'rollback is stale; active runtime preserved')
    config = updates_config(json.loads(immutable(UPDATES).read_text()))
    require(config['roles']['codex']['enabled'] is False,
            'disable automatic updates through the maintained policy before rollback')
    proof = compatibility_probe(receipt['before']['policy']['agents']['codex'])
    vendor_transition(receipt['after'],receipt['before']['policy']['agents']['codex'],
                      {'rollbackOf':receipt_sha,'version':proof['version'].removeprefix('codex-cli ')},proof)
    print(json.dumps({'status':'rolled-back','credentialChanges':'none','projectWrites':False}))


def main():
    command, *args = sys.argv[1:]
    if command in {'native-backend-check', 'native-backend-worker'} and len(args) == 2:
        capability = NativeReviewCapability._from_bootstrap(args[0], args[1])
        operation = native_backend_check_submit if command == 'native-backend-check' else native_backend_check_worker
        sys.stdout.buffer.write(encoded(operation(capability)))
    elif command == 'artifact-plan' and len(args) == 3 and args[0] == '--daemon-custody':
        path = Path(args[1]); raw = candidate_read(path.parent, path.name, 65536)
        require(hashlib.sha256(raw).hexdigest() == args[2])
        policy, _ = load()
        request = work_artifact_daemon_plan(json.loads(raw, object_pairs_hook=unique_object), policy)
        sys.stdout.buffer.write(encoded(request))
    elif command == 'work-artifact-provision' and len(args) == 2:
        work_artifact_provision(Path(args[0]), args[1])
    elif command == 'artifact-plan' and len(args) == 2 and args[0] == '--custody-elf-closure':
        print(json.dumps(work_artifact_elf_closure(args[1])))
    elif command == 'artifact-plan' and len(args) == 2 and args[0] == '--operator-release':
        sys.stdout.buffer.write(encoded(work_artifact_release_plan(args[1])))
    elif command == 'work-artifact-child' and len(args) in {1, 2}:
        data = sys.stdin.buffer.read(max(WORK_ARTIFACT_REQUEST_BYTES, DAEMON_ARTIFACT_REQUEST_BYTES) + 1)
        require(len(data) <= max(WORK_ARTIFACT_REQUEST_BYTES, DAEMON_ARTIFACT_REQUEST_BYTES)
                and hashlib.sha256(data).hexdigest() == args[0])
        request = json.loads(data, object_pairs_hook=unique_object); policy, _ = load()
        require(len(data) <= work_artifact_limits(request)[1])
        if len(args) == 2:
            require(request.get('schema') == 2 and int(args[1]) > 2)
            work_artifact_capture(request, policy, int(args[1]))
        else: print(json.dumps(work_artifact_capture(request, policy)))
    elif command == 'checkout-review-provision' and len(args) == 2:
        checkout_review_provision(Path(args[0]), args[1])
    elif command == 'review-execution-child' and len(args) >= 2:
        engine, operation, *values = args
        policy, _ = review_runtime(engine)
        if operation == 'owner-export' and len(values) in {1, 2}:
            kernel('operator', policy)
            data = sys.stdin.buffer.read(OWNER_REVIEW_REQUEST_LIMIT + 1)
            require(len(data) <= OWNER_REVIEW_REQUEST_LIMIT)
            review_owner_export(None, values[0], engine, data, values[1] if len(values) == 2 else None)
        elif operation == 'owner-validation' and len(values) == 3:
            review_owner_validation(Path(values[1]), values[2], values[0], engine)
        elif operation == 'review-source-child' and len(values) in {3, 4}:
            require(len(values) == 3 or values[3] == 'input-grant')
            require(int(values[2]) in {OWNER_EXPORT_LIMIT, OWNER_EXPORT_BUNDLE_LIMIT})
            review_source_child(values[0], values[1], int(values[2]), engine, input_grant=len(values) == 4)
        elif operation == 'checkout-inputs-child' and len(values) in {3, 4, 5}:
            require(len(values) < 5 or values[4] == 'input-grant')
            checkout_inputs_child(*values[:3], engine=engine, snapshot_sha=values[3] if len(values) >= 4 else None,
                                  input_grant=len(values) == 5)
        elif operation == 'checkout-owner-child' and len(values) == 7:
            role, repository, checkout_id, commit, source_ref, resume, snapshot = values
            require(resume in {'fresh', 'resume', 'preserve', 'validate', 'identity', 'hooks-plan', 'hooks-stage', 'hooks-apply', 'hooks-verify', 'hooks-inspect'})
            checkout_child(role, commit, resume, repository=repository, checkout_id=checkout_id,
                           source_ref=source_ref, engine=engine, snapshot_sha=snapshot)
        else:
            raise Denied('review-only child operation refused')
    elif command == 'review-owner-export' and len(args) in {2, 3}:
        review_owner_export(Path(args[0]), args[1], engine=args[2] if len(args) == 3 else None)
    elif command == 'review-owner-validation' and len(args) in {3, 4}:
        review_owner_validation(Path(args[1]), args[2], args[0], engine=args[3] if len(args) == 4 else None)
    elif command == 'work-execution-provision' and len(args) == 2 and args[1] == '--submit':
        work_execution_submit(args[0])
    elif command in {'work-execution-worker', 'work-execution-finalize'} and len(args) == 2:
        work_execution_native_dispatch(args[0], args[1], 'worker' if command == 'work-execution-worker' else 'finalize')
    elif command == 'work-execution-provision' and len(args) == 2:
        work_execution_provision(Path(args[0]), args[1])
    elif command == 'work-execution-status' and len(args) == 1:
        work_execution_status(args[0])
    elif command == 'work-execution-status' and len(args) == 5 and args[1] == '--registered-authority':
        sys.stdout.buffer.write(encoded(registered_work_root_authority(args[0], args[2], args[3], args[4])))
    elif command == 'instruction-policy-provision' and len(args) == 2:
        print(json.dumps(instruction_policy_provision(Path(args[0]), args[1])))
    elif command == 'instruction-context-consume' and len(args) == 1:
        sys.stdout.write(instruction_context_consume(args[0]))
    elif command == 'work-execution-context' and len(args) == 1:
        print(json.dumps(work_execution_context(args[0])))
    elif command == 'work-database-prepare' and len(args) == 1:
        print(json.dumps(work_execution_context(args[0], database_prepare=True)))
    elif command == 'work-database-prepare-child' and len(args) == 2:
        work_register_child(args[0], args[1], database_prepare=True)
    elif command == 'work-service-status' and len(args) == 1:
        print(json.dumps(work_execution_context(args[0], service_status=True)))
    elif command == 'work-service-status-child' and len(args) == 2:
        work_register_child(args[0], args[1], service_status=True)
    elif command == 'work-execution-context-child' and len(args) == 2:
        work_register_child(args[0], args[1])
    elif command == 'work-execution-cancel' and len(args) == 1:
        work_execution_cancel(args[0])
    elif command == 'work-admission-provision' and len(args) == 2:
        work_admission_provision(Path(args[0]), args[1])
    elif command == 'work-admission-verify' and len(args) == 1:
        print(json.dumps(work_admission(args[0])))
    elif command == 'work-admission-status' and len(args) == 1:
        print(json.dumps(work_acknowledgment(args[0])))
    elif command == 'work-admission-revoke' and len(args) == 1:
        work_admission_revoke(args[0])
    elif command == 'work-register' and len(args) == 1:
        work_register(args[0])
    elif command == 'work-register-child' and len(args) == 1:
        work_register_child(args[0])
    elif command == 'updates-policy' and len(args) == 2:
        updates_policy(Path(args[0]),args[1])
    elif command == 'updates-run' and not args:
        updates_run()
    elif command == 'vendor-rollback' and len(args) == 1:
        vendor_rollback(args[0])
    elif command == 'updates-status' and not args:
        if UPDATE_STATUS.exists():
            print(immutable(UPDATE_STATUS).read_text(),end='')
        else:
            print(json.dumps({'status':'not checked'}))
    elif command == 'plan' and not args:
        # An installed broker is a regular fixed entry, not the versioned
        # shell/lib source path. Validate its active policy/custody first.
        root = load()[1] if Path(__file__).resolve() == BROKER else Path(__file__).resolve().parents[2]
        print(json.dumps({'schema': 2, 'sourceSha256': source_digest(source_files(root)),
                          'roles': list(ROLES), 'policy': str(POLICY), 'activation': 'held; reviewed root custody required'}))
    elif command == 'artifact-plan' and len(args) == 3 and args[0] == '--elf-closure':
        print(json.dumps(artifact_elf_closure(args[1],args[2])))
    elif command == 'artifact-plan' and len(args) == 3 and args[0] == '--elf':
        print(json.dumps(artifact_elf_plan(args[1],args[2])))
    elif command == 'artifact-plan' and len(args) == 2 and args[0] == '--files':
        artifact=Path(args[1]).resolve(strict=True)
        files=artifact_files(artifact,custody=False,bounded=True)
        print(json.dumps({'schema':1,'status':'candidate-inventory-only','files':files,
                          'artifactSha256':source_digest(files),'custodyAccepted':False}))
    elif command == 'artifact-plan' and len(args) == 1:
        artifact = Path(args[0]).resolve(strict=True)
        print(json.dumps({'schema': 2, 'artifactRoot': str(artifact),
                          'artifactSha256': source_digest(artifact_files(artifact, custody=False)),
                          'acceptance': 'unaccepted candidate; provenance and immutable root custody required'}))
    elif command == 'prepare-plan' and args == ['source-only']:
        print(json.dumps(source_preparation_plan(), sort_keys=True, indent=2))
    elif command == 'prepare-plan' and len(args) == 3 and args[0] == 'source-tools':
        data = candidate_read(Path(args[1]).parent, Path(args[1]).name, limit=65536)
        require(re.fullmatch(r'[a-f0-9]{64}', args[2]) and hashlib.sha256(data).hexdigest() == args[2])
        print(json.dumps(source_preparation_plan(tools=json.loads(data)), sort_keys=True, indent=2))
    elif command == 'prepare-plan' and len(args) == 2 and args[0] == 'source-rollback':
        print(json.dumps(source_preparation_plan(args[1]), sort_keys=True, indent=2))
    elif command == 'prepare-plan' and len(args) == 6 and args[0] == 'registered-daemon-code':
        lifecycle_code_plan(*args[1:],slot='daemon')
    elif command == 'prepare-plan' and len(args) == 6 and args[0] == 'registered-lifecycle-code':
        lifecycle_code_plan(*args[1:])
    elif command == 'prepare-plan' and len(args) == 6:
        print(json.dumps(preparation_plan(int(args[0]), args[1:]), sort_keys=True, indent=2))
    elif command == 'lifecycle-code-child' and len(args) == 2:
        lifecycle_code_child(int(args[0]),int(args[1]))
    elif command == 'prepare' and len(args) == 2:
        prepare(Path(args[0]), args[1])
    elif command == 'commands' and not args:
        operator_commands()
    elif command == 'provision' and len(args) in (1, 2):
        require(len(args) == 1 or args[1] == '--dry-run')
        provision(Path(__file__).resolve().parents[2], Path(args[0]), len(args) == 2)
    elif command == 'checkout-provision' and len(args) in (1, 2, 3):
        require(len(args) == 1 or len(args) == 2 and args[1] == '--dry-run' or len(args) == 3 and args[1] == '--request-sha256')
        checkout_provision(Path(args[0]), len(args) == 2, args[2] if len(args) == 3 else None)
    elif command == 'checkout-child' and len(args) in (3, 4):
        checkout_child(*args)
    elif command == 'checkout-child-review' and len(args) in {6, 7}:
        role, repository, checkout_id, commit, source_ref, resume = args[:6]
        require(len(args) == 6 or resume == 'work')
        checkout_child(role, commit, resume, repository=repository, checkout_id=checkout_id, source_ref=source_ref,
                       work_pid=int(args[6]) if len(args) == 7 else None)
    elif command == 'review-source-child' and len(args) == 3:
        require(int(args[2]) in {16 * 1024 * 1024, 256 * 1024 * 1024})
        review_source_child(args[0], args[1], int(args[2]))
    elif command == 'checkout-inputs-child' and len(args) in {3, 4}:
        checkout_inputs_child(*args[:3], snapshot_sha=args[3] if len(args) == 4 else None)
    elif command == 'checkout-owner-child' and len(args) == 7:
        role, repository, checkout_id, commit, source_ref, resume, snapshot = args
        require(resume in {'fresh', 'resume', 'preserve', 'validate', 'identity', 'hooks-plan', 'hooks-stage', 'hooks-apply', 'hooks-verify', 'hooks-inspect'})
        checkout_child(role, commit, resume, repository=repository, checkout_id=checkout_id,
                       source_ref=source_ref, snapshot_sha=snapshot)
    elif command == 'enter' and len(args) >= 2:
        enter(args[0], args[1], args[2:])
    elif command in {'guard', 'verify'} and len(args) >= 2:
        guard(args[0], args[1], args[2:], command == 'verify')
    else:
        raise Denied('revealfleet_agent_runtime_denied')


if __name__ == '__main__':
    try:
        main()
    except Denied as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(runtime_failure(error), file=sys.stderr)
        sys.exit(1)
