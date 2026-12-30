#!/usr/bin/python3 -I
"""Start one foreground service in a private mount namespace, then drop privileges."""
import ctypes
import errno
import os
from pathlib import Path
import platform
import pwd
import resource
import shlex
import stat
import struct
import sys

STATE = Path('/var/lib/edge-node')
BIRD = Path('/run/edge-bird')
CAPS = {
    'api': (), 'node': (), 'router': ('net_admin',),
    'bird': ('net_admin', 'net_bind_service', 'net_raw'),
    'proxy': ('net_bind_service',), 'cdn': ('net_bind_service',),
}
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_REMOUNT = 1, 2, 4, 8, 32
MS_BIND, MS_REC, MS_PRIVATE = 4096, 16384, 1 << 18
SAFE = MS_NOSUID | MS_NODEV | MS_NOEXEC
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2
BPF_LD_W_ABS, BPF_JMP_JEQ_K, BPF_RET_K = 0x20, 0x15, 0x06
SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO = 0x7fff0000, 0x00050000
SECCOMP_ARCH = {
    'x86_64': (0xc000003e, (101, 310, 311)),
    'aarch64': (0xc00000b7, (117, 270, 271)),
}


class SockFprog(ctypes.Structure):
    _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.c_void_p)]


def seccomp_filter(machine):
    spec = SECCOMP_ARCH.get(machine)
    if spec is None:
        return None
    audit_arch, blocked = spec
    n = len(blocked)
    # Index layout: [0]=ld arch, [1]=jeq arch, [2]=ld nr, [3..3+n-1]=jeq nr, [3+n]=allow, [4+n]=deny
    deny = 4 + n
    insns = [
        (BPF_LD_W_ABS, 0, 0, 4),
        (BPF_JMP_JEQ_K, 0, deny - 2, audit_arch),
        (BPF_LD_W_ABS, 0, 0, 0),
    ]
    for i, nr in enumerate(blocked):
        insns.append((BPF_JMP_JEQ_K, deny - (3 + i + 1), 0, nr))
    insns.append((BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW))
    insns.append((BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | errno.EPERM))
    return insns


def install_seccomp():
    insns = seccomp_filter(platform.machine())
    if not insns:
        return
    buf = ctypes.create_string_buffer(b''.join(struct.pack('HBBI', *op) for op in insns))
    prog = SockFprog(len(insns), ctypes.addressof(buf))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        if err in (errno.ENOSYS, errno.EINVAL):
            return
        raise OSError(err, os.strerror(err), 'prctl(PR_SET_NO_NEW_PRIVS)')
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) != 0:
        err = ctypes.get_errno()
        if err in (errno.ENOSYS, errno.EINVAL):
            return
        raise OSError(err, os.strerror(err), 'prctl(PR_SET_SECCOMP)')


def mount(source, target, kind, flags, data=''):
    # Do not canonicalize /proc/self/fd sources through a mutable state tree.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(os.fsencode(source), os.fsencode(target), kind.encode(),
                  ctypes.c_ulong(flags), data.encode()) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), target)


def options(path, key, optional=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        if optional:
            return []
        raise
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size > 65536:
        raise ValueError(f'Expected a protected root-owned file at {path}')
    lines = [s.strip() for s in path.read_text().splitlines() if s.strip() and not s.lstrip().startswith('#')]
    if len(lines) != 1 or lines[0].partition('=')[0].strip() != key or '=' not in lines[0]:
        raise ValueError(f'Expected one {key} assignment')
    value = lines[0].partition('=')[2].strip()
    if value[:1] in ('"', "'") and value[-1:] == value[:1] and len(value) >= 2:
        value = value[1:-1]
    return shlex.split(value)


def arguments(role, directory):
    binary = directory / ('edge-' + role)
    if role == 'api':
        return [binary, 'serve', '--config', '/etc/edge-api/server.json']
    config = STATE / 'bird/edge.conf'
    socket = BIRD / 'bird.ctl'
    if role == 'bird':
        return ['/usr/sbin/bird', '-f', '-c', config, '-s', socket, '-P', BIRD / 'bird.pid']
    env = Path('/etc/edge-node') / (role + '.env')
    if role == 'node':
        return [binary, 'run', '--state', STATE, *options(env, 'EDGE_MODULES', optional=True)]
    result = [binary, '--state', STATE / role]
    if role == 'router':
        result.extend(['--bird-config', config, '--bird-socket', socket])
    return result + options(env, f'EDGE_{role.upper()}_ARGS', optional=role == 'router')


def private_dir(path, user):
    # Only create directories as the service account. Never follow symlinks or
    # recursively change ownership inside an existing node-controlled tree.
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        os.setegid(user.pw_gid)
        os.seteuid(user.pw_uid)
        path.mkdir(mode=0o700, exist_ok=True)
        fd = os.open(path, flags)
    finally:
        os.seteuid(0)
        os.setegid(0)
    info = os.fstat(fd)
    if info.st_uid != user.pw_uid or info.st_mode & 0o077:
        raise ValueError(f'Unsafe service directory at {path}')
    return fd


def isolate(role, user):
    os.unshare(os.CLONE_NEWNS | (0 if role in ('api', 'node') else os.CLONE_NEWIPC))
    mount('', '/', '', MS_REC | MS_PRIVATE)
    mount('tmpfs', '/tmp', 'tmpfs', SAFE, 'mode=1777,size=64m')
    if role in ('api', 'node'):
        return
    for extra in (Path('/var/tmp'), Path('/dev/shm')):
        if extra.is_dir() and not extra.is_symlink():
            mount('tmpfs', extra, 'tmpfs', SAFE, 'mode=1777,size=16m')
    security_dir = Path('/var/lib/edge-security')
    if security_dir.is_dir() and not security_dir.is_symlink():
        mount('tmpfs', security_dir, 'tmpfs', SAFE | MS_RDONLY, 'mode=000,size=1m')
    if STATE.is_symlink():
        raise ValueError('Unexpected state symlink')
    if role in ('bird', 'router'):
        if BIRD.is_symlink():
            raise ValueError('Unexpected bird runtime symlink')
        if not BIRD.exists():
            BIRD.mkdir(mode=0o700)
            os.chown(BIRD, user.pw_uid, user.pw_gid, follow_symlinks=False)
        bird_fd = private_dir(BIRD, user)
        mount('tmpfs', '/run', 'tmpfs', SAFE, 'mode=0755,size=1m')
        BIRD.mkdir(mode=0o700)
        mount(f'/proc/self/fd/{bird_fd}', BIRD, '', MS_BIND)
        os.close(bird_fd)
        mount('', BIRD, '', SAFE | MS_REMOUNT | MS_BIND)
        mount('', '/run', '', MS_REMOUNT | SAFE | MS_RDONLY)
    else:
        mount('tmpfs', '/run', 'tmpfs', SAFE | MS_RDONLY, 'mode=000,size=1m')
    mount('tmpfs', '/etc/edge-node', 'tmpfs', SAFE | MS_RDONLY, 'mode=000')
    names = ('router', 'bird') if role == 'router' else (role,)
    sources = {name: private_dir(STATE / name, user) for name in names}
    mount('tmpfs', STATE, 'tmpfs', SAFE, 'mode=0755')
    for name, fd in sources.items():
        target = STATE / name
        target.mkdir()
        mount(f'/proc/self/fd/{fd}', target, '', MS_BIND)
        os.close(fd)
        flags = SAFE | MS_REMOUNT | MS_BIND
        if role == 'bird':
            flags |= MS_RDONLY
        mount('', target, '', flags)
    mount('', STATE, '', MS_REMOUNT | SAFE | MS_RDONLY)


def close_inherited_fds():
    # Reducing RLIMIT_NOFILE does not close descriptors above the new limit.
    highest = max(map(int, os.listdir('/proc/self/fd')), default=2)
    os.closerange(3, highest + 1)


def main(unit):
    role = unit.removeprefix('edge-')
    if unit != 'edge-' + role or role not in CAPS or os.getuid() != 0:
        raise ValueError('Expected a supported OpenRC service running as root')
    user = pwd.getpwnam('edge-api' if role == 'api' else 'edge-node')
    if not user.pw_uid or not user.pw_gid:
        raise ValueError('Expected an unprivileged service account')
    directory = Path(__file__).resolve().parent
    os.chdir(directory)
    os.umask(0o077)
    os.setgroups([])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    limit = min(65536, resource.getrlimit(resource.RLIMIT_NOFILE)[1])
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
    argv = arguments(role, directory)
    isolate(role, user)
    if role not in ('api', 'node'):
        install_seccomp()
    caps = '-all' + ''.join(',+' + cap for cap in CAPS[role])
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/', 'LANG': 'C.UTF-8'}
    close_inherited_fds()
    os.execve('/bin/setpriv', ['setpriv', '--no-new-privs', '--clear-groups',
                               f'--reuid={user.pw_uid}', f'--regid={user.pw_gid}',
                               '--bounding-set=' + caps, '--inh-caps=' + caps,
                               '--ambient-caps=' + caps, '--', *argv], env)


if __name__ == '__main__':
    main(*sys.argv[1:])
