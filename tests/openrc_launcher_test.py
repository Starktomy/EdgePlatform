"""Check OpenRC argument handling without starting privileged services."""
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

spec = spec_from_file_location('openrc', Path(__file__).resolve().parents[1] / 'deploy/openrc-launch.py')
launcher = module_from_spec(spec)
spec.loader.exec_module(launcher)


class OpenRCTest(unittest.TestCase):
    def test_service_scope(self):
        self.assertEqual(launcher.CAPS['node'], ())
        self.assertEqual(launcher.CAPS['api'], ())
        self.assertEqual(launcher.CAPS['router'], ('net_admin',))
        for role in ('proxy', 'cdn'):
            self.assertEqual(launcher.CAPS[role], ('net_bind_service',))
        with self.assertRaises(ValueError):
            launcher.main('edge-../other')

    def test_seccomp_filter(self):
        self.assertIsNone(launcher.seccomp_filter('riscv64'))
        for machine, (arch, blocked) in launcher.SECCOMP_ARCH.items():
            insns = launcher.seccomp_filter(machine)
            self.assertIsNotNone(insns)
            self.assertGreater(len(insns), len(blocked) + 3)
            deny_idx = len(insns) - 1
            allow_idx = len(insns) - 2
            self.assertEqual(insns[0], (launcher.BPF_LD_W_ABS, 0, 0, 4))
            self.assertEqual(insns[1], (launcher.BPF_JMP_JEQ_K, 0, deny_idx - 2, arch))
            self.assertEqual(insns[2], (launcher.BPF_LD_W_ABS, 0, 0, 0))
            for i, nr in enumerate(blocked):
                code, jt, jf, k = insns[3 + i]
                self.assertEqual(code, launcher.BPF_JMP_JEQ_K)
                self.assertEqual(k, nr)
                self.assertEqual(3 + i + 1 + jt, deny_idx)
                self.assertEqual(jf, 0)
            self.assertEqual(allow_idx, 3 + len(blocked))
            self.assertEqual(insns[allow_idx], (launcher.BPF_RET_K, 0, 0, launcher.SECCOMP_RET_ALLOW))
            self.assertEqual(insns[deny_idx][0], launcher.BPF_RET_K)
            self.assertEqual(insns[deny_idx][3] & 0xffff0000, launcher.SECCOMP_RET_ERRNO)

    def test_inherited_descriptor_above_new_limit(self):
        subprocess.run([sys.executable, '-I', '-c', """
import os, resource, runpy, sys
close_fds = runpy.run_path(sys.argv[1])['close_inherited_fds']
os.dup2(1, 100, inheritable=True)
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
close_fds()
os.fstat(1)
assert not os.path.exists('/proc/self/fd/100')
""", launcher.__file__], check=True)

    def test_missing_settings(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / 'node.env'
            self.assertEqual(launcher.options(path, 'EDGE_MODULES', optional=True), [])
            with self.assertRaises(FileNotFoundError):
                launcher.options(path, 'EDGE_MODULES')

    @unittest.skipUnless(os.getuid() == 0, 'requires root-owned input fixtures')
    def test_protected_options_as_data(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / 'proxy.env'
            parse = lambda: launcher.options(path, 'EDGE_PROXY_ARGS')
            path.write_text('# test\nEDGE_PROXY_ARGS="--allow-target 127.0.0.1:80"\n')
            path.chmod(0o600)
            self.assertEqual(parse(), ['--allow-target', '127.0.0.1:80'])
            path.write_text('EDGE_PROXY_ARGS=$(exit 1) `id` ; $PATH')
            self.assertEqual(parse(), ['$(exit', '1)', '`id`', ';', '$PATH'])
            for text in ('', 'X=1', 'EDGE_PROXY_ARGS=a\nEDGE_PROXY_ARGS=b',
                         'EDGE_PROXY_ARGS="bad', 'EDGE_PROXY_ARGS=z\nPATH=/tmp'):
                path.write_text(text)
                with self.assertRaises(ValueError):
                    parse()
            path.write_text('EDGE_PROXY_ARGS=value')
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                parse()
            path.chmod(0o600)
            link = path.with_suffix('.link')
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                launcher.options(link, 'EDGE_PROXY_ARGS')


if __name__ == '__main__':
    unittest.main()
