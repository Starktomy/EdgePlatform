"""Check OpenRC argument handling without starting privileged services."""
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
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
