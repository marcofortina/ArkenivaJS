# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

"""Exercise report forwarding across the actual disposable namespace boundary."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(
    os.environ.get('ARKENIVA_XML_DISPOSABLE') == '1',
    'XML namespace tests require an explicitly owned VM or disposable CI runner',
)
class NamespaceReportTests(unittest.TestCase):
    def run_child(self, directory):
        environment = dict(os.environ)
        environment.pop('ARKENIVA_TEST_REPORT_DIRECTORY', None)
        if directory is not None:
            environment['ARKENIVA_TEST_REPORT_DIRECTORY'] = str(directory)
        for name in ('NODE_OPTIONS', 'NODE_EXTRA_CA_CERTS', 'XML_UNTRUSTED_CONTEXT'):
            environment[name] = 'untrusted-test-context'
        command = '''
import json, os, socket
from pathlib import Path
report = os.environ.get('ARKENIVA_TEST_REPORT_DIRECTORY')
result = {
    'reportDirectory': report,
    'uid': os.getuid(), 'gid': os.getgid(), 'groups': os.getgroups(),
    'namespace': os.stat('/proc/self/ns/net').st_ino,
    'interfaces': sorted(name for _, name in socket.if_nameindex()),
    'unsafeEnvironmentPresent': any(name in os.environ for name in (
        'NODE_OPTIONS', 'NODE_EXTRA_CA_CERTS', 'XML_UNTRUSTED_CONTEXT')),
    'namespaceActive': os.environ.get('ARKENIVA_XML_NS_ACTIVE'),
}
if report is not None:
    destination = Path(report)
    destination.mkdir(mode=0o700)
    descriptor = os.open(destination / 'namespace.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'w') as stream:
        json.dump(result, stream)
print(json.dumps(result))
'''
        result = subprocess.run(
            [sys.executable, '-B', str(Path(__file__).with_name('run.py')),
             '--', sys.executable, '-B', '-c', command],
            env=environment, capture_output=True, text=True, timeout=15, check=True,
        )
        value = json.loads(result.stdout)
        self.assertGreater(value['uid'], 0)
        self.assertEqual(value['uid'], os.getuid())
        self.assertEqual(value['gid'], os.getgid())
        self.assertEqual(value['groups'], [])
        self.assertNotEqual(value['namespace'], os.stat('/proc/self/ns/net').st_ino)
        self.assertEqual(value['interfaces'], ['lo'])
        self.assertEqual(value['namespaceActive'], '1')
        self.assertFalse(value['unsafeEnvironmentPresent'])
        return value

    def test_explicit_report_directory_survives_without_untrusted_environment(self):
        with tempfile.TemporaryDirectory(prefix='arkeniva-xml-report-') as temporary:
            directory = Path(temporary) / 'reports with spaces'
            value = self.run_child(directory)
            self.assertEqual(value['reportDirectory'], str(directory))
            self.assertEqual(json.loads((directory / 'namespace.json').read_text()), value)
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual((directory / 'namespace.json').stat().st_mode & 0o777, 0o600)

    def test_absent_report_directory_remains_absent(self):
        self.assertIsNone(self.run_child(None)['reportDirectory'])


if __name__ == '__main__':
    unittest.main()
