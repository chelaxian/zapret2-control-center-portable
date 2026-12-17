#!/usr/bin/env python3
"""Exercise profile commit and rollback without touching the running service."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import linux_engine


class ApplyTests(unittest.TestCase):
    def run_apply(self, after):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            active = root / 'nfqws2.args'
            active.write_text('original\n')
            (root / 'data').mkdir()
            calls = []
            def export(store):
                (root / 'data/nfqws2-panel.args').write_text('candidate\n')
            def command(args, timeout=20):
                calls.append(args)
                return 0, ''
            before = {host: True for host in linux_engine.CANARIES}
            with patch.object(linux_engine, 'ACTIVE_ARGS', active), \
                 patch.object(linux_engine, 'BACKUPS', root / 'backups'), \
                 patch.object(linux_engine, 'HERE', root), \
                 patch.object(linux_engine, 'export', export), \
                 patch.object(linux_engine, 'processes', return_value=[123]), \
                 patch.object(linux_engine, '_wait_queue', return_value=True), \
                 patch.object(linux_engine, 'command', side_effect=command), \
                 patch.object(linux_engine, '_check_canaries', side_effect=[before, after]):
                result = linux_engine.start({})
            backups = [path.read_text() for path in (root / 'backups').iterdir()]
            return result, active.read_text(), calls, backups

    def test_commit_after_canaries_pass(self):
        after = {host: True for host in linux_engine.CANARIES}
        (ok, _), content, calls, backups = self.run_apply(after)
        self.assertTrue(ok)
        self.assertEqual(content, 'candidate\n')
        self.assertEqual(len(calls), 1)
        self.assertEqual(backups[0], 'original\n')

    def test_rolls_back_when_canary_regresses(self):
        after = {host: host != 'www.youtube.com' for host in linux_engine.CANARIES}
        (ok, message), content, calls, backups = self.run_apply(after)
        self.assertFalse(ok)
        self.assertIn('откат', message.lower())
        self.assertEqual(content, 'original\n')
        self.assertEqual(len(calls), 2)
        self.assertEqual(backups[0], 'original\n')


if __name__ == '__main__':
    unittest.main()
