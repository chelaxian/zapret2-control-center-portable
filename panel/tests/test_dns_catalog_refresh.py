import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import dns_catalog as catalog
import dns_catalog_refresh as refresh


def entry(suffix, name, domains, portal='main'):
    return {'id': 'iplist_' + portal + '_' + suffix * 16, 'name': name,
            'category': 'test', 'portal': portal, 'domains': domains, 'description': 'test'}


class DnsCatalogRefreshTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = (catalog._DATA, catalog.GEO_SERVICES, catalog.BY_ID)
        catalog._DATA = self.tmp.name
        self.active = entry('1', 'active.example', ['active.example'])
        self.other = entry('2', 'other.example', ['other.example'])
        catalog.GEO_SERVICES = [self.active, self.other]
        catalog.BY_ID = {x['id']: x for x in catalog.GEO_SERVICES}
        self.state = {'routes': {self.active['id']: {'enabled': True, 'resolver': 'a'},
                                 self.other['id']: {'enabled': True, 'resolver': 'b'}}}

    def tearDown(self):
        catalog._DATA, catalog.GEO_SERVICES, catalog.BY_ID = self.old
        self.tmp.cleanup()

    def make_pending(self, domain='new.active.example'):
        fetched = {'main': [{**self.active, 'domains': ['active.example', domain]}, self.other],
                   'beta': [entry('3', 'new.example', ['new.example'], 'beta')], 'russia': []}
        with patch.object(refresh, 'fetch_portal', side_effect=lambda portal: fetched[portal]), \
             patch.object(refresh.dns_manager, 'load_state', return_value=self.state):
            result = refresh.refresh()
        self.assertEqual(result['added'], 1)
        self.assertEqual(result['pending'], 1)

    def test_refresh_defers_active_domains_and_explicit_apply_preserves_route(self):
        self.make_pending()
        self.assertEqual(catalog.BY_ID[self.active['id']]['domains'], ['active.example'])
        with patch.object(refresh.dns_manager, 'load_state', return_value=self.state), \
             patch.object(refresh.dns_manager, 'apply_if_running', return_value=(True, 'ok', {})):
            result = refresh.apply_pending([self.active['id']])
        self.assertEqual(result, {'applied': 1, 'pending': 0})
        self.assertIn('new.active.example', catalog.BY_ID[self.active['id']]['domains'])
        self.assertEqual(self.state['routes'][self.active['id']]['resolver'], 'a')
        self.assertEqual(refresh.pending(), [])

    def test_conflicting_nested_domain_keeps_previous_data(self):
        self.make_pending('sub.other.example')
        with patch.object(refresh.dns_manager, 'load_state', return_value=self.state), \
             patch.object(refresh.dns_manager, 'apply_if_running') as apply:
            with self.assertRaisesRegex(ValueError, 'Конфликт'):
                refresh.apply_pending([self.active['id']])
            apply.assert_not_called()
        self.assertEqual(catalog.BY_ID[self.active['id']]['domains'], ['active.example'])
        self.assertEqual(len(refresh.pending()), 1)

    def test_failed_smartdns_restart_rolls_back_and_keeps_pending(self):
        self.make_pending()
        snapshot = os.path.join(self.tmp.name, 'dns_iplist_snapshot.json')
        with open(snapshot, 'rb') as source:
            before = source.read()
        with patch.object(refresh.dns_manager, 'load_state', return_value=self.state), \
             patch.object(refresh.dns_manager, 'apply_if_running', side_effect=[(False, 'failed', {}), (True, 'restored', {})]):
            with self.assertRaisesRegex(RuntimeError, 'failed'):
                refresh.apply_pending([self.active['id']])
        with open(snapshot, 'rb') as source:
            self.assertEqual(source.read(), before)
        self.assertEqual(catalog.BY_ID[self.active['id']]['domains'], ['active.example'])
        self.assertEqual(len(refresh.pending()), 1)


if __name__ == '__main__':
    unittest.main()
