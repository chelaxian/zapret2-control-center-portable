import unittest
from unittest.mock import patch
import catalog_sources
import iplist_matching
import catalog
import engine
import io
from host_exclusions import auto_excluded


class HostExclusionTests(unittest.TestCase):
    def test_only_exact_mail_host_is_excluded(self):
        self.assertTrue(auto_excluded('MX101.Telegram.org.'))
        self.assertFalse(auto_excluded('telegram.org'))
        self.assertFalse(auto_excluded('api.telegram.org'))

    def test_concrete_subdomains_exclude_mail_host(self):
        groups = iplist_matching.group_domains(['telegram.org'], ['mx101.telegram.org', 'api.telegram.org'])
        self.assertEqual(groups['telegram.org'], ['api.telegram.org'])

    def test_catalog_source_excludes_mail_host(self):
        payload = b'g|telegram.org|mx101.telegram.org\ng|telegram.org|telegram.org\n'
        with patch.dict(catalog_sources.catalog.BY_ID, {'test': {'iplist_site': 'telegram.org'}}), \
             patch.object(catalog_sources, '_http_get', return_value=payload), \
             patch.object(catalog_sources, '_refresh_concrete'):
            found, _ = catalog_sources.fetch(['test'])
        self.assertEqual(found['test'], ['telegram.org'])

    def test_existing_host_list_and_catalog_overlay_cannot_restore_mail(self):
        store = {'hosts': {}, 'services': {'test': {'list': 'list-test.txt'}}}
        with patch('builtins.open', return_value=io.StringIO('mx101.telegram.org\napi.telegram.org\n')):
            engine._import_one_list(store, 'test', store['services']['test'])
        self.assertEqual(set(store['hosts']), {'api.telegram.org'})
        result = catalog.public_catalog({'services': {}, 'hosts': {}, 'catalog_updates': {'telegram': ['mx101.telegram.org']}})
        telegram = next(item for item in result if item['id'] == 'telegram')
        self.assertNotIn('mx101.telegram.org', telegram['hosts'])
