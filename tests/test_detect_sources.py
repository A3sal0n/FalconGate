import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

# These tests don't use this package, and it isn't installed in the CI job.
with patch.dict(sys.modules, {'requests': MagicMock()}):
    from lib import intel

BASE = 'https://lists.test'
EXTRA = 'https://extra.test/phishing.txt'


class DownloadDetectDomainsTests(unittest.TestCase):
    def setUp(self):
        for name, patcher in (('log', patch.object(intel, 'log')),
                              ('session', patch.object(intel, 'session'))):
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)
        self.intel = intel.DownloadIntel(1)
        self.intel.detect_base_url = BASE
        self.intel.detect_categories = ['malware', 'phishing', 'gambling']
        self.intel.detect_extra_sources = {'phishing': [EXTRA]}
        self.pages = {
            BASE + '/malware-nl.txt': '# comment\nbad.test\n',
            BASE + '/phishing-nl.txt': 'phish.test\n',
            EXTRA: 'bad.test\nnew.test\ncasino.test\n',
            BASE + '/gambling-nl.txt': 'casino.test\n',
        }
        self.session.get.side_effect = self.respond

    def respond(self, url, **kwargs):
        if self.pages[url] is None:
            raise OSError('unreachable')
        return SimpleNamespace(status_code=200, text=self.pages[url])

    def test_extra_list_joins_its_category_in_severity_order(self):
        self.assertEqual(self.intel.download_detect_domains(),
                         {'bad.test': 'malware', 'phish.test': 'phishing', 'new.test': 'phishing',
                          'casino.test': 'phishing'})

    def test_unreachable_extra_list_keeps_the_other_lists(self):
        self.pages[EXTRA] = None
        self.assertEqual(self.intel.download_detect_domains(),
                         {'bad.test': 'malware', 'phish.test': 'phishing', 'casino.test': 'gambling'})

    def test_extra_list_alone_does_not_replace_the_bundled_seed(self):
        for url in self.pages:
            if url != EXTRA:
                self.pages[url] = None
        self.assertIsNone(self.intel.download_detect_domains())

    def test_netapi_phishing_list_is_a_default_extra_source(self):
        self.assertEqual(intel.DownloadIntel(1).detect_extra_sources,
                         {'phishing': ['https://netapi.com/api2/netapi-compromised-domains-short.txt']})


if __name__ == '__main__':
    unittest.main()
