from types import SimpleNamespace
import unittest
from unittest.mock import patch
from agent.feeds import cvss3, normalize_advisory, Feeds
from agent.inventory import Dependency, Inventory

class FeedTests(unittest.TestCase):
    def test_cvss_critical(self):
        self.assertEqual(10.0, cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'))

    def test_cvss_zero(self):
        self.assertEqual(0.0, cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'))

    def test_invalid_score_is_unknown(self):
        self.assertIsNone(cvss3('CVSS:4.0/AV:N'))
        self.assertIsNone(cvss3('CVSS:3.1/AV:BAD'))

    def test_no_score_not_zero(self):
        result=normalize_advisory({'id':'GHSA-aaaa-bbbb-cccc','summary':'sample'})
        self.assertIsNone(result['cvss'])
        self.assertIsNone(result['cve'])

    def test_cve_alias_and_fixed_versions(self):
        result=normalize_advisory({'id':'GHSA-aaaa-bbbb-cccc','aliases':['CVE-2021-44228'],
            'affected':[{'package':{'ecosystem':'Maven','name':'x:y'},'ranges':[
                {'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':'2.0'}]}]}]})
        self.assertEqual('CVE-2021-44228',result['cve'])
        self.assertEqual(['2.0'],result['fixed_versions'])

    def test_withdrawn_advisory_is_not_active(self):
        result=normalize_advisory({'id':'TEST-1','withdrawn':'2020-01-01T00:00:00Z'})
        self.assertTrue(result['withdrawn'])

    @patch('agent.feeds.fetch_json')
    def test_null_epss_preserves_osv_findings_and_discloses_enrichment_error(self, fetch):
        identifier = 'CVE-2024-1234'
        fetch.side_effect = [
            {'results': [{'vulns': [{'id': identifier}]}]},
            {'id': identifier},
            {'status': 'OK', 'data': [{'cve': identifier, 'epss': None}]},
        ]
        inventory = Inventory((Dependency('npm', 'demo', '1.0.0', 'bom.json'),), ('bom.json',), ())
        result = Feeds(lists=SimpleNamespace(mark=lambda findings: [])).scan(inventory)
        self.assertTrue(result['lookup_complete'])
        self.assertEqual(identifier, result['findings'][0]['id'])
        self.assertIsNone(result['findings'][0]['epss'])
        self.assertEqual(1, len(result['enrichment_errors']))

if __name__=='__main__':unittest.main()
