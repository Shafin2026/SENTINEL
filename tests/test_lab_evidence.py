import unittest
from pathlib import Path
from analyzer.evidence import read_packets, read_ufw, read_nmap, compare_scans, correlate
ROOT=Path(__file__).resolve().parents[1]
class LabEvidenceTests(unittest.TestCase):
    def test_original_record_counts(self):
        self.assertEqual([len(read_packets(p)) for p in sorted((ROOT/'data').glob('*.csv'))], [11,24,24,58])
    def test_firewall_blocks(self):
        logs=read_ufw((ROOT/'logs/sentinel_firewall.log').read_text())
        self.assertEqual(logs.action.value_counts().to_dict(), {'BLOCK':41,'AUDIT':20})
        self.assertEqual(logs[logs.action=='BLOCK'].groupby('dport').size().to_dict(), {80:7,443:6,9090:28})
    def test_post_scan_policy(self):
        b=read_nmap((ROOT/'logs/02_pre_firewall_scan.txt').read_text()); a=read_nmap((ROOT/'logs/03_post_firewall_scan.txt').read_text())
        self.assertEqual(dict(zip(a.port,a.state)),{22:'open',80:'filtered',443:'filtered',8080:'open',9090:'filtered'})
        self.assertEqual((b.state=='open').sum(),3)
    def test_real_correlation(self):
        p=read_packets(ROOT/'data/04_post_firewall_scan.csv'); l=read_ufw((ROOT/'logs/sentinel_firewall.log').read_text())
        self.assertEqual(correlate(p,l,2).status.value_counts().to_dict(),{'No match':28,'Ambiguous':13})
