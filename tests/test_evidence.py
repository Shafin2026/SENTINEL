import io
import unittest
import pandas as pd
from analyzer.evidence import PACKET_FIELDS, read_packets, read_ufw, read_nmap, compare_scans, correlate

class EvidenceTests(unittest.TestCase):
    def test_packet_and_log_correlation(self):
        row=dict.fromkeys(PACKET_FIELDS,'')
        row.update({'frame.number':'1','frame.time_epoch':'1767225600','ip.src':'192.168.64.1','ip.dst':'192.168.64.2','frame.len':'78','frame.protocols':'eth:ip:tcp','tcp.stream':'0','tcp.srcport':'61000','tcp.dstport':'9090','tcp.flags.syn':'1','tcp.flags.ack':'0'})
        p=read_packets(io.StringIO(pd.DataFrame([row]).to_csv(index=False)))
        self.assertTrue(p.initial_syn.iloc[0]); self.assertFalse(p['tcp.analysis.retransmission'].iloc[0])
        l=read_ufw('2026-01-01T00:00:00+00:00 server kernel: [UFW BLOCK] IN=enp0s1 SRC=192.168.64.1 DST=192.168.64.2 PROTO=TCP SPT=61000 DPT=9090 SYN\n2026-01-01T00:00:00+00:00 server kernel: [UFW AUDIT] SRC=192.168.64.1 DST=192.168.64.2 PROTO=TCP SPT=61000 DPT=9090 SYN')
        self.assertEqual(len(l),2); self.assertEqual(len(l[l.action=='BLOCK']),1)
        self.assertEqual(correlate(p,l).status.tolist(),['Unique candidate'])
        self.assertEqual(correlate(pd.concat([p,p],ignore_index=True),l).status.tolist(),['Ambiguous'])
        self.assertEqual(correlate(p.iloc[:0],l).status.tolist(),['No match'])
    def test_scan(self):
        b=read_nmap('9090/tcp open zeus-admin\n8080/tcp open http-proxy')
        a=read_nmap('9090/tcp filtered zeus-admin\n8080/tcp open http-proxy')
        self.assertEqual(compare_scans(b,a).loc[lambda d:d.port==9090,'state_after'].iloc[0],'filtered')
    def test_empty_logs(self):
        self.assertTrue(read_ufw('').empty)
    def test_missing_fields(self):
        with self.assertRaises(ValueError): read_packets(io.StringIO('invalid\n1\n'))

if __name__=='__main__': unittest.main()
