"""Parsers for TShark CSV, UFW journal and Nmap normal output."""
import re
import pandas as pd

PACKET_FIELDS = ['frame.number','frame.time_epoch','ip.src','ip.dst','frame.len','frame.protocols','tcp.stream','tcp.srcport','tcp.dstport','tcp.flags','tcp.flags.syn','tcp.flags.ack','tcp.flags.reset','tcp.flags.fin','tcp.analysis.retransmission','tcp.len','http.request.method','http.response.code']
KEY = ['src','dst','sport','dport']

def read_packets(source):
    df = pd.read_csv(source, dtype=str, keep_default_na=False)
    missing = set(PACKET_FIELDS) - set(df.columns)
    if missing:
        raise ValueError('Missing TShark fields: ' + ', '.join(sorted(missing)))
    df = df.copy()
    df['timestamp'] = pd.to_datetime(pd.to_numeric(df['frame.time_epoch'], errors='coerce'), unit='s', utc=True, errors='coerce')
    for c in ['frame.number','frame.len','tcp.srcport','tcp.dstport','tcp.stream','tcp.len']:
        df[c] = pd.to_numeric(df[c], errors='coerce').astype('Int64')
    for c in ['tcp.flags.syn','tcp.flags.ack','tcp.flags.reset','tcp.flags.fin','tcp.analysis.retransmission']:
        df[c] = df[c].str.strip().str.lower().isin(['1','true','yes','set'])
    df['initial_syn'] = df['tcp.flags.syn'] & ~df['tcp.flags.ack']
    df['protocol'] = df['frame.protocols'].map(lambda s: 'HTTP' if 'http' in s.split(':') else 'TCP' if 'tcp' in s.split(':') else 'Other')
    return df

def read_ufw(text):
    rows=[]
    for line in text.splitlines():
        m=re.search(r'\[UFW ([A-Z ]+)\]',line)
        if not m: continue
        fields=dict(re.findall(r'\b([A-Z]+)=([^\s]*)',line[m.end():]))
        rows.append({'timestamp':line.split()[0], 'action':m.group(1), 'src':fields.get('SRC',''), 'dst':fields.get('DST',''), 'sport':fields.get('SPT',''), 'dport':fields.get('DPT',''), 'protocol':fields.get('PROTO',''), 'interface':fields.get('IN',''), 'syn':bool(re.search(r'\bSYN\b',line[m.end():]))})
    df=pd.DataFrame(rows,columns=['timestamp','action','src','dst','sport','dport','protocol','interface','syn'])
    df['timestamp']=pd.to_datetime(df['timestamp'],utc=True,errors='coerce')
    for c in ['sport','dport']: df[c]=pd.to_numeric(df[c],errors='coerce').astype('Int64')
    return df

def read_nmap(text):
    rows=[]
    for line in text.splitlines():
        m=re.match(r'^\s*(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)',line)
        if m:
            rows.append({'port':int(m[1]),'transport':m[2],'state':m[3],'service_label':m[4]})
    return pd.DataFrame(rows,columns=['port','transport','state','service_label']).drop_duplicates(['port','transport'],keep='last')

def compare_scans(before,after):
    out=before.merge(after,on=['port','transport'],how='outer',suffixes=('_before','_after')).sort_values(['port','transport'])
    return out

def correlate(packets,logs,tolerance=2):
    """For each TCP BLOCK log, count candidate initial SYN frames on same tuple within tolerance.
    Multiple candidates are explicitly ambiguous, not an exact packet match.
    """
    p=packets.loc[packets['initial_syn'],['frame.number','timestamp','ip.src','ip.dst','tcp.srcport','tcp.dstport']].rename(columns={'ip.src':'src','ip.dst':'dst','tcp.srcport':'sport','tcp.dstport':'dport','timestamp':'packet_time'})
    l=logs.loc[(logs.action=='BLOCK') & (logs.protocol=='TCP') & logs.syn].copy().reset_index(drop=True)
    l['log_id']=l.index+1
    rows=[]
    for _,r in l.iterrows():
        if pd.isna(r.timestamp) or any(pd.isna(r[k]) for k in KEY):
            candidates=p.iloc[:0]
        else:
            mask=pd.Series(True,index=p.index)
            for k in KEY: mask &= (p[k]==r[k]).fillna(False)
            candidates=p[mask & ((p.packet_time-r.timestamp).abs().dt.total_seconds()<=tolerance)]
        rows.append({'log_id':r.log_id,'timestamp':r.timestamp,'src':r.src,'dst':r.dst,'sport':r.sport,'dport':r.dport,'candidate_count':len(candidates),'candidate_frames':', '.join(str(x) for x in candidates['frame.number']),'status':'No match' if len(candidates)==0 else 'Unique candidate' if len(candidates)==1 else 'Ambiguous'})
    return pd.DataFrame(rows,columns=['log_id','timestamp','src','dst','sport','dport','candidate_count','candidate_frames','status'])
