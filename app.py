from pathlib import Path
import streamlit as st
import pandas as pd
import plotly.express as px
from analyzer.evidence import read_packets,read_ufw,read_nmap,compare_scans,correlate

ROOT=Path(__file__).resolve().parent
st.set_page_config(page_title='SENTINEL | Network Defense',page_icon='🛡️',layout='wide')
st.markdown("""<style>
.block-container {max-width: 1450px; padding-top: 2.4rem;}
[data-testid="stMetric"] {background: #131e2e; border: 1px solid #26384d; border-radius: 12px; padding: 15px 18px;}
[data-testid="stMetricValue"] {color: #67d5f5;}
[data-testid="stSidebar"] {border-right: 1px solid #26384d;}
.stTabs [data-baseweb="tab-list"] {gap: 18px;}
</style>""", unsafe_allow_html=True)
st.title('SENTINEL / Network Defense')
st.caption('SECURITY EVIDENCE WORKBENCH  ·  Wireshark / TShark  ·  Nmap  ·  UFW')
st.info('Offline analysis of an authorized virtual lab. Not a live SOC feed or firewall controller.')

def pick_file(label, folder, pattern, preferred=None):
    files=sorted((ROOT/folder).glob(pattern))
    default=next((i for i,p in enumerate(files) if p.name==preferred),0)
    return st.sidebar.selectbox(label,files,index=default,format_func=lambda p:p.name) if files else None

st.sidebar.header('Evidence sources')
st.sidebar.caption('Select saved evidence or upload compatible packet and firewall files.')
cap=pick_file('Packet capture CSV','data','*.csv','04_post_firewall_scan.csv')
up=st.sidebar.file_uploader('Or upload a TShark CSV',type=['csv'])
log=pick_file('UFW journal','logs','*.log','sentinel_firewall.log')
lu=st.sidebar.file_uploader('Or upload a UFW log',type=['log','txt'])
pre=pick_file('Before scan','logs','*scan.txt','02_pre_firewall_scan.txt')
post=pick_file('After scan','logs','*scan.txt','03_post_firewall_scan.txt')
if cap is None and up is None:
    st.warning('No CSV files found. Export captures into data/ or upload a TShark CSV.'); st.stop()
try:
    packets=read_packets(up if up is not None else cap)
    logs=read_ufw(lu.getvalue().decode('utf-8',errors='replace') if lu is not None else log.read_text(errors='replace') if log else '')
    before=read_nmap(pre.read_text(errors='replace')) if pre else read_nmap('')
    after=read_nmap(post.read_text(errors='replace')) if post else read_nmap('')
except (ValueError,OSError,pd.errors.ParserError) as exc:
    st.error(f'Unable to read evidence: {exc}'); st.stop()
st.caption(f'Packet source: {up.name if up is not None else cap.name} | Firewall source: {lu.name if lu is not None else log.name if log else "None"} | Timestamps normalized to UTC.')
if packets.empty: st.warning('This capture contains no packet records.')
blocks=logs[logs.action=='BLOCK']
a,b,c,d=st.columns(4)
a.metric('Captured records',len(packets)); b.metric('SYN attempts (records)',int(packets.initial_syn.sum())); c.metric('Flagged retransmissions',int(packets['tcp.analysis.retransmission'].sum())); d.metric('UFW BLOCK records',len(blocks))
st.caption('Packet metrics apply to the selected CSV. Firewall metrics apply to the entire selected log, which may cover a different period. Retransmissions and logs are not unique attacks.')
overview,t1,t2,t3,t4,report=st.tabs(['Overview','Packet analysis','Firewall events','Before / after','Event correlation','Investigation report'])
with overview:
    st.subheader('Security control validation')
    comparison=compare_scans(before,after)
    common=comparison.dropna(subset=['state_before','state_after'])
    b=int((common.state_before=='open').sum()); a=int((common.state_after=='open').sum())
    expected={22:'open',80:'filtered',443:'filtered',8080:'open',9090:'filtered'}
    checks={p:next(iter(after.loc[(after.port==p)&(after.transport=='tcp'),'state']),'not tested') for p in expected}
    m1,m2,m3=st.columns(3)
    m1.metric('Observed open ports',a,delta=f'{a-b:+d} vs before',delta_color='inverse')
    m2.metric('Open-port reduction',f'{(b-a)/b*100:.1f}%' if b else 'N/A')
    m3.metric('Lab policy checks',f'{sum(checks[p]==state for p,state in expected.items())}/5')
    st.caption(f'Based on {len(common)} common port/protocol pairs; policy checks use the selected after scan. Not a whole-network assessment.')
    x,y=st.columns(2)
    by=blocks.groupby('dport').size().reset_index(name='BLOCK records')
    by['Port']=by['dport'].astype(str)
    if not by.empty:
        x.plotly_chart(px.bar(by,x='BLOCK records',y='Port',orientation='h',title='Firewall enforcement by destination port',color_discrete_sequence=['#f47c87']),use_container_width=True)
    if not common.empty:
        counts=pd.DataFrame([{'Phase':phase,'State':state,'Ports':int((common[col]==state).sum())} for phase,col in [('Before','state_before'),('After','state_after')] for state in ['open','closed','filtered']])
        y.plotly_chart(px.bar(counts,x='Phase',y='Ports',color='State',title='Observed port exposure',color_discrete_map={'open':'#59d6ac','closed':'#8292aa','filtered':'#f1b965'}),use_container_width=True)
    st.subheader('Lab architecture')
    st.graphviz_chart("""digraph { rankdir=LR; bgcolor=transparent; node [shape=box, style=filled, fillcolor="#16263b", color="#43728d", fontcolor="#ecf6ff", fontname=Helvetica]; edge [fontcolor="#cbd5e1",color="#71c7e3",fontname=Helvetica]; client [label="macOS / 192.168.64.1\\nWireshark + Nmap"]; firewall [label="Ubuntu / UFW\\n192.168.64.2"]; ssh [label="22 / SSH"]; web [label="8080 / HTTP"]; internal [label="9090 / Internal HTTP"]; client -> firewall [label="bridge100"]; firewall -> ssh [label="allow host"]; firewall -> web [label="allow",color="#59d6ac"]; firewall -> internal [label="deny",color="#f47c87",style=dashed]; }""",use_container_width=True)
    st.caption('Architecture of the original lab; not inferred from arbitrary uploaded data.')
    st.subheader('Evidence inventory')
    inventory=[]
    for f in sorted((ROOT/'data').glob('*.csv')):
        try: inventory.append({'Capture export':f.name,'Packet records':len(read_packets(f))})
        except (ValueError,OSError,pd.errors.ParserError): inventory.append({'Capture export':f.name,'Packet records':None})
    if inventory: st.dataframe(pd.DataFrame(inventory),hide_index=True,use_container_width=True)
    st.caption('Per-file counts; do not interpret the sum as unique packets or attacks. Uploads are not included in this repository inventory.')
with t1:
    ports=sorted(set(packets['tcp.srcport'].dropna())|set(packets['tcp.dstport'].dropna()))
    chosen=st.multiselect('Filter TCP ports (either direction)',ports,default=[])
    view=packets[packets['tcp.srcport'].isin(chosen)|packets['tcp.dstport'].isin(chosen)] if chosen else packets
    x,y=st.columns(2)
    counts=view.protocol.value_counts().rename_axis('Protocol').reset_index(name='Packets')
    if not counts.empty: x.plotly_chart(px.bar(counts,x='Protocol',y='Packets',title='Protocol distribution'),use_container_width=True)
    syn=view[view.initial_syn].groupby('tcp.dstport').size().reset_index(name='SYN records'); syn['tcp.dstport']=syn['tcp.dstport'].astype(str)
    if not syn.empty: y.plotly_chart(px.bar(syn,x='tcp.dstport',y='SYN records',title='Connection initiation by destination port'),use_container_width=True)
    timed=view.dropna(subset=['timestamp']).copy()
    timeline=timed.groupby(timed.timestamp.dt.floor('s')).size().rename('Packets').reset_index()
    # avoid creating excessive empty buckets if a capture spans days
    if not timeline.empty and len(timeline)<=10000: st.plotly_chart(px.line(timeline,x='timestamp',y='Packets',title='Packet activity (UTC, 1-second buckets)'),use_container_width=True)
    st.dataframe(view[['frame.number','timestamp','ip.src','ip.dst','protocol','tcp.srcport','tcp.dstport','tcp.flags','tcp.analysis.retransmission','http.request.method','http.response.code']],use_container_width=True,hide_index=True)
    st.download_button('Export displayed packet records',view.to_csv(index=False),'sentinel_packets.csv','text/csv')
    st.caption('Initial SYNs are connection initiation attempts, not inherently malicious. HTTP fields indicate observed plaintext protocol metadata, not proof of sensitive-data exposure.')
with t2:
    if logs.empty: st.warning('No UFW records found. Select or upload the exported journal log.')
    else:
        x,y=st.columns(2)
        ct=logs.action.value_counts().rename_axis('Action').reset_index(name='Records')
        x.plotly_chart(px.bar(ct,x='Action',y='Records',title='Firewall log classifications'),use_container_width=True)
        by=blocks.groupby('dport').size().reset_index(name='BLOCK records'); by['dport']=by['dport'].astype(str)
        if not by.empty: y.plotly_chart(px.bar(by,x='dport',y='BLOCK records',title='Blocked records by destination port'),use_container_width=True)
        actions=st.multiselect('Log actions',sorted(logs.action.unique()),default=sorted(logs.action.unique()))
        st.dataframe(logs[logs.action.isin(actions)],use_container_width=True,hide_index=True)
        st.caption('AUDIT records are not counted as BLOCK records. Multiple logged packets can belong to one attempted connection; logging can be rate-limited.')
with t3:
    if before.empty or after.empty: st.warning('Both completed Nmap scan reports are required.')
    else:
        if pre==post: st.warning('You selected the same file for both scans. Choose distinct before and after reports.')
        comparison=compare_scans(before,after)
        st.dataframe(comparison,use_container_width=True,hide_index=True)
        common=comparison.dropna(subset=['state_before','state_after'])
        b=int((common.state_before=='open').sum()); a=int((common.state_after=='open').sum())
        m1,m2,m3=st.columns(3); m1.metric('Open before',b); m2.metric('Open after',a); m3.metric('Open-port reduction',f'{(b-a)/b*100:.1f}%' if b else 'N/A')
        st.caption(f'Comparison is limited to {len(common)} common port/protocol pairs. Service labels are conventional Nmap labels, not verified application identities.')
        expected={22:'open',80:'filtered',443:'filtered',8080:'open',9090:'filtered'}
        checks=pd.DataFrame([{'port':p,'expected':state,'observed':next(iter(after.loc[(after.port==p)&(after.transport=='tcp'),'state']),'not tested')} for p,state in expected.items()]); checks['result']=checks.apply(lambda r:'PASS' if r.expected==r.observed else 'NOT VERIFIED',axis=1)
        st.subheader('Lab policy tests'); st.dataframe(checks,use_container_width=True,hide_index=True)
with t4:
    st.write('Matches TCP BLOCK journal entries against captured initial SYNs using source/destination IPs, ports and UTC timestamp proximity.')
    tolerance=st.slider('Timestamp tolerance (seconds)',1,10,2)
    matches=correlate(packets,logs,tolerance)
    if matches.empty: st.info('No TCP SYN BLOCK records to compare.')
    else:
        x,y,z=st.columns(3); x.metric('Unique candidates',int((matches.status=='Unique candidate').sum())); y.metric('Ambiguous',int((matches.status=='Ambiguous').sum())); z.metric('No match',int((matches.status=='No match').sum()))
        st.dataframe(matches,use_container_width=True,hide_index=True)
        st.download_button('Export correlation results',matches.to_csv(index=False),'sentinel_correlation.csv','text/csv')
    st.caption('Candidate associations only: journal timestamps may be coarse, clocks may differ, and later tests may not exist in the selected capture. Unmatched events are retained rather than fabricated.')
with report:
    st.subheader('Original lab investigation')
    st.caption('Static report from the collected December 2026 lab evidence, independent of sidebar selection.')
    report_path=ROOT/'documentation'/'incident_report.md'
    if report_path.is_file():
        report_text=report_path.read_text()
        st.markdown(report_text)
        st.download_button('Download investigation report',report_text,'sentinel_investigation.md','text/markdown')
    st.subheader('Reproducibility and limitations')
    st.markdown('The application analyzes exported evidence, not live network traffic. Repeated SYNs and log records are not unique incidents. A filtered port does not prove a service is stopped. TLS was not implemented in the original lab.')
    guide=ROOT/'documentation'/'lab_setup.md'
    if guide.is_file(): st.download_button('Download lab setup guide',guide.read_text(),'sentinel_lab_setup.md','text/markdown')
policy=ROOT/'firewall'/'sentinel_firewall_policy.txt'
if policy.is_file():
    with st.expander('Recorded firewall policy'): st.code(policy.read_text(errors='replace'),language='text')
