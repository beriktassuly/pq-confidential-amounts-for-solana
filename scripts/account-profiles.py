"""Check the labelled observations without trusting summary rows."""
import csv,sys
from pathlib import Path
root,out=map(Path,sys.argv[1:3])
out.mkdir(exist_ok=True,parents=True)
def rows(file,key):
    lines=(root/(file+'.stdout')).read_text(errors='strict').splitlines()
    assert any('test result: ok.' in line for line in lines),file
    return [line.split(key+'\t',1)[1].split('\t') for line in lines if key+'\t' in line]
def save(name,fields,rs):
    with (out/(name+'.csv')).open('w',encoding='utf8',newline='') as f:
        w=csv.writer(f);w.writerow(fields.split());w.writerows(rs)
three=rows("three","S1")
assert len(three)==11
d={e[0]:list(map(int,e[1:])) for e in three}
assert len(d)==11
save('three','operation cu primary_bytes total_data signed_bytes',three)
print("receiver CU",sum(d[i][0] for i in ("seal","process_BC","process_A")),"sender CU",d["sender_apply"][0])
claim=rows("claim","S3")
assert len(claim)==38 and sum(e[-1]=='0' for e in claim)==5
assert all(0<int(e[3])<=4096 for e in claim)
save("claim","path cu instruction_bytes signed_bytes status",claim)
bridge=rows('bridge','S5')
assert len(bridge)==101 and sum(e[-1]=='0' for e in bridge)==65
assert all(0<int(e[3])<=4096 for e in bridge)
save("bridge","path cu instruction_bytes signed_bytes signatures instructions token_cpi status",bridge)
ops={label:list(map(int,v)) for label,*v in bridge}
assert len(ops)==len(bridge)
pairs=[]
for k,v in ops.items():
    if k.startswith("mock/"):
        w=ops[k.replace('mock/','flow/')]
        assert v[1:]==w[1:]
        pairs.append((k,v[0],w[0],w[0]-v[0],*v[1:3]))
assert len(pairs)==9
save("paired","path control_cu bridge_cu difference instruction_bytes signed_bytes",pairs)
totals=[]
for label,keys in [('control',[p[0] for p in pairs]),('bridge',[p[0].replace('mock/','flow/') for p in pairs])]:
    totals.append([label,len(keys),*[sum(ops[k][i] for k in keys) for i in range(3)]])
keys+=['flow/lock','flow/release']
totals.append(['with_vault',len(keys),*[sum(ops[k][i] for k in keys) for i in range(3)]])
save('bridge-total','path txs cu instruction_bytes signed_bytes',totals)
for r in totals:print(*r)
state=rows('bridge','S5_STATE')
assert len(state)==1
x,y,v,a,b=map(int,state[0])
assert x+y+v==250 and a+b==v==183
profiles=rows('policy','PROFILE')
assert all(0<int(e[3])<=4096 for e in profiles)
save('policy','path cu instruction_bytes signed_bytes status',profiles)
ledger=rows('policy','LEDGER')
assert len(ledger)==10
for case,*v in ledger:
    before,a,b,public,fee,collected=map(int,v)
    assert before==209==a+b+public+fee and fee==collected
    if case in ('both','return'):assert fee==min(7,max(2,(81*250+9999)//10000))==3
    if case=='two':assert (a,b,fee)==(118,82,5)
save('ledger','path before payer recipient public withheld_before_collection treasury_after_collection',ledger)
for name in ['off','audit','fee','both-fixed','both','corrupt-audit','return','cumulative']:
    assert any(e[0]==name and e[-1]=='Ok(())' for e in profiles)
limits=rows('retained','LIMIT')
assert len(limits)==8 and sum(e[-1]=='6027' for e in limits)==6
save('limits','retained capacity bytes rejection',limits)
print('S1,S2,S3,S5,S6,S7 checks passed')
