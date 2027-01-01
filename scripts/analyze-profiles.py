"""Summarize profile measurements separately for each process."""
import csv,random,statistics,sys
from collections import defaultdict
from pathlib import Path
root,out=map(Path,sys.argv[1:3])
out.mkdir(parents=True,exist_ok=True)
def save(name,fields,rows):
    with (out/(name+".csv")).open("w",newline="",encoding="utf-8") as f:
        w=csv.writer(f);w.writerow(fields.split());w.writerows(rows)
def interval(data):
    rng=random.Random(29001)
    draws=sorted(statistics.median(rng.choices(data,k=len(data))) for _ in range(2000))
    return draws[49],draws[1949]
def read(path,prefix):
    for line in path.read_text(encoding="utf-8",errors="replace").splitlines():
        p=line.find(prefix+'\t')
        if p!=-1:yield line[p:].split('\t')[1:]
def store(path):
    totals=defaultdict(list)
    rows=[]
    for label,cu,data,tx,num,size,rent,status in read(path,"OBS"):
        assert status=="Ok(())",label
        sample=tuple(map(int,(cu,data,tx,num,size,rent)))
        assert sample[2]<=4096
        totals[label].append(sample)
        rows.append((label,*sample))
    save('transactions','path cu instruction_bytes signed_bytes instructions account_bytes rent_lamports',rows)
    save('operations','path samples cu_min cu_max cu_sum data_sum signed_sum',
        ((k,len(v),min(t[0] for t in v),max(t[0] for t in v),*(sum(t[i] for t in v) for i in range(3))) for k,v in totals.items()))
    costs=[]
    for key,cap,size,rate,base,rent in read(path,"ALLOC"):
        _,prof,n=key.split('/')
        n,cap,size,rate,base,rent=map(int,(n,cap,size,rate,base,rent))
        assert rent==rate*size+base
        assert size==(640+210*cap if prof=='true' else 600)
        series=[v for label,obs in totals.items() if label.startswith(key+'/') for v in obs]
        process=[v for label,obs in totals.items() if label.startswith(key+'/accept/') for v in obs]
        assert len(series)==(1 if n==0 else 3+2*n+len(process))
        assert all(v[-2:]==(size,rent) for v in series)
        deposits=[v[0] for v in totals[key+'/deposit']]
        costs.append((prof,n,cap,size,size-600,2*105*n if prof=='true' else 0,rate,base,rent,len(series),len(process),
                      sum(v[0] for v in process),sum(v[2] for v in process),
                      statistics.median(deposits) if deposits else '',*(sum(v[i] for v in series) for i in range(3))))
    assert len(costs)==16
    for sample in costs:
        if sample[0]=='true':
            pair=next(t for t in costs if t[0]=='false' and t[1]==sample[1])
            assert pair[-2:]==sample[-2:]
    save('storage','retained n capacity account_bytes extra_bytes active_witness_bytes rent_rate rent_base rent_lamports txs process_txs process_cu process_signed_bytes deposit_cu_median cu_sum data_sum signed_sum',costs)
    save('boundaries','kind records signed_bytes limit',list(read(path,"BOUNDARY"))+
         [(k,n,size,4096) for k,n,size in read(path,"OVER")])
    save('allocation','bytes rent_lamports instruction_bytes signed_bytes cu',read(path,"CREATE"))
def bench(paths):
    pairs=[]; summaries=[]
    for path in paths:
        for label in ['U64','U128']:
            rows=[(int(i),order,int(a),int(b)) for typ,i,order,a,b in read(path,'PAIR') if typ==label]
            assert len(rows)==200,(path,label,len(rows))
            for i,(index,order,a,b) in enumerate(rows):
                assert i==index and order==['client','sdk'][i%2] and min(a,b)>0
                pairs.append((path.name,label,i,order,a,b))
            ratios=[100*(a/b-1) for i,order,a,b in rows]
            med=statistics.median
            summaries.append((path.name,label,med([t[2] for t in rows])/1e3,med([t[3] for t in rows])/1e3,
                              med(ratios),*interval(ratios),med(ratios[::2]),med(ratios[1::2])))
    save('prover-pairs','file shape index first client_ns sdk_ns',pairs)
    save('prover','file shape client_us sdk_us overhead_percent lo95 hi95 client_first sdk_first',summaries)
obs=root/'retained.stdout'
if obs.exists():store(obs)
runs=sorted(root.glob('bench-*.stdout'))
if runs:bench(runs)
if not runs and not obs.exists():raise SystemExit("No measurement logs")
