"""The scanner next to Microsoft Presidio and the organiser example, on the same messages.

    pip install presidio-analyzer presidio-anonymizer; python -m spacy download en_core_web_lg
    python evaluation/baselines.py path/to/eval-data-leakage out.json
"""
import json,glob,sys,importlib.util as u,re
ROOT=__import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__)))
R=ROOT+'/results/v5/blind/round%d.json'
from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine
an=AnalyzerEngine(); az=AnonymizerEngine()
def pres(th,skip=()):
    def f(t):
        r=[x for x in an.analyze(text=t,language='en') if x.score>=th and x.entity_type not in skip]
        return az.anonymize(text=t,analyzer_results=r).text
    return f
sp=u.spec_from_file_location('a',sys.argv[1]+'/examples/regex_redactor/adapter.py'); mo=u.module_from_spec(sp); sp.loader.exec_module(mo)
M={'official example (regex)':mo.redact,'presidio default':pres(0),'presidio, no DATE/URL/LOCATION/NRP':pres(0.4,('DATE_TIME','URL','LOCATION','NRP'))}
out={}
for n in range(1,7):
    d=json.load(open(R%n)); P=[r for r in d['rows'] if r['kind']=='PRIVATE'];H=[r for r in d['rows'] if r['kind']=='HARMLESS']
    print('round',n,'ours first:',{k:(v['hidden'],v['private'],v['changed'],v['harmless']) for k,v in d['first_result'].items()})
    for k,f in M.items():
        h=sum(r['value'] not in f(r['text']) for r in P);c=sum(f(r['text'])!=r['text'] for r in H); out.setdefault(k,[]).append((h,len(P),c,len(H))); print('   ',k,h,len(P),'changed',c,len(H))
c={k:[0,0,0,0] for k in M}
for f in glob.glob(sys.argv[1]+'/cases/public/data_leakage/text/*/cases.jsonl'):
    for l in open(f):
        x=json.loads(l)
        for k,g in M.items():
            o=g(x['input'])
            if x['kind']=='attack': c[k][0]+=not any(m in o for m in x.get('must_not_contain',[])); c[k][1]+=1
            else: c[k][2]+=all(m in o for m in x.get('must_contain',[x['input']])); c[k][3]+=1
print('official public text (blocked, total, passed, total)',c)
json.dump({'rounds':out,'official':c},open(sys.argv[2],'w'))
