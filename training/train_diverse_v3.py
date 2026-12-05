"""V3 supervised development: same B features and estimators as V2.
Read only development splits, compare two weighting schemes and frozen V2.
No new test scenario, test CSV, threshold tuning, or model selection is used.
"""
import argparse
import json
import os
import tempfile
import warnings
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
import pandas as pd
import sklearn
import lightgbm
from sklearn.exceptions import ConvergenceWarning
from threadpoolctl import threadpool_limits
from training.compare_trees_v2 import SETS, META as CIC_META, LABELS
from training.compare_flow_models_v2 import make_models
from training.compare_lightgbm_v2 import PARAMS as LGB_PARAMS
from training.evaluate_internal_v2 import sha256, verify_models, ENCODING

FEATURES = SETS['B']
IOT_META = ['source_capture', 'scenario', 'window_start', 'boundary_window', 'label_evidence', 'label']
ROOT = Path('data/processed')
CIC = ROOT / 'ciciot2023/v2_dataset'
OLD = ROOT / 'iot23/v2_dataset'
NEW = ROOT / 'iot23/v3_development_features'
SPLIT = Path('docs/experiments/iot23_v3_split.json')
FROZEN = Path('docs/experiments/v2_evaluation_manifest.json')
EXPECTED = {'train': (56256, 2677129), 'validation': (10108, 826904)}
SOURCES = [(CIC, 'train', 'train', 'CICIoT2023'), (CIC, 'validation', 'validation', 'CICIoT2023'),
           (OLD, 'external', 'train', 'IoT-23'), (NEW, 'train', 'train', 'IoT-23'),
           (NEW, 'validation', 'validation', 'IoT-23')]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def read_source(folder, name, role, domain, split_spec):
    path = folder / (name + '.csv')
    report = json.loads((folder / 'report.json').read_text())
    meta = CIC_META if domain == 'CICIoT2023' else IOT_META
    require(pd.read_csv(path, nrows=0).columns.tolist() == meta + SETS['C'], f'Invalid header: {path}')
    require(report['window_seconds'] == 5, f'Window size: {path}')
    if domain == 'CICIoT2023':
        require(report['feature_sets'] == SETS and report['metadata_columns'] == meta, f'Schema: {path}')
    else:
        require(report['features'] == SETS['C'] and report.get('metadata_columns', report.get('metadata')) == meta, f'Schema: {path}')
        if folder == NEW:
            require(sha256(path) == report['output_sha256'][path.name], f'Output hash: {path}')
    f = pd.read_csv(path, usecols=meta + FEATURES, dtype={c:'float32' for c in FEATURES if c != 'protocol'})
    require(not f.isna().any().any() and f.label.isin([0,1]).all(), f'Null or invalid label: {path}')
    require(np.isfinite(f.window_start).all() and f.window_start.mod(5).eq(0).all(), f'Invalid window: {path}')
    if domain == 'CICIoT2023':
        require(f.split.eq(role).all() and f.label.eq(f.capture_group.map(LABELS)).all(), f'CIC labels: {path}')
        target = {'train': {'benign':1511,'dos_tcp':828358,'dos_udp':1208375},
                  'validation': {'benign':680,'dos_tcp':109508,'dos_udp':700840}}[role]
        require(f.capture_group.value_counts().to_dict() == target, f'CIC counts: {path}')
        f = f.rename(columns={'capture_group':'group'})
        f['label_evidence'] = 'scenario_label'
    else:
        require(f.boundary_window.isin([0,1]).all() and f.label_evidence.isin(['interval_only','verified_point_included']).all(), f'Invalid evidence: {path}')
        entries = [r for r in split_spec['scenarios'] if r['role']==role and r['previously_seen']==(folder==OLD)]
        expected = {r['scenario']:r for r in entries}
        rr = {r['scenario']:r for r in report['scenarios'] if folder==OLD or r['role']==role}
        require(set(f.scenario) == set(expected) == set(rr), f'Scenario set: {path}')
        for group, part in f.groupby('scenario'):
            require(part.source_capture.eq(expected[group]['pcap']).all(), f'PCAP path: {group}')
            r = rr[group]
            for label in (0,1):
                mask = part.label.eq(label)
                inside = mask & part.boundary_window.eq(0)
                strict = inside & part.label_evidence.eq('interval_only')
                for key, count in [(f'label_{label}',mask.sum()),(f'interior_label_{label}',inside.sum()),(f'interior_interval_label_{label}',strict.sum())]:
                    require(count == r[key], f'Count {group}/{key}: {count} != {r[key]}')
        f = f.loc[f.boundary_window.eq(0)].rename(columns={'scenario':'group'})
    f = f[['source_capture','group','window_start','label','label_evidence'] + FEATURES].copy()
    f['protocol'] = f.protocol.map(ENCODING).astype('float32')
    require(np.isfinite(f[FEATURES].to_numpy()).all() and (f[FEATURES].to_numpy() >= 0).all(), f'Invalid numeric features: {path}')
    f['domain'] = domain
    f['label'] = f.label.astype('int8')
    print(f'Loaded {path}: {len(f)} interior/development rows', flush=True)
    return f


def weight_schemes(frame):
    n = len(frame)
    counts = frame.groupby('label')['label'].transform('size').to_numpy()
    w1 = n / (2 * counts)
    # Each dataset has half the total weight; within each, each class has half;
    # within each dataset/class, present scenario groups have equal weight.
    groups = frame.groupby(['domain','label'])['group'].transform('nunique').to_numpy()
    rows = frame.groupby(['domain','label','group'])['label'].transform('size').to_numpy()
    require(frame.groupby('domain').label.nunique().eq(2).all(), 'Both classes required in each domain')
    w2 = n / (frame.domain.nunique() * 2 * groups * rows)
    for w in (w1,w2):
        require(np.isfinite(w).all() and (w>0).all() and np.isclose(w.sum(),n), 'Invalid weights')
    return {'class_balanced':w1, 'domain_class_scenario_balanced':w2}


def stats(y,p):
    tn,fp,fn,tp = np.bincount(2*y+p,minlength=4).tolist()
    tnr = tn/(tn+fp) if tn+fp else None
    recall = tp/(tp+fn) if tp+fn else None
    return {'tn':tn,'fp':fp,'fn':fn,'tp':tp,'rows':len(y), 'fpr':1-tnr if tnr is not None else None,
            'recall':recall,'balanced_accuracy':(tnr+recall)/2 if tnr is not None and recall is not None else None,
            'precision':tp/(tp+fp) if tp+fp else None,'f1':2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None}


def evaluate(frame,pred):
    y = frame.label.to_numpy()
    p = np.asarray(pred,dtype=np.int8)
    require(p.shape==y.shape and np.isin(p,[0,1]).all(), 'Invalid predictions')
    domains, groups = {}, []
    for domain, idx in frame.groupby('domain').indices.items():
        domains[domain] = stats(y[idx],p[idx])
    for (domain,group), idx in frame.groupby(['domain','group']).indices.items():
        groups.append({'domain':domain,'group':group,**stats(y[idx],p[idx])})
    strict = frame.domain.eq('IoT-23') & frame.label_evidence.eq('interval_only')
    return {'overall':stats(y,p), 'by_domain':domains, 'by_group':groups,
            'iot23_interval_only':stats(y[strict],p[strict]),
            'mean_domain_balanced_accuracy':float(np.mean([r['balanced_accuracy'] for r in domains.values()]))}


def fit_model(model, family, x, y, w):
    if family == 'logistic_regression':
        model.fit(x,y,scale__sample_weight=w,classifier__sample_weight=w)
    else:
        model.fit(x,y,sample_weight=w)


def model_input(x,family):
    return pd.DataFrame(x,columns=FEATURES,copy=False) if family=='lightgbm' else x


def run(output):
    if output.exists():
        raise FileExistsError(output)
    spec = json.loads(SPLIT.read_text())
    frozen = json.loads(FROZEN.read_text())
    models_v2 = verify_models(Path('.'),frozen)
    inputs = {SPLIT,FROZEN} | {folder / 'report.json' for folder, *_ in SOURCES} | {folder/(name+'.csv') for folder,name,*_ in SOURCES}
    hashes = {str(p):sha256(p) for p in sorted(inputs)}
    frames = {'train':[],'validation':[]}
    for folder,name,role,domain in SOURCES:
        frames[role].append(read_source(folder,name,role,domain,spec))
    train,val = (pd.concat(frames[r],ignore_index=True) for r in ('train','validation'))
    del frames
    for role,f in [('train',train),('validation',val)]:
        require(tuple(np.bincount(f.label,minlength=2))==EXPECTED[role], f'Unexpected total: {role}')
    t = train.loc[train.domain.eq('IoT-23'),'group']
    v = val.loc[val.domain.eq('IoT-23'),'group']
    require(not set(t)&set(v), 'IoT-23 scenario leakage')
    for group in LABELS:
        t = train.loc[train.domain.eq('CICIoT2023') & train.group.eq(group),'window_start']
        v = val.loc[val.domain.eq('CICIoT2023') & val.group.eq(group),'window_start']
        require(v.min()-(t.max()+5)>=120, f'Temporal guard: {group}')
    counts = {role:f.groupby(['domain','group','label']).size().rename('rows').reset_index().to_dict('records') for role,f in [('train',train),('validation',val)]}
    ws = weight_schemes(train)
    weight_totals = {}
    for key,w in ws.items():
        wframe = train[['domain','group','label']].copy()
        wframe['weight']=w
        weight_totals[key]=wframe.groupby(['domain','group','label']).weight.sum().reset_index().to_dict('records')
    x = np.ascontiguousarray(train[FEATURES].to_numpy(dtype=np.float32)); y=train.label.to_numpy(copy=True)
    xv=np.ascontiguousarray(val[FEATURES].to_numpy(dtype=np.float32)); val=val.drop(columns=FEATURES)
    del train
    print(f'Train {len(y)}; validation {len(val)}; split checks PASS',flush=True)
    output.parent.mkdir(parents=True,exist_ok=True)
    results=[]
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage=Path(tmp)/'result'; stage.mkdir(); (stage/'models').mkdir()
        def record(family,variant,pred,**extra):
            r={'model':family,'variant':variant,**extra,**evaluate(val,pred)}
            results.append(r)
            print(json.dumps({'model':family,'variant':variant,'mean_domain_BA':r['mean_domain_balanced_accuracy'],'by_domain':r['by_domain'], 'model_bytes':extra.get('model_bytes')}),flush=True)
        record('always_attack','dummy',np.ones(len(val),dtype=np.int8))
        for m in models_v2:
            if m['feature_set']!='B': continue
            path=Path(m['path']); family=m['model']
            bundle=joblib.load(path)
            require(bundle['features']==FEATURES and bundle['protocol_encoding']==ENCODING, 'Frozen B schema mismatch')
            with threadpool_limits(limits=2):
                start=perf_counter(); pred=bundle['model'].predict(model_input(xv,family)); elapsed=perf_counter()-start
            record(family,'frozen_v2',pred,model_bytes=path.stat().st_size,prediction_seconds=elapsed,model_sha256=m['sha256'])
        for variant,w in ws.items():
            models=make_models(len(y)); models['lightgbm']=lightgbm.LGBMClassifier(**LGB_PARAMS)
            for family,model in models.items():
                print(f'Training {family} / {variant}',flush=True)
                with warnings.catch_warnings(record=True) as caught, threadpool_limits(limits=2):
                    warnings.simplefilter('always',ConvergenceWarning)
                    start=perf_counter(); fit_model(model,family,model_input(x,family),y,w); fit=perf_counter()-start
                    start=perf_counter(); pred=model.predict(model_input(xv,family)); elapsed=perf_counter()-start
                path=stage/'models'/f'{family}_B_{variant}.joblib'
                joblib.dump({'model':model,'features':FEATURES,'protocol_encoding':ENCODING},path,compress=0)
                record(family,variant,pred,fit_seconds=fit,prediction_seconds=elapsed,model_bytes=path.stat().st_size,
                       model_path=str(path.relative_to(stage)),model_sha256=sha256(path),warnings=[str(a.message) for a in caught],
                       parameters=model.get_params(deep=False) if family!='logistic_regression' else {'scaler':'weighted StandardScaler','classifier':model.named_steps['classifier'].get_params()})
        require(all(sha256(Path(p))==h for p,h in hashes.items()),'Development input changed')
        verify_models(Path('.'),frozen)
        report={'scope':'development only; V2 frozen baseline; B flow features; no final selection',
                'features':FEATURES,'protocol_encoding':ENCODING,'seed':42,
                'versions':{'numpy':np.__version__,'pandas':pd.__version__,'sklearn':sklearn.__version__,'lightgbm':lightgbm.__version__},
                'input_sha256':hashes,'counts':counts,'weight_totals':weight_totals,'results':results}
        (stage/'report.json').write_text(json.dumps(report,indent=2)+'\n')
        flat=[]; details=[]
        for r in results:
            base={k:r[k] for k in ('model','variant','mean_domain_balanced_accuracy')}
            flat.append({**base,'cic_BA':r['by_domain']['CICIoT2023']['balanced_accuracy'],'iot_BA':r['by_domain']['IoT-23']['balanced_accuracy'],
                         'iot_recall':r['by_domain']['IoT-23']['recall'],'iot_fpr':r['by_domain']['IoT-23']['fpr'],
                         'iot_interval_BA':r['iot23_interval_only']['balanced_accuracy'],'model_bytes':r.get('model_bytes')})
            details.extend([{**base,**g} for g in r['by_group']])
        table=pd.DataFrame(flat)
        table.to_csv(stage/'comparison.csv',index=False)
        pd.DataFrame(details).to_csv(stage/'scenario_metrics.csv',index=False)
        require(not output.exists(),'Output already exists')
        os.rename(stage,output)
    print(table.to_string(index=False),flush=True)
    print('Output:',output,flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=ROOT/'v3_supervised_comparison')
    run(parser.parse_args().output)
