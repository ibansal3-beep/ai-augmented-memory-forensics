"""New capture-separated experiment; no changes to the preserved hybrid_v1 pipeline.
Run on trusted local inputs. This program never loads a serialized external model.
"""
import argparse
import json
import re
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from evaluation_v2.metrics import manifest, read_rows, utc
from forensic_correlation.normalization import normalize_image, normalize_timestamp
from forensic_correlation.temporal_alignment import sha256_file
from hybrid_forensics.process_features import extract_features
from hybrid_forensics.feature_quality import audit_features
from hybrid_forensics.train_anomaly_model import SELECTED_FEATURES
from hybrid_forensics.rules_baseline import evaluate_baseline

CAPTURE_COLUMNS = ['capture_id','execution_id','split','image_sha256','source_reference','capture_time',
                   'capture_label','image_path','memory_dir','artifact_manifest_sha256','integrated_report','integrated_report_sha256']


def check_hash(path, expected):
    if not re.fullmatch(r'[0-9a-f]{64}', expected) or sha256_file(path) != expected:
        raise ValueError(f'Integrity mismatch: {path}')
    return expected


def load_manifest(path):
    rows = read_rows(path, CAPTURE_COLUMNS)
    captures = manifest(rows)
    for name, row in captures.items():
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,79}', name):
            raise ValueError(f'Unsafe capture identifier: {name}')
        if row['capture_label'] not in {'benign','malicious','unknown'}:
            raise ValueError(f'Invalid capture label: {name}')
        if row['split'] == 'train' and row['capture_label'] != 'benign':
            raise ValueError('Only benign reference captures may be used for fitting')
    return captures


def fit_reference(frame):
    selected = list(SELECTED_FEATURES)
    X = frame[selected].apply(pd.to_numeric, errors='raise')
    if len(X) < 2 or np.isinf(X.to_numpy()).any() or X.isna().all().any():
        raise ValueError('Invalid or entirely missing reference features')
    pipeline = Pipeline([('imputer',SimpleImputer(strategy='median')),
                         ('model',IsolationForest(n_estimators=200, contamination='auto', random_state=42, n_jobs=1))])
    pipeline.fit(X)
    threshold = float(np.quantile(-pipeline.score_samples(X), .95))
    return pipeline, selected, threshold


def score(pipeline, selected, threshold, frame):
    X = frame[selected].apply(pd.to_numeric, errors='raise')
    if np.isinf(X.to_numpy()).any():
        raise ValueError('Infinite target feature')
    scores = -pipeline.score_samples(X)
    if not np.isfinite(scores).all():
        raise ValueError('Invalid anomaly scores')
    return scores, scores >= threshold, X.isna().sum(axis=1).to_numpy()


def source_path(base, value):
    p = Path(value)
    return p if p.is_absolute() else base / p


def capture_features(row, base, output):
    root = source_path(base, row['memory_dir'])
    image = source_path(base, row['image_path'])
    check_hash(image, row['image_sha256'])
    check_hash(root / 'artifact_integrity_manifest.csv', row['artifact_manifest_sha256'])
    frame, metadata = extract_features(root)
    features = output / 'features.csv'
    metadata_path = output / 'feature_metadata.json'
    frame.to_csv(features, index=False)
    metadata_path.write_text(json.dumps(metadata, indent=2))
    quality = audit_features(features, metadata_path)
    if not quality['quality_checks_passed']:
        raise ValueError('Feature audit failed')
    (output / 'feature_quality.json').write_text(json.dumps(quality, indent=2))
    check_hash(root / 'artifact_integrity_manifest.csv', row['artifact_manifest_sha256'])
    return frame, root, sha256_file(features)


def attach_rules(frame, root, report, capture_time):
    if utc(report['memory_capture_utc']) != utc(capture_time):
        raise ValueError('Integrated report capture timestamp mismatch')
    pslist = pd.read_csv(root / 'pslist.csv', dtype=str, keep_default_na=False)
    identities = {}
    for p in pslist.to_dict('records'):
        pid = int(p['PID'])
        created = normalize_timestamp(p['CreateTime'])
        # No guessed timestamp for ambiguous or missing process identities.
        identities[pid] = (normalize_image(p['ImageFileName']), created.isoformat() if created is not None else '')
    rules = {int(r['pid']):r for r in report['processes']}
    if set(rules) != set(frame['pid']) or set(identities) != set(frame['pid']):
        raise ValueError('Process inventories disagree')
    out = []
    for p in frame.to_dict('records'):
        pid = int(p['pid']); r = rules[pid]; name, created = identities[pid]
        rtime = normalize_timestamp(r['creation_time'])
        if name != normalize_image(p['process_name']) or name != normalize_image(r['process_name']):
            raise ValueError(f'Process name mismatch: {pid}')
        if not created or rtime is None:
            # Preserve score, but do not invent an identity or silently count it as benign.
            status = 'unresolved_creation_time'
        elif utc(created) != utc(rtime.isoformat()) or utc(created) > utc(capture_time):
            raise ValueError(f'Process creation time mismatch: {pid}')
        else:
            status = 'matched_pid_name_creation_time'
        if not isinstance(r['rule_flag'], bool):
            raise ValueError('Invalid rule flag')
        out.append((created, int(r['rule_flag']), status, r['review_status']))
    return out


def run(manifest_path, output):
    manifest_path = Path(manifest_path).resolve(); base = manifest_path.parent
    manifest_hash = sha256_file(manifest_path)
    captures = load_manifest(manifest_path)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    (output / 'RUN_INCOMPLETE').touch()
    started = time.perf_counter()
    frames = {}; roots = {}; digests = {}; reports = {}
    # Freeze using reference captures BEFORE opening validation or test features.
    for stage in ('train','validation','test'):
        for key, row in captures.items():
            if row['split'] != stage: continue
            dest = output / key; dest.mkdir()
            frame, root, digest = capture_features(row, base, dest)
            if digest in digests.values():
                raise ValueError('Duplicate extracted feature CSV across captures')
            frames[key] = frame; roots[key] = root; digests[key] = digest
            if stage != 'train':
                report_path = source_path(base, row['integrated_report'])
                check_hash(report_path, row['integrated_report_sha256'])
                reports[key] = evaluate_baseline(report_path)
                check_hash(report_path, row['integrated_report_sha256'])
        if stage == 'train':
            train = pd.concat(list(frames.values()), ignore_index=True)
            pipeline, selected, threshold = fit_reference(train)
            joblib.dump(pipeline, output / 'local_model.joblib')
            frozen = {'selected_features':selected,'threshold':threshold,'threshold_policy':'reference-only 95th percentile',
                      'sklearn_version':sklearn.__version__,'seed':42,'estimators':200,
                      'training_capture_ids':list(frames),'training_feature_sha256':dict(digests),
                      'training_processes':len(train),'model_sha256':sha256_file(output / 'local_model.joblib'),
                      'capture_manifest_sha256':manifest_hash}
            (output / 'frozen_model_metadata.json').write_text(json.dumps(frozen, indent=2))
    for stage in ('validation','test'):
        predictions=[]; unresolved=[]
        for key, row in captures.items():
            if row['split'] != stage: continue
            frame=frames[key]
            values, flags, missing=score(pipeline, selected, threshold, frame)
            attached=attach_rules(frame, roots[key], reports[key], row['capture_time'])
            # Reverify inputs used for the identity join.
            expected=json.loads((output/key/'feature_metadata.json').read_text())['input_sha256']['pslist']
            check_hash(roots[key]/'pslist.csv', expected)
            for i,p in enumerate(frame.to_dict('records')):
                created, rule, status, review = attached[i]
                prediction={'capture_id':key,'pid':int(p['pid']),'process_name':p['process_name'],
                            'process_create_time':created,'process_offset':p['process_offset'],
                            'anomaly_score':float(values[i]),'rule_flag':rule,'ml_flag':int(flags[i]),
                            'hybrid_flag':int(rule or flags[i]),'missing_selected_features':int(missing[i]),
                            'identity_status':status,'rule_review_status':review}
                if status.startswith('unresolved'):
                    unresolved.append(prediction)
                else:
                    predictions.append(prediction)
        columns=['capture_id','pid','process_name','process_create_time','process_offset','anomaly_score','rule_flag','ml_flag','hybrid_flag','missing_selected_features','identity_status','rule_review_status']
        pd.DataFrame(predictions,columns=columns).to_csv(output/f'{stage}_predictions.csv',index=False)
        pd.DataFrame(unresolved,columns=columns).to_csv(output/f'{stage}_unresolved.csv',index=False)
        (output/f'{stage}_accounting.json').write_text(json.dumps({'scored':len(predictions)+len(unresolved),'joinable':len(predictions),'unresolved':len(unresolved)},indent=2))
        # Blank labels deliberately: a separate independent reviewer must supply evidence.
        pd.DataFrame([{k:p[k] for k in ['capture_id','pid','process_name','process_create_time']} | {'ground_truth_label':'unknown','label_source':'','evidence_reference':'','reviewer_id':''} for p in predictions],columns=['capture_id','pid','process_name','process_create_time','ground_truth_label','label_source','evidence_reference','reviewer_id']).to_csv(output/f'{stage}_labels_unreviewed.csv',index=False)
    check_hash(manifest_path, manifest_hash)
    (output/'run_summary.json').write_text(json.dumps({'output_hashes':{p.name:sha256_file(p) for p in output.iterdir() if p.is_file() and p.name != 'RUN_INCOMPLETE'},'status':'scored_not_validated','elapsed_seconds':time.perf_counter()-started,'capture_count':len(captures),'feature_hashes':digests,'independent_ground_truth_verified':False,'test_metrics_calculated':False},indent=2))
    (output/'RUN_INCOMPLETE').unlink()


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--captures',required=True); p.add_argument('--output',required=True); args=p.parse_args()
    run(args.captures,args.output)

if __name__=='__main__': main()
