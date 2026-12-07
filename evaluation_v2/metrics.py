"""Evaluate held-out process predictions against independent labels, never capture labels."""
import argparse
import csv
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from sklearn.metrics import (confusion_matrix, roc_auc_score, average_precision_score)


def read_rows(path, columns):
    with open(path, newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        if not set(columns).issubset(reader.fieldnames or []):
            raise ValueError(f'{path}: missing columns {set(columns)-set(reader.fieldnames or [])}')
        rows = list(reader)
    if not rows:
        raise ValueError(f'{path}: no data rows; templates are not evidence')
    return rows


def utc(value):
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('Timestamp must include timezone')
    return dt.astimezone(timezone.utc).isoformat()


def identity(row):
    name = row['process_name'].strip().casefold()
    pid = int(row['pid'])
    if not name or pid < 0:
        raise ValueError('Invalid process identity')
    return row['capture_id'].strip(), pid, name, utc(row['process_create_time'])


def index(rows, key):
    result = {}
    for row in rows:
        k = key(row)
        if not k or k in result:
            raise ValueError(f'Duplicate or empty key: {k}')
        result[k] = row
    return result


def manifest(rows):
    captures = index(rows, lambda r: r['capture_id'].strip())
    groups, hashes = {}, set()
    for capture, row in captures.items():
        group, split = row['execution_id'].strip(), row['split'].strip()
        digest = row['image_sha256'].strip().lower()
        if not group or split not in {'train', 'validation', 'test'} or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ValueError(f'Invalid manifest: {capture}')
        if not row['source_reference'].strip():
            raise ValueError(f'Missing source reference: {capture}')
        utc(row['capture_time'])
        if digest in hashes:
            raise ValueError('Duplicate image SHA-256')
        hashes.add(digest)
        if group in groups and groups[group] != split:
            raise ValueError(f'Execution group crosses partitions: {group}')
        groups[group] = split
    if set(groups.values()) != {'train', 'validation', 'test'}:
        raise ValueError('All three partitions are required')
    return captures


def binary(s):
    if s not in ('0', '1'):
        raise ValueError('rule_flag must be 0 or 1')
    return int(s)


def ratio(a, b):
    return a/b if b else None


def evaluate(captures, labels, predictions, threshold):
    if not math.isfinite(threshold):
        raise ValueError('Threshold must be finite')
    caps = manifest(captures)
    lab = index(labels, identity)
    pred = index(predictions, identity)
    if lab.keys() != pred.keys():
        raise ValueError('Labels and predictions must match exactly; include unknown label rows')
    if {k[0] for k in pred} != {k for k,r in caps.items() if r['split']=='test'}:
        raise ValueError('Predictions must cover all and only test captures')
    actual, scores, rules, ml, hybrid = [], [], [], [], []
    known_by_capture = {k: 0 for k in caps if caps[k]['split']=='test'}
    for k, row in pred.items():
        if utc(row['process_create_time']) > utc(caps[k[0]]['capture_time']):
            raise ValueError(f'Process creation after capture: {k}')
        score = float(row['anomaly_score'])
        if not math.isfinite(score):
            raise ValueError('Nonfinite anomaly score')
        rule = binary(row['rule_flag'])
        flag = int(score >= threshold)
        label = lab[k]['ground_truth_label'].strip().lower()
        if label not in {'malicious','benign','unknown'}:
            raise ValueError(f'Invalid label: {label}')
        if label == 'unknown':
            continue
        if not all(lab[k][f].strip() for f in ('label_source','evidence_reference','reviewer_id')):
            raise ValueError(f'Known label missing supporting metadata: {k}')
        actual.append(int(label=='malicious')); scores.append(score)
        rules.append(rule); ml.append(flag); hybrid.append(int(rule or flag))
        known_by_capture[k[0]] += 1
    result = {'total_processes':len(pred),'known_labels':len(actual),'unknown_labels':len(pred)-len(actual),
              'label_coverage':ratio(len(actual),len(pred)), 'known_by_capture':known_by_capture,
              'frozen_threshold':threshold, 'metrics_scope':'Independently labelled subset only; label quality must be externally audited.'}
    if set(actual) != {0,1}:
        result['metrics'] = None
        result['reason'] = 'Both verified classes required; no discrimination metrics reported.'
        return result
    def metrics(flags):
        tn,fp,fn,tp = map(int,confusion_matrix(actual,flags,labels=[0,1]).ravel())
        return {'tn':tn,'fp':fp,'fn':fn,'tp':tp,'precision':ratio(tp,tp+fp),'recall':ratio(tp,tp+fn),
                'specificity':ratio(tn,tn+fp),'false_positive_rate':ratio(fp,fp+tn),
                'f1':ratio(2*tp,2*tp+fp+fn),'balanced_accuracy':(tp/(tp+fn)+tn/(tn+fp))/2}
    result['metrics']={'rules':metrics(rules),'ml':metrics(ml),'hybrid':metrics(hybrid),
                       'ml_roc_auc':float(roc_auc_score(actual,scores)),
                       'ml_average_precision':float(average_precision_score(actual,scores))}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--captures', required=True)
    parser.add_argument('--labels', required=True)
    parser.add_argument('--predictions', required=True)
    parser.add_argument('--threshold', required=True, type=float, help='Pre-registered frozen threshold, not tuned on test')
    parser.add_argument('--output', required=True)
    a = parser.parse_args()
    keys = ['capture_id','pid','process_name','process_create_time']
    result = evaluate(read_rows(a.captures,['capture_id','execution_id','split','image_sha256','source_reference','capture_time']),
                      read_rows(a.labels,keys+['ground_truth_label','label_source','evidence_reference','reviewer_id']),
                      read_rows(a.predictions,keys+['anomaly_score','rule_flag']),a.threshold)
    with open(a.output,'x',encoding='utf-8') as f:
        json.dump(result,f,indent=2,allow_nan=False)
    print(a.output)

if __name__=='__main__':
    main()
