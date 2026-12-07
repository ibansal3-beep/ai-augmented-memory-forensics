"""Evaluate a completed v2 run using its frozen threshold and separately reviewed labels."""
import argparse
import json
from pathlib import Path
from evaluation_v2.metrics import read_rows, evaluate
from evaluation_v2.run import CAPTURE_COLUMNS, check_hash


def evaluate_run(run_dir, capture_file, label_file):
    root = Path(run_dir)
    if (root/'RUN_INCOMPLETE').exists():
        raise ValueError('Incomplete scoring run')
    summary = json.loads((root/'run_summary.json').read_text())
    if summary['status'] != 'scored_not_validated':
        raise ValueError('Unexpected run status')
    for name in ('frozen_model_metadata.json','test_predictions.csv','test_accounting.json','test_unresolved.csv'):
        check_hash(root/name, summary['output_hashes'][name])
    frozen=json.loads((root/'frozen_model_metadata.json').read_text())
    check_hash(capture_file, frozen['capture_manifest_sha256'])
    keys=['capture_id','pid','process_name','process_create_time']
    labels=read_rows(label_file,keys+['ground_truth_label','label_source','evidence_reference','reviewer_id'])
    predictions=read_rows(root/'test_predictions.csv',keys+['anomaly_score','rule_flag'])
    result=evaluate(read_rows(capture_file,CAPTURE_COLUMNS),labels,predictions,frozen['threshold'])
    accounting=json.loads((root/'test_accounting.json').read_text())
    if accounting['joinable'] != len(predictions) or accounting['scored'] != accounting['joinable']+accounting['unresolved']:
        raise ValueError('Test population mismatch')
    result['test_population_accounting']=accounting
    result['label_coverage_all_scored']=result['known_labels']/accounting['scored']
    result['independent_label_quality_externally_audited']=False
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('run-dir','captures','labels','output'):p.add_argument('--'+name,required=True)
    a=p.parse_args()
    result=evaluate_run(a.run_dir,a.captures,a.labels)
    with open(a.output,'x') as f:json.dump(result,f,indent=2,allow_nan=False)

if __name__=='__main__':main()
