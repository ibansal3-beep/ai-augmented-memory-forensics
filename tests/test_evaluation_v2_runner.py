import csv
import tempfile
import unittest
from pathlib import Path
import numpy as np
import pandas as pd
from evaluation_v2.run import (fit_reference, score, load_manifest, CAPTURE_COLUMNS, check_hash, attach_rules)
from forensic_correlation.temporal_alignment import sha256_file
from hybrid_forensics.train_anomaly_model import SELECTED_FEATURES

class TestV2Runner(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)
        self.frame=pd.DataFrame({f:np.arange(10,dtype=float)+i for i,f in enumerate(SELECTED_FEATURES)})
    def tearDown(self):self.tmp.cleanup()
    def test_frozen_threshold_and_imputer(self):
        model, features, threshold=fit_reference(self.frame)
        before=model['imputer'].statistics_.copy()
        test=self.frame.copy();test.iloc[0,0]=np.nan;test.iloc[1,1]=1e6
        scores, flags, missing=score(model, features, threshold, test)
        np.testing.assert_array_equal(before,model['imputer'].statistics_)
        np.testing.assert_array_equal(flags,scores>=threshold)
        self.assertEqual(missing[0],1)
    def test_missing_training_column(self):
        self.frame[SELECTED_FEATURES[0]]=np.nan
        with self.assertRaises(ValueError):fit_reference(self.frame)
    def test_infinite_target(self):
        model, features, threshold=fit_reference(self.frame)
        self.frame.iloc[0,0]=np.inf
        with self.assertRaises(ValueError):score(model,features,threshold,self.frame)
    def test_hash_tampering(self):
        path=self.root/'artifact';path.write_text('original');digest=sha256_file(path)
        check_hash(path,digest);path.write_text('changed')
        with self.assertRaises(ValueError):check_hash(path,digest)
    def test_train_must_be_benign(self):
        path=self.root/'captures.csv'
        with path.open('w',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=CAPTURE_COLUMNS);writer.writeheader()
            for i,stage in enumerate(('train','validation','test'),1):
                writer.writerow(dict(capture_id=stage,execution_id=stage,split=stage,image_sha256=str(i)*64,source_reference='fixture',capture_time='2025-01-01T01:00:00Z',capture_label='malicious'))
        with self.assertRaises(ValueError):load_manifest(path)
    def identity_fixture(self, created='2025-01-01T00:00:00Z'):
        pd.DataFrame([{'PID':1,'ImageFileName':'Test.exe','CreateTime':created}]).to_csv(self.root/'pslist.csv',index=False)
        frame=pd.DataFrame([{'pid':1,'process_name':'test.exe'}])
        report={'memory_capture_utc':'2025-01-01T01:00:00Z','processes':[{'pid':1,'process_name':'test.exe','creation_time':created,'rule_flag':True,'review_status':'indicator_observed'}]}
        return frame,report
    def test_identity_match(self):
        frame,report=self.identity_fixture()
        self.assertEqual(attach_rules(frame,self.root,report,report['memory_capture_utc'])[0][2],'matched_pid_name_creation_time')
    def test_unresolved_timestamp(self):
        frame,report=self.identity_fixture('')
        self.assertEqual(attach_rules(frame,self.root,report,report['memory_capture_utc'])[0][2],'unresolved_creation_time')
    def test_mismatched_timestamp(self):
        frame,report=self.identity_fixture();report['processes'][0]['creation_time']='2025-01-01T00:01:00Z'
        with self.assertRaises(ValueError):attach_rules(frame,self.root,report,report['memory_capture_utc'])

    def test_end_to_end_synthetic(self):
        import json
        from evaluation_v2.run import run
        from evaluation_v2.evaluate_run import evaluate_run
        manifest_rows=[]
        for j,stage in enumerate(('train','validation','test'),1):
            root=self.root/stage;root.mkdir();image=root/'fixture.mem';image.write_bytes(f'synthetic-{j}'.encode())
            created='2025-01-01T00:00:00Z';capture='2025-01-01T01:00:00Z'
            common=[{'PID':i,'Process':f'p{i}.exe'} for i in range(1,5)]
            ps=[{'PID':i,'PPID':0,'ImageFileName':f'p{i}.exe','Offset(V)':hex(i*4096),'Threads':i+j,'Wow64':'False','CreateTime':created} for i in range(1,5)]
            tables={'pslist':ps,'pstree':[dict(p,Path=f'C:\\p{p["PID"]}.exe') for p in ps],
                    'cmdline':[dict(p,Args='example command') for p in common],
                    'dlllist':common,'handles':[dict(p,Type='Process') for p in common],
                    'vadinfo':[dict(p,PrivateMemory='True',Protection='PAGE_EXECUTE_READ') for p in common],
                    'ldrmodules':[{'Pid':p['PID'],'Process':p['Process']} for p in common],
                    'svcscan':[{'PID':1,'State':'SERVICE_RUNNING','Name':'example'}]}
            entries=[]
            for name,rows in tables.items():
                path=root/f'{name}.csv';pd.DataFrame(rows).to_csv(path,index=False)
                entries.append({'filename':path.name,'size_bytes':path.stat().st_size,'sha256':sha256_file(path)})
            mf=root/'artifact_integrity_manifest.csv';pd.DataFrame(entries).to_csv(mf,index=False)
            report={'memory_capture_utc':capture,'memory_processes':4,'eligible_processes':0,'associated_event_count':0,'memory_indicator_regions':1,'priority_processes':1,'priority_processes_associated':0,'priority_associated_events':0,'priority_associated_memory_regions':0,'same_execution_verified':False,'independent_ground_truth_verified':False,'monitoring_completeness_verified':False,'malware_confirmed':False,'source_integrity_verified':True,
                    'processes':[{'memory_pid':i,'memory_image':f'p{i}.exe','memory_creation_time':created,'identity_status':'unmatched','event_association_eligible':False,'malfind_regions':[{'fixture':True}] if i==1 else [],'additional_rwx_regions':[],'event_references':[],'associated_event_count':None,'memory_indicator_count':int(i==1),'malware_confirmed':False} for i in range(1,5)]}
            rp=root/'integrated.json';rp.write_text(json.dumps(report))
            manifest_rows.append(dict(capture_id=stage,execution_id=stage,split=stage,image_sha256=sha256_file(image),source_reference='synthetic fixture',capture_time=capture,capture_label='benign' if stage=='train' else 'malicious',image_path=str(image),memory_dir=str(root),artifact_manifest_sha256=sha256_file(mf),integrated_report=str(rp),integrated_report_sha256=sha256_file(rp)))
        cap=self.root/'captures.csv';pd.DataFrame(manifest_rows).to_csv(cap,index=False)
        out=self.root/'experiment';run(cap,out)
        self.assertFalse((out/'RUN_INCOMPLETE').exists())
        labels=pd.read_csv(out/'test_labels_unreviewed.csv',keep_default_na=False)
        labels.loc[:1,'ground_truth_label']=['malicious','benign']
        for col in ['label_source','evidence_reference','reviewer_id']:labels.loc[:1,col]='synthetic fixture'
        label_path=self.root/'reviewed.csv';labels.to_csv(label_path,index=False)
        result=evaluate_run(out,cap,label_path)
        self.assertEqual(result['known_labels'],2);self.assertEqual(result['test_population_accounting']['scored'],4)
        self.assertEqual(result['metrics']['rules']['recall'],1)
        with (out/'test_predictions.csv').open('a') as f:f.write('changed')
        with self.assertRaises(ValueError):evaluate_run(out,cap,label_path)
