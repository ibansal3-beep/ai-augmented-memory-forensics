import unittest
from copy import deepcopy
from evaluation_v2.metrics import evaluate

class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.captures = [dict(capture_id=s,execution_id=s,split=s,image_sha256=str(i)*64,source_reference='synthetic',capture_time='2026-01-01T01:00:00Z') for i,s in enumerate(('train','validation','test'),1)]
        self.predictions = [dict(capture_id='test',pid=str(i),process_name='demo.exe',process_create_time='2026-01-01T00:00:00Z',anomaly_score=str(score),rule_flag=rule) for i,score,rule in [(1,.9,'0'),(2,.1,'0'),(3,.8,'1')]]
        self.labels = [dict(r,ground_truth_label=l,label_source='synthetic',evidence_reference='synthetic',reviewer_id='fixture') for r,l in zip(self.predictions,['malicious','benign','unknown'])]
    def run_eval(self): return evaluate(self.captures,self.labels,self.predictions,.5)
    def test_metrics_and_unknown(self):
        result=self.run_eval(); self.assertEqual(result['known_labels'],2); self.assertEqual(result['unknown_labels'],1); self.assertEqual(result['metrics']['ml_roc_auc'],1); self.assertEqual(result['metrics']['rules']['recall'],0)
    def test_no_both_classes(self):
        self.labels[1]['ground_truth_label']='unknown'; self.assertIsNone(self.run_eval()['metrics'])
    def test_group_leakage(self):
        self.captures[2]['execution_id']='train'; self.assertRaises(ValueError,self.run_eval)
    def test_duplicate_hash(self):
        self.captures[2]['image_sha256']=self.captures[0]['image_sha256']; self.assertRaises(ValueError,self.run_eval)
    def test_unmatched(self):
        self.labels.pop(); self.assertRaises(ValueError,self.run_eval)
    def test_missing_evidence(self):
        self.labels[0]['evidence_reference']=''; self.assertRaises(ValueError,self.run_eval)
    def test_duplicate_identity(self):
        self.predictions.append(deepcopy(self.predictions[0])); self.assertRaises(ValueError,self.run_eval)
    def test_future_creation(self):
        self.predictions[0]['process_create_time']=self.labels[0]['process_create_time']='2026-01-01T02:00:00Z'; self.assertRaises(ValueError,self.run_eval)
