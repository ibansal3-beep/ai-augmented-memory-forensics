"""Synthetic regression tests for V3 network-object grouping."""
import copy
import unittest

from evidence_reconstruction_v3 import group_network_records, reconstruct_v3


def record(offset='0x1000', protocol='TCPv4', status='CHRONOLOGICALLY_PLAUSIBLE'):
    return {'offset': offset, 'protocol': protocol, 'temporal_status': status,
            'source': 'windows.netscan'}


class TestEvidenceReconstruction(unittest.TestCase):
    def test_01_single_network_object(self):
        records = [record()]
        summary, objects = group_network_records(records)
        self.assertEqual(summary, dict(raw_records=1, distinct_offsets=1,
                                       temporally_inconsistent_records=0,
                                       objects_with_multiple_representations=0))
        self.assertEqual(len(objects), 1)
        self.assertEqual(objects[0]['records'], records)
        self.assertEqual(objects[0]['record_count'], 1)
        self.assertFalse(objects[0]['multiple_representations'])

    def test_02_repeated_kernel_offsets(self):
        records = [record('0x1000', 'UDPv4'), record('0X1000', 'UDPv6')]
        summary, objects = group_network_records(records)
        self.assertEqual(summary['raw_records'], 2)
        self.assertEqual(summary['distinct_offsets'], 1)
        self.assertEqual(summary['objects_with_multiple_representations'], 1)
        self.assertEqual(len(objects), 1)
        self.assertEqual(objects[0]['record_count'], 2)
        self.assertEqual(objects[0]['protocols'], ['UDPv4', 'UDPv6'])
        self.assertTrue(objects[0]['multiple_representations'])
        self.assertEqual(objects[0]['records'], records)

    def test_03_distinct_kernel_offsets(self):
        records = [record('0x1000'), record('0x2000')]
        summary, objects = group_network_records(records)
        self.assertEqual(summary['distinct_offsets'], 2)
        self.assertEqual(summary['objects_with_multiple_representations'], 0)
        self.assertEqual([o['offset'] for o in objects], ['0x1000', '0x2000'])
        self.assertEqual([o['record_count'] for o in objects], [1, 1])

    def test_04_temporal_classifications_preserved(self):
        records = [record(status='INCONSISTENT'), record(status='UNKNOWN'),
                   record('0x2000', status='CHRONOLOGICALLY_PLAUSIBLE'),
                   record('0x3000', status='INCONSISTENT')]
        summary, objects = group_network_records(records)
        self.assertEqual(summary['temporally_inconsistent_records'], 2)
        self.assertEqual(objects[0]['temporal_statuses'], ['INCONSISTENT', 'UNKNOWN'])
        self.assertEqual(objects[1]['temporal_statuses'], ['CHRONOLOGICALLY_PLAUSIBLE'])
        self.assertEqual(objects[2]['temporal_statuses'], ['INCONSISTENT'])
        self.assertEqual([r for o in objects for r in o['records']], records)

    def test_05_missing_and_invalid_offsets_not_merged(self):
        records = [record(''), record(''), record(None), record('N/A'),
                   record('0x0'), record('0xinvalid'), record()]
        del records[0]['offset']
        summary, objects = group_network_records(records)
        self.assertEqual(summary['raw_records'], 7)
        self.assertEqual(summary['distinct_offsets'], 1)
        self.assertEqual(summary['objects_with_multiple_representations'], 0)
        self.assertEqual(len(objects), 7)
        self.assertTrue(all(o['record_count'] == 1 for o in objects))
        self.assertEqual([r for o in objects for r in o['records']], records)

    def test_06_empty_network_records(self):
        summary, objects = group_network_records([])
        self.assertEqual(summary, dict(raw_records=0, distinct_offsets=0,
                                       temporally_inconsistent_records=0,
                                       objects_with_multiple_representations=0))
        self.assertEqual(objects, [])

    def test_07_original_evidence_preserved(self):
        report = {'dataset': 'synthetic', 'findings_reconstructed': 2,
                  'reconstructions': [
                      {'process': {'pid': '1'}, 'finding': {'severity': 'MEDIUM'},
                       'network': [record(), record()]},
                      {'process': {'pid': '2'}, 'network': [record()]}]}
        original = copy.deepcopy(report)
        result = reconstruct_v3(report)
        self.assertEqual(report, original)
        self.assertEqual(result['dataset'], original['dataset'])
        self.assertEqual(result['findings_reconstructed'], 2)
        for before, after in zip(original['reconstructions'], result['reconstructions']):
            self.assertEqual({k: after[k] for k in before}, before)
        self.assertEqual(result['reconstructions'][0]['network_summary']['raw_records'], 2)
        self.assertEqual(result['reconstructions'][1]['network_summary']['raw_records'], 1)
        result['reconstructions'][0]['network_objects'][0]['records'][0]['protocol'] = 'changed'
        self.assertEqual(report, original)
        self.assertEqual(result['reconstructions'][0]['network'], original['reconstructions'][0]['network'])

    def test_08_empty_reconstruction_report(self):
        report = {'dataset': 'synthetic', 'findings_reconstructed': 0, 'reconstructions': []}
        result = reconstruct_v3(report)
        self.assertEqual(result, report)
        self.assertIsNot(result, report)


if __name__ == '__main__':
    unittest.main()
