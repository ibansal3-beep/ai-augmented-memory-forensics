"""Extend a V2 RedLine reconstruction with recovered network-offset grouping.

Original observations and temporal classifications are preserved. Matching
kernel offsets are provisional object associations, not verified ownership.
"""
import argparse
import copy
import json
from pathlib import Path

DEFAULT_INPUT = Path('reports/redline/evidence_reconstruction_v2.json')
DEFAULT_OUTPUT = Path('reports/redline/evidence_reconstruction_v3.json')


def group_network_records(records):
    """Group valid offsets; never merge records with unknown offsets."""
    groups = {}
    known_offsets = set()
    for index, record in enumerate(records):
        offset = record.get('offset', '')
        try:
            if not isinstance(offset, str) or not offset.strip().lower().startswith('0x'):
                raise ValueError('Not a hexadecimal offset')
            value = int(offset.strip(), 16)
            if value <= 0:
                raise ValueError('Invalid offset')
            key = ('offset', value)
            known_offsets.add(value)
        except (ValueError, TypeError):
            key = ('unknown', index)
        if key not in groups:
            groups[key] = {'offset': offset, 'records': []}
        groups[key]['records'].append(copy.deepcopy(record))

    objects = []
    for group in groups.values():
        observations = group['records']
        objects.append({
            'offset': group['offset'],
            'record_count': len(observations),
            'protocols': sorted({r.get('protocol', '') for r in observations}),
            'temporal_statuses': sorted({r.get('temporal_status', 'UNKNOWN') for r in observations}),
            'multiple_representations': len(observations) > 1,
            'records': observations,
        })
    summary = {
        'raw_records': len(records),
        'distinct_offsets': len(known_offsets),
        'temporally_inconsistent_records': sum(
            r.get('temporal_status') == 'INCONSISTENT' for r in records
        ),
        'objects_with_multiple_representations': sum(
            obj['multiple_representations'] for obj in objects
        ),
    }
    return summary, objects


def reconstruct_v3(report):
    """Return an augmented report without mutating the input report."""
    result = copy.deepcopy(report)
    for item in result['reconstructions']:
        summary, objects = group_network_records(item['network'])
        item['network_summary'] = summary
        item['network_objects'] = objects
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=DEFAULT_INPUT)
    parser.add_argument('--output', type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--overwrite', action='store_true', help='Allow replacement of an existing output file')
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve():
        parser.error('Input and output must be different files.')
    if args.output.exists() and not args.overwrite:
        parser.error('Output already exists. Choose another --output path.')
    report = json.loads(args.input.read_text(encoding='utf-8'))
    result = reconstruct_v3(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('w' if args.overwrite else 'x', encoding='utf-8') as handle:
        json.dump(result, handle, indent=2)
        handle.write('\n')
    print('===== EVIDENCE RECONSTRUCTION V3 =====')
    print('Dataset:', result['dataset'])
    print('Processes reconstructed:', len(result['reconstructions']))
    for item in result['reconstructions']:
        print('\nPID:', item['process']['pid'], '| Process:', item['process']['name'])
        for key, value in item['network_summary'].items():
            print(f'  {key}: {value}')
        for obj in item['network_objects']:
            print(f"  Offset: {obj['offset']} | Records: {obj['record_count']} | Protocols: {', '.join(obj['protocols'])} | Temporal: {', '.join(obj['temporal_statuses'])}")
    print('\nSaved:', args.output)
    print('Note: network associations remain provisional; timing does not verify ownership.')


if __name__ == '__main__':
    main()
