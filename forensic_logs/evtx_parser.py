import argparse
import hashlib
import json
import xml.etree.ElementTree as ET

from pathlib import Path
from collections import Counter
from itertools import islice
from Evtx.Evtx import Evtx

NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for block in iter(lambda: file.read(1048576), b""):
            digest.update(block)

    return digest.hexdigest()


def parse_evtx(input_file, output_file, limit=None):
    input_file = Path(input_file)
    output_file = Path(output_file)

    output_file.parent.mkdir(parents=True, exist_ok=True)

    counts = Counter()
    errors = []
    source_hash = sha256_file(input_file)

    with Evtx(str(input_file)) as log:
        with output_file.open("w", encoding="utf-8") as out:

            records = log.records()

            if limit is not None:
                records = islice(records, limit)

            for index, record in enumerate(records, start=1):
                try:
                    root = ET.fromstring(record.xml())

                    event_id = root.findtext(
                        "e:System/e:EventID", namespaces=NS
                    )

                    record_id = root.findtext(
                        "e:System/e:EventRecordID", namespaces=NS
                    )

                    time_node = root.find(
                        "e:System/e:TimeCreated", NS
                    )

                    timestamp = (
                        time_node.get("SystemTime")
                        if time_node is not None else None
                    )

                    event_data = [
                        {
                            "name": item.get("Name"),
                            "value": item.text
                        }
                        for item in root.findall(
                            "e:EventData/e:Data", NS
                        )
                    ]

                    event = {
                        "source_file": str(input_file),
                        "source_sha256": source_hash,
                        "record_index": index,
                        "event_record_id": record_id,
                        "event_id": event_id,
                        "timestamp": timestamp,
                        "event_data": event_data
                    }

                    out.write(json.dumps(event) + "\n")
                    counts[event_id] += 1

                except Exception as exc:
                    errors.append({
                        "record_index": index,
                        "error": str(exc)
                    })

    summary = {
        "source_file": str(input_file),
        "source_sha256": source_hash,
        "record_limit": limit,
        "parsed_events": sum(counts.values()),
        "parsing_errors": len(errors),
        "event_distribution": dict(counts),
        "errors": errors
    }

    summary_file = output_file.with_suffix(".summary.json")

    summary_file.write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8"
    )

    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--limit", type=int, default=None)

    args = parser.parse_args()

    result = parse_evtx(
        args.input,
        args.output,
        args.limit
    )

    print(json.dumps(result, indent=2))
