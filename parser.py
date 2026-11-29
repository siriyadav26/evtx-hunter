from pathlib import Path
from typing import Iterator, Dict, Any
import xml.etree.ElementTree as ET
import Evtx.Evtx as evtx


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def parse_xml_record(xml_str: str) -> Dict[str, Any]:
    root = ET.fromstring(xml_str)
    record: Dict[str, Any] = {
        "event_id": None,
        "timestamp": None,
        "computer": None,
        "channel": None,
        "record_id": None,
        "event_data": {},
    }

    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag == "EventID" and elem.text and elem.text.isdigit():
            record["event_id"] = int(elem.text)
        elif tag == "TimeCreated":
            record["timestamp"] = elem.attrib.get("SystemTime")
        elif tag == "Computer" and elem.text:
            record["computer"] = elem.text
        elif tag == "Channel" and elem.text:
            record["channel"] = elem.text
        elif tag == "EventRecordID" and elem.text and elem.text.isdigit():
            record["record_id"] = int(elem.text)
        elif tag == "Data":
            name = elem.attrib.get("Name")
            if name:
                record["event_data"][name] = elem.text or ""

    return record


def iter_evtx_records(evtx_path: str | Path) -> Iterator[Dict[str, Any]]:
    path = Path(evtx_path)
    if not path.is_file():
        raise FileNotFoundError(f"EVTX file not found: {path}")

    with evtx.Evtx(str(path)) as log:
        for rec in log.records():
            try:
                yield parse_xml_record(rec.xml())
            except Exception:
                continue


if __name__ == "__main__":
    sample = Path("samples/Security.evtx")
    count = 0
    first_event = None
    for event in iter_evtx_records(sample):
        if first_event is None:
            first_event = event
        count += 1

    print(f"Total parsed records: {count}")
    if first_event:
        print("Sample normalized record:", first_event)
