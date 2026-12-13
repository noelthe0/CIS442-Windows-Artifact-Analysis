"""Extract classic Windows EVT records into CSV; never modifies the input files."""
import argparse
import csv
import struct
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter

UTC = timezone.utc
START = datetime(2009, 12, 5, tzinfo=UTC)
END = datetime(2009, 12, 12, tzinfo=UTC)
HEADER = ["Time generated (UTC)", "Time generated (Unix seconds)", "Time written (UTC)",
          "Time written (Unix seconds)", "Within Dec 5-11 UTC", "Original log filename",
          "Extracted evidence filename", "Record number", "Byte offset", "Event ID (low 16 bits)",
          "Event source", "Computer", "Event type", "Category", "Insertion strings (raw event data)"]

def parse_evt(path):
    b = path.read_bytes()
    h = struct.unpack_from("<12I", b)
    if h[0] != 48 or h[1] != 0x654c664c or h[11] != 48:
        raise ValueError(f"{path.name}: invalid EVT header")
    offset, end = h[4], h[5]
    if not 48 <= offset <= end <= len(b):
        raise ValueError(f"{path.name}: wrapped or invalid log; this parser supports contiguous logs only")
    rows = []
    while offset < end:
        length, sig, number, generated, written, event, typ, ns, cat, flags, closing, so, sl, sid, dl, do = struct.unpack_from("<6I4H6I", b, offset)
        if (sig != 0x654c664c or length < 60 or length % 4 or offset+length > end
                or struct.unpack_from("<I", b, offset+length-4)[0] != length):
            raise ValueError(f"{path.name}: invalid record at byte offset {offset}")
        if number != h[7]+len(rows):
            raise ValueError(f"{path.name}: unexpected record number {number}")
        src, machine = b[offset+56:offset+length-4].decode("utf-16le", errors="replace").split("\x00")[:2]
        strings = []
        if ns and 56 <= so < length-4:
            strings = b[offset+so:offset+min(length-4, do if dl and do>so else length-4)].decode("utf-16le", errors="replace").split("\x00")[:ns]
        dt = datetime.fromtimestamp(generated, UTC)
        wt = datetime.fromtimestamp(written, UTC)
        rows.append([dt.strftime("%Y-%m-%d %H:%M:%S"), generated, wt.strftime("%Y-%m-%d %H:%M:%S"), written,
                     "Yes" if START <= dt < END else "No", path.name.split("-", 1)[-1],
                     path.name, number, offset, event & 65535, src, machine,
                     {1:"Error",2:"Warning",4:"Information",8:"Audit success",16:"Audit failure"}.get(typ,str(typ)),
                     cat, " | ".join(strings)])
        offset += length
    expected = h[6]-h[7] if h[7] else 0
    if offset != end or len(rows) != expected:
        raise ValueError(f"{path.name}: record-count mismatch")
    return rows

def safe(value):
    # Prevent spreadsheet formula execution; original evidence is untouched.
    return "'" + value if isinstance(value,str) and value.startswith(("=","+","-","@","\t","\r")) else value

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path, help="Folder containing the three extracted EVT files")
    args = p.parse_args()
    files = sorted(f for f in args.folder.iterdir() if f.is_file() and f.suffix.lower()==".evt")
    if not files:
        p.error("No .Evt files found in the specified folder.")
    rows = []
    for f in files:
        parsed = parse_evt(f)
        print(f"{f.name}: {len(parsed)} records")
        rows.extend(parsed)
    rows.sort(key=lambda r:(r[0],r[6],r[7]))
    week = [r for r in rows if r[4]=="Yes"]
    for name, data in [("Charlie_Event_Logs_All_Records.csv",rows),("Charlie_Event_Logs_Dec05-11_UTC.csv",week)]:
        output = args.folder / name
        with output.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(HEADER)
            writer.writerows([[safe(v) for v in row] for row in data])
        print(f"{output.name}: {len(data)} rows")
    print("Week totals:", dict(Counter(r[5] for r in week)))

if __name__ == "__main__":
    main()
