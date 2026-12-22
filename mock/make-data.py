"""Makes mock/data.json.gz: a small set of the public data files (format 2),
cut from a real snapshot, for `node dev.mjs --mock` and the browser checks.

    python mock/make-data.py <snapshot.db>

Needs the CVEQue library in the Python that runs it (`pip install` it from its
own repository). The set holds the CVEs that the files in mock/ and the three
periods of the first page name, their details, and the products they affect.
The output is one gzip file, {"files": {name: base64}}, so the repository does
not carry hundreds of small files.
"""

import base64
import gzip
import json
import re
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

from cveque_lib import Library, export
from cveque_lib.config import Settings, load_settings

HERE = Path(__file__).resolve().parent
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def main(snapshot):
    work = Path(tempfile.mkdtemp(prefix="cveque-mock-"))
    try:
        data = work / "data"
        data.mkdir()
        small = data / Path(snapshot).name
        (data / "current.txt").write_text(small.name, encoding="utf-8")
        shutil.copyfile(snapshot, small)
        conn = sqlite3.connect(small)
        wanted = set()
        for path in HERE.glob("*.json"):
            if path.name != "dense.json":  # made-up numbers for the picture
                wanted.update(CVE.findall(path.read_text(encoding="utf-8")))
        for (rows,) in conn.execute("SELECT data FROM overview"):
            wanted.update(CVE.findall(rows))
        conn.execute("CREATE TEMP TABLE keep (id TEXT PRIMARY KEY)")
        conn.executemany("INSERT INTO keep VALUES (?)", ((c,) for c in wanted))
        for table, column in (("cves", "id"), ("epss", "id"), ("kev", "id"), ("affects", "cve"),
                              ("source_values", "cve"), ("source_records", "cve")):
            conn.execute(f"DELETE FROM {table} WHERE {column} NOT IN (SELECT id FROM keep)")
        conn.execute("DELETE FROM products WHERE num NOT IN (SELECT DISTINCT product FROM affects)")
        conn.commit()
        conn.close()

        out = work / "out"
        # the test cases of the library are not part of what a page reads
        export._write_cases = lambda *args: None
        Library(Settings(data_dir=data, plugins=load_settings().plugins)).export(out)
        files = {
            path.relative_to(out).as_posix(): base64.b64encode(path.read_bytes()).decode("ascii")
            for path in sorted(out.rglob("*"))
            if path.is_file() and path.suffix != ".gz"
        }
        raw = json.dumps({"files": files}, separators=(",", ":")).encode("ascii")
        packed = gzip.compress(raw, 9, mtime=0)
        (HERE / "data.json.gz").write_bytes(packed)
        print(f"{len(files)} files, {len(wanted)} CVEs named, {len(packed)} bytes")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main(sys.argv[1])
