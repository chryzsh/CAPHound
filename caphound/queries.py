"""Build a BloodHound CE saved-query import bundle from the .cypher files.

BloodHound CE imports a ZIP of JSON files through Explore > Cypher > Saved Queries
> Import, or POST /api/v2/saved-queries/import. Each JSON file holds one query:
{"name": ..., "query": ..., "description": ...}.
"""
import json
import os
import zipfile

QUERY_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "queries")
PREFIX = "CAPHound"


def parse_query(path: str) -> dict:
    """Split a .cypher file into a saved query: leading // lines become the description."""
    stem = os.path.splitext(os.path.basename(path))[0]
    with open(path) as fh:
        lines = fh.read().splitlines()
    comment = []
    while lines and lines[0].lstrip().startswith("//"):
        comment.append(lines.pop(0).lstrip()[2:].strip())
    number, _, rest = stem.partition("-")
    return {
        "name": f"{PREFIX} {number} {rest.replace('-', ' ')}".strip(),
        "query": "\n".join(lines).strip(),
        "description": " ".join(comment),
    }


def build_bundle(query_dir: str, output: str) -> int:
    """Write one JSON file per .cypher file into a ZIP. Return the number of queries."""
    files = sorted(f for f in os.listdir(query_dir) if f.endswith(".cypher"))
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in files:
            saved = parse_query(os.path.join(query_dir, name))
            zf.writestr(os.path.splitext(name)[0] + ".json", json.dumps(saved, indent=2))
    return len(files)
