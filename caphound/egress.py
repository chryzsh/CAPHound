"""Read the tester's map of controlled computers to public egress IPs."""
import csv
import ipaddress
import sys


def load_egress(path: str) -> list:
    """Read a CSV with the header `computer,ip`. Skip bad rows with a warning.
    Raise ValueError when the header lacks one of the two columns."""
    pairs = []
    # utf-8-sig drops the byte order mark that Excel writes for "CSV UTF-8".
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = {"computer", "ip"} - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"{path}: the header must be computer,ip (missing: {', '.join(sorted(missing))})")
        for line_no, row in enumerate(reader, start=2):
            computer = (row.get("computer") or "").strip()
            ip = (row.get("ip") or "").strip()
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                print(f"[!] {path}:{line_no}: bad IP {ip!r}, row skipped", file=sys.stderr)
                continue
            if not computer:
                print(f"[!] {path}:{line_no}: empty computer, row skipped", file=sys.stderr)
                continue
            pairs.append((computer, ip))
    return pairs
