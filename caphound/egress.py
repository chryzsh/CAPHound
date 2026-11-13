"""Read the tester's map of controlled computers to public egress IPs."""
import csv
import ipaddress
import sys


def load_egress(path: str) -> list:
    """Read a CSV with the header `computer,ip`. Skip bad rows with a warning."""
    pairs = []
    with open(path, newline="") as fh:
        for line_no, row in enumerate(csv.DictReader(fh), start=2):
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
