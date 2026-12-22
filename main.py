import argparse
import concurrent.futures
import csv
import json
import socket
from datetime import datetime
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path

import dns.exception
import dns.resolver
import urllib3
from ipwhois import IPWhois
from tqdm import tqdm

# Certificates are deliberately not verified: we only care whether a host answers.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

FLAGGED = ("Inactive", "Dangling CNAME")


def read_subdomains(file_path):
    """Return unique hostnames, ignoring blank lines, comments, schemes and paths."""
    names = {}
    with open(file_path, encoding="utf-8-sig") as f:
        for line in f:
            name = line.split("#")[0].strip().lower()
            name = name.split("://")[-1].split("/")[0].split(":")[0].rstrip(".")
            if name:
                names[name] = None  # dict keeps the file's order
    return list(names)


def get_cname_chain(name, resolver):
    chain = []
    for _ in range(10):  # guards against CNAME loops
        try:
            answer = resolver.resolve(name, "CNAME")
        except dns.exception.DNSException:
            break
        name = answer[0].target.to_text().rstrip(".")
        chain.append(name)
    return chain


def check_ip(ip, host, timeout):
    """Probe ports 80 and 443 on this IP, sending the subdomain as Host and SNI."""
    open_ports = []
    for scheme, port in (("http", 80), ("https", 443)):
        try:
            socket.create_connection((ip, port), timeout=timeout).close()
        except OSError:
            continue
        open_ports.append(str(port))

        if scheme == "http":
            pool = urllib3.HTTPConnectionPool(ip, port)
        else:
            pool = urllib3.HTTPSConnectionPool(
                ip, port, server_hostname=host,
                cert_reqs="CERT_NONE", assert_hostname=False)
        try:
            with pool:
                response = pool.request(
                    "GET", "/", headers={"Host": host}, timeout=timeout,
                    retries=False, redirect=False, preload_content=False)
                response.close()  # status only, no body download
            return f"Active ({scheme.upper()} {response.status})"
        except (urllib3.exceptions.HTTPError, OSError):
            pass  # port is open but did not speak HTTP; try the next one

    if open_ports:
        return f"Active (port {'/'.join(open_ports)} open, no HTTP response)"
    return "Inactive"


@lru_cache(maxsize=None)
def get_whois_info(ip):
    try:
        results = IPWhois(ip).lookup_rdap(depth=1)
        return json.dumps({
            "asn_description": results.get("asn_description"),
            "country": results.get("asn_country_code"),
            "org": (results.get("network") or {}).get("name"),
        })
    except Exception as e:
        return f"Whois lookup failed: {e}"


def check_subdomain(subdomain, resolver, timeout):
    """Return rows of (subdomain, ip, status, whois_info, cname_chain)."""
    try:
        cnames = get_cname_chain(subdomain, resolver)
        chain = " -> ".join(cnames)
        try:
            answers = resolver.resolve(subdomain, "A")
        except dns.resolver.NXDOMAIN:
            status = "Dangling CNAME" if cnames else "No such domain"
            return [(subdomain, "N/A", status, "", chain)]
        except dns.resolver.NoAnswer:
            return [(subdomain, "N/A", "No A record", "", chain)]

        rows = []
        for rdata in answers:
            ip = rdata.to_text()
            if not ip_address(ip).is_global:
                rows.append((subdomain, ip, "Non-public IP (not probed)", "", chain))
                continue
            status = check_ip(ip, subdomain, timeout)
            whois_info = get_whois_info(ip) if status == "Inactive" else ""
            rows.append((subdomain, ip, status, whois_info, chain))
        return rows
    except Exception as e:
        return [(subdomain, "N/A", f"Error - {e}", "", "")]


def main(subdomain_file, output_file, workers=30, timeout=5.0, save_all=False):
    subdomains = read_subdomains(subdomain_file)
    if not subdomains:
        print("No subdomains found in the file.")
        return

    print(f"Checking {len(subdomains)} unique subdomains...")

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout

    saved = errors = 0
    # Rows are written as they arrive, so an interrupted scan keeps its results.
    with open(output_file, "w", newline="", encoding="utf-8") as f, \
            concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        writer = csv.writer(f)
        writer.writerow(["Subdomain", "IP", "Status", "Whois Info",
                         "Timestamp", "CNAME"])
        futures = [executor.submit(check_subdomain, name, resolver, timeout)
                   for name in subdomains]
        try:
            for future in tqdm(concurrent.futures.as_completed(futures),
                               total=len(futures)):
                for subdomain, ip, status, whois_info, chain in future.result():
                    flagged = status in FLAGGED
                    errors += status.startswith("Error")
                    if flagged:
                        tqdm.write(f"Potential stale record: {subdomain}: {ip} ({status})")
                    if flagged or save_all:
                        writer.writerow([subdomain, ip, status, whois_info,
                                         datetime.now().isoformat(), chain])
                        f.flush()
                        saved += 1
        except KeyboardInterrupt:
            for future in futures:
                future.cancel()
            print("\nInterrupted; partial results kept.")

    print(f"Wrote {saved} records to {output_file}")
    if errors:
        print(f"{errors} lookups failed. Run with --all to see which ones.")


def positive(number_type):
    def parse(text):
        value = number_type(text)
        if value <= 0:
            raise argparse.ArgumentTypeError("must be greater than 0")
        return value
    return parse


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Check for stale DNS A records and dangling CNAMEs")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "input_file", nargs="?",
        help="File of full subdomain names, one per line")
    source.add_argument(
        "-f", "--file", help="Same as input_file, given as an option")
    parser.add_argument("-o", "--output", default="stale_records.csv",
                        help="Output CSV path (default: stale_records.csv)")
    parser.add_argument("-w", "--workers", type=positive(int), default=30,
                        help="Subdomains checked in parallel (default: 30)")
    parser.add_argument("-t", "--timeout", type=positive(float), default=5.0,
                        help="Network timeout in seconds (default: 5)")
    parser.add_argument("--all", action="store_true",
                        help="Save every result, not only potential stale records")
    args = parser.parse_args()

    path = Path(args.file or args.input_file).expanduser()
    if not path.is_file() and path.name == str(path):
        path = Path(__file__).parent / path  # bare name: try the script's folder
    if not path.is_file():
        parser.error(f"input file not found: {args.file or args.input_file}")

    main(path, args.output, args.workers, args.timeout, args.all)
