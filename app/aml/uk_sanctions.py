"""Official UK/FCDO designations, OGL v3. Exact explicitly labelled crypto identifiers only."""

import csv
import hashlib
import io
import re
from datetime import timedelta
import httpx
from sqlalchemy import select
from app.addresses import normalize_tron
from app.aml.official import labeled, import_snapshot
from app.aml.collectors import lock, sources
from app.aml.models import AMLSource, AMLIndicator, AMLSyncState
from app.timeutil import utcnow

URL = "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv"
MAX_BYTES = 80_000_000
PATTERN = re.compile(
    r"\b(?:USDT|TRON|TRX|TRC20)\s*[:\-]?\s*([T][1-9A-HJ-NP-Za-km-z]{33})\b", re.I
)


def parse(data):
    if not data or len(data) > MAX_BYTES:
        raise ValueError("UK sanctions document too large or empty")
    text = data.decode("utf-8-sig")
    first, separator, body = text.partition("\n")
    if not separator or not first.startswith("Report Date:"):
        raise ValueError("Missing official report date")
    csv.field_size_limit(1_000_000)
    reader = csv.DictReader(io.StringIO(body))
    if not {"Unique ID", "Other Information", "Sanctions Imposed", "Name 6"} <= set(
        reader.fieldnames or []
    ):
        raise ValueError("Unexpected UK sanctions schema")
    entries = {}
    row_count = 0
    for row in reader:
        row_count += 1
        if row_count > 100000:
            raise ValueError("Unexpected row limit")
        if "asset freeze" not in (row.get("Sanctions Imposed") or "").lower():
            continue
        # Only explicit identifier labels / self-associated address declarations in Other Information.
        info = row.get("Other Information") or ""
        candidates = [
            (match.group(1), match.group(0)) for match in PATTERN.finditer(info)
        ]
        for declaration in re.finditer(
            r"(?:following\s+(?:Tron\s+)?crypto(?:\s+wallet)?\s+addresses)\s*:\s*([^\r\n]{0,6000})",
            info,
            re.I,
        ):
            for match in re.finditer(
                r"T[1-9A-HJ-NP-Za-km-z]{33}", declaration.group(1)
            ):
                candidates.append((match.group(), declaration.group(0)[:100]))
        for item in labeled(info):
            entries[(row["Unique ID"], item.network, item.canonical)] = {"address": item.canonical, "network": item.network, "recordId": row["Unique ID"], "entity": " ".join(row.get("Name " + str(i), "") or "" for i in (1,2,3,4,5,6)).strip(), "context": info[:2000], "reference": URL, "reportDate": first.removeprefix("Report Date:").strip()}
        for raw, context in candidates:
            address = normalize_tron(raw)
            if address:
                entries[(row["Unique ID"], address)] = {
                    "address": address, "network": "tronMainnet",
                    "recordId": row["Unique ID"],
                    "entity": " ".join(
                        row.get("Name " + str(i), "") or "" for i in (1, 2, 3, 4, 5, 6)
                    ).strip(),
                    "context": context,
                    "reference": URL,
                    "reportDate": first.removeprefix("Report Date:").strip(),
                }
    if not row_count:
        raise ValueError("Empty UK designations")
    unique = {(e.get("network", "tronMainnet"), e["address"], e["recordId"]): e for e in entries.values()}
    return list(unique.values()), first.removeprefix("Report Date:").strip()


def fetch():
    with httpx.Client(timeout=40, follow_redirects=False) as client:
        with client.stream(
            "GET",
            URL,
            headers={"User-Agent": "ShixpeerWallet public sanctions screening/1.0"},
        ) as response:
            response.raise_for_status()
            data = bytearray()
            for chunk in response.iter_bytes():
                data.extend(chunk)
                if len(data) > MAX_BYTES:
                    raise ValueError("UK sanctions download too large")
            return bytes(data)


def import_data(session, data):
    entries, report_date = parse(data)
    unique = {(e.get("network", "tronMainnet"), e["address"], e["recordId"]): {**e, "network": e.get("network", "tronMainnet")} for e in entries}
    return import_snapshot(session, "uk-sanctions", "UK Sanctions List", URL, "Contains public sector information licensed under the Open Government Licence v3.0.", data, list(unique.values()), {"reportDate": report_date})
