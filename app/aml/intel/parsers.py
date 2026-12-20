"""Conservative public-source parsers. Extraction is distinct from validation/enforcement."""

import csv, io, json, re
from dataclasses import dataclass, field
from datetime import datetime, timezone
import xml.etree.ElementTree as ET
from bs4 import BeautifulSoup
from .normalize import normalize

VERSION = "intel-parsers-2"
B58 = "1-9A-HJ-NP-Za-km-z"
PATTERNS = {
    "tronMainnet": re.compile(
        r"(?<!\w)T[" + B58 + r"]{33}(?!\w)|(?<!\w)41[0-9a-fA-F]{40}(?!\w)"
    ),
    "ethereum": re.compile(r"(?<!\w)0x[0-9a-fA-F]{40}(?!\w)"),
    "bitcoin": re.compile(
        r"(?<!\w)(?:bc1[ac-hj-np-z02-9]{11,87}|[13][" + B58 + r"]{25,34})(?!\w)"
    ),
    "solana": re.compile(r"(?<!\w)[" + B58 + r"]{32,44}(?!\w)"),
}


@dataclass
class Record:
    network: str
    address: str
    external_id: str
    category: str
    entity: str = ""
    evidence: dict = field(default_factory=dict)
    review: bool = False
    valid_until: datetime | None = None


@dataclass
class Parsed:
    records: list[Record] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    rows: int = 0
    metadata: dict = field(default_factory=dict)


def candidates(text, networks):
    for network in networks:
        try:
            yield normalize(network, text.strip())
            return
        except ValueError:
            pass
    text = text.replace("\u200b", "").replace("\ufeff", "")
    for network in networks:
        pattern = PATTERNS.get(network)
        if pattern is None:
            continue
        for match in pattern.finditer(text):
            try:
                yield normalize(network, match.group())
            except ValueError:
                continue


def xml(data):
    if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise ValueError("xml_entities_forbidden")
    root = ET.fromstring(data)
    for el in root.iter():
        el.tag = el.tag.rsplit("}", 1)[-1]
    return root


def ofac(data):
    root = xml(data)
    if root.tag != "sdnList":
        raise ValueError("ofac_schema")
    result = Parsed()
    for row in root.findall("sdnEntry"):
        result.rows += 1
        uid = row.findtext("uid")
        if not uid:
            raise ValueError("ofac_missing_uid")
        entity = " ".join(
            filter(None, [row.findtext("firstName"), row.findtext("lastName")])
        )
        for item in row.findall("./idList/id"):
            kind = item.findtext("idType") or ""
            raw = item.findtext("idNumber") or ""
            if "digital currency address" not in kind.lower():
                continue
            suffix = kind.upper().split("-")[-1].strip()
            networks = {
                "TRX": ["tronMainnet"],
                "ETH": ["ethereum"],
                "XBT": ["bitcoin"],
                "BTC": ["bitcoin"],
                "SOL": ["solana"],
                "USDT": ["tronMainnet", "ethereum"],
            }.get(suffix, [])
            found = list(candidates(raw, networks))
            if not found:
                result.rejected.append(
                    {
                        "reason": "unsupported_or_invalid_digital_identifier",
                        "recordId": uid,
                        "fieldType": kind,
                    }
                )
            for i in found:
                result.records.append(
                    Record(
                        i.network,
                        i.canonical,
                        uid,
                        "sanctions",
                        entity,
                        {"uid": uid, "originalField": kind, "originalValue": raw},
                    )
                )
    if not result.rows:
        raise ValueError("ofac_empty_schema")
    result.metadata["publisherHashVerified"] = False
    return result


def uk(data):
    result = Parsed()
    if data.lstrip().startswith(b"<"):
        root = xml(data)
        # UK XML field variants are deliberately explicit; unsupported structures fail closed.
        rows = root.findall(".//Designation")
        if not rows:
            raise ValueError("uk_xml_schema")
        values = [
            {
                "Unique ID": r.findtext("UniqueID") or r.findtext("UniqueId"),
                "Other Information": r.findtext("OtherInformation") or "",
                "Sanctions Imposed": " ".join(
                    x.text or "" for x in r.findall(".//SanctionsImposed")
                ),
                "Name 6": r.findtext(".//Name6") or "",
            }
            for r in rows
        ]
    else:
        text = data.decode("utf-8-sig")
        first, sep, body = text.partition("\n")
        if not sep or not first.startswith("Report Date:"):
            raise ValueError("uk_report_date")
        csv.field_size_limit(1_000_000)
        reader = csv.DictReader(io.StringIO(body))
        if not {"Unique ID", "Other Information", "Sanctions Imposed"} <= set(
            reader.fieldnames or []
        ):
            raise ValueError("uk_schema")
        values = reader
        result.metadata["reportDate"] = first.partition(":")[2].strip()
    from app.aml.uk_sanctions import PATTERN

    for row in values:
        result.rows += 1
        if "asset freeze" not in (row.get("Sanctions Imposed") or "").lower():
            continue
        uid = row.get("Unique ID")
        if not uid:
            raise ValueError("uk_missing_id")
        info = row.get("Other Information") or ""
        # Only explicitly labelled crypto fields, never passport/street addresses/reasons text.
        sections = [m.group() for m in PATTERN.finditer(info)]
        sections += [
            m.group()
            for m in re.finditer(
                r"(?:BTC|XBT|ETH|Bitcoin|Ethereum)\s*(?:address)?\s*[:\-]\s*\S+",
                info,
                re.I,
            )
        ]
        sections += [
            m.group()
            for m in re.finditer(
                r"following\s+(?:Tron\s+)?crypto(?:\s+wallet)?\s+addresses\s*:\s*[^\r\n]{0,6000}",
                info,
                re.I,
            )
        ]
        entity = " ".join(
            row.get("Name " + str(i), "") or "" for i in range(1, 7)
        ).strip()
        for section in sections:
            for ident in candidates(section, ["tronMainnet", "ethereum", "bitcoin"]):
                result.records.append(
                    Record(
                        ident.network,
                        ident.canonical,
                        uid,
                        "sanctions",
                        entity,
                        {
                            "uniqueId": uid,
                            "originalField": "Other Information",
                            "excerpt": section[:700],
                        },
                    )
                )
    if not result.rows:
        raise ValueError("uk_empty")
    return result


def nbctf_export(data):
    rows = csv.DictReader(io.StringIO(data.decode("utf-8-sig").lstrip("\ufeff")))
    required = {
        "Name en",
        "Order Type",
        "Order Number",
        "Order Date",
        "Validity Date",
        "Is Canceled",
        "Is Hidden",
        "Is Correction Version",
        "Assets",
    }
    if not required <= set(rows.fieldnames or []):
        raise ValueError("nbctf_export_schema")
    result = Parsed(metadata={"format": "official-crypto-order-export"})
    for row in rows:
        result.rows += 1
        if (
            None in row
            or any(value is None for value in row.values())
            or any(
                row[k] not in ("True", "False")
                for k in ("Is Canceled", "Is Hidden", "Is Correction Version")
            )
        ):
            raise ValueError("nbctf_export_row_schema")
        if row["Is Canceled"] == "True" or row["Is Hidden"] == "True":
            continue  # Full refresh withdraws prior active assertions, retaining their history.
        kind = (row["Order Type"].split() or [""])[0]
        number = row["Order Number"].strip()
        order = kind + " " + number
        if kind not in ("ASO", "FO") or not re.fullmatch(r"\d{1,3}/\d{2,4}", number):
            result.rejected.append({"reason": "uncertain_order", "row": result.rows})
            continue
        try:
            valid = datetime.strptime(row["Validity Date"], "%Y-%m-%d").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            valid = None
        # Crypto-order assets also contain numerical customer IDs. Validate identities only;
        # never scan names/descriptions or interpret a customer ID as a blockchain address.
        for part in row["Assets"].split("-------------"):
            value = part.strip().removeprefix("Name:").strip()
            if not value:
                continue
            found = list(candidates(value, ["tronMainnet", "ethereum", "bitcoin"]))
            if not found and not value.isdecimal():
                result.rejected.append(
                    {
                        "reason": "unrecognized_crypto_asset",
                        "orderId": order,
                        "excerpt": value[:150],
                    }
                )
            for ident in found:
                result.records.append(
                    Record(
                        ident.network,
                        ident.canonical,
                        order,
                        "government_seizure",
                        evidence={
                            "orderId": order,
                            "orderDate": row["Order Date"],
                            "originalField": "Assets",
                            "excerpt": value[:500],
                            "correctionVersion": row["Is Correction Version"] == "True",
                            "networkScopeUnspecified": ident.network == "ethereum",
                        },
                        # A bare 0x identity does not establish Ethereum vs another EVM
                        # chain or a chain-independent legal scope. Confirm it manually.
                        review=valid is None
                        or row["Is Correction Version"] == "True"
                        or ident.network == "ethereum",
                        valid_until=valid,
                    )
                )
    return result


def nbctf(data):
    if (
        data.decode("utf-8-sig", errors="replace")
        .lstrip("\ufeff")
        .startswith("Name he,Name ar,Name en,")
    ):
        return nbctf_export(data)
    soup = BeautifulSoup(data, "html.parser")
    result = Parsed()
    order_dates = {}
    for tr in soup.find_all("tr"):
        text = tr.get_text(" ", strip=True).replace("\u200b", "")
        order = re.search(r"(?:ASO|FO)\s*[-–]?\s*\d+\s*/\s*\d+", text, re.I)
        dates = re.findall(r"\b\d{2}\.\d{2}\.\d{4}\b", text)
        if order and dates:
            try:
                order_dates[re.sub(r"\s+", "", order.group())] = datetime.strptime(
                    dates[-1], "%d.%m.%Y"
                ).replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    recognized = False
    for table in soup.find_all("table"):
        if not re.search(
            r"virtual\s+currency\s+address|wallet\s+address",
            table.get_text(" ", strip=True),
            re.I,
        ):
            continue
        recognized = True
        order = None
        carry = {}
        header = None
        for tr in table.find_all("tr"):
            cells = tr.find_all(["th", "td"], recursive=False)
            if not cells:
                continue
            texts = [c.get_text(" ", strip=True).replace("\u200b", "") for c in cells]
            if any(
                re.search(r"virtual\s+currency\s+address|wallet\s+address", x, re.I)
                for x in texts
            ):
                header = next(
                    i
                    for i, x in enumerate(texts)
                    if re.search(
                        r"virtual\s+currency\s+address|wallet\s+address", x, re.I
                    )
                )
                continue
            expanded = []
            col = 0
            for cell in cells:
                while col in carry:
                    text, left = carry[col]
                    expanded.append(text)
                    if left <= 1:
                        del carry[col]
                    else:
                        carry[col] = (text, left - 1)
                    col += 1
                text = cell.get_text(" ", strip=True).replace("\u200b", "")
                expanded.append(text)
                if int(cell.get("rowspan", 1)) > 1:
                    carry[col] = (text, int(cell["rowspan"]) - 1)
                col += 1
            full = " ".join(expanded)
            match = re.search(r"(?:ASO|FO)\s*[-–]?\s*\d+\s*/\s*\d+", full, re.I)
            if match:
                order = re.sub(r"\s+", "", match.group())
            if header is None or len(expanded) <= header:
                continue
            result.rows += 1
            text = expanded[header]
            for ident in candidates(text, ["tronMainnet", "ethereum", "bitcoin"]):
                valid = order_dates.get(order)
                result.records.append(
                    Record(
                        ident.network,
                        ident.canonical,
                        order or "uncertain-order",
                        "government_seizure",
                        "",
                        {
                            "orderId": order,
                            "originalField": "Virtual currency address / User ID",
                            "excerpt": text[:500],
                        },
                        review=not (order and valid),
                        valid_until=valid,
                    )
                )
    if not recognized:
        raise ValueError("nbctf_wallet_table_missing")
    return result


def japan(data):
    if data.startswith(b"PK"):
        from openpyxl import load_workbook

        book = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        rows = book.active.iter_rows(values_only=True)
    else:
        for encoding in ("utf-8-sig", "cp932"):
            try:
                text = data.decode(encoding)
                break
            except UnicodeError:
                continue
        else:
            raise ValueError("japan_encoding")
        rows = csv.reader(io.StringIO(text))
    result = Parsed()
    saw_schema = False
    for values in rows:
        texts = [str(v or "") for v in values]
        row = " ".join(texts)
        if "その他" in row or "氏名" in row or "名称" in row:
            saw_schema = True
        result.rows += 1
        for original_field in texts:
            for mark in re.finditer(
                r"(?:暗号資産アドレス|暗号資産のアドレス|crypto.asset\s+address)\s*[：:]?\s*([^\r\n]{1,50000})",
                original_field,
                re.I,
            ):
                found = list(
                    candidates(
                        mark.group(1), ["tronMainnet", "ethereum", "bitcoin", "solana"]
                    )
                )
                if not found:
                    result.rejected.append(
                        {"reason": "invalid_explicit_crypto_marker", "row": result.rows}
                    )
                for ident in found:
                    result.records.append(
                        Record(
                            ident.network,
                            ident.canonical,
                            (
                                texts[1]
                                if len(texts) > 1 and texts[1].strip()
                                else "row-" + str(result.rows)
                            )[:256],
                            "sanctions",
                            texts[6] if len(texts) > 6 else "",
                            {
                                "originalField": "暗号資産アドレス",
                                "excerpt": mark.group()[:800],
                            },
                        )
                    )
    if not saw_schema or not result.rows:
        raise ValueError("japan_schema")
    return result


def fbi(data):
    soup = BeautifulSoup(data, "html.parser")
    root = (
        soup.select_one("#parent-fieldname-text") or soup.select_one("article") or soup
    )
    result = Parsed(rows=1)
    heading = ""
    for node in root.find_all(["h1", "h2", "h3", "h4", "p", "li", "pre", "td"]):
        text = node.get_text(" ", strip=True)
        if node.name in ("h1", "h2", "h3", "h4"):
            heading = ""
        if re.search(
            r"(?:BTC|Bitcoin|ETH|Ethereum|TRON|TRX|SOL|Solana)\s+(?:wallet\s+)?addresses",
            text,
            re.I,
        ):
            heading = text
        networks = []
        for words, n in [
            ("bitcoin|btc", "bitcoin"),
            ("ethereum|eth", "ethereum"),
            ("tron|trx", "tronMainnet"),
            ("solana|sol", "solana"),
        ]:
            if re.search(r"\b(" + words + r")\b", heading, re.I):
                networks.append(n)
        if not networks:
            continue
        for ident in candidates(text, networks):
            result.records.append(
                Record(
                    ident.network,
                    ident.canonical,
                    ident.canonical,
                    "official_stolen_funds_alert",
                    "",
                    {"section": heading[:300], "excerpt": text[:500]},
                    review=True,
                )
            )
    if not soup.find(["h1", "article"]):
        raise ValueError("fbi_schema")
    return result


def ransomwhere(data):
    body = json.loads(data)
    rows = body.get("result") if isinstance(body, dict) else None
    if not isinstance(rows, list) or not rows:
        raise ValueError("ransomwhere_schema")
    result = Parsed(
        rows=len(rows),
        metadata={
            "publicationDelayDays": 90,
            "attribution": "Jack Cable, Ransomwhere dataset; DOI 10.5281/zenodo.6512122",
        },
    )
    for row in rows:
        try:
            ident = normalize("bitcoin", row["address"])
        except (ValueError, KeyError):
            result.rejected.append({"reason": "invalid_bitcoin_record"})
            continue
        result.records.append(
            Record(
                "bitcoin",
                ident.canonical,
                ident.canonical,
                "ransomware",
                row.get("family") or "Unattributed ransomware report",
                {
                    "family": row.get("family"),
                    "publishedAt": row.get("createdAt"),
                    "sourceUpdatedAt": row.get("updatedAt"),
                    "publicationDelayDays": 90,
                    "reportSource": "Ransomwhere reviewed public report",
                },
                review=False,
            )
        )
    return result


PARSERS = {
    "ofac": ofac,
    "uk": uk,
    "nbctf": nbctf,
    "japan": japan,
    "fbi": fbi,
    "ransomwhere": ransomwhere,
}


def legacy(data):
    """Optional operator-supplied legacy archives. No automatic enforcement, even for 'blacklist' labels."""
    text = data.decode("utf-8-sig")
    try:
        values = json.loads(text)
    except json.JSONDecodeError:
        values = list(csv.DictReader(io.StringIO(text)))
    if isinstance(values, dict):
        values = values.get("addresses", values.get("data", values))
        if isinstance(values, dict):
            values = [
                {"address": k, "label": v if isinstance(v, str) else "Legacy report"}
                for k, v in values.items()
            ]
    if not isinstance(values, list) or not values:
        raise ValueError("legacy_archive_schema")
    result = Parsed(
        rows=len(values),
        metadata={
            "automaticEnforcement": False,
            "freshness": "historical archive, not a current blocklist",
        },
    )
    for row in values:
        if isinstance(row, str):
            row = {"address": row}
        if not isinstance(row, dict):
            result.rejected.append({"reason": "legacy_row_schema"})
            continue
        value = row.get("address") or row.get("identifier")
        network = row.get("network") or (
            "bitcoin"
            if isinstance(value, str) and value.startswith(("1", "3", "bc1"))
            else "evm"
        )
        try:
            ident = normalize(network, value)
        except (ValueError, TypeError):
            result.rejected.append({"reason": "invalid_legacy_address"})
            continue
        result.records.append(
            Record(
                ident.network,
                ident.canonical,
                str(row.get("id") or ident.canonical)[:256],
                str(row.get("category", "")).lower()
                if str(row.get("category", "")).lower()
                in {"exchange", "service", "attribution", "neutral", "custodian"}
                else "legacy_report",
                str(row.get("label") or row.get("name") or "Legacy attribution"),
                {
                    "archiveRecord": {
                        k: v
                        for k, v in row.items()
                        if k
                        in (
                            "address",
                            "identifier",
                            "label",
                            "name",
                            "category",
                            "source",
                            "id",
                        )
                    },
                    "automaticEnforcement": False,
                },
            )
        )
    return result


PARSERS["legacy"] = legacy


def fbi_text(text):
    """FBI -> IC3 official PDF alert; headings identify the currency, candidates remain unapproved."""
    result = Parsed(rows=1)
    networks = []
    for line in text.splitlines():
        if re.search(r"(?:wallet\s+)?addresses", line, re.I):
            new = []
            for words, network in [
                ("bitcoin|btc", "bitcoin"),
                ("ethereum|eth", "ethereum"),
                ("tron|trx", "tronMainnet"),
                ("solana|sol", "solana"),
            ]:
                if re.search(r"\b(" + words + r")\b", line, re.I):
                    new.append(network)
            if new:
                networks = new
        if not networks:
            continue
        for ident in candidates(line, networks):
            result.records.append(
                Record(
                    ident.network,
                    ident.canonical,
                    ident.canonical,
                    "official_stolen_funds_alert",
                    evidence={
                        "extraction": "Official FBI/IC3 PDF address section",
                        "excerpt": line[:500],
                    },
                    review=True,
                )
            )
    return result


def france(data):
    from app.aml.france import parse
    entries, metadata = parse(data)
    return Parsed(rows=metadata["rows"], metadata=metadata, records=[
        Record(e["network"], e["address"], str(e["recordId"]), "sanctions", e["entity"], {**metadata, **e}, review=e["network"] == "evm") for e in entries])

PARSERS["france"] = france
