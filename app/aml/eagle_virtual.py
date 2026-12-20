"""Optional, licensed, on-demand evidence. Never bulk-import or infer safety."""

import json
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.aml.collectors import lock
from app.aml.domain import aware, fingerprint
from app.aml.identity import normalize
from app.aml.models import AMLAddressIntelligence, AMLSource, AMLSyncState
from app.timeutil import iso, utcnow

KEY, NAME = "eagle_virtual", "Eagle Virtual"
API = "https://eaglevirtual.com/v1/check/"
URL = "https://eaglevirtual.com/api"
CREDIT = "Data from Eagle Virtual"
CLEAR_SUMMARY = "No current restrictions or sanctions listed for this address. Data from Eagle Virtual."
UNAVAILABLE_SUMMARY = "This source did not return a verified result. This is not a risk finding; results from the other checks remain available. Data from Eagle Virtual."
NETWORKS = {
    "tronMainnet": ("1000000000195", "tron"),
    "ethereum": ("1", "evm"),
    "polygon": ("137", "evm"),
    "solana": ("1000000000501", "solana"),
    "bitcoin": (None, None),
}


def enabled(settings):
    return bool(
        settings.aml_eagle_virtual_enabled
        and settings.aml_eagle_virtual_license_approved
        and settings.aml_eagle_virtual_api_key.get_secret_value().strip()
    )


def _stamp(value, *, now, max_age=None):
    if type(value) is not int or value < 1:
        raise ValueError("eagle_timestamp")
    result = datetime.fromtimestamp(value, UTC)
    if result > now + timedelta(minutes=5) or (max_age and now - result > max_age):
        raise ValueError("eagle_timestamp")
    return result


def _text(value, limit=1024):
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError("eagle_text")
    return value


def _link(value):
    value = _text(value, 2048)
    if value is None:
        return None
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise ValueError("eagle_link")
    return value


def normalize_v2(body, network, *, now):
    """Adapt explicit API 2.0 full answers to the existing strict evidence validator."""
    if body.get('detail') != 'full':
        raise ValueError('eagle_full_detail_required')
    out=dict(body);out['address_family']=body.get('family')
    blacklist=body.get('blacklist')
    if 'blacklist' in (body.get('included') or []):
        if not isinstance(blacklist,dict) or type(blacklist.get('complete')) is not bool:raise ValueError('eagle_blacklist')
        status=blacklist.get('status')
        if status not in ('NONE','FROZEN','SEIZED','UNFROZEN',None):raise ValueError('eagle_verdict')
        events=blacklist.get('events');active=blacklist.get('active');chains=blacklist.get('chains')
        if status is not None:
            if not isinstance(events,list) or type(blacklist.get('event_count')) is not int or len(events)!=blacklist['event_count']:raise ValueError('eagle_record_count')
            if not isinstance(active,list) or type(blacklist.get('active_count')) is not int or len(active)!=blacklist['active_count']:raise ValueError('eagle_active_count')
        elif events is not None and not isinstance(events,list):raise ValueError('eagle_record_count')
        if chains is not None and not isinstance(chains,list):raise ValueError('eagle_chain_coverage')
        chain=NETWORKS[network][0]
        if status in ('FROZEN','SEIZED'):
            selected=[r for r in active if isinstance(r,dict) and r.get('chain_id')==chain]
            if any(r.get('status') not in ('FROZEN','SEIZED') for r in selected):raise ValueError('eagle_active_status')
            status='SEIZED' if any(r.get('status')=='SEIZED' for r in selected) else 'FROZEN' if selected else 'NONE'
            if selected and not any(r.get('chain_id')==chain and (r.get('event') or {}).get('kind') in ('Freeze','Seize') for r in events):raise ValueError('eagle_active_evidence')
        out.update(verdict=status,verdict_scope='stablecoin_blacklists',as_of=blacklist.get('as_of'),
                   restriction_records=events,record_count=blacklist.get('event_count'),
                   coverage={'chains':[{**r,'vouched':r.get('current') is True} for r in (chains or [])],
                             'not_vouched_for':blacklist.get('delayed_chains') or []})
    sanctions=body.get('sanctions')
    if 'sanctions' in (body.get('included') or []):
        if not isinstance(sanctions,dict):raise ValueError('eagle_sanctions')
        statuses={'NONE':'not_listed','SANCTIONED':'sanctioned','UNSANCTIONED':'unsanctioned','COULD_NOT_CHECK':'could_not_check','NOT_CHECKED':'not_checked',None:None}
        status=sanctions.get('status')
        if status not in statuses:raise ValueError('eagle_sanctions_result')
        rows=sanctions.get('agencies')
        if not isinstance(rows,list):raise ValueError('eagle_agencies')
        converted=[]
        for row in rows:
            if not isinstance(row,dict) or row.get('status') not in statuses:raise ValueError('eagle_agency_state')
            converted.append({**row,'result':statuses[row['status']]})
        out['sanctions']={**sanctions,'result':statuses[status],'lists_read':sanctions.get('lists_checked'),
                          'checked_at':body.get('checked_at'),'agencies':converted}
        # A null/expired validity cannot be promoted to a complete sanctions lookup.
        valid=sanctions.get('valid_until')
        if type(valid) is not int or valid<=now.timestamp():out['sanctions']['complete']=False
    return out


def parse(body, network, address, *, now=None):
    now = now or utcnow()
    if isinstance(body, dict) and ("detail" in body or "blacklist" in body):
        body = normalize_v2(body, network, now=now)
    chain, family = NETWORKS[network]
    if (
        not isinstance(body, dict)
        or normalize(network, body.get("address")).canonical != address
    ):
        raise ValueError("eagle_identity")
    checked = _stamp(body.get("checked_at"), now=now, max_age=timedelta(minutes=10))
    included = body.get("included")
    if not isinstance(included, list) or not all(
        v in ("blacklist", "sanctions") for v in included
    ):
        raise ValueError("eagle_parts")
    if family and body.get("address_family") != family:
        raise ValueError("eagle_family")
    records = []
    blacklist_complete = network == "bitcoin"
    blacklist = "not_applicable" if blacklist_complete else "unavailable"
    expiry = [now + timedelta(minutes=10)]
    flags = []
    if network != "bitcoin" and "blacklist" in included:
        if body.get("verdict_scope") != "stablecoin_blacklists":
            raise ValueError("eagle_scope")
        verdict = body.get("verdict")
        if verdict not in ("NONE", "CLEAR", "FROZEN", "SEIZED", "UNFROZEN", None):
            raise ValueError("eagle_verdict")
        raw_records = body.get("restriction_records")
        if raw_records is not None:
            if (
                not isinstance(raw_records, list)
                or len(raw_records) > 2000
                or type(body.get("record_count")) is not int
                or body["record_count"] != len(raw_records)
            ):
                raise ValueError("eagle_record_count")
            for row in raw_records:
                if not isinstance(row, dict):
                    raise TypeError("eagle_record")
                if row.get("chain_id") != chain:
                    continue
                if normalize(network, row.get("subject_address")).canonical != address:
                    raise ValueError("eagle_event_identity")
                event = row.get("event") or {}
                token = row.get("token") or {}
                if event.get("kind") not in ("Freeze", "Unfreeze", "Seize"):
                    raise ValueError("eagle_event")
                observed = _stamp(row.get("observed_at"), now=now)
                block = row.get("block_number")
                if block is not None and (type(block) is not int or block < 0):
                    raise ValueError("eagle_block")
                records.append(
                    {
                        "kind": event["kind"],
                        "chain": chain,
                        "token": _text(token.get("symbol"), 64),
                        "contract": _text(token.get("contract"), 128),
                        "issuer": _text(row.get("company"), 256),
                        "txId": _text(row.get("tx_hash"), 128),
                        "block": block,
                        "date": iso(observed),
                    }
                )
        coverage = body.get("coverage") or {}
        chains = coverage.get("chains") or []
        matching = [r for r in chains if r.get("chain_id") == chain]
        if len(matching) == 1 and verdict is not None and raw_records is not None:
            row = matching[0]
            scanned = _stamp(row.get("last_scanned_at"), now=now)
            asof = _stamp(body.get("as_of"), now=now)
            behind = any(
                r.get("chain_id") == chain for r in coverage.get("not_vouched_for", [])
            )
            blacklist_complete = (
                row.get("vouched") is True
                and not behind
                and now - scanned < timedelta(minutes=10)
                and now - asof < timedelta(minutes=10)
            )
            if blacklist_complete:
                expiry.extend(
                    [scanned + timedelta(minutes=10), asof + timedelta(minutes=10)]
                )
        latest = {}
        for entry in sorted(
            records, key=lambda r: (r["date"], r["block"] or 0), reverse=True
        ):
            latest.setdefault(entry["contract"], entry["kind"])
        if verdict in ("FROZEN", "SEIZED") and any(
            kind in ("Freeze", "Seize") for kind in latest.values()
        ):
            blacklist = "provider_reported_event"
            flags.append("provider_reported_issuer_event")
        elif verdict == "UNFROZEN":
            blacklist = "released"
        elif verdict is not None and blacklist_complete:
            blacklist = "no_selected_chain_record"
    sanctions_complete = False
    sanctions_result = None
    agencies = []
    list_version = None
    if "sanctions" in included:
        sanctions = body.get("sanctions")
        required = {
            "result",
            "reason",
            "complete",
            "lists_read",
            "lists_total",
            "oldest_read_at",
            "checked_at",
            "record_since",
            "evidence_read",
            "history_read",
            "list",
            "agencies",
        }
        if not isinstance(sanctions, dict) or not required <= sanctions.keys():
            raise ValueError("eagle_sanctions")
        _stamp(sanctions["checked_at"], now=now, max_age=timedelta(minutes=10))
        version = sanctions["list"]
        if version is not None:
            import re

            if (
                not isinstance(version, dict)
                or type(version.get("n")) is not int
                or version["n"] < 0
                or not isinstance(version.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-fA-F]{64}", version["sha256"])
            ):
                raise ValueError("eagle_list_version")
            list_version = {"version": version["n"], "sha256": version["sha256"]}
        sanctions_result = sanctions.get("result")
        if sanctions_result not in ("sanctioned", "unsanctioned", "not_listed", None):
            raise ValueError("eagle_sanctions_result")
        rows = sanctions.get("agencies")
        if (
            not isinstance(rows, list)
            or len(rows) > 100
            or type(sanctions.get("lists_total")) is not int
            or sanctions["lists_total"] != len(rows)
        ):
            raise ValueError("eagle_agencies")
        if type(sanctions.get("complete")) is not bool:
            raise ValueError("eagle_sanctions_complete")
        oldest = sanctions.get("oldest_read_at")
        recent = False
        if oldest is not None:
            read_at = _stamp(oldest, now=now)
            recent = now - read_at < timedelta(hours=24)
            if recent:
                expiry.append(read_at + timedelta(hours=24))
        healthy = 0
        consistent = True
        agency_ids = set()
        for row in rows:
            identity = _text(row.get("id"), 64)
            if not identity or identity in agency_ids:
                raise ValueError("eagle_agency_identity")
            agency_ids.add(identity)
            state = row.get("result")
            if state == "not_checked":
                consistent = consistent and row.get("state") == "off"
            else:
                stamp = row.get("read_at")
                row_fresh = stamp is not None and now - _stamp(
                    stamp, now=now
                ) < timedelta(hours=24)
                healthy += int(row.get("state") == "healthy" and row_fresh)
                consistent = (
                    consistent
                    and row.get("state") == "healthy"
                    and row_fresh
                    and state != "could_not_check"
                )
            if state not in (
                "sanctioned",
                "unsanctioned",
                "not_listed",
                "could_not_check",
                "not_checked",
            ):
                raise ValueError("eagle_agency_state")
            if state not in ("sanctioned", "unsanctioned"):
                continue
            entry = {
                "agency": _text(row.get("id"), 64),
                "result": state,
                "reference": _link(row.get("list_url")),
                "attribution": _text(row.get("attribution"), 2048),
            }
            if row.get("evidence_withheld"):
                # Never retain accidentally supplied restricted details.
                entry["details"] = (
                    "Evidence withheld under agency terms or unavailable."
                )
            else:
                evidence = row.get("evidence", [])
                if not isinstance(evidence, list) or len(evidence) > 100:
                    raise ValueError("eagle_evidence")
                entry["evidence"] = [
                    {
                        "reference": _text(e.get("reference"), 512),
                        "program": _text(e.get("program"), 512),
                        "date": _text(e.get("entry_date"), 64),
                    }
                    for e in evidence
                ]
            agencies.append(entry)
        if type(sanctions.get("lists_read")) is not int:
            raise ValueError("eagle_lists_read")
        valid_until = sanctions.get("valid_until")
        if type(valid_until) is int and 0 < valid_until <= 4102444800:
            expiry.append(datetime.fromtimestamp(valid_until, UTC))
        sanctions_complete = (
            sanctions["complete"]
            and sanctions["reason"] is None
            and list_version is not None
            and recent
            and bool(rows)
            and consistent
            and healthy > 0
            and sanctions["lists_read"] == healthy
        )
        if sanctions_result == "sanctioned" and not any(
            r.get("result") == "sanctioned" for r in rows
        ):
            raise ValueError("eagle_sanctions_mismatch")
        if sanctions_result == "sanctioned":
            flags.append("provider_reported_sanctions")
        elif sanctions_result is None:
            sanctions_complete = False
    complete = bool(blacklist_complete and sanctions_complete)
    summary = (
        (
            "Provider reports: "
            + ", ".join(
                f.replace("provider_reported_", "").replace("_", " ") for f in flags
            )
            + "."
        )
        if flags
        else (
            "No current matching entry within checked coverage."
            if complete
            else "Coverage is incomplete; no clean conclusion is possible."
        )
    )
    if flags and not complete:
        summary += " Coverage is incomplete; a later change may be missing."
    return {
        "flags": flags,
        "complete": complete,
        "blacklist": blacklist,
        "sanctions": sanctions_result,
        "blacklistComplete": blacklist_complete,
        "sanctionsComplete": sanctions_complete,
        "records": records,
        "agencies": agencies,
        "sanctionsList": list_version,
        "checkedAt": iso(checked),
        "freshUntil": iso(min(expiry)),
        "summary": summary
        + " "
        + CREDIT
        + ". Third-party evidence; not a safety guarantee.",
        "reference": "https://eaglevirtual.com/address/" + quote(address, safe=""),
        "attribution": CREDIT,
    }


class EagleVirtual:
    key = KEY

    def __init__(self, settings, client=None, *, public=False):
        self.enabled = enabled(settings)
        self.settings = settings
        key = settings.aml_eagle_virtual_api_key.get_secret_value().strip()
        self.scope = "eagle-" + fingerprint(key)[:16]
        self.client = client or httpx.Client(timeout=6, follow_redirects=False)
        if key:
            self.client.headers["Authorization"] = "Bearer " + key

    def reserve(self, session):
        now = utcnow()
        with Session(bind=session.get_bind()) as budget:
            lock(budget, "aml-budget:" + self.scope)
            row = budget.get(AMLSyncState, self.scope)
            if row is None:
                row = AMLSyncState(source_id=self.scope, cursor={})
                budget.add(row)
            data = dict(row.cursor or {})
            if data.get("day") != now.strftime("%Y-%m-%d"):
                data = {
                    "day": now.strftime("%Y-%m-%d"),
                    "used": 0,
                    **{k: data[k] for k in ("retryAt", "nextAt") if k in data},
                }
            if (
                data.get("retryAt")
                and aware(datetime.fromisoformat(data["retryAt"])) > now
            ):
                return None
            slot = max(now, aware(datetime.fromisoformat(data.get("nextAt", iso(now)))))
            wait = (slot - now).total_seconds()
            if (
                wait > 2
                or data.get("used", 0) >= self.settings.aml_eagle_virtual_daily_budget
            ):
                return None
            row.cursor = {
                **data,
                "used": data.get("used", 0) + 1,
                "nextAt": iso(slot + timedelta(seconds=1.1)),
            }
            row.checked_at = now
            budget.commit()
            return wait

    def pause(self, session, seconds):
        with Session(bind=session.get_bind()) as budget:
            lock(budget, "aml-budget:" + self.scope)
            row = budget.get(AMLSyncState, self.scope)
            if row:
                row.cursor = {
                    **row.cursor,
                    "retryAt": iso(utcnow() + timedelta(seconds=seconds)),
                }
                budget.commit()

    def record_outcome(self, session, network, outcome, *, status=None, code=None):
        """Operator-only coarse diagnostics; never store addresses, bodies or credentials."""
        with Session(bind=session.get_bind()) as health:
            identity = "eagle-health:" + self.scope + ":" + network
            lock(health, identity)
            row = health.get(AMLSyncState, identity)
            if row is None:
                row = AMLSyncState(source_id=identity, cursor={})
                health.add(row)
            row.checked_at = utcnow()
            row.error = None if outcome == "complete" else outcome
            if outcome == "complete": row.last_success = utcnow()
            row.cursor = {"outcome": outcome, "httpStatus": status, "code": code}
            health.commit()

    def get(self, session, network, address, *, requested=False):
        if not self.enabled or network not in NETWORKS:
            return None
        if normalize(network, address).canonical != address:
            return None
        lock(session, "aml-eagle:" + network + ":" + address)
        row = session.scalar(
            select(AMLAddressIntelligence).where(
                AMLAddressIntelligence.source_id == KEY,
                AMLAddressIntelligence.network == network,
                AMLAddressIntelligence.address == address,
            )
        )
        if row and aware(row.expires_at) > utcnow():
            return row
        if not requested:
            return row
        delay = self.reserve(session)
        if delay is None:
            self.record_outcome(session, network, "budget_or_cooldown")
            return row
        if delay:
            time.sleep(delay)
        try:
            with self.client.stream("GET", API + quote(address, safe=""), params={"detail": "full"}) as response:
                if response.status_code in (401, 403, 429):
                    try:
                        wait = int(
                            response.headers.get(
                                "Retry-After",
                                "86400" if response.status_code == 429 else "3600",
                            )
                        )
                    except ValueError:
                        wait = 86400
                    self.pause(session, max(60, min(wait, 86400)))
                response.raise_for_status()
                data = bytearray()
                for chunk in response.iter_bytes():
                    data.extend(chunk)
                    if len(data) > 1_000_000:
                        raise ValueError("eagle_size")
            payload = parse(json.loads(data), network, address)
        except httpx.TimeoutException:
            self.record_outcome(session, network, "timeout")
            return row
        except httpx.HTTPStatusError as error:
            self.record_outcome(session, network, "http_error", status=error.response.status_code)
            return row
        except httpx.HTTPError:
            self.record_outcome(session, network, "connection_error")
            return row
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError) as error:
            import re
            code = str(error)
            if not re.fullmatch(r"eagle_[a-z_]{1,60}", code): code = "response_schema"
            self.record_outcome(session, network, "invalid_response", code=code)
            return row
        self.record_outcome(session, network, "complete" if payload["complete"] else "partial_coverage", status=200)
        if session.get(AMLSource, KEY) is None:
            session.add(
                AMLSource(
                    id=KEY,
                    name=NAME,
                    url=URL,
                    license="Proprietary: product-use approval and attribution required; no bulk import.",
                )
            )
            session.flush()
        if row is None:
            row = AMLAddressIntelligence(
                source_id=KEY, network=network, address=address
            )
            session.add(row)
        row.payload = payload
        row.verified_at = utcnow()
        expiry = aware(datetime.fromisoformat(payload["freshUntil"]))
        row.expires_at = (
            min(utcnow() + timedelta(minutes=10), expiry)
            if payload["complete"]
            else utcnow() + timedelta(seconds=60)
        )
        session.flush()
        return row


def checks(
    session,
    provider,
    network,
    addresses,
    source_info,
    indicators,
    *,
    requested=False,
    progress=None,
):
    if not provider.enabled or network not in NETWORKS:
        return []
    if progress:
        progress.start(KEY)
    addresses = sorted(set(addresses))
    observations = {
        a: provider.get(session, network, a, requested=requested) for a in addresses[:2]
    }
    current = [
        (a, r) for a, r in observations.items() if r and aware(r.expires_at) > utcnow()
    ]
    complete = (
        bool(addresses)
        and len(current) == len(addresses)
        and all(r.payload.get("complete") for _, r in current)
    )
    flagged = [(a, r) for a, r in current if r.payload.get("flags")]
    source_info.append(
        {
            "id": KEY,
            "name": NAME,
            "reference": URL,
            "version": fingerprint([(a, r.payload) for a, r in current]),
            "lastUpdated": iso(max((r.verified_at for _, r in current), default=None)),
            "status": "current" if complete else "unavailable",
        }
    )
    for a, r in flagged:
        indicators.append(
            {
                "address": a,
                "category": "provider_reported_list_match",
                "source": KEY,
                "verified": False,
                "fresh": True,
                "evidence": r.payload,
                "lastUpdated": iso(r.verified_at),
            }
        )
    result = {
        "id": KEY,
        "title": "Eagle Virtual",
        "sourceIds": [KEY],
        "status": "review" if flagged else "clear" if complete else "unavailable",
        "summary": "; ".join(dict.fromkeys(r.payload["summary"] for _, r in flagged))
        if flagged
        else CLEAR_SUMMARY
        if complete
        else UNAVAILABLE_SUMMARY,
    }
    if progress:
        progress.outcome(result)
    return [result]
