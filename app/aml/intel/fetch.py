"""Bounded HTTPS, allow-listed evidence hosts and finite transient retries."""

from dataclasses import dataclass
import time, re
from urllib.parse import urlparse, urljoin
import httpx
from bs4 import BeautifulSoup
from . import parsers

MAX_BYTES = 80_000_000


@dataclass
class Artifact:
    url: str
    body: bytes
    media_type: str
    parsed: parsers.Parsed | None = None


class FetchError(Exception):
    def __init__(self, code, transient=False):
        self.code = code
        self.transient = transient
        super().__init__(code)


def allowed(url, policy):
    parsed = urlparse(url)
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or parsed.hostname not in policy["evidence_hosts"]
    ):
        raise FetchError("unapproved_source_url")
    return url


class Fetcher:
    def __init__(self, client=None, sleep=time.sleep):
        self.client = client or httpx.Client(
            timeout=40,
            follow_redirects=False,
            headers={"User-Agent": "ShixpeerWallet Basic intelligence/1.0"},
        )
        self.sleep = sleep

    def get(self, url, policy):
        return self.request("GET", url, policy)

    def request(self, method, url, policy, data=None):
        for attempt in range(3):
            try:
                current = allowed(url, policy)
                for _ in range(4):
                    with self.client.stream(method, current, data=data) as r:
                        if r.status_code in (301, 302, 303, 307, 308):
                            current = allowed(
                                urljoin(current, r.headers.get("location", "")), policy
                            )
                            continue
                        if r.status_code == 429 or r.status_code >= 500:
                            raise FetchError("http_transient", True)
                        if r.status_code != 200:
                            raise FetchError("http_" + str(r.status_code))
                        out = bytearray()
                        for chunk in r.iter_bytes():
                            out.extend(chunk)
                            if len(out) > MAX_BYTES:
                                raise FetchError("source_size_limit")
                        if not out:
                            raise FetchError("source_empty")
                        return Artifact(
                            current,
                            bytes(out),
                            r.headers.get(
                                "content-type", "application/octet-stream"
                            ).split(";")[0],
                        )
                raise FetchError("redirect_limit")
            except httpx.TransportError:
                error = FetchError("network_unavailable", True)
            except FetchError as e:
                error = e
            if not error.transient or attempt == 2:
                raise error
            self.sleep(2**attempt)

    def collect(self, policy):
        key = policy["parser"]
        if key == "ofac":
            # Existing adapter validates the official SLS presigned download redirect host.
            from app.aml.collectors import fetch_ofac

            for attempt in range(3):
                try:
                    return [Artifact(policy["url"], fetch_ofac(), "application/xml")]
                except (httpx.TransportError, httpx.HTTPStatusError):
                    if attempt == 2:
                        raise FetchError("ofac_download_failed", True)
                    self.sleep(2**attempt)
        page = self.get(policy["url"], policy)
        if key == "nbctf" and urlparse(page.url).hostname == "matal.mod.gov.il":
            soup = BeautifulSoup(page.body, "html.parser")
            form = soup.select_one('form[action="/sanctions/export"]')
            token = (
                form.select_one('input[name="__RequestVerificationToken"]')
                if form
                else None
            )
            if token is None or not token.get("value"):
                raise FetchError("nbctf_export_form_missing")
            # Public download, not contact/authentication: ordinary session cookie + CSRF.
            # Never solve or bypass a CAPTCHA/WAF to obtain source data.
            target = allowed(urljoin(page.url, form["action"]), policy)
            export = self.request(
                "POST",
                target,
                policy,
                data={
                    "Id": "",
                    "Culture": "en",
                    "FileType": "csv",
                    "SelectedTypes": policy["export_type"],
                    "__RequestVerificationToken": token["value"],
                },
            )
            if export.media_type not in (
                "text/csv",
                "application/csv",
                "application/octet-stream",
            ):
                raise FetchError("nbctf_export_content_type")
            return [page, export]
        if key == "japan":
            soup = BeautifulSoup(page.body, "html.parser")
            links = sorted(
                {
                    urljoin(page.url, a["href"])
                    for a in soup.find_all("a", href=True)
                    if re.search(r"shisantouketsu\d{8}\.(?:csv|xlsx)$", a["href"], re.I)
                },
                reverse=True,
            )
            if not links:
                raise FetchError("japan_current_file_missing")
            # Prefer CSV for the same current publication; no indefinitely hardcoded dated filename.
            latest = max(re.search(r"\d{8}", u).group() for u in links)
            selected = next(
                (u for u in links if latest in u and u.endswith(".csv")),
                next(u for u in links if latest in u),
            )
            data = self.get(selected, policy)
            return [page, data]
        if key == "fbi":
            soup = BeautifulSoup(page.body, "html.parser")
            links = sorted(
                {
                    urljoin(page.url, a["href"])
                    for a in soup.find_all("a", href=True)
                    if re.search(r"/cyber/alerts/\d{4}/", a["href"])
                    and re.search(
                        r"crypto|bitcoin|ransom|korea|stolen|binance|bybit",
                        a.get_text(" ", strip=True) + " " + a["href"],
                        re.I,
                    )
                }
            )
            if not links:
                raise FetchError("fbi_discovery_schema")
            return [page] + [self.get(u, policy) for u in links[:30]]
        if key == "nbctf":
            soup = BeautifulSoup(page.body, "html.parser")
            annexes = sorted(
                {
                    urljoin(page.url, a["href"])
                    for a in soup.find_all("a", href=True)
                    if "annex" in a.get_text(" ", strip=True).lower()
                    and a["href"].lower().endswith(".pdf")
                }
            )
            return [page] + [self.get(u, policy) for u in annexes[:30]]
        return [page]


def parse_artifact(artifact, policy):
    key = policy["parser"]
    if (
        key == "nbctf"
        and urlparse(artifact.url).hostname == "matal.mod.gov.il"
        and "text/html" in artifact.media_type
    ):
        return parsers.Parsed(metadata={"discovery": True})
    if key == "japan" and "text/html" in artifact.media_type:
        return parsers.Parsed(metadata={"discovery": True})
    if key == "fbi" and artifact.url.rstrip("/") == policy["url"].rstrip("/"):
        return parsers.Parsed(metadata={"discovery": True})
    if key in ("nbctf", "fbi") and artifact.body.startswith(b"%PDF"):
        from pypdf import PdfReader
        import io

        reader = PdfReader(io.BytesIO(artifact.body))
        if len(reader.pages) > 100:
            raise ValueError("annex_page_limit")
        text = "\n".join(p.extract_text() or "" for p in reader.pages)
        if key == "fbi":
            return parsers.fbi_text(text)
        result = parsers.Parsed(
            rows=len(reader.pages), metadata={"manualValidationRequired": True}
        )
        if not re.search(r"wallet|crypto|address|כתובת", text, re.I):
            raise ValueError("annex_crypto_schema")
        for ident in parsers.candidates(text, policy["networks"]):
            result.records.append(
                parsers.Record(
                    ident.network,
                    ident.canonical,
                    ident.canonical,
                    "government_seizure",
                    evidence={
                        "document": artifact.url,
                        "extraction": "PDF text; order/validity must be reviewed",
                    },
                    review=True,
                )
            )
        if not result.records:
            import hashlib

            result.metadata["incomplete"] = True
            result.rejected.append(
                {
                    "reason": "unreadable_wallet_annex",
                    "document": artifact.url,
                    "sha256": hashlib.sha256(artifact.body).hexdigest(),
                }
            )
        return result
    if key == "opensanctions":
        from app.aml.opensanctions import parse
        return parse(artifact.body)
    parser = parsers.PARSERS.get(key)
    if parser is None:
        raise ValueError("adapter_requires_configuration")
    return parser(artifact.body)
