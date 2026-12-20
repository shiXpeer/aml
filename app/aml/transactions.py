"""Read-only solidified TRON facts, independent of the wallet's local watch index."""

import hashlib
from datetime import datetime, timezone
from decimal import Decimal
from app.addresses import base58check_encode, normalize_tron
from app.aml.tron_wire import fields, unique
from app.chains import MAINNET_USDT
from app.timeutil import iso

TRANSFER_TOPIC = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def amount(raw, decimals):
    return format(Decimal(raw) / (Decimal(10) ** decimals), "f")


def address(raw):
    if not isinstance(raw, bytes) or len(raw) != 21 or raw[0] != 65:
        raise ValueError("Invalid TRON address")
    return base58check_encode(raw)


def resolve(adapter, identity):
    unavailable = {
        "status": "unavailable",
        "txId": identity,
        "transfers": [],
        "addresses": [],
        "detail": "The transaction could not be verified on the solidified node. This may be pending or a temporary data-source failure.",
    }
    try:
        tx = adapter._post("/walletsolidity/gettransactionbyid", {"value": identity})
        receipt = adapter._post(
            "/walletsolidity/gettransactioninfobyid", {"value": identity}
        )
        raw = bytes.fromhex(tx["raw_data_hex"])
        if (
            tx.get("txID") != identity
            or receipt.get("id") != identity
            or hashlib.sha256(raw).hexdigest() != identity
        ):
            raise ValueError("Transaction identity mismatch")
        height = receipt["blockNumber"]
        stamp = receipt["blockTimeStamp"]
        if (
            isinstance(height, bool)
            or not isinstance(height, int)
            or height <= 0
            or isinstance(stamp, bool)
            or not isinstance(stamp, int)
            or stamp <= 0
        ):
            raise ValueError("Invalid inclusion")
        returns = tx.get("ret", [])
        if not returns or any(
            not isinstance(v, dict) or "contractRet" not in v for v in returns
        ):
            raise ValueError("Missing execution result")
        succeeded = (
            all(v["contractRet"] == "SUCCESS" for v in returns)
            and receipt.get("receipt", {}).get("result") in (None, "SUCCESS")
            and receipt.get("result") not in ("FAILED", "REVERT")
        )
        senders = []
        transfers = []
        for number, value in fields(raw):
            if number != 11:
                continue
            contract = unique(value)
            parameter = unique(contract[2])
            body = unique(parameter[2])
            owner = address(body[1])
            senders.append(owner)
            if (
                succeeded
                and contract[1] == 1
                and parameter[1] == b"type.googleapis.com/protocol.TransferContract"
            ):
                raw_amount = body[3]
                if not isinstance(raw_amount, int) or raw_amount < 0:
                    raise ValueError("Invalid amount")
                transfers.append(
                    {
                        "sender": owner,
                        "recipient": address(body[2]),
                        "asset": "TRX",
                        "rawAmount": str(raw_amount),
                        "amount": amount(raw_amount, 6),
                        "officialUSDT": False,
                        "recognizedAsset": True,
                        "eventIndex": 0,
                    }
                )
        if succeeded:
            for index, event in enumerate(receipt.get("log", [])[:500]):
                topics = event.get("topics", [])
                if len(topics) != 3 or topics[0].lower() != TRANSFER_TOPIC:
                    continue
                if (
                    any(len(v) != 64 for v in topics)
                    or int(topics[1][:24], 16)
                    or int(topics[2][:24], 16)
                ):
                    continue
                data = event.get("data", "")
                if len(data) != 64:
                    continue
                token = event.get("address", "").removeprefix("0x")
                token = normalize_tron(token if len(token) == 42 else "41" + token)
                if not token:
                    continue
                raw_amount = int(data, 16)
                official = token == MAINNET_USDT
                transfers.append(
                    {
                        "sender": normalize_tron("41" + topics[1][-40:]),
                        "recipient": normalize_tron("41" + topics[2][-40:]),
                        "contract": token,
                        "asset": "USDT" if official else "Unverified token",
                        "rawAmount": str(raw_amount),
                        "amount": amount(raw_amount, 6)
                        if official
                        else str(raw_amount) + " raw units",
                        "officialUSDT": official,
                        "recognizedAsset": official,
                        "eventIndex": index,
                    }
                )
        # An arbitrary token can emit invented from/to addresses. Such events are displayed as claims,
        # but never promoted to verified USDT counterparties or financial relationships.
        addresses = list(
            dict.fromkeys(
                senders
                + [
                    v
                    for t in transfers
                    if t["recognizedAsset"] and int(t["rawAmount"]) > 0
                    for v in (t["sender"], t["recipient"])
                ]
            )
        )[:20]
        return {
            "status": "confirmed" if succeeded else "failed",
            "txId": identity,
            "blockHeight": height,
            "timestamp": iso(datetime.fromtimestamp(stamp / 1000, timezone.utc)),
            "transfers": transfers,
            "addresses": addresses,
            "detail": "Execution and transfer events verified using the solidified transaction and receipt. This is transaction verification, not full source-of-funds tracing.",
        }
    except Exception:
        return unavailable
