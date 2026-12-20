"""Intent-bound independently verified USDT payments. No private keys or broadcast API."""

from __future__ import annotations
import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta
from sqlalchemy import select
from Crypto.Hash import keccak
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from app.addresses import normalize_tron, base58check_encode
from app.aml.collectors import lock
from app.aml.domain import aware, target
from app.aml.models import (
    AMLCheck,
    AMLCreditBalance,
    AMLCreditLedger,
    AMLPackage,
    AMLPackagePurchase,
    AMLPaymentIntent,
    AMLPaymentTransaction,
    AMLProviderRequest,
)
from app.services import ServiceError
from app.timeutil import utcnow, iso

TOKEN = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
TRANSFER_TOPIC = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def reject(message="Payment does not match this intent."):
    raise ServiceError(422, "aml_payment_mismatch", message)


def ownership(sender, message, public_key, signature):
    try:
        public = bytes.fromhex(public_key)
        sig = bytes.fromhex(signature)
        if len(public) != 65 or public[0] != 4 or len(sig) not in (64, 65):
            raise ValueError()
        h = keccak.new(digest_bits=256)
        h.update(public[1:])
        if base58check_encode(b"\x41" + h.digest()[-20:]) != sender:
            raise ValueError()
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public)
        key.verify(
            utils.encode_dss_signature(
                int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")
            ),
            message.encode(),
            ec.ECDSA(hashes.SHA256()),
        )
    except Exception as error:
        raise ServiceError(
            422, "aml_payment_proof", "Payment wallet ownership could not be verified."
        ) from error


class AMLPaymentService:
    def __init__(self, service):
        self.service = service

    def ready(self):
        self.service.require_enabled()
        reason = self.service.paid_reason()
        if reason:
            raise ServiceError(503, "aml_paid_unavailable", reason)

    def balance(self, session, owner):
        lock(session, "aml-credits:" + str(owner))
        balance = session.get(AMLCreditBalance, owner, populate_existing=True)
        if balance is None:
            balance = AMLCreditBalance(owner_id=owner, available=0, reserved=0)
            session.add(balance)
            session.flush()
        return balance

    def event(self, session, owner, reference, kind, delta, economics):
        session.add(
            AMLCreditLedger(
                owner_id=owner,
                reference=str(reference),
                kind=kind,
                delta=delta,
                created_at=utcnow(),
                economics=economics,
            )
        )

    def create(
        self, session, owner, network, kind, value, mode, sender, key, package_id=None
    ):
        self.ready()
        canonical = target(network, kind, value)
        sender = normalize_tron(sender)
        if not sender:
            reject("Select a valid TRON payment wallet.")
        if mode not in ("external", "combined"):
            raise ServiceError(422, "aml_mode", "Select a professional check mode.")
        request = {
            "network": network,
            "targetType": kind,
            "target": canonical,
            "mode": mode,
            "packageId": str(package_id) if package_id else None,
        }
        lock(session, "aml-payment-key:" + str(owner) + ":" + key)
        old = session.scalar(
            select(AMLPaymentIntent).where(
                AMLPaymentIntent.owner_id == owner,
                AMLPaymentIntent.idempotency_key == key,
            )
        )
        if old:
            if old.pricing.get("request") != request or old.sender != sender:
                raise ServiceError(
                    409, "aml_key_reused", "Request key is already used."
                )
            return self.json(old)
        price = self.service.providers.get("getblock").pricing()
        units = 1
        check = None
        if package_id:
            lock(session, "aml-package:" + str(package_id))
            package = session.get(AMLPackage, package_id, populate_existing=True)
            offered = next(
                (
                    p
                    for p in self.service.packages(session, price)
                    if p["id"] == str(package_id)
                ),
                None,
            )
            if package is None or offered is None:
                raise ServiceError(
                    409, "aml_package", "Package is no longer available."
                )
            units = package.quantity
            package.provider_units_available -= units
            price = {
                "providerCostUSD": package.provider_cost_usd,
                "usdtPerUSD": package.rate_usdt_per_usd,
                "markup": "0.10",
                "userUnits": int(offered["priceUnits"]),
                "version": package.pricing_version,
                "validUntil": iso(package.verified_until),
            }
        else:
            check = AMLCheck(
                owner_id=owner,
                idempotency_key="payment:" + key,
                network=network,
                target_type=kind,
                target=canonical,
                mode=mode,
                status="awaiting_payment",
                created_at=utcnow(),
                price_units=price["userUnits"],
                payment_status="pending",
                provider="getblock",
                pricing=price,
            )
            session.add(check)
            session.flush()
        now = utcnow()
        identity = uuid.uuid4()
        nonce = secrets.token_hex(32)
        expiry = min(
            now + timedelta(minutes=10),
            aware(datetime.fromisoformat(price["validUntil"])),
        )
        recipient = normalize_tron(self.service.settings.aml_payment_address)
        challenge = "Shixpeer AML payment authorization v1\n" + json.dumps(
            {
                "intent": str(identity),
                "owner": str(owner),
                "sender": sender,
                "recipient": recipient,
                "amountUnits": str(price["userUnits"]),
                "expiresAt": iso(expiry),
                "nonce": nonce,
                **request,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        intent = AMLPaymentIntent(
            id=identity,
            owner_id=owner,
            idempotency_key=key,
            check_id=check.id if check else None,
            package_id=package_id,
            network=network,
            sender=sender,
            recipient=recipient,
            amount_units=price["userUnits"],
            nonce=nonce,
            challenge=challenge,
            status="created",
            created_at=now,
            expires_at=expiry,
            pricing={**price, "request": request},
            units=units,
        )
        session.add(intent)
        session.commit()
        return self.json(intent)

    def expire_unpaid_packages(self, session):
        pending = session.scalars(
            select(AMLPaymentIntent.id)
            .where(
                AMLPaymentIntent.package_id.is_not(None),
                AMLPaymentIntent.status == "created",
                AMLPaymentIntent.expires_at < utcnow(),
            )
            .limit(50)
        ).all()
        for identity in pending:
            lock(session, "aml-intent:" + str(identity))
            row = session.get(AMLPaymentIntent, identity, populate_existing=True)
            if row.status != "created" or row.expected_tx_id is not None:
                continue
            lock(session, "aml-package:" + str(row.package_id))
            package = session.get(AMLPackage, row.package_id, populate_existing=True)
            package.provider_units_available += row.units
            row.status = "expired"
        session.commit()

    def owned(self, session, owner, identity):
        lock(session, "aml-intent:" + str(identity))
        row = session.get(AMLPaymentIntent, identity, populate_existing=True)
        if row is None or row.owner_id != owner:
            raise ServiceError(404, "aml_payment", "Payment intent not found.")
        return row

    def authorize(self, session, owner, identity, txid, public, signature):
        row = self.owned(session, owner, identity)
        txid = target(row.network, "transaction", txid)
        if row.expected_tx_id:
            if row.expected_tx_id != txid:
                raise ServiceError(
                    409,
                    "aml_payment_bound",
                    "This intent is already bound to another transaction.",
                )
            return self.json(row)
        if aware(row.expires_at) <= utcnow():
            raise ServiceError(
                409,
                "aml_payment_expired",
                "Payment intent expired. Do not broadcast it.",
            )
        ownership(row.sender, row.challenge + "\nTXID:" + txid, public, signature)
        lock(session, "aml-tx:" + txid)
        if session.scalar(
            select(AMLPaymentIntent.id).where(AMLPaymentIntent.expected_tx_id == txid)
        ):
            raise ServiceError(
                409,
                "aml_payment_replay",
                "Transaction is already associated with a payment.",
            )
        row.expected_tx_id = txid
        row.status = "authorized"
        session.commit()
        return self.json(row)

    def verify(self, session, owner, identity):
        row = self.owned(session, owner, identity)
        if row.status == "confirmed" or not row.expected_tx_id:
            return self.json(row)
        adapter = self.service.adapters[row.network]
        try:
            tx = adapter._post(
                "/walletsolidity/gettransactionbyid", {"value": row.expected_tx_id}
            )
            info = adapter._post(
                "/walletsolidity/gettransactioninfobyid", {"value": row.expected_tx_id}
            )
        except Exception:
            return self.json(row)
        if not tx or not info or not info.get("blockNumber"):
            return self.json(row)
        event, evidence = verify_transfer(row, tx, info)
        lock(session, "aml-payment-tx:" + row.expected_tx_id)
        if session.scalar(
            select(AMLPaymentTransaction.id).where(
                AMLPaymentTransaction.network == row.network,
                AMLPaymentTransaction.tx_id == row.expected_tx_id,
                AMLPaymentTransaction.event_index == event,
            )
        ):
            raise ServiceError(
                409, "aml_payment_replay", "Payment was already consumed."
            )
        session.add(
            AMLPaymentTransaction(
                intent_id=row.id,
                network=row.network,
                tx_id=row.expected_tx_id,
                event_index=event,
                confirmed_at=utcnow(),
                evidence=evidence,
            )
        )
        row.status = "confirmed"
        self.event(
            session,
            owner,
            row.id,
            "payment_confirmed",
            0,
            {
                **row.pricing,
                "receivedUnits": str(row.amount_units),
                "serviceNetworkExpensesUSDT": "0",
                "actualProviderCostUSD": None,
                "actualGrossMarginUSDT": None,
            },
        )
        if row.package_id:
            balance = self.balance(session, owner)
            balance.available += row.units
            session.add(
                AMLPackagePurchase(
                    owner_id=owner,
                    package_id=row.package_id,
                    intent_id=row.id,
                    quantity=row.units,
                    price_units=row.amount_units,
                    created_at=utcnow(),
                )
            )
            self.event(session, owner, row.id, "purchase", row.units, row.pricing)
        else:
            check = session.get(AMLCheck, row.check_id)
            check.status = "queued"
            check.payment_status = "confirmed"
            check.payment_tx_id = row.expected_tx_id
            enqueue(session, check)
        session.commit()
        return self.json(row)

    def credits(self, session, owner, network, kind, value, mode, key):
        reused = self.service.reuse_external(
            session, owner, network, kind, value, mode, key
        )
        if reused is not None:
            return reused
        self.ready()
        canonical = target(network, kind, value)
        if mode not in ("external", "combined"):
            raise ServiceError(422, "aml_mode", "Basic never consumes credits.")
        lock(session, "aml-request:" + str(owner) + ":" + key)
        existing = session.scalar(
            select(AMLCheck).where(
                AMLCheck.owner_id == owner, AMLCheck.idempotency_key == key
            )
        )
        if existing:
            if (
                existing.network,
                existing.target_type,
                existing.target,
                existing.mode,
            ) != (network, kind, canonical, mode):
                raise ServiceError(
                    409, "aml_key_reused", "Request key is already used."
                )
            return self.service.check_json(session, existing)
        balance = self.balance(session, owner)
        if balance.available < 1:
            raise ServiceError(409, "aml_credits", "No available check credits.")
        balance.available -= 1
        balance.reserved += 1
        price = self.service.providers.get("getblock").pricing()
        check = AMLCheck(
            owner_id=owner,
            idempotency_key=key,
            network=network,
            target_type=kind,
            target=canonical,
            mode=mode,
            status="queued",
            created_at=utcnow(),
            price_units=0,
            payment_status="credit_reserved",
            provider="getblock",
            pricing={**price, "billing": "one_prepaid_credit"},
        )
        session.add(check)
        session.flush()
        self.event(session, owner, check.id, "reserve", -1, check.pricing)
        enqueue(session, check)
        session.commit()
        return self.service.check_json(session, check)

    def json(self, row):
        return {
            "id": str(row.id),
            "checkId": str(row.check_id) if row.check_id else None,
            "status": row.status,
            "network": row.network,
            "sender": row.sender,
            "recipient": row.recipient,
            "amountUnits": str(row.amount_units),
            "challenge": row.challenge,
            "expiresAt": iso(row.expires_at),
            "expectedTxId": row.expected_tx_id,
            "packageId": str(row.package_id) if row.package_id else None,
            "credits": row.units,
        }


def enqueue(session, check):
    session.add(
        AMLProviderRequest(
            check_id=check.id,
            provider="getblock",
            status="queued",
            created_at=utcnow(),
            updated_at=utcnow(),
            audit={},
        )
    )


def verify_transfer(intent, tx, info):
    try:
        raw = bytes.fromhex(tx["raw_data_hex"])
        if (
            hashlib.sha256(raw).hexdigest() != intent.expected_tx_id
            or tx.get("txID") != intent.expected_tx_id
            or info.get("id") != intent.expected_tx_id
        ):
            reject()
        from app.aml.tron_wire import transfer_contract

        owner, contract, data, attached = transfer_contract(raw)
        if (
            attached
            or normalize_tron(owner) != intent.sender
            or normalize_tron(contract) != TOKEN
        ):
            reject()
        if len(data) != 68 or data[:4].hex() != "a9059cbb" or any(data[4:16]):
            reject()
        if (
            base58check_encode(b"\x41" + data[16:36]) != intent.recipient
            or int.from_bytes(data[36:68], "big") != intent.amount_units
        ):
            reject()
        if (
            info.get("receipt", {}).get("result") != "SUCCESS"
            or not tx.get("ret")
            or any(v.get("contractRet") != "SUCCESS" for v in tx["ret"])
        ):
            reject()
        stamp = int(info["blockTimeStamp"])
        if stamp < int(aware(intent.created_at).timestamp() * 1000) - 30000:
            reject()
        for index, log in enumerate(info.get("log", [])):
            topics = log.get("topics", [])
            address = log.get("address", "")
            if (
                normalize_tron(address if len(address) == 42 else "41" + address)
                != TOKEN
            ):
                continue
            if len(topics) != 3 or topics[0].lower() != TRANSFER_TOPIC:
                continue
            if (
                len(topics[1]) != 64
                or len(topics[2]) != 64
                or int(topics[1][:24], 16)
                or int(topics[2][:24], 16)
            ):
                continue
            if (
                normalize_tron("41" + topics[1][-40:]) != intent.sender
                or normalize_tron("41" + topics[2][-40:]) != intent.recipient
            ):
                continue
            if (
                len(log.get("data", "")) != 64
                or int(log["data"], 16) != intent.amount_units
            ):
                continue
            return index, {
                "txId": intent.expected_tx_id,
                "blockNumber": info["blockNumber"],
                "blockTimeStamp": stamp,
                "contract": TOKEN,
                "sender": intent.sender,
                "recipient": intent.recipient,
                "amountUnits": str(intent.amount_units),
                "proof": "solidified-transaction-and-transfer-log",
            }
    except ServiceError:
        raise
    except Exception as error:
        raise ServiceError(
            422, "aml_payment_invalid", "Payment proof is invalid."
        ) from error
    reject("Confirmed payment transfer log does not match.")
