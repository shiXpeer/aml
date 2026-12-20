"""Invoice-backed internal settlement; quotes are never presented as actual supplier charges."""

from decimal import Decimal, InvalidOperation
from sqlalchemy import select
from app.aml.collectors import lock
from app.aml.models import AMLCheck, AMLCreditLedger
from app.timeutil import utcnow


def settle_check(
    session,
    check_id,
    provider_cost_usd,
    usdt_per_usd,
    service_expenses_usdt,
    reference,
    allocated_prepaid_revenue_usdt=None,
):
    lock(session, "aml-check:" + str(check_id))
    check = session.get(AMLCheck, check_id, populate_existing=True)
    if check is None or check.status != "complete" or check.mode == "basic":
        raise ValueError("Only completed professional checks can be settled")
    if not reference or len(reference) > 500:
        raise ValueError("An invoice/allocation reference is required")
    if session.scalar(
        select(AMLCreditLedger.id).where(
            AMLCreditLedger.owner_id == check.owner_id,
            AMLCreditLedger.reference == str(check.id),
            AMLCreditLedger.kind == "settlement",
        )
    ):
        raise ValueError("This check already has an immutable settlement")
    try:
        cost, fx, expenses = map(
            lambda v: Decimal(str(v)),
            (provider_cost_usd, usdt_per_usd, service_expenses_usdt),
        )
        if (
            not all(v.is_finite() for v in (cost, fx, expenses))
            or cost < 0
            or fx <= 0
            or expenses < 0
        ):
            raise ValueError()
        if check.pricing.get("billing") == "one_prepaid_credit":
            # Revenue allocation must be reconciled to the actual package invoice; never use today's package price.
            if allocated_prepaid_revenue_usdt is None:
                raise ValueError("A historical prepaid revenue allocation is required")
            revenue = Decimal(str(allocated_prepaid_revenue_usdt))
        else:
            revenue = Decimal(check.price_units) / 1_000_000
        if not revenue.is_finite() or revenue < 0:
            raise ValueError()
        actual = {
            "actualProviderCostUSD": str(cost),
            "actualUSDTPerUSD": str(fx),
            "actualServiceExpensesUSDT": str(expenses),
            "recognizedRevenueUSDT": str(revenue),
            "actualGrossMarginUSDT": str(revenue - cost * fx - expenses),
            "operatorReference": reference,
        }
    except (InvalidOperation, TypeError) as error:
        raise ValueError("Invalid settlement amounts") from error
    session.add(
        AMLCreditLedger(
            owner_id=check.owner_id,
            reference=str(check.id),
            kind="settlement",
            delta=0,
            created_at=utcnow(),
            economics={**check.pricing, **actual},
        )
    )
    session.commit()
    return actual
