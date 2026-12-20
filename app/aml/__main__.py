"""Operator CLI. Read-only upstream data and local evidence ingestion; never signs transactions."""

import argparse, json, sys, uuid
from pathlib import Path
from app.config import get_settings
from app.db import init_engine
from app import db
from app.logging import configure_logging
from app.aml.intel.registry import load
from app.aml.intel.ingestion import ingest
from app.aml.intel.fetch import Artifact


def main():
    parser = argparse.ArgumentParser(prog="python -m app.aml")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("ingest")
    group = run.add_mutually_exclusive_group(required=True)
    group.add_argument("--source")
    group.add_argument("--all", action="store_true")
    run.add_argument("--file")
    run.add_argument("--evidence-url")
    sub.add_parser("smoke-p0")
    sub.add_parser("status")
    sub.add_parser("audit")
    rev = sub.add_parser("review")
    rev.add_argument("--id", required=True)
    rev.add_argument(
        "--decision", choices=["approve", "reject", "dispute"], required=True
    )
    rev.add_argument("--reviewer", required=True)
    rev.add_argument("--reason", required=True)
    rev.add_argument("--valid-until")
    assertion = sub.add_parser("assertion-state")
    assertion.add_argument("--id", required=True)
    assertion.add_argument(
        "--state",
        choices=["active", "removed", "historical", "disputed"],
        required=True,
    )
    assertion.add_argument("--reviewer", required=True)
    assertion.add_argument("--reason", required=True)
    args = parser.parse_args()
    settings = get_settings()
    configure_logging()
    init_engine(settings.database_url)
    failed = False
    policies = load(settings)
    if args.command == "ingest" and args.source and args.source not in policies:
        parser.error("Unknown AML source")
    with db.SessionLocal() as session:
        if args.command == "smoke-p0":
            from app.aml.intel.smoke import run
            from app.adapters import build_adapters

            report = run(session, settings, build_adapters(settings))
            print(json.dumps(report, default=str))
            if not report["readyForProduction"]:
                raise SystemExit(2)
            return
        if args.command == "status":
            from app.aml.intel.ops import health

            print(json.dumps(health(session, settings), default=str))
            return
        if args.command == "audit":
            from app.aml.intel.ops import audit

            print(json.dumps(audit(session, settings), default=str))
            return
        if args.command == "assertion-state":
            from app.aml.intel.review import assertion_state

            print(
                json.dumps(
                    assertion_state(
                        session,
                        uuid.UUID(args.id),
                        args.state,
                        args.reviewer,
                        args.reason,
                    )
                )
            )
            return
        if args.command == "review":
            from app.aml.intel.review import review

            print(
                json.dumps(
                    review(
                        session,
                        uuid.UUID(args.id),
                        args.decision,
                        args.reviewer,
                        args.reason,
                        settings,
                        args.valid_until,
                    )
                )
            )
            return
        for key, p in load(settings).items():
            if not (args.all and p["enabled"] or args.source == key):
                continue
            try:
                if p["parser"] == "tether":
                    from app.aml.intel.tether import IssuerClient, sync, daily_reconcile
                    from app.adapters import build_adapters

                    client = IssuerClient(settings, build_adapters(settings))
                    result = sync(session, key, client)
                    daily_reconcile(session, client, key, limit=10)
                else:
                    docs = None
                    if args.file:
                        if args.all or not args.evidence_url:
                            raise ValueError(
                                "--file requires one source and --evidence-url"
                            )
                        path = Path(args.file)
                        if path.stat().st_size > 80_000_000:
                            raise ValueError("source_size_limit")
                        docs = [
                            Artifact(
                                args.evidence_url,
                                path.read_bytes(),
                                "application/octet-stream",
                            )
                        ]
                    result = ingest(session, key, settings, artifacts=docs)
                print(json.dumps(result, default=str))
                failed |= result["status"] in ("failed", "quarantined")
            except Exception as e:
                session.rollback()
                print(
                    json.dumps(
                        {
                            "source": key,
                            "status": "failed",
                            "error": str(e)
                            if isinstance(e, ValueError)
                            else type(e).__name__,
                        }
                    )
                )
                failed = True
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
