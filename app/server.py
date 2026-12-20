"""Standalone AML API. Wallet compatibility uses a separate internal credential."""
from contextlib import asynccontextmanager
from datetime import timedelta
import hashlib, hmac, os, secrets, threading, time, uuid, logging
from types import SimpleNamespace
from fastapi import FastAPI, Depends, Header, HTTPException, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import String, DateTime, Text, UniqueConstraint, select, text
from sqlalchemy.orm import Mapped, mapped_column
from app import db
from app.db import Base
from app.config import get_settings
from app.timeutil import utcnow, iso
from app.aml.models import Document
from app.aml.service import AMLService
from app.aml.domain import target
from app.aml.intel.registry import load
from app.services import ServiceError
from app.adapters import build_adapters
import app.models
import app.aml.branch_models
import app.aml.intel.models

class Job(Base):
    __tablename__ = 'aml_api_jobs'
    __table_args__ = (UniqueConstraint('owner','request_key',name='uq_aml_api_request'),)
    id: Mapped[str] = mapped_column(String(36),primary_key=True)
    owner: Mapped[str] = mapped_column(String(64),index=True)
    request_key: Mapped[str] = mapped_column(String(96))
    state: Mapped[str] = mapped_column(String(20),default='queued')
    request: Mapped[dict] = mapped_column(Document)
    progress: Mapped[dict] = mapped_column(Document,default=dict)
    result: Mapped[dict | None] = mapped_column(Document,nullable=True)
    error: Mapped[str | None] = mapped_column(Text,nullable=True)
    attempts: Mapped[int] = mapped_column(default=0)
    updated: Mapped[object] = mapped_column(DateTime(timezone=True))
    created: Mapped[object] = mapped_column(DateTime(timezone=True))

class Check(BaseModel):
    network: str = Field(max_length=64)
    targetType: str = Field(default='address',pattern='^(address|transaction)$')
    target: str = Field(min_length=1,max_length=128)
    idempotencyKey: str = Field(min_length=8,max_length=96)
    profile: str = Field(default='public',pattern='^(public|wallet)$')
    public: bool = False
    indexedRelationships: bool = True
    liveIssuer: bool = True
    providerLookup: bool = True
    features: dict[str,bool] = Field(default_factory=dict, max_length=64)


def credential(authorization: str = Header(default='')):
    token = authorization.removeprefix('Bearer ')
    internal = os.getenv('AML_INTERNAL_KEY','')
    if internal and hmac.compare_digest(token,internal):
        return hashlib.sha256(token.encode()).hexdigest(),True
    for key in os.getenv('AML_API_KEYS','').split(','):
        if key.strip() and hmac.compare_digest(token,key.strip()):
            return hashlib.sha256(token.encode()).hexdigest(),False
    raise HTTPException(401,'A valid API key is required')

class JobProgress:
    def __init__(self, identity, settings, network):
        from app.aml.progress import Progress
        self.inner = Progress(SimpleNamespace(redis=None,settings=settings),identity,identity,network)
        self.value = self.inner.value
        self.id = identity
    def save(self):
        self.inner.refresh_finding_count()
        with db.SessionLocal() as s:
            row=s.get(Job,self.id); row.progress=dict(self.value); row.updated=utcnow(); s.commit()
    def bind_findings(self,*a,**kw): self.inner.bind_findings(*a,**kw)
    def start(self,key):
        self.inner.start(key); self.save()
    def ready(self,key):
        self.inner.ready(key); self.save()
    def outcome(self,item):
        self.inner.outcome(item); self.save()


def configured(body):
    settings=get_settings()
    updates={'aml_paid_enabled':False,'aml_getblock_api_key':''}
    if body.profile=='public':
        # Third-party API output redistribution is never implied by an API key.
        for name in ('goplus','publicaml','bewary','eagle_virtual','achivx','wallet_attribution','opensanctions'):
            field='aml_'+name+'_enabled'
            if field in type(settings).model_fields: updates[field]=False
        updates['aml_eagle_product_use_approved']=False
        updates['aml_optional_sources']=''
    for key,value in body.features.items():
        if key.startswith('aml_') and key.endswith('_enabled') and key in type(settings).model_fields:
            updates[key] = bool(getattr(settings,key)) and value
    return settings.model_copy(update=updates)


def execute(identity):
    with db.SessionLocal() as s:
        row=s.get(Job,identity); body=Check.model_validate(row.request)
        settings=configured(body)
        adapters=build_adapters(settings)
        service=AMLService(settings,adapters,public=body.public,indexed_relationships=body.indexedRelationships)
        progress=JobProgress(identity,settings,body.network)
        try:
            payload,version=service.basic_payload(s,body.network,body.targetType,body.target,publicaml_requested=body.providerLookup,live_issuer=body.liveIssuer,progress=progress)
            from app.aml.models import AMLReport
            report=AMLReport(cache_key='api:'+identity+':'+str(time.time_ns()),network=body.network,target_type=body.targetType,target=body.target,mode='basic',created_at=utcnow(),expires_at=utcnow()+timedelta(minutes=5),payload={'basic':payload,'external':None,'assessment':{'riskLevel':payload.get('riskLevel','unknown')}})
            s.add(report);s.flush()
            row=s.get(Job,identity); row.result={'payload':payload,'version':version,'reportId':str(report.id)}; row.state='complete';row.error=None;row.updated=utcnow();s.commit()
            from app.aml.source_retry import ensure
            ensure(s,report)
        except Exception as error:
            logging.getLogger('shixpeer.aml.api').warning('Screening job failed (%s)',type(error).__name__)
            s.rollback();row=s.get(Job,identity);row.state='failed';row.error='Screening could not be completed; retry this check.';row.updated=utcnow();s.commit()
        finally:
            for adapter in adapters.values():
                try: adapter.close()
                except Exception: pass


def work(stop):
    lease=int(os.getenv('AML_JOB_LEASE_SECONDS','600'))
    while not stop.is_set():
        identity=None
        try:
            with db.SessionLocal() as s:
                row=s.scalar(select(Job).where((Job.state=='queued')|((Job.state=='running')&(Job.updated<utcnow()-timedelta(seconds=lease)))).order_by(Job.created).with_for_update(skip_locked=True).limit(1))
                if row:
                    row.state='running';row.attempts+=1;row.updated=utcnow();identity=row.id;s.commit()
            if identity:execute(identity)
            else:stop.wait(1)
        except Exception:stop.wait(3)

@asynccontextmanager
async def lifespan(app):
    db.init_engine()
    if os.getenv('AML_AUTO_CREATE_SCHEMA','true').lower()=='true':
        with db.engine.begin() as conn:
            conn.execute(text('SELECT pg_advisory_xact_lock(781934122)'))
            Base.metadata.create_all(conn)
    if os.getenv('AML_AUTO_CREATE_SCHEMA','true').lower()!='true':
        Job.__table__.create(db.engine,checkfirst=True)
    stop=threading.Event()
    workers=[threading.Thread(target=work,args=(stop,),daemon=True) for _ in range(int(os.getenv('AML_WORKERS','2')))]
    for worker in workers:worker.start()
    if os.getenv('AML_COLLECTORS_ENABLED','true').lower()=='true':
        from app.aml.jobs import run_forever
        settings=get_settings(); service=AMLService(settings,build_adapters(settings))
        threading.Thread(target=run_forever,args=(stop,settings,service),daemon=True,name='aml-collectors').start()
    app.state.stop=stop
    yield
    stop.set()
    for worker in workers:worker.join(timeout=3)

app=FastAPI(title='Shixpeer AML API',version='0.1.1',lifespan=lifespan,root_path=os.getenv('AML_ROOT_PATH',''))
@app.exception_handler(ServiceError)
async def service_error(request,error):return JSONResponse({'detail':error.message,'code':error.code},status_code=error.status)

@app.get('/health')
def health():
    with db.SessionLocal() as s:s.execute(text('SELECT 1'))
    return {'status':'ok','version':'0.1.1'}

@app.get('/v1/sources')
def sources(auth=Depends(credential)):
    from app.aml.models import AMLSource
    rows=list(load(configured(Check(network='tronMainnet',target='catalog',idempotencyKey='catalog-read',profile='wallet' if auth[1] else 'public'))).values())
    with db.SessionLocal() as s:
        for row in rows:
            source=s.get(AMLSource,row['key'])
            row['sync']={'status':source.status,'datasetVersion':source.version,'verifiedAt':iso(source.verified_at),'expiresAt':iso(source.expires_at)} if source else {'status':'not_synced'}
    return {'sources':rows}

@app.post('/v1/checks',status_code=202)
def create(body:Check,auth=Depends(credential)):
    owner,internal=auth
    if body.profile=='wallet' and not internal:raise HTTPException(403,'Wallet profile requires an internal key')
    if not internal and body.features:raise HTTPException(403,'Provider overrides are internal only')
    body.target=target(body.network,body.targetType,body.target)
    with db.SessionLocal() as s:
        from app.aml.collectors import lock
        lock(s,'api-quota:'+owner)
        lock(s,'api:'+owner+':'+body.idempotencyKey)
        row=s.scalar(select(Job).where(Job.owner==owner,Job.request_key==body.idempotencyKey))
        if row:
            if row.request != body.model_dump():raise HTTPException(409,'Idempotency key already used for a different request')
            return document(row)
        from sqlalchemy import func
        active=s.scalar(select(func.count()).select_from(Job).where(Job.owner==owner,Job.state.in_(['queued','running'])))
        recent=s.scalar(select(func.count()).select_from(Job).where(Job.owner==owner,Job.created>utcnow()-timedelta(minutes=1)))
        if recent>=30:raise HTTPException(429,'New check quota reached; retry after a minute')
        if active>=int(os.getenv('AML_MAX_ACTIVE_PER_KEY','8')):raise HTTPException(429,'Too many active checks; wait for a current check to finish')
        now=utcnow(); row=Job(id=str(uuid.uuid4()),owner=owner,request_key=body.idempotencyKey,state='queued',request=body.model_dump(),progress={},updated=now,created=now)
        s.add(row);s.commit();return document(row)

def document(row):
    if row.result and row.result.get('reportId'):
        from app.aml.models import AMLReport
        with db.SessionLocal() as s:
            report=s.get(AMLReport,uuid.UUID(row.result['reportId']))
            if report:row.result={**row.result,'payload':report.payload['basic']}
    return {'id':row.id,'status':row.state,'progress':row.progress,'result':row.result,'error':row.error,'updatedAt':iso(row.updated),'attempts':row.attempts}

def owned(s,identity,owner):
    row=s.get(Job,identity)
    if row is None or row.owner!=owner:raise HTTPException(404,'Check not found')
    return row

@app.get('/v1/checks/{identity}')
def read(identity:uuid.UUID,auth=Depends(credential)):
    with db.SessionLocal() as s:return document(owned(s,str(identity),auth[0]))

@app.post('/v1/checks/{identity}/retry',status_code=202)
def retry(identity:uuid.UUID,auth=Depends(credential)):
    with db.SessionLocal() as s:
        row=owned(s,str(identity),auth[0])
        if row.state=='failed' or (row.result and any(c.get('status')=='unavailable' for c in row.result.get('payload',{}).get('checks',[]))):
            if (utcnow()-row.updated.replace(tzinfo=utcnow().tzinfo)).total_seconds()<60:raise HTTPException(429,'Retry is available after 60 seconds')
            row.state='queued';row.updated=utcnow();s.commit()
        return document(row)
