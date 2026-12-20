"""Durable branch queue. No wallet secrets, installation keys or private labels."""
import uuid
from datetime import datetime
from sqlalchemy import String,Integer,BigInteger,Boolean,DateTime,ForeignKey,UniqueConstraint,Index,Uuid,JSON
from sqlalchemy.orm import Mapped,mapped_column
from app.db import Base
from sqlalchemy.dialects.postgresql import JSONB
Document=JSONB().with_variant(JSON(),"sqlite")

class BranchJob(Base):
 __tablename__='aml_branch_jobs'
 __table_args__=(UniqueConstraint('cache_key'),Index('ix_branch_jobs_due','status','next_at','updated_at'))
 id:Mapped[uuid.UUID]=mapped_column(Uuid,primary_key=True,default=uuid.uuid4)
 cache_key:Mapped[str]=mapped_column(String(128))
 network:Mapped[str]=mapped_column(String(64))
 address:Mapped[str]=mapped_column(String(128))
 depth:Mapped[int]=mapped_column(Integer)
 status:Mapped[str]=mapped_column(String(32),default='queued')
 snapshot_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
 created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
 updated_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
 next_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
 context:Mapped[dict]=mapped_column(Document,default=dict)
 classify_cursor:Mapped[int]=mapped_column(BigInteger,default=0)
 source_version:Mapped[str]=mapped_column(String(128),default='')
 source_coverage:Mapped[list]=mapped_column(Document,default=list)
 error_code:Mapped[str|None]=mapped_column(String(64))
 attempts:Mapped[int]=mapped_column(Integer,default=0)

class BranchScan(Base):
 __tablename__='aml_branch_scans'
 __table_args__=(UniqueConstraint('job_id','address'),Index('ix_branch_scans_queue','job_id','status','updated_at'))
 id:Mapped[int]=mapped_column(BigInteger,primary_key=True,autoincrement=True)
 job_id:Mapped[uuid.UUID]=mapped_column(ForeignKey('aml_branch_jobs.id',ondelete='CASCADE'))
 address:Mapped[str]=mapped_column(String(128))
 status:Mapped[str]=mapped_column(String(32),default='queued')
 cursor:Mapped[dict]=mapped_column(Document,default=dict)
 pages:Mapped[int]=mapped_column(Integer,default=0)
 updated_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))

class BranchReceipt(Base):
 __tablename__='aml_branch_receipts'
 __table_args__=(UniqueConstraint('job_id','tx_id'),Index('ix_branch_receipts_queue','job_id','status','id'),Index('ix_branch_receipts_reuse','tx_id','status'))
 id:Mapped[int]=mapped_column(BigInteger,primary_key=True,autoincrement=True)
 job_id:Mapped[uuid.UUID]=mapped_column(ForeignKey('aml_branch_jobs.id',ondelete='CASCADE'))
 tx_id:Mapped[str]=mapped_column(String(128))
 expected:Mapped[list]=mapped_column(Document,default=list)
 status:Mapped[str]=mapped_column(String(32),default='queued')

class BranchTransfer(Base):
 __tablename__='aml_branch_transfers'
 __table_args__=(UniqueConstraint('job_id','tx_id','event_index'),Index('ix_branch_transfers_to','job_id','recipient','id'))
 id:Mapped[int]=mapped_column(BigInteger,primary_key=True,autoincrement=True)
 job_id:Mapped[uuid.UUID]=mapped_column(ForeignKey('aml_branch_jobs.id',ondelete='CASCADE'))
 tx_id:Mapped[str]=mapped_column(String(128))
 event_index:Mapped[int]=mapped_column(Integer)
 sender:Mapped[str]=mapped_column(String(128))
 recipient:Mapped[str]=mapped_column(String(128))
 asset:Mapped[str]=mapped_column(String(64))
 amount:Mapped[str]=mapped_column(String(128))
 at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
 block:Mapped[int]=mapped_column(BigInteger)

class BranchNode(Base):
 __tablename__='aml_branch_nodes'
 __table_args__=(UniqueConstraint('job_id','address','depth'),Index('ix_branch_nodes_queue','job_id','status','id'))
 id:Mapped[int]=mapped_column(BigInteger,primary_key=True,autoincrement=True)
 job_id:Mapped[uuid.UUID]=mapped_column(ForeignKey('aml_branch_jobs.id',ondelete='CASCADE'))
 address:Mapped[str]=mapped_column(String(128))
 depth:Mapped[int]=mapped_column(Integer)
 cutoff_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
 parent_address:Mapped[str|None]=mapped_column(String(128))
 parent_transfer:Mapped[int|None]=mapped_column(ForeignKey('aml_branch_transfers.id',ondelete='CASCADE'))
 cursor:Mapped[int]=mapped_column(BigInteger,default=0)
 status:Mapped[str]=mapped_column(String(32),default='queued')

class BranchFinding(Base):
 __tablename__='aml_branch_findings'
 __table_args__=(UniqueConstraint('job_id','address','source_id'),Index('ix_branch_findings_page','job_id','id'))
 id:Mapped[int]=mapped_column(BigInteger,primary_key=True,autoincrement=True)
 job_id:Mapped[uuid.UUID]=mapped_column(ForeignKey('aml_branch_jobs.id',ondelete='CASCADE'))
 address:Mapped[str]=mapped_column(String(128))
 source_id:Mapped[str]=mapped_column(String(64))
 depth:Mapped[int]=mapped_column(Integer)
 category:Mapped[str]=mapped_column(String(64))
