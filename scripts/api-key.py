#!/usr/bin/env python3
"""Issue a self-hosted API key locally; never send it to a public issue or frontend."""
from pathlib import Path
import os,secrets,subprocess
root=Path(__file__).resolve().parents[1]
path=root/'.env'
if not path.exists():raise SystemExit('Run scripts/install.sh first')
key=secrets.token_urlsafe(36)
lines=path.read_text().splitlines();found=False
for i,line in enumerate(lines):
    if line.startswith('AML_API_KEYS='):
        lines[i]=line.rstrip(',')+(',' if line.split('=',1)[1] else '')+key;found=True;break
if not found:lines.append('AML_API_KEYS='+key)
# Preserve permissions while replacing the credential file atomically.
temporary=path.with_name('.env.new')
fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,'w') as stream:stream.write('\n'.join(lines)+'\n')
os.replace(temporary,path)
subprocess.run(['docker','compose','up','-d','--no-deps','api'],cwd=root,check=True)
print('New API key (store privately): '+key)
