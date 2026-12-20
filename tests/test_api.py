import time
import pytest
from fastapi.testclient import TestClient
from app import server

@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv('AML_API_KEYS','test-public-key')
    monkeypatch.setenv('AML_INTERNAL_KEY','test-internal-key')
    monkeypatch.setenv('AML_COLLECTORS_ENABLED','false')
    monkeypatch.setattr(server.AMLService,'basic_payload',lambda *a,**kw:({'checks':[],'sources':[],'indicators':[],'riskLevel':'unknown'},'test-version'))
    with TestClient(server.app) as client: yield client

def test_auth_queue_idempotency_isolation_and_profile(api):
    body={'network':'tronMainnet','target':'TQTxtrqxNcZyGhbPdEUszFw719ETQM7FHX','idempotencyKey':'api-test-'+str(time.time_ns())}
    public={'Authorization':'Bearer test-public-key'}
    internal={'Authorization':'Bearer test-internal-key'}
    assert api.post('/v1/checks',json=body).status_code==401
    assert api.post('/v1/checks',json={**body,'profile':'wallet'},headers=public).status_code==403
    r=api.post('/v1/checks',json=body,headers=public)
    assert r.status_code==202, r.text
    identity=r.json()['id']
    assert api.post('/v1/checks',json=body,headers=public).json()['id']==identity
    assert api.post('/v1/checks',json={**body,'target':'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'},headers=public).status_code==409
    assert api.get('/v1/checks/'+identity,headers=internal).status_code==404
    for _ in range(100):
        value=api.get('/v1/checks/'+identity,headers=public).json()
        if value['status'] in ('complete','failed'):break
        time.sleep(.05)
    assert value['status']=='complete', value
    assert value['result']['version']=='test-version'
    assert api.get('/health').json()['status']=='ok'
    assert api.get('/openapi.json').status_code==200

def test_public_profile_disables_restricted_providers():
    settings=server.configured(server.Check(network='tronMainnet',target='x',idempotencyKey='policy-test'))
    for key in ('aml_publicaml_enabled','aml_eagle_virtual_enabled','aml_achivx_enabled','aml_bewary_enabled','aml_goplus_enabled','aml_opensanctions_enabled'):
        assert getattr(settings,key) is False
