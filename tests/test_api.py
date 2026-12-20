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

def test_auth_queue_idempotency_and_isolation(api):
    body={'network':'tronMainnet','target':'TQTxtrqxNcZyGhbPdEUszFw719ETQM7FHX','idempotencyKey':'api-test-'+str(time.time_ns())}
    public={'Authorization':'Bearer test-public-key'}
    internal={'Authorization':'Bearer test-internal-key'}
    assert api.post('/v1/checks',json=body).status_code==401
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

def test_all_clients_use_the_same_source_policy(monkeypatch):
    from app.config import Settings
    enabled = ('aml_publicaml_enabled','aml_eagle_virtual_enabled',
               'aml_achivx_enabled','aml_bewary_enabled','aml_goplus_enabled',
               'aml_opensanctions_enabled','aml_wallet_attribution_enabled')
    expected=Settings().model_copy(update={key:True for key in enabled})
    monkeypatch.setattr(server,'get_settings',lambda:expected)
    ordinary=server.Check(network='tronMainnet',target='x',idempotencyKey='same-policy-1')
    legacy=server.Check.model_validate({**ordinary.model_dump(), 'profile':'public',
                                      'features':{key:False for key in enabled}})
    assert 'profile' not in server.Check.model_fields
    assert 'features' not in server.Check.model_fields
    for request in (ordinary,legacy):
        actual=server.configured(request)
        assert all(getattr(actual,key) for key in enabled)
    assert server.configured(ordinary).model_dump()==server.configured(legacy).model_dump()


def test_legacy_requests_keep_their_idempotency(api):
    from app import db
    body={'network':'tronMainnet','target':'TQTxtrqxNcZyGhbPdEUszFw719ETQM7FHX','idempotencyKey':'legacy-'+str(time.time_ns())}
    headers={'Authorization':'Bearer test-public-key'}
    first=api.post('/v1/checks',json=body,headers=headers).json()
    with db.SessionLocal() as s:
        row=s.get(server.Job,first['id'])
        row.request={**row.request,'profile':'public','features':{'aml_publicaml_enabled':False}}
        s.commit()
    repeated=api.post('/v1/checks',json=body,headers=headers)
    assert repeated.status_code==202
    assert repeated.json()['id']==first['id']
