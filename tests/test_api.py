
import os
import pytest
from app import main
from app import auth

@pytest.fixture(scope='module')
def client(tmp_path):
    dbfile = tmp_path / "test.db"
    os.environ['DB_PATH'] = str(dbfile)
    auth.init_db()
    main.app.config['TESTING'] = True
    client = main.app.test_client()
    yield client

def test_register_login_and_messages(client):
    r = client.post('/api/register', json={'username':'testuser','password':'pass'})
    assert r.status_code == 201
    r = client.post('/api/login', json={'username':'testuser','password':'pass'})
    assert r.status_code == 200
    token = r.get_json().get('token')
    assert token
    headers = {'Authorization': 'Bearer ' + token}
    r = client.post('/api/messages', json={'sender':'you','content':'hello'}, headers=headers)
    assert r.status_code == 201
    r = client.get('/api/messages', headers=headers)
    assert r.status_code == 200
    msgs = r.get_json().get('messages', [])
    assert any('hello' in m['content'] for m in msgs)
