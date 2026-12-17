import app
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
from threading import Thread
from http.client import HTTPConnection
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import ipaddress
import json

META = {'user_agent':'QA browser', 'language':'pt-BR', 'timezone':'America/Sao_Paulo', 'screen_width':390, 'screen_height':844}
PAYLOAD = {'consent':True, 'external_lookup_consent':False, 'browser_metadata':META}

class TestRealCollection(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.old = app.DB, app.ORIGIN, app.ADMIN_TOKEN, app.ENABLE_LOOKUP, app.TRUSTED_PROXIES
        app.DB = Path(self.tmp.name)/'test.db'
        app.ADMIN_TOKEN = 'test-only-not-a-real-secret-' + 'a'*32
        app.ENABLE_LOOKUP = False
        app.TRUSTED_PROXIES = []
        self.server = app.ThreadingHTTPServer(('127.0.0.1',0),app.Handler)
        self.port = self.server.server_port
        app.ORIGIN = f'http://127.0.0.1:{self.port}'
        self.thread=Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join()
        app.DB, app.ORIGIN, app.ADMIN_TOKEN, app.ENABLE_LOOKUP, app.TRUSTED_PROXIES = self.old
        self.tmp.cleanup()
    def req(self,path,data=None,admin=False,headers=None,raw=None):
        conn=HTTPConnection('127.0.0.1',self.port,timeout=15)
        h={'Content-Type':'application/json','Origin':app.ORIGIN}
        if admin: h['Authorization']='Bearer '+app.ADMIN_TOKEN
        h.update(headers or {})
        conn.request('GET' if data is None and raw is None else 'POST',path,body=raw if raw is not None else None if data is None else json.dumps(data),headers=h)
        r=conn.getresponse(); status, body = r.status, r.read(); conn.close()
        return status,json.loads(body)
    def new(self):
        s,r=self.req('/api/sessions',{'ttl':1},True)
        self.assertEqual(s,201)
        return '/api/sessions/'+r['id']
    def test_real_ip_and_metadata(self):
        path=self.new()
        self.assertIsNone(self.req(path)[1]['evidence'])
        s,r=self.req(path+'/complete',PAYLOAD,headers={'X-Forwarded-For':'8.8.8.8'})
        self.assertEqual(s,200)
        e=r['evidence']; self.assertFalse(e['synthetic'])
        self.assertEqual(e['network']['ip'],'127.0.0.1')
        self.assertEqual(e['browser_metadata'],META)
        self.assertEqual(e['network']['enrichment']['status'],'not_requested')
        self.assertEqual(self.req(path+'/complete',PAYLOAD)[0],409)
    def test_admin_isolation(self):
        self.assertEqual(self.req('/api/sessions')[0],401)
        self.assertEqual(self.req('/api/sessions',{'ttl':1})[0],401)
        self.assertEqual(self.req('/api/sessions',admin=True)[0],200)
        self.assertEqual(self.req('/data/admin.token')[0],404)
        self.assertEqual(self.req('/../app.py')[0],404)
    def test_consent_and_validation(self):
        path=self.new()
        for data in [{},dict(PAYLOAD,consent=False),dict(PAYLOAD,consent=1),dict(PAYLOAD,external_lookup_consent=1),dict(PAYLOAD,browser_metadata={'bad':'value'}),dict(PAYLOAD,ip='8.8.8.8')]:
            self.assertEqual(self.req(path+'/complete',data)[0],400)
        self.assertEqual(self.req(path+'/complete',raw='[]')[0],400)
        self.assertEqual(self.req(path+'/complete',raw='{bad')[0],400)
        self.assertEqual(self.req(path+'/complete',raw='x'*4097)[0],400)
    def test_csrf_host_origin(self):
        self.assertEqual(self.req('/api/sessions',{'ttl':1},True,{'Origin':'https://evil.test'})[0],403)
        self.assertEqual(self.req('/api/sessions',admin=True,headers={'Host':'evil.test'})[0],403)
    def test_revocation_erases(self):
        path=self.new(); self.req(path+'/complete',PAYLOAD)
        r=self.req(path+'/revoke',{})[1]
        self.assertEqual(r['status'],'revoked'); self.assertIsNone(r['evidence'])
        self.assertIsNone(self.req(path)[1]['evidence'])
        self.assertEqual(self.req(path+'/complete',PAYLOAD)[0],409)
    def test_expiry(self):
        path=self.new()
        with app.db() as con: con.execute('UPDATE sessions SET expires=0')
        self.assertEqual(self.req(path+'/complete',PAYLOAD)[0],409)
    def test_retention(self):
        self.new()
        with app.db() as con: con.execute('UPDATE sessions SET created=0')
        self.assertEqual(self.req('/api/sessions',admin=True)[1],[])
    def test_external_opt_in(self):
        path=self.new()
        with patch.object(app,'lookup_ip') as lookup:
            self.assertEqual(self.req(path+'/complete',dict(PAYLOAD,external_lookup_consent=True))[0],400)
            lookup.assert_not_called()
            app.ENABLE_LOOKUP=True
            self.req(path+'/complete',PAYLOAD); lookup.assert_not_called()
        path=self.new()
        with patch.object(app,'lookup_ip',return_value={'status':'available','transmission_attempted':True}) as lookup:
            self.assertEqual(self.req(path+'/complete',dict(PAYLOAD,external_lookup_consent=True))[0],200)
            lookup.assert_called_once_with('127.0.0.1')
    def test_private_ip_never_sent(self):
        with patch.object(app,'build_opener') as opener:
            self.assertEqual(app.lookup_ip('127.0.0.1')['status'],'unavailable_non_public_ip')
            opener.assert_not_called()
    def test_trusted_proxy(self):
        app.TRUSTED_PROXIES=[ipaddress.ip_network('127.0.0.1/32')]
        self.assertEqual(app.observed_ip('127.0.0.1','1.1.1.1, 8.8.8.8'),('8.8.8.8','trusted_proxy_x_forwarded_for'))
        self.assertEqual(app.observed_ip('8.8.8.8','1.1.1.1'),('8.8.8.8','socket_peer'))
        path=self.new()
        self.assertEqual(self.req(path+'/complete',PAYLOAD,headers={'X-Forwarded-For':'https://evil.test'})[0],400)
    def test_concurrent_replay(self):
        path=self.new()
        with ThreadPoolExecutor(max_workers=2) as pool:
            codes=list(pool.map(lambda _:self.req(path+'/complete',PAYLOAD)[0],range(2)))
        self.assertEqual(sorted(codes),[200,409])
    def test_session_isolation(self):
        first, second=self.new(),self.new()
        self.req(first+'/complete',PAYLOAD)
        self.assertIsNone(self.req(second)[1]['evidence'])
        self.assertEqual(self.req('/api/sessions/'+'0'*32)[0],404)
    def test_bad_ttl(self):
        for ttl in [True,0,61,'1',[],{}]:
            self.assertEqual(self.req('/api/sessions',{'ttl':ttl},True)[0],400)
    def test_proxy_api_failure(self):
        with patch.object(app,'build_opener',side_effect=TimeoutError):
            self.assertEqual(app.lookup_ip('1.1.1.1')['status'],'unavailable')

if __name__=='__main__': unittest.main()
