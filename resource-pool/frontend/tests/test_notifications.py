"""Current-user notification rules and the existing key-session HTTP boundary."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'frontend/scripts'))
from aiohttp import ClientSession, web
from aiohttp.test_utils import TestClient,TestServer
from control_common import ControlError
from queue_http import COOKIE,install_queue
from queue_notifications import build_personal_feed,build_feed,task_events
from queue_sso import QueueSso
from queue_store import QueueStore
from queue_unified import UnifiedQueue


class FeedFixture:
    def setup_feed(self):
        self.temporary=tempfile.TemporaryDirectory();self.root=Path(self.temporary.name)
        self.store=QueueStore(self.root/'queue.db');self.queue=UnifiedQueue(self.store,['NODE1','NODE2'])
        self.token=self.store.login_without_password('u00000001','本人')
        self.user=self.store.user(self.token)
        self.user.update(key_authenticated=True,key_fingerprint='SHA256:'+'A'*43,registered=True)
        other_token=self.store.login_without_password('u00000002','另一人')
        self.other=self.store.user(other_token)
        self.other.update(key_authenticated=True,key_fingerprint='SHA256:'+'B'*43,registered=True)
        self.now=time.time()

    def ready_task(self,job='mine',owner=None,allowed=None,**overrides):
        value={'id':job,'account':(owner or self.user)['id'],'title':'','state':'ready',
               'created':self.now-10,'requested_seconds':600,'cards':1,'fixed_node':'NODE1',
               'allocations':'{"NODE1":[0]}','ready_since':self.now,'claim_before':self.now+600,
               'offer_id':'offer-'+job,'allowed_employees':json.dumps(allowed or []),**overrides}
        with self.store.db() as db:
            columns=','.join(value)
            db.execute('INSERT INTO unified_tasks ('+columns+') VALUES ('+','.join('?' for _ in value)+')',tuple(value.values()))

    def notice(self,ident,employee=None,allowed=None,at=None,kind='preempted'):
        with self.store.db() as db:
            db.execute('INSERT INTO unified_notice_events VALUES(?,?,?,?,?,?,?,?)',
                       (ident,kind,ident+'-job',employee or self.user['employee'],'测试',
                        json.dumps(allowed or []),at if at is not None else self.now-1,
                        json.dumps({'message':'合成通知','limit':3})))

    def feed(self,user=None):
        return build_personal_feed(self.queue,self.store,None,user or self.user,'cluster-one','测试池')


class PersonalFeedTests(FeedFixture,unittest.TestCase):
    def setUp(self):self.setup_feed()
    def tearDown(self):self.temporary.cleanup()

    def test_only_owner_and_explicit_collaborator_receive_task_events(self):
        self.ready_task('mine')
        self.ready_task('other-private',owner=self.other)
        self.ready_task('shared',owner=self.other,allowed=[self.user['employee']])
        feed=self.feed()
        self.assertEqual({e['job'] for e in feed['events']},{'mine','shared'})
        self.assertEqual(feed['identity']['fingerprint'],self.user['key_fingerprint'])
        self.assertNotIn(self.other['name'],json.dumps(feed,ensure_ascii=False))
        self.assertTrue(all(self.user['employee'] in e['body'] for e in feed['events']))

    def test_administrator_does_not_subscribe_to_everyone(self):
        self.ready_task('other-private',owner=self.other)
        self.user['admin']=True
        self.assertEqual(self.feed()['events'],[])

    def test_history_is_scoped_and_expired_or_future_events_are_omitted(self):
        self.notice('owned')
        self.notice('shared',employee=self.other['employee'],allowed=[self.user['employee']])
        self.notice('private',employee=self.other['employee'])
        self.notice('expired',at=self.now-86401)
        self.notice('future',at=self.now+600)
        self.assertEqual({e['key'] for e in self.feed()['events']},{'owned','shared'})

    def test_keys_are_stable_and_new_offer_changes_the_event_key(self):
        self.ready_task()
        a=self.feed();b=self.feed()
        self.assertEqual([e['key'] for e in a['events']],[e['key'] for e in b['events']])
        with self.store.db() as db:db.execute("UPDATE unified_tasks SET offer_id='new-offer'")
        self.assertNotEqual(a['events'][0]['key'],self.feed()['events'][0]['key'])

    def test_expired_ready_offer_has_no_ready_notice(self):
        self.ready_task(claim_before=self.now-1)
        self.assertFalse(any(e['kind'] in ('ready','ready-reminder') for e in self.feed()['events']))
        with self.store.db() as db:
            row=db.execute('SELECT state,offer_id FROM unified_tasks').fetchone()
        self.assertEqual((row['state'],row['offer_id']),('ready','offer-mine'))

    def test_personal_feed_does_not_schedule_but_default_view_still_does(self):
        self.ready_task()
        with patch.object(self.queue,'_schedule',wraps=self.queue._schedule) as schedule:
            self.feed()
            schedule.assert_not_called()
            self.queue.view(None)
            schedule.assert_called_once()

    def test_feed_does_not_change_reservations_or_enumerate_accounts(self):
        self.ready_task()
        with self.store.db() as db:before='\n'.join(db.iterdump())
        self.feed()
        with self.store.db() as db:after='\n'.join(db.iterdump())
        self.assertEqual(before,after)
        self.assertNotIn('recipients',self.feed())

    def test_binding_and_key_identity_are_required(self):
        with self.assertRaises(ControlError) as caught:
            build_personal_feed(self.queue,self.store,None,self.user,'','测试池')
        self.assertEqual(caught.exception.status,503)
        for changes in ({'key_authenticated':False},{'key_fingerprint':'invalid'},{'employee':'invalid'}):
            with self.subTest(changes=changes),self.assertRaises(ControlError) as caught:
                self.feed({**self.user,**changes})
            self.assertEqual(caught.exception.status,401)

    def test_private_export_uses_same_personal_event_rules(self):
        self.ready_task();self.notice('own-history')
        personal=self.feed()
        internal=build_feed(self.queue,self.store,None)
        own=[e for e in internal['events'] if e['recipient']==self.user['employee']]
        self.assertEqual({e['key'] for e in personal['events']},{e['key'] for e in own})
        self.assertEqual({e['kind'] for e in personal['events']},{e['kind'] for e in own})


class NotificationHttpTests(FeedFixture,unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.setup_feed();self.revoked=False;self.gateway_down=False
        gateway=web.Application()
        async def profile(request):
            if self.gateway_down:return web.json_response({'error':'unavailable'},status=503)
            if self.revoked:return web.json_response({'error':'login_expired'},status=401)
            data=await request.json()
            if data.get('grant')!='own-grant':return web.json_response({'error':'invalid'},status=403)
            return web.json_response({'profile':{'employee':self.user['employee'],'name':self.user['name'],
                                                 'fingerprint':self.user['key_fingerprint'],'role':'viewer'}})
        gateway.router.add_post('/client/queue-profile',profile)
        async def legacy_policy(request):
            return web.json_response({'key_required':False})
        gateway.router.add_post('/client/queue-legacy-policy',legacy_policy)
        self.gateway=TestServer(gateway);await self.gateway.start_server()
        self.http=ClientSession()
        app=web.Application();app['http']=self.http
        self.config={'nodes':{'NODE1':{},'NODE2':{}},'ownership':{'cluster_id':'cluster-one'},
                     'title':'HTTP测试池','audit_log':str(self.root/'audit.log'),
                     'task_queue':{'database':str(self.store.path),'unified_queue':True,
                                   'background_scheduler':False,'key_only_auth':True,
                                   'ssh_key_source_url':str(self.gateway.make_url('')).rstrip('/')}}
        async def no_admin(request):raise ControlError(403,'not admin')
        install_queue(app,self.config,no_admin,no_admin)
        # Bind through the existing session table contract, with a real HTTP
        # source endpoint; no authentication shortcut is added to the product.
        QueueSso(self.store,self.config['task_queue']['ssh_key_source_url']).bind(self.token,{'grant':'own-grant','profile':self.user})
        self.client=TestClient(TestServer(app));await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close();await self.http.close();await self.gateway.close();self.temporary.cleanup()

    async def get_feed(self,token=None,query=''):
        headers={'Cookie':COOKIE+'='+(token or self.token)}
        return await self.client.get('/a5-queue/api/notifications'+query,headers=headers)

    async def test_cookie_key_sso_and_cluster_bound_current_user_only(self):
        self.ready_task();self.ready_task('private',owner=self.other)
        response=await self.get_feed(query='?employee='+self.other['employee'])
        self.assertEqual(response.status,200)
        feed=await response.json()
        self.assertEqual(feed['identity']['employee'],self.user['employee'])
        self.assertEqual(feed['pool_title'],'HTTP测试池')
        self.assertEqual(feed['cluster_id'],'cluster-one')
        self.assertEqual({e['job'] for e in feed['events']},{'mine'})
        self.assertEqual(response.headers['Cache-Control'],'no-store')
        self.assertIn('Cookie',response.headers['Vary'])

    async def test_missing_legacy_only_or_invalid_cookie_does_not_authorize(self):
        response=await self.client.get('/a5-queue/api/notifications')
        self.assertEqual(response.status,401)
        response=await self.get_feed('invalid')
        self.assertEqual(response.status,401)
        plain=self.store.login_without_password('u00000003','未绑定')
        response=await self.get_feed(plain)
        self.assertEqual(response.status,401)

    async def test_revoked_key_and_gateway_failure_do_not_return_empty_success(self):
        self.revoked=True;response=await self.get_feed()
        self.assertEqual(response.status,401)
        self.revoked=False;self.gateway_down=True;response=await self.get_feed()
        self.assertEqual(response.status,503)

    async def test_unbound_cluster_is_service_error(self):
        self.config['ownership']={}
        response=await self.get_feed()
        self.assertEqual(response.status,503)

    async def test_logout_stops_same_browser_cookie_feed(self):
        response=await self.get_feed();self.assertEqual(response.status,200)
        response=await self.client.post('/a5-queue/api/logout',json={},headers={
            'Cookie':COOKIE+'='+self.token,'X-A5-Queue':'queue-v1',
            'Origin':str(self.client.make_url('')).rstrip('/')})
        self.assertEqual(response.status,200)
        response=await self.get_feed()
        self.assertEqual(response.status,401)


if __name__=='__main__':unittest.main()
