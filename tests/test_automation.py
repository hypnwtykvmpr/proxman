import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_companion import proxman, WG
import test_api

class AutomationStoreTests(unittest.TestCase):
    def test_vault_and_idempotent_import_keep_secrets_out_of_snapshots(self):
        with tempfile.TemporaryDirectory() as root:
            s=proxman.Store(root)
            setup=s.create_setup({'email':'person@example.test','name':'Personal Proton'})
            private=s.setup_credentials(setup['id'])
            self.assertGreaterEqual(len(private['password']),24)
            self.assertNotIn('password',json.dumps(setup))
            self.assertEqual(proxman.Store(root).setup_credentials(setup['id']),private)
            a=s.add({'provider':'proton','name':'Personal Proton','wireguard':WG,'setupId':setup['id']})
            b=s.add({'provider':'proton','name':'Personal Proton','wireguard':WG,'setupId':setup['id']})
            self.assertEqual(a,b);self.assertEqual(len(s.all()),1)
            self.assertNotIn(private['password'],json.dumps(s.public_accounts()))
            self.assertNotIn('password',json.dumps(s.list_setups()))
            self.assertEqual(s.list_setups()[0]['accountId'],a['id'])

class BrokerTests(unittest.TestCase):
    def test_broker_targets_one_profile_and_commands_execute_once(self):
        b=proxman.BrowserBroker()
        a='a'*32;c='c'*32
        b.poll({'profileId':a,'state':{'enabled':False}})
        b.poll({'profileId':c,'state':{}})
        job=b.submit({'profileId':a,'command':{'type':'state'}})
        self.assertEqual(b.poll({'profileId':c,'state':{}})['commands'],[])
        got=b.poll({'profileId':a,'state':{}})['commands']
        self.assertEqual(got[0]['id'],job['id'])
        self.assertEqual(b.poll({'profileId':a,'state':{}})['commands'],[])
        with self.assertRaises(ValueError):b.finish({'profileId':c,'id':job['id'],'result':{'ok':True}})
        b.finish({'profileId':a,'id':job['id'],'result':{'ok':True,'value':{'enabled':False}}})
        self.assertEqual(b.result(job['id'])['status'],'complete')
        with self.assertRaises(ValueError):b.submit({'profileId':a,'command':{'type':'proton-start'}})
    def test_offline_profile_and_expired_jobs_do_not_execute_later(self):
        b=proxman.BrowserBroker()
        with self.assertRaises(ValueError):b.submit({'profileId':'a'*32,'command':{'type':'state'}})
        b.poll({'profileId':'a'*32,'state':{}})
        job=b.submit({'profileId':'a'*32,'command':{'type':'state'}})
        with patch.object(proxman,'milliseconds',return_value=proxman.milliseconds()+120000):
            self.assertEqual(b.poll({'profileId':'a'*32,'state':{}})['commands'],[])
            self.assertEqual(b.result(job['id'])['status'],'expired')

    def test_completed_history_does_not_block_normal_agent_monitoring(self):
        b=proxman.BrowserBroker();profile='a'*32
        b.poll({'profileId':profile,'state':{}})
        for _ in range(105):
            job=b.submit({'profileId':profile,'command':{'type':'state'}})
            b.poll({'profileId':profile,'state':{}})
            b.finish({'profileId':profile,'id':job['id'],'result':{'ok':True}})
        self.assertEqual(b.result(job['id'])['status'],'complete')
        self.assertLessEqual(len(b.jobs),201)

class DecisionTests(unittest.TestCase):
    def test_decision_input_is_allowlisted_and_secrets_never_go_to_service(self):
        d=proxman.DecisionService()
        with self.assertRaises(ValueError):d.decide({'captcha':True,'password':'secret'})
        with patch.object(d,'_request',return_value={'answers':{'next_step':{'value':'wait_for_human','metadata':{'confidence':.9}}}}) as request:
            r=d.decide({'captcha':True})
            self.assertEqual(r['choice'],'wait_for_human')
            self.assertNotIn('secret',json.dumps(request.call_args.args))
            d.decide({'captcha':True});self.assertEqual(request.call_count,1)
        with patch.object(d,'_request',side_effect=OSError):
            self.assertEqual(d.decide({'unknown':True})['available'],False)

    def test_explicit_decision_questions_are_checked_for_secrets_too(self):
        d=proxman.DecisionService()
        payload={'state':{'task':'Choose a test'},'questions':{'next':{'type':'choice','instructions':'PrivateKey = DUMMY-SECRET','criteria':['a','b']}}}
        with patch.object(d,'_request') as request:
            with self.assertRaises(ValueError):d.evaluate(payload)
            request.assert_not_called()

class AutomationApiTests(unittest.TestCase):
    setUp = test_api.ApiTests.setUp
    tearDown = test_api.ApiTests.tearDown
    request = test_api.ApiTests.request
    def test_setup_and_browser_apis_are_authenticated_and_secret_free_by_default(self):
        self.assertEqual(self.request('/v1/proton/setups',{'email':'person@example.test'},token=False)[0],401)
        code,s=self.request('/v1/proton/setups',{'email':'person@example.test'})
        self.assertEqual(code,201)
        self.assertNotIn('password',json.dumps(s))
        self.assertIn('password',self.request('/v1/proton/setups/'+s['id'])[1])
        self.assertNotIn('password',json.dumps(self.request('/v1/proton/setups')[1]))
        self.assertEqual(self.request('/v1/decisions/proton',{'privateKey':'secret'})[0],400)
        self.assertEqual(self.request('/v1/browser/poll',{'profileId':'a'*32,'state':{}})[0],200)
        self.assertEqual(len(self.request('/v1/browsers')[1]['browsers']),1)
