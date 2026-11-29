"""The agent API may start an existing-account sign-in, and only that (D20).

The owner's ruling is the consent: if the page asks for no password and no CAPTCHA, he must not be
asked to click anything — including Proxman's own authorize button. Create-mode signup is excluded
because Proton's terms forbid automated account creation, so its submit stays the human's press.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location('proxman', ROOT / 'companion' / 'proxman.py')
proxman = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxman)


class AgentProtonStartTests(unittest.TestCase):
    def setUp(self):
        self.broker = proxman.BrowserBroker()
        self.profile = 'profile-test'
        self.broker.profiles[self.profile] = {'profileId': self.profile, 'lastSeen': proxman.milliseconds()}

    def submit(self, command):
        return self.broker.submit({'profileId': self.profile, 'command': command})

    def test_existing_account_sign_in_is_allowed(self):
        job = self.submit({'type': 'proton-start', 'mode': 'existing', 'email': 'owner@example.com'})
        self.assertEqual(job['status'], 'queued')
        self.assertEqual(self.broker.jobs[job['id']]['command']['mode'], 'existing')

    def test_create_mode_signup_is_still_refused(self):
        for command in ({'type': 'proton-start', 'mode': 'create'},
                        {'type': 'proton-start'},
                        {'type': 'proton-start', 'mode': 'whatever'}):
            with self.subTest(command=command):
                with self.assertRaises(ValueError) as caught:
                    self.submit(command)
                message = str(caught.exception)
                self.assertIn('existing account only', message)
                self.assertIn('authorize and submit a new signup', message)

    def test_a_refused_command_is_not_queued(self):
        with self.assertRaises(ValueError):
            self.submit({'type': 'proton-start', 'mode': 'create'})
        self.assertEqual(self.broker.jobs, {})

    def test_the_update_command_is_deliverable_but_oracle_is_not(self):
        job = self.submit({'type': 'reload-extension'})
        self.assertEqual(job['status'], 'queued')
        with self.assertRaises(ValueError):
            self.submit({'type': 'oracle-start'})
        self.assertNotIn('oracle-start', proxman.BrowserBroker.COMMANDS)

    def test_the_worker_advertises_capabilities_the_watcher_can_poll(self):
        source = (ROOT / 'extension' / 'background.js').read_text(encoding='utf-8')
        self.assertIn('CAPABILITIES', source)
        for capability in ('reload-extension', 'proton-start:existing'):
            self.assertIn(capability, source, f'{capability} must be advertised in capabilities')
        self.assertNotIn('oracle-start', source)
        self.assertIn('capabilities: CAPABILITIES', source, 'state() must publish the list')

    def test_an_agent_may_not_rearm_a_closed_tab(self):
        # `restart` replaces the record left by a tab the OWNER closed. If the mailbox accepted it,
        # an agent could reopen a window he deliberately shut (Crush 21:19, section 3).
        with self.assertRaises(ValueError) as raised:
            self.submit({'type': 'proton-start', 'mode': 'existing', 'email': 'owner@example.com', 'restart': True})
        self.assertIn("Authorize Proton setup", str(raised.exception))
        self.assertIn('restart', str(raised.exception))

    def test_the_owner_page_may_still_rearm_proton_only(self):
        source = (ROOT / 'extension' / 'options.js').read_text(encoding='utf-8')
        self.assertNotIn("type: 'oracle-start'", source)
        self.assertRegex(source, r"\btype: 'proton-start',[^\n]*\brestart: true\b",
                         'the Proton submit must be the actionable re-arm its error names')


if __name__ == '__main__':
    unittest.main()
