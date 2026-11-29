"""Guards for the D21 verification-email click budget.

The click is a computer-use action because scripting it would turn "at most three a day" into a
guaranteed three emails a day. The count is what keeps that rule true across agent restarts: it is
durable, tied to one account, and refused with the wait named once the window is full.
"""

import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path


def owner_only(path, **kwargs):
    """Test convenience over the product's tri-state verdict (True / False / None)."""
    return proxman.acl_verdict(path, **kwargs) is True

spec = importlib.util.spec_from_file_location('proxman', Path(__file__).parents[1] / 'companion' / 'proxman.py')
proxman = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxman)

DAY = proxman.VERIFICATION_WINDOW_SECONDS


class VerificationClickTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.now = 1_700_000_000.0
        self.budget = proxman.VerificationClicks(self.root, clock=lambda: self.now)

    def test_three_clicks_are_allowed_and_the_fourth_is_refused_with_the_wait(self):
        first = self.budget.claim('acc-fixture')
        self.assertEqual((first['clicks'], first['remaining']), (1, 2))
        self.budget.claim('acc-fixture')
        third = self.budget.claim('acc-fixture')
        self.assertEqual(third['remaining'], 0)

        with self.assertRaises(RuntimeError) as refused:
            self.budget.claim('acc-fixture')
        self.assertIn('3 in 24 hours', str(refused.exception))
        self.assertIn('frees a slot in', str(refused.exception))

    def test_the_window_rolls_and_frees_the_oldest_slot(self):
        for _ in range(3):
            self.budget.claim('acc-fixture')
        self.now += DAY - 5
        with self.assertRaises(RuntimeError):
            self.budget.claim('acc-fixture')
        self.now += 10  # the first click is now older than the window
        result = self.budget.claim('acc-fixture')
        self.assertEqual(result['clicks'], 1, 'the expired clicks must not be counted')
        self.assertEqual(result['remaining'], 2)

    def test_the_budget_is_per_account_and_survives_a_new_instance(self):
        self.budget.claim('acc-a')
        reopened = proxman.VerificationClicks(self.root, clock=lambda: self.now)
        self.assertEqual(reopened.claim('acc-a')['clicks'], 2, 'a new process must see the recorded click')
        self.assertEqual(reopened.claim('acc-b')['clicks'], 1, 'another account has its own budget')

    def test_a_corrupt_or_foreign_file_does_not_grant_extra_clicks(self):
        (self.root / 'verification-clicks.json').write_text('{"acc-a": ["not-a-time", 3]}', encoding='utf-8')
        # A non-numeric stamp and a 1970 stamp are both outside the window, so neither counts.
        self.assertEqual(self.budget.claim('acc-a')['clicks'], 1)
        (self.root / 'verification-clicks.json').write_text('not json', encoding='utf-8')
        self.assertEqual(self.budget.claim('acc-a')['clicks'], 1)

    def test_the_file_is_private(self):
        self.budget.claim('acc-a')
        ledger = self.root / 'verification-clicks.json'
        mode = ledger.stat().st_mode & 0o777
        self.assertTrue(owner_only(ledger),
                        f'the click ledger must be owner-only on this platform (mode was {oct(mode)})')

    def test_an_empty_account_id_is_refused(self):
        with self.assertRaises(ValueError):
            self.budget.claim('  ')


class VerificationClickCliTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.store = proxman.Store(self.root)
        self.account = self.store.add({'name': 'Proxy fixture', 'provider': 'proxy', 'host': '203.0.113.9',
                                       'port': 8080, 'scheme': 'http', 'region': 'nl'})

    def run_cli(self, *argv):
        out = io.StringIO()
        import contextlib
        with contextlib.redirect_stdout(out):
            proxman.main(['--state-dir', str(self.root), *argv])
        return out.getvalue()

    def test_the_cli_records_clicks_for_a_real_account_and_refuses_an_unknown_one(self):
        payload = json.loads(self.run_cli('verification-click', '--account', self.account['id']))
        self.assertEqual(payload['remaining'], 2)
        with self.assertRaises(SystemExit) as refused:
            self.run_cli('verification-click', '--account', 'acc-does-not-exist')
        self.assertIn('Unknown account', str(refused.exception.code))

    def test_the_cli_refuses_the_fourth_click_with_a_non_zero_exit(self):
        for _ in range(3):
            self.run_cli('verification-click', '--account', self.account['id'])
        with self.assertRaises(SystemExit) as refused:
            self.run_cli('verification-click', '--account', self.account['id'])
        self.assertIn('limit reached', str(refused.exception.code))

    def test_the_cli_records_a_signup_time_click_by_setup(self):
        setup = self.store.create_setup({'email': 'signup@example.test', 'name': 'Proton Free', 'mode': 'existing'})
        payload = json.loads(self.run_cli('verification-click', '--setup', setup['id']))
        self.assertEqual((payload['clicks'], payload['remaining']), (1, 2))
        self.assertEqual(payload['account'], setup['id'], 'the output names the setup, never the address')
        with self.assertRaises(SystemExit) as missing:
            self.run_cli('verification-click')
        self.assertIn('Choose one', str(missing.exception.code))
        with self.assertRaises(SystemExit) as both:
            self.run_cli('verification-click', '--account', self.account['id'], '--setup', setup['id'])
        self.assertIn('Choose one', str(both.exception.code))


class VerificationClickIdentityTests(unittest.TestCase):
    """D21 has to bind during signup, not only after an import."""

    class FakeStore:
        def __init__(self, setups=(), accounts=()):
            self.data = {'protonSetups': list(setups)}
            self.accounts = list(accounts)

        def all(self):
            return [dict(account) for account in self.accounts]

    def test_a_signup_time_click_has_a_budget_before_any_account_exists(self):
        store = self.FakeStore(setups=[{'id': 'setup-1', 'email': ' Signup@Example.test '}])
        key = proxman.verification_click_key(store, setup_id='setup-1')
        self.assertEqual(key, 'proton:signup@example.test', 'the address is normalised for the budget key')
        # And it is a real, countable budget.
        root = Path(tempfile.mkdtemp())
        budget = proxman.VerificationClicks(root)
        self.assertEqual(budget.claim(key, label='setup-1')['remaining'], 2)
        self.assertEqual(budget.claim(key)['remaining'], 1)

    def test_importing_the_account_does_not_hand_out_a_fresh_three(self):
        # The defect: signup clicks were refused as an unknown account, so nothing was recorded,
        # and the account id started a new budget after import — six clicks for one mail account.
        store = self.FakeStore(setups=[{'id': 'setup-1', 'email': 'signup@example.test'}],
                               accounts=[{'id': 'acc-1', 'setupId': 'setup-1'}])
        self.assertEqual(proxman.verification_click_key(store, account_id='acc-1'),
                         proxman.verification_click_key(store, setup_id='setup-1'))
        root = Path(tempfile.mkdtemp())
        budget = proxman.VerificationClicks(root)
        key = proxman.verification_click_key(store, setup_id='setup-1')
        for _ in range(3):
            budget.claim(key)
        with self.assertRaises(RuntimeError):
            budget.claim(proxman.verification_click_key(store, account_id='acc-1'))

    def test_a_non_proton_account_keeps_its_own_budget(self):
        store = self.FakeStore(accounts=[{'id': 'acc-2', 'provider': 'proxy'}])
        self.assertEqual(proxman.verification_click_key(store, account_id='acc-2'), 'acc-2')

    def test_a_proton_account_with_no_signup_link_fails_closed(self):
        # Crush's defect: the same profile imported by hand (`add-wireguard`) has no setup link, so a
        # raw account-id key would start a fresh three clicks after the setup budget was spent.
        store = self.FakeStore(setups=[{'id': 'setup-1', 'email': 'signup@example.test'}],
                               accounts=[{'id': 'acc-manual', 'provider': 'proton'}])
        with self.assertRaises(ValueError) as refused:
            proxman.verification_click_key(store, account_id='acc-manual')
        self.assertIn('--setup', str(refused.exception), 'the refusal must say how to record the click')

    def test_unknown_or_missing_identities_are_refused(self):
        store = self.FakeStore(setups=[{'id': 'setup-1', 'email': 'x@example.test'}], accounts=[{'id': 'acc-1'}])
        with self.assertRaises(ValueError):
            proxman.verification_click_key(store, setup_id='missing')
        with self.assertRaises(ValueError):
            proxman.verification_click_key(store, account_id='missing')
        with self.assertRaises(ValueError):
            proxman.verification_click_key(store)


if __name__ == '__main__':
    unittest.main()
