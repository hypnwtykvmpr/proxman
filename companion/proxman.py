#!/usr/bin/env python3
"""Proxman: free VPN account pool and loopback-only browser companion."""
from __future__ import annotations

import argparse
import base64
import configparser
import csv
import errno
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import copy
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
from socketserver import TCPServer
import ssl
import struct
import subprocess
import sys
import threading
import time
import uuid
import re
import urllib.request
import urllib.parse

# `POST /v1/accounts/<id>/test` answers within this bound even on a cold start. The extension
# aborts the same call after 120 s, so a longer helper bound would surface as a generic timeout
# instead of "still working" (row 12). tests/test_companion.CheckBudgetTests asserts the relation.
CHECK_BUDGET_SECONDS = 100
MAX_BODY = 65536
# 'proton' is a Proton Free account imported from its WireGuard file; 'wireguard' is any
# other single-peer WireGuard profile (another free tier, or the owner's own server). WARP is
# not in either: its Endpoint is a hostname, which the importer rejects.
# 'tor' is a managed (helper-launched) or existing local Tor SOCKS gateway.
# 'proxy' is a remote HTTP CONNECT or SOCKS5 endpoint the operator supplied; a TLS-to-proxy
# ('https') scheme is not implemented, so it is not offered.
PROVIDERS = {'proton', 'wireguard', 'tor', 'proxy', 'riseup', 'vpngate'}
ORACLE_ROUTE_RETIRED = 'Oracle route disabled because signup requires payment information.'
# The exit's jurisdiction decides which age-verification regime applies, so a tunnel's
# country must be a real ISO 3166-1 alpha-2 code — never free text and never a guess.
COUNTRIES = frozenset({code.lower() for code in '''AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'''.split()})
# Common mistakes that look like codes. `uk` is not ISO; the United Kingdom is `gb`.
COUNTRY_ALIASES = {'uk': 'gb'}
# Jurisdictions that impose age-verification or block Aylo outright. A healthy tunnel in one
# of these is not a usable exit for the sites this tool exists for.
BLOCKED_COUNTRIES = frozenset({'us', 'fr', 'gb', 'uk', 'au', 'kr', 'th', 'ru'})


def iso_country(value, field='country code', allow_empty=False):
    """Validate and normalise one ISO 3166-1 alpha-2 code."""
    code = str(value or '').strip().lower()
    if not code:
        if allow_empty:
            return ''
        raise ValueError(f'Choose a two-letter {field}.')
    if code in COUNTRY_ALIASES:
        raise ValueError(f'Use `{COUNTRY_ALIASES[code]}`, not `{code}`: the United Kingdom is not an ISO 3166-1 code.')
    if code not in COUNTRIES:
        raise ValueError(f'`{code}` is not an ISO 3166-1 alpha-2 country code.')
    return code
PROXY_SCHEMES = {'http', 'socks5'}  # 'https' (TLS to the proxy) is not implemented
# A proxy on these hosts shares the local port space with helper-bound tunnels.
LOOPBACK_HOSTS = {'127.0.0.1', 'localhost', '::1'}
TOR_FIRST_PORT = 19050
WIREGUARD_FIRST_PORT = 18080
TRACE_HOST = 'www.cloudflare.com'
TRACE_PATH = '/cdn-cgi/trace'

def milliseconds():
    return int(time.time() * 1000)

def private_write(path, data):
    path = Path(path)
    temporary = path.with_name(path.name + '.' + secrets.token_hex(6) + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(data)
        harden_private(temporary)
        # Fail closed on anything that is not proof. `acl_verdict` answers True/False/None, and
        # None means "cannot tell" (an icacls read that failed after a good harden, or a mocked
        # subprocess). A credential whose ACL cannot be read must not be stored at all: that was
        # a silent readback hole for other local accounts. The check runs on the temporary file
        # and the rename happens only after it passes, so a refusal leaves no credential behind
        # and never replaces a good file with an unproven one.
        verdict = acl_verdict(temporary)
        if verdict is not True:
            reason = ('the ACL could not be read' if verdict is None
                      else 'another account can still read it')
            raise OSError(f'could not restrict {path.name} to this account: {reason}')
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


# `icacls` is the Windows authority on a file's DACL; the mode bits Python reports there are
# synthetic and always 0o666. This parser is the ONE reading of that output: the product's
# fail-closed check below and `tests/qa/security-probes.py` both use it, so the probe cannot
# certify an ACL shape the product reads differently.
# Redirected icacls output uses the Windows OEM code page, even from a UTF-8 console.
ICACLS_ENCODING = 'oem' if sys.platform == 'win32' else None
ACL_INHERITANCE_FLAGS = frozenset({'I', 'OI', 'CI', 'IO', 'NP', 'ID'})
ALLOWED_ACL_PRINCIPALS = frozenset({'nt authority\\system', 'builtin\\administrators'})
# Owner-scoped well-known principals (OWNER RIGHTS = S-1-3-4, CREATOR OWNER = S-1-3-0) resolve to
# whichever account owns the object, so they cannot grant a second account access.
OWNER_SCOPED_PRINCIPALS = frozenset({'owner rights', 'creator owner', 's-1-3-4', 's-1-3-0'})
_ACE = re.compile(r'^\s*(?P<head>.*?):(?P<rights>(?:\([^)]+\))+)\s*$')
_PRINCIPAL = re.compile(
    r'(?P<principal>(?:'
    r'(?:BUILTIN|NT AUTHORITY|NT SERVICE|APPLICATION PACKAGE AUTHORITY)\\[^\n]+'
    r'|(?:OWNER RIGHTS|CREATOR OWNER|Everyone|Authenticated Users|SYSTEM|Administrators|Users)'
    r'|S-\d-\d+(?:-\d+)+'
    r'|[A-Za-z0-9_.-]+\\[A-Za-z0-9_. -]+'
    r'))\s*$',
    re.I,
)


def parse_icacls(text):
    """Parse real `icacls` output into ACL entries.

    Each entry carries the principal, its access tokens and whether the ACE was inherited (`(I)`)
    or inherit-only (`(IO)`). A localized `icacls` names the well-known groups in the system
    language ("Jeder" for Everyone), which the English regex cannot classify; such an entry keeps
    its printed name instead of being dropped, so a grant to an unknown principal is refused rather
    than silently skipped.
    """
    entries = []
    for line in str(text).splitlines():
        match = _ACE.match(line)
        if not match:
            continue
        head = match.group('head').strip()
        principal = _PRINCIPAL.search(head)
        if principal:
            name = principal.group('principal').strip()
        elif head:
            name = head.split()[-1]
        else:
            continue
        tokens = tuple(re.findall(r'\(([^)]+)\)', match.group('rights')))
        entries.append({
            'principal': name,
            'access': tuple(token for token in tokens if token not in ACL_INHERITANCE_FLAGS),
            'inherited': 'I' in tokens,
            'inherit_only': 'IO' in tokens,
        })
    return entries


def _canonical_principal(value):
    return str(value).strip().lower().replace('/', '\\')


def _local_domains():
    """The names `icacls` prints in front of this account's own ACE.

    `USERNAME` is bare, so an ACE for the owner reads back as `MACHINE\\user` on a workgroup
    machine and `DOMAIN\\user` on a domain-joined one. Only those two identities are the owner's:
    the same leaf name under any other machine or domain is a different account.
    """
    names = {os.environ.get('COMPUTERNAME', ''), os.environ.get('USERDOMAIN', '')}
    return {_canonical_principal(name) for name in names if name}


def _is_owner(principal, owner):
    principal, owner = _canonical_principal(principal), _canonical_principal(owner)
    if principal in OWNER_SCOPED_PRINCIPALS:
        return True
    if not owner:
        return False
    if principal == owner:
        return True
    if '\\' in owner or '\\' not in principal:
        return False
    domain, _, leaf = principal.partition('\\')
    return leaf == owner and domain in _local_domains()


def acl_denies_other_readers(entries, owner):
    """True when no ACE grants any access at all outside the allowed principals.

    `acl_verdict` guards credentials, so read access is as disqualifying as write
    access: `MACHINE\\bob:(R)` still hands bob the password. Inherited entries count here too,
    because a file inheriting `Everyone:(F)` is readable whatever its explicit ACEs say.
    """
    for entry in entries:
        if entry.get('inherit_only') or not entry.get('access'):
            continue
        principal = _canonical_principal(entry.get('principal', ''))
        if principal in ALLOWED_ACL_PRINCIPALS or _is_owner(principal, owner):
            continue
        return False
    return True


def icacls_entries(path, run=None):
    """The file's DACL entries, or None when `icacls` cannot be trusted to describe them."""
    # Resolve at call time: a default bound to subprocess.run survives patch.object(..., 'Popen'),
    # so a test that fakes the tunnel processes still reached the real spawner.
    run = run or subprocess.run
    try:
        completed = run(['icacls', str(path)], capture_output=True, text=True,
                        encoding=ICACLS_ENCODING, timeout=15)
    except (OSError, subprocess.SubprocessError, UnicodeError, TypeError, AttributeError):
        # TypeError/AttributeError: subprocess itself was replaced (tests fake Popen), so there is
        # no way to ask the platform anything. "Cannot tell", never "restricted".
        return None
    if getattr(completed, 'returncode', 1) != 0:
        return None
    # A patched or mocked call is not evidence about the ACL; "cannot tell" must not pass for
    # "restricted", which is what a non-string stdout means here.
    listing = getattr(completed, 'stdout', None)
    if not isinstance(listing, str):
        return None
    return parse_icacls(listing)


def harden_private(path):
    """Make a credential file owner-only on the platform we are actually running on.

    `os.open(..., 0o600)` is a POSIX mode: on Windows it is ignored and the file keeps the
    directory's inherited ACL, so an OCI config or a click ledger was readable by every local
    account. icacls is the Windows equivalent of the chmod, and it is a native binary — never a
    shell, never bash. A non-zero exit is raised instead of ignored: the caller's verification
    only sees the file, and the reason for a failed ACL change belongs in the error.
    """
    if os.name != 'nt':
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return
    account = os.environ.get('USERNAME', '')
    if not account:
        raise OSError(f'cannot restrict {Path(path).name}: USERNAME is not set')
    try:
        completed = subprocess.run(['icacls', str(path), '/inheritance:r', '/grant:r', f'{account}:F'],
                                   capture_output=True, text=True, encoding=ICACLS_ENCODING, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise OSError(f'icacls could not restrict {Path(path).name}: {error}') from error
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or '').strip().splitlines()
        raise OSError(f'icacls failed ({completed.returncode}) to restrict {Path(path).name}'
                      + (f': {detail[0]}' if detail else ''))


def acl_verdict(path, owner=None, run=None):
    """True / False / None for "only this account may read it".

    None is a distinct answer from False: a caller that mocked subprocess (tunnel tests do) cannot
    prove the ACL either way, and turning that into "not private" made every credential write fail
    on Windows. Only a proven denial raises; an unprovable read is reported, not invented.
    """
    if os.name != 'nt':
        return (Path(path).stat().st_mode & 0o777) == 0o600
    entries = icacls_entries(path, run)
    if entries is None:
        return None
    if not entries:
        return False
    owner = os.environ.get('USERNAME', '') if owner is None else owner
    return acl_denies_other_readers(entries, owner)


VERIFICATION_CLICK_LIMIT = 3
VERIFICATION_WINDOW_SECONDS = 86400

class VerificationClicks:
    """The D21 budget for opening a verification email and clicking its link.

    The click itself stays a computer-use action: scripting it would turn "at most three a day" into
    a guaranteed three emails a day, which is why the rule exists. What this class owns is the count,
    so the limit survives an agent restart and is tied to one account instead of to somebody's
    memory. A fourth claim inside a rolling 24 hours is refused with the wait named.
    """

    def __init__(self, root, clock=time.time):
        self.path = Path(root) / 'verification-clicks.json'
        self.clock = clock

    def _read(self):
        try:
            data = json.loads(self.path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {str(key): [stamp for stamp in value if isinstance(stamp, (int, float))]
                for key, value in data.items() if isinstance(value, list)}

    def _recent(self, stamps, now):
        return sorted(stamp for stamp in stamps if 0 <= now - stamp < VERIFICATION_WINDOW_SECONDS)

    def claim(self, account_id, now=None, label=None):
        account_id = str(account_id or '').strip()
        if not account_id:
            raise ValueError('An account id is required to record a verification click.')
        shown = str(label or account_id)
        now = self.clock() if now is None else now
        data = self._read()
        recent = self._recent(data.get(account_id, []), now)
        if len(recent) >= VERIFICATION_CLICK_LIMIT:
            wait = int(recent[0] + VERIFICATION_WINDOW_SECONDS - now) + 1
            raise RuntimeError(
                f'Verification-click limit reached for {shown}: {VERIFICATION_CLICK_LIMIT} in 24 hours. '
                f'The oldest click frees a slot in {max(wait, 0)} s; do not open another verification email before then.')
        recent.append(now)
        data[account_id] = recent
        private_write(self.path, json.dumps(data, indent=2, sort_keys=True))
        return {'account': shown, 'clicks': len(recent),
                'remaining': VERIFICATION_CLICK_LIMIT - len(recent)}


def verification_click_key(store, account_id=None, setup_id=None):
    """Which D21 budget a verification click belongs to.

    The cap has to bind *before* an account row exists: a Proton signup's verification mail arrives
    while the setup is still in progress, and the CLI used to refuse that click as an unknown
    account, so the riskiest window had no recorded count at all. The budget is keyed by the
    provider account's address once it is known — from the setup, or from the setup an imported
    account links to — so importing the account later cannot hand out a fresh three.
    """
    setups = store.data.get('protonSetups', []) if isinstance(getattr(store, 'data', None), dict) else []

    def key_for(setup):
        email = str(setup.get('email') or '').strip().lower()
        return f'proton:{email}' if email else None

    if setup_id:
        setup = next((s for s in setups if s.get('id') == setup_id), None)
        if not setup:
            raise ValueError(f'Unknown Proton setup {setup_id}.')
        key = key_for(setup)
        if not key:
            raise ValueError(f'Proton setup {setup_id} has no address to record a click against.')
        return key
    account_id = str(account_id or '').strip()
    account = next((a for a in store.all() if a.get('id') == account_id), None)
    if not account:
        raise ValueError(f'Unknown account {account_id}: record a verification click only for an account you created.')
    linked = account.get('setupId')
    setup = next((s for s in setups if s.get('id') == linked), None) if linked else None
    if setup:
        key = key_for(setup)
        if key:
            return key
    if account.get('provider') == 'proton':
        # Fail closed. A Proton profile imported by hand (`add-wireguard`) carries no setup link, so
        # keying it by account id would start a fresh three clicks for an address that may already
        # have spent its budget — the defect Crush found: setup key plus account key = six clicks.
        raise ValueError(
            f'Proton account {account_id} has no linked signup, so its address is unknown and its '
            'verification budget cannot be matched. Use --setup SETUP_ID for the signup that owns it.')
    return account_id


def port_number(value):
    if type(value) is not int or not 1024 <= value <= 65535:
        raise ValueError('Port must be an integer from 1024 to 65535.')
    return value

def wg_key(value):
    try:
        if len(base64.b64decode(value, validate=True)) != 32:
            raise ValueError()
    except Exception:
        raise ValueError('Invalid WireGuard key (expected a base64 32-byte key).') from None
    return value

def parse_wireguard(text):
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_BODY:
        raise ValueError('WireGuard configuration is too large.')
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=('#', ';'))
    try:
        parser.read_string(text)
        if set(parser.sections()) != {'Interface', 'Peer'} or parser.defaults():
            raise ValueError('Use a single-peer WireGuard configuration.')
        allowed = {'Interface': {'privatekey', 'address', 'dns', 'mtu'}, 'Peer': {'publickey', 'presharedkey', 'allowedips', 'endpoint', 'persistentkeepalive'}}
        for section in parser.sections():
            if set(parser[section]) - allowed[section]:
                raise ValueError('Unsupported WireGuard options; shell hooks and routing overrides are not accepted.')
        interface, peer = parser['Interface'], parser['Peer']
        addresses = [str(ipaddress.ip_interface(x.strip())) for x in interface['address'].split(',')]
        dns = [str(ipaddress.ip_address(x.strip())) for x in interface['dns'].split(',')]
        routes = [str(ipaddress.ip_network(x.strip(), strict=False)) for x in peer['allowedips'].split(',')]
        if '0.0.0.0/0' not in routes:
            raise ValueError('Import a full-tunnel profile containing AllowedIPs = 0.0.0.0/0.')
        endpoint, raw_port = peer['endpoint'].rsplit(':', 1)
        endpoint = str(ipaddress.ip_address(endpoint.strip('[]')))
        port = int(raw_port)
        if not 1 <= port <= 65535:
            raise ValueError('Invalid WireGuard endpoint port.')
        mtu = int(interface.get('mtu', '1408'))
        keepalive = int(peer.get('persistentkeepalive', '25'))
        if not 1280 <= mtu <= 9000 or not 0 <= keepalive <= 65535:
            raise ValueError('Invalid MTU or keepalive.')
        result = {'address': addresses, 'dns': dns, 'private_key': wg_key(interface['privatekey']), 'public_key': wg_key(peer['publickey']), 'endpoint': endpoint, 'port': port, 'allowed_ips': routes, 'mtu': mtu, 'keepalive': keepalive}
        if 'presharedkey' in peer:
            result['pre_shared_key'] = wg_key(peer['presharedkey'])
        return result
    except (configparser.Error, KeyError, TypeError):
        raise ValueError('Invalid WireGuard file. Require [Interface] PrivateKey, Address, DNS and one [Peer] with a numeric Endpoint, PublicKey and AllowedIPs.') from None

def singbox_config(wg, port, *, provider=None):
    port_number(port)
    # The live Proton profile handshakes but drops traffic on macOS at 1408.
    # Use an IPv6-safe MTU for that runtime while preserving the stored profile.
    mtu = min(wg['mtu'], 1280) if sys.platform == 'darwin' and provider == 'proton' else wg['mtu']
    peer = {'address': wg['endpoint'], 'port': wg['port'], 'public_key': wg['public_key'], 'allowed_ips': wg['allowed_ips'], 'persistent_keepalive_interval': wg['keepalive']}
    if 'pre_shared_key' in wg:
        peer['pre_shared_key'] = wg['pre_shared_key']
    return {
        'log': {'disabled': True},
        'dns': {'servers': [{'type': 'udp', 'tag': 'vpn-dns', 'server': wg['dns'][0], 'detour': 'vpn'}], 'final': 'vpn-dns', 'strategy': 'ipv4_only'},
        'inbounds': [{'type': 'socks', 'tag': 'browser', 'listen': '127.0.0.1', 'listen_port': port}],
        'endpoints': [{'type': 'wireguard', 'tag': 'vpn', 'system': False, 'mtu': mtu, 'address': wg['address'], 'private_key': wg['private_key'], 'peers': [peer]}],
        'route': {'final': 'vpn', 'default_domain_resolver': 'vpn-dns'}
    }

class Store:
    def __init__(self, root):
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != 'nt':
            self.root.chmod(0o700)
        self.path = self.root / 'accounts.json'
        self.lock = threading.RLock()
        with self.transaction():
            if not self.path.exists():
                self.data = {'version': 1, 'token': secrets.token_urlsafe(32), 'accounts': []}
                self.save()
        self.token = self.data['token']

    @contextmanager
    def transaction(self):
        """Serialize API/CLI read-modify-write operations across processes."""
        with self.lock:
            fd = os.open(self.root / 'store.lock', os.O_RDWR | os.O_CREAT, 0o600)
            try:
                if os.name == 'nt':
                    import msvcrt
                    if os.fstat(fd).st_size == 0:
                        os.write(fd, b'\0')
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX)
                if self.path.exists():
                    self.data = json.loads(self.path.read_text(encoding='utf-8'))
                    if self.data.get('version') != 1 or not isinstance(self.data.get('accounts'), list):
                        raise ValueError('Unsupported account store.')
                    migrated = False
                    for account in self.data['accounts']:
                        if account.get('provider') == 'windscribe' and account.get('enabled'):
                            account['enabled'] = False
                            migrated = True
                        if 'oracle' in account and account.get('enabled'):
                            # Keep the record and its keys/metadata exactly where the user left them,
                            # but never let a payment-required Oracle backend remain routable.
                            account['enabled'] = False
                            migrated = True
                        if account.get('provider') == 'tor' and account.get('managed') and 'exclude' not in account:
                            # Existing managed routes inherit the non-restricted exit policy.
                            account['exclude'] = 'us'
                            migrated = True
                    if migrated:
                        self.save()
                yield
            finally:
                # Closing the descriptor releases its OS-managed lock, including on exceptions.
                os.close(fd)

    def save(self):
        private_write(self.path, json.dumps(self.data, indent=2))

    def all(self):
        with self.transaction():
            return copy.deepcopy(self.data['accounts'])

    @staticmethod
    def public(account):
        result = {k: account[k] for k in ['id', 'name', 'provider', 'port', 'enabled', 'region']}
        for key in ('managed', 'country', 'exclude', 'host', 'scheme'):
            if key in account:
                result[key] = account[key]
        if 'oracle' in account:
            result['oracle'] = True
            result['enabled'] = False
        return result

    def public_accounts(self):
        return [self.public(account) for account in self.all()]

    def create_setup(self, value):
        email = value.get('email', '').strip()
        name = value.get('name', 'Proton Free').strip()
        if not re.fullmatch(r'[^\s@]{1,128}@[^\s@.]+(?:\.[^\s@.]+)+', email) or len(email) > 254 or not 1 <= len(name) <= 120:
            raise ValueError('Enter a valid email and label.')
        with self.transaction():
            setups = self.data.setdefault('protonSetups', [])
            if len(setups) >= 100:
                raise ValueError('Maximum 100 saved sign-ins.')
            setup = {'id': uuid.uuid4().hex, 'email': email, 'name': name, 'password': '' if value.get('mode') == 'existing' else secrets.token_urlsafe(30), 'createdAt': milliseconds()}
            setups.append(setup)
            self.save()
            return {k: v for k, v in setup.items() if k != 'password'}

    def list_setups(self):
        """Saved Proton sign-ins, each with an explicit proof state.

        `accountId` was only ever reported as an id or null, which an agent had to interpret:
        null reads as "no account" when the truth is "we could not prove one". The status field
        says which of those it is (D10), so no reader has to infer intent from a null.
        """
        with self.transaction():
            setups = []
            for saved in self.data.get('protonSetups', []):
                account_id = next((a['id'] for a in self.data['accounts'] if a.get('setupId') == saved['id']), None)
                record = {key: value for key, value in saved.items() if key != 'password'}
                record['accountId'] = account_id
                record['accountStatus'] = 'imported' if account_id else 'unproven'
                record['accountStatusDetail'] = ('a tunnel is imported and measured for this setup'
                                                 if account_id else
                                                 'no verified Proton sign-in exists for this address; '
                                                 'no tunnel has been imported, which is not evidence the account is absent')
                setups.append(record)
            return setups

    def setup_credentials(self, setup_id):
        with self.transaction():
            for s in self.data.get('protonSetups', []):
                if s['id'] == setup_id:
                    return copy.deepcopy(s)
            raise ValueError('Unknown saved sign-in.')

    def setup_free_routes(self, include_vpn_gate=False):
        routes = [self.add({'name': 'RiseupVPN · Montreal', 'provider': 'riseup', 'country': 'ca'},
                           reuse_free_route=True)]
        if include_vpn_gate:
            routes.append(self.add({'name': 'VPN Gate · Japan', 'provider': 'vpngate', 'country': 'jp'},
                                   reuse_free_route=True))
        return routes

    def add(self, value, *, reuse_free_route=False):
        with self.transaction():
            if not isinstance(value, dict) or value.get('provider') not in PROVIDERS:
                raise ValueError('Choose a WireGuard profile, a Proton Free account, a free provider route (RiseupVPN or VPN Gate), a Tor gateway, or a remote HTTP/SOCKS5 proxy.')
            provider = value['provider']
            if 'oracle' in value:
                raise ValueError(ORACLE_ROUTE_RETIRED)
            if reuse_free_route and provider in {'riseup', 'vpngate'}:
                for existing in self.data['accounts']:
                    if existing['provider'] == provider and existing.get('country') == value.get('country'):
                        return self.public(existing)
            name = str(value.get('name', '')).strip()
            region = str(value.get('region', '')).strip()
            if not name or len(name) > 120 or len(region) > 120:
                raise ValueError('Enter an account label (maximum 120 characters).')
            setup_id = value.get('setupId')
            if setup_id is not None:
                if provider != 'proton' or not isinstance(setup_id, str) or not any(s['id'] == setup_id for s in self.data.get('protonSetups', [])):
                    raise ValueError('Unknown Proton setup.')
                for existing in self.data['accounts']:
                    if existing.get('setupId') == setup_id:
                        return self.public(existing)
            if len(self.data['accounts']) >= 30:
                raise ValueError('Maximum 30 accounts.')
            host = str(value.get('host') or '127.0.0.1').strip()
            if provider == 'proxy':
                if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', host):
                    raise ValueError('Enter a proxy hostname or IP address.')
                host = host.lower()
            elif host != '127.0.0.1':
                raise ValueError('Only loopback gateways are supported for this provider; use the proxy provider for a remote endpoint.')
            # Remote proxies are keyed by (host, port); loopback tunnel ports are
            # keyed by port alone because they bind a local listener. A proxy on a
            # loopback host joins that local namespace, otherwise it could point at
            # a managed tunnel's own listener (e.g. Tor on 19050) and silently use it.
            loopback_ports = {
                a['port'] for a in self.data['accounts']
                if a.get('provider') != 'proxy' or str(a.get('host', '')).lower() in LOOPBACK_HOSTS
            }
            port = value.get('port')
            if port is None and provider in {'proton', 'wireguard', 'tor', 'riseup', 'vpngate'}:
                first = TOR_FIRST_PORT if provider == 'tor' else WIREGUARD_FIRST_PORT
                port = next((p for p in range(first, first + 200) if p not in loopback_ports), None)
            if provider == 'proxy':
                if type(port) is not int or not 1 <= port <= 65535:
                    raise ValueError('Remote proxy port must be an integer from 1 to 65535.')
                if any(a.get('provider') == 'proxy' and str(a.get('host', '')).lower() == host and a['port'] == port for a in self.data['accounts']):
                    raise ValueError('Each remote proxy endpoint needs a unique host and port.')
                if host in LOOPBACK_HOSTS and port in loopback_ports:
                    raise ValueError('Each account needs a unique local port.')
            else:
                port_number(port)
                if port in loopback_ports:
                    raise ValueError('Each account needs a unique local port.')
            account = {'id': uuid.uuid4().hex, 'name': name, 'region': region, 'provider': provider, 'enabled': True, 'port': port}
            if provider == 'proxy':
                scheme = str(value.get('scheme') or 'http').lower()
                if scheme not in PROXY_SCHEMES:
                    raise ValueError('Choose an HTTP CONNECT or SOCKS5 proxy.')
                account['host'] = host
                account['scheme'] = scheme
            if provider in {'proton', 'wireguard'}:
                account['wireguard'] = parse_wireguard(value.get('wireguard'))
                if setup_id:
                    account['setupId'] = setup_id
            elif value.get('wireguard'):
                raise ValueError('WireGuard imports are only supported for WireGuard providers.')
            if provider == 'riseup':
                country = iso_country(value.get('country') or 'ca', 'Riseup exit country')
                if country == 'nl':
                    raise ValueError(RISEUP_NL_REFUSAL)
                if country not in RISEUP_LOCATIONS:
                    raise ValueError('Choose the RiseupVPN exit in Montreal, Canada.')
                account['country'] = country
                account['managed'] = True
            if provider == 'vpngate':
                country = iso_country(value.get('country') or 'jp', 'VPN Gate exit country')
                if country not in VPNGATE_COUNTRIES:
                    raise ValueError('Choose a VPN Gate exit in Japan, Canada, or Romania.')
                account['country'] = country
                account['managed'] = True
            if provider == 'tor':
                country = iso_country(value.get('country'), 'Tor exit country', allow_empty=True)
                account['country'] = country
                account['managed'] = bool(value.get('managed'))
                if account['managed']:
                    # Jurisdictional blocks are the reason this tool exists: by default do not
                    # exit from the country that imposes them. Override with exclude=''.
                    exclude = value.get('exclude')
                    exclude = 'us' if exclude is None else str(exclude)
                    codes = [part.strip().lower() for part in exclude.split(',') if part.strip()]
                    for code in codes:
                        iso_country(code, 'excluded country')
                    account['exclude'] = ','.join(codes)
            self.data['accounts'].append(account)
            self.save()
            return self.public(account)

    def update(self, account_id, value):
        """Change the enabled flag, or record the country an exit was measured in.

        The measured country is written back by the health pass; while only `enabled` was
        accepted, that write raised and the country-verified path could never complete, so
        every exit stayed "unmeasured" no matter what the probe saw.
        """
        with self.transaction():
            keys = set(value)
            if keys == {'enabled'}:
                if type(value['enabled']) is not bool:
                    raise ValueError('The enabled flag must be a boolean.')
                change = {'enabled': value['enabled']}
            elif keys == {'country'}:
                change = {'country': iso_country(value['country'], 'measured country')}
            else:
                raise ValueError('Only the enabled boolean and the measured country can be updated.')
            for account in self.data['accounts']:
                if account['id'] == account_id:
                    if change.get('enabled') and account['provider'] == 'windscribe':
                        raise ValueError('Desktop VPN gateways cannot be enabled in browser-only mode.')
                    if change.get('enabled') and 'oracle' in account:
                        raise ValueError(ORACLE_ROUTE_RETIRED)
                    account.update(change)
                    self.save()
                    return self.public(account)
            raise ValueError('Unknown account.')

    def remove(self, account_id):
        with self.transaction():
            accounts = self.data['accounts']
            if not any(a['id'] == account_id for a in accounts):
                raise ValueError('Unknown account.')
            self.data['accounts'] = [a for a in accounts if a['id'] != account_id]
            self.save()

RISEUP_EIP = 'https://api.black.riseup.net/3/config/eip-service.json'
RISEUP_CERT = 'https://api.black.riseup.net/3/cert'
RISEUP_CA = 'https://api.black.riseup.net/ca.crt'
# Riseup's locations, kept as a mapping because stored records still name a location. Paris sits in
# a blocked jurisdiction and Miami in the US, so neither is offered. Amsterdam is advertised by
# Riseup but no gateway there exits NL (both geo sources say FR), so only Montreal (ca) is offered;
# 'nl' stays in this map only so a legacy record can still be read and refused with the evidence.
RISEUP_LOCATIONS = {'nl': 'Amsterdam', 'ca': 'Montreal'}
# Amsterdam is advertised by Riseup but is not a usable NL exit (docs/validation.md): vpn04-ams and
# vpn13-ams exit in FR by both geo sources, vpn06-ams carries no traffic. An nl route would be a
# wrong-country route, so the store and the starter both refuse it with this evidence instead of
# spending a proof window rediscovering it.
RISEUP_NL_REFUSAL = ('RiseupVPN has no NL exit: Amsterdam gateways vpn04-ams and vpn13-ams both exit '
                     'in FR (ip-api and country.is agree) and vpn06-ams carries no traffic. Use '
                     '--country ca (Montreal), the only Riseup location that verifies.')
# Gateways within one location do NOT share an exit: measured 2026-11-21, Amsterdam's vpn04-ams and
# vpn13-ams both exited in FR while vpn06-ams never handshook — which is why no NL route exists.
# Each candidate gets this long to prove its own exit before the next one is tried.
RISEUP_GATEWAY_PROOF_SECONDS = 25
RISEUP_PEM = re.compile(r'-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----', re.S)

# VPN Gate publishes an anonymous CSV of volunteer-run OpenVPN relays. It needs no account and
# no human step, but the exit hosts are volunteers who can observe traffic, so the product
# ranks it below every operator-controlled provider and above Tor only. The API is served over
# HTTPS; the relays themselves are not signed, so a profile is still untrusted input.
VPNGATE_API = 'https://www.vpngate.net/api/iphone/'
# Refuse a body larger than any real relay list: an unbounded read would be a memory DoS.
VPNGATE_MAX_BODY = 4 * 1024 * 1024
# How long one relay gets to prove it carries traffic before the next relay is tried. The SOCKS
# listener appears before the OpenVPN handshake completes, so a listening port is not proof.
VPNGATE_RELAY_PROOF_SECONDS = 30
# How long a cold managed Tor route may spend building its first circuit before the measurement
# gives up. A fresh data directory routinely needs most of a minute; measuring once at t+0 reported
# a healthy tunnel as broken (regression row 23), so the listener is probed until it answers.
MANAGED_TOR_START_SECONDS = 90
# Countries whose relays the destination does not block. Japan is the large pool; Canada and
# Romania appear intermittently, and the routing policy rejects blocked territories anyway.
VPNGATE_COUNTRIES = {'jp': 'Japan', 'ca': 'Canada', 'ro': 'Romania'}
# Ciphers and digests the bundled core can negotiate. A config asking for anything else is
# skipped rather than passed through unvalidated.
VPNGATE_CIPHERS = ('AES-128-CBC', 'AES-192-CBC', 'AES-256-CBC', 'AES-128-GCM', 'AES-256-GCM', 'CHACHA20-POLY1305')
VPNGATE_AUTHS = ('SHA1', 'SHA256', 'SHA512')


def parse_vpngate_csv(text):
    """Rows of VPN Gate's public API as dicts with the decoded OpenVPN profile.

    The payload is `*vpn_servers`, a `#`-prefixed header and comma-separated rows whose last
    field is the base64 OpenVPN profile. Rows whose profile is empty are skipped; the API
    always lists more relays than any single session needs.
    """
    servers = []
    for row in csv.reader(str(text).splitlines(), skipinitialspace=True):
        if not row or row[0].startswith('*') or row[0].startswith('#'):
            continue
        if len(row) < 15 or not row[14].strip():
            continue
        try:
            config = base64.b64decode(row[14].strip(), validate=True).decode('utf-8', 'replace')
        except Exception:
            continue
        try:
            score = int(row[2] or 0)
        except ValueError:
            score = 0  # an unparsable score sorts the relay last instead of dropping it
        servers.append({
            'host': row[0].strip(),
            'ip': row[1].strip(),
            'country': row[5].strip(),
            'code': row[6].strip().upper(),
            'score': score,
            'config': config,
        })
    return servers


def parse_vpngate_ovpn(text):
    """Extract the fields a userspace OpenVPN client needs from a VPN Gate profile.

    Only known directives are read; anything that would execute a program (`up`, `down`,
    `plugin`, `script-security`) or that this core cannot speak (a static `tls-auth` key) makes
    the profile unusable, and the caller moves on to the next relay.
    """
    config = {'ca': '', 'cert': '', 'key': '', 'network': 'udp', 'cipher': 'AES-128-CBC', 'auth': 'SHA1'}
    remote, port = '', 0
    block = ''
    for raw in str(text).replace('\r', '').splitlines():
        line = raw.strip()
        lowered = line.lower()
        if line.startswith('<') and line.endswith('>') and not line.startswith('</'):
            block = lowered[1:-1]
            continue
        if lowered.startswith('</'):
            block = ''
            continue
        if block:
            if block in {'ca', 'cert', 'key'}:
                config[block] += raw + '\n'
            elif block in {'tls-auth', 'tls-crypt', 'secret'}:
                raise ValueError('VPN Gate profile uses a static key this core cannot speak.')
            continue
        # Directives are matched as whitespace-split tokens: `up\t/tmp/x` is the same
        # directive as `up /tmp/x`, and a bare `cipher` line must not raise IndexError.
        fields = line.split()
        if not fields:
            continue
        directive = fields[0].lower()
        if directive == 'remote' and not remote and len(fields) >= 3:
            remote, port = fields[1], int(fields[2]) if fields[2].isdigit() else 0
        elif directive == 'proto' and len(fields) >= 2:
            proto = fields[1].split('-')[0]
            config['network'] = 'tcp' if proto.startswith('tcp') else 'udp'
        elif directive in {'data-ciphers', 'data-ciphers-fallback'} and len(fields) >= 2:
            candidate = next((c for c in fields[1].split(':') if c in VPNGATE_CIPHERS), '')
            if candidate:
                config['cipher'] = candidate
        elif directive == 'cipher' and len(fields) >= 2 and fields[1] in VPNGATE_CIPHERS:
            config['cipher'] = fields[1]
        elif directive == 'auth' and len(fields) >= 2 and fields[1] in VPNGATE_AUTHS:
            config['auth'] = fields[1]
        elif directive in {'up', 'down', 'plugin', 'script-security'}:
            raise ValueError('VPN Gate profile asks to run a program; refusing it.')
    try:
        address = ipaddress.ip_address(remote)
    except ValueError:
        raise ValueError('VPN Gate profile has no usable IP endpoint.') from None
    # A relay must be a public address. The list is third-party input, so a loopback, private or
    # link-local endpoint could make the helper dial a service on this machine or the LAN.
    if not address.is_global:
        raise ValueError('VPN Gate profile points at a non-public endpoint; refusing it.')
    remote = str(address)
    if not 1 <= port <= 65535:
        raise ValueError('VPN Gate profile has no usable port.')
    if not (config['ca'] and config['cert'] and config['key']):
        raise ValueError('VPN Gate profile is missing its TLS material.')
    return {'server': remote, 'port': port, **config}


def validate_tls_material(ca_path, cert_path, key_path):
    """Refuse a relay whose inline TLS material is not a usable CA and client certificate.

    `sing-box check` validates the shape of the config, not the PEM bodies, so a profile with
    garbage certificates passed the check and failed only when the tunnel started.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.load_verify_locations(cafile=str(ca_path))
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    except (ssl.SSLError, OSError, ValueError) as error:
        raise ValueError(f'the profile\'s TLS material is unusable ({error})') from None


def vpngate_singbox_config(profile, local_port, ca_path, cert_path, key_path):
    """A userspace OpenVPN endpoint exposing local SOCKS, same shape as the Riseup route.

    Verified against a live relay: `endpoint/openvpn-client[vpngate]: tunnel established to
    219.100.37.92:443 over tcp`, browser-visible exit 219.100.37.238 (JP, colo=NRT).
    """
    return {
        'log': {'level': 'warn', 'timestamp': True},
        'inbounds': [{'type': 'socks', 'tag': 'in', 'listen': '127.0.0.1', 'listen_port': local_port}],
        'endpoints': [{
            'type': 'openvpn-client',
            'tag': 'vpngate',
            'server': profile['server'],
            'server_port': profile['port'],
            'network': profile['network'],
            'data_ciphers': [profile['cipher']],
            'auth': profile['auth'],
            'tls': {
                'certificate_path': str(ca_path),
                'client_certificate_path': str(cert_path),
                'client_key_path': str(key_path),
            },
        }],
        'route': {'final': 'vpngate'},
    }


def riseup_singbox_config(gateway_ip, port, ca_path, cert_path, key_path):
    """A userspace OpenVPN endpoint (sing-box >= 1.14 built with_openvpn) exposing local SOCKS.

    Verified against a live Amsterdam gateway: `endpoint/openvpn-client[riseup]: tunnel
    established to 51.15.9.205:1194 over udp`, exit 212.129.37.129 (NL, AS12876 Scaleway).
    """
    return {
        'log': {'level': 'warn', 'timestamp': True},
        'inbounds': [{'type': 'socks', 'tag': 'in', 'listen': '127.0.0.1', 'listen_port': port}],
        'endpoints': [{
            'type': 'openvpn-client',
            'tag': 'riseup',
            'server': gateway_ip,
            'server_port': 1194,
            'network': 'udp',
            'data_ciphers': ['AES-256-GCM'],
            'auth': 'SHA512',
            'tls': {
                'certificate_path': str(ca_path),
                'client_certificate_path': str(cert_path),
                'client_key_path': str(key_path),
                'version_min': '1.2',
            },
        }],
        'route': {'final': 'riseup'},
    }


def discard_account_artifacts(root, account_id):
    """Delete the files a removed account leaves on disk.

    A managed Tor route owns a data directory next to the store, and the runtime
    writes a `runtime-<id>.json` beside it. Dropping the account record alone left
    both behind for good: the directory keeps the Tor control cookie and cached
    consensus data, and nothing ever came back to clean it up.
    """
    shutil.rmtree(Path(root) / f'tor-{account_id}', ignore_errors=True)
    shutil.rmtree(Path(root) / f'riseup-{account_id}', ignore_errors=True)
    shutil.rmtree(Path(root) / f'vpngate-{account_id}', ignore_errors=True)
    (Path(root) / f'runtime-{account_id}.json').unlink(missing_ok=True)

def receive_exact(stream, size):
    output = bytearray()
    while len(output) < size:
        chunk = stream.recv(size - len(output))
        if not chunk:
            raise OSError('Gateway closed the connection.')
        output.extend(chunk)
    return bytes(output)

def socks_connect(port, host, target_port=443, timeout=6, address='127.0.0.1'):
    stream = socket.create_connection((address, port), timeout=timeout)
    try:
        stream.sendall(b'\x05\x01\x00')
        if receive_exact(stream, 2) != b'\x05\x00':
            raise OSError('Gateway must accept SOCKS5 without authentication on loopback.')
        hostname = host.encode('idna')
        if len(hostname) > 255:
            raise ValueError('Target hostname too long.')
        stream.sendall(b'\x05\x01\x00\x03' + bytes([len(hostname)]) + hostname + struct.pack('!H', target_port))
        header = receive_exact(stream, 4)
        if header[:3] != b'\x05\x00\x00':
            raise OSError('SOCKS5 gateway could not reach the probe destination.')
        length = {1: 4, 4: 16}.get(header[3])
        if header[3] == 3:
            length = receive_exact(stream, 1)[0]
        if length is None:
            raise OSError('Malformed SOCKS5 response.')
        receive_exact(stream, length + 2)
        return stream
    except Exception:
        stream.close()
        raise

def ca_context():
    """A verifying TLS context that works on stock interpreters.

    A python.org build on macOS ships no CA bundle, so ssl.create_default_context()
    rejects every real certificate and every tunnel would look unhealthy. Prefer an
    explicit bundle, never disable verification.
    """
    candidates = [os.environ.get('SSL_CERT_FILE')]  # an explicit choice always wins
    try:
        import certifi  # optional: present in most dev environments
        candidates.append(certifi.where())
    except Exception:
        pass
    candidates.extend([
        '/etc/ssl/cert.pem',
        '/etc/ssl/certs/ca-certificates.crt',
        '/etc/pki/tls/certs/ca-bundle.crt',
        '/opt/homebrew/etc/ca-certificates/cert.pem',
        '/usr/local/etc/ca-certificates/cert.pem',
    ])
    for path in candidates:
        if path and Path(path).is_file():
            try:
                context = ssl.create_default_context(cafile=path)
                if context.get_ca_certs():
                    return context
            except (OSError, ssl.SSLError, ValueError):
                continue
    # Windows and most Linux distributions populate this from the system store.
    return ssl.create_default_context()


def read_trace(stream):
    """Parse Cloudflare's /cdn-cgi/trace: ip=<exit ip> loc=<country or T1>."""
    stream.sendall(f'GET {TRACE_PATH} HTTP/1.1\r\nHost: {TRACE_HOST}\r\nAccept: */*\r\nConnection: close\r\nUser-Agent: Proxman/0.2\r\n\r\n'.encode('ascii'))
    response = http.client.HTTPResponse(stream)
    response.begin()
    if response.status != 200:
        raise OSError('Exit-IP probe returned a non-200 response.')
    body = response.read(4097)
    if len(body) > 4096:
        raise OSError('Exit-IP probe response too large.')
    fields = {}
    for line in body.decode('ascii', 'replace').splitlines():
        key, separator, value = line.partition('=')
        if separator:
            fields[key.strip()] = value.strip()
    exit_ip = str(ipaddress.ip_address(fields['ip']))
    country = fields.get('loc', '')
    # T1 is Cloudflare's internal code for Tor exits, not a country. The rest of
    # the system stores and exposes lowercase ISO codes, so normalize here.
    if not re.fullmatch(r'[A-Z]{2}', country) or country == 'T1':
        country = ''
    return exit_ip, country.lower()


def finish_probe(started, stream):
    exit_ip, country = read_trace(stream)
    result = {'healthy': True, 'checkedAt': milliseconds(), 'exitIp': exit_ip, 'latencyMs': round((time.monotonic() - started) * 1000), 'error': ''}
    if country:
        result['country'] = country
    return result


def probe_error():
    return {'healthy': False, 'checkedAt': milliseconds(), 'error': 'Exit-IP probe through the gateway failed. Check the client, connection and account.'}


def probe_exit(port, *, timeout=10, context=None):
    """Default health probe: TLS to Cloudflare through a loopback SOCKS5 gateway."""
    started = time.monotonic()
    try:
        with socks_connect(port, TRACE_HOST, 443, timeout=timeout) as raw:
            with (context or ca_context()).wrap_socket(raw, server_hostname=TRACE_HOST) as stream:
                return finish_probe(started, stream)
    except (OSError, ValueError, KeyError, http.client.HTTPException):
        return probe_error()


def connect_via_proxy(account, host, port, timeout=10):
    """Open a tunnel to host:port through an operator-supplied remote proxy."""
    scheme = account.get('scheme', 'http')
    if scheme == 'socks5':
        return socks_connect(account['port'], host, port, timeout=timeout, address=account['host'])
    stream = socket.create_connection((account['host'], account['port']), timeout=timeout)
    try:
        authority = f'{host}:{port}'
        stream.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Proxman/0.2\r\n\r\n'.encode('ascii'))
        header = b''
        while b'\r\n\r\n' not in header:
            chunk = stream.recv(1)
            if not chunk:
                raise OSError('Proxy closed the connection during CONNECT.')
            header += chunk
            if len(header) > 8192:
                raise OSError('Proxy CONNECT response too large.')
        status = header.split(b'\r\n', 1)[0].split()
        if len(status) < 2 or not status[1].isdigit() or not 200 <= int(status[1]) <= 299:
            raise OSError('Proxy refused the CONNECT tunnel.')
        return stream
    except Exception:
        stream.close()
        raise


def probe_proxy(account, *, timeout=12, context=None):
    started = time.monotonic()
    try:
        with connect_via_proxy(account, TRACE_HOST, 443, timeout=timeout) as raw:
            with (context or ca_context()).wrap_socket(raw, server_hostname=TRACE_HOST) as stream:
                return finish_probe(started, stream)
    except (OSError, ValueError, KeyError, http.client.HTTPException):
        return probe_error()

class CountryLookup:
    """Resolve the country of an exit IP, with a consensus rule rather than one opinion.

    Cloudflare reports a Tor exit as `T1`, which is not a country, so a healthy tunnel would
    otherwise never say *where* it exits. More importantly, Cloudflare's `loc` is inferred from the
    network's point of presence and can disagree with the IP registries that sites actually use:
    measured 2026-11-21, Riseup's Amsterdam exit 212.83.165.160 is `NL` to Cloudflare, `FR` to
    ip-api, and `FR` to country.is (MaxMind GeoLite). A single-source answer let a French exit be
    published as Dutch, and FR is a blocked territory here.

    The rule is deliberately pessimistic (D13): every source that answers is collected, and if ANY
    of them names a blocked country the exit is ineligible, even when the others disagree. A positive
    answer is trusted for ten minutes and re-checked after that, so an exit that changes registry
    classification cannot keep a stale label for an hour. The lookup carries the exit IP and
    necessarily reveals this machine's own address to the services; set PROXMAN_GEO=off to disable
    it entirely — note that verification is then impossible, so no exit is routable while it is off.
    """

    # Two independent databases, one of them MaxMind-based, because that is what the target sites
    # use. Adding a source here is enough — the consensus rule applies to all of them.
    SOURCES = (
        ('ip-api', 'http://ip-api.com/json/{ip}?fields=status,countryCode', 'countryCode'),
        ('country-is', 'https://api.country.is/{ip}', 'country'),
    )
    MAXMIND_SOURCE = 'country-is'

    def __init__(self, resolver=None, ttl=600, failure_ttl=300, sources=None):
        self.resolver = resolver
        self.sources = None if resolver else (sources or self.SOURCES)
        self.ttl = ttl
        self.failure_ttl = failure_ttl
        self.cache = {}
        self.lock = threading.Lock()

    def _fetch(self, url_template, key, ip):
        url = url_template.format(ip=ip)
        request = urllib.request.Request(url, headers={'User-Agent': 'Proxman/0.3'})
        opener = urllib.request.urlopen(request, timeout=6, context=ca_context())
        with opener as response:
            payload = json.loads(response.read(4096))
        code = str(payload.get(key, ''))
        if not re.fullmatch(r'[A-Z]{2}', code):
            raise ValueError('unexpected country code')
        return code.lower()

    def observations(self, ip):
        """Every source's answer, whatever it is. Unanswered sources are omitted."""
        if self.resolver is not None:
            try:
                code = self.resolver(ip)
            except Exception:
                return {}
            return {'resolver': code} if re.fullmatch(r'[a-z]{2}', code or '') else {}
        found = {}
        for name, url_template, key in self.sources:
            try:
                found[name] = self._fetch(url_template, key, ip)
            except Exception:  # a dead source must not silence the others
                continue
        return found

    def verdict(self, ip):
        """The consensus: {'country', 'blocked', 'conflict', 'sources', 'eligible'}.

        A single blocked observation is enough to make the exit ineligible, even if every other
        source disagrees: routing to a possibly-blocked territory is worse than routing nowhere.
        """
        empty = {'country': '', 'blocked': False, 'conflict': False, 'sources': {}, 'eligible': False,
                 'confirmed': False, 'unknown': True}
        if os.environ.get('PROXMAN_GEO', '').strip().lower() in {'off', '0', 'false'}:
            return {**empty, 'disabled': True}
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return empty
        with self.lock:
            cached = self.cache.get(ip)
            if cached:
                window = self.ttl if cached['sources'] else self.failure_ttl
                if time.monotonic() - cached['at'] < window:
                    return {key: value for key, value in cached.items() if key != 'at'}
        raw = self.observations(ip)
        # A junk two-letter code is not a country. Anything outside ISO 3166-1 alpha-2 is discarded
        # as a bad answer rather than published as a territory.
        sources = {name: code for name, code in raw.items()
                   if re.fullmatch(r'[a-z]{2}', code or '') and code in COUNTRIES}
        codes = list(sources.values())
        blocked_hits = [code for code in codes if code in BLOCKED_COUNTRIES]
        distinct = sorted(set(codes))
        if blocked_hits:
            country, blocked = blocked_hits[0], True
        elif len(distinct) == 1:
            country, blocked = distinct[0], False
        elif distinct:
            # Disagreement with no blocked answer: trust the MaxMind-based source, because that is
            # the database the sites being unblocked use.
            country = sources.get(self.MAXMIND_SOURCE) or distinct[0]
            blocked = country in BLOCKED_COUNTRIES
        else:
            country, blocked = '', False
        result = {'country': country, 'blocked': blocked, 'conflict': len(distinct) > 1,
                  'sources': sources, 'eligible': bool(country) and not blocked,
                  'confirmed': bool(country), 'unknown': not bool(country)}
        with self.lock:
            self.cache[ip] = {**result, 'at': time.monotonic()}
        return result

    def invalidate(self, ip):
        """Drop a cached verdict for one address, so a rotated exit is verified afresh."""
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return False
        with self.lock:
            return self.cache.pop(ip, None) is not None

    def country(self, ip):
        if os.environ.get('PROXMAN_GEO', '').strip().lower() in {'off', '0', 'false'}:
            return ''
        return self.verdict(ip).get('country', '')


def tor_install_hint(platform=None):
    """Name the install step that actually applies here.

    A single Homebrew instruction was shown on every platform, so a Windows user
    was told to run a macOS package manager.
    """
    platform = sys.platform if platform is None else platform
    if platform == 'win32':
        return 'Install the Tor Browser bundle (its tor.exe is detected automatically).'
    if platform == 'darwin':
        return 'Install it (for example "brew install tor").'
    return "Install your distribution's tor package."


class Runtime:
    # Common install locations, so a managed Tor route works without extra setup.
    TOR_CANDIDATES = (
        '/opt/homebrew/opt/tor/bin/tor',
        '/usr/local/opt/tor/bin/tor',
        '/opt/local/bin/tor',
        '/usr/bin/tor',
        '/usr/local/bin/tor',
        '/usr/sbin/tor',
        r'C:\Program Files\Tor Browser\Browser\TorBrowser\Tor\tor.exe',
        r'C:\Program Files (x86)\Tor Browser\Browser\TorBrowser\Tor\tor.exe',
    )
    PROCESS_PROVIDERS = {'proton', 'wireguard', 'riseup', 'vpngate'}

    def __init__(self, store, core=None, interval=60, probe=probe_exit, proxy_probe=probe_proxy, tor_binary=None, country_lookup=None):
        self.store, self.core, self.interval, self.probe = store, core or shutil.which('sing-box'), interval, probe
        self.proxy_probe = proxy_probe
        self.tor_binary = tor_binary
        self.countries = country_lookup or CountryLookup()
        self.lock = threading.RLock()
        self.process_lock = threading.RLock()
        self.processes, self.health = {}, {}
        # The exit IP each account was last measured at; a change invalidates its cached territory.
        self.exit_ips = {}
        self.control_ports, self.last_newnym = {}, {}
        self.stop_event, self.wake = threading.Event(), threading.Event()
        self.thread = None

    def start(self):
        self.thread = threading.Thread(target=self._loop, daemon=True, name='proxman-health')
        self.thread.start()

    @staticmethod
    def _unquote_path(value):
        text = str(value).strip()
        if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
            return text[1:-1]
        return text

    def find_tor(self):
        if self.tor_binary:
            candidate = self._unquote_path(self.tor_binary)
            if Path(candidate).is_file():
                return candidate
        configured = os.environ.get('PROXMAN_TOR')
        if configured:
            candidate = self._unquote_path(configured)
            if Path(candidate).is_file():
                return candidate
        found = shutil.which('tor')
        if found:
            return found
        for candidate in self.TOR_CANDIDATES:
            if Path(candidate).is_file():
                return candidate
        return None

    def _assert_port_free(self, port):
        # Do not attach to a different process that happens to occupy our port.
        with socket.socket() as check:
            try:
                check.bind(('127.0.0.1', port))
            except OSError:
                raise ValueError('Local gateway port is occupied; choose another port.') from None

    def _pick_port(self):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            return probe.getsockname()[1]

    def _start_tor(self, account):
        binary = self.find_tor()
        if not binary:
            raise ValueError(f'Tor is not installed. {tor_install_hint()} Or set PROXMAN_TOR.')
        data = self.store.root / f"tor-{account['id']}"
        data.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._assert_port_free(account['port'])
        control = self._pick_port()
        # Tor already shares circuits across destinations unless isolation flags are given,
        # so the only lever we need is how long a circuit lives: the default ten-minute
        # rotation reads to a site as a location change mid-session.
        args = [binary, '--SocksPort', f"127.0.0.1:{account['port']}",
                '--ControlPort', f"127.0.0.1:{control}", '--CookieAuthentication', '1',
                '--DataDirectory', str(data), '--ClientOnly', '1',
                '--Log', f"notice file {data / 'tor.log'}",
                '--MaxCircuitDirtiness', '86400', '--NewCircuitPeriod', '86400']
        if account.get('country'):
            # StrictNodes keeps the operator's chosen exit country instead of silently failing over.
            args += ['--ExitNodes', '{' + account['country'] + '}', '--StrictNodes', '1']
        elif account.get('exclude'):
            # A state that mandates age verification cannot block an out-of-country exit.
            args += ['--ExcludeExitNodes', '{' + account['exclude'] + '}']
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        self.control_ports[account['id']] = control
        self.processes[account['id']] = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=creationflags)

    def _start_riseup(self, account):
        """Launch a RiseupVPN gateway as a userspace OpenVPN tunnel.

        Riseup issues an anonymous client certificate, so this is a genuinely subscribable
        provider with no account and no human step: the helper fetches the gateway list,
        the certificate and the CA, then runs sing-box's openvpn-client endpoint.
        """
        if not self.core:
            raise ValueError('Install sing-box and restart the helper with --sing-box PATH.')
        country = (account.get('country') or 'ca').lower()
        if country == 'nl':
            raise ValueError(RISEUP_NL_REFUSAL)
        location = RISEUP_LOCATIONS.get(country)
        if not location:
            raise ValueError('Choose the RiseupVPN exit in Montreal, Canada.')
        data = self.store.root / f"riseup-{account['id']}"
        data.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._assert_port_free(account['port'])
        gateways = json.loads(self._riseup_get(RISEUP_EIP)).get('gateways') or []
        candidates = [g for g in gateways if g.get('location') == location]
        if not candidates:
            raise ValueError(f'RiseupVPN lists no {location} gateway right now.')
        blocks = RISEUP_PEM.findall(self._riseup_get(RISEUP_CERT))
        certificate = next((b for b in blocks if 'CERTIFICATE' in b and 'PRIVATE' not in b), '')
        key = next((b for b in blocks if 'PRIVATE KEY' in b), '')
        if not (certificate and key):
            raise ValueError('RiseupVPN returned no usable client certificate.')
        private_write(data / 'ca.crt', self._riseup_get(RISEUP_CA))
        private_write(data / 'client.crt', certificate)
        private_write(data / 'client.key', key)
        path = self.store.root / f"runtime-{account['id']}.json"
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        reasons = []
        # Every gateway in the location is tried, and one is accepted only when its MEASURED exit
        # country is the country asked for. Taking the first Amsterdam gateway was the whole reason
        # Amsterdam looked broken while its tunnel was working: vpn04 pings fine and exits in France.
        for gateway in candidates:
            name = gateway.get('host') or gateway.get('hostname') or gateway.get('ip_address')
            private_write(path, json.dumps(riseup_singbox_config(
                gateway['ip_address'], account['port'], data / 'ca.crt', data / 'client.crt',
                data / 'client.key')))
            accepted = False
            try:
                check = subprocess.run([self.core, 'check', '-c', str(path)], stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=15, creationflags=creationflags)
                if check.returncode:
                    path.unlink(missing_ok=True)
                    reasons.append(f'{name}: core rejected the profile')
                    continue
                if self.stop_event.is_set():
                    path.unlink(missing_ok=True)
                    raise ValueError('The helper is stopping.')
                self.processes[account['id']] = subprocess.Popen(
                    [self.core, 'run', '-c', str(path)], stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, creationflags=creationflags)
                deadline = time.monotonic() + RISEUP_GATEWAY_PROOF_SECONDS
                status = {'healthy': False}
                rejected = ''
                while time.monotonic() < deadline and not self.stop_event.is_set():
                    if self._gateway_ready(account['port']):
                        status = self.probe(account['port'])
                        if status.get('healthy'):
                            # The trace's own country is not enough: the exit must also survive the
                            # multi-source consensus, or a French exit passes as Dutch again (D9).
                            verdict = self.countries.verdict(status.get('exitIp'))
                            if verdict.get('country') == country and verdict.get('eligible'):
                                private_write(data / 'gateway.json', json.dumps({
                                    'gateway': name, 'exitIp': status.get('exitIp'), 'country': country,
                                    'sources': verdict.get('sources', {})}))
                                accepted = True
                                return
                            seen = ', '.join(f'{source}={code.upper()}'
                                             for source, code in (verdict.get('sources') or {}).items())
                            rejected = (f'{name}: territory {seen or "unmeasured"} is not {country.upper()}'
                                        + (' (blocked jurisdiction)' if verdict.get('blocked') else ''))
                            break
                    time.sleep(3)
                if rejected:
                    reasons.append(rejected)
                else:
                    measured = (status.get('country') or 'unknown').upper()
                    reasons.append(f'{name}: exited in {measured}, wanted {country.upper()}'
                                   if status.get('healthy') else f'{name}: tunnel did not pass traffic')
            finally:
                # A rejected gateway must never keep running: the next candidate needs this port,
                # and a stray tunnel would keep draining traffic through the wrong country.
                if not accepted:
                    self._stop_account(account['id'])
        detail = '; '.join(reasons) or 'no gateway answered'
        raise ValueError(f'No RiseupVPN {location} gateway produced a {country.upper()} exit: {detail}')

    def _riseup_get(self, url, limit=None):
        request = urllib.request.Request(url, headers={'User-Agent': 'Proxman'})
        with urllib.request.urlopen(request, timeout=30, context=ca_context()) as response:
            body = response.read(limit + 1) if limit else response.read()
        if limit and len(body) > limit:
            raise ValueError('The provider returned a body larger than any real list; refusing it.')
        return body.decode('utf-8', 'replace')

    def _start_vpngate(self, account):
        """Provision a VPN Gate relay end to end: no account, no human step, no config file.

        The public API lists volunteers' OpenVPN profiles as base64; the helper decodes one,
        extracts only the fields the core needs, writes the TLS material under the state
        directory and runs sing-box's openvpn-client endpoint. Volunteer hosts can observe
        traffic, which is why routing ranks this provider below every other one.
        """
        if not self.core:
            raise ValueError('Install sing-box and restart the helper with --sing-box PATH.')
        country = (account.get('country') or 'jp').lower()
        wanted = VPNGATE_COUNTRIES.get(country)
        if not wanted:
            raise ValueError('Choose a VPN Gate exit in Japan, Canada, or Romania.')
        data = self.store.root / f"vpngate-{account['id']}"
        data.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._assert_port_free(account['port'])
        servers = [s for s in parse_vpngate_csv(self._riseup_get(VPNGATE_API, limit=VPNGATE_MAX_BODY)) if s['code'] == country.upper()]
        servers.sort(key=lambda s: s['score'], reverse=True)
        if not servers:
            raise ValueError(f'VPN Gate lists no {wanted} relay right now.')
        reasons = []
        for server in servers[:5]:
            try:
                profile = parse_vpngate_ovpn(server['config'])
            except ValueError as error:
                reasons.append(str(error))
                continue
            private_write(data / 'ca.crt', profile['ca'])
            private_write(data / 'client.crt', profile['cert'])
            private_write(data / 'client.key', profile['key'])
            try:
                validate_tls_material(data / 'ca.crt', data / 'client.crt', data / 'client.key')
            except ValueError as error:
                reasons.append(f'{server["host"]}: {error}')
                continue
            path = self.store.root / f"runtime-{account['id']}.json"
            private_write(path, json.dumps(vpngate_singbox_config(
                profile, account['port'], data / 'ca.crt', data / 'client.crt', data / 'client.key')))
            creationflags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
            result = subprocess.run([self.core, 'check', '-c', str(path)], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=15, creationflags=creationflags)
            if result.returncode:
                path.unlink(missing_ok=True)
                reasons.append(f'{server["host"]}: core rejected the profile')
                continue
            if self.stop_event.is_set():
                path.unlink(missing_ok=True)
                raise ValueError('The helper is stopping.')
            process = subprocess.Popen(
                [self.core, 'run', '-c', str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=creationflags)
            self.processes[account['id']] = process
            # A relay can accept the profile and still not carry traffic (a volunteer host that
            # requires credentials, is overloaded, or is still handshaking). The SOCKS listener
            # comes up before the tunnel does, so a listening port is not proof: probe until the
            # exit answers, then move to the next relay when the deadline passes.
            deadline = time.monotonic() + VPNGATE_RELAY_PROOF_SECONDS
            accepted = False
            while time.monotonic() < deadline and not self.stop_event.is_set():
                if self._gateway_ready(account['port']) and self.probe(account['port']).get('healthy'):
                    accepted = True
                    break
                time.sleep(3)
            if accepted:
                return
            self.processes.pop(account['id'], None)
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            path.unlink(missing_ok=True)
            reasons.append(f'{server["host"]}: tunnel did not pass traffic')
        detail = reasons[0] if reasons else 'no relay profile was usable'
        raise ValueError(f'VPN Gate relay could not be provisioned: {detail}. Try again; relays rotate.')

    def new_circuit(self, account_id):
        """Ask Tor for a fresh circuit so the site sees a different exit IP."""
        control = self.control_ports.get(account_id)
        if not control:
            raise ValueError('No managed Tor control port for this tunnel. Start the route first.')
        cookie = self.store.root / f'tor-{account_id}' / 'control_auth_cookie'
        if not cookie.exists():
            raise ValueError('Tor is still starting; its control cookie is not ready yet.')
        last = self.last_newnym.get(account_id, 0)
        if milliseconds() - last < 10000:
            raise ValueError('Tor rate-limits new circuits to one every ten seconds. Try again shortly.')
        with socket.create_connection(('127.0.0.1', control), timeout=6) as stream:
            def command(text):
                stream.sendall(text.encode('ascii') + b'\r\n')
                lines = []
                while True:
                    line = b''
                    while not line.endswith(b'\r\n'):
                        chunk = stream.recv(1)
                        if not chunk:
                            raise OSError('Tor control connection closed.')
                        line += chunk
                    lines.append(line)
                    if len(line) >= 4 and line[3:4] == b' ':
                        return line[:3]
            if command('AUTHENTICATE ' + cookie.read_bytes().hex()) != b'250':
                raise ValueError('Tor refused the control-port authentication.')
            if command('SIGNAL NEWNYM') != b'250':
                raise ValueError('Tor refused the new-circuit signal.')
            command('QUIT')
        self.last_newnym[account_id] = milliseconds()
        return {'ok': True, 'accountId': account_id, 'requestedAt': milliseconds()}

    def _gateway_ready(self, port, timeout=3):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=timeout) as stream:
                stream.sendall(b'\x05\x01\x00')
                return receive_exact(stream, 2) == b'\x05\x00'
        except (OSError, ValueError):
            return False

    def _start_account(self, account):
        if self.stop_event.is_set():
            raise ValueError('The helper is stopping.')
        account_id = account['id']
        if not any(candidate['id'] == account_id for candidate in self.store.all()):
            return
        current = self.processes.get(account_id)
        if current and current.poll() is None:
            return
        provider = account['provider']
        if 'oracle' in account:
            raise ValueError(ORACLE_ROUTE_RETIRED)
        # Proxy accounts are remote; unmanaged Tor accounts are started by the operator.
        if provider == 'proxy' or (provider == 'tor' and not account.get('managed')):
            return
        if provider == 'tor':
            self._start_tor(account)
            return
        if provider == 'riseup':
            self._start_riseup(account)
            return
        if provider == 'vpngate':
            self._start_vpngate(account)
            return
        if not self.core:
            raise ValueError('Install sing-box and restart the helper with --sing-box PATH.')
        path = self.store.root / f"runtime-{account_id}.json"
        self._assert_port_free(account['port'])
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        try:
            private_write(path, json.dumps(singbox_config(account['wireguard'], account['port'], provider=provider)))
            result = subprocess.run([self.core, 'check', '-c', str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, creationflags=creationflags)
            if result.returncode:
                raise ValueError('sing-box rejected the profile. Use a current official build with WireGuard support.')
            if self.stop_event.is_set():
                raise ValueError('The helper is stopping.')
            process = subprocess.Popen([self.core, 'run', '-c', str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=creationflags)
            self.processes[account_id] = process
        except Exception:
            path.unlink(missing_ok=True)
            raise

    def _stop_account(self, account_id):
        process = self.processes.pop(account_id, None)
        self.control_ports.pop(account_id, None)
        self.last_newnym.pop(account_id, None)
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if any(candidate['id'] == account_id for candidate in self.store.all()):
            (self.store.root / f'runtime-{account_id}.json').unlink(missing_ok=True)
        else:
            discard_account_artifacts(self.store.root, account_id)

    def forget_account(self, account_id):
        """Stop a route and remove what it owned. Deleting the record is not enough.

        Without this, a deleted managed Tor route left its data directory (control
        cookie, cached consensus) and its runtime file in the state directory.
        """
        with self.process_lock:
            self._stop_account(account_id)
            with self.lock:
                self.health.pop(account_id, None)
            discard_account_artifacts(self.store.root, account_id)

    def _measure(self, account):
        """Probe, then label the exit from a CONSENSUS of geo sources, not one opinion.

        The probe's own country comes from Cloudflare's `loc`, which is a point-of-presence guess.
        It used to be trusted outright and only supplemented when missing, so a French exit could
        be published as Dutch. Every measurement now cross-checks the exit IP, and any source that
        names a blocked territory makes the exit ineligible (D9/D13: no route beats a wrong route).
        """
        status = self._measure_transport(account)
        if not status.get('healthy'):
            return status
        exit_ip = status.get('exitIp')
        if not exit_ip:
            # No exit IP means nothing was measured; publishing the declared country here is how a
            # broken probe used to look healthy with the right territory.
            return {**status, 'healthy': False, 'country': '', 'eligible': False,
                    'territoryUnconfirmed': True,
                    'error': 'The exit IP could not be measured, so the territory is unconfirmed.'}
        previous = self.exit_ips.get(account['id'])
        if previous and previous != exit_ip:
            # A rotated exit must be verified again: an old positive must never follow a new address.
            self.countries.invalidate(exit_ip)
        self.exit_ips[account['id']] = exit_ip
        verdict = self.countries.verdict(exit_ip)
        trace = (status.get('country') or '').lower()
        if not verdict.get('confirmed') or not verdict.get('eligible'):
            blocked = bool(verdict.get('blocked'))
            disabled = bool(verdict.get('disabled'))
            sources = ', '.join(f'{name}={code.upper()}' for name, code in (verdict.get('sources') or {}).items())
            reason = ('Exit country checks are off (PROXMAN_GEO=off). Proxman needs a verified exit country '
                      'before routing through an exit. Unset PROXMAN_GEO to turn the checks back on.'
                      if disabled else
                      f'Exit territory {verdict["country"].upper()} is a blocked jurisdiction (geo sources: {sources}).'
                      if blocked else
                      f'No country lookup confirmed this exit (answers: {sources or "none"}). '
                      'Proxman needs a verified exit country before routing through it.')
            # A blocked exit keeps its measured country so the diagnosis names it, but it is not
            # healthy and not eligible, so nothing routes through it. An UNCONFIRMED exit publishes
            # no country at all: publishing one is what made a broken lookup look routable.
            published = verdict.get('country', '') if blocked else ''
            result = {**status, 'healthy': False, 'country': published, 'eligible': False,
                    'territory': verdict.get('sources') or {},
                    'territoryBlocked': blocked, 'territoryUnconfirmed': not verdict.get('confirmed'),
                    'error': reason}
            if disabled:
                result['territoryDisabled'] = True
            if trace and published and trace != published:
                result['traceCountry'] = trace
            return result
        measured = verdict['country']
        result = {**status, 'country': measured, 'eligible': True, 'territory': verdict['sources']}
        if trace and trace != measured:
            result['traceCountry'] = trace
            result['territoryConflict'] = bool(verdict.get('conflict'))
        return result

    def _measure_transport(self, account):
        """Start the transport if needed, then measure exit IP through it."""
        if 'oracle' in account:
            return {'healthy': False, 'checkedAt': milliseconds(), 'error': ORACLE_ROUTE_RETIRED}
        provider = account['provider']
        if provider == 'proxy':
            return self.proxy_probe(account)
        needs_process = provider in self.PROCESS_PROVIDERS or (provider == 'tor' and account.get('managed'))
        if needs_process:
            with self.process_lock:
                self._start_account(account)
        if not any(candidate['id'] == account['id'] for candidate in self.store.all()):
            # The account was deleted between the start above and this check. Nothing will ever
            # collect the child we just spawned — check_once only walks accounts that still exist —
            # so stop it here (row 21 cleanup, second path).
            if needs_process:
                with self.process_lock:
                    self._stop_account(account['id'])
            return {'healthy': False, 'checkedAt': milliseconds(), 'error': 'Account was removed.'}
        if provider == 'tor' and account.get('managed'):
            # A cold Tor data directory can take a minute to build its first circuit, and a
            # listening SOCKS port is not proof of one. Probe until it answers, or give up.
            deadline = time.monotonic() + MANAGED_TOR_START_SECONDS
            status = {'healthy': False, 'checkedAt': milliseconds(), 'error': 'Tor is still building its first circuit. Check again in a moment.'}
            try:
                while time.monotonic() < deadline and not self.stop_event.is_set():
                    if self._gateway_ready(account['port']):
                        # A failed probe must not replace the named cold-start explanation: the
                        # measurement gives up with "still building its first circuit", not with the
                        # generic probe error, so the owner knows it is a timing problem (row 23).
                        result = self.probe(account['port'])
                        if result.get('healthy'):
                            return result
                    time.sleep(3)
            except BaseException:
                # A probe or readiness check that RAISES used to strand the tunnel: the exception
                # left this frame with the child registered and running, and the caller only logged
                # it (row 21 cleanup, third path). Stop the child, then let the error through.
                with self.process_lock:
                    self._stop_account(account['id'])
                raise
            # Row 21 cleanup: giving up on a Tor child that never proved a circuit must also stop it.
            # The early return here used to leave the process running forever — enabled-but-unhealthy
            # accounts are never collected by check_once, so the tunnel outlived the measurement that
            # abandoned it. The data directory stays, so the next attempt starts warm.
            with self.process_lock:
                if self.processes.get(account['id']) is not None:
                    status['error'] = ('Tor did not build a circuit within '
                                       f'{int(MANAGED_TOR_START_SECONDS)} s, so the tunnel was stopped. '
                                       'The next test restarts it from the same data directory.')
                    self._stop_account(account['id'])
            return status
        status = self.probe(account['port'])
        if not status.get('healthy') and not self.stop_event.is_set():
            time.sleep(4)
            status = self.probe(account['port'])
        return status

    def check_once(self):
        accounts = self.store.all()
        active = {a['id'] for a in accounts if a['enabled'] and (a['provider'] in self.PROCESS_PROVIDERS or (a['provider'] == 'tor' and a.get('managed')))}
        with self.process_lock:
            for account_id in list(self.processes):
                if account_id not in active:
                    self._stop_account(account_id)
        def check(account):
            if self.stop_event.is_set():
                return account['id'], {'healthy': False, 'checkedAt': milliseconds(), 'error': 'Helper stopped.'}
            if not account['enabled']:
                return account['id'], {'healthy': False, 'checkedAt': milliseconds(), 'error': 'Disabled.'}
            try:
                return account['id'], self._measure(account)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                message = str(error) if isinstance(error, ValueError) else ''
                return account['id'], {'healthy': False, 'checkedAt': milliseconds(), 'error': message or 'Tunnel could not start. Check the client, its build support, and the local port.'}
        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = dict(pool.map(check, accounts))
        with self.lock:
            if not self.stop_event.is_set():
                current = {account['id'] for account in self.store.all()}
                self.health = {account_id: status for account_id, status in statuses.items() if account_id in current}

    def check_account(self, account_id, budget=CHECK_BUDGET_SECONDS):
        """Force one immediate measurement, e.g. from the UI's Test button.

        A cold provider start can legitimately take minutes: Riseup tries several gateways and
        VPN Gate up to five relays, each with a core check and a proof window. The extension aborts
        this request after 120 s, so the helper answers within `budget` instead of hanging, with a
        message that says it is still working. The measurement keeps running and publishes its own
        result when it finishes, so the UI converges without the owner re-clicking.
        """
        account = next((a for a in self.store.all() if a['id'] == account_id), None)
        if not account:
            raise ValueError('Unknown account.')
        if 'oracle' in account:
            status = {'healthy': False, 'checkedAt': milliseconds(), 'error': ORACLE_ROUTE_RETIRED}
            with self.lock:
                self.health[account_id] = status
            return status
        if not account['enabled']:
            status = {'healthy': False, 'checkedAt': milliseconds(), 'error': 'Disabled.'}
            with self.lock:
                self.health[account_id] = status
            return status

        finished = {}

        def measure():
            try:
                result = self._measure(account)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                result = {'healthy': False, 'checkedAt': milliseconds(),
                          'error': str(error) or 'Tunnel could not start.'}
            finished['status'] = result
            with self.lock:
                self.health[account_id] = result

        worker = threading.Thread(target=measure, daemon=True, name=f'proxman-test-{account_id[:8]}')
        worker.start()
        worker.join(budget)
        if worker.is_alive():
            # Deliberately not "unreachable": the difference matters to the owner and to support.
            status = {'healthy': False, 'pending': True, 'checkedAt': milliseconds(),
                      'error': f'The helper is still testing this exit after {int(budget)} s '
                               '(cold start). The result will appear when the measurement finishes.'}
            with self.lock:
                self.health[account_id] = status
            return status
        return finished.get('status') or {'healthy': False, 'checkedAt': milliseconds(),
                                          'error': 'The test did not report a result.'}

    @staticmethod
    def diagnose(accounts):
        if not accounts:
            return {'level': 'error', 'code': 'no-accounts', 'message': 'No tunnels exist yet, so every matched site is blocked. Add a free provider route to start routing.'}
        enabled = [a for a in accounts if a.get('enabled')]
        if not enabled:
            return {'level': 'error', 'code': 'all-disabled', 'message': 'Every tunnel is disabled, so every matched site is blocked.'}
        healthy = [a for a in enabled if a.get('healthy')]
        if not healthy:
            return {'level': 'warn', 'code': 'none-healthy', 'message': 'No enabled tunnel is currently usable, so matched sites are blocked. Use Test on an account, or wait for the next health check.'}
        # A working tunnel in a blocked jurisdiction is not a usable exit, and neither is one
        # whose country has never been measured: "unknown" cannot be shown to be acceptable.
        acceptable = [
            a for a in healthy
            if str(a.get('country') or '').strip(' ').lower() not in BLOCKED_COUNTRIES
            and str(a.get('country') or '').strip()
        ]
        if not acceptable:
            blocked = ', '.join(sorted(BLOCKED_COUNTRIES - {'uk'}))
            return {'level': 'error', 'code': 'no-acceptable-exit',
                    'message': f'No usable tunnel exits from an acceptable country: every healthy route is in a blocked jurisdiction ({blocked}) or has no measured country, so matched sites stay blocked.'}
        return {'level': 'ok', 'code': 'ok', 'message': f'{len(acceptable)} of {len(enabled)} enabled tunnels are usable.'}

    def _loop(self):
        while not self.stop_event.is_set():
            self.wake.clear()
            try:
                self.check_once()
            except Exception as error:  # the loop must survive a bad tick, not go blind
                # Keep the last known health map. Blanking it made every exit look unmeasured
                # after one failed probe, which downstream reads as "no acceptable exit" —
                # a false negative with no trace of the real cause.
                print(f'proxman: health check failed: {type(error).__name__}: {error}', file=sys.stderr, flush=True)
            self.wake.wait(self.interval)

    def snapshot(self):
        with self.lock:
            accounts = []
            for account in self.store.public_accounts():
                account.update(self.health.get(account['id'], {'healthy': False, 'checkedAt': 0, 'error': 'Waiting for first exit-IP probe.'}))
                if 'oracle' in account:
                    account['enabled'] = False
                    account['healthy'] = False
                    account['error'] = ORACLE_ROUTE_RETIRED
                accounts.append(account)
            return {'accounts': accounts, 'generatedAt': milliseconds(), 'diagnosis': self.diagnose(accounts)}

    def close(self):
        self.stop_event.set()
        self.wake.set()
        if self.thread:
            self.thread.join(timeout=35)
        with self.process_lock:
            for account_id in list(self.processes):
                self._stop_account(account_id)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class DecisionService:
    """Optional native d1 classification. Never send web content or account secrets."""
    FLAGS = {'captcha', 'verification', 'login', 'email', 'password', 'wireguard', 'unknown'}
    CHOICES = {'wait_for_human', 'continue_automation', 'import_configuration', 'inspect_layout'}

    def __init__(self):
        self.url = os.environ.get('PROXMAN_DECISION_URL', 'http://127.0.0.1:8099/v1/decisions')
        self.key_path = Path(os.environ.get('PROXMAN_DECISION_KEY_FILE', str(Path.home() / 'mlx-decider' / 'app-key')))
        self.cache = {}
        self.lock = threading.Lock()

    def _request(self, payload):
        url = urllib.parse.urlsplit(self.url)
        if url.scheme not in {'http', 'https'} or url.username or url.password or url.fragment:
            raise ValueError('Invalid Decision Service URL.')
        if url.scheme == 'http' and url.hostname not in {'127.0.0.1', 'localhost', '::1'}:
            raise ValueError('Remote Decision Service requires HTTPS.')
        key = self.key_path.read_text().strip()
        request = urllib.request.Request(self.url, data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + key})
        # Do not follow redirects carrying the local service credential.
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect).open(request, timeout=8) as response:
            return json.loads(response.read(32768))

    def decide(self, features):
        if not isinstance(features, dict) or set(features) - self.FLAGS or any(type(v) is not bool for v in features.values()):
            raise ValueError('Only bounded boolean page features are accepted.')
        flags = {k: features.get(k, False) for k in sorted(self.FLAGS)}
        key = tuple(flags.values())
        with self.lock:
            cached = self.cache.get(key)
            if cached and milliseconds() - cached[0] < 300000:
                return cached[1]
            payload = {'state': {'task': 'One human-authorized Proton Free WireGuard setup', 'page': flags}, 'questions': {'next_step': {'type': 'choice', 'instructions': 'Under D20 the extension automates everything except a password, a CAPTCHA, card details or legal acceptance: existing-account email entry and the Sign in press are automated, while the login PASSWORD and CAPTCHA remain human. An email verification link is agent computer-use work under D21 (max 3 clicks per account per day), not a human step. Unknown layouts require inspection.', 'criteria': {'wait_for_human': 'a password field, CAPTCHA, card field or terms checkbox is visible', 'continue_automation': 'Ordinary signup email or password setup fields are visible', 'import_configuration': 'A generated WireGuard configuration is visible', 'inspect_layout': 'No known step matches; inspect without clicking'}}}}
            try:
                result = self._request(payload)
                answer = result['answers']['next_step']
                choice = answer['value']
                if choice not in self.CHOICES:
                    raise ValueError('Invalid decision.')
                confidence = answer.get('metadata', {}).get('confidence', 0)
                if type(confidence) not in {int, float} or not 0 <= confidence <= 1:
                    raise ValueError('Invalid confidence.')
                value = {'available': True, 'choice': choice, 'confidence': confidence}
            except (OSError, ValueError, KeyError, TypeError):
                value = {'available': False, 'choice': 'inspect_layout', 'confidence': 0}
            self.cache[key] = (milliseconds(), value)
            return value

    def evaluate(self, value):
        """Explicit agent input, separate from automatically collected page features."""
        if not isinstance(value, dict) or set(value) - {'state', 'questions'} or not isinstance(value.get('state'), (str, dict, list)):
            raise ValueError('Supply state and named questions only.')
        questions = value.get('questions')
        if not isinstance(questions, dict) or not 1 <= len(questions) <= 8 or len(json.dumps(value)) > 16000:
            raise ValueError('Decision request is too large.')
        for name, question in questions.items():
            if not isinstance(name, str) or len(name) > 80 or not isinstance(question, dict) or set(question) - {'type', 'instructions', 'criteria', 'threshold'}:
                raise ValueError('Invalid question.')
            if question.get('type', 'choice') not in {'choice', 'bool', 'score', 'multi_label'}:
                raise ValueError('Unsupported decision type.')
            if not isinstance(question.get('instructions', ''), str) or len(question.get('instructions', '')) > 2000:
                raise ValueError('Invalid instructions.')
            criteria = question.get('criteria', {})
            if not isinstance(criteria, (dict, list)) or len(criteria) > 12:
                raise ValueError('Invalid criteria.')
        # Reject common credential fields instead of forwarding them to inference.
        def check(item):
            if isinstance(item, dict):
                for key, child in item.items():
                    if re.search(r'password|private.?key|pairing.?token|authorization|verification.?code|wireguard', key, re.I):
                        raise ValueError('Remove credential fields from decision input.')
                    check(child)
            elif isinstance(item, list):
                for child in item: check(child)
            elif isinstance(item, str) and re.search(r'PrivateKey\s*=|Bearer\s+[\w-]{20,}', item):
                raise ValueError('Remove secrets from decision input.')
        check(value)
        try:
            result = self._request(value)
            return {'available': True, 'result': result}
        except (OSError, ValueError, KeyError, TypeError):
            return {'available': False, 'error': 'Decision Service unavailable. Check its endpoint and key file.'}


class BrowserBroker:
    """In-memory, authenticated, one-profile command mailbox. No OS/browser enrollment."""
    # 'proton-credentials' is deliberately absent: revealing a saved password is a
    # human action in the options page, not something the agent mailbox can request.
    COMMANDS = {'state', 'save', 'refresh', 'setup-free', 'add-account', 'add-tor', 'test-account', 'new-circuit', 'toggle-account', 'remove-account', 'rotate', 'reset', 'export', 'import', 'proton-prepare', 'proton-resume', 'proton-cancel', 'proton-focus', 'proton-signins', 'proton-start', 'reload-extension'}

    def __init__(self):
        self.lock = threading.Lock()
        self.profiles = {}
        self.jobs = {}

    def _expire(self):
        now = milliseconds()
        for job in self.jobs.values():
            if job['status'] in {'queued', 'delivered'} and now > job['expiresAt']:
                job['status'] = 'expired'
        self.jobs = {k: v for k, v in self.jobs.items() if now - v['createdAt'] < 600000}
        history = sorted((j for j in self.jobs.values() if j['status'] in {'complete', 'expired'}), key=lambda j: j['createdAt'])
        for job in history[:-100]: self.jobs.pop(job['id'], None)
        self.profiles = {k: v for k, v in self.profiles.items() if now - v['lastSeen'] < 300000}

    def poll(self, value):
        profile = value.get('profileId')
        state = value.get('state')
        if not isinstance(profile, str) or not re.fullmatch('[a-f0-9]{32}', profile) or not isinstance(state, dict) or len(json.dumps(state)) > 30000:
            raise ValueError('Invalid browser heartbeat.')
        with self.lock:
            self._expire()
            self.profiles[profile] = {'profileId': profile, 'lastSeen': milliseconds(), 'state': state}
            jobs = [j for j in self.jobs.values() if j['profileId'] == profile and j['status'] == 'queued'][:10]
            for job in jobs: job['status'] = 'delivered'
            return {'commands': [{'id': j['id'], 'command': j['command'], 'expiresAt': j['expiresAt']} for j in jobs]}

    def browsers(self):
        with self.lock:
            self._expire()
            return {'browsers': copy.deepcopy(list(self.profiles.values()))}

    def submit(self, value):
        profile, command = value.get('profileId'), value.get('command')
        if not isinstance(command, dict) or command.get('type') not in self.COMMANDS:
            raise ValueError('Unsupported browser action. Account creation needs the human authorization button; agents can prepare its form.')
        if command.get('type') == 'proton-start' and command.get('mode') != 'existing':
            # D20 (owner ruling, 2026-11-21) is the consent for an EXISTING-account sign-in: the page
            # asks for nothing the owner must approve, so an agent may start it and the flow pauses at
            # his password. Create-mode signup is different — Proton's terms forbid automated account
            # creation, so that submit stays his press and this API keeps refusing it.
            raise ValueError('Agents can start sign-in for an existing account only. You authorize and submit a new signup under Proton\'s terms.')
        if command.get('type') == 'proton-start' and command.get('restart') is not None:
            # `restart` replaces a record left by a tab the OWNER closed. It is his click to make:
            # an agent that could pass it would reopen tabs he deliberately shut.
            raise ValueError('To replace a closed tab, click Authorize Proton setup in Proxman settings. Agents cannot pass restart.')
        with self.lock:
            self._expire()
            pending = sum(j['status'] in {'queued', 'delivered'} for j in self.jobs.values())
            if profile not in self.profiles or milliseconds() - self.profiles[profile]['lastSeen'] > 65000 or pending >= 100:
                raise ValueError('Browser is offline or queue is full.')
            job = {'id': uuid.uuid4().hex, 'profileId': profile, 'command': copy.deepcopy(command), 'status': 'queued', 'createdAt': milliseconds(), 'expiresAt': milliseconds() + 65000}
            self.jobs[job['id']] = job
            return {'id': job['id'], 'status': job['status']}

    def finish(self, value):
        with self.lock:
            self._expire()
            job = self.jobs.get(value.get('id'))
            if not job or job['profileId'] != value.get('profileId') or job['status'] != 'delivered' or not isinstance(value.get('result'), dict):
                raise ValueError('Unknown command or browser.')
            job.update(status='complete', result=copy.deepcopy(value['result']))
            job.pop('command', None)
            return {'ok': True}

    def result(self, job_id):
        with self.lock:
            self._expire()
            job = self.jobs.get(job_id)
            if not job: raise ValueError('Unknown command.')
            return {k: copy.deepcopy(v) for k, v in job.items() if k != 'command'}


class LoopbackHTTPServer(ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer normally resolves the address backwards during bind. The helper
        # and its fixtures already use a numeric loopback address.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def make_server(store, runtime, port=8765):
    broker, decisions = BrowserBroker(), DecisionService()
    class Handler(BaseHTTPRequestHandler):
        server_version = 'Proxman'
        # Keep-alive matches what the extension's fetch calls expect and stops a
        # per-request TCP setup on Windows; every reply sets Content-Length, and a
        # refused body is drained so it cannot be read as the next request line.
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def discard_unread_body(self):
            """Consume any part of the request body a short reply skipped.

            An early 401/403/415 reply used to close the socket with the body still in
            the receive buffer. Windows turns that into a connection reset
            (WinError 10053) instead of delivering the status, and a kept-alive
            connection would parse the leftover bytes as the next request line.
            """
            if self.command not in {'POST', 'PATCH', 'PUT', 'DELETE'}:
                return
            try:
                size = int(self.headers.get('Content-Length', '0') or 0)
            except (TypeError, ValueError):
                return
            remaining = min(max(size, 0), MAX_BODY + 8192) - getattr(self, '_body_consumed', 0)
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)
            self._body_consumed = 0

        def reply(self, status, value):
            self.discard_unread_body()
            body = json.dumps(value).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            origin = self.headers.get('Origin', '')
            if origin.startswith('chrome-extension://'):
                self.send_header('Access-Control-Allow-Origin', origin)
                self.send_header('Vary', 'Origin')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

        def allowed_origin(self):
            origin = self.headers.get('Origin', '')
            return not origin or origin.startswith('chrome-extension://')

        def do_OPTIONS(self):
            if not self.allowed_origin():
                return self.reply(403, {'error': 'Origin rejected.'})
            self.send_response(204)
            self.send_header('Access-Control-Allow-Origin', self.headers.get('Origin', 'null'))
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Authorization, Content-Type')
            self.send_header('Content-Length', '0')
            self.end_headers()
            self.wfile.flush()

        def handle_api(self):
            if self.headers.get('Host') not in {f'127.0.0.1:{self.server.server_port}'} or not self.allowed_origin():
                return self.reply(403, {'error': 'Loopback requests only.'})
            authorization = self.headers.get('Authorization', '')
            if not hmac.compare_digest(authorization.encode('latin-1'), f'Bearer {store.token}'.encode('ascii')):
                return self.reply(401, {'error': 'Pair with the token printed by the local helper.'})
            try:
                value = None
                if self.command in {'POST', 'PATCH'}:
                    if self.headers.get('Content-Type', '').split(';')[0] != 'application/json':
                        return self.reply(415, {'error': 'JSON required.'})
                    size = int(self.headers.get('Content-Length', '0'))
                    limit = 512000 if self.path == '/v1/browser/results' else MAX_BODY
                    if size < 1 or size > limit:
                        return self.reply(413, {'error': 'Request size is outside the allowed bounds.'})
                    raw = self.rfile.read(size)
                    self._body_consumed = len(raw)
                    value = json.loads(raw)
                    if not isinstance(value, dict):
                        raise ValueError('Expected a JSON object.')
                if self.path == '/v1/status' and self.command == 'GET':
                    return self.reply(200, runtime.snapshot())
                if self.path == '/v1/refresh' and self.command == 'POST':
                    runtime.wake.set()
                    return self.reply(202, {'ok': True})
                if self.path == '/v1/providers/defaults' and self.command == 'POST':
                    if set(value) != {'includeVpnGate'} or type(value['includeVpnGate']) is not bool:
                        raise ValueError('Invalid free route options.')
                    routes = store.setup_free_routes(value['includeVpnGate'])
                    runtime.wake.set()
                    return self.reply(200, {'accounts': routes})
                if self.path == '/v1/proton/setups':
                    if self.command == 'POST': return self.reply(201, store.create_setup(value))
                    if self.command == 'GET': return self.reply(200, {'setups': store.list_setups()})
                if self.path.startswith('/v1/proton/setups/') and self.command == 'GET':
                    return self.reply(200, store.setup_credentials(self.path.rsplit('/', 1)[-1]))
                if self.path == '/v1/decisions/proton' and self.command == 'POST':
                    return self.reply(200, decisions.decide(value))
                if self.path == '/v1/decisions/evaluate' and self.command == 'POST':
                    return self.reply(200, decisions.evaluate(value))
                if self.path == '/v1/browsers' and self.command == 'GET':
                    return self.reply(200, broker.browsers())
                if self.path == '/v1/browser/poll' and self.command == 'POST':
                    return self.reply(200, broker.poll(value))
                if self.path == '/v1/browser/results' and self.command == 'POST':
                    return self.reply(200, broker.finish(value))
                if self.path == '/v1/browser/commands' and self.command == 'POST':
                    return self.reply(202, broker.submit(value))
                if self.path.startswith('/v1/browser/commands/') and self.command == 'GET':
                    return self.reply(200, broker.result(self.path.rsplit('/', 1)[-1]))
                if self.path == '/v1/accounts' and self.command == 'POST':
                    account = store.add(value)
                    runtime.wake.set()
                    return self.reply(201, account)
                if self.path == '/v1/providers/tor' and self.command == 'POST':
                    # One-click free route: the helper owns the Tor process lifecycle.
                    # exclude defaults to 'us' in the store; a caller may override it.
                    payload = {'provider': 'tor', 'managed': True, 'name': value.get('name') or 'Tor exit',
                               'country': value.get('country', ''), 'port': value.get('port')}
                    if 'exclude' in value:
                        payload['exclude'] = value['exclude']
                    account = store.add(payload)
                    runtime.wake.set()
                    return self.reply(201, account)
                if self.path.startswith('/v1/accounts/') and self.path.endswith('/test') and self.command == 'POST':
                    return self.reply(200, runtime.check_account(self.path[len('/v1/accounts/'):-len('/test')]))
                if self.path.startswith('/v1/accounts/') and self.path.endswith('/newcircuit') and self.command == 'POST':
                    return self.reply(200, runtime.new_circuit(self.path[len('/v1/accounts/'):-len('/newcircuit')]))
                prefix = '/v1/accounts/'
                if self.path.startswith(prefix) and self.command in {'DELETE', 'PATCH'}:
                    account_id = self.path[len(prefix):]
                    if self.command == 'DELETE':
                        store.remove(account_id)
                        runtime.forget_account(account_id)
                    else:
                        store.update(account_id, value)
                    runtime.wake.set()
                    return self.reply(200, {'ok': True})
                return self.reply(404, {'error': 'Unknown API route.'})
            except (ValueError, TypeError, AttributeError, UnicodeError):
                return self.reply(400, {'error': 'Invalid account or request. Use a valid free-provider profile; loopback ports must be unique, and WireGuard requires DNS, a numeric Endpoint, and full IPv4 AllowedIPs. Shell hooks are rejected.'})

        do_GET = do_POST = do_PATCH = do_DELETE = handle_api

    server = LoopbackHTTPServer(('127.0.0.1', port), Handler)
    server.daemon_threads = True
    return server

def default_root():
    if sys.platform == 'win32':
        return Path(os.environ.get('LOCALAPPDATA', Path.home() / 'AppData' / 'Local')) / 'Proxman'
    if sys.platform == 'darwin':
        return Path.home() / 'Library' / 'Application Support' / 'Proxman'
    return Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config')) / 'proxman'

@contextmanager
def runtime_lease(root):
    """A single helper may manage this account store, even on different API ports."""
    with (root / 'runtime.lock').open('a+b') as lock:
        lock.seek(0)
        if os.name == 'nt':
            import msvcrt
            # Windows permits locking a byte beyond EOF. Reading the byte
            # first is refused by an existing helper's mandatory lock.
            acquire = lambda: msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            acquire = lambda: fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            acquire()
        except OSError as error:
            raise RuntimeError('A Proxman helper already manages this account store.') from error
        yield

def riseup_country(value):
    """Only Montreal verifies, so `nl` is refused here with the measurement, not a generic message."""
    code = str(value).strip().lower()
    if code == 'nl':
        raise argparse.ArgumentTypeError(RISEUP_NL_REFUSAL)
    if code != 'ca':
        raise argparse.ArgumentTypeError('Choose the RiseupVPN exit in Montreal, Canada.')
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', type=Path, default=default_root(), help='Private account storage directory')
    sub = parser.add_subparsers(dest='command', required=True)
    serve = sub.add_parser('serve', help='Start the loopback API and account monitors')
    serve.add_argument('--sing-box', help='Path to an official sing-box executable')
    serve.add_argument('--tor', dest='tor_binary', help='Path to the tor executable used for managed Tor routes')
    serve.add_argument('--port', type=int, default=8765)
    serve.add_argument('--hide-token', action='store_true', help='Keep the pairing token out of service logs')
    quick_setup = sub.add_parser('setup-free', help='Add the free routes once, without changing browser routing')
    quick_setup.add_argument('--with-vpn-gate', action='store_true', help='Include the volunteer-operated Japan fallback')
    sub.add_parser('accounts', help='List account metadata without keys')
    add = sub.add_parser('add-wireguard', help='Import a single-peer WireGuard .conf (Proton Free or another provider)')
    add.add_argument('name')
    add.add_argument('file', type=Path)
    add.add_argument('--provider', choices=['proton', 'wireguard'], default='proton',
                     help='Which provider issued the file; Proton Free by default')
    add.add_argument('--port', type=int)
    add.add_argument('--region', default='')
    gateway = sub.add_parser('add-gateway', help='Use an existing standalone Tor SOCKS5 gateway')
    gateway.add_argument('name')
    gateway.add_argument('--provider', choices=['tor'], required=True)
    gateway.add_argument('--port', type=int, required=True)
    gateway.add_argument('--region', default='')
    tor = sub.add_parser('add-tor', help='Create a free helper-managed Tor route (no account needed)')
    tor.add_argument('--country', default='', help='Two-letter exit country such as nl or de')
    tor.add_argument('--exclude', default=None, help="Exit countries to avoid; defaults to 'us', pass '' to allow any")
    tor.add_argument('--name', default='Tor exit')
    riseup = sub.add_parser('add-riseup', help='Create a free helper-managed RiseupVPN route (no account, anonymous certificate)')
    # choices is ('ca',) on purpose: the metavar must not advertise nl, which is refused at every
    # layer. RISEUP_LOCATIONS keeps nl for reading legacy records, not for offering it.
    riseup.add_argument('--country', default='ca', type=riseup_country, metavar='{ca}',
                        help='Choose ca for Montreal, the only verified RiseupVPN exit. '
                             'The reachable Amsterdam gateways exit in France.')
    riseup.add_argument('--name', default='RiseupVPN exit')
    verification = sub.add_parser('verification-click',
                                  help='Record one verification email click (at most 3 per account per 24 h)')
    verification.add_argument('--account', help='Account id the verification mail belongs to')
    verification.add_argument('--setup', help='Proton setup id, for a signup-time click before any account exists')
    vpngate = sub.add_parser('add-vpngate', help='Create a free helper-managed VPN Gate route (no account; volunteer relays)')
    vpngate.add_argument('--country', default='jp', choices=sorted(VPNGATE_COUNTRIES), help='Relay country: jp (Japan), ca (Canada) or ro (Romania)')
    vpngate.add_argument('--name', default='VPN Gate exit')
    proxy = sub.add_parser('add-proxy', help='Add a remote HTTP CONNECT or SOCKS5 proxy endpoint')
    proxy.add_argument('name')
    proxy.add_argument('host')
    proxy.add_argument('--port', type=int, required=True)
    proxy.add_argument('--scheme', choices=sorted(PROXY_SCHEMES), default='http')
    proxy.add_argument('--region', default='')
    remove = sub.add_parser('remove', help='Delete one imported account')
    remove.add_argument('id')
    args = parser.parse_args(argv)
    store = Store(args.state_dir)
    if args.command == 'accounts':
        print(json.dumps(store.public_accounts(), indent=2))
    elif args.command == 'setup-free':
        print(json.dumps(store.setup_free_routes(args.with_vpn_gate), indent=2))
    elif args.command == 'add-wireguard':
        print(json.dumps(store.add({'name': args.name, 'provider': args.provider, 'wireguard': args.file.read_text(encoding='utf-8-sig'), 'port': args.port, 'region': args.region}), indent=2))
    elif args.command == 'add-gateway':
        print(json.dumps(store.add({'name': args.name, 'provider': args.provider, 'port': args.port, 'region': args.region}), indent=2))
    elif args.command == 'add-tor':
        payload = {'name': args.name, 'provider': 'tor', 'managed': True, 'country': args.country}
        if args.exclude is not None:
            payload['exclude'] = args.exclude
        print(json.dumps(store.add(payload), indent=2))
    elif args.command == 'add-riseup':
        print(json.dumps(store.add({'name': args.name, 'provider': 'riseup', 'country': args.country}), indent=2))
    elif args.command == 'verification-click':
        # Exactly one identity: an imported account, or a Proton setup whose account does not exist
        # yet. Both resolve to the same budget once the address is known, so an import cannot reset it.
        if bool(args.account) == bool(args.setup):
            raise SystemExit('Choose one: --account ID for an imported account, or --setup ID for a signup in progress.')
        try:
            key = verification_click_key(store, account_id=args.account, setup_id=args.setup)
            print(json.dumps(VerificationClicks(store.root).claim(key, label=args.account or args.setup), indent=2))
        except (ValueError, RuntimeError) as error:
            raise SystemExit(str(error)) from None
    elif args.command == 'add-vpngate':
        print(json.dumps(store.add({'name': args.name, 'provider': 'vpngate', 'country': args.country}), indent=2))
    elif args.command == 'add-proxy':
        print(json.dumps(store.add({'name': args.name, 'provider': 'proxy', 'host': args.host, 'port': args.port, 'scheme': args.scheme, 'region': args.region}), indent=2))
    elif args.command == 'remove':
        store.remove(args.id)
        discard_account_artifacts(store.root, args.id)
    elif args.command == 'serve':
        port_number(args.port)
        try:
            with runtime_lease(store.root):
                serve_runtime(store, args)
        except RuntimeError as error:
            print(f'Proxman: {error}', file=sys.stderr)


def serve_runtime(store, args):
    runtime = Runtime(store, args.sing_box, tor_binary=args.tor_binary)
    try:
        server = make_server(store, runtime, args.port)
    except OSError as error:
        if error.errno == errno.EADDRINUSE:
            # One helper per port. A supervisor must not restart-loop a second copy.
            print(f'Proxman: another helper is already listening on 127.0.0.1:{args.port}. Not starting a second one.', file=sys.stderr)
            return
        raise
    # SIGTERM (a service supervisor, `kill`, or a container stop) must run the same
    # cleanup as Ctrl+C, otherwise the managed Tor child outlives the helper and
    # keeps its loopback port, which the next start then reports as occupied.
    def stop(_signum, _frame):
        raise KeyboardInterrupt
    for signal_name in ('SIGTERM', 'SIGHUP'):
        if hasattr(signal, signal_name):
            try:
                signal.signal(getattr(signal, signal_name), stop)
            except (ValueError, OSError):
                pass  # not the main thread, or the platform has no such signal
    runtime.start()
    print(f'Proxman helper: http://127.0.0.1:{args.port}', flush=True)
    if not args.hide_token and sys.stdout.isatty():
        print(f'Pairing token: {store.token}\nPaste this token into the extension. Ctrl+C stops the helper.', flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        runtime.close()

if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        print(f'Proxman: {error}', file=sys.stderr)
        sys.exit(1)
