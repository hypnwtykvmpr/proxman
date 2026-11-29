#!/usr/bin/env python3
"""Agent access to the same Proxman browser commands used by its UI."""
import argparse
import json
from pathlib import Path
import sys
import time
import urllib.request
import urllib.error
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'companion'))
from proxman import NoRedirect, default_root


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', type=Path, default=default_root())
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--profile', help='Exact profileId from browsers; required when multiple profiles are present')
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('browsers', help='List enrolled browser profiles and current UI state')
    command = sub.add_parser('command', help='Invoke a UI command via its JSON message')
    command.add_argument('json', help='JSON object, or - to read stdin')
    command.add_argument('--wait', type=float, default=75, help='Maximum seconds to wait for the targeted browser')
    decision = sub.add_parser('decide', help='Use the installed Decision Service for explicit structured worker input')
    decision.add_argument('file', nargs='?', default='-', help='JSON file containing state/questions, or - for stdin')
    sub.add_parser('signins', help='List saved Proton sign-in metadata without passwords')
    creds = sub.add_parser('credentials', help='Explicitly reveal one saved local sign-in; output contains a password')
    creds.add_argument('id')
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535: parser.error('Invalid helper port.')
    token = json.loads((args.state_dir / 'accounts.json').read_text(encoding='utf-8'))['token']
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    def request(path, body=None):
        req = urllib.request.Request(f'http://127.0.0.1:{args.port}{path}', data=None if body is None else json.dumps(body).encode(), headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        with opener.open(req, timeout=15) as response: return json.load(response)
    if args.action == 'browsers': result = request('/v1/browsers')
    elif args.action == 'signins': result = request('/v1/proton/setups')
    elif args.action == 'credentials':
        if len(args.id) != 32 or any(c not in 'abcdef0123456789' for c in args.id): parser.error('Invalid sign-in ID.')
        result = request('/v1/proton/setups/' + args.id)
    elif args.action == 'decide':
        text = sys.stdin.read(16001) if args.file == '-' else Path(args.file).read_text(encoding='utf-8')
        if len(text) > 16000: parser.error('Decision input is too large.')
        result = request('/v1/decisions/evaluate', json.loads(text))
    else:
        raw = sys.stdin.read(60001) if args.json == '-' else args.json
        if len(raw) > 60000: parser.error('Command is too large.')
        profiles = request('/v1/browsers')['browsers']
        profile = args.profile
        if not profile:
            if len(profiles) != 1: parser.error('Choose --profile from browsers; exactly one active profile is required for the default.')
            profile = profiles[0]['profileId']
        job = request('/v1/browser/commands', {'profileId': profile, 'command': json.loads(raw)})
        deadline = time.monotonic() + min(max(args.wait, 0), 120)
        while True:
            result = request('/v1/browser/commands/' + job['id'])
            if result['status'] in {'complete', 'expired'} or time.monotonic() >= deadline: break
            time.sleep(.3)
    print(json.dumps(result, indent=2))
    if (args.action == 'command' and result.get('status') != 'complete') or result.get('available') is False or result.get('result', {}).get('ok') is False: return 1
    return 0

if __name__ == '__main__':
    try: sys.exit(main())
    except (OSError, ValueError, KeyError) as error:
        # Avoid printing request bodies, tokens or provider credentials on failures.
        print(f'Proxman command failed ({type(error).__name__}). Check helper availability, pairing and the API reference.', file=sys.stderr)
        sys.exit(1)
