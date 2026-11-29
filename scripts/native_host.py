#!/usr/bin/env python3
"""Start a loopback helper for the lifetime of an approved Chrome connection."""
import argparse
import json
from pathlib import Path
import struct
import sys
from threading import Thread

sys.path.insert(0, str(Path(__file__).resolve().parent))
from start import bundled_core, proxman


def read_request(source):
    header = source.read(4)
    if not header:
        return None
    if len(header) != 4:
        raise ValueError('Incomplete native message header.')
    size, = struct.unpack('=I', header)
    if not 1 <= size <= 1024:
        raise ValueError('Invalid native message size.')
    payload = source.read(size)
    if len(payload) != size:
        raise ValueError('Incomplete native message.')
    return json.loads(payload)


def send_response(target, value):
    data = json.dumps(value).encode('utf-8')
    target.write(struct.pack('=I', len(data)))
    target.write(data)
    target.flush()


def run(state_root, source, target):
    if read_request(source) != {'type': 'start'}:
        raise ValueError('Unsupported native command.')
    core = bundled_core()
    if not core.is_file():
        raise ValueError('Run the Proxman setup launcher to install the local tunnel engine.')
    store = proxman.Store(state_root)
    with proxman.runtime_lease(store.root):
        runtime = proxman.Runtime(store, str(core))
        server = proxman.make_server(store, runtime, 0)
        worker = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.25}, daemon=True)
        try:
            runtime.start()
            worker.start()
            send_response(target, {'ok': True, 'port': server.server_port, 'token': store.token})
            command = read_request(source)
        finally:
            if worker.is_alive():
                server.shutdown()
                worker.join(timeout=3)
            server.server_close()
            runtime.close()
        if command == {'type': 'stop'}:
            send_response(target, {'stopped': True})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('state_root', type=Path)
    parser.add_argument('extension_id')
    parser.add_argument('origin')
    parser.add_argument('--parent-window')
    argv = parser.parse_args()
    output = sys.stdout.buffer
    try:
        if argv.origin != f'chrome-extension://{argv.extension_id}/':
            raise ValueError('Unexpected extension origin.')
        run(argv.state_root, sys.stdin.buffer, output)
    except BrokenPipeError:
        pass
    except (ValueError, RuntimeError) as error:
        send_response(output, {'ok': False, 'error': str(error)})
    except OSError:
        send_response(output, {'ok': False, 'error': 'The local helper could not start. Check the setup launcher and storage permissions.'})


if __name__ == '__main__':
    main()
