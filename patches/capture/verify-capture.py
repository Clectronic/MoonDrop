"""Track H local-only PE, brand-cleanliness, and control-plane acceptance."""
import ctypes as ct
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import struct
import subprocess as sp
import tempfile
import time

B = Path(r'F:\moondrop-build-cache')
D = B / 'stage/capture'
T = Path(os.environ.get('MOONDROP_CAPTURE_TMP', str(B / 'tmp-capture')))
T.mkdir(parents=True, exist_ok=True)
EXE = D / 'moondrop-capture.exe'
OPENSSL = B / 'msys64/ucrt64/bin/openssl.exe'
PORT = 49990
HOST = '127.0.0.1'
ADDR = f'{HOST}:{PORT}'
ENV = dict(os.environ, PATH='', TEMP=str(T), TMP=str(T), TMPDIR=str(T))
for key in ('MSYSTEM', 'OPENSSL_CONF', 'OPENSSL_MODULES', 'MSYS2_PATH_TYPE'):
    ENV.pop(key, None)

FORBIDDEN_BRANDS = (
    'Apollo',
    'Sunshine',
    'Moonlight',
    'EasyTier',
    'RustDesk',
    'SudoMaker',
    'ClassicOldSong',
    'LizardByte',
    'Artemis',
)


def scan_forbidden_brands():
    """H-01: Case-insensitive ASCII and UTF-16LE brand scan across all staged artifacts."""
    ascii_patterns = [(term, re.compile(re.escape(term.encode('ascii')), re.IGNORECASE))
                      for term in FORBIDDEN_BRANDS]
    utf16_patterns = [(term, re.compile(re.escape(term.encode('utf-16le')), re.IGNORECASE))
                      for term in FORBIDDEN_BRANDS]
    hits = []
    scanned = 0
    for path in sorted(D.rglob('*')):
        if not path.is_file():
            continue
        assert path.suffix.lower() != '.dll', path
        scanned += 1
        data = path.read_bytes()
        rel = path.relative_to(D)
        for term, rx in ascii_patterns:
            for m in rx.finditer(data):
                ctx = data[max(0, m.start() - 24):m.end() + 24]
                hits.append((str(rel), 'ASCII', term, hex(m.start()), repr(ctx)))
        for term, rx in utf16_patterns:
            for m in rx.finditer(data):
                ctx = data[max(0, m.start() - 32):m.end() + 32].decode('utf-16le', 'replace')
                hits.append((str(rel), 'UTF-16LE', term, hex(m.start()), repr(ctx)))
    assert scanned == 36, f'Expected 36 staged files, got {scanned}'
    assert not hits, f'Forbidden brand strings found ({len(hits)}): {hits[:10]}'
    print(f'Brand scan PASS: 0 ASCII hits, 0 UTF-16LE hits across {scanned} staged files')


def icons():
    ico = (B / 'deps/branding/MoonDrop.ico').read_bytes()
    k = ct.WinDLL('kernel32', use_last_error=True)
    ptr = ct.c_void_p

    def call(name, args, result=ptr):
        fn = getattr(k, name)
        fn.argtypes, fn.restype = args, result
        return fn

    module = call('LoadLibraryExW', [ct.c_wchar_p, ptr, ct.c_uint])(str(EXE), None, 0x22)
    assert module, ct.get_last_error()

    def resource(kind, index):
        row = call('FindResourceW', [ptr, ptr, ptr])(module, index, kind)
        assert row, (kind, index, ct.get_last_error())
        size = call('SizeofResource', [ptr, ptr], ct.c_uint)(module, row)
        ref = call('LoadResource', [ptr, ptr])(module, row)
        data = call('LockResource', [ptr])(ref)
        assert data and size
        return ct.string_at(data, size)

    try:
        group = resource(14, 1)
        assert group[:6] == ico[:6] == struct.pack('<HHH', 0, 1, 4)
        for n, dim in enumerate([16, 32, 48, 256]):
            chunk = ico[6+16*n:22+16*n]
            idx = struct.unpack_from('<H', group, 18+14*n)[0]
            size, offset = struct.unpack_from('<II', chunk, 8)
            assert chunk[:2] == bytes([dim % 256]*2)
            assert resource(3, idx) == ico[offset:offset+size], dim
    finally:
        call('FreeLibrary', [ptr], ct.c_int)(module)
    print('Embedded RT_ICON x4 identical, ICO SHA256', hashlib.sha256(ico).hexdigest())


def make_requester(root):
    def request(method, path, client='service', token=None, host=ADDR, origin=None, body=None,
                trust='management', content_type='application/json'):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(root / (trust+'.pem')))
        if client:
            ctx.load_cert_chain(str(root / (client+'.pem')), str(root / (client+'.key')))
        with socket.create_connection((HOST, PORT), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=HOST) as tls:
                cert = ssl.PEM_cert_to_DER_cert((root / 'management.pem').read_text())
                assert tls.getpeercert(binary_form=True) == cert
                payload = body if isinstance(body, bytes) else json.dumps(body if body is not None else {}).encode()
                if method == 'GET':
                    payload = b''
                lines = [f'{method} {path} HTTP/1.1', 'Host: '+host, 'Connection: close',
                         'Content-Type: '+content_type, f'Content-Length: {len(payload)}']
                if origin:
                    lines.append('Origin: '+origin)
                if token:
                    lines.append('Authorization: Bearer '+token)
                tls.sendall(('\r\n'.join(lines)+'\r\n\r\n').encode()+payload)
                resp = http.client.HTTPResponse(tls)
                resp.begin()
                assert not any(k.lower().startswith('access-control-') for k in resp.headers)
                data = json.loads(resp.read())
                if resp.status != 200:
                    assert data == {'status': False}, (resp.status, data)
                return resp.status, data
    return request


def start_probe_process(folder):
    env = dict(ENV, TMP=str(folder), TEMP=str(folder), TMPDIR=str(folder))
    with socket.socket() as reservation:
        reservation.bind((HOST, PORT))
    p = sp.Popen([EXE, '--check-management'], cwd=D, env=env, stdin=sp.PIPE,
                 stdout=sp.PIPE, stderr=sp.PIPE, creationflags=sp.CREATE_NO_WINDOW)
    end = time.monotonic() + 12
    while True:
        if p.poll() is not None:
            raise RuntimeError((p.returncode, p.stdout.read(), p.stderr.read()))
        try:
            with socket.create_connection((HOST, PORT), timeout=.2):
                break
        except OSError:
            if time.monotonic() > end:
                p.kill()
                p.wait()
                raise TimeoutError('listener')
            time.sleep(.05)
    return p


@contextmanager
def restarted_worker(folder, request):
    p = start_probe_process(folder)
    try:
        status, auth = request('POST', '/api/login')
        assert status == 200
        yield auth['token']
    finally:
        try:
            out, err = p.communicate(b'stop\n', timeout=5)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()
            raise
        assert p.returncode == 0, (p.returncode, out, err)
        print('Stdin stop exit', p.returncode)


WAN_STABLE = {
    'nvenc_preset': 4, 'nvenc_twopass': 'quarter_res', 'nvenc_spatial_aq': True,
    'nvenc_latency_over_power': True, 'nvenc_vbv_increase': 5,
    'amd_usage': 'lowlatency_high_quality', 'amd_quality': 'balanced',
    'amd_preanalysis': False, 'amd_vbaq': True, 'qsv_preset': 'medium',
}


def check_wan_config(request, token, pct):
    status, cfg = request('GET', '/api/config', token=token)
    assert status == 200 and cfg['status'] is True
    assert cfg['encoder_profile'] == 'wan_stable' and cfg['encoder'] == WAN_STABLE, cfg
    assert type(cfg['fec_percentage']) is int and cfg['fec_percentage'] == pct, cfg
    assert cfg['display_mode'] == 'virtual_privacy'


def update_fec(request, token, pct):
    result = request('POST', '/api/config/fec', token=token, body={'fec_percentage': pct})
    assert result == (200, {'status': True, 'fec_percentage': pct}), result
    check_wan_config(request, token, pct)


def check_fec_failures(root, request, token):
    path = '/api/config/fec'
    conf = root / 'capture.conf'
    original = conf.read_bytes()
    valid = {'fec_percentage': 30}
    assert request('POST', path, body=valid)[0] == 401
    for headers in (dict(host='localhost:49990'), dict(origin='https://example.invalid')):
        assert request('POST', path, token=token, body=valid, **headers)[0] == 403
    assert request('POST', path, token=token, body=valid, content_type='text/plain')[0] == 400
    at_limit = b'{"fec_percentage":25}'.ljust(4096)
    assert request('POST', path, token=token, body=at_limit) == (200, {'status': True, 'fec_percentage': 25})
    invalid = [{'fec_percentage': v} for v in (9, 41, '25', True, 25.5, 25.0, None, 2**32+25, -2**32+25)]
    invalid += [{}, [], {'extra': 25}, {**valid, 'extra': 1},
                b'{"fec_percentage":10,"fec_percentage":30}', json.dumps(valid).encode().ljust(4097)]
    for body in invalid:
        result = request('POST', path, token=token, body=body)
        assert result == (400, {'status': False}), (body, result)
    os.chmod(conf, stat.S_IREAD)
    try:
        result = request('POST', path, token=token, body=valid)
        assert result == (500, {'status': False}), result
    finally:
        os.chmod(conf, stat.S_IREAD | stat.S_IWRITE)
    assert conf.read_bytes() == original and not list(root.glob('capture.conf.tmp.*'))
    check_wan_config(request, token, 25)
    print('FEC validation, request guards and I/O rollback PASS')


def probe(folder):
    root = folder / 'management-probe'
    root.mkdir()
    (root / 'capture.conf').write_text(
        'address_family = both\nport = 49989\norigin_web_ui_allowed = wan\n'
        'sunshine_name = obsolete\nlan_encryption_mode = 0\nwan_encryption_mode = 0\n'
        'file_state = wrong\nfile_apps = wrong\npkey = wrong\ncert = wrong\nlog_path = wrong\n'
        'upnp = enabled\nflags = p\nserver_cmd = []\nglobal_prep_cmd = []\n',
        encoding='utf-8')
    (root / 'apps.json').write_text((D / 'assets/apps.json').read_text(encoding='utf-8'), encoding='utf-8')
    for name in ('management', 'service', 'wrong', 'client1', 'client2'):
        flags = ['-addext', 'subjectAltName=IP:127.0.0.1'] if name == 'management' else []
        sp.run([OPENSSL, 'req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-days', '1',
                '-subj', '/CN=' + name, '-keyout', name+'.key', '-out', name+'.pem',
                '-addext', 'basicConstraints=critical,CA:FALSE', *flags],
               cwd=root, capture_output=True, check=True, timeout=20)

    # Seed state.json with two migrated clients carrying custom preferences (H-08 & H-09).
    uuid_1 = '11111111-2222-3333-4444-555555555555'
    uuid_2 = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
    state_path = root / 'state.json'
    state_path.write_text(json.dumps({
        'root': {
            'uniqueid': '01234567-89ab-cdef-0123-456789abcdef',
            'named_devices': [
                {
                    'name': 'Legacy PC',
                    'cert': (root / 'client1.pem').read_text(encoding='utf-8'),
                    'uuid': uuid_1,
                    'display_mode': '2560x1440x120',
                    'perm': 50331648,
                    'enable_legacy_ordering': True,
                    'always_use_virtual_display': True,
                },
                {
                    'name': 'Second PC',
                    'cert': (root / 'client2.pem').read_text(encoding='utf-8'),
                    'uuid': uuid_2,
                    'display_mode': '1920x1080x60',
                    'perm': 50331648,
                    'enable_legacy_ordering': False,
                    'always_use_virtual_display': False,
                },
            ]
        }
    }, indent=4), encoding='utf-8')

    request = make_requester(root)

    # Phase 1: Full TLS, control plane, H-07, H-08, H-09, H-10, H-11, and H-06 POST /api/shutdown.
    p = start_probe_process(folder)
    try:
        table = sp.check_output([Path(os.environ['SystemRoot'])/'System32/netstat.exe','-ano'],
                                timeout=10).decode('ascii','replace')
        rows = [s.split() for s in table.splitlines() if s.strip() and s.split()[-1] == str(p.pid)]
        listeners = [s for s in rows if s[0]=='TCP' and s[2] in ('0.0.0.0:0','[::]:0')]
        assert len(listeners) == 1 and listeners[0][1] == ADDR, rows
        print('PID listener', listeners[0])
        for option in (dict(client=None), dict(client='wrong'), dict(trust='wrong')):
            try:
                request('POST','/api/login', **option)
            except (ssl.SSLError, ConnectionError, http.client.RemoteDisconnected):
                continue
            raise AssertionError('unexpected TLS success')
        assert request('POST','/api/login', host='localhost:49990')[0] == 403
        assert request('POST','/api/login', origin='https://example.invalid')[0] == 403
        assert request('GET','/api/config')[0] == 401
        assert request('POST','/api/shutdown')[0] == 401
        status, auth = request('POST','/api/login')
        assert status == 200 and auth['expires_in'] == 60
        token = auth['token']

        # Initial GET /api/config check (H-10).
        status, config = request('GET','/api/config', token=token)
        assert status == 200 and config['status'] is True
        assert config['host_name'] == 'MoonDrop'
        assert config['lan_encryption_mode'] == 2 and config['wan_encryption_mode'] == 2
        assert config['display_mode'] == 'physical'
        assert config['virtual_display_driver_ready'] is False
        assert 'encoder' in config and 'encoder_profile' in config
        assert config['fec_percentage'] == 20

        # Disabled/dangerous routes remain 404.
        for path in ('/api/config','/api/password','/api/restart','/api/apps/launch','/api/otp','/api/logs'):
            assert request('POST',path,token=token,body={'server_cmd':[], 'port':47990})[0] == 404
        assert request('GET','/',token=token)[0] == 404
        assert request('OPTIONS','/api/config')[0] == 404
        assert request('GET','/api/config?path=other',token=token)[0] == 403

        # Token rotation invalidates old token.
        status, auth2 = request('POST','/api/login')
        assert status == 200
        assert request('GET','/api/config', token=token)[0] == 401
        token = auth2['token']

        # H-11: GET /api/apps exposes current_app and explicit session/running state.
        status, apps_resp = request('GET', '/api/apps', token=token)
        assert status == 200 and apps_resp['status'] is True
        assert any(a['name'] == 'Desktop' for a in apps_resp['apps']), apps_resp
        assert apps_resp['current_app'] == ''
        assert apps_resp['current_app_id'] == 0
        assert apps_resp['current_app_uuid'] == ''
        assert apps_resp['current_app_name'] == ''
        assert apps_resp['running'] is False
        assert apps_resp['paused'] is False
        assert apps_resp['session_state'] == 'idle'
        assert apps_resp['active_sessions'] == 0

        # H-07: POST /api/apps/close returns immediately without 11.2s retry storm.
        t0 = time.monotonic()
        status, close_resp = request('POST', '/api/apps/close', token=token, body={})
        elapsed = time.monotonic() - t0
        assert status == 200 and close_resp == {'status': True}, (status, close_resp)
        assert elapsed < 1.0, f'POST /api/apps/close took {elapsed:.2f}s (expected < 1.0s)'
        print(f'H-07 POST /api/apps/close completed in {elapsed*1000:.1f} ms')

        # H-08: Atomic save_state() preserves previous valid state.json on write failure & rolls back memory.
        original_state_bytes = state_path.read_bytes()
        os.chmod(state_path, stat.S_IREAD)
        try:
            status, err_resp = request('POST', '/api/clients/update', token=token,
                                       body={'uuid': uuid_1, 'name': 'Should Fail'})
            assert status == 500 and err_resp == {'status': False}, (status, err_resp)
            assert state_path.read_bytes() == original_state_bytes
            assert not list(root.glob('state.json.tmp.*'))
            status, clients_after_fail = request('GET', '/api/clients/list', token=token)
            c1 = [c for c in clients_after_fail['named_certs'] if c['uuid'] == uuid_1][0]
            assert c1['name'] == 'Legacy PC', c1
        finally:
            os.chmod(state_path, stat.S_IREAD | stat.S_IWRITE)

        # H-09: Field-level update preserves omitted preferences and rejects forbidden/unknown fields.
        assert request('POST', '/api/clients/update', token=token, body={'uuid': uuid_1})[0] == 400
        assert request('POST', '/api/clients/update', token=token,
                       body={'uuid': uuid_1, 'perm': 119480064})[0] == 400  # server_cmd bit forbidden
        assert request('POST', '/api/clients/update', token=token,
                       body={'uuid': uuid_1, 'name': 'Bad', 'allow_client_commands': True})[0] == 400
        assert request('POST', '/api/clients/update', token=token,
                       body={'uuid': uuid_1, 'name': 'Bad', 'do': []})[0] == 400
        status, upd = request('POST', '/api/clients/update', token=token,
                              body={'uuid': uuid_1, 'name': 'Renamed PC', 'perm': 117448448})
        assert status == 200 and upd['status'] is True, (status, upd)
        assert upd['client'] == {
            'uuid': uuid_1,
            'name': 'Renamed PC',
            'display_mode': '2560x1440x120',
            'perm': 117448448,
            'enable_legacy_ordering': True,
            'always_use_virtual_display': True,
        }, upd
        assert not list(root.glob('state.json.tmp.*'))

        # Unpair second client strictly by uuid (extra fields rejected with 400).
        assert request('POST', '/api/clients/unpair', token=token,
                       body={'uuid': uuid_2, 'name': 'Second PC'})[0] == 400
        status, unpair_resp = request('POST', '/api/clients/unpair', token=token, body={'uuid': uuid_2})
        assert status == 200 and unpair_resp == {'status': True}, (status, unpair_resp)
        status, unpair_missing = request('POST', '/api/clients/unpair', token=token, body={'uuid': uuid_2})
        assert status == 200 and unpair_missing == {'status': False}, (status, unpair_missing)

        # H-10: Typed display-mode & encoder-profile updates with strict validation and read-back.
        assert request('POST', '/api/config/display', token=token, body={'mode': 'invalid'})[0] == 400
        assert request('POST', '/api/config/display', token=token,
                       body={'mode': 'physical', 'port': 47990})[0] == 400
        status, dm = request('POST', '/api/config/display', token=token, body={'mode': 'virtual_isolated'})
        assert status == 200 and dm['display_mode'] == 'virtual_isolated'
        assert dm['isolated_virtual_display_option'] is True
        assert dm['dd_configuration_option'] == 'ensure_active'
        assert dm['dd_config_revert_on_disconnect'] is True
        status, dm = request('POST', '/api/config/display', token=token, body={'mode': 'virtual_privacy'})
        assert status == 200 and dm['display_mode'] == 'virtual_privacy'
        assert dm['isolated_virtual_display_option'] is False
        assert dm['dd_configuration_option'] == 'ensure_only_display'
        assert dm['dd_config_revert_on_disconnect'] is True

        assert request('POST', '/api/config/encoder', token=token, body={'profile': 'unknown'})[0] == 400
        assert request('POST', '/api/config/encoder', token=token,
                       body={'profile': 'balanced', 'server_cmd': []})[0] == 400
        status, enc = request('POST', '/api/config/encoder', token=token, body={'profile': 'ultra_sharp'})
        assert status == 200 and enc['encoder_profile'] == 'ultra_sharp'
        assert enc['encoder']['nvenc_preset'] == 5 and enc['encoder']['nvenc_twopass'] == 'full_res'
        assert enc['encoder']['nvenc_vbv_increase'] == 30 and enc['encoder']['qsv_preset'] == 'slow'
        status, enc = request('POST', '/api/config/encoder', token=token, body={'profile': 'esports_low_latency'})
        assert status == 200 and enc['encoder_profile'] == 'esports_low_latency'
        assert enc['encoder']['nvenc_preset'] == 1 and enc['encoder']['nvenc_twopass'] == 'disabled'
        status, enc = request('POST', '/api/config/encoder', token=token, body={'profile': 'balanced'})
        assert status == 200 and enc['encoder_profile'] == 'balanced'
        assert enc['encoder']['nvenc_preset'] == 4 and enc['encoder']['nvenc_twopass'] == 'quarter_res'
        assert enc['encoder']['nvenc_vbv_increase'] == 15 and enc['encoder']['qsv_preset'] == 'medium'

        # Read-back via GET /api/config.
        status, cfg_after = request('GET', '/api/config', token=token)
        assert status == 200 and cfg_after['display_mode'] == 'virtual_privacy'
        assert cfg_after['encoder_profile'] == 'balanced'
        assert cfg_after['lan_encryption_mode'] == 2 and cfg_after['wan_encryption_mode'] == 2
        assert not list(root.glob('capture.conf.tmp.*'))

        # H-06: Cooperative drain via authorized POST /api/shutdown (WITHOUT touching stdin!).
        assert request('POST', '/api/shutdown', token=token, body={'extra': 1})[0] == 400
        t_sd = time.monotonic()
        status, sd = request('POST', '/api/shutdown', token=token, body={})
        assert status == 200 and sd == {'status': True, 'draining': True}, (status, sd)
        rc = p.wait(timeout=5)
        sd_elapsed = time.monotonic() - t_sd
        assert rc == 0, f'Expected exit 0 from POST /api/shutdown, got {rc}'
        print(f'H-06 POST /api/shutdown exited 0 cleanly in {sd_elapsed*1000:.1f} ms')
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        for pipe in (p.stdin, p.stdout, p.stderr):
            if pipe:
                pipe.close()

    # Phase 2: Restart persistence verification (H-08, H-09, H-10) + cooperative stdin "stop\n" drain (H-06).
    with restarted_worker(folder, request) as token:
        status, cfg_reloaded = request('GET', '/api/config', token=token)
        assert status == 200
        assert cfg_reloaded['display_mode'] == 'virtual_privacy', cfg_reloaded
        assert cfg_reloaded['encoder_profile'] == 'balanced', cfg_reloaded
        assert cfg_reloaded['lan_encryption_mode'] == 2 and cfg_reloaded['wan_encryption_mode'] == 2
        status, clients_reloaded = request('GET', '/api/clients/list', token=token)
        assert status == 200 and len(clients_reloaded['named_certs']) == 1, clients_reloaded
        c1 = clients_reloaded['named_certs'][0]
        assert c1['uuid'] == uuid_1
        assert c1['name'] == 'Renamed PC'
        assert c1['perm'] == 117448448
        assert c1['display_mode'] == '2560x1440x120'
        assert c1['enable_legacy_ordering'] is True
        assert c1['always_use_virtual_display'] is True
        print('Restart persistence (H-08/H-09/H-10) verified across process restart')

        result = request('POST', '/api/config/encoder', token=token, body={'profile': 'wan_stable'})
        assert result == (200, {'status': True, 'encoder_profile': 'wan_stable', 'encoder': WAN_STABLE}), result
        check_wan_config(request, token, 20)
        update_fec(request, token, 25)
        check_fec_failures(root, request, token)

    for saved, next_pct in ((25, 10), (10, 40), (40, None)):
        with restarted_worker(folder, request) as token:
            check_wan_config(request, token, saved)
            if next_pct is not None:
                update_fec(request, token, next_pct)
    print('wan_stable (VBV 5) and FEC 25/10/40 live read-back and restart persistence PASS')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Verification requires Python assertions')
    scan_forbidden_brands()
    icons()
    print('PATH empty, working directory', D)
    version = sp.check_output([EXE,'--version'], cwd=D, env=ENV, timeout=8).strip()
    assert version == b'MoonDrop 3.0.0', version
    print(version.decode())
    for switch in ('--creds', '--restart', 'port=49989', 'file_state=wrong'):
        result = sp.run([EXE, switch], cwd=D, env=ENV, timeout=5, capture_output=True)
        assert result.returncode == 2, switch
    with tempfile.TemporaryDirectory(dir=T) as tmp:
        probe(Path(tmp))
    print('PASS', EXE.stat().st_size, hashlib.sha256(EXE.read_bytes()).hexdigest())
