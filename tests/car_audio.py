"""End-to-end CarPlay protocol test for Keep Car Audio (radio / Bluetooth) mode against tests/host.cpp.
Needs only cryptography (no ffmpeg). usage: car_audio.py <host program> <work folder>"""
import hashlib, os, plistlib, re, socket, struct, subprocess, sys, time
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

host, work = sys.argv[1:3]
HOME, KIND = ('::1', socket.AF_INET6)
raw = lambda k: k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
sha = lambda *p: hashlib.sha512(b''.join(p)).digest()
hkdf = lambda key, salt, info: HKDF(hashes.SHA512(), 32, salt.encode(), info.encode()).derive(key)
label = lambda s: b'\0\0\0\0' + s.encode()
N = int(re.search(r'N_HEX\[\] = "(\w+)"', open(os.path.join(os.path.dirname(__file__), '../src/crypto.c')).read()).group(1), 16)

def tlv(*items):
    o = b''
    for t, v in items:
        while True:
            o += bytes([t, min(len(v), 255)]) + v[:255]; v = v[255:]
            if not v: break
    return o

def untlv(b):
    o, i, last = {}, 0, None
    while i < len(b):
        t, n = b[i], b[i+1]; v = b[i+2:i+2+n]; i += 2+n
        o[t] = o[t]+v if last == t else v
        last = t if n == 255 else None
    return o

class Line:
    def __init__(s, port):
        s.s = socket.create_connection((HOME, port)); s.s.settimeout(8); s.k = None; s.box = s.plain = b''; s.cseq = 0
    def on(s, write, read): s.k = (ChaCha20Poly1305(write), ChaCha20Poly1305(read)); s.i = s.o = 0
    def send(s, b):
        if s.k:
            o = b''
            for i in range(0, len(b), 0x4000):
                part = b[i:i+0x4000]; h = struct.pack('<H', len(part)); o += h + s.k[0].encrypt(struct.pack('<IQ', 0, s.o), part, h); s.o += 1
            b = o
        s.s.sendall(b)
    def more(s):
        d = s.s.recv(65536)
        if not d: raise EOFError
        if not s.k: s.plain += d; return
        s.box += d
        while len(s.box) >= 2:
            n = struct.unpack('<H', s.box[:2])[0]
            if len(s.box) < 18+n: break
            s.plain += s.k[1].decrypt(struct.pack('<IQ', 0, s.i), s.box[2:18+n], s.box[:2]); s.i += 1; s.box = s.box[18+n:]
    def message(s):
        while b'\r\n\r\n' not in s.plain: s.more()
        h, s.plain = s.plain.split(b'\r\n\r\n', 1); h = h.decode().split('\r\n'); f = dict(x.split(': ', 1) for x in h[1:])
        n = int(f.get('Content-Length', 0))
        while len(s.plain) < n: s.more()
        b, s.plain = s.plain[:n], s.plain[n:]
        return h[0], f, b
    def ask(s, method, path, body=b''):
        s.cseq += 1
        if isinstance(body, dict): body = plistlib.dumps(body, fmt=plistlib.FMT_BINARY)
        s.send(f'{method} {path} RTSP/1.0\r\nCSeq: {s.cseq}\r\nContent-Length: {len(body)}\r\n\r\n'.encode()+body)
        h, f, b = s.message()
        assert h.startswith('RTSP/1.0 200 ') and f['CSeq'] == str(s.cseq), (method, path, h)
        return plistlib.loads(b) if f.get('Content-Type', '').endswith('plist') else b

me, my_id = ed25519.Ed25519PrivateKey.generate(), b'5F2B7A10-0000-4000-8000-00000000CAFE'
def pair(l):
    m2 = untlv(l.ask('POST', '/pair-setup', tlv((6, b'\1'), (0, b'\0')))); assert m2[6] == b'\2'
    a, pad = int.from_bytes(os.urandom(32), 'big'), lambda n: n.to_bytes(384, 'big')
    A, B = pow(5, a, N), int.from_bytes(m2[3], 'big')
    H = lambda *p: int.from_bytes(sha(*p), 'big')
    k, x, u = H(pad(N), pad(5)), H(m2[2], sha(b'Pair-Setup:3939')), H(pad(A), pad(B))
    S = pow((B-k*pow(5, x, N)) % N, a+u*x, N); K = sha(S.to_bytes((S.bit_length()+7)//8, 'big'))
    M = sha(bytes(p ^ q for p, q in zip(sha(pad(N)), sha(b'\5'))), sha(b'Pair-Setup'), m2[2], pad(A), pad(B), K)
    m4 = untlv(l.ask('POST', '/pair-setup', tlv((6, b'\3'), (3, pad(A)), (4, M))))
    assert m4 == {6: b'\4', 4: sha(pad(A), M, K)}
    key = ChaCha20Poly1305(hkdf(K, 'Pair-Setup-Encrypt-Salt', 'Pair-Setup-Encrypt-Info'))
    sig = me.sign(hkdf(K, 'Pair-Setup-Controller-Sign-Salt', 'Pair-Setup-Controller-Sign-Info')+my_id+raw(me.public_key()))
    m6 = untlv(l.ask('POST', '/pair-setup', tlv((6, b'\5'), (5, key.encrypt(label('PS-Msg05'), tlv((1, my_id), (3, raw(me.public_key())), (10, sig)), b'')))))
    assert m6[6] == b'\6'
    s = untlv(key.decrypt(label('PS-Msg06'), m6[5], b''))
    return s[1], s[3]

def verify(l, car):
    e = x25519.X25519PrivateKey.generate()
    m2 = untlv(l.ask('POST', '/pair-verify', tlv((6, b'\1'), (3, raw(e.public_key()))))); assert m2[6] == b'\2'
    z = e.exchange(x25519.X25519PublicKey.from_public_bytes(m2[3]))
    key = ChaCha20Poly1305(hkdf(z, 'Pair-Verify-Encrypt-Salt', 'Pair-Verify-Encrypt-Info'))
    s = untlv(key.decrypt(label('PV-Msg02'), m2[5], b'')); assert s[1] == car[0]
    m4 = untlv(l.ask('POST', '/pair-verify', tlv((6, b'\3'), (5, key.encrypt(label('PV-Msg03'), tlv((1, my_id), (10, me.sign(raw(e.public_key())+my_id+m2[3]))), b'')))))
    assert m4 == {6: b'\4'}
    l.on(hkdf(z, 'Control-Salt', 'Control-Write-Encryption-Key'), hkdf(z, 'Control-Salt', 'Control-Read-Encryption-Key'))
    return z

env = dict(os.environ, CAR_AUDIO='1')
prog = subprocess.Popen([host, work+'/data', '30'], stdout=subprocess.PIPE, text=True, env=env)
try:
    port = 0
    while not port:
        t = prog.stdout.readline(); assert t; port = int(t.split()[1]) if t.startswith('port') else 0
    l = Line(port); car = pair(l); z = verify(l, car)
    # 1. /info declares the car (entity 2) as permanent owner of main audio (resourceID 2).
    info = l.ask('GET', '/info')
    owners = {o['resourceID']: o for o in info['modes']['initialPermanentEntity']}
    assert owners[2]['permanentEntity'] == 2 and owners[2]['takeConstraint'] == 500 and owners[2]['borrowConstraint'] == 100, owners[2]
    s = l.ask('SETUP', '/1', {'features': ['viewAreas', 'altScreen'], 'keepAliveLowPower': True})
    e = Line(s['eventPort']); e.on(hkdf(z, 'Events-Salt', 'Events-Read-Encryption-Key'), hkdf(z, 'Events-Salt', 'Events-Write-Encryption-Key'))
    l.ask('RECORD', '/1')
    def next_mode():
        while True:
            msg = plistlib.loads(e.message()[2])
            if msg['type'] == 'changeModes':
                return msg
    # 2. If the phone tries to start music (stream 100, media), the receiver immediately re-asserts Take (transferType 1).
    m = l.ask('SETUP', '/1', {'streams': [{'type': 100, 'audioType': 'media', 'audioFormat': 0x800, 'streamConnectionID': 11}, {'type': 101, 'audioType': 'default', 'audioFormat': 0x20, 'streamConnectionID': 12}]})['streams']
    assert [x['type'] for x in m] == [100, 101]
    msg = next_mode()
    assert msg['type'] == 'changeModes' and msg['params']['resources'] == [{'resourceID': 2, 'transferType': 1, 'transferPriority': 500, 'takeConstraint': 500, 'borrowConstraint': 100}], msg
    # 3. Navigation altAudio (stream 101) packets are decrypted and delivered into sound[1].
    u = socket.socket(KIND, socket.SOCK_DGRAM); u.bind((HOME, 0))
    alt_key = ChaCha20Poly1305(hkdf(z, 'DataStream-Salt12', 'DataStream-Output-Encryption-Key'))
    samples = [100 + i * 7 for i in range(320)]
    h = struct.pack('>BBHI4s', 128, 96, 1, 1000, b'ssrc')
    body = struct.pack('>320h', *samples)
    c = struct.pack('<Q', 0)
    u.sendto(h + alt_key.encrypt(bytes(4) + c, body, h[4:]) + c, (HOME, m[1]['dataPort']))
    time.sleep(.2)
    # 4. Toggling car-audio -> 0 sends Untake (transferType 2); toggling back -> 1 sends Take (transferType 1).
    open(work+'/data/car-audio', 'w').write('0')
    msg = next_mode()
    assert msg['type'] == 'changeModes' and msg['params']['resources'] == [{'resourceID': 2, 'transferType': 2}], msg
    open(work+'/data/car-audio', 'w').write('1')
    msg = next_mode()
    assert msg['type'] == 'changeModes' and msg['params']['resources'] == [{'resourceID': 2, 'transferType': 1, 'transferPriority': 500, 'takeConstraint': 500, 'borrowConstraint': 100}], msg
    # 5. /info reflects toggled state cleanly (0 -> phone owns audio; 1 -> car owns audio).
    open(work+'/data/car-audio', 'w').write('0')
    msg = next_mode()
    assert msg['params']['resources'][0]['transferType'] == 2
    info0 = l.ask('GET', '/info')
    owners0 = {o['resourceID']: o for o in info0['modes']['initialPermanentEntity']}
    assert owners0[2] == {'permanentEntity': 1, 'resourceID': 2}, owners0[2]
    l.ask('TEARDOWN', '/1', {}); l.s.close(); time.sleep(.2)
finally:
    time.sleep(.1); open(work+'/data/stop', 'w').close(); out = prog.communicate(timeout=20)[0]; print(out)
assert prog.returncode == 0
alt = struct.unpack('<320h', open(work+'/data/alt-sound', 'rb').read()[:640])
assert list(alt) == samples, (alt[:8], samples[:8])
assert 'keeping the car\'s sound: 1' in out and 'may take the sound again, way 2: 1' in out
print('OK')
