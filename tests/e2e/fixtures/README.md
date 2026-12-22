# Authenticator import test fixtures

`ga-two-accounts.png` is a QR code containing a Google Authenticator
migration payload with two TOTP accounts (Example / alice@example.com and
GitHub / octocat). It exercises the client-side image decode path
(BarcodeDetector where available, otherwise the vendored zxing-wasm
reader). The image never leaves the browser.

Regenerate with Python (`qrcode` + `Pillow`) from the app directory:

```bash
python3 - <<'EOF'
import base64, qrcode

def varint(n):
    out = b''
    while True:
        b = n & 0x7f; n >>= 7
        if n: out += bytes([b | 0x80])
        else: return out + bytes([b])
def f_var(f, n): return bytes([f << 3]) + varint(n)
def f_bytes(f, b): return bytes([(f << 3) | 2]) + varint(len(b)) + b
def b32(s): return base64.b32decode(s + '=' * (-len(s) % 8))
def params(secret, name, issuer):
    return f_bytes(1, b32(secret)) + f_bytes(2, name.encode()) + f_bytes(3, issuer.encode()) \
        + f_var(4, 1) + f_var(5, 1) + f_var(6, 2) + f_var(7, 0)

entries = [params('JBSWY3DPEHPK3PXP', 'alice@example.com', 'Example'),
           params('GEZDGNBVGY3TQOJQ', 'octocat', 'GitHub')]
msg = b''.join(f_bytes(1, e) for e in entries) + f_var(2, 1)
payload = 'otpauth-migration://offline?data=' + base64.urlsafe_b64encode(msg).rstrip(b'=').decode()
qrcode.make(payload).save('tests/e2e/fixtures/ga-two-accounts.png')
EOF
```

The vendored `splitbrain/phpQRCode` in TourCheck renders SVG only, so it
cannot produce this PNG fixture directly.

`oversized-5000x100.png` is a plain white PNG whose width (5000 px) is over
the 4096 px decode limit. It proves the size check runs before any decoder is
loaded (AC-78). Regenerate with:

```bash
python3 -c "from PIL import Image; Image.new('RGB', (5000, 100), (255, 255, 255)).save('tests/e2e/fixtures/oversized-5000x100.png')"
```
