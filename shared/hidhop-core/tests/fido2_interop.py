"""Host interoperability with Yubico python-fido2, not a USB/BLE hardware test.

Run with python-fido2==2.1.1 and the path to the native authenticator FFI dylib/so.
Only synthetic keys are used.
"""
import ctypes
import hashlib
import hmac
import os
import sys
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2 import Ctap2
from fido2.hid import CAPABILITY, CTAPHID


class HostAuthenticator(CtapDevice):
    def __init__(self, path):
        self.lib = ctypes.CDLL(path)
        self.fn = self.lib.hh_fido_ctap
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint8,
                           ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                           ctypes.c_bool, ctypes.c_void_p, ctypes.c_size_t]
        self.fn.restype = ctypes.c_size_t
        self.roots = ctypes.create_string_buffer(bytes(range(32)) + bytes(224))
        self.occupied = 1
        self.touch = True

    @property
    def capabilities(self):
        return CAPABILITY.CBOR

    @classmethod
    def list_devices(cls):
        return iter(())

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        assert cmd == CTAPHID.CBOR
        out = ctypes.create_string_buffer(1024)
        n = self.fn(self.roots, self.occupied, 0, data, len(data), os.urandom(32),
                    self.touch, out, len(out))
        assert 0 < n <= 1024
        return out.raw[:n]


device = HostAuthenticator(sys.argv[1])
# Internal FFI coverage: independent HMAC implementation and failure-output wiping.
# This helper is called by firmware storage only, never exposed through BLE.
generate = device.lib.hh_fido_generate_master
generate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                     ctypes.c_uint8, ctypes.c_void_p]
generate.restype = ctypes.c_bool
random = bytes(range(32))
extra = bytes(reversed(range(32)))
for contribution in (None, extra, bytes(32)):
    output = ctypes.create_string_buffer(32)
    length = 32 if contribution is not None else 0
    assert generate(random, contribution, length, 3, output)
    message = b"HIDHOP/FIDO2/master/v1" + bytes([3, int(length != 0)]) + (contribution or b"")
    assert output.raw == hmac.new(random, message, hashlib.sha256).digest()
for rng, contribution, length, slot in (
        (bytes(32), extra, 32, 0), (None, extra, 32, 0),
        (random, None, 32, 0), (random, extra, 31, 0), (random, None, 0, 8)):
    output = ctypes.create_string_buffer(b"x" * 32, 32)
    assert not generate(rng, contribution, length, slot, output)
    assert output.raw == bytes(32)
assert not generate(random, None, 0, 0, None)
print("Master generation: independent HMAC vectors and fail-closed FFI checks passed")
ctap = Ctap2(device, strict_cbor=True)
assert ctap.info.versions == ["FIDO_2_0"]
assert not ctap.info.options["rk"]
assert ctap.info.options["up"]
assert "clientPin" not in ctap.info.options
assert "uv" not in ctap.info.options
challenge = hashlib.sha256(b"HIDHOP interop registration").digest()
registration = ctap.make_credential(challenge, {"id": "example.com", "name": "Example"},
    {"id": b"test-user", "name": "test@example.com"}, [{"type": "public-key", "alg": -7}])
assert registration.fmt == "none"
assert registration.auth_data.is_user_present()
assert not registration.auth_data.is_user_verified()
assert registration.auth_data.rp_id_hash == hashlib.sha256(b"example.com").digest()
credential = registration.auth_data.credential_data
allowed = [{"type": "public-key", "id": credential.credential_id}]
challenge = hashlib.sha256(b"HIDHOP interop assertion").digest()
assertion = ctap.get_assertion("example.com", challenge, allowed)
assertion.verify(challenge, credential.public_key)  # Independent OpenSSL-backed verification.
assert assertion.credential["id"] == credential.credential_id
try:
    ctap.get_assertion("attacker.example", challenge, allowed)
    raise AssertionError("wrong RP was accepted")
except CtapError as error:
    assert error.code == CtapError.ERR.NO_CREDENTIALS
device.touch = False
silent = ctap.get_assertion("example.com", challenge, allowed, options={"up": False})
silent.verify(challenge, credential.public_key)
assert not silent.auth_data.is_user_present()
altered = bytearray(silent.auth_data)
altered[32] |= 1
try:
    credential.public_key.verify(bytes(altered) + challenge, silent.signature)
    raise AssertionError("silent probe could be upgraded to user presence")
except Exception as error:
    from cryptography.exceptions import InvalidSignature
    assert isinstance(error, InvalidSignature)
try:
    ctap.get_assertion("example.com", challenge, allowed)
    raise AssertionError("missing touch was accepted")
except CtapError as error:
    assert error.code == CtapError.ERR.USER_ACTION_TIMEOUT
print("python-fido2: strict CBOR, registration, signatures, RP binding, presence and non-upgradable silent preflight passed")
