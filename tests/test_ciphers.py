# test_ciphers.py
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# This file is part of wolfSSL.
#
# wolfSSL is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfSSL is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA

# pylint: disable=redefined-outer-name
# ty: ignore[possibly-missing-import]

import hashlib
import importlib.util
import os
import random
from collections import namedtuple

import pytest

from wolfcrypt import ciphers
from wolfcrypt._ffi import ffi as _ffi
from wolfcrypt._ffi import lib as _lib
from wolfcrypt.ciphers import MODE_CBC, MODE_CTR, MODE_ECB, WolfCryptError
from wolfcrypt.exceptions import WolfCryptApiError
from wolfcrypt.random import Random
from wolfcrypt.utils import h2b, t2b

certs_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs")


def load_fresh_ciphers():
    """Load a fresh copy of wolfcrypt.ciphers, e.g. with _lib flags patched."""
    spec = importlib.util.find_spec("wolfcrypt.ciphers")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if _lib.DES3_ENABLED:
    from wolfcrypt.ciphers import Des3

if _lib.AES_ENABLED:
    from wolfcrypt.ciphers import Aes

if _lib.AES_SIV_ENABLED:
    from wolfcrypt.ciphers import AesSiv

if _lib.CHACHA_ENABLED:
    from wolfcrypt.ciphers import ChaCha

if _lib.RSA_ENABLED:
    from wolfcrypt.ciphers import HASH_TYPE_SHA, HASH_TYPE_SHA256, RsaPrivate, RsaPublic

if _lib.ECC_ENABLED:
    from wolfcrypt.ciphers import ECC_SECP112R1, ECC_SECP128R1, ECC_SECP160R1, ECC_SECP192R1, EccPrivate, EccPublic

if _lib.ED25519_ENABLED:
    from wolfcrypt.ciphers import Ed25519Private, Ed25519Public

if _lib.ED448_ENABLED:
    from wolfcrypt.ciphers import Ed448Private, Ed448Public


@pytest.fixture
def vectors():
    fields = ("key", "iv", "plaintext", "ciphertext", "ciphertext_ctr", "raw_key", "pkcs8_key", "pem")
    TestVector = namedtuple("TestVector", fields, defaults=(None,) * len(fields))

    # test vector dictionary
    vectorArray = {}

    if _lib.AES_ENABLED:
        vectorArray[Aes] = TestVector(
            key="0123456789abcdef",
            iv="1234567890abcdef",
            plaintext=t2b("now is the time "),
            ciphertext=h2b("959492575f4281532ccc9d4677a233cb"),
            ciphertext_ctr=h2b('287528ddf484b1055debbe751eb52b8a')
        )  # ty: ignore[missing-argument]
    if _lib.CHACHA_ENABLED:
        vectorArray[ChaCha] = TestVector(
            key="0123456789abcdef0123456789abcdef",
            iv="1234567890ab",
        )  # ty: ignore[missing-argument]
    if _lib.DES3_ENABLED:
        vectorArray[Des3] = TestVector(
            key=h2b("0123456789abcdeffedeba987654321089abcdef01234567"),
            iv=h2b("1234567890abcdef"),
            plaintext=t2b("Now is the time for all "),
            ciphertext=h2b("43a0297ed184f80e8964843212d508981894157487127db0")
        )  # ty: ignore[missing-argument]
    if _lib.RSA_ENABLED:
        vectorArray[RsaPublic] = TestVector(
            key=h2b(
                "30819F300D06092A864886F70D010101050003818D0030818902818100BC"
                "730EA849F374A2A9EF18A5DA559921F9C8ECB36D48E53535757737ECD161"
                "905F3ED9E4D5DF94CAC1A9D719DA86C9E84DC4613682FEABAD7E7725BB8D"
                "11A5BC623AA838CC39A20466B4F7F7F3AADA4D020EBB5E8D6948DC77C928"
                "0E22E96BA426BA4CE8C1FD4A6F2B1FEF8AAEF69062E5641EEB2B3C67C8DC"
                "2700F6916865A90203010001"),
            pem=os.path.join(certs_dir, "server-keyPub.pem")
        )  # ty: ignore[missing-argument]
        vectorArray[RsaPrivate] = TestVector(
            key=h2b(
                "3082025C02010002818100BC730EA849F374A2A9EF18A5DA559921F9C8EC"
                "B36D48E53535757737ECD161905F3ED9E4D5DF94CAC1A9D719DA86C9E84D"
                "C4613682FEABAD7E7725BB8D11A5BC623AA838CC39A20466B4F7F7F3AADA"
                "4D020EBB5E8D6948DC77C9280E22E96BA426BA4CE8C1FD4A6F2B1FEF8AAE"
                "F69062E5641EEB2B3C67C8DC2700F6916865A902030100010281801397EA"
                "E8387825A25C04CE0D407C31E5C470CD9B823B5809863B665FDC3190F14F"
                "D5DB15DDDED73B95933118310E5EA3D6A21A716E81481C4BCFDB8E7A8661"
                "32DCFB55C1166D279224458BF1B848B14B1DACDEDADD8E2FC291FBA5A96E"
                "F83A6AF1FD5018EF9FE7C3CA78EA56D3D3725B96DD4E064E3AC3D9BE72B6"
                "6507074C01024100FA47D47A7C923C55EF81F041302DA3CF8F1CE6872705"
                "700DDF9835D6F18B382F24B5D084B6794F7129945AF0646AACE772C6ED4D"
                "59983E673AF3742CF9611769024100C0C1820D0CEBC62FDC92F99D821A31"
                "E9E9F74BF282871CEE166AD11D188270F3C0B62FF6F3F71DF18623C84EEB"
                "8F568E8FF5BFF1F72BB5CC3DC657390C1B54410241009D7E05DEEDF4B7B2"
                "FBFC304B551DE32F0147966905CD0E2E2CBD8363B6AB7CB76DCA5B64A7CE"
                "BE86DF3B53DE61D21EEBA5F637EDACAB78D94CE755FBD71199C102401898"
                "1829E61E2739702168AC0A2FA172C121869538C65890A0579CBAE3A7B115"
                "C8DEF61BC2612376EFB09D1C44BE1343396717C89DCAFBF545648B38822C"
                "F28102403989E59C195530BAB7488C48140EF49F7E779743E1B419353123"
                "759C3B44AD691256EE0061641666D37C742B15B4A2FEBF086B1A5D3F9012"
                "B105863129DBD9E2"),
            pkcs8_key=h2b(
                "30820276020100300d06092a864886f7"
                "0d0101010500048202603082025c0201"
                "0002818100bc730ea849f374a2a9ef18"
                "a5da559921f9c8ecb36d48e535357577"
                "37ecd161905f3ed9e4d5df94cac1a9d7"
                "19da86c9e84dc4613682feabad7e7725"
                "bb8d11a5bc623aa838cc39a20466b4f7"
                "f7f3aada4d020ebb5e8d6948dc77c928"
                "0e22e96ba426ba4ce8c1fd4a6f2b1fef"
                "8aaef69062e5641eeb2b3c67c8dc2700"
                "f6916865a902030100010281801397ea"
                "e8387825a25c04ce0d407c31e5c470cd"
                "9b823b5809863b665fdc3190f14fd5db"
                "15ddded73b95933118310e5ea3d6a21a"
                "716e81481c4bcfdb8e7a866132dcfb55"
                "c1166d279224458bf1b848b14b1dacde"
                "dadd8e2fc291fba5a96ef83a6af1fd50"
                "18ef9fe7c3ca78ea56d3d3725b96dd4e"
                "064e3ac3d9be72b66507074c01024100"
                "fa47d47a7c923c55ef81f041302da3cf"
                "8f1ce6872705700ddf9835d6f18b382f"
                "24b5d084b6794f7129945af0646aace7"
                "72c6ed4d59983e673af3742cf9611769"
                "024100c0c1820d0cebc62fdc92f99d82"
                "1a31e9e9f74bf282871cee166ad11d18"
                "8270f3c0b62ff6f3f71df18623c84eeb"
                "8f568e8ff5bff1f72bb5cc3dc657390c"
                "1b54410241009d7e05deedf4b7b2fbfc"
                "304b551de32f0147966905cd0e2e2cbd"
                "8363b6ab7cb76dca5b64a7cebe86df3b"
                "53de61d21eeba5f637edacab78d94ce7"
                "55fbd71199c1024018981829e61e2739"
                "702168ac0a2fa172c121869538c65890"
                "a0579cbae3a7b115c8def61bc2612376"
                "efb09d1c44be1343396717c89dcafbf5"
                "45648b38822cf28102403989e59c1955"
                "30bab7488c48140ef49f7e779743e1b4"
                "19353123759c3b44ad691256ee006164"
                "1666d37c742b15b4a2febf086b1a5d3f"
                "9012b105863129dbd9e2"),
            pem=os.path.join(certs_dir, "server-key.pem")
        )  # ty: ignore[missing-argument]

    if _lib.ECC_ENABLED:
        vectorArray[EccPublic] = TestVector(
            key=h2b(
                "3059301306072A8648CE3D020106082A8648CE3D0301070342000455BFF4"
                "0F44509A3DCE9BB7F0C54DF5707BD4EC248E1980EC5A4CA22403622C9BDA"
                "EFA2351243847616C6569506CC01A9BDF6751A42F7BDA9B236225FC75D7F"
                "B4"
            ),
            raw_key=h2b(
                "55bff40f44509a3dce9bb7f0c54df5707bd4ec248e1980ec5a4ca22403622c9b"
                "daefa2351243847616c6569506cc01a9bdf6751a42f7bda9b236225fc75d7fb4"
            )
        )  # ty: ignore[missing-argument]
        vectorArray[EccPrivate] = TestVector(
            key=h2b(
                "30770201010420F8CF926BBD1E28F1A8ABA1234F3274188850AD7EC7EC92"
                "F88F974DAF568965C7A00A06082A8648CE3D030107A1440342000455BFF4"
                "0F44509A3DCE9BB7F0C54DF5707BD4EC248E1980EC5A4CA22403622C9BDA"
                "EFA2351243847616C6569506CC01A9BDF6751A42F7BDA9B236225FC75D7F"
                "B4"
            ),
            raw_key=h2b(
                "55bff40f44509a3dce9bb7f0c54df5707bd4ec248e1980ec5a4ca22403622c9b"
                "daefa2351243847616c6569506cc01a9bdf6751a42f7bda9b236225fc75d7fb4"
                "f8cf926bbd1e28f1a8aba1234f3274188850ad7ec7ec92f88f974daf568965c7"
            )
        )  # ty: ignore[missing-argument]

    if _lib.ED25519_ENABLED:
        vectorArray[Ed25519Private] = TestVector(
            key=h2b(
                "47CD22B276161AA18BA1E0D13DBE84FE4840E4395D784F555A92E8CF739B"
                "F86B"
            )
        )  # ty: ignore[missing-argument]
        vectorArray[Ed25519Public] = TestVector(
            key=h2b(
                "8498C65F4841145F9C51E8BFF4504B5527E0D5753964B7CB3C707A2B9747"
                "FC96"
            )
        )  # ty: ignore[missing-argument]
    if _lib.ED448_ENABLED:
        vectorArray[Ed448Private] = TestVector(
            key=h2b("c2b29804e9a893c9e275cac1f8a3033f3d4b78b79eb427ed359fdeb8"
                    "82d657c129c7930936b181971b795167ad18cabeeb52b59b94f115ad"
                    "59"
            )
        )  # ty: ignore[missing-argument]
        vectorArray[Ed448Public] = TestVector(
            key=h2b("89fb2b5a5ab67dd317794cc5f1700cace295b043f3ad73a66299e10a"
                    "d3fc0a28289ddd1c641598a354113867a42e82ad844b4d858d92e4e7"
                    "80"
            )
        )  # ty: ignore[missing-argument]
    return vectorArray


algo_params = []
if _lib.AES_ENABLED:
    algo_params.append(Aes)   # ty: ignore[possibly-unresolved-reference]
if _lib.DES3_ENABLED:
    algo_params.append(Des3)   # ty: ignore[possibly-unresolved-reference]


@pytest.fixture(params=algo_params)
def cipher_cls(request):
    return request.param


def cipher_new(cipher_cls, vectors):
    return cipher_cls.new(
        vectors[cipher_cls].key,
        MODE_CBC,
        vectors[cipher_cls].iv)


def test_block_cipher(cipher_cls, vectors):
    key = vectors[cipher_cls].key
    iv = vectors[cipher_cls].iv
    plaintext = vectors[cipher_cls].plaintext
    ciphertext = vectors[cipher_cls].ciphertext
    ciphertext_ctr = vectors[cipher_cls].ciphertext_ctr
    is_aes = _lib.AES_ENABLED and cipher_cls is Aes
    # Without AES-CBC, MODE_CBC is rejected before its arguments are checked.
    cbc = not (is_aes and not _lib.AES_CBC_ENABLED)

    if cbc:
        with pytest.raises(ValueError):
            cipher_cls.new(key[:-1], MODE_CBC, iv)  # invalid key length

    with pytest.raises(ValueError):
        cipher_cls.new(key, -1, iv)             # invalid mode

    with pytest.raises(ValueError):
        cipher_cls.new(key, MODE_ECB, iv)       # unsuported mode

    if cbc:
        with pytest.raises(ValueError):
            cipher_cls.new(key, MODE_CBC, None)     # invalid iv

        with pytest.raises(ValueError):
            cipher_cls.new(key, MODE_CBC, iv[:-1])  # invalid iv length

    # Test AES in counter mode
    if ciphertext_ctr is not None and _lib.AES_CTR_ENABLED:
        cipher_obj = cipher_cls.new(key, MODE_CTR, iv)
        res = cipher_obj.encrypt(plaintext)
        assert res == ciphertext_ctr
        cipher_obj = cipher_cls.new(key, MODE_CTR, iv)
        assert plaintext == cipher_obj.decrypt(res)

    if not cbc:
        return

    # single encryption
    cipher_obj = cipher_new(cipher_cls, vectors)

    assert cipher_obj.encrypt(plaintext) == ciphertext

    # many encryptions
    cipher_obj = cipher_new(cipher_cls, vectors)
    result = t2b("")

    segments = tuple(plaintext[i:i + cipher_obj.block_size]
                     for i in range(0, len(plaintext), cipher_obj.block_size))

    for segment in segments:
        result += cipher_obj.encrypt(segment)

    assert result == ciphertext

    if is_aes and not _lib.AES_DECRYPT_ENABLED:
        return

    # single decryption
    cipher_obj = cipher_new(cipher_cls, vectors)

    assert cipher_obj.decrypt(ciphertext) == plaintext

    # many decryptions
    cipher_obj = cipher_new(cipher_cls, vectors)
    result = t2b("")

    segments = tuple(ciphertext[i:i + cipher_obj.block_size]
                     for i in range(0, len(ciphertext), cipher_obj.block_size))

    for segment in segments:
        result += cipher_obj.decrypt(segment)

    assert result == plaintext

    # invalid data sizes
    with pytest.raises(ValueError):
        cipher_obj.encrypt(plaintext[:-1])

    with pytest.raises(ValueError):
        cipher_obj.decrypt(ciphertext[:-1])


if _lib.CHACHA_ENABLED:
    @pytest.fixture
    def chacha_obj(vectors):
        r = ChaCha(vectors[ChaCha].key, 32)
        r.set_iv(vectors[ChaCha].iv)
        return r

    def test_chacha_enc_dec(chacha_obj, vectors):
        plaintext = t2b("Everyone gets Friday off.")
        cyt = chacha_obj.encrypt(plaintext)
        chacha_obj.set_iv(vectors[ChaCha].iv)
        dec = chacha_obj.decrypt(cyt)
        assert plaintext == dec

if _lib.RSA_ENABLED:
    # RSA encrypt and sign create a Random on first use. Verify needs none.
    needs_rng = pytest.mark.skipif(not _lib.RNG_ENABLED, reason="RNG not enabled")
    needs_encrypt_decrypt = pytest.mark.skipif(not (_lib.RSA_ENCRYPT_ENABLED and _lib.RSA_PRIVATE_ENABLED),
                                               reason="RSA encryption or decryption not enabled")
    needs_oaep = pytest.mark.skipif(not _lib.RSA_OAEP_ENABLED, reason="RSA OAEP not enabled")
    needs_sign_verify = pytest.mark.skipif(not (_lib.RSA_SIGN_ENABLED and _lib.RSA_VERIFY_ENABLED),
                                           reason="RSA signing or verification not enabled")

    @pytest.fixture
    def rng():
        return Random()

    @pytest.fixture
    def rsa_private(vectors):
        return RsaPrivate(vectors[RsaPrivate].key)

    @pytest.fixture
    def rsa_private_rng(vectors, rng):
        return RsaPrivate(vectors[RsaPrivate].key, rng=rng)

    @pytest.fixture
    def rsa_private_oaep(vectors):
        return RsaPrivate(vectors[RsaPrivate].key, hash_type=HASH_TYPE_SHA)

    @pytest.fixture
    def rsa_private_pss(vectors):
        return RsaPrivate(vectors[RsaPrivate].key, hash_type=HASH_TYPE_SHA256)

    @pytest.fixture
    def rsa_private_pkcs8(vectors):
        return RsaPrivate(vectors[RsaPrivate].pkcs8_key)

    @pytest.fixture
    def rsa_public(vectors):
        return RsaPublic(vectors[RsaPublic].key)

    @pytest.fixture
    def rsa_public_rng(vectors, rng):
        return RsaPublic(vectors[RsaPublic].key, rng=rng)

    @pytest.fixture
    def rsa_public_oaep(vectors):
        return RsaPublic(vectors[RsaPublic].key, hash_type=HASH_TYPE_SHA)

    @pytest.fixture
    def rsa_public_pss(vectors):
        return RsaPublic(vectors[RsaPublic].key, hash_type=HASH_TYPE_SHA256)

    @pytest.fixture
    def rsa_private_pem(vectors):
        with open(vectors[RsaPrivate].pem, "rb") as f:
            pem = f.read()
        return RsaPrivate.from_pem(pem)

    @pytest.fixture
    def rsa_public_pem(vectors):
        with open(vectors[RsaPublic].pem, "rb") as f:
            pem = f.read()
        return RsaPublic.from_pem(pem)

    @pytest.fixture
    def rsa_private_pem_rng(vectors, rng):
        with open(vectors[RsaPrivate].pem, "rb") as f:
            pem = f.read()
        return RsaPrivate.from_pem(pem, rng=rng)

    @pytest.fixture
    def rsa_public_pem_rng(vectors, rng):
        with open(vectors[RsaPublic].pem, "rb") as f:
            pem = f.read()
        return RsaPublic.from_pem(pem, rng=rng)

    @needs_rng
    def test_new_rsa_raises(vectors):
        with pytest.raises(WolfCryptError):
            RsaPrivate(vectors[RsaPrivate].key[:-1])  # invalid key length

        with pytest.raises(WolfCryptError):
            RsaPublic(vectors[RsaPublic].key[:-1])    # invalid key length

        if _lib.KEYGEN_ENABLED and _lib.RSA_PRIVATE_ENABLED:
            with pytest.raises(WolfCryptError):           # invalid key size
                RsaPrivate.make_key(16384)

    @needs_rng
    @needs_encrypt_decrypt
    def test_rsa_encrypt_decrypt(rsa_private, rsa_public):
        plaintext = t2b("Everyone gets Friday off.")

        # normal usage, encrypt with public, decrypt with private
        ciphertext = rsa_public.encrypt(plaintext)

        assert 1024 / 8 == len(ciphertext) == rsa_public.output_size
        assert plaintext == rsa_private.decrypt(ciphertext)

        # private object holds both private and public info, so it can also encrypt
        # using the known public key.
        ciphertext = rsa_private.encrypt(plaintext)

        assert 1024 / 8 == len(ciphertext) == rsa_private.output_size
        assert plaintext == rsa_private.decrypt(ciphertext)

    @needs_rng
    @needs_encrypt_decrypt
    def test_rsa_encrypt_decrypt_rng(rsa_private_rng, rsa_public_rng):
        plaintext = t2b("Everyone gets Friday off.")

        # normal usage, encrypt with public, decrypt with private
        ciphertext = rsa_public_rng.encrypt(plaintext)

        assert 1024 / 8 == len(ciphertext) == rsa_public_rng.output_size
        assert plaintext == rsa_private_rng.decrypt(ciphertext)

        # private object holds both private and public info, so it can also encrypt
        # using the known public key.
        ciphertext = rsa_private_rng.encrypt(plaintext)

        assert 1024 / 8 == len(ciphertext) == rsa_private_rng.output_size
        assert plaintext == rsa_private_rng.decrypt(ciphertext)

    @needs_rng
    @needs_encrypt_decrypt
    @needs_oaep
    @pytest.mark.skipif(not _lib.SHA_ENABLED, reason="SHA-1 not enabled")
    def test_rsa_encrypt_decrypt_pad_oaep(rsa_private_oaep, rsa_public_oaep):
        plaintext = t2b("Everyone gets Friday off.")

        # normal usage, encrypt with public, decrypt with private
        ciphertext = rsa_public_oaep.encrypt_oaep(plaintext)

        assert 1024 / 8 == len(ciphertext) == rsa_public_oaep.output_size
        assert plaintext == rsa_private_oaep.decrypt_oaep(ciphertext)

        # private object holds both private and public info, so it can also encrypt
        # using the known public key.
        ciphertext = rsa_private_oaep.encrypt_oaep(plaintext)

        assert 1024 / 8 == len(ciphertext) == rsa_private_oaep.output_size
        assert plaintext == rsa_private_oaep.decrypt_oaep(ciphertext)

    @pytest.mark.skipif(not _lib.PKCS8_ENABLED, reason="PKCS#8 not enabled")
    @needs_rng
    @needs_encrypt_decrypt
    def test_rsa_pkcs8_encrypt_decrypt(rsa_private_pkcs8, rsa_public):
        plaintext = t2b("Everyone gets Friday off.")

        # normal usage, encrypt with public, decrypt with private
        ciphertext = rsa_public.encrypt(plaintext)

        assert 1024 / 8 == len(ciphertext) == rsa_public.output_size
        assert plaintext == rsa_private_pkcs8.decrypt(ciphertext)

        # private object holds both private and public info, so it can also encrypt
        # using the known public key.
        ciphertext = rsa_private_pkcs8.encrypt(plaintext)

        assert 1024 / 8 == len(ciphertext) == rsa_private_pkcs8.output_size
        assert plaintext == rsa_private_pkcs8.decrypt(ciphertext)

    @needs_rng
    @needs_sign_verify
    def test_rsa_sign_verify(rsa_private, rsa_public):
        plaintext = t2b("Everyone gets Friday off.")

        # normal usage, sign with private, verify with public
        signature = rsa_private.sign(plaintext)

        assert 1024 / 8 == len(signature) == rsa_private.output_size
        assert plaintext == rsa_public.verify(signature)

        # private object holds both private and public info, so it can also verify
        # using the known public key.
        signature = rsa_private.sign(plaintext)

        assert 1024 / 8 == len(signature) == rsa_private.output_size
        assert plaintext == rsa_private.verify(signature)

    @pytest.mark.skipif(not _lib.RSA_VERIFY_ENABLED, reason="RSA verification not enabled")
    def test_rsa_verify_without_rng(vectors, monkeypatch, lib_patch):
        plaintext = t2b("Everyone gets Friday off.")
        # PKCS#1 v1.5 signature of plaintext with vectors[RsaPrivate].key.
        signature = h2b(
            "7ec4e63515b1377f58af2cc26c77bd8f099dbfacde7a90b49f1a4d88235aeacb"
            "a6db99f535d0fe7c4d75b6b7392874812b68f2cd8876a8ba4d86cf6be8f30bb8"
            "8e77da3ef8d55b48ea4168c6da516c6f5dddf877e7234d2d1266ae2cdda66420"
            "46503c3b52a296684aee5f1f68aac8df414aa5dd05c4890cd7a043b775225503")

        def no_rng():
            raise NotImplementedError("RNG is not supported by this wolfSSL build")

        # Verify must not need an RNG. Blinding always needs one.
        monkeypatch.setattr(ciphers, "Random", no_rng)
        lib_patch.setattr("RSA_BLINDING_ENABLED", 0)
        rsa_public = RsaPublic(vectors[RsaPublic].key)
        assert plaintext == rsa_public.verify(signature)
        with pytest.raises(NotImplementedError):
            _ = rsa_public._random

    if _lib.RSA_PSS_ENABLED:
        @needs_rng
        @pytest.mark.skipif(not _lib.RSA_SIGN_ENABLED, reason="RSA signing not enabled")
        def test_rsa_pss_sign_verify(rsa_private_pss, rsa_public_pss):
            plaintext = t2b("Everyone gets Friday off.")

            # normal usage, sign with private, verify with public
            signature = rsa_private_pss.sign_pss(plaintext)

            assert 1024 / 8 == len(signature) == rsa_private_pss.output_size
            assert rsa_public_pss.verify_pss(plaintext, signature) is True

            # private object holds both private and public info, so it can also verify
            # using the known public key.
            signature = rsa_private_pss.sign_pss(plaintext)

            assert 1024 / 8 == len(signature) == rsa_private_pss.output_size
            assert rsa_private_pss.verify_pss(plaintext, signature) is True

    @pytest.mark.skipif(not _lib.PEM_TO_DER_ENABLED, reason="PEM to DER not enabled")
    @needs_rng
    @needs_sign_verify
    def test_rsa_sign_verify_pem(rsa_private_pem, rsa_public_pem):
        plaintext = t2b("Everyone gets Friday off.")

        # normal usage, sign with private, verify with public
        signature = rsa_private_pem.sign(plaintext)

        assert 256 == len(signature) == rsa_private_pem.output_size
        assert plaintext == rsa_public_pem.verify(signature)

        # private object holds both private and public info, so it can also verify
        # using the known public key.
        signature = rsa_private_pem.sign(plaintext)

        assert 256 == len(signature) == rsa_private_pem.output_size
        assert plaintext == rsa_private_pem.verify(signature)

    @pytest.mark.skipif(not _lib.PEM_TO_DER_ENABLED, reason="PEM to DER not enabled")
    @needs_rng
    @needs_sign_verify
    def test_rsa_sign_verify_pem_rng(rsa_private_pem_rng, rsa_public_pem_rng):
        plaintext = t2b("Everyone gets Friday off.")

        # normal usage, sign with private, verify with public
        signature = rsa_private_pem_rng.sign(plaintext)

        assert 256 == len(signature) == rsa_private_pem_rng.output_size
        assert plaintext == rsa_public_pem_rng.verify(signature)

        # private object holds both private and public info, so it can also verify
        # using the known public key.
        signature = rsa_private_pem_rng.sign(plaintext)

        assert 256 == len(signature) == rsa_private_pem_rng.output_size
        assert plaintext == rsa_private_pem_rng.verify(signature)

    @pytest.mark.skipif(not _lib.PKCS8_ENABLED, reason="PKCS#8 not enabled")
    @needs_rng
    @needs_sign_verify
    def test_rsa_pkcs8_sign_verify(rsa_private_pkcs8, rsa_public):
        plaintext = t2b("Everyone gets Friday off.")

        # normal usage, sign with private, verify with public
        signature = rsa_private_pkcs8.sign(plaintext)

        assert 1024 / 8 == len(signature) == rsa_private_pkcs8.output_size
        assert plaintext == rsa_public.verify(signature)

        # private object holds both private and public info, so it can also verify
        # using the known public key.
        signature = rsa_private_pkcs8.sign(plaintext)

        assert 1024 / 8 == len(signature) == rsa_private_pkcs8.output_size
        assert plaintext == rsa_private_pkcs8.verify(signature)


if _lib.ECC_ENABLED:
    needs_ecc_import = pytest.mark.skipif(not _lib.ECC_KEY_IMPORT_ENABLED, reason="ECC key import not enabled")
    needs_ecc_export = pytest.mark.skipif(not _lib.ECC_KEY_EXPORT_ENABLED, reason="ECC key export not enabled")
    needs_ecc_sign_verify = pytest.mark.skipif(not (_lib.ECC_SIGN_ENABLED and _lib.ECC_VERIFY_ENABLED),
                                               reason="ECC signing or verification not enabled")
    needs_ecc_verify = pytest.mark.skipif(not _lib.ECC_VERIFY_ENABLED, reason="ECC verification not enabled")
    needs_ecc_dhe = pytest.mark.skipif(not _lib.ECC_DHE_ENABLED, reason="ECDH not enabled")
    needs_asn = pytest.mark.skipif(not _lib.ASN_ENABLED, reason="ASN not enabled")

    @pytest.fixture
    def ecc_private(vectors):
        if _lib.ASN_ENABLED:
            return EccPrivate(vectors[EccPrivate].key)
        key = vectors[EccPrivate].raw_key
        ecc = EccPrivate()
        ecc.decode_key_raw(key[0:32], key[32:64], key[64:96])
        return ecc

    @pytest.fixture
    def ecc_public(vectors):
        if _lib.ASN_ENABLED:
            return EccPublic(vectors[EccPublic].key)
        key = vectors[EccPublic].raw_key
        ecc = EccPublic()
        ecc.decode_key_raw(key[0:32], key[32:64])
        return ecc

    @needs_ecc_import
    @needs_asn
    def test_new_ecc_raises(vectors):
        with pytest.raises(WolfCryptError):
            EccPrivate(vectors[EccPrivate].key[:-1])  # invalid key length

        with pytest.raises(WolfCryptError):
            EccPublic(vectors[EccPublic].key[:-1])    # invalid key length

        with pytest.raises(WolfCryptError):
            EccPrivate(vectors[EccPublic].key)        # invalid key type

        if _lib.RNG_ENABLED:
            with pytest.raises(WolfCryptError):       # invalid key size
                EccPrivate.make_key(1024)

    @needs_ecc_import
    @needs_ecc_export
    @needs_asn
    def test_key_encoding(vectors):
        priv = EccPrivate()
        pub = EccPublic()
        raw_priv = EccPrivate()
        raw_pub = EccPublic()

        # Test default encode/decode key
        priv.decode_key(vectors[EccPrivate].key)
        pub.decode_key(vectors[EccPublic].key)
        assert priv.encode_key() == vectors[EccPrivate].key
        assert pub.encode_key() == vectors[EccPublic].key

        # Test EccPrivate.encode_key_raw/decode_key_raw
        key = vectors[EccPrivate].raw_key
        raw_priv.decode_key_raw(key[0:32], key[32:64], key[64:96])
        qx, qy, d = raw_priv.encode_key_raw()  # ty: ignore[invalid-assignment]
        assert qx[0:32] == vectors[EccPrivate].raw_key[0:32]
        assert qy[0:32] == vectors[EccPrivate].raw_key[32:64]
        assert d[0:32] == vectors[EccPrivate].raw_key[64:96]
        # Verify ECC key is the same as the raw key
        qx, qy, d = priv.encode_key_raw()  # ty: ignore[invalid-assignment]
        assert qx[0:32] == vectors[EccPrivate].raw_key[0:32]
        assert qy[0:32] == vectors[EccPrivate].raw_key[32:64]
        assert d[0:32] == vectors[EccPrivate].raw_key[64:96]

        # Test EccPublic.encode_key_raw/decode_key_raw
        key = vectors[EccPublic].raw_key
        raw_pub.decode_key_raw(key[0:32], key[32:64])
        qx, qy = raw_pub.encode_key_raw()
        assert qx[0:32] == vectors[EccPublic].raw_key[0:32]
        assert qy[0:32] == vectors[EccPublic].raw_key[32:64]
        # Verify ECC public key is the same as the raw key
        qx, qy = pub.encode_key_raw()
        assert qx[0:32] == vectors[EccPublic].raw_key[0:32]
        assert qy[0:32] == vectors[EccPublic].raw_key[32:64]

    @needs_ecc_import
    @needs_ecc_export
    @needs_asn
    def test_ecc_encode_key_buffer_not_from_field_size(vectors, monkeypatch):
        """
        The private key DER is larger than four times the field
        size on small curves, so the output buffer must not be sized from it.
        """
        monkeypatch.setattr(EccPrivate, "size", property(lambda self: 14))
        priv = EccPrivate(vectors[EccPrivate].key)
        assert priv.encode_key() == vectors[EccPrivate].key

    @pytest.mark.parametrize("curve_id", [ECC_SECP112R1, ECC_SECP128R1, ECC_SECP160R1, ECC_SECP192R1])  # ty: ignore[possibly-unresolved-reference]
    @needs_ecc_import
    @needs_ecc_export
    @needs_asn
    def test_ecc_encode_key_small_curves(curve_id):
        """
        Private key DER encoding round-trips on small curves.
        """
        size = _lib.wc_ecc_get_curve_size_from_id(curve_id)
        if size <= 0:
            pytest.skip("curve not enabled")
        if _lib.FIPS_ENABLED and _lib.FIPS_VERSION >= 6 and size < 28:
            pytest.skip("FIPS 140-3 does not generate keys under 224 bits")
        key = EccPrivate.make_key(size)
        assert key.size == size
        der = key.encode_key()
        assert EccPrivate(der).encode_key() == der

    @needs_ecc_import
    @needs_ecc_export
    @needs_asn
    def test_ecc_encode_key_p192_vector():
        """
        An imported P-192 private key re-encodes to the same DER.
        FIPS 140-3 builds can import P-192 keys but not generate them.
        """
        if _lib.wc_ecc_get_curve_size_from_id(ECC_SECP192R1) <= 0:
            pytest.skip("curve not enabled")
        der = h2b(
            "305f02010104189611a7935930fa834b7de535a371d3461d1ff4a309d15cb8a0"
            "0a06082a8648ce3d030101a13403320004a9afcfd908947032399677a3ae1d9d"
            "5ec75906e27f7d3ddeec030107d246b3550a48208cbcb9b1f15978f938b652ff"
            "0b"
        )
        assert EccPrivate(der).encode_key() == der

    @needs_ecc_import
    def test_ecc_decode_key_raw_rejects_wrong_length(vectors):
        """
        wc_ecc_import_unsigned reads exactly curve_size bytes from each
        of qx/qy/d with no length information from the caller. The
        Python wrappers must validate the lengths up-front so a short
        buffer cannot cause an out-of-bounds read in the C library.
        """
        raw_priv = EccPrivate()
        raw_pub = EccPublic()
        key = vectors[EccPrivate].raw_key
        qx_good, qy_good, d_good = key[0:32], key[32:64], key[64:96]

        # Short qx
        with pytest.raises(ValueError, match="must each be 32 bytes"):
            raw_pub.decode_key_raw(qx_good[:-1], qy_good)
        with pytest.raises(ValueError, match="must each be 32 bytes"):
            raw_priv.decode_key_raw(qx_good[:-1], qy_good, d_good)
        # Long qy
        with pytest.raises(ValueError, match="must each be 32 bytes"):
            raw_pub.decode_key_raw(qx_good, qy_good + b"\x00")
        with pytest.raises(ValueError, match="must each be 32 bytes"):
            raw_priv.decode_key_raw(qx_good, qy_good + b"\x00", d_good)
        # Short d
        with pytest.raises(ValueError, match="must each be 32 bytes"):
            raw_priv.decode_key_raw(qx_good, qy_good, d_good[:-1])
        # Unknown curve id
        with pytest.raises(ValueError, match="Unknown ECC curve_id"):
            raw_pub.decode_key_raw(qx_good, qy_good, curve_id=-99999)
        # Happy path still works after validation
        raw_pub.decode_key_raw(qx_good, qy_good)
        raw_priv.decode_key_raw(qx_good, qy_good, d_good)

    P256_PRIME = h2b(
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")

    @pytest.mark.parametrize("bad", ["off_curve", "x_not_below_p"])
    @needs_ecc_import
    def test_ecc_decode_key_raw_rejects_invalid_point(vectors, bad):
        """
        wc_ecc_import_unsigned does not validate the point, so
        decode_key_raw must reject points that are not on the curve.
        """
        key = vectors[EccPublic].raw_key
        qx, qy = key[0:32], key[32:64]
        if bad == "off_curve":
            qy = qy[:-1] + bytes([qy[-1] ^ 1])
        else:
            qx = P256_PRIME

        with pytest.raises(WolfCryptApiError):
            EccPublic().decode_key_raw(qx, qy)

    @needs_ecc_import
    def test_ecc_import_rejects_off_curve_point(vectors):
        """
        import_x963 and decode_key reject a point that is not on
        the curve.
        """
        key = vectors[EccPublic].raw_key
        bad_qy = key[32:63] + bytes([key[63] ^ 1])
        with pytest.raises(WolfCryptApiError):
            EccPublic().import_x963(b"\x04" + key[0:32] + bad_qy)

        if _lib.ASN_ENABLED:
            der = vectors[EccPublic].key
            with pytest.raises(WolfCryptApiError):
                EccPublic(der[:-1] + bytes([der[-1] ^ 1]))

    @needs_ecc_import
    def test_ecc_private_import_rejects_off_curve_point(vectors):
        """
        decode_key_raw and decode_key of EccPrivate reject a public point
        that is not on the curve, as EccPublic does.
        """
        key = vectors[EccPrivate].raw_key
        qx, qy, d = key[0:32], key[32:64], key[64:96]
        with pytest.raises(WolfCryptApiError):
            EccPrivate().decode_key_raw(qx, qy[:-1] + bytes([qy[-1] ^ 1]), d)

        if _lib.ASN_ENABLED:
            der = vectors[EccPrivate].key
            with pytest.raises(WolfCryptApiError):
                EccPrivate(der[:-1] + bytes([der[-1] ^ 1]))

    @needs_ecc_import
    def test_ecc_rejected_import_clears_key(vectors, ecc_private):
        """A key that fails validation is not left loaded."""
        key = vectors[EccPublic].raw_key
        qx, qy = key[0:32], key[32:64]
        pub = EccPublic()
        with pytest.raises(WolfCryptApiError):
            pub.decode_key_raw(qx, qy[:-1] + bytes([qy[-1] ^ 1]))
        assert pub.size == 0

        if _lib.ECC_DHE_ENABLED and _lib.RNG_ENABLED:
            with pytest.raises(WolfCryptError):
                ecc_private.shared_secret(pub)

        key = vectors[EccPrivate].raw_key
        priv = EccPrivate()
        with pytest.raises(WolfCryptApiError):
            priv.decode_key_raw(key[0:32], key[32:64], bytes(32))  # ty: ignore[invalid-argument-type]
        assert priv.size == 0

    @needs_ecc_import
    @needs_ecc_export
    @pytest.mark.skipif(not _lib.RNG_ENABLED, reason="RNG not enabled")
    def test_ecc_private_import_rejects_mismatched_pair(vectors):
        """The public key must be d * G."""
        key = vectors[EccPrivate].raw_key
        qx, qy, d = key[0:32], key[32:64], key[64:96]
        priv = EccPrivate()
        priv.decode_key_raw(qx, qy, d)
        if _lib.wc_ecc_make_pub(priv.native_object, _ffi.NULL) == _lib.NOT_COMPILED_IN:
            pytest.skip("wc_ecc_make_pub not compiled in")
        oqx, oqy, od = EccPrivate.make_key(32).encode_key_raw()  # ty: ignore[invalid-assignment]
        with pytest.raises(WolfCryptApiError):
            priv.decode_key_raw(qx, qy, od)  # ty: ignore[invalid-argument-type]
        with pytest.raises(WolfCryptApiError):
            priv.decode_key_raw(oqx, oqy, d)
        priv.decode_key_raw(oqx, oqy, od)  # ty: ignore[invalid-argument-type]
        priv.decode_key_raw(qx, qy, d)

    @needs_ecc_import
    @needs_asn
    def test_ecc_private_key_without_public_key(vectors):
        """The public key is optional in an ECPrivateKey."""
        der = vectors[EccPrivate].key
        # Drop the trailing [1] publicKey field and fix the SEQUENCE length.
        assert der[:2] == b"\x30\x77" and der[51] == 0xa1
        assert EccPrivate(b"\x30\x31" + der[2:51]).size == 32

    @needs_ecc_import
    @needs_ecc_export
    def test_x963(ecc_private, ecc_public):
        assert ecc_private.export_x963() == ecc_public.export_x963()

    @needs_ecc_import
    @needs_ecc_export
    @needs_ecc_sign_verify
    def test_ecc_sign_verify(ecc_private, ecc_public):
        digest = hashlib.sha256(b"Everyone gets Friday off.").digest()

        # normal usage, sign with private, verify with public
        signature = ecc_private.sign(digest)

        assert len(signature) <= ecc_private.max_signature_size
        assert ecc_public.verify(signature, digest)

        # invalid signature
        with pytest.raises(WolfCryptError):
            ecc_public.verify(signature[:-1], digest)

        # private object holds both private and public info, so it can also verify
        # using the known public key.
        assert ecc_private.verify(signature, digest)

        ecc_x963 = EccPublic()
        ecc_x963.import_x963(ecc_public.export_x963())
        assert ecc_x963.verify(signature, digest)

        ecc_x963 = EccPublic()
        ecc_x963.import_x963(ecc_private.export_x963())
        assert ecc_x963.verify(signature, digest)

        ecc_x963 = EccPublic()
        with pytest.raises(WolfCryptError):
            ecc_x963.import_x963(ecc_public.export_x963()[:-1])

    if _lib.MPAPI_ENABLED:
        @needs_ecc_import
        @needs_ecc_sign_verify
        def test_ecc_sign_verify_raw(ecc_private, ecc_public):
            digest = hashlib.sha256(b"Everyone gets Friday off.").digest()

            # normal usage, sign with private, verify with public
            r, s = ecc_private.sign_raw(digest)

            assert len(r) + len(s) <= 2 * ecc_private.size
            assert ecc_public.verify_raw(r, s, digest)

            # invalid signature
            ret = ecc_public.verify_raw(r, s[:-1], digest)
            assert not ret

            # private object holds both private and public info, so it can also verify
            # using the known public key.
            assert ecc_private.verify_raw(r, s, digest)

    # Made with `openssl dgst -sha256 -sign` and the vectors[EccPrivate] key.
    ECC_OPENSSL_MESSAGE = b"Everyone gets Friday off. This message is longer than one digest."
    ECC_OPENSSL_SHA256_SIGNATURE = h2b(
        "3045022100b2314357b468577038b0eb8fc7e051e40eb729e6e3319d5bfd3b4cbc78be73cb"
        "022076c30495ee4e21edf2ac2086d4fb426e413ee26f009f09c3daa312ba7065c35f")

    @needs_ecc_import
    @needs_ecc_verify
    # Without ASN wolfSSL uses raw R || S signatures, not DER.
    @needs_asn
    def test_ecc_verify_openssl_signature(ecc_public):
        """
        verify() takes the digest of the message, as signed by
        `openssl dgst -sha256 -sign`.
        """
        digest = hashlib.sha256(ECC_OPENSSL_MESSAGE).digest()
        other = hashlib.sha256(ECC_OPENSSL_MESSAGE[:-1]).digest()
        assert ecc_public.verify(ECC_OPENSSL_SHA256_SIGNATURE, digest)
        assert not ecc_public.verify(ECC_OPENSSL_SHA256_SIGNATURE, other)

    BAD_DIGEST_LENGTHS = [0, _lib.WC_MIN_DIGEST_SIZE - 1, _lib.WC_MAX_DIGEST_SIZE + 1, 100]

    @pytest.mark.parametrize("length", BAD_DIGEST_LENGTHS)
    @needs_ecc_import
    @needs_ecc_sign_verify
    def test_ecc_sign_rejects_non_digest_length(ecc_private, ecc_public, length):
        """
        sign() takes a digest, so an input of a size wolfSSL does not accept
        as a digest raises ValueError, and verify() returns False.
        """
        signature = ecc_private.sign(hashlib.sha256(b"message").digest())
        with pytest.raises(ValueError, match="digest"):
            ecc_private.sign(b"\x01" * length)
        assert ecc_public.verify(signature, b"\x01" * length) is False

    @pytest.mark.parametrize("hash_name", ["sha1", "sha224", "sha256", "sha384", "sha512"])
    @needs_ecc_import
    @needs_ecc_sign_verify
    def test_ecc_sign_digest_sizes(ecc_private, ecc_public, hash_name):
        """
        SHA-1 and SHA-2 digest sizes are accepted.
        """
        digest = hashlib.new(hash_name, b"message").digest()
        if not _lib.WC_MIN_DIGEST_SIZE <= len(digest) <= _lib.WC_MAX_DIGEST_SIZE:
            pytest.skip("digest size not accepted by this wolfSSL build")
        assert ecc_public.verify(ecc_private.sign(digest), digest)

    @pytest.mark.parametrize("length", sorted({_lib.WC_MIN_DIGEST_SIZE, 30, _lib.WC_MAX_DIGEST_SIZE}))
    @needs_ecc_import
    @needs_ecc_sign_verify
    def test_ecc_sign_accepts_digest_size_range(ecc_private, ecc_public, length):
        """Any size wolfSSL accepts as a digest can be signed."""
        if not _lib.WC_MIN_DIGEST_SIZE <= length <= _lib.WC_MAX_DIGEST_SIZE:
            pytest.skip("digest size not accepted by this wolfSSL build")
        digest = bytes(range(1, length + 1))
        assert ecc_public.verify(ecc_private.sign(digest), digest)

    if _lib.MPAPI_ENABLED:
        # r and s of ECC_OPENSSL_SHA256_SIGNATURE.
        ECC_OPENSSL_SHA256_R = h2b("b2314357b468577038b0eb8fc7e051e40eb729e6e3319d5bfd3b4cbc78be73cb")
        ECC_OPENSSL_SHA256_S = h2b("76c30495ee4e21edf2ac2086d4fb426e413ee26f009f09c3daa312ba7065c35f")

        @needs_ecc_import
        @needs_ecc_verify
        def test_ecc_verify_raw_openssl_signature(ecc_public):
            """
            verify_raw() takes the digest of the message, as signed by
            `openssl dgst -sha256 -sign`.
            """
            r, s = ECC_OPENSSL_SHA256_R, ECC_OPENSSL_SHA256_S
            digest = hashlib.sha256(ECC_OPENSSL_MESSAGE).digest()
            other = hashlib.sha256(ECC_OPENSSL_MESSAGE[:-1]).digest()
            assert ecc_public.verify_raw(r, s, digest)
            assert not ecc_public.verify_raw(r, s, other)

        @pytest.mark.parametrize("length", BAD_DIGEST_LENGTHS)
        @needs_ecc_import
        @needs_ecc_sign_verify
        def test_ecc_sign_raw_rejects_non_digest_length(ecc_private, ecc_public, length):
            """
            sign_raw() takes a digest, so an input of a size wolfSSL does not
            accept as a digest raises ValueError, and verify_raw() returns
            False.
            """
            r, s = ecc_private.sign_raw(hashlib.sha256(b"message").digest())
            with pytest.raises(ValueError, match="digest"):
                ecc_private.sign_raw(b"\x01" * length)
            assert ecc_public.verify_raw(r, s, b"\x01" * length) is False

        @pytest.mark.parametrize("hash_name", ["sha1", "sha224", "sha256", "sha384", "sha512"])
        @needs_ecc_import
        @needs_ecc_sign_verify
        def test_ecc_sign_raw_digest_sizes(ecc_private, ecc_public, hash_name):
            """
            SHA-1 and SHA-2 digest sizes are accepted.
            """
            digest = hashlib.new(hash_name, b"message").digest()
            if not _lib.WC_MIN_DIGEST_SIZE <= len(digest) <= _lib.WC_MAX_DIGEST_SIZE:
                pytest.skip("digest size not accepted by this wolfSSL build")
            r, s = ecc_private.sign_raw(digest)
            assert ecc_public.verify_raw(r, s, digest)

    @needs_ecc_import
    @needs_ecc_export
    @needs_ecc_dhe
    def test_ecc_make_shared_secret():
        a = EccPrivate.make_key(32, rng=Random())
        a_pub = EccPublic()
        a_pub.import_x963(a.export_x963())

        b = EccPrivate.make_key(32, rng=Random())
        b_pub = EccPublic()
        b_pub.import_x963(b.export_x963())

        assert a.shared_secret(b) \
            == b.shared_secret(a) \
            == a.shared_secret(b_pub) \
            == b.shared_secret(a_pub)

    @needs_ecc_import
    @needs_ecc_export
    @needs_ecc_dhe
    def test_ecc_make_key_no_rng():
        key = EccPrivate.make_key(32)
        pub_key = EccPublic()
        pub_key.import_x963(key.export_x963())

        assert key.shared_secret(pub_key)

if _lib.ED25519_ENABLED:
    needs_ed25519_make_key = pytest.mark.skipif(not _lib.ED25519_MAKE_KEY_ENABLED,
                                                reason="Ed25519 key generation not enabled")
    needs_ed25519_import = pytest.mark.skipif(not _lib.ED25519_KEY_IMPORT_ENABLED,
                                              reason="Ed25519 key import not enabled")
    needs_ed25519_export = pytest.mark.skipif(not _lib.ED25519_KEY_EXPORT_ENABLED,
                                              reason="Ed25519 key export not enabled")
    needs_ed25519_sign_verify = pytest.mark.skipif(not (_lib.ED25519_SIGN_ENABLED and _lib.ED25519_VERIFY_ENABLED),
                                                   reason="Ed25519 signing or verification not enabled")

    @pytest.fixture
    def ed25519_private(vectors):
        return Ed25519Private(vectors[Ed25519Private].key, vectors[Ed25519Public].key)

    @pytest.fixture
    def ed25519_public(vectors):
        return Ed25519Public(vectors[Ed25519Public].key)

    @needs_ed25519_import
    @needs_ed25519_make_key
    def test_new_ed25519_raises(vectors):
        with pytest.raises(WolfCryptError):
            Ed25519Private(vectors[Ed25519Private].key[:-1])  # invalid key length

        with pytest.raises(WolfCryptError):
            Ed25519Public(vectors[Ed25519Public].key[:-1])    # invalid key length

        if _lib.RNG_ENABLED:
            with pytest.raises(WolfCryptError):           # invalid key size
                Ed25519Private.make_key(1024)

    @needs_ed25519_import
    @needs_ed25519_export
    @needs_ed25519_make_key
    def test_ed25519_key_encoding(vectors):
        priv = Ed25519Private()
        pub = Ed25519Public()

        priv.decode_key(vectors[Ed25519Private].key)
        pub.decode_key(vectors[Ed25519Public].key)

        assert priv.encode_key()[0] == vectors[Ed25519Private].key
        assert priv.encode_key()[1] == vectors[Ed25519Public].key  # Automatically re-generated from private-only
        assert pub.encode_key() == vectors[Ed25519Public].key

    @needs_ed25519_import
    @needs_ed25519_sign_verify
    def test_ed25519_sign_verify(ed25519_private, ed25519_public):
        plaintext = "Everyone gets Friday off."

        # normal usage, sign with private, verify with public
        signature = ed25519_private.sign(plaintext)

        assert len(signature) <= ed25519_private.max_signature_size
        assert ed25519_public.verify(signature, plaintext)

        # invalid signature
        with pytest.raises(WolfCryptError):
            ed25519_public.verify(signature[:-1], plaintext)

        # private object holds both private and public info, so it can also verify
        # using the known public key.
        assert ed25519_private.verify(signature, plaintext)

if _lib.ED448_ENABLED:
    needs_ed448_import = pytest.mark.skipif(not _lib.ED448_KEY_IMPORT_ENABLED,
                                            reason="Ed448 key import not enabled")
    needs_ed448_export = pytest.mark.skipif(not _lib.ED448_KEY_EXPORT_ENABLED,
                                            reason="Ed448 key export not enabled")
    needs_ed448_sign_verify = pytest.mark.skipif(not (_lib.ED448_SIGN_ENABLED and _lib.ED448_VERIFY_ENABLED),
                                                 reason="Ed448 signing or verification not enabled")

    @pytest.fixture
    def ed448_private(vectors):
        return Ed448Private(vectors[Ed448Private].key, vectors[Ed448Public].key)

    @pytest.fixture
    def ed448_public(vectors):
        return Ed448Public(vectors[Ed448Public].key)

    @needs_ed448_import
    def test_new_ed448_raises(vectors):
        with pytest.raises(WolfCryptError):
            Ed448Private(vectors[Ed448Private].key[:-1])  # invalid key length

        with pytest.raises(WolfCryptError):
            Ed448Public(vectors[Ed448Public].key[:-1])    # invalid key length

        if _lib.RNG_ENABLED:
            with pytest.raises(WolfCryptError):           # invalid key size
                Ed448Private.make_key(1024)

    @needs_ed448_import
    @needs_ed448_export
    def test_ed448_key_encoding(vectors):
        priv = Ed448Private()
        pub = Ed448Public()

        priv.decode_key(vectors[Ed448Private].key)
        pub.decode_key(vectors[Ed448Public].key)

        assert priv.encode_key()[0] == vectors[Ed448Private].key
        assert priv.encode_key()[1] == vectors[Ed448Public].key  # Automatically re-generated from private-only
        assert pub.encode_key() == vectors[Ed448Public].key

    @needs_ed448_import
    @needs_ed448_sign_verify
    def test_ed448_sign_verify(ed448_private, ed448_public):
        plaintext = "Everyone gets Friday off."

        # normal usage, sign with private, verify with public
        signature = ed448_private.sign(plaintext)

        assert len(signature) <= ed448_private.max_signature_size
        assert ed448_public.verify(signature, plaintext)

        # invalid signature
        with pytest.raises(WolfCryptError):
            ed448_public.verify(signature[:-1], plaintext)

        # private object holds both private and public info, so it can also verify
        # using the known public key.
        assert ed448_private.verify(signature, plaintext)


@pytest.mark.skipif(not _lib.AES_SIV_ENABLED, reason="AES-SIV not enabled")
@pytest.mark.parametrize("key_size", [256 // 8, 384 // 8, 512 // 8])
def test_aessiv_encrypt_decrypt(key_size):
    """
    Test that data encrypted by AES-SIV can be decrypted.

    :param key_size: AES-SIV key size in bytes.
    """
    key = random.randbytes(key_size)
    aessiv = AesSiv(key)
    associated_data = random.randbytes(16)
    nonce = random.randbytes(12)
    plaintext = random.randbytes(16)
    siv, ciphertext = aessiv.encrypt(associated_data, nonce, plaintext)
    assert aessiv.decrypt(associated_data, nonce, siv, ciphertext) == plaintext


#
# Test vectors copied from RFC-5297.
#
TEST_VECTOR_KEY_RFC5297 = bytes.fromhex(
    "7f7e7d7c 7b7a7978 77767574 73727170"
    "40414243 44454647 48494a4b 4c4d4e4f"
)
TEST_VECTOR_ASSOCIATED_DATA_1_RFC5297 = bytes.fromhex(
    "00112233 44556677 8899aabb ccddeeff"
    "deaddada deaddada ffeeddcc bbaa9988"
    "77665544 33221100"
)
TEST_VECTOR_ASSOCIATED_DATA_2_RFC5297 = bytes.fromhex(
    "10203040 50607080 90a0"
)
TEST_VECTOR_NONCE_RFC5297 = bytes.fromhex(
    "09f91102 9d74e35b d84156c5 635688c0"
)
TEST_VECTOR_PLAINTEXT_RFC5297 = bytes.fromhex(
    "74686973 20697320 736f6d65 20706c61"
    "696e7465 78742074 6f20656e 63727970"
    "74207573 696e6720 5349562d 414553"
)
TEST_VECTOR_SIV_RFC5297 = bytes.fromhex(
    "7bdb6e3b 432667eb 06f4d14b ff2fbd0f"
)
TEST_VECTOR_CIPHERTEXT_RFC5297 = bytes.fromhex(
    "cb900f2f ddbe4043 26601965 c889bf17"
    "dba77ceb 094fa663 b7a3f748 ba8af829"
    "ea64ad54 4a272e9c 485b62a3 fd5c0d"
)


@pytest.mark.skipif(not _lib.AES_SIV_ENABLED, reason="AES-SIV not enabled")
def test_aessiv_encrypt_kat_rfc5297():
    """
    Known-answer test using test vectors from RFC-5297.
    """
    aessiv = AesSiv(TEST_VECTOR_KEY_RFC5297)
    associated_data = [
        TEST_VECTOR_ASSOCIATED_DATA_1_RFC5297,
        TEST_VECTOR_ASSOCIATED_DATA_2_RFC5297,
    ]
    siv, ciphertext = aessiv.encrypt(
        associated_data,
        TEST_VECTOR_NONCE_RFC5297,
        TEST_VECTOR_PLAINTEXT_RFC5297
    )
    assert siv == TEST_VECTOR_SIV_RFC5297
    assert ciphertext == TEST_VECTOR_CIPHERTEXT_RFC5297


@pytest.mark.skipif(not _lib.AES_SIV_ENABLED, reason="AES-SIV not enabled")
def test_aessiv_decrypt_kat_rfc5297():
    """
    Known-answer test using test vectors from RFC-5297.
    """
    aessiv = AesSiv(TEST_VECTOR_KEY_RFC5297)
    associated_data = (
        TEST_VECTOR_ASSOCIATED_DATA_1_RFC5297,
        TEST_VECTOR_ASSOCIATED_DATA_2_RFC5297,
    )
    plaintext = aessiv.decrypt(
        associated_data,
        TEST_VECTOR_NONCE_RFC5297,
        TEST_VECTOR_SIV_RFC5297,
        TEST_VECTOR_CIPHERTEXT_RFC5297
    )
    assert plaintext == TEST_VECTOR_PLAINTEXT_RFC5297


#
# Test vectors copied from OpenSSL library file evpciph_aes_siv.txt..
#
TEST_VECTOR_KEY_OPENSSL = bytes.fromhex(
    "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
)
TEST_VECTOR_ASSOCIATED_DATA_OPENSSL = bytes.fromhex(
    "101112131415161718191a1b1c1d1e1f2021222324252627"
)
TEST_VECTOR_NONCE_OPENSSL = b""
TEST_VECTOR_PLAINTEXT_OPENSSL = bytes.fromhex(
    "112233445566778899aabbccddee"
)
TEST_VECTOR_SIV_OPENSSL = bytes.fromhex(
    "85632d07c6e8f37f950acd320a2ecc93"
)
TEST_VECTOR_CIPHERTEXT_OPENSSL = bytes.fromhex(
    "40c02b9690c4dc04daef7f6afe5c"
)


@pytest.mark.skipif(not _lib.AES_SIV_ENABLED, reason="AES-SIV not enabled")
def test_aessiv_encrypt_kat_openssl():
    """
    Known-answer test using test vectors from OpenSSL.

    This also tests calling AesSiv with a single associated data block, not
    provided as a list of blocks.
    """
    aessiv = AesSiv(TEST_VECTOR_KEY_OPENSSL)
    siv, ciphertext = aessiv.encrypt(
        TEST_VECTOR_ASSOCIATED_DATA_OPENSSL,
        TEST_VECTOR_NONCE_OPENSSL,
        TEST_VECTOR_PLAINTEXT_OPENSSL
    )
    assert siv == TEST_VECTOR_SIV_OPENSSL
    assert ciphertext == TEST_VECTOR_CIPHERTEXT_OPENSSL


@pytest.mark.skipif(not _lib.AES_SIV_ENABLED, reason="AES-SIV not enabled")
def test_aessiv_decrypt_kat_openssl():
    """
    Known-answer test using test vectors from OpenSSL.

    This also tests calling AesSiv with a single associated data block, not
    provided as a list of blocks.
    """
    aessiv = AesSiv(TEST_VECTOR_KEY_OPENSSL)
    plaintext = aessiv.decrypt(
        TEST_VECTOR_ASSOCIATED_DATA_OPENSSL,
        TEST_VECTOR_NONCE_OPENSSL,
        TEST_VECTOR_SIV_OPENSSL,
        TEST_VECTOR_CIPHERTEXT_OPENSSL
    )
    assert plaintext == TEST_VECTOR_PLAINTEXT_OPENSSL


@pytest.mark.skipif(not _lib.AES_SIV_ENABLED, reason="AES-SIV not enabled")
@pytest.mark.parametrize("wrap", [bytes, bytearray, memoryview],
                         ids=["bytes", "bytearray", "memoryview"])
def test_aessiv_associated_data_accepts_buffer_types(wrap):
    """
    Single-block associated_data passed as bytes, bytearray, or memoryview
    must all produce the same SIV/ciphertext as the OpenSSL KAT. A previous
    bug treated bytearray/memoryview as a sequence of int blocks, producing
    a different (incorrect) tag without raising.
    """
    aessiv = AesSiv(TEST_VECTOR_KEY_OPENSSL)
    associated_data = wrap(TEST_VECTOR_ASSOCIATED_DATA_OPENSSL)
    siv, ciphertext = aessiv.encrypt(
        associated_data,
        TEST_VECTOR_NONCE_OPENSSL,
        TEST_VECTOR_PLAINTEXT_OPENSSL
    )
    assert siv == TEST_VECTOR_SIV_OPENSSL
    assert ciphertext == TEST_VECTOR_CIPHERTEXT_OPENSSL

    plaintext = aessiv.decrypt(
        wrap(TEST_VECTOR_ASSOCIATED_DATA_OPENSSL),
        TEST_VECTOR_NONCE_OPENSSL,
        TEST_VECTOR_SIV_OPENSSL,
        TEST_VECTOR_CIPHERTEXT_OPENSSL
    )
    assert plaintext == TEST_VECTOR_PLAINTEXT_OPENSSL


if _lib.DES3_ENABLED:
    def test_des3_rejects_mode_ctr():
        key = b"\x01\x23\x45\x67\x89\xab\xcd\xef" * 3
        iv = b"\xfe\xdc\xba\x98\x76\x54\x32\x10"
        with pytest.raises(ValueError, match="Des3 only supports MODE_CBC"):
            Des3.new(key, MODE_CTR, iv)

    def test_des3_rejects_mode_ecb():
        key = b"\x01\x23\x45\x67\x89\xab\xcd\xef" * 3
        iv = b"\xfe\xdc\xba\x98\x76\x54\x32\x10"
        with pytest.raises(ValueError, match="Des3 only supports MODE_CBC"):
            Des3.new(key, MODE_ECB, iv)


if _lib.AES_ENABLED:
    def test_aes_ctr_rejected_when_not_compiled_in(lib_patch):
        """MODE_CTR needs AES-CTR support in the linked wolfSSL."""
        lib_patch.setattr("AES_CTR_ENABLED", 0)
        with pytest.raises(NotImplementedError, match="AES-CTR"):
            Aes.new(b"0" * 16, MODE_CTR, b"0" * 16)
        if _lib.AES_CBC_ENABLED:
            assert Aes.new(b"0" * 16, MODE_CBC, b"0" * 16).encrypt(b"0" * 16)

    def test_aes_cbc_rejected_when_not_compiled_in(lib_patch):
        """MODE_CBC needs AES-CBC support in the linked wolfSSL."""
        lib_patch.setattr("AES_CBC_ENABLED", 0)
        with pytest.raises(NotImplementedError, match="AES-CBC"):
            Aes.new(b"0" * 16, MODE_CBC, b"0" * 16)

    def test_aes_cbc_decrypt_rejected_when_not_compiled_in(lib_patch, vectors):
        """CBC decryption needs AES decryption in the linked wolfSSL."""
        lib_patch.setattr("AES_DECRYPT_ENABLED", 0)
        vector = vectors[Aes]
        if _lib.AES_CBC_ENABLED:
            cipher_obj = Aes.new(vector.key, MODE_CBC, vector.iv)
            assert cipher_obj.encrypt(vector.plaintext) == vector.ciphertext
            with pytest.raises(NotImplementedError, match="AES-CBC decryption"):
                cipher_obj.decrypt(vector.ciphertext)
        # CTR decryption only uses the encryption key schedule.
        if _lib.AES_CTR_ENABLED:
            cipher_obj = Aes.new(vector.key, MODE_CTR, vector.iv)
            assert cipher_obj.decrypt(vector.ciphertext_ctr) == vector.plaintext


if _lib.CHACHA_ENABLED:
    def test_chacha_non_block_aligned():
        key = b"\x00" * 32
        chacha = ChaCha(key)
        chacha.set_iv(b"\x00" * 12)
        plaintext = b"This is 25 bytes of text!"
        assert len(plaintext) == 25
        ciphertext = chacha.encrypt(plaintext)
        assert len(ciphertext) == 25
        chacha2 = ChaCha(key)
        chacha2.set_iv(b"\x00" * 12)
        assert chacha2.decrypt(ciphertext) == plaintext

    def test_chacha_invalid_key_length():
        with pytest.raises(ValueError, match="key must be"):
            ChaCha(b"\x00" * 20)

    def test_chacha_decrypt_does_not_reset_encrypt_stream():
        """
        Interleaving decrypt() between two encrypt() calls on the same
        ChaCha instance must not reset the encryption stream counter, and
        symmetrically interleaving encrypt() between two decrypt() calls
        must not reset the decryption stream counter. A previous bug in
        _set_key re-keyed both contexts whenever either was allocated, so
        the first call to the other direction (which lazily allocates the
        opposite context) silently rewound the existing stream to
        counter 0, producing the wrong ciphertext/plaintext on subsequent
        calls.
        """
        key = b"\x00" * 32
        nonce = b"\x00" * 12
        block1 = b"A" * 64
        block2 = b"B" * 64

        # --- encrypt -> decrypt -> encrypt: the lazy _dec must not wipe _enc.
        baseline = ChaCha(key)
        baseline.set_iv(nonce)
        expected_ct1 = baseline.encrypt(block1)
        expected_ct2 = baseline.encrypt(block2)
        assert expected_ct1 != expected_ct2

        chacha = ChaCha(key)
        chacha.set_iv(nonce)
        ct1 = chacha.encrypt(block1)
        assert ct1 == expected_ct1
        chacha.decrypt(b"\x00" * 16)
        ct2 = chacha.encrypt(block2)
        assert ct2 == expected_ct2

        # --- decrypt -> encrypt -> decrypt: the lazy _enc must not wipe _dec.
        # Pre-compute the two ciphertexts that would decrypt back to
        # block1, block2 in stream order.
        producer = ChaCha(key)
        producer.set_iv(nonce)
        ct_a = producer.encrypt(block1)
        ct_b = producer.encrypt(block2)

        chacha = ChaCha(key)
        chacha.set_iv(nonce)
        pt1 = chacha.decrypt(ct_a)
        assert pt1 == block1
        # encrypt() now lazily allocates _enc; it must not reset _dec.
        chacha.encrypt(b"\x00" * 16)
        pt2 = chacha.decrypt(ct_b)
        assert pt2 == block2

    def test_chacha_set_iv_resets_both_directions():
        """
        set_iv() is documented to reset the stream, and the existing
        implementation relies on _set_key re-keying both contexts when
        the IV changes. Lock that behavior in so a fix to the
        interleave bug does not regress set_iv semantics.
        """
        key = b"\x00" * 32
        nonce_a = b"\x00" * 12
        nonce_b = b"\x01" + b"\x00" * 11
        plaintext = b"Z" * 32

        chacha = ChaCha(key)
        chacha.set_iv(nonce_a)
        _ct_a1 = chacha.encrypt(plaintext)
        # Allocate the decryption context too.
        chacha.decrypt(b"\x00" * 16)
        # Changing IV must reset both contexts: subsequent encrypt/decrypt
        # under nonce_b must match a freshly-keyed instance under nonce_b.
        chacha.set_iv(nonce_b)
        ct_b = chacha.encrypt(plaintext)
        pt_back = chacha.decrypt(ct_b)
        assert pt_back == plaintext

        fresh = ChaCha(key)
        fresh.set_iv(nonce_b)
        assert fresh.encrypt(plaintext) == ct_b


if _lib.RSA_ENABLED:
    @needs_rng  # ty: ignore[possibly-unresolved-reference]
    @pytest.mark.skipif(not (_lib.RSA_ENCRYPT_ENABLED and _lib.RSA_OAEP_ENABLED), reason="RSA OAEP encryption not enabled")
    def test_encrypt_oaep_requires_hash_type(vectors):
        rsa = RsaPublic(vectors[RsaPublic].key)
        with pytest.raises(WolfCryptError, match="Hash type not set"):
            rsa.encrypt_oaep(b"plaintext")

    @needs_rng  # ty: ignore[possibly-unresolved-reference]
    @pytest.mark.skipif(not (_lib.RSA_PRIVATE_ENABLED and _lib.RSA_OAEP_ENABLED), reason="RSA OAEP decryption not enabled")
    def test_decrypt_oaep_requires_hash_type(vectors):
        rsa = RsaPrivate(vectors[RsaPrivate].key)
        with pytest.raises(WolfCryptError, match="Hash type not set"):
            rsa.decrypt_oaep(b"\x00" * rsa.output_size)

    def test_rsa_from_pem_defined_only_when_enabled(lib_patch):
        """from_pem needs wc_PemToDer in the linked wolfSSL."""
        for cls in (RsaPublic, RsaPrivate):
            assert hasattr(cls, "from_pem") == bool(_lib.PEM_TO_DER_ENABLED), cls

        # Load a fresh copy of the module as if wc_PemToDer were not compiled in.
        lib_patch.setattr("PEM_TO_DER_ENABLED", 0)
        module = load_fresh_ciphers()
        for cls in (module.RsaPublic, module.RsaPrivate):
            assert not hasattr(cls, "from_pem"), cls

    @needs_rng  # ty: ignore[possibly-unresolved-reference]
    def test_rsa_private_without_pkcs8_offset(monkeypatch, vectors):
        """RsaPrivate must not need wc_GetPkcs8TraditionalOffset without PKCS#8."""
        class LibWithoutPkcs8:
            PKCS8_ENABLED = 0

            def __getattr__(self, name):
                if name == "wc_GetPkcs8TraditionalOffset":
                    raise AttributeError(name)
                return getattr(_lib, name)

        monkeypatch.setattr(ciphers, "_lib", LibWithoutPkcs8())
        with pytest.raises(WolfCryptApiError):
            RsaPrivate(vectors[RsaPrivate].key[:-1])
        assert RsaPrivate(vectors[RsaPrivate].key).output_size == 128
        if _lib.PKCS8_ENABLED:
            # wc_RsaPrivateKeyDecode skips a PKCS#8 header by itself.
            assert RsaPrivate(vectors[RsaPrivate].pkcs8_key).output_size == 128

    # Method -> flags of the wolfSSL operations it needs.
    RSA_GATED_METHODS = {
        ("RsaPublic", "encrypt"): ("RSA_ENCRYPT_ENABLED",),
        ("RsaPublic", "encrypt_oaep"): ("RSA_ENCRYPT_ENABLED", "RSA_OAEP_ENABLED"),
        ("RsaPrivate", "decrypt"): ("RSA_PRIVATE_ENABLED",),
        ("RsaPrivate", "decrypt_oaep"): ("RSA_PRIVATE_ENABLED", "RSA_OAEP_ENABLED"),
        ("RsaPrivate", "make_key"): ("KEYGEN_ENABLED", "RSA_PRIVATE_ENABLED"),
        ("RsaPrivate", "encode_key"): ("KEYGEN_ENABLED", "CERTS_ENABLED"),
        ("RsaPrivate", "sign_pss"): ("RSA_PSS_ENABLED", "RSA_SIGN_ENABLED"),
    }

    def test_rsa_methods_defined_only_when_enabled(lib_patch):
        """Each RSA method needs its wolfSSL operation to be compiled in."""
        for (cls, name), flags in RSA_GATED_METHODS.items():
            enabled = all(getattr(_lib, flag) for flag in flags)
            assert hasattr(getattr(ciphers, cls), name) == enabled, (cls, name)

        # Load fresh copies of the module as if one operation were not compiled in.
        for disabled in ("RSA_ENCRYPT_ENABLED", "RSA_PRIVATE_ENABLED", "RSA_SIGN_ENABLED", "RSA_OAEP_ENABLED",
                         "CERTS_ENABLED"):
            with lib_patch.context() as m:
                m.setattr(disabled, 0)
                module = load_fresh_ciphers()
            for (cls, name), flags in RSA_GATED_METHODS.items():
                if disabled in flags:
                    assert not hasattr(getattr(module, cls), name), (disabled, cls, name)
            # sign() and verify() implement the RSA protocols, so they stay.
            assert hasattr(module.RsaPrivate, "sign"), disabled
            assert hasattr(module.RsaPublic, "verify"), disabled

    def test_rsa_key_rejected_without_asn(lib_patch, vectors):
        """Loading a DER key needs ASN in the linked wolfSSL."""
        lib_patch.setattr("ASN_ENABLED", 0)
        for cls in (RsaPublic, RsaPrivate):
            with pytest.raises(NotImplementedError, match="RSA DER key import is not supported"):
                cls(vectors[cls].key)

    @needs_rng  # ty: ignore[possibly-unresolved-reference]
    def test_rsa_sign_rejected_when_not_compiled_in(lib_patch, vectors):
        """sign() needs RSA signing in the linked wolfSSL."""
        rsa = RsaPrivate(vectors[RsaPrivate].key)
        lib_patch.setattr("RSA_SIGN_ENABLED", 0)
        with pytest.raises(NotImplementedError, match="RSA signing is not supported"):
            rsa.sign(b"Everyone gets Friday off.")

    @needs_rng  # ty: ignore[possibly-unresolved-reference]
    @pytest.mark.skipif(not _lib.RSA_SIGN_ENABLED, reason="RSA signing not enabled")
    def test_rsa_verify_rejected_when_not_compiled_in(lib_patch, vectors):
        """verify() needs wc_RsaSSL_Verify in the linked wolfSSL."""
        signature = RsaPrivate(vectors[RsaPrivate].key).sign(b"Everyone gets Friday off.")
        rsa = RsaPublic(vectors[RsaPublic].key)
        lib_patch.setattr("RSA_VERIFY_ENABLED", 0)
        with pytest.raises(NotImplementedError, match="RSA verification is not supported"):
            rsa.verify(signature)

if _lib.ECC_ENABLED:
    # Method -> flags of the wolfSSL operations it needs.
    ECC_GATED_METHODS = {
        ("EccPublic", "decode_key"): ("ECC_KEY_IMPORT_ENABLED", "ASN_ENABLED"),
        ("EccPublic", "decode_key_raw"): ("ECC_KEY_IMPORT_ENABLED",),
        ("EccPublic", "import_x963"): ("ECC_KEY_IMPORT_ENABLED",),
        ("EccPublic", "encode_key"): ("ECC_KEY_EXPORT_ENABLED", "ASN_ENABLED"),
        ("EccPublic", "encode_key_raw"): ("ECC_KEY_EXPORT_ENABLED",),
        ("EccPublic", "export_x963"): ("ECC_KEY_EXPORT_ENABLED",),
        ("EccPublic", "verify"): ("ECC_VERIFY_ENABLED",),
        ("EccPublic", "verify_raw"): ("ECC_VERIFY_ENABLED", "MPAPI_ENABLED"),
        ("EccPrivate", "decode_key"): ("ECC_KEY_IMPORT_ENABLED", "ASN_ENABLED"),
        ("EccPrivate", "decode_key_raw"): ("ECC_KEY_IMPORT_ENABLED",),
        ("EccPrivate", "encode_key"): ("ECC_KEY_EXPORT_ENABLED", "ASN_ENABLED"),
        ("EccPrivate", "encode_key_raw"): ("ECC_KEY_EXPORT_ENABLED",),
        ("EccPrivate", "shared_secret"): ("ECC_DHE_ENABLED",),
        ("EccPrivate", "sign"): ("ECC_SIGN_ENABLED",),
        ("EccPrivate", "sign_raw"): ("ECC_SIGN_ENABLED", "MPAPI_ENABLED"),
    }

    def test_ecc_methods_defined_only_when_enabled(lib_patch):
        """Each ECC method needs its wolfSSL operation to be compiled in."""
        for (cls, name), flags in ECC_GATED_METHODS.items():
            enabled = all(getattr(_lib, flag) for flag in flags)
            assert hasattr(getattr(ciphers, cls), name) == enabled, (cls, name)

        # Load fresh copies of the module as if one operation were not compiled in.
        for disabled in ("ECC_KEY_IMPORT_ENABLED", "ECC_KEY_EXPORT_ENABLED", "ECC_DHE_ENABLED",
                         "ECC_SIGN_ENABLED", "ECC_VERIFY_ENABLED", "ASN_ENABLED"):
            with lib_patch.context() as m:
                m.setattr(disabled, 0)
                module = load_fresh_ciphers()
                for (cls, name), flags in ECC_GATED_METHODS.items():
                    enabled = all(getattr(_lib, flag) for flag in flags)
                    assert hasattr(getattr(module, cls), name) == enabled, (disabled, cls, name)
            assert hasattr(module.EccPrivate, "make_key"), disabled

    @pytest.mark.parametrize("disabled", ["ECC_KEY_IMPORT_ENABLED", "ASN_ENABLED"])
    def test_ecc_key_rejected_without_key_import(lib_patch, vectors, disabled):
        """Loading a DER key needs ECC key import and ASN in the linked wolfSSL."""
        lib_patch.setattr(disabled, 0)
        for cls in (EccPublic, EccPrivate):
            with pytest.raises(NotImplementedError, match="ECC DER key import is not supported"):
                cls(vectors[cls].key)
            assert cls().size == 0, cls

if _lib.ED25519_ENABLED:
    # Method -> flag of the wolfSSL operation it needs.
    ED25519_GATED_METHODS = {
        ("Ed25519Public", "decode_key"): "ED25519_KEY_IMPORT_ENABLED",
        ("Ed25519Public", "encode_key"): "ED25519_KEY_EXPORT_ENABLED",
        ("Ed25519Public", "verify"): "ED25519_VERIFY_ENABLED",
        ("Ed25519Private", "make_key"): "ED25519_MAKE_KEY_ENABLED",
        ("Ed25519Private", "decode_key"): "ED25519_KEY_IMPORT_ENABLED",
        ("Ed25519Private", "encode_key"): "ED25519_KEY_EXPORT_ENABLED",
        ("Ed25519Private", "sign"): "ED25519_SIGN_ENABLED",
    }

    def test_ed25519_methods_defined_only_when_enabled(lib_patch):
        """Each Ed25519 method needs its wolfSSL operation to be compiled in."""
        for (cls, name), flag in ED25519_GATED_METHODS.items():
            assert hasattr(getattr(ciphers, cls), name) == bool(getattr(_lib, flag)), (cls, name)

        # Load fresh copies of the module as if one operation were not compiled in.
        for disabled in set(ED25519_GATED_METHODS.values()):
            with lib_patch.context() as m:
                m.setattr(disabled, 0)
                module = load_fresh_ciphers()
                for (cls, name), flag in ED25519_GATED_METHODS.items():
                    assert hasattr(getattr(module, cls), name) == bool(getattr(_lib, flag)), (disabled, cls, name)

    def test_ed25519_key_rejected_without_key_import(lib_patch, vectors):
        """Loading a key needs Ed25519 key import in the linked wolfSSL."""
        lib_patch.setattr("ED25519_KEY_IMPORT_ENABLED", 0)
        for cls in (Ed25519Public, Ed25519Private):
            with pytest.raises(NotImplementedError, match="Ed25519 key import is not supported"):
                cls(vectors[cls].key)
            cls()
        with pytest.raises(NotImplementedError, match="Ed25519 key import is not supported"):
            Ed25519Private(vectors[Ed25519Private].key, vectors[Ed25519Public].key)

    @needs_ed25519_import  # ty: ignore[possibly-unresolved-reference]
    def test_ed25519_private_only_key_needs_make_key(lib_patch, vectors):
        """Deriving the public key needs wc_ed25519_make_public."""
        lib_patch.setattr("ED25519_MAKE_KEY_ENABLED", 0)
        with pytest.raises(NotImplementedError, match="Deriving the Ed25519 public key is not supported"):
            Ed25519Private(vectors[Ed25519Private].key)
        Ed25519Private(vectors[Ed25519Private].key, vectors[Ed25519Public].key)

if _lib.ED448_ENABLED:
    # Method -> flag of the wolfSSL operation it needs.
    ED448_GATED_METHODS = {
        ("Ed448Public", "decode_key"): "ED448_KEY_IMPORT_ENABLED",
        ("Ed448Public", "encode_key"): "ED448_KEY_EXPORT_ENABLED",
        ("Ed448Public", "verify"): "ED448_VERIFY_ENABLED",
        ("Ed448Private", "decode_key"): "ED448_KEY_IMPORT_ENABLED",
        ("Ed448Private", "encode_key"): "ED448_KEY_EXPORT_ENABLED",
        ("Ed448Private", "sign"): "ED448_SIGN_ENABLED",
    }

    def test_ed448_methods_defined_only_when_enabled(lib_patch):
        """Each Ed448 method needs its wolfSSL operation to be compiled in."""
        for (cls, name), flag in ED448_GATED_METHODS.items():
            assert hasattr(getattr(ciphers, cls), name) == bool(getattr(_lib, flag)), (cls, name)
        assert hasattr(ciphers.Ed448Private, "make_key")

        # Load fresh copies of the module as if one operation were not compiled in.
        for disabled in set(ED448_GATED_METHODS.values()):
            with lib_patch.context() as m:
                m.setattr(disabled, 0)
                module = load_fresh_ciphers()
                for (cls, name), flag in ED448_GATED_METHODS.items():
                    assert hasattr(getattr(module, cls), name) == bool(getattr(_lib, flag)), (disabled, cls, name)
                assert hasattr(module.Ed448Private, "make_key"), disabled

    def test_ed448_key_rejected_without_key_import(lib_patch, vectors):
        """Loading a key needs Ed448 key import in the linked wolfSSL."""
        lib_patch.setattr("ED448_KEY_IMPORT_ENABLED", 0)
        for cls in (Ed448Public, Ed448Private):
            with pytest.raises(NotImplementedError, match="Ed448 key import is not supported"):
                cls(vectors[cls].key)
            cls()
        with pytest.raises(NotImplementedError, match="Ed448 key import is not supported"):
            Ed448Private(vectors[Ed448Private].key, vectors[Ed448Public].key)

if _lib.ML_KEM_ENABLED:
    # Method -> flag of the wolfSSL operation it needs.
    ML_KEM_GATED_METHODS = {
        ("MlKemPublic", "encapsulate"): "ML_KEM_ENCAPSULATE_ENABLED",
        ("MlKemPublic", "encapsulate_with_random"): "ML_KEM_ENCAPSULATE_ENABLED",
        ("MlKemPrivate", "make_key"): "ML_KEM_MAKE_KEY_ENABLED",
        ("MlKemPrivate", "make_key_with_random"): "ML_KEM_MAKE_KEY_ENABLED",
        ("MlKemPrivate", "decapsulate"): "ML_KEM_DECAPSULATE_ENABLED",
    }
    ML_KEM_COMMON_METHODS = (
        ("MlKemPublic", "decode_key"),
        ("MlKemPublic", "encode_key"),
        ("MlKemPrivate", "decode_key"),
        ("MlKemPrivate", "encode_priv_key"),
        ("MlKemPrivate", "encode_pub_key"),
    )

    def test_ml_kem_methods_defined_only_when_enabled(lib_patch):
        """Each ML-KEM method needs its wolfSSL operation to be compiled in."""
        for (cls, name), flag in ML_KEM_GATED_METHODS.items():
            assert hasattr(getattr(ciphers, cls), name) == bool(getattr(_lib, flag)), (cls, name)

        # Load fresh copies of the module as if one operation were not compiled in.
        for disabled in set(ML_KEM_GATED_METHODS.values()):
            with lib_patch.context() as m:
                m.setattr(disabled, 0)
                module = load_fresh_ciphers()
                for (cls, name), flag in ML_KEM_GATED_METHODS.items():
                    assert hasattr(getattr(module, cls), name) == bool(getattr(_lib, flag)), (disabled, cls, name)
                for cls, name in ML_KEM_COMMON_METHODS:
                    assert hasattr(getattr(module, cls), name), (disabled, cls, name)

if _lib.ML_DSA_ENABLED:
    # Method -> whether the wolfSSL operations it needs are compiled in.
    ML_DSA_GATED_METHODS = {
        ("MlDsaPublic", "key_size"): lambda: _lib.ML_DSA_PUBLIC_KEY_ENABLED,
        ("MlDsaPublic", "decode_key"): lambda: _lib.ML_DSA_PUBLIC_KEY_ENABLED,
        ("MlDsaPublic", "encode_key"): lambda: _lib.ML_DSA_PUBLIC_KEY_ENABLED,
        ("MlDsaPublic", "sig_size"): lambda: _lib.ML_DSA_SIGN_ENABLED or _lib.ML_DSA_VERIFY_ENABLED,
        ("MlDsaPublic", "verify"): lambda: _lib.ML_DSA_VERIFY_ENABLED,
        ("MlDsaPrivate", "make_key"): lambda: _lib.ML_DSA_MAKE_KEY_ENABLED,
        ("MlDsaPrivate", "make_key_from_seed"): lambda: _lib.ML_DSA_MAKE_KEY_ENABLED,
        ("MlDsaPrivate", "pub_key_size"): lambda: _lib.ML_DSA_PUBLIC_KEY_ENABLED,
        ("MlDsaPrivate", "encode_pub_key"): lambda: _lib.ML_DSA_PUBLIC_KEY_ENABLED,
        ("MlDsaPrivate", "priv_key_size"): lambda: _lib.ML_DSA_PRIVATE_KEY_ENABLED and _lib.ML_DSA_PUBLIC_KEY_ENABLED,
        ("MlDsaPrivate", "encode_priv_key"): lambda: _lib.ML_DSA_PRIVATE_KEY_ENABLED and _lib.ML_DSA_PUBLIC_KEY_ENABLED,
        ("MlDsaPrivate", "decode_key"): lambda: _lib.ML_DSA_PRIVATE_KEY_ENABLED,
        ("MlDsaPrivate", "sig_size"): lambda: _lib.ML_DSA_SIGN_ENABLED or _lib.ML_DSA_VERIFY_ENABLED,
        ("MlDsaPrivate", "sign"): lambda: _lib.ML_DSA_SIGN_ENABLED,
        ("MlDsaPrivate", "sign_with_seed"): lambda: _lib.ML_DSA_SIGN_ENABLED,
        ("MlDsaPrivate", "verify"): lambda: _lib.ML_DSA_VERIFY_ENABLED,
    }

    @pytest.mark.parametrize("disabled", [
        (),
        ("ML_DSA_MAKE_KEY_ENABLED",),
        ("ML_DSA_SIGN_ENABLED",),
        ("ML_DSA_VERIFY_ENABLED",),
        ("ML_DSA_PUBLIC_KEY_ENABLED",),
        ("ML_DSA_PRIVATE_KEY_ENABLED",),
        ("ML_DSA_SIGN_ENABLED", "ML_DSA_VERIFY_ENABLED"),
        ("ML_DSA_MAKE_KEY_ENABLED", "ML_DSA_SIGN_ENABLED", "ML_DSA_PRIVATE_KEY_ENABLED"),
    ])
    def test_ml_dsa_methods_defined_only_when_enabled(lib_patch, disabled):
        """Each ML-DSA method needs its wolfSSL operations to be compiled in."""
        for flag in disabled:
            lib_patch.setattr(flag, 0)
        # Load a fresh copy of the module as if the operations were not compiled in.
        module = load_fresh_ciphers()
        for (cls, name), enabled in ML_DSA_GATED_METHODS.items():
            assert hasattr(getattr(module, cls), name) == bool(enabled()), (disabled, cls, name)

    def test_ml_dsa_private_decode_needs_public_key_import(lib_patch):
        """Importing the public key part needs ML-DSA public key support."""
        if not _lib.ML_DSA_PRIVATE_KEY_ENABLED:
            pytest.skip("ML-DSA private key support not enabled")
        lib_patch.setattr("ML_DSA_PUBLIC_KEY_ENABLED", 0)
        module = load_fresh_ciphers()
        key = module.MlDsaPrivate(module.MlDsaType.ML_DSA_44)
        with pytest.raises(NotImplementedError, match="ML-DSA public key import is not supported"):
            key.decode_key(b"\x00" * 16, b"\x00" * 16)
