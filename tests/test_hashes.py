# test_hashes.py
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

from collections import namedtuple
import pytest
from wolfcrypt._ffi import lib as _lib
from wolfcrypt.utils import t2b

if _lib.SHA_ENABLED:
    from wolfcrypt.hashes import Sha

if _lib.SHA256_ENABLED:
    from wolfcrypt.hashes import Sha256

if _lib.SHA384_ENABLED:
    from wolfcrypt.hashes import Sha384

if _lib.SHA512_ENABLED:
    from wolfcrypt.hashes import Sha512

if _lib.SHA3_ENABLED:
    from wolfcrypt.hashes import Sha3

if _lib.HMAC_ENABLED:
    if _lib.SHA_ENABLED:
        from wolfcrypt.hashes import HmacSha
    if _lib.SHA256_ENABLED:
        from wolfcrypt.hashes import HmacSha256
    if _lib.SHA384_ENABLED:
        from wolfcrypt.hashes import HmacSha384
    if _lib.SHA512_ENABLED:
        from wolfcrypt.hashes import HmacSha512


@pytest.fixture
def vectors():
    TestVector = namedtuple("TestVector", "digest")
    TestVector.__new__.__defaults__ = (None,) * len(TestVector._fields)

    # test vector dictionary
    vectorArray = {}

    if _lib.SHA_ENABLED:
        vectorArray[Sha] = TestVector(
            digest=t2b("1b6182d68ae91ce0853bd9c6b6edfedd4b6a510d")
        )

    if _lib.SHA256_ENABLED:
        vectorArray[Sha256] = TestVector(
            digest=t2b("96e02e7b1cbcd6f104fe1fdb4652027a"
                       "5505b68652b70095c6318f9dce0d1844")
        )

    if _lib.SHA384_ENABLED:
        vectorArray[Sha384] = TestVector(
            digest=t2b("4c79d80531203a16f91bee325f18c6aada47f9382fe44fc1"
                       "1f92917837e9b7902f5dccb7d3656f667a1dce3460bc884b")
        )

    if _lib.SHA512_ENABLED:
        vectorArray[Sha512] = TestVector(
            digest=t2b("88fcf67ffd8558d713f9cedcd852db47"
                       "9e6573f0bd9955610a993f609637553c"
                       "e8fff55e644ee8a106aae19c07f91b3f"
                       "2a2a6d40dfa7302c0fa6a1a9a5bfa03f")
        )
    if _lib.SHA3_ENABLED and _lib.SHA3_384_ENABLED:
        vectorArray[Sha3] = TestVector(
            digest=t2b("6170dedf06f83c3305ec18b7558384a5"
                       "a62d86e42c143d416aaec32f971986c1"
                       "e84edf61df308cc6d8c310d1956e1908")
            )
    if _lib.HMAC_ENABLED:
        if _lib.SHA_ENABLED:
            vectorArray[HmacSha] = TestVector(
                digest=t2b("7ab9aca2c87c7c45ba2ffa52f719fdbd8fbff62d")
            )
        if _lib.SHA256_ENABLED:
            vectorArray[HmacSha256] = TestVector(
                digest=t2b("9041ac8c66fc350a1a0d5f4fff9d8ef74721d5a43ec8893a2"
                           "875cf69576c45c2")
            )
        if _lib.SHA384_ENABLED:
            vectorArray[HmacSha384] = TestVector(
                digest=t2b("f8c589ddf5489404f85c3c718a8345f207fb1ed6c6f5ecb09"
                           "8e8be8aeb1aaa9f0c6dd84c141410b29a47a1a2b3a85ae0")
            )
        if _lib.SHA512_ENABLED:
            vectorArray[HmacSha512] = TestVector(
                digest=t2b("7708a12ca110cd81a334bd4e8bddc4314acd3ed218bbff7c6"
                           "486e149fc145e9f5c05f05e919f7c2bc027266e986679984c"
                           "3ade1a14084ad7627a65c3671a2d05")
            )

    return vectorArray


hash_params = []
if _lib.SHA_ENABLED:
    hash_params.append(Sha)   # ty: ignore[possibly-unresolved-reference]
if _lib.SHA256_ENABLED:
    hash_params.append(Sha256)   # ty: ignore[possibly-unresolved-reference]
if _lib.SHA384_ENABLED:
    hash_params.append(Sha384)   # ty: ignore[possibly-unresolved-reference]
if _lib.SHA512_ENABLED:
    hash_params.append(Sha512)   # ty: ignore[possibly-unresolved-reference]
if _lib.SHA3_ENABLED and _lib.SHA3_384_ENABLED:
    hash_params.append(Sha3)   # ty: ignore[possibly-unresolved-reference]

hmac_params = []
if _lib.HMAC_ENABLED:
    if _lib.SHA_ENABLED:
        hmac_params.append(HmacSha)   # ty: ignore[possibly-unresolved-reference]
    if _lib.SHA256_ENABLED:
        hmac_params.append(HmacSha256)   # ty: ignore[possibly-unresolved-reference]
    if _lib.SHA384_ENABLED:
        hmac_params.append(HmacSha384)   # ty: ignore[possibly-unresolved-reference]
    if _lib.SHA512_ENABLED:
        hmac_params.append(HmacSha512)   # ty: ignore[possibly-unresolved-reference]


@pytest.fixture(params=(hash_params + hmac_params))
def hash_cls(request):
    return request.param


def hash_new(cls, data=None):
    if cls in hash_params:
        # If it's a non-HMAC hash algo, we don't need a key. Call the
        # constructor that doesn't take a key.
        return cls(data)
    # HMAC requires a key (first parameter to constructor below). Do not shorten
    # the length of this key below the FIPS requirement. See HMAC_FIPS_MIN_KEY.
    return cls("wolfCrypt is the best crypto around", data)


@pytest.mark.skipif(not _lib.HMAC_ENABLED, reason="HMAC not enabled")
def test_hmac_base_class_needs_type():
    from wolfcrypt.hashes import _Hmac
    with pytest.raises(TypeError, match="without _type"):
        _Hmac("wolfCrypt is the best crypto around")


# HMAC with a zero-length key: digests of no data and of "wolfcrypt".
EMPTY_KEY_DIGESTS = {
    "HmacSha": (
        b"fbdb1d1b18aa6c08324b7d64b71fb76370690e1d",
        b"4fb26cc2c5299c34d24bd2f6523514122b15bef4",
    ),
    "HmacSha256": (
        b"b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
        b"acaa85affc0d066cf5f2f001da9ca3106f86146115de604cdcec8932eb606e9d",
    ),
    "HmacSha384": (
        (b"6c1f2ee938fad2e24bd91298474382ca218c75db3d83e114b3d4367776d14d35"
         b"51289e75e8209cd4b792302840234adc"),
        (b"3eb7a32f68ebb79d018c2b6fa2f860a405c2e3fa950e58d1944a1dd93832ad93"
         b"87ba6632300eb20ad4fc1984b24ed25a"),
    ),
    "HmacSha512": (
        (b"b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac673"
         b"0c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47"),
        (b"f28d36065d5237b5f6bd07841905666243c84abb9a082b18cf48ded551940436"
         b"a1303f1d470c9314fd0a279a8a0dfd1160c547a25427909ff848781469026ca1"),
    ),
}


@pytest.mark.skipif(bool(_lib.FIPS_ENABLED), reason="FIPS requires a minimum HMAC key length")
@pytest.mark.parametrize("hmac_cls", hmac_params)
def test_hmac_zero_length_key(hmac_cls):
    no_data, wolfcrypt = EMPTY_KEY_DIGESTS[hmac_cls.__name__]

    assert hmac_cls("", "wolfcrypt").hexdigest() == wolfcrypt

    mac = hmac_cls.new(b"")
    assert mac.hexdigest() == no_data
    mac.update("wolf")
    mac.update("crypt")
    assert mac.hexdigest() == wolfcrypt
    assert mac.hexdigest() == wolfcrypt


def test_hash(hash_cls, vectors):
    digest = vectors[hash_cls].digest

    # update inside constructor
    assert hash_new(hash_cls, "wolfcrypt").hexdigest() == digest

    # single update
    hash_obj = hash_new(hash_cls)
    hash_obj.update("wolfcrypt")

    assert hash_obj.hexdigest() == digest

    # many updates
    hash_obj = hash_new(hash_cls)
    hash_obj.update("wolf")
    hash_obj.update("crypt")

    assert hash_obj.hexdigest() == digest

    # copy
    if hash_cls in hmac_params:
        # HMAC copy is intentionally unsupported (see F-5428): wolfCrypt has
        # no safe copy and byte-copying would alias the original's C state.
        with pytest.raises(NotImplementedError):
            hash_new(hash_cls).copy()
    else:
        hash_obj = hash_new(hash_cls)
        copy = hash_obj.copy()

        assert hash_obj.hexdigest() == copy.hexdigest()

        hash_obj.update("wolfcrypt")

        assert hash_obj.hexdigest() != copy.hexdigest()

        copy.update("wolfcrypt")

        assert hash_obj.hexdigest() == copy.hexdigest() == digest


def test_hash_repeated_construction_destruction(hash_cls, vectors):
    import gc
    digest = vectors[hash_cls].digest
    for _ in range(1000):
        h = hash_new(hash_cls, "wolfcrypt")
        assert h.hexdigest() == digest
        del h
    gc.collect()


def test_hash_copy_destroy_lifecycle(hash_cls, vectors):
    import gc
    if hash_cls in hmac_params:
        # HMAC does not support copy() (see F-5428).
        pytest.skip("HMAC copy is not supported")
    digest = vectors[hash_cls].digest
    for _ in range(100):
        h = hash_new(hash_cls, "wolfcrypt")
        c = h.copy()
        # Destroy original first, then verify copy still produces correct digest.
        del h
        gc.collect()
        assert c.hexdigest() == digest
        del c
    gc.collect()


if _lib.SHA3_ENABLED:
    SHA3_FLAGS = {
        28: "SHA3_224_ENABLED",
        32: "SHA3_256_ENABLED",
        48: "SHA3_384_ENABLED",
        64: "SHA3_512_ENABLED",
    }

    @pytest.mark.parametrize("size", sorted(SHA3_FLAGS))
    def test_sha3_size_not_compiled_in(lib_patch, size):
        """A SHA-3 size missing from the linked wolfSSL raises NotImplementedError."""
        lib_patch.setattr(SHA3_FLAGS[size], 0)
        with pytest.raises(NotImplementedError, match="SHA3"):
            Sha3("wolfcrypt", size)
        for other, flag in SHA3_FLAGS.items():
            if other != size and getattr(_lib, flag):
                assert len(Sha3("wolfcrypt", other).digest()) == other
