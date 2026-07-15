# test_mldsa.py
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

from wolfcrypt._ffi import lib as _lib

if _lib.ML_DSA_ENABLED:
    import pytest
    from wolfcrypt.ciphers import MlDsaPrivate, MlDsaPublic, MlDsaType, ML_DSA_SIGNATURE_SEED_LENGTH
    from wolfcrypt.exceptions import WolfCryptError
    from wolfcrypt.random import Random

    @pytest.fixture
    def rng():
        if not _lib.RNG_ENABLED:
            pytest.skip("RNG not enabled")
        return Random()

    @pytest.fixture(
        params=[MlDsaType.ML_DSA_44, MlDsaType.ML_DSA_65, MlDsaType.ML_DSA_87]
    )
    def mldsa_type(request):
        return request.param

    needs_make_key = pytest.mark.skipif(not _lib.ML_DSA_MAKE_KEY_ENABLED,
                                        reason="ML-DSA key generation not enabled")
    needs_sign = pytest.mark.skipif(not _lib.ML_DSA_SIGN_ENABLED, reason="ML-DSA signing not enabled")
    needs_verify = pytest.mark.skipif(not _lib.ML_DSA_VERIFY_ENABLED, reason="ML-DSA verification not enabled")
    needs_sizes = pytest.mark.skipif(
        not (_lib.ML_DSA_PUBLIC_KEY_ENABLED and _lib.ML_DSA_PRIVATE_KEY_ENABLED
             and (_lib.ML_DSA_SIGN_ENABLED or _lib.ML_DSA_VERIFY_ENABLED)),
        reason="ML-DSA key or signature sizes not available")

    def test_init_base(mldsa_type):
        mldsa_priv = MlDsaPrivate(mldsa_type)
        assert isinstance(mldsa_priv, MlDsaPrivate)

        mldsa_pub = MlDsaPublic(mldsa_type)
        assert isinstance(mldsa_pub, MlDsaPublic)

    @needs_sizes
    def test_size_properties(mldsa_type):
        refvals = {
            MlDsaType.ML_DSA_44: {
                "sig_size": 2420,
                "pub_key_size": 1312,
                "priv_key_size": 2560,
            },
            MlDsaType.ML_DSA_65: {
                "sig_size": 3309,
                "pub_key_size": 1952,
                "priv_key_size": 4032,
            },
            MlDsaType.ML_DSA_87: {
                "sig_size": 4627,
                "pub_key_size": 2592,
                "priv_key_size": 4896,
            },
        }

        mldsa_pub = MlDsaPublic(mldsa_type)
        assert mldsa_pub.sig_size == refvals[mldsa_type]["sig_size"]
        assert mldsa_pub.key_size == refvals[mldsa_type]["pub_key_size"]

        mldsa_priv = MlDsaPrivate(mldsa_type)
        assert mldsa_priv.sig_size == refvals[mldsa_type]["sig_size"]
        assert mldsa_priv.pub_key_size == refvals[mldsa_type]["pub_key_size"]
        assert mldsa_priv.priv_key_size == refvals[mldsa_type]["priv_key_size"]

    @needs_make_key
    def test_initializations(mldsa_type, rng):
        mldsa_priv = MlDsaPrivate.make_key(mldsa_type, rng)
        assert type(mldsa_priv) is MlDsaPrivate

        mldsa_priv2 = MlDsaPrivate(mldsa_type)
        assert type(mldsa_priv2) is MlDsaPrivate

        mldsa_pub = MlDsaPublic(mldsa_type)
        assert type(mldsa_pub) is MlDsaPublic

    @needs_make_key
    def test_key_import_export(mldsa_type, rng):
        # Generate key pair and export keys
        mldsa_priv = MlDsaPrivate.make_key(mldsa_type, rng)
        priv_key = mldsa_priv.encode_priv_key()
        pub_key = mldsa_priv.encode_pub_key()
        assert len(priv_key) == mldsa_priv.priv_key_size
        assert len(pub_key) == mldsa_priv.pub_key_size

        # Export key pair from imported one
        mldsa_priv2 = MlDsaPrivate(mldsa_type)
        mldsa_priv2.decode_key(priv_key, pub_key)
        priv_key2 = mldsa_priv2.encode_priv_key()
        pub_key2 = mldsa_priv2.encode_pub_key()
        assert priv_key == priv_key2
        assert pub_key == pub_key2

        # Export private key from imported one
        mldsa_priv3 = MlDsaPrivate(mldsa_type)
        mldsa_priv3.decode_key(priv_key)
        priv_key3 = mldsa_priv3.encode_priv_key()
        assert priv_key == priv_key3

        # Export public key from imported one
        mldsa_pub = MlDsaPublic(mldsa_type)
        mldsa_pub.decode_key(pub_key)
        pub_key3 = mldsa_pub.encode_key()
        assert pub_key == pub_key3

    @needs_make_key
    @needs_sign
    @needs_verify
    def test_sign_verify(mldsa_type, rng):
        # Generate a key pair and export public key
        mldsa_priv = MlDsaPrivate.make_key(mldsa_type, rng)
        pub_key = mldsa_priv.encode_pub_key()

        # Import public key
        mldsa_pub = MlDsaPublic(mldsa_type)
        mldsa_pub.decode_key(pub_key)

        # Sign a message
        message = b"This is a test message for ML-DSA signature"
        ctx = b"This is a test context for ML-DSA signature"
        wrong_ctx = b"This is a wrong context for ML-DSA signature"

        if _lib.ML_DSA_NO_CTX_ENABLED:
            signature = mldsa_priv.sign(message, rng)
            assert len(signature) == mldsa_priv.sig_size

            # Verify the signature by MlDsaPrivate
            assert mldsa_priv.verify(signature, message)

            # Verify the signature by MlDsaPublic
            assert mldsa_pub.verify(signature, message)

            # Verify with wrong message
            wrong_message = b"This is a wrong message for ML-DSA signature"
            assert not mldsa_pub.verify(signature, wrong_message)

            # Verify a signature generated without a context but where a context
            # is provided during verify
            assert not mldsa_pub.verify(signature, message, ctx=wrong_ctx)

        # Sign a message with context
        signature = mldsa_priv.sign(message, rng, ctx=ctx)
        assert len(signature) == mldsa_priv.sig_size

        # Verify the signature by MlDsaPrivate
        assert mldsa_priv.verify(signature, message, ctx=ctx)

        # Verify the signature by MlDsaPublic
        assert mldsa_pub.verify(signature, message, ctx=ctx)

        if _lib.ML_DSA_NO_CTX_ENABLED:
            # Verify but do not provide a context
            assert not mldsa_pub.verify(signature, message, ctx=None)

        if not _lib.ML_DSA_NO_CTX_ENABLED:
            with pytest.raises(WolfCryptError):
                mldsa_priv.sign(message)
            with pytest.raises(WolfCryptError):
                mldsa_priv.sign_with_seed(message, bytes(ML_DSA_SIGNATURE_SEED_LENGTH))
            with pytest.raises(WolfCryptError):
                mldsa_pub.verify(b'\x00' * mldsa_pub.sig_size, message)

        # Verify with wrong context
        assert not mldsa_pub.verify(signature, message, ctx=wrong_ctx)

        # Sign a message with empty context
        signature = mldsa_priv.sign(message, rng, ctx=b"")
        assert len(signature) == mldsa_priv.sig_size
        # Verify message with empty context
        assert mldsa_pub.verify(signature, message, ctx=b"")

    @pytest.mark.skipif(not _lib.ML_DSA_NO_CTX_ENABLED, reason="Requires support for signing without context")
    @needs_make_key
    @needs_sign
    @needs_verify
    def test_sign_with_seed(mldsa_type, rng):
        signature_seed = rng.bytes(ML_DSA_SIGNATURE_SEED_LENGTH)
        mldsa_priv = MlDsaPrivate.make_key(mldsa_type, rng)
        pub_key = mldsa_priv.encode_pub_key()

        # Import public key
        mldsa_pub = MlDsaPublic(mldsa_type)
        mldsa_pub.decode_key(pub_key)

        # Sign a message
        message = b"This is a test message for ML-DSA signature"
        signature = mldsa_priv.sign_with_seed(message, signature_seed)
        assert len(signature) == mldsa_priv.sig_size

        # Verify the signature using public key
        assert mldsa_pub.verify(signature, message)

        # re-generate from the same seed:
        signature_from_same_seed = mldsa_priv.sign_with_seed(message, signature_seed)
        assert signature == signature_from_same_seed

        # test that the seed size is checked:
        with pytest.raises(ValueError):
            _ = mldsa_priv.sign_with_seed(message, signature_seed[:-1])

        # test that the seed type is checked (should be bytes-like, not string)
        with pytest.raises(TypeError):
            _ = mldsa_priv.sign_with_seed(message, "")  # ty: ignore[invalid-argument-type]

    @needs_make_key
    @needs_sign
    def test_sign_with_seed_and_context(mldsa_type, rng):
        signature_seed = rng.bytes(ML_DSA_SIGNATURE_SEED_LENGTH)
        mldsa_priv = MlDsaPrivate.make_key(mldsa_type, rng)
        pub_key = mldsa_priv.encode_pub_key()

        # Import public key
        mldsa_pub = MlDsaPublic(mldsa_type)
        mldsa_pub.decode_key(pub_key)

        # Sign a message
        message = b"This is a test message for ML-DSA signature"
        context = b"Some context for the signature"
        signature = mldsa_priv.sign_with_seed(message, signature_seed, ctx=context)
        assert len(signature) == mldsa_priv.sig_size
        # test that the context length is checked (more than 255 bytes is invalid):
        with pytest.raises(ValueError):
            _ = mldsa_priv.sign_with_seed(message, signature_seed[:-1], ctx=bytes(1000))
        # Re-generate from the same seed
        signature_from_same_seed = mldsa_priv.sign_with_seed(message, signature_seed, ctx=context)
        assert signature == signature_from_same_seed

    @needs_make_key
    @needs_sign
    @pytest.mark.parametrize("seed", [0, "seed"])
    def test_sign_with_seed_bad_type(mldsa_type, rng, seed: int | str):
        mldsa_priv = MlDsaPrivate.make_key(mldsa_type, rng)
        message = b"This is a test message for ML-DSA signature"
        context = b"Some context for the signature"
        with pytest.raises(TypeError):
            mldsa_priv.sign_with_seed(message, seed, ctx=context)  # ty: ignore [invalid-argument-type]

    @needs_make_key
    def test_make_key_from_seed(mldsa_type):
        seed = bytes(MlDsaPrivate.ML_DSA_KEYGEN_SEED_LENGTH)
        assert MlDsaPrivate.make_key_from_seed(mldsa_type, seed)

    @needs_make_key
    @pytest.mark.parametrize(
        "seed_length", [MlDsaPrivate.ML_DSA_KEYGEN_SEED_LENGTH - 1, MlDsaPrivate.ML_DSA_KEYGEN_SEED_LENGTH + 1]
    )
    def test_make_key_from_seed_bad_length(mldsa_type, seed_length):
        seed = bytes(seed_length)
        with pytest.raises(ValueError):
            MlDsaPrivate.make_key_from_seed(mldsa_type, seed)

    @needs_make_key
    @pytest.mark.parametrize("seed", [0, "seed"])
    def test_make_key_from_seed_bad_type(mldsa_type, seed: int | str):
        with pytest.raises(TypeError):
            MlDsaPrivate.make_key_from_seed(mldsa_type, seed)  # ty: ignore [invalid-argument-type]
