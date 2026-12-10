import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from joserfc import jwt
from joserfc.jwk import import_key

from devsecops_engine_tools.engine_dast.src.infrastructure.driven_adapters.jwt.jwt_object import (
    JwtObject,
)


def _pem(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


class TestJwtObject(unittest.TestCase):
    def _auth(self, key, alg):
        return {
            "jwt_private_key": _pem(key),
            "jwt_algorithm": alg,
            "jwt_iss": "issuer",
            "jwt_sum": "sum",
            "jwt_aud": "aud",
            "jwt_header_name": "Authorization",
        }

    def test_init_payload_and_header(self):
        obj = JwtObject(self._auth(rsa.generate_private_key(65537, 2048), "RS256"))
        self.assertEqual(obj.header, {"alg": "RS256"})
        self.assertEqual(obj.payload["iss"], "issuer")
        self.assertEqual(obj.payload["aud"], "aud")
        self.assertEqual(obj.exp - obj.iat, 3600)

    def test_get_credentials_rsa(self):
        key = rsa.generate_private_key(65537, 2048)
        obj = JwtObject(self._auth(key, "RS256"))
        header_name, token = obj.get_credentials()
        self.assertEqual(header_name, "Authorization")
        decoded = jwt.decode(token, import_key(_pem(key), "RSA"))
        self.assertEqual(decoded.claims["iss"], "issuer")

    def test_get_credentials_ec(self):
        key = ec.generate_private_key(ec.SECP256R1())
        obj = JwtObject(self._auth(key, "ES256"))
        _, token = obj.get_credentials()
        decoded = jwt.decode(token, import_key(_pem(key), "EC"))
        self.assertEqual(decoded.header["alg"], "ES256")

    def test_private_key_whitespace_normalization(self):
        key = rsa.generate_private_key(65537, 2048)
        flat = _pem(key).strip().replace("\n", " ")
        auth = self._auth(key, "RS256")
        auth["jwt_private_key"] = flat
        _, token = JwtObject(auth).get_credentials()
        self.assertTrue(token)

    def test_key_type_mapping(self):
        obj = JwtObject({"jwt_algorithm": "RS256"})
        for alg, expected in [
            ("RS256", "RSA"),
            ("PS256", "RSA"),
            ("ES256", "EC"),
            ("EdDSA", "OKP"),
            ("HS256", "oct"),
            (None, "RSA"),
        ]:
            obj.algorithm = alg
            self.assertEqual(obj._key_type(), expected)
