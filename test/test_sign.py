import pytest

from conftest import have_faketime, have_openssl_pqc
from decode_cms import decode_cms, resolve_oid
from helper import run


@have_faketime
def test_sign_bundle_expired_cert(tmp_path):
    out, err, exitcode = run(
        ' faketime "2019-07-02" '
        " rauc "
        "--cert openssl-ca/rel/release-2018.cert.pem "
        "--key openssl-ca/rel/private/release-2018.pem "
        "--keyring openssl-ca/rel-ca.pem "
        f"bundle install-content {tmp_path}/out.raucb"
    )

    assert exitcode == 1
    assert "certificate has expired" in err

    assert not (tmp_path / "out.raucb").exists()


@have_faketime
def test_sign_bundle_not_yet_valid_cert(tmp_path):
    out, err, exitcode = run(
        ' faketime "2017-01-01" '
        " rauc "
        "--cert openssl-ca/rel/release-2018.cert.pem "
        "--key openssl-ca/rel/private/release-2018.pem "
        "--keyring openssl-ca/rel-ca.pem "
        f"bundle install-content {tmp_path}/out.raucb"
    )

    assert exitcode == 1
    assert "certificate is not yet valid" in err

    assert not (tmp_path / "out.raucb").exists()


@have_faketime
def test_sign_bundle_almost_expired_cert(tmp_path):
    out, err, exitcode = run(
        ' faketime "2019-06-15" '
        " rauc "
        "--cert openssl-ca/rel/release-2018.cert.pem "
        "--key openssl-ca/rel/private/release-2018.pem "
        "--keyring openssl-ca/rel-ca.pem "
        f"bundle install-content {tmp_path}/out.raucb"
    )

    assert exitcode == 0

    assert (tmp_path / "out.raucb").exists()


@have_faketime
def test_sign_bundle_valid_cert(tmp_path):
    out, err, exitcode = run(
        ' faketime "2019-01-01" '
        " rauc "
        "--cert openssl-ca/rel/release-2018.cert.pem "
        "--key openssl-ca/rel/private/release-2018.pem "
        "--keyring openssl-ca/rel-ca.pem "
        f"bundle install-content {tmp_path}/out.raucb"
    )

    assert exitcode == 0

    assert (tmp_path / "out.raucb").exists()


@have_faketime
def test_sign_bundle_valid_cert_encrypted_key(tmp_path, monkeypatch):
    monkeypatch.setenv("RAUC_KEY_PASSPHRASE", "1111")
    out, err, exitcode = run(
        'faketime "2019-01-01" '
        "rauc "
        "--cert openssl-ca/rel/release-1.cert.pem "
        "--key openssl-ca/rel/private/release-1-encrypted.pem "
        "--keyring openssl-ca/rel-ca.pem "
        f"bundle install-content {tmp_path}/out.raucb"
    )

    assert exitcode == 0

    assert (tmp_path / "out.raucb").exists()


# digest OID and messageDigest length (RFC 8702 for SHAKE)
DIGESTS = {
    "sha256": ("2.16.840.1.101.3.4.2.1", 32),
    "sha512": ("2.16.840.1.101.3.4.2.3", 64),
    "shake128": ("2.16.840.1.101.3.4.2.11", 32),
    "shake256": ("2.16.840.1.101.3.4.2.12", 64),
}


@have_openssl_pqc
@pytest.mark.parametrize(
    "alg,digest",
    [
        ("ML-DSA-65", "shake256"),
        ("SLH-DSA-SHA2-128s", "sha256"),
        ("SLH-DSA-SHA2-192s", "sha512"),
        ("SLH-DSA-SHAKE-128s", "shake128"),
        ("SLH-DSA-SHAKE-192s", "shake256"),
    ],
)
def test_sign_bundle_pqc(tmp_path, alg, digest):
    out, err, exitcode = run(
        f"openssl req -x509 -newkey {alg} -nodes -subj /CN=rauc-{alg} -days 1"
        f" -keyout {tmp_path}/key.pem -out {tmp_path}/cert.pem"
    )
    assert exitcode == 0

    out, err, exitcode = run(
        "rauc "
        f"--cert {tmp_path}/cert.pem "
        f"--key {tmp_path}/key.pem "
        f"--keyring {tmp_path}/cert.pem "
        f"bundle install-content {tmp_path}/out.raucb"
    )
    assert exitcode == 0
    assert (tmp_path / "out.raucb").exists()

    out, err, exitcode = run(f"rauc --keyring {tmp_path}/cert.pem info {tmp_path}/out.raucb")
    assert exitcode == 0

    out, err, exitcode = run(
        f"rauc --keyring {tmp_path}/cert.pem extract-signature {tmp_path}/out.raucb {tmp_path}/bundle.sig"
    )
    assert exitcode == 0

    cms = decode_cms((tmp_path / "bundle.sig").read_bytes())
    oid, length = DIGESTS[digest]
    assert len(cms["signerInfos"]) == 1
    si = cms["signerInfos"][0]
    assert str(si["digestAlgorithm"]) == str(resolve_oid(oid))
    assert len(bytes.fromhex(si["signedAttrs"]["messageDigest"])) == length
