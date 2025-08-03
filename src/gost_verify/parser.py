from typing import Optional
from asn1crypto.algos import DigestAlgorithmId, SignedDigestAlgorithmId
from asn1crypto import cms


DigestAlgorithmId._map['1.2.643.7.1.1.2.2'] = 'streebog256'

SignedDigestAlgorithmId._map['1.2.643.7.1.1.1.1'] = 'gost3410_2012_256'


def load_raw_sig(path: str) -> bytes:
    """Читает чистую r||s-подпись из файла."""
    with open(path, "rb") as f:
        return f.read()

def load_cms_detached(path: str) -> tuple[Optional[bytes], bytes, tuple[int,int]]:
    """Парсит detached-CMS из файла и возвращает (econtent, sig, (Qx,Qy))."""
    der = open(path, "rb").read()
    return load_cms_detached_bytes(der)

def load_cms_detached_bytes(data: bytes) -> tuple[Optional[bytes], bytes, tuple[int,int]]:
    """То же, но принимает DER-контейнер как bytes."""
    ci = cms.ContentInfo.load(data)
    sd = ci["content"]
    si = sd["signer_infos"][0]


    sig = si["signature"].native


    cert = sd["certificates"][0].chosen
    spki = cert["tbs_certificate"]["subject_public_key_info"]
    kb   = spki["public_key"].native
    half = len(kb) // 2
    Qx   = int.from_bytes(kb[:half], "big")
    Qy   = int.from_bytes(kb[half:], "big")

    return None, sig, (Qx, Qy)
