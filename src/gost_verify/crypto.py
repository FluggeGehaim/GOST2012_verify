from gostcrypto.gosthash import GOST34112012
from gostcrypto.gostsignature import (
    new as gostsig_new,
    MODE_256,
    CURVES_R_1323565_1_024_2019)

def hash256(data: bytes) -> bytes:
    return GOST34112012(data)

def verify_signature(
    curve_name: str,
    public_key: tuple[int,int],
    data: bytes,
    signature: bytes
) -> bool:
    dig = hash256(data)
    params = CURVES_R_1323565_1_024_2019[curve_name]
    signer = gostsig_new(MODE_256, params)

    size = (params['p'].bit_length() + 7)//8
    Qx, Qy = public_key
    pub = Qx.to_bytes(size, 'big') + Qy.to_bytes(size, 'big')

    return signer.verify(pub, dig, signature)
