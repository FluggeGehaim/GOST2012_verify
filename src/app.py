from fastapi import FastAPI, UploadFile, File, HTTPException
from cryptography.hazmat.primitives.serialization.pkcs7 import load_der_pkcs7_signed_data
from gostcrypto.gosthash import GOST34112012
from gostcrypto.gostsignature import new as gostsig_new, MODE_256, CURVES_R_1323565_1_024_2019

app = FastAPI(title="gost-verify minimal")

# Фиксируем 256-битную кривую
DEFAULT_CURVE = "id-tc26-gost-3410-12-256-paramSetA"

@app.post("/verify")
async def verify(
    file: UploadFile = File(..., description="PDF или любой файл"),
    sig:  UploadFile = File(..., description="Detached CMS-.sig контейнер")
):
    data = await file.read()
    cms_bytes = await sig.read()

    # 1) Парсим CMS при помощи cryptography
    try:
        p7 = load_der_pkcs7_signed_data(cms_bytes)
        si = p7.signers[0]
        signature = si.signature
        cert = p7.certificates[0]
        nums = cert.public_key().public_numbers()
        Qx, Qy = nums.x, nums.y
    except Exception as e:
        raise HTTPException(400, f"CMS parse error: {e}")

    # 2) Стрибог-256
    digest = GOST34112012(data)

    # 3) Проверяем через gostcrypto
    try:
        params = CURVES_R_1323565_1_024_2019[DEFAULT_CURVE]
        signer = gostsig_new(MODE_256, params)
        size = (params["p"].bit_length() + 7) // 8
        pub = Qx.to_bytes(size, "big") + Qy.to_bytes(size, "big")
        valid = signer.verify(pub, digest, signature)
    except Exception as e:
        raise HTTPException(400, f"Signature verify error: {e}")

    return {"valid": valid}
