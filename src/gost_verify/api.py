from fastapi import FastAPI, File, UploadFile, Form, HTTPException
from .parser import load_cms_detached_bytes
from .crypto import verify_signature

app = FastAPI(title="gost-verify API")
DEFAULT_CURVE = "id-tc26-gost-3410-12-256-paramSetA"

@app.post("/verify")
async def verify_endpoint(
    file: UploadFile = File(..., description="Исходный файл (PDF и т.п.)"),
    sig:  UploadFile = File(..., description="CMS-контейнер detached подписи"),
    raw:  bool = Form(False, description="True — чистый r||s, без CMS"),
    curve: str = Form(DEFAULT_CURVE, description="Кривая (игнорируется в gostcrypto)"),
    pubx: str = Form(None, description="X в hex (raw only)"),
    puby: str = Form(None, description="Y в hex (raw only)")
):
    data = await file.read()
    blob = await sig.read()

    if raw:
        if not pubx or not puby:
            raise HTTPException(400, "Для raw-подписей нужны pubx и puby")
        signature = blob
        public_key = (int(pubx,16), int(puby,16))
    else:
        try:
            _, signature, public_key = load_cms_detached_bytes(blob)
        except Exception as e:
            raise HTTPException(400, f"Не смогли распарсить CMS: {e}")

    try:
        valid = verify_signature(curve, public_key, data, signature)
    except Exception as e:
        raise HTTPException(400, f"Ошибка проверки подписи: {e}")

    return {"valid": valid}
