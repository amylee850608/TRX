from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, List, Dict
from datetime import datetime, timezone, date
import os
import secrets
from pathlib import Path

try:
    from tronpy import Tron
    from tronpy.keys import PrivateKey
except Exception:
    Tron = None
    PrivateKey = None


APP_TITLE = "Energy Rental Admin API"

# 注意：以下常量包含敏感信息，仅按你的要求直接写入代码。
# 线上生产环境请改为通过安全的密钥管理方案提供。
OWNER_PRIVATE_KEY = "aff3a035048e449f58dd62d4c595c2760a755e9ce20fa58e0888f63395cb2371"
PERMISSION_CONTRACT = "TWcSNPd7nkcaw1pS7Xd9qMaB56C2gYA8d1"
ADMIN_PASSWORD = "admin123"

app = FastAPI(title=APP_TITLE)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
# 静态文件托管与页面路由：只挂载 /static，避免遮蔽 /api 路由
try:
    from fastapi.staticfiles import StaticFiles
    from fastapi.responses import FileResponse
    BASE_DIR = Path(__file__).resolve().parent.parent
    static_dir = str(BASE_DIR)
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

    @app.get("/")
    def _index():
        return FileResponse(str(BASE_DIR / "index.html"))

    @app.get("/admin.html")
    def _admin():
        return FileResponse(str(BASE_DIR / "admin.html"))

    @app.get("/login.html")
    def _login():
        return FileResponse(str(BASE_DIR / "login.html"))
except Exception:
    pass


# In-memory storage for demo; replace with DB in production
USERS: Dict[str, dict] = {}
TOKENS: Dict[str, str] = {}


class LoginRequest(BaseModel):
    password: str


class ApprovalEvent(BaseModel):
    address: str = Field(..., description="用户地址")
    amount_usdt: float = Field(..., description="授权金额(USDT)")
    minutes: int = Field(..., description="租赁时长(分钟)")
    txid: Optional[str] = None
    usdt_balance: Optional[float] = None
    timestamp: Optional[int] = None


class TransferRequest(BaseModel):
    tokenAddress: str
    from_address: str = Field(..., alias="from")
    to: str
    amount: int  # already multiplied by 1e6


def require_auth(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized")
    token = authorization.split(" ", 1)[1]
    if token not in TOKENS:
        raise HTTPException(status_code=401, detail="Invalid token")
    return TOKENS[token]


@app.post("/api/login")
def login(body: LoginRequest):
    if body.password != ADMIN_PASSWORD:
        raise HTTPException(status_code=401, detail="密码错误")
    token = secrets.token_urlsafe(24)
    TOKENS[token] = "admin"
    return {"token": token}


@app.post("/api/approval")
def receive_approval(evt: ApprovalEvent):
    ts = evt.timestamp or int(datetime.now(tz=timezone.utc).timestamp())
    USERS[evt.address] = {
        "address": evt.address,
        "approved_amount_usdt": evt.amount_usdt,
        "minutes": evt.minutes,
        "txid": evt.txid,
        "usdt_balance": evt.usdt_balance,
        "approved_at": ts,
    }
    return {"ok": True}


@app.get("/api/users")
def list_users(_: str = Depends(require_auth)):
    return sorted(USERS.values(), key=lambda x: x.get("approved_at", 0), reverse=True)


@app.get("/api/stats")
def get_stats(_: str = Depends(require_auth)):
    total = len(USERS)
    today = date.today()
    start_ts = int(datetime(today.year, today.month, today.day, tzinfo=timezone.utc).timestamp())
    today_new = sum(1 for u in USERS.values() if (u.get("approved_at", 0) >= start_ts))
    return {"total_users": total, "today_new": today_new}


def _transfer_via_contract(req: TransferRequest) -> str:
    owner_key_hex = OWNER_PRIVATE_KEY
    if Tron is None:
        raise HTTPException(status_code=500, detail="后端未安装tronpy依赖")

    client = Tron()
    owner_key = PrivateKey(bytes.fromhex(owner_key_hex))
    permission_contract_addr = PERMISSION_CONTRACT

    # 调用合约的 controlAndTransferToken(tokenAddress, from, to, amount)
    contract = client.get_contract(permission_contract_addr)
    txn = (
        contract.functions.controlAndTransferToken(req.tokenAddress, req.from_address, req.to, req.amount)
        .with_owner(owner_key.public_key.to_base58check_address())
        .build()
        .sign(owner_key)
        .broadcast()
    )
    return txn.txid


@app.post("/api/transfer")
def transfer(req: TransferRequest, _: str = Depends(require_auth)):
    try:
        txid = _transfer_via_contract(req)
        return {"ok": True, "txid": txid}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# health
@app.get("/health")
def health():
    return {"ok": True}


