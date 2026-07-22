from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base
import redis.asyncio as aioredis
from typing import AsyncGenerator, Dict, Any, List
import asyncio
import logging
import os
from app.core.config import settings

logger = logging.getLogger("aegis.database")

# Declarative Base for ORM Models
Base = declarative_base()

# Global Engine and SessionMaker
engine = None
AsyncSessionLocal = None
redis_client = None
is_sqlite_fallback = False

# Standalone InMemory Redis for native macOS execution without Docker
class InMemoryRedisPubSub:
    def __init__(self, broker: 'InMemoryRedis'):
        self.broker = broker
        self.channels: Dict[str, asyncio.Queue] = {}

    async def subscribe(self, *channels: str):
        for ch in channels:
            if ch not in self.broker.subscribers:
                self.broker.subscribers[ch] = []
            q = asyncio.Queue()
            self.broker.subscribers[ch].append(q)
            self.channels[ch] = q

    async def get_message(self, ignore_subscribe_messages=True, timeout=None):
        for ch, q in self.channels.items():
            try:
                msg = q.get_nowait()
                return {"type": "message", "channel": ch, "data": msg}
            except asyncio.QueueEmpty:
                continue
        await asyncio.sleep(0.1)
        return None

    async def listen(self):
        while True:
            msg = await self.get_message()
            if msg:
                yield msg

    async def close(self):
        for ch, q in self.channels.items():
            if ch in self.broker.subscribers and q in self.broker.subscribers[ch]:
                self.broker.subscribers[ch].remove(q)

class InMemoryRedis:
    def __init__(self):
        self.store: Dict[str, Any] = {}
        self.subscribers: Dict[str, List[asyncio.Queue]] = {}
        self.lists: Dict[str, List[str]] = {}

    async def ping(self):
        return True

    async def get(self, key: str):
        return self.store.get(key)

    async def set(self, key: str, value: Any, ex: int = None):
        self.store[key] = str(value)
        return True

    async def setex(self, key: str, time: int, value: Any):
        return await self.set(key, value, ex=time)

    async def delete(self, *keys: str):
        count = 0
        for k in keys:
            if k in self.store:
                del self.store[k]
                count += 1
        return count

    async def expire(self, key: str, seconds: int):
        return True

    async def lpush(self, key: str, *values: str):
        if key not in self.lists:
            self.lists[key] = []
        for v in values:
            self.lists[key].insert(0, str(v))
        return len(self.lists[key])

    async def rpush(self, key: str, *values: str):
        if key not in self.lists:
            self.lists[key] = []
        for v in values:
            self.lists[key].append(str(v))
        return len(self.lists[key])

    async def lpop(self, key: str):
        if key in self.lists and self.lists[key]:
            return self.lists[key].pop(0)
        return None

    async def rpop(self, key: str):
        if key in self.lists and self.lists[key]:
            return self.lists[key].pop()
        return None

    async def llen(self, key: str):
        return len(self.lists.get(key, []))

    async def publish(self, channel: str, message: str):
        if channel in self.subscribers:
            for q in self.subscribers[channel]:
                await q.put(str(message))
        return len(self.subscribers.get(channel, []))

    def pubsub(self):
        return InMemoryRedisPubSub(self)

    async def close(self):
        pass

def init_db_engine():
    global engine, AsyncSessionLocal, is_sqlite_fallback
    db_url = settings.DATABASE_URL

    # If running natively on macOS or if DB_FALLBACK is requested
    if os.environ.get("AEGIS_MACOS_LOCAL") == "1" or "postgres:5432" in db_url:
        # Check if we should fallback to local SQLite for native Mac OS
        db_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../aegis_macos.db"))
        db_url = f"sqlite+aiosqlite:///{db_path}"
        is_sqlite_fallback = True
        logger.warning(f"[AEGIS MAC OS NATIVE] Using standalone SQLite engine at: {db_url}")
        engine = create_async_engine(
            db_url,
            echo=False,
            future=True
        )
    else:
        engine = create_async_engine(
            db_url,
            echo=False,
            future=True,
            pool_size=20,
            max_overflow=10
        )

    AsyncSessionLocal = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False
    )
    return engine

async def init_redis():
    global redis_client
    if os.environ.get("AEGIS_MACOS_LOCAL") == "1" or "redis:6379" in settings.REDIS_URL:
        logger.warning("[AEGIS MAC OS NATIVE] Using standalone InMemoryAsyncRedis broker.")
        redis_client = InMemoryRedis()
        return redis_client

    try:
        redis_client = aioredis.from_url(
            settings.REDIS_URL,
            encoding="utf-8",
            decode_responses=True,
            socket_connect_timeout=2.0
        )
        await redis_client.ping()
        logger.info("Connected to Redis server.")
    except Exception as e:
        logger.warning(f"[AEGIS FALLBACK] Redis connection failed ({e}). Switching to InMemoryAsyncRedis.")
        redis_client = InMemoryRedis()
    return redis_client

async def get_redis() -> Any:
    global redis_client
    if redis_client is None:
        await init_redis()
    return redis_client

async def get_db() -> AsyncGenerator[AsyncSession, None]:
    global AsyncSessionLocal
    if AsyncSessionLocal is None:
        init_db_engine()
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
