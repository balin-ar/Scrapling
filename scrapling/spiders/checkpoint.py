import hmac
import hashlib
import json
from pathlib import Path
from dataclasses import dataclass, field, asdict

import anyio
from anyio import Path as AsyncPath

from scrapling.core.utils import log
from scrapling.core._types import Set, List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from scrapling.spiders.request import Request

# Key used for HMAC integrity verification of checkpoint files.
# In production, this should be configurable via environment variable.
import os
_CHECKPOINT_HMAC_KEY = os.environ.get("SCRAPLING_CHECKPOINT_KEY", "scrapling-checkpoint-default-key").encode()


@dataclass
class CheckpointData:
    """Container for checkpoint state."""

    requests: List["Request"] = field(default_factory=list)
    seen: Set[bytes] = field(default_factory=set)


def _serialize_checkpoint(data: CheckpointData) -> bytes:
    """Serialize checkpoint data to JSON-safe format (no pickle)."""
    payload = {
        "requests": [
            {
                "url": r.url,
                "method": getattr(r, "method", "GET"),
                "headers": dict(getattr(r, "headers", {})),
                "body": getattr(r, "body", None),
                "meta": getattr(r, "meta", {}),
                "callback_name": getattr(r, "_callback_name", None),
            }
            for r in data.requests
        ],
        "seen": [b.hex() for b in data.seen],
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _compute_hmac(content: bytes) -> str:
    """Compute HMAC-SHA256 for integrity verification."""
    return hmac.new(_CHECKPOINT_HMAC_KEY, content, hashlib.sha256).hexdigest()


class CheckpointManager:
    """Manages saving and loading checkpoint state to/from disk.

    Security: Uses JSON serialization instead of pickle to prevent
    arbitrary code execution via malicious checkpoint files (CWE-502).
    Files are HMAC-signed to detect tampering.
    """

    CHECKPOINT_FILE = "checkpoint.json"
    CHECKPOINT_HMAC_FILE = "checkpoint.json.hmac"

    def __init__(self, crawldir: str | Path | AsyncPath, interval: float = 300.0):
        self.crawldir = AsyncPath(crawldir)
        self._checkpoint_path = self.crawldir / self.CHECKPOINT_FILE
        self._hmac_path = self.crawldir / self.CHECKPOINT_HMAC_FILE
        self.interval = interval
        if not isinstance(interval, (int, float)):
            raise TypeError("Checkpoints interval must be integer or float.")
        else:
            if interval < 0:
                raise ValueError("Checkpoints interval must be equal or greater than 0.")

    async def has_checkpoint(self) -> bool:
        """Check if a checkpoint exists."""
        return await self._checkpoint_path.exists()

    async def save(self, data: CheckpointData) -> None:
        """Save checkpoint data to disk atomically with HMAC integrity."""
        await self.crawldir.mkdir(parents=True, exist_ok=True)

        temp_path = self._checkpoint_path.with_suffix(".tmp")

        try:
            serialized = _serialize_checkpoint(data)
            mac = _compute_hmac(serialized)

            async with await anyio.open_file(temp_path, "wb") as f:
                await f.write(serialized)
            await temp_path.rename(self._checkpoint_path)

            # Write HMAC file
            async with await anyio.open_file(self._hmac_path, "w") as f:
                await f.write(mac)

            log.info(f"Checkpoint saved: {len(data.requests)} requests, {len(data.seen)} seen URLs")
        except Exception as e:
            if await temp_path.exists():
                await temp_path.unlink()
            log.error(f"Failed to save checkpoint: {e}")
            raise

    async def load(self) -> Optional[CheckpointData]:
        """Load checkpoint data from disk with integrity verification.

        Returns None if no checkpoint exists, if HMAC fails, or if loading fails.
        """
        if not await self.has_checkpoint():
            return None

        try:
            async with await anyio.open_file(self._checkpoint_path, "rb") as f:
                content = await f.read()

            # Verify HMAC integrity
            if await self._hmac_path.exists():
                async with await anyio.open_file(self._hmac_path, "r") as f:
                    stored_mac = (await f.read()).strip()
                expected_mac = _compute_hmac(content)
                if not hmac.compare_digest(stored_mac, expected_mac):
                    log.error("Checkpoint HMAC verification failed — file may be tampered. Starting fresh.")
                    return None
            else:
                log.warning("No HMAC file found for checkpoint — skipping integrity check (legacy file?)")

            payload = json.loads(content)

            # Reconstruct CheckpointData from JSON
            # Note: Request objects need to be reconstructed by the caller
            # since we can't import Request here without circular deps.
            # We store the raw dicts and let the spider reconstruct them.
            seen = {bytes.fromhex(h) for h in payload.get("seen", [])}
            data = CheckpointData(
                requests=payload.get("requests", []),  # Raw dicts, spider reconstructs
                seen=seen,
            )

            log.info(f"Checkpoint loaded: {len(data.requests)} requests, {len(data.seen)} seen URLs")
            return data

        except Exception as e:
            log.error(f"Failed to load checkpoint (starting fresh): {e}")
            return None

    async def cleanup(self) -> None:
        """Delete checkpoint files after successful completion."""
        try:
            if await self._checkpoint_path.exists():
                await self._checkpoint_path.unlink()
            if await self._hmac_path.exists():
                await self._hmac_path.unlink()
            log.debug("Checkpoint files cleaned up")
        except Exception as e:
            log.warning(f"Failed to cleanup checkpoint file: {e}")
