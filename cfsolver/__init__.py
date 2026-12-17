from .client import CloudflareSolver
from .async_client import AsyncCloudflareSolver
from .connection_pool import (
    MODE_DEFAULT,
    MODE_PINNED,
    NoPinnedConnection,
    PinnedConnectionClosed,
    PinnedConnectionError,
    PinnedConnectionPool,
    normalize_mode,
)
from .detection import Detection, detect, is_challenge_response
from .exceptions import (
    CFSolverError,
    CFSolverAPIError,
    CFSolverChallengeError,
    CFSolverTimeoutError,
    CFSolverConnectionError,
    CFSolverProxyError,
)

__version__ = "1.1.6"

__all__ = [
    "CloudflareSolver",
    "AsyncCloudflareSolver",
    "Detection",
    "detect",
    "is_challenge_response",
    "MODE_DEFAULT",
    "MODE_PINNED",
    "NoPinnedConnection",
    "PinnedConnectionClosed",
    "PinnedConnectionError",
    "PinnedConnectionPool",
    "normalize_mode",
    "CFSolverError",
    "CFSolverAPIError",
    "CFSolverChallengeError",
    "CFSolverTimeoutError",
    "CFSolverConnectionError",
    "CFSolverProxyError",
    "__version__",
]


# Lazy imports for optional dependencies
def __getattr__(name):
    if name == "CloudAPITransparentProxy":
        from .tproxy import CloudAPITransparentProxy

        return CloudAPITransparentProxy
    if name == "start_transparent_proxy":
        from .tproxy import start_transparent_proxy

        return start_transparent_proxy
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
