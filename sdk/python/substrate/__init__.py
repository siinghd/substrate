"""Python SDK for the Substrate sandbox platform.

    from substrate import Substrate

    client = Substrate("http://localhost:8080", "sk_...")
    sb = client.sandboxes.create(template_name="demo", external_user_id="user-42")
    r = sb.exec(["bash", "-lc", "make test"])
    print(r.exit_code, r.output)
    sb.destroy()
"""

from ._client import Exec, ExecResult, KeysAPI, Sandbox, SandboxesAPI, Substrate, TemplatesAPI
from ._errors import (APIError, AuthenticationError, ConflictError, ExecTimeoutError, NotFoundError,
                      PermissionDeniedError, QuotaExceededError, RateLimitError, SandboxError,
                      SandboxStartError, StreamProtocolError, SubstrateConnectionError, SubstrateError,
                      SubstrateTimeoutError, WaitTimeoutError)
from ._models import (DirEntry, ExecInfo, Invoice, InvoiceLine, LifecycleEvent, Listing, Port,
                      Snapshot, Template, UsageRow)
from ._version import __version__

__all__ = [
    "Substrate", "Sandbox", "SandboxesAPI", "TemplatesAPI", "KeysAPI", "Exec", "ExecResult",
    "SubstrateError", "APIError", "AuthenticationError", "PermissionDeniedError", "NotFoundError",
    "ConflictError", "QuotaExceededError", "RateLimitError", "SubstrateConnectionError",
    "SubstrateTimeoutError", "StreamProtocolError", "SandboxError", "SandboxStartError",
    "WaitTimeoutError", "ExecTimeoutError",
    "Template", "LifecycleEvent", "UsageRow", "Invoice", "InvoiceLine", "ExecInfo", "Port",
    "Snapshot", "DirEntry", "Listing", "__version__",
]
