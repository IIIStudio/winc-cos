"""Error types shared by the plugin modules."""

from __future__ import annotations


class PluginError(Exception):
    """Base class for expected, user-facing errors."""


class ConfigError(PluginError):
    """Settings, credentials or workspace configuration are invalid."""


class ScanError(PluginError):
    """The workspace could not be scanned safely."""


class StateError(PluginError):
    """A local or remote manifest is missing, corrupt or not usable."""


class LockBusyError(PluginError):
    """Another upload holds the local lock for this workspace and target."""


class OperationCanceled(Exception):
    """The user canceled the current upload."""


class FileChangedError(Exception):
    """A file changed or vanished between scanning and uploading."""


class CosError(Exception):
    """A COS request failed.

    ``retryable`` marks transient failures (network, throttling, 5xx).
    ``fatal`` marks credentials, permissions or bucket configuration errors
    that must stop scheduling further operations.
    """

    def __init__(
        self,
        message,
        *,
        code="",
        status=None,
        request_id=None,
        retryable=False,
        fatal=False,
    ):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status
        self.request_id = request_id
        self.retryable = retryable
        self.fatal = fatal


class CosVerificationError(CosError):
    """The object stored in COS did not match the content that was sent."""

    def __init__(self, message, **kwargs):
        kwargs.setdefault("retryable", True)
        super().__init__(message, **kwargs)


class CosNetworkError(CosError):
    """A network or TLS failure while talking to COS."""

    def __init__(self, message, **kwargs):
        kwargs.setdefault("retryable", True)
        kwargs.setdefault("fatal", False)
        super().__init__(message, **kwargs)


class CosProtocolError(CosError):
    """COS returned a malformed or unexpected response."""
