"""
Media exceptions - All media-related error types.
"""

from typing import Optional


class MediaError(Exception):
    """Base exception for all media errors."""

    pass


class MediaRateLimitError(MediaError):
    """An upload/thumbnail budget is exhausted.

    Carries the retry hint so the HTTP layer can answer with a real ``429``
    (plus ``Retry-After``) instead of the generic ``500`` an unclassified
    ``MediaError`` produced.
    """

    def __init__(self, message: str, retry_after_seconds: float = 60.0):
        super().__init__(message)
        self.retry_after_seconds = float(retry_after_seconds)


class FileNotFoundError(MediaError):
    """File does not exist."""

    pass


class FileUploadError(MediaError):
    """File upload failed."""

    def __init__(self, message: str, filename: Optional[str] = None):
        super().__init__(message)
        self.filename = filename


class StorageQuotaExceededError(FileUploadError):
    """The upload would exceed the user's total storage allowance."""

    def __init__(
        self,
        message: str,
        *,
        used_bytes: int = 0,
        limit_bytes: int = 0,
        requested_bytes: int = 0,
    ):
        super().__init__(message)
        self.used_bytes = int(used_bytes)
        self.limit_bytes = int(limit_bytes)
        self.requested_bytes = int(requested_bytes)


class FileSizeError(MediaError):
    """File exceeds size limit."""

    def __init__(self, message: str, max_size: int, actual_size: int):
        super().__init__(message)
        self.max_size = max_size
        self.actual_size = actual_size


class FileTypeError(MediaError):
    """File type not allowed."""

    def __init__(
        self,
        message: str,
        content_type: Optional[str] = None,
        allowed_types: Optional[list] = None,
    ):
        super().__init__(message)
        self.content_type = content_type
        self.allowed_types = allowed_types or []


class StorageError(MediaError):
    """Storage backend error."""

    def __init__(self, message: str, backend: Optional[str] = None):
        super().__init__(message)
        self.backend = backend


class StorageConnectionError(StorageError):
    """Failed to connect to storage backend."""

    pass


class StorageWriteError(StorageError):
    """Failed to write to storage."""

    pass


class StorageReadError(StorageError):
    """Failed to read from storage."""

    pass


class StorageDeleteError(StorageError):
    """Failed to delete from storage."""

    pass


class ImageProcessingError(MediaError):
    """Image processing failed."""

    def __init__(self, message: str, operation: Optional[str] = None):
        super().__init__(message)
        self.operation = operation


class VideoProcessingError(MediaError):
    """Video processing failed."""

    def __init__(self, message: str, operation: Optional[str] = None):
        super().__init__(message)
        self.operation = operation


class SigningError(MediaError):
    """URL signing failed."""

    pass


class SignatureExpiredError(MediaError):
    """Signed URL has expired."""

    pass


class SignatureInvalidError(MediaError):
    """Signature verification failed."""

    pass


class ProxyError(MediaError):
    """External URL proxy error."""

    def __init__(self, message: str, url: Optional[str] = None):
        super().__init__(message)
        self.url = url


class ProxyFetchError(ProxyError):
    """Failed to fetch external URL."""

    pass


class ProxyCacheError(ProxyError):
    """Failed to cache proxied content."""

    pass


class ScannerError(MediaError):
    """Malware scanner error."""

    pass


class MalwareDetectedError(MediaError):
    """Malware detected in file."""

    def __init__(self, message: str, threat_name: Optional[str] = None):
        super().__init__(message)
        self.threat_name = threat_name


class ScannerUnavailableError(ScannerError):
    """Scanner service unavailable."""

    pass


class PermissionDeniedError(MediaError):
    """User does not have permission to perform this action."""

    pass
