"""N1 control, N3 reports. OpenAPI xuất trực tiếp từ routers."""
from shared.models import ErrorResponse

ERROR_RESPONSES = {
    401: {"model": ErrorResponse, "description": "UNAUTHENTICATED"},
    403: {"model": ErrorResponse, "description": "FORBIDDEN_OR_CSRF"},
    404: {"model": ErrorResponse, "description": "NOT_FOUND_OR_OUT_OF_SCOPE"},
    409: {"model": ErrorResponse, "description": "CONFLICT_OR_STALE_GENERATION"},
    410: {"model": ErrorResponse, "description": "REVOKED_OR_PURGED"},
    422: {"model": ErrorResponse, "description": "VALIDATION_ERROR"},
    429: {"model": ErrorResponse, "description": "RATE_LIMITED"},
    501: {"model": ErrorResponse, "description": "NOT_IMPLEMENTED"},
    503: {"model": ErrorResponse, "description": "SERVICE_UNAVAILABLE"},
}
