"""Errors raised by workspace record operations.

Each error carries the API status and code the app-origin adapter returns.
Store-level callers can catch the base classes without matching messages.
"""

from __future__ import annotations


class BlockError(Exception):
    """Base class for a workspace record failure with a stable API projection."""

    status = 500
    code = "internal_error"
    message = "Easley could not complete this request."

    def __init__(self, detail: str | None = None) -> None:
        super().__init__(detail or self.message)


class MethodNotAllowed(BlockError):
    status = 405
    code = "method_not_allowed"
    message = "This method is not supported here."

    def __init__(self, allowed: tuple[str, ...]) -> None:
        super().__init__()
        self.allow = ", ".join(allowed)


class NotFound(BlockError):
    status = 404
    code = "not_found"
    message = "This record is not available."


class WorkspaceRecordInput(BlockError):
    status = 400
    code = "invalid_request"
    message = "Check the fields and try again."


class DirectoryInput(WorkspaceRecordInput):
    pass


class CRMInput(WorkspaceRecordInput):
    pass


class RevisionConflict(BlockError):
    status = 409
    code = "revision_conflict"
    message = "This record has changed. Reload it and try again."


class DirectoryConflict(RevisionConflict):
    pass


class CRMRevision(RevisionConflict):
    pass


class RequestConflict(BlockError):
    status = 409
    code = "request_conflict"
    message = "This request was already used for different details."


class CRMRequest(RequestConflict):
    pass


class DirectoryArchived(BlockError):
    status = 409
    code = "contact_archived"
    message = "This directory entry is archived."


ContactArchived = DirectoryArchived
