"""Stable CLI failures and exit-code classification."""

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2
EXIT_AUTH = 3
EXIT_VALIDATION = 4
EXIT_CONFLICT = 5
EXIT_LIMIT = 6
EXIT_TIMEOUT = 7
EXIT_NOT_FOUND = 8


class CliError(Exception):
    """A failure with a stable machine-readable code."""

    code = "cli_error"

    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        if code is not None:
            self.code = code


class UsageError(CliError):
    code = "usage"


class LoginRequired(CliError):
    code = "login_required"


class LoginTimeout(CliError):
    code = "login_timeout"


class SourceChanged(CliError):
    code = "source_changed"


class WaitTimeout(CliError):
    code = "wait_timeout"


class ServingVersionMismatch(CliError):
    code = "serving_version_mismatch"

    def __init__(self, expected_version: int, serving_version: int):
        self.expected_version = expected_version
        self.serving_version = serving_version
        if serving_version > 0:
            message = (
                f"expected version {expected_version} to be serving, but"
                f" version {serving_version} is serving"
            )
        else:
            message = (
                f"expected version {expected_version} to be serving, but no"
                " serving release is verified"
            )
        super().__init__(message)


class OperationFailure(CliError):
    code = "operation_failed"

    def __init__(self, operation_id: int, state: str, detail: str = ""):
        self.operation_id = operation_id
        self.state = state
        self.detail = detail
        message = f"operation {operation_id} {state}"
        if detail:
            message += f": {detail}"
        super().__init__(message)


class ValidationFailure(CliError):
    code = "validation_failed"

    def __init__(self, issues: list[dict]):
        self.issues = issues
        if not issues:
            message = "the server rejected the staged source"
        else:
            parts = ["the server rejected the staged source"]
            for issue in issues[:10]:
                prefix = f"{issue['path']}: " if issue.get("path") else ""
                parts.append(prefix + str(issue.get("message", "")))
            if len(issues) > 10:
                parts.append("...")
            message = "; ".join(parts)
        super().__init__(message)


class InventoryError(CliError):
    """A local source-validation failure."""

    def __init__(self, kind: str, path: str, message: str):
        self.kind = kind
        self.path = path
        self.code = kind
        text = f"{path}: {message}" if path else message
        super().__init__(text)
