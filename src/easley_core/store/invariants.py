"""Read-only row invariants for supported core databases.

Validation reads through the typed models and reports only table and check
names. Callers should treat ``InvariantError`` as an invalid store.
"""

from __future__ import annotations

import json
import re
import unicodedata
from datetime import date

from sqlalchemy import func, literal, or_, select
from sqlalchemy.orm import Session

from .models import (
    App,
    AppAccessKey,
    AppRevision,
    CustomDomain,
    CustomDomainAddReceipt,
    CustomDomainAppSetup,
    CustomDomainConnection,
    CustomDomainGroup,
    CustomDomainHandoffCode,
    CustomDomainProbe,
    CustomDomainSession,
    HelpDeskEntry,
    HelpDeskTicket,
    OAuthApiAccessLink,
    OAuthApiAppKeyLink,
    OAuthApiHandoff,
    OAuthToken,
    PasswordResetRequest,
    PersonalWorkspaceAdmission,
    PublicationJournal,
    RemovedMember,
    SignupSetup,
    User,
    WaitlistSignup,
    Workspace,
    WorkspacePolicy,
)


class InvariantError(ValueError):
    """Stored rows are inconsistent with core invariants."""


def workspace_name_key(raw: str) -> str:
    """Return the NFKC-normalized, case-folded name claim key."""
    name = unicodedata.normalize("NFKC", raw)
    return unicodedata.normalize("NFKC", " ".join(name.split()).casefold())


_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
    r"(?:[.,](\d+))?(Z|[+-]\d{2}:\d{2})$"
)


def _timestamp_ns(value: str | None) -> int | None:
    """Parse a timestamp and return UTC nanoseconds."""
    if not isinstance(value, str):
        return None
    match = _TS_RE.fullmatch(value)
    if match is None:
        return None
    year, month, day, hour, minute, second = (
        int(match.group(index)) for index in range(1, 7)
    )
    try:
        ordinal = date(year, month, day).toordinal()
    except ValueError:
        return None
    if hour > 23 or minute > 59 or second > 59:
        return None
    fraction = (match.group(7) or "")[:9].ljust(9, "0")
    offset_text = match.group(8)
    offset_seconds = 0
    if offset_text != "Z":
        offset_hour = int(offset_text[1:3])
        offset_minute = int(offset_text[4:6])
        if offset_hour > 23 or offset_minute > 59:
            return None
        offset_seconds = (offset_hour * 60 + offset_minute) * 60
        if offset_text[0] == "-":
            offset_seconds = -offset_seconds
    seconds = ordinal * 86400 + hour * 3600 + minute * 60 + second
    return (seconds - offset_seconds) * 1_000_000_000 + int(fraction)


def _valid_optional_timestamp(value: str | None) -> bool:
    return value is None or (value != "" and _timestamp_ns(value) is not None)


def _fail(table: str, message: str) -> None:
    raise InvariantError(f"{table}: {message}")


def _count(session: Session, model, *conditions) -> int:
    statement = select(func.count()).select_from(model)
    if conditions:
        statement = statement.where(*conditions)
    return session.scalar(statement) or 0


def _verify_record_table(session: Session, table: str) -> None:
    quick = func.pragma_quick_check(literal(table)).table_valued("quick_check")
    result = session.execute(select(quick.c.quick_check)).first()
    if result is None or result[0] != "ok":
        _fail(table, "contains invalid records")

    foreign = func.pragma_foreign_key_check(literal(table)).table_valued(
        "table", "rowid", "parent", "fkid"
    )
    if session.execute(select(foreign.c["table"]).limit(1)).first() is not None:
        _fail(table, "contains invalid links")


_HEX_32_OR_64 = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")


def _validate_workspaces(session: Session) -> None:
    rows = session.execute(
        select(
            Workspace.id,
            Workspace.kind,
            Workspace.domain,
            Workspace.name,
            Workspace.owner_email,
            Workspace.plan,
            Workspace.name_key,
        )
    ).all()
    policies = {policy.workspace_id: policy for policy in session.scalars(select(WorkspacePolicy))}

    invalid_plan = sum(1 for row in rows if row.plan != "free")
    if invalid_plan:
        _fail("workspaces", f"plan has {invalid_plan} unsupported values")

    invalid_kind = sum(1 for row in rows if row.kind not in ("domain", "personal"))
    if invalid_kind:
        _fail("workspaces", f"kind has {invalid_kind} unsupported values")

    malformed_domain = sum(
        1
        for row in rows
        if row.kind == "domain"
        and (
            row.domain is None
            or row.domain == ""
            or row.name != row.domain
            or row.owner_email != ""
        )
    )
    if malformed_domain:
        _fail("workspaces", f"has {malformed_domain} malformed domain workspaces")

    malformed_personal = sum(
        1
        for row in rows
        if row.kind == "personal"
        and (
            row.domain is not None or row.name == ""
            or (
                (row.owner_email == "")
                != (row.id in policies and policies[row.id].scope in ("managed", "operator"))
            )
        )
    )
    if malformed_personal:
        _fail("workspaces", f"has {malformed_personal} malformed personal workspaces")

    malformed_admissions = _count(
        session,
        PersonalWorkspaceAdmission,
        or_(
            PersonalWorkspaceAdmission.email == "",
            PersonalWorkspaceAdmission.name == "",
        ),
    )
    if malformed_admissions:
        _fail(
            "personal_workspace_admissions",
            f"has {malformed_admissions} malformed rows",
        )

    admitted_domains = set()
    for row in rows:
        policy = policies.get(row.id)
        if policy is not None and row.kind != "personal" and policy.scope != "standard":
            _fail("workspace_policies", "domain workspaces require the standard policy scope")
        domain = policy.admitted_domain if policy is not None else row.domain
        if domain is not None:
            if domain in admitted_domains:
                _fail("workspace_policies", "has a duplicate admitted domain")
            admitted_domains.add(domain)
        if not isinstance(row.name, str) or row.name_key != workspace_name_key(
            row.name
        ):
            _fail(
                "workspaces.name_key",
                f"is inconsistent for workspace {row.id}",
            )


def _validate_waitlist(session: Session) -> None:
    allowed = ("", "build-apps", "it-security", "both")
    invalid = sum(
        1 for role in session.scalars(select(WaitlistSignup.role)) if role not in allowed
    )
    if invalid:
        _fail(
            "waitlist_signups.role",
            f"has {invalid} unsupported values",
        )


def _validate_apps(session: Session) -> None:
    invalid_team = _count(
        session,
        App,
        App.team_editing.is_not(None),
        App.team_editing.notin_((0, 1)),
    )
    if invalid_team:
        _fail("apps.team_editing", f"has {invalid_team} unsupported values")

    for table, column in (
        ("app_revisions", AppRevision.git_commit),
        ("publication_journal", PublicationJournal.git_commit),
    ):
        invalid = sum(
            1
            for value in session.scalars(select(column).where(column != ""))
            if not isinstance(value, str) or _HEX_32_OR_64.fullmatch(value) is None
        )
        if invalid:
            _fail(table, f"{column.key} has {invalid} unsupported values")


def _validate_signup_setups(session: Session) -> None:
    invalid = 0
    for setup in session.scalars(select(SignupSetup)):
        completed = setup.completed_at is not None
        has_workspace = setup.completed_workspace_id is not None
        has_user = setup.completed_user_id is not None
        if (not completed and (has_workspace or has_user)) or (
            completed and not (has_workspace and has_user)
        ):
            invalid += 1
    if invalid:
        _fail("signup_setups", f"has {invalid} malformed completion receipts")


def _validate_password_resets(session: Session) -> None:
    rows = session.execute(
        select(
            PasswordResetRequest.token_hash,
            PasswordResetRequest.email,
            PasswordResetRequest.credential_fingerprint,
            PasswordResetRequest.created_at,
            PasswordResetRequest.expires_at,
            PasswordResetRequest.consumed_at,
        )
    ).all()

    malformed = sum(
        1
        for row in rows
        if row.token_hash == ""
        or row.email == ""
        or not isinstance(row.credential_fingerprint, str)
        or _FINGERPRINT.fullmatch(row.credential_fingerprint) is None
    )
    if malformed:
        _fail("password_reset_requests", f"has {malformed} malformed rows")

    for row in rows:
        created = _timestamp_ns(row.created_at)
        expires = _timestamp_ns(row.expires_at)
        if created is None or expires is None or expires <= created:
            _fail(
                "password_reset_requests",
                "has invalid timestamp metadata",
            )
        if row.consumed_at is not None and (
            row.consumed_at == "" or _timestamp_ns(row.consumed_at) is None
        ):
            _fail(
                "password_reset_requests",
                "has invalid timestamp metadata",
            )


def _validate_api_handoffs(session: Session) -> None:
    handoffs = session.scalars(select(OAuthApiHandoff)).all()
    malformed_handoffs = sum(
        1
        for row in handoffs
        if not isinstance(row.code_hash, str)
        or _FINGERPRINT.fullmatch(row.code_hash) is None
        or not isinstance(row.scope, str)
        or row.scope == ""
    )
    if malformed_handoffs:
        _fail("oauth_api_handoffs", f"has {malformed_handoffs} malformed rows")

    for row in handoffs:
        created = _timestamp_ns(row.created_at)
        expires = _timestamp_ns(row.expires_at)
        if created is None or expires is None or expires <= created:
            _fail("oauth_api_handoffs", "has invalid timestamp metadata")
        if not _valid_optional_timestamp(row.consumed_at):
            _fail("oauth_api_handoffs", "has invalid timestamp metadata")
        if row.consumed_at is not None and _timestamp_ns(row.consumed_at) < created:
            _fail("oauth_api_handoffs", "has invalid timestamp metadata")
        parent = session.get(OAuthToken, row.parent_token_id)
        user = session.get(User, row.user_id)
        if (
            parent is None
            or user is None
            or parent.user_id != row.user_id
            or user.workspace_id != row.workspace_id
        ):
            _fail("oauth_api_handoffs", "has invalid parent or member links")

    for link in session.scalars(select(OAuthApiAccessLink)):
        if _timestamp_ns(link.created_at) is None:
            _fail("oauth_api_access_links", "has invalid timestamp metadata")
        if link.token_id == link.parent_token_id:
            _fail("oauth_api_access_links", "has a self-linked token")
        token = session.get(OAuthToken, link.token_id)
        parent = session.get(OAuthToken, link.parent_token_id)
        user = session.get(User, token.user_id) if token is not None else None
        if (
            token is None
            or parent is None
            or user is None
            or token.kind != "access"
            or parent.kind != "access"
            or token.user_id != parent.user_id
            or user.workspace_id != link.workspace_id
        ):
            _fail("oauth_api_access_links", "has invalid token links")

    for link in session.scalars(select(OAuthApiAppKeyLink)):
        if _timestamp_ns(link.created_at) is None:
            _fail("oauth_api_app_key_links", "has invalid timestamp metadata")
        if not isinstance(link.key_hash, str) or _FINGERPRINT.fullmatch(
            link.key_hash
        ) is None:
            _fail("oauth_api_app_key_links", "has a malformed key hash")
        key = session.scalar(
            select(AppAccessKey).where(AppAccessKey.key_hash == link.key_hash)
        )
        token = session.get(OAuthToken, link.token_id)
        access_link = session.get(OAuthApiAccessLink, link.token_id)
        if (
            key is None
            or token is None
            or access_link is None
            or token.kind != "access"
            or key.user_id != token.user_id
            or key.workspace_id != link.workspace_id
            or access_link.workspace_id != link.workspace_id
        ):
            _fail("oauth_api_app_key_links", "has invalid delegated key links")


def _validate_workspace_limits(session: Session) -> None:
    rows = session.execute(
        select(
            Workspace.app_limit,
            func.typeof(Workspace.app_limit),
            Workspace.member_limit,
            func.typeof(Workspace.member_limit),
            Workspace.limits_revision,
            func.typeof(Workspace.limits_revision),
        )
    ).all()
    for row in rows:
        if row.app_limit is not None and (
            row[1] != "integer" or row.app_limit <= 0
        ):
            _fail("workspaces", "has invalid workspace limits")
        if row.member_limit is not None and (
            row[3] != "integer" or row.member_limit <= 0
        ):
            _fail("workspaces", "has invalid workspace limits")
        if row[5] != "integer" or row.limits_revision < 0:
            _fail("workspaces", "has invalid workspace limits")


def _valid_custom_hostname(hostname: str) -> bool:
    if not isinstance(hostname, str):
        return False
    if hostname == "" or len(hostname) > 253 or hostname != hostname.lower():
        return False
    if hostname.endswith("."):
        return False
    for label in hostname.split("."):
        if (
            label == ""
            or len(label) > 63
            or label[0] == "-"
            or label[-1] == "-"
        ):
            return False
        if any(
            (char < "a" or char > "z")
            and (char < "0" or char > "9")
            and char != "-"
            for char in label
        ):
            return False
    return True


def _validate_custom_domains(session: Session) -> None:
    groups = session.scalars(select(CustomDomainGroup)).all()
    domains = session.scalars(select(CustomDomain)).all()
    sessions = session.scalars(select(CustomDomainSession)).all()
    handoffs = session.scalars(select(CustomDomainHandoffCode)).all()
    probes = session.scalars(select(CustomDomainProbe)).all()
    receipts = session.scalars(select(CustomDomainAddReceipt)).all()

    groups_by_id = {group.id: group for group in groups}
    domains_by_id = {domain.id: domain for domain in domains}
    apps = {
        app_id: workspace_id
        for app_id, workspace_id in session.execute(
            select(App.id, App.workspace_id)
        )
    }
    by_group: dict[str, list[CustomDomain]] = {}
    for domain in domains:
        by_group.setdefault(domain.group_id, []).append(domain)

    def invalid(label: str, count: int) -> None:
        if count:
            _fail("custom_domains", f"has {count} malformed rows ({label})")

    invalid(
        "hostname workspace mismatch",
        sum(
            1
            for domain in domains
            if (group := groups_by_id.get(domain.group_id)) is not None
            and domain.workspace_id != group.workspace_id
        ),
    )
    invalid(
        "app target workspace mismatch",
        sum(
            1
            for group in groups
            if group.app_id is not None
            and (workspace_id := apps.get(group.app_id)) is not None
            and workspace_id != group.workspace_id
        ),
    )
    invalid(
        "intent without app target",
        sum(1 for group in groups if group.intent != "none" and group.app_id is None),
    )
    invalid(
        "missing primary hostname",
        sum(
            1
            for group_domains in by_group.values()
            if sum(domain.role == "primary" for domain in group_domains) != 1
            or sum(domain.role == "www" for domain in group_domains) > 1
        ),
    )
    invalid(
        "registration without hostnames",
        sum(1 for group in groups if group.id not in by_group),
    )
    invalid(
        "partial verification",
        sum(
            1
            for group in groups
            if (
                group.verified_at is None
                and any(
                    domain.verified_at is not None
                    for domain in by_group.get(group.id, ())
                )
            )
            or (
                group.verified_at is not None
                and any(
                    domain.verified_at is None
                    for domain in by_group.get(group.id, ())
                )
            )
        ),
    )
    invalid(
        "verification actor mismatch",
        sum(
            1
            for group in groups
            if (group.verified_at is None) != (group.verified_by is None)
        ),
    )
    invalid(
        "hostname verification actor mismatch",
        sum(
            1
            for domain in domains
            if (domain.verified_at is None) != (domain.verified_by is None)
        ),
    )
    invalid(
        "provider state before verification",
        sum(
            1
            for domain in domains
            if (group := groups_by_id.get(domain.group_id)) is not None
            and group.verified_at is None
            and (
                domain.provider_hostname_id != ""
                or domain.provider_create_state != "none"
                or domain.provider_status != ""
                or domain.provider_ssl_status != ""
                or domain.provider_observed_at is not None
            )
        ),
    )
    invalid(
        "provider create state",
        sum(
            1
            for domain in domains
            if (
                domain.provider_create_state == "none"
                and (
                    domain.provider_create_started_at is not None
                    or domain.provider_create_generation != 0
                    or domain.provider_hostname_id != ""
                )
            )
            or (
                domain.provider_create_state in ("attempted", "ambiguous")
                and (
                    domain.provider_create_started_at is None
                    or domain.provider_create_generation == 0
                    or domain.provider_hostname_id != ""
                )
            )
            or (
                domain.provider_create_state == "owned"
                and domain.provider_hostname_id == ""
            )
            or (
                (group := groups_by_id.get(domain.group_id)) is not None
                and domain.provider_create_generation > group.generation
            )
        ),
    )
    invalid(
        "removed with live binding",
        sum(
            1
            for group in groups
            if group.removed_at is not None
            and (group.app_id is not None or group.intent != "none")
        ),
    )
    invalid(
        "cleanup lease mismatch",
        sum(
            1
            for group in groups
            if (group.cleanup_lease_owner == "")
            != (group.cleanup_lease_expires_at is None)
        ),
    )
    invalid(
        "reconcile lease mismatch",
        sum(
            1
            for domain in domains
            if (domain.reconcile_owner == "")
            != (domain.reconcile_lease_expires_at is None)
        ),
    )
    invalid(
        "empty sidecar app",
        sum(1 for row in (*sessions, *handoffs, *probes) if row.app_id == ""),
    )
    invalid(
        "session generation ahead",
        sum(
            1
            for row in sessions
            if (group := groups_by_id.get(row.group_id)) is not None
            and row.generation > group.generation
        ),
    )
    invalid(
        "handoff generation ahead",
        sum(
            1
            for row in handoffs
            if (group := groups_by_id.get(row.group_id)) is not None
            and row.generation > group.generation
        ),
    )
    invalid(
        "add receipt request id",
        sum(1 for receipt in receipts if receipt.request_id == ""),
    )
    invalid(
        "add receipt fingerprint",
        sum(
            1
            for receipt in receipts
            if not isinstance(receipt.fingerprint, str)
            or _FINGERPRINT.fullmatch(receipt.fingerprint) is None
        ),
    )
    invalid(
        "add receipt terminal shape",
        sum(
            1
            for receipt in receipts
            if (receipt.group_id is None) == (receipt.terminal_at is None)
        ),
    )
    invalid(
        "add receipt group mismatch",
        sum(
            1
            for receipt in receipts
            if (group := groups_by_id.get(receipt.group_id)) is not None
            and (
                receipt.workspace_id != group.workspace_id
                or receipt.actor_id != group.actor_id
            )
        ),
    )
    invalid(
        "removed without cleanup",
        sum(
            1
            for group in groups
            if group.removed_at is not None and group.cleanup_state == "none"
        ),
    )
    invalid(
        "cleanup without removal",
        sum(
            1
            for group in groups
            if group.cleanup_state == "pending" and group.removed_at is None
        ),
    )
    invalid("empty claim", sum(1 for group in groups if group.claim_value == ""))
    invalid(
        "dns provider",
        sum(
            1
            for group in groups
            if group.dns_provider not in ("cloudflare", "other", "unsure")
        ),
    )
    invalid("empty hostname", sum(1 for domain in domains if domain.hostname == ""))
    invalid(
        "serving generation ahead",
        sum(
            1
            for domain in domains
            if (group := groups_by_id.get(domain.group_id)) is not None
            and domain.serving_evidence_generation > group.generation
        ),
    )
    invalid(
        "session hostname mismatch",
        sum(
            1
            for row in sessions
            if (domain := domains_by_id.get(row.domain_id)) is not None
            and (
                row.group_id != domain.group_id
                or row.workspace_id != domain.workspace_id
                or row.hostname != domain.hostname
            )
        ),
    )
    invalid(
        "handoff hostname mismatch",
        sum(
            1
            for row in handoffs
            if (domain := domains_by_id.get(row.domain_id)) is not None
            and (
                row.group_id != domain.group_id
                or row.workspace_id != domain.workspace_id
                or row.hostname != domain.hostname
            )
        ),
    )
    invalid(
        "probe binding mismatch",
        sum(
            1
            for row in probes
            if (domain := domains_by_id.get(row.domain_id)) is not None
            and (
                row.group_id != domain.group_id
                or row.hostname != domain.hostname
            )
        ),
    )
    invalid(
        "probe generation ahead",
        sum(
            1
            for row in probes
            if (group := groups_by_id.get(row.group_id)) is not None
            and row.generation > group.generation
        ),
    )
    invalid(
        "malformed probe hash",
        sum(
            1
            for row in probes
            if not isinstance(row.nonce_hash, str)
            or _FINGERPRINT.fullmatch(row.nonce_hash) is None
        ),
    )

    for domain in domains:
        if not _valid_custom_hostname(domain.hostname):
            _fail("custom_domains", "has a non-normalized hostname")

    for group in groups:
        created = _timestamp_ns(group.created_at)
        draft = _timestamp_ns(group.draft_expires_at)
        if created is None or draft is None or draft <= created:
            _fail("custom_domain_groups", "has invalid timestamp metadata")
        if not _valid_optional_timestamp(group.verified_at):
            _fail("custom_domain_groups", "has invalid verified_at")
        if not _valid_optional_timestamp(group.removed_at):
            _fail("custom_domain_groups", "has invalid removed_at")

    for domain in domains:
        if _timestamp_ns(domain.created_at) is None:
            _fail("custom_domains", "has invalid timestamp metadata")
        if not (
            _valid_optional_timestamp(domain.provider_observed_at)
            and _valid_optional_timestamp(domain.reconcile_lease_expires_at)
            and _valid_optional_timestamp(domain.serving_evidence_at)
        ):
            _fail("custom_domains", "has invalid timestamp metadata")

    for probe in probes:
        created = _timestamp_ns(probe.created_at)
        expires = _timestamp_ns(probe.expires_at)
        if created is None or expires is None or expires <= created:
            _fail("custom_domain_probes", "has invalid timestamp metadata")

    for receipt in receipts:
        if _timestamp_ns(receipt.created_at) is None:
            _fail(
                "custom_domain_add_receipts",
                "has invalid timestamp metadata",
            )
        if not _valid_optional_timestamp(receipt.terminal_at):
            _fail(
                "custom_domain_add_receipts",
                "has invalid timestamp metadata",
            )

    for domain in domains:
        encoded = domain.validation_json
        if encoded == "":
            continue
        try:
            decoded = json.loads(encoded)
        except (TypeError, ValueError):
            _fail("custom_domains", "validation_json is malformed")
        if decoded is None:
            continue
        if not isinstance(decoded, list):
            _fail("custom_domains", "validation_json is malformed")
        for record in decoded:
            if not isinstance(record, dict):
                _fail("custom_domains", "validation_json is malformed")
            for key in ("purpose", "type", "name", "value"):
                value = record.get(key)
                if value is not None and not isinstance(value, str):
                    _fail("custom_domains", "validation_json is malformed")


def _validate_help_desk(session: Session) -> None:
    _verify_record_table(session, "help_desk_tickets")
    _verify_record_table(session, "help_desk_entries")

    has_first_message = (
        select(HelpDeskEntry.workspace_id)
        .where(
            HelpDeskEntry.workspace_id == HelpDeskTicket.workspace_id,
            HelpDeskEntry.ticket_id == HelpDeskTicket.id,
            HelpDeskEntry.sequence == 1,
            HelpDeskEntry.author_id == HelpDeskTicket.creator_id,
        )
        .exists()
    )
    missing_first_message = (
        select(HelpDeskTicket.id).where(~has_first_message).exists()
    )
    entry_beyond_revision = (
        select(HelpDeskEntry.sequence)
        .join(
            HelpDeskTicket,
            (HelpDeskEntry.workspace_id == HelpDeskTicket.workspace_id)
            & (HelpDeskEntry.ticket_id == HelpDeskTicket.id),
        )
        .where(HelpDeskEntry.sequence > HelpDeskTicket.revision)
        .exists()
    )
    if session.scalar(select(or_(missing_first_message, entry_beyond_revision))):
        _fail("help_desk_tickets", "contains invalid threads")


def validate_rows(session: Session) -> None:
    """Raise ``InvariantError`` when stored rows violate core rules."""
    _validate_workspaces(session)
    _validate_waitlist(session)
    _validate_apps(session)
    _validate_signup_setups(session)
    _validate_password_resets(session)
    _validate_custom_domains(session)
    for setup in session.scalars(select(CustomDomainAppSetup)):
        if (
            not _valid_custom_hostname(setup.zone)
            or (setup.previous_cname and not _valid_custom_hostname(setup.previous_cname))
            or not _valid_optional_timestamp(setup.checked_at)
            or setup.ready_mail_generation < 0
        ):
            _fail("custom_domain_app_setups", "has invalid DNS or notification metadata")
    ahead_of_binding = session.scalar(
        select(CustomDomainConnection.domain_id)
        .join(CustomDomain, CustomDomain.id == CustomDomainConnection.domain_id)
        .join(CustomDomainGroup, CustomDomainGroup.id == CustomDomain.group_id)
        .where(CustomDomainConnection.connected_generation > CustomDomainGroup.generation)
        .limit(1)
    )
    if ahead_of_binding is not None:
        _fail("custom_domain_connections", "has a connection ahead of its binding generation")
    for timestamp in session.scalars(select(RemovedMember.removed_at)):
        if _timestamp_ns(timestamp) is None:
            _fail("removed_members", "has an invalid removal timestamp")
    removed_owner = session.scalar(
        select(RemovedMember.user_id)
        .join(User, User.id == RemovedMember.user_id)
        .join(Workspace, Workspace.id == RemovedMember.workspace_id)
        .where(User.email == Workspace.owner_email)
        .limit(1)
    )
    removed_creator = session.scalar(
        select(App.id)
        .join(RemovedMember, RemovedMember.user_id == App.creator_id)
        .where(App.deleted_at.is_(None))
        .limit(1)
    )
    if removed_owner is not None or removed_creator is not None:
        _fail("removed_members", "has a removed member who still owns a workspace or app")
    _verify_record_table(session, "directory_entries")
    _validate_help_desk(session)
    _verify_record_table(session, "crm_deals")
    _validate_workspace_limits(session)
    _validate_api_handoffs(session)
