import pytest

from easley_core.audit import project_history
from easley_core.store.models import WorkspaceAdminEvent


def test_audit_projection_keeps_legacy_attribution_and_masks_external_actor():
    event = WorkspaceAdminEvent(
        id=1, workspace_id=1, actor_id=2, action="hosting_changed",
        created_at="2026-12-01T00:00:00Z", detail="Custom domains enabled",
    )
    owner = project_history(event, "Installation administrator")
    admin = project_history(event, "admin@example.com")
    assert owner["actor_id"] is None
    assert owner["actor_email"] == "Installation administrator"
    assert admin["actor_id"] == 2 and admin["actor_email"] == "admin@example.com"
    assert owner["detail"] == admin["detail"] == event.detail
    assert owner["outcome"] == "accepted" and owner["source"] == "unknown"
    event.action = "domain_verified_automatically"
    system = project_history(event, "member@example.com")
    assert system["actor_id"] is system["actor_email"] is None
    assert system["actor_type"] == system["source"] == "system"
    assert system["subject_user_id"] == 2


@pytest.mark.parametrize("detail", [
    "easley-audit:invalid-private-payload",
    'easley-audit:{"version":2,"detail":"private payload"}',
])
def test_audit_projection_handles_unsupported_event_details(detail):
    event = WorkspaceAdminEvent(
        id=1, workspace_id=1, actor_id=2, action="sign_in",
        created_at="2026-12-01T00:00:00Z", detail=detail,
    )
    projected = project_history(event, "member@example.com")
    assert projected["detail"] == ""
    assert projected["actor_id"] is projected["actor_email"] is None
    assert projected["actor_type"] == projected["outcome"] == "unknown"


def test_audit_projection_only_exposes_recognized_fields():
    event = WorkspaceAdminEvent(
        id=1, workspace_id=1, actor_id=2, action="app_visibility_changed",
        created_at="2026-12-01T00:00:00Z",
        detail=(
            'easley-audit:{"version":1,"source":"api","detail":"Made private",'
            '"actor_id":9,"payload":"internal data","after":{"public":false,"extra":"secret"}}'
        ),
    )
    projected = project_history(event, "member@example.com")
    assert projected["source"] == "api"
    assert projected["detail"] == "Made private"
    assert projected["actor_id"] == 2
    assert projected["after"] == {"public": False}
    assert "payload" not in projected
