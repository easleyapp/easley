"""Document metadata and shared page chrome."""

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Alternate:
    """One hreflang alternate for a homepage URL."""

    hreflang: str
    url: str


@dataclass(slots=True)
class LanguageLink:
    """One header language switch."""

    label: str
    lang: str
    url: str
    active: bool = False


@dataclass(slots=True)
class PageChrome:
    """Document metadata and shared header presentation for every page.

    ``marketing_path`` selects the compact marketing header and footer for a
    public page. ``asset_base_url`` and ``home_url`` point app-origin error
    pages at the control host. ``account_email`` adds signed-in controls;
    ``is_dashboard`` suppresses the shared Dashboard link on the dashboard.
    """

    lang: str = ""
    title: str = ""
    description: str = ""
    canonical_url: str = ""
    alternates: list[Alternate] = field(default_factory=list)
    language_links: list[LanguageLink] = field(default_factory=list)
    language_nav_label: str = ""
    public_header: bool = False
    marketing_path: str = ""
    own_header: bool = False
    full_bleed: bool = False
    asset_base_url: str = ""
    home_url: str = ""
    account_email: str = ""
    account_is_admin: bool = False
    account_csrf_token: str = ""
    is_dashboard: bool = False
    signed_in: bool = False
    no_index: bool = False
    signup_enabled: bool = True
