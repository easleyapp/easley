"""Render Easley's HTML pages with autoescaped Jinja templates.

Handlers supply page data from :mod:`easley_core.web.context`. The renderer
applies defaults and selects the page title and layout.
"""

from dataclasses import dataclass, fields
from importlib.resources import files
from pathlib import Path
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from .assets import asset_version
from .context import (
    ActivityData,
    AdminData,
    AdminLoginData,
    AdminMemberRemoveData,
    AdminWorkspaceData,
    AppDomainStartData,
    CheckEmailData,
    ConnectData,
    ConnectionRecoveryData,
    ConsentData,
    DeleteConfirmData,
    DomainDetailData,
    DomainsListData,
    ErrorData,
    HistoryData,
    HomeData,
    HomepageData,
    InviteData,
    LinkPageData,
    NotAllowedData,
    PageChrome,
    PasswordResetData,
    PasswordResetLinkData,
    SignInData,
    SignupCheckEmailData,
    SignupErrorData,
    SignupLinkData,
    SignupSetupData,
    SignupStartData,
    SiteNotFoundData,
    WorkspaceMembersData,
    homepage_en_chrome,
    homepage_ja_chrome,
)
from .homepage import (
    HOMEPAGE_DEMO_EN,
    HOMEPAGE_DEMO_JA,
    HOMEPAGE_EN_FAQ,
    HOMEPAGE_JA_FAQ,
    Locale,
    homepage_faq_json,
)

_GITHUB_URL = "https://github.com/easleyapp/easley"

LANDING_PREVIEW_TITLE = "Build apps with AI. Run them on Easley."
LANDING_PREVIEW_DESCRIPTION = (
    "Start with Customers or bring your own app. Tell your AI what to change "
    "and run the app in your team’s private Easley workspace."
)


def _urlquery(value: str) -> str:
    return quote(value, safe="")


@dataclass(frozen=True, slots=True)
class ProductPage:
    """A public product page and its search metadata."""

    path: str
    title: str
    description: str
    template: str
    marketing: bool = False


PRICING_PAGE = ProductPage(
    path="/pricing",
    title="Pricing — Easley",
    description=(
        "Compare Easley plans. Host three apps for up to three workspace members "
        "on Free, during and after beta. Team and Enterprise are coming soon."
    ),
    template="pricing.html",
    marketing=True,
)

COMPARISON_PAGE = ProductPage(
    path="/chatgpt-sites-and-claude-artifacts",
    title="Easley vs ChatGPT Sites and Claude Artifacts",
    description=(
        "Compare Easley, ChatGPT Sites and Claude Artifacts. Build and host apps "
        "with your choice of AI, starting from a ready-made app or your own code."
    ),
    template="comparison.html",
    marketing=True,
)

IT_PAGE = ProductPage(
    path="/it",
    title="Easley for IT and security teams",
    description=(
        "See how Easley handles workspace access, hosting and source history "
        "for the apps your team builds."
    ),
    template="it.html",
    marketing=True,
)

WORKFLOWS_PAGE = ProductPage(
    path="/ai-agent-workflows",
    title="Build team workflows with your AI agent — Easley",
    description=(
        "Shape workflows with your team and build connected apps with your AI "
        "agent. See how a bike shop turns scattered bookings and repair notes "
        "into a shared workflow on Easley."
    ),
    template="workflows.html",
    marketing=True,
)


@dataclass(slots=True)
class ProductPageData:
    """Public navigation and document metadata for a product page."""

    chrome: PageChrome
    signed_in: bool = False
    signup_enabled: bool = True


class Renderer:
    """Render every page from the packaged templates.

    The renderer is stateless after construction and safe to reuse across
    requests. Template errors raise Jinja exceptions instead of returning a
    partial page.
    """

    def __init__(
        self,
        template_directory: Path | None = None,
        *,
        source_url: str = "",
        install_guide_url: str = "",
    ) -> None:
        """Initialize the renderer with the operator's validated release links."""
        if template_directory is None:
            template_directory = Path(str(files(__package__).joinpath("templates")))
        self._environment = Environment(
            loader=FileSystemLoader(str(template_directory)),
            autoescape=select_autoescape(("html", "xml")),
            undefined=StrictUndefined,
            keep_trailing_newline=True,
        )
        self._environment.filters["urlquery"] = _urlquery
        self._environment.globals["asset_version"] = asset_version()
        self._environment.globals["github_url"] = _GITHUB_URL
        self._environment.globals["source_url"] = source_url
        self._environment.globals["install_guide_url"] = (
            install_guide_url or f"{_GITHUB_URL}/blob/main/RUNBOOK.md"
        )

    def render(self, template: str, data: object) -> str:
        """Render one page template from a context dataclass."""
        context: dict[str, object] = {
            item.name: getattr(data, item.name) for item in fields(data)
        }
        context["page"] = data
        context["chrome"] = getattr(data, "chrome", PageChrome())
        return self._environment.get_template(template).render(**context)

    # --- Public homepages -------------------------------------------------

    def homepage_en(self, data: HomepageData | None = None) -> str:
        """Render the English homepage, filling static content."""
        return self._homepage("en", data)

    def homepage_ja(self, data: HomepageData | None = None) -> str:
        """Render the Japanese homepage, filling static content."""
        return self._homepage("ja", data)

    def _homepage(self, locale: Locale, data: HomepageData | None) -> str:
        page = data if data is not None else HomepageData()
        if not page.chrome.title:
            page.chrome = (
                homepage_en_chrome() if locale == "en" else homepage_ja_chrome()
            )
        if not page.faq:
            page.faq = list(HOMEPAGE_EN_FAQ if locale == "en" else HOMEPAGE_JA_FAQ)
        if not page.faq_json:
            page.faq_json = homepage_faq_json(tuple(page.faq))
        if page.demo is None:
            page.demo = HOMEPAGE_DEMO_EN if locale == "en" else HOMEPAGE_DEMO_JA
        page.chrome.signed_in = page.signed_in
        page.chrome.signup_enabled = page.signup_enabled
        return self.render("homepage.html", page)

    def marketing_home(
        self,
        base_url: str = "",
        csrf_token: str = "",
        signed_in: bool = False,
        signup_enabled: bool = True,
    ) -> str:
        """Render the English homepage using the configured canonical origin."""
        chrome = homepage_en_chrome(base_url)
        chrome.marketing_path = "/"
        chrome.public_header = False
        chrome.title = LANDING_PREVIEW_TITLE
        chrome.description = LANDING_PREVIEW_DESCRIPTION
        chrome.signed_in = signed_in
        chrome.signup_enabled = signup_enabled
        return self.render(
            "landing_preview.html",
            HomepageData(
                chrome=chrome, csrf_token=csrf_token, signup_enabled=signup_enabled
            ),
        )

    def landing_preview(
        self, signed_in: bool = False, signup_enabled: bool = True
    ) -> str:
        """Render the English landing preview at ``/new/``."""
        return self.render(
            "landing_preview.html",
            HomepageData(
                chrome=PageChrome(
                    lang="en",
                    title=LANDING_PREVIEW_TITLE,
                    description=LANDING_PREVIEW_DESCRIPTION,
                    marketing_path="/new/",
                    full_bleed=True,
                    signed_in=signed_in,
                    no_index=True,
                    signup_enabled=signup_enabled,
                ),
                signup_enabled=signup_enabled,
            ),
        )

    def product_page(
        self,
        page: ProductPage,
        base_url: str = "",
        signed_in: bool = False,
        signup_enabled: bool = True,
    ) -> str:
        """Render a public product page with a configured canonical origin."""
        chrome = PageChrome(
            lang="en",
            title=page.title,
            description=page.description,
            public_header=not page.marketing,
            signed_in=signed_in,
            signup_enabled=signup_enabled,
        )
        if page.marketing:
            chrome.marketing_path = page.path
            chrome.full_bleed = True
        if base_url:
            chrome.canonical_url = base_url.rstrip("/") + page.path
        return self.render(
            page.template,
            ProductPageData(
                chrome=chrome,
                signed_in=signed_in,
                signup_enabled=signup_enabled,
            ),
        )

    def sitemap(self, base_url: str) -> str:
        """Render the public control pages using the configured origin."""
        base = base_url.rstrip("/")
        return self._environment.get_template("sitemap.xml").render(
            urls=[
                base + "/",
                base + "/ja",
                base + PRICING_PAGE.path,
                base + COMPARISON_PAGE.path,
                base + WORKFLOWS_PAGE.path,
                base + IT_PAGE.path,
                base + "/connect",
            ]
        )

    # --- Identity pages ---------------------------------------------------

    def sign_in(self, data: SignInData) -> str:
        return self.render("sign_in.html", data)

    def signup_start(self, data: SignupStartData) -> str:
        data.chrome.title = "Create your Easley workspace — Easley"
        return self.render("signup_start.html", data)

    def signup_check_email(self, data: SignupCheckEmailData) -> str:
        data.chrome.title = "Check your email — Easley"
        return self.render("signup_check_email.html", data)

    def signup_link(self, data: SignupLinkData) -> str:
        data.chrome.title = "Confirm your signup — Easley"
        return self.render("signup_link.html", data)

    def signup_setup(self, data: SignupSetupData) -> str:
        data.chrome.title = "Name your workspace — Easley"
        return self.render("signup_setup.html", data)

    def signup_error(self, data: SignupErrorData) -> str:
        data.chrome.title = "Signup — Easley"
        return self.render("signup_error.html", data)

    def password_reset(self, data: PasswordResetData) -> str:
        data.chrome.title = "Reset your password — Easley"
        return self.render("password_reset.html", data)

    def password_reset_link(self, data: PasswordResetLinkData) -> str:
        data.chrome.title = "Choose a new password — Easley"
        return self.render("password_reset_link.html", data)

    def invite(self, data: InviteData) -> str:
        data.chrome.title = "Your Easley invitation — Easley"
        return self.render("invite.html", data)

    def check_email(self, data: CheckEmailData) -> str:
        return self.render("check_email.html", data)

    def link_page(self, data: LinkPageData) -> str:
        return self.render("link_page.html", data)

    # --- Dashboard --------------------------------------------------------

    def home(self, data: HomeData) -> str:
        data.chrome.account_email = data.email
        data.chrome.account_is_admin = data.is_admin
        data.chrome.account_csrf_token = data.csrf_token
        data.chrome.is_dashboard = True
        data.chrome.signed_in = True
        return self.render("home.html", data)

    def activity(self, data: ActivityData) -> str:
        data.chrome.title = "Activity Log — Easley"
        data.chrome.signed_in = True
        return self.render("activity.html", data)

    def workspace_members(self, data: WorkspaceMembersData) -> str:
        data.chrome.title = f"Members — {data.workspace_name} — Easley"
        data.chrome.signed_in = True
        return self.render("workspace_members.html", data)

    def workspace_domains(self, data: DomainsListData) -> str:
        data.chrome.title = f"Domains — {data.workspace_name} — Easley"
        data.chrome.signed_in = True
        data.chrome.no_index = True
        return self.render("workspace_domains.html", data)

    def workspace_domain(self, data: DomainDetailData) -> str:
        data.chrome.title = f"{data.primary} — Domains — Easley"
        data.chrome.signed_in = True
        data.chrome.no_index = True
        return self.render("workspace_domain.html", data)

    def app_domain_start(self, data: AppDomainStartData) -> str:
        data.chrome.title = "Use your own domain — Easley"
        data.chrome.no_index = True
        return self.render("app_domain_start.html", data)

    def app_domain_steps(self, data: DomainDetailData) -> str:
        data.chrome.title = f"{data.primary} — Domains — Easley"
        data.chrome.no_index = True
        return self.render("app_domain_steps.html", data)

    def connect(self, data: ConnectData) -> str:
        if not data.chrome.title:
            data.chrome.title = "Connect your AI to Easley — Easley"
        if not data.chrome.description:
            data.chrome.description = (
                "Add Easley to your AI client, approve access, and start building "
                "apps for your team."
            )
        return self.render("connect.html", data)

    def connection_recovery(self, data: ConnectionRecoveryData) -> str:
        if not data.chrome.title:
            data.chrome.title = "Connection request — Easley"
        return self.render("connection_recovery.html", data)

    def delete_confirm(self, data: DeleteConfirmData) -> str:
        return self.render("delete_confirm.html", data)

    def history(self, data: HistoryData) -> str:
        data.chrome.title = f"{data.name} history — Easley"
        data.chrome.signed_in = True
        return self.render("history.html", data)

    def not_allowed(self, data: NotAllowedData) -> str:
        return self.render("not_allowed.html", data)

    def consent(self, data: ConsentData) -> str:
        if not data.chrome.title:
            if data.client_name:
                data.chrome.title = f"Approve {data.client_name} connection — Easley"
            else:
                data.chrome.title = "Approve connection — Easley"
        return self.render("consent.html", data)

    def site_not_found(self, home_url: str) -> str:
        base = home_url.rstrip("/")
        return self.render(
            "site_not_found.html",
            SiteNotFoundData(
                chrome=PageChrome(asset_base_url=base, home_url=base),
                home_url=home_url,
            ),
        )

    def error(self, message: str, home_url: str) -> str:
        base = home_url.rstrip("/")
        return self.render(
            "error.html",
            ErrorData(
                chrome=PageChrome(asset_base_url=base, home_url=base),
                message=message,
                home_url=home_url,
            ),
        )

    # --- Administration ---------------------------------------------------

    def admin(self, data: AdminData) -> str:
        data.chrome.title = "Admin — Easley"
        return self.render("admin.html", data)

    def admin_workspace(self, data: AdminWorkspaceData) -> str:
        data.chrome.title = f"{data.workspace.name} — Admin — Easley"
        data.chrome.signed_in = True
        return self.render("admin_workspace.html", data)

    def admin_member_remove(self, data: AdminMemberRemoveData) -> str:
        data.chrome.title = "Remove member — Admin — Easley"
        data.chrome.signed_in = True
        return self.render("admin_member_remove.html", data)

    def admin_login(self, data: AdminLoginData) -> str:
        data.chrome = PageChrome(
            lang="en", title="Admin sign in — Easley", own_header=True
        )
        return self.render("admin_login.html", data)


__all__ = [
    "COMPARISON_PAGE",
    "IT_PAGE",
    "LANDING_PREVIEW_DESCRIPTION",
    "LANDING_PREVIEW_TITLE",
    "PRICING_PAGE",
    "WORKFLOWS_PAGE",
    "ProductPage",
    "ProductPageData",
    "Renderer",
]
