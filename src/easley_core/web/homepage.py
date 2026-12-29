"""Locale-specific public homepage content.

Easley never infers a locale: ``/`` is English and ``/ja`` is Japanese.
"""

from dataclasses import dataclass
from typing import Literal

from ..json_encoding import encode_json
from .chrome import Alternate, PageChrome

Locale = Literal["en", "ja"]

HOMEPAGE_EN_TITLE = "Easley - Hosting for AI-built apps"
HOMEPAGE_EN_DESCRIPTION = (
    "Easley hosts the apps your team builds with AI. Build workflows "
    "collaboratively in your team's secure workspace."
)
HOMEPAGE_JA_TITLE = "Easley — AIで作ったアプリのホスティング"
HOMEPAGE_JA_DESCRIPTION = (
    "チームがAIで作ったアプリを、Easleyがホストします。チームの安全な"
    "ワークスペースで、協力して業務フローを作れます。"
)


@dataclass(frozen=True, slots=True)
class FAQQuestion:
    """One FAQ entry rendered in the accordion and structured data."""

    question: str
    answer: str
    answer_url: str = ""


HOMEPAGE_EN_FAQ = (
    FAQQuestion(
        "What is Easley?",
        "Easley hosts apps built with an AI assistant. It gives each app a web "
        "address, sign-in and a database, and controls who can open it.",
    ),
    FAQQuestion(
        "Do I need to know how to code?",
        "No. Describe what you need to your AI assistant. It handles the app's "
        "code and deployment to Easley.",
    ),
    FAQQuestion(
        "Which AI assistant can I use?",
        "You can connect ChatGPT, Claude and other compatible AI clients "
        "through MCP, a way for AI assistants to use external services. Open "
        "/connect for setup steps. Connection options depend on your AI plan "
        "and workspace settings.",
    ),
    FAQQuestion(
        "What kinds of apps can I run?",
        "You can run web apps and static websites, including calculators, "
        "request trackers and dashboards. Apps can use different programming "
        "languages and keep their own database. Your AI prepares the app for "
        "Easley and handles deployment.",
    ),
    FAQQuestion(
        "Do people using my app need an AI account?",
        "No. They can simply open the app in their browser. Private apps "
        "require membership in the app's workspace; public apps do not require "
        "Easley sign-in.",
    ),
    FAQQuestion(
        "Who can open my app?",
        "New apps are private to their workspace. Only the app's creator can "
        "make it public. Public apps can be opened without signing in to "
        "Easley.",
    ),
    FAQQuestion(
        "Can I join with a personal email?",
        "Yes. Signup accepts personal and work email addresses. You choose a "
        "name for your personal workspace during setup. A company workspace "
        "still uses its exact work-email domain.",
    ),
    FAQQuestion(
        "How do I change an app later?",
        "Ask your connected AI assistant for the change and have it publish "
        "the update on Easley.",
    ),
    FAQQuestion(
        "Can we build on each other's work?",
        "Yes. Connect apps your teammates have built into workflows, such as "
        "sending sign-up form responses to your team's CRM. To change the same "
        "app's code, its creator needs to enable team editing.",
    ),
    FAQQuestion(
        "Where do my apps run?",
        "During the beta, your apps run on Easley's hosted service.",
    ),
    FAQQuestion(
        "How much does it cost?",
        "Every workspace uses the Free plan, with a shared app limit for the "
        "whole team, including invited members. Your dashboard shows the "
        "current usage and limit. Your AI assistant's own subscription or "
        "usage charges are separate. Team and Enterprise are coming soon. "
        "See the pricing page for details.",
    ),
    FAQQuestion(
        "When can I start?",
        "You can start now. Enter your email on this page, verify it and choose "
        "a workspace name to open your dashboard.",
    ),
    FAQQuestion(
        "Where can my IT team find security details?",
        "On the IT and security overview. It covers access control, access "
        "logs, data location and deployment options.",
        "/it",
    ),
)

HOMEPAGE_JA_FAQ = (
    FAQQuestion(
        "Easleyとは何ですか？",
        "Easleyは、AIアシスタントが作ったアプリをホストします。アプリごとに"
        "URL、ログイン、データベースを用意し、誰が開けるかを管理します。",
    ),
    FAQQuestion(
        "プログラミングの知識は必要ですか？",
        "いいえ。必要なことをAIアシスタントに伝えてください。アプリのコードと"
        "EasleyへのデプロイはAIが行います。",
    ),
    FAQQuestion(
        "どのAIアシスタントを使えますか？",
        "ChatGPT、Claude など、Easley と互換性のある AI クライアントを MCP で"
        "接続できます。MCP は、AI アシスタントが外部サービスを使うための"
        "仕組みです。/connect でお使いのツールの設定手順をご確認ください。"
        "接続機能は、AI サービスのプランやワークスペースの設定によって異なります。",
    ),
    FAQQuestion(
        "どのようなアプリを動かせますか？",
        "計算ツール、依頼管理、ダッシュボードなどの Web アプリや静的 Web "
        "サイトを動かせます。さまざまなプログラミング言語を使うことができ、"
        "アプリ独自のデータベースも利用できます。Easley で動かすための準備と"
        "デプロイは AI が行います。",
    ),
    FAQQuestion(
        "アプリを使う人にAIアカウントは必要ですか？",
        "いいえ。ブラウザでアプリを開くだけです。非公開アプリはワークスペースの"
        "メンバーである必要がありますが、公開アプリはEasleyへのサインインなしで"
        "開けます。",
    ),
    FAQQuestion(
        "誰がアプリを開けますか？",
        "新しいアプリは、そのワークスペースのメンバーだけが開けます。公開に"
        "変更できるのは、そのアプリの作成者だけです。公開アプリは、Easley に"
        "サインインしなくても開けます。",
    ),
    FAQQuestion(
        "個人用メールアドレスでも登録できますか？",
        "はい。個人用でも仕事用でも、メールアドレスを使って無料で登録できます。"
        "セットアップ時に個人用ワークスペースの名前を決めます。会社の"
        "ワークスペースを使うには、その会社の仕事用メールドメインが必要です。",
    ),
    FAQQuestion(
        "後からアプリを変更できますか？",
        "接続したAIアシスタントに変更を頼み、Easleyで更新を公開します。",
    ),
    FAQQuestion(
        "同僚が作ったアプリを土台にできますか？",
        "はい。同僚が作ったアプリをつなげて、登録フォームの回答をチームのCRMへ"
        "送るような業務フローを作れます。同じアプリのコードを変更する場合は、"
        "そのアプリの作成者がチーム編集を有効にする必要があります。",
    ),
    FAQQuestion(
        "アプリはどこで動きますか？",
        "ベータ期間中、アプリは Easley のホスティングサービス上で動きます。",
    ),
    FAQQuestion(
        "料金はいくらですか？",
        "すべてのワークスペースは無料プランです。招待されたメンバーを含む"
        "チーム全体で、決められた数のアプリを共有します。現在の使用量と上限は"
        "ダッシュボードで確認できます。AIアシスタント側のサブスクリプションや"
        "利用料は別途かかります。TeamとEnterpriseの提供は今後の予定です。"
        "詳しくは料金ページをご覧ください。",
    ),
    FAQQuestion(
        "いつから使えますか？",
        "今すぐ始められます。このページでメールアドレスを入力し、確認後に"
        "ワークスペース名を決めるとダッシュボードが開きます。",
    ),
    FAQQuestion(
        "IT部門向けのセキュリティ情報はどこで確認できますか？",
        "IT・セキュリティの概要ページ（英語）をご覧ください。アクセス管理、"
        "アクセスログ、データの保存場所、運用環境について説明しています。",
        "/it",
    ),
)


@dataclass(frozen=True, slots=True)
class HomepageDemo:
    """The server-rendered hero app illustration."""

    region_label: str
    request_label: str
    request_avatar: str
    prompt: str
    chat_lead: str
    chat_more: str
    run_tag: str
    app_url: str
    app_kicker: str
    app_name: str
    deal_label: str
    deal_value: str
    rate_label: str
    rate_value: str
    result_label: str
    result_value: str


HOMEPAGE_DEMO_EN = HomepageDemo(
    region_label=("Example of a client dashboard built with AI and hosted on Easley"),
    request_label="You → your AI",
    request_avatar="Y",
    prompt="Build a client dashboard for our team on Easley.",
    chat_lead="Works with",
    chat_more="and more.",
    run_tag="Running on Easley",
    app_url="perchlabs.easley.app/s/clients/",
    app_kicker="Client activity",
    app_name="Client dashboard",
    deal_label="Clients",
    deal_value="24",
    rate_label="Active this week",
    rate_value="22",
    result_label="Inactive 7+ days",
    result_value="2",
)

HOMEPAGE_DEMO_JA = HomepageDemo(
    region_label="AIが作り、Easleyで動く顧客ダッシュボードの例",
    request_label="あなた → AI",
    request_avatar="あ",
    prompt="チーム用の顧客ダッシュボードをEasleyで作って。",
    chat_lead="対応するAI:",
    chat_more="など。",
    run_tag="Easleyで稼働中",
    app_url="perchlabs.easley.app/s/clients/",
    app_kicker="顧客の利用状況",
    app_name="顧客ダッシュボード",
    deal_label="顧客数",
    deal_value="24",
    rate_label="今週の利用者",
    rate_value="22",
    result_label="7日以上未利用",
    result_value="2",
)


def homepage_en_chrome(base_url: str = "") -> PageChrome:
    """Build English homepage metadata and select the public navigation."""
    chrome = PageChrome(
        lang="en",
        title=HOMEPAGE_EN_TITLE,
        description=HOMEPAGE_EN_DESCRIPTION,
        public_header=True,
        full_bleed=True,
    )
    if base_url:
        base = base_url.rstrip("/")
        chrome.canonical_url = base + "/"
        chrome.alternates = [
            Alternate("en", base + "/"),
            Alternate("ja", base + "/ja"),
        ]
    return chrome


def homepage_ja_chrome(base_url: str = "") -> PageChrome:
    """Build Japanese homepage metadata."""
    chrome = homepage_en_chrome(base_url)
    chrome.lang = "ja"
    chrome.marketing_path = "/ja"
    chrome.public_header = False
    chrome.title = HOMEPAGE_JA_TITLE
    chrome.description = HOMEPAGE_JA_DESCRIPTION
    if base_url:
        chrome.canonical_url = base_url.rstrip("/") + "/ja"
    return chrome


def homepage_faq_json(questions: tuple[FAQQuestion, ...]) -> str:
    """Build FAQPage structured data from the accordion questions."""
    payload = {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": [
            {
                "@type": "Question",
                "name": item.question,
                "acceptedAnswer": {"@type": "Answer", "text": item.answer},
            }
            for item in questions
        ],
    }
    return encode_json(payload)
