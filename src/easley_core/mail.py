"""SMTP delivery for platform messages."""

import logging
import smtplib
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Protocol

from .config import Config

_LOG = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class Message:
    recipient: str
    subject: str
    body: str


class Sender(Protocol):
    def __call__(self, message: Message) -> None: ...


def make_sender(
    config: Config, *, dev_output: Callable[[str], None] = print
) -> Sender:
    """Return a sender using the configured transport."""
    if config.is_dev:
        _LOG.warning(
            "Development mail prints live sign-in and password-reset links and "
            "codes to the terminal."
        )

        def print_message(message: Message) -> None:
            dev_output(f"To: {message.recipient}\nSubject: {message.subject}\n\n{message.body}")

        return print_message

    smtp = config.smtp
    context = ssl.create_default_context()

    def send(message: Message) -> None:
        email = EmailMessage()
        email["From"] = smtp.sender
        email["To"] = message.recipient
        email["Subject"] = message.subject
        email.set_content(message.body)
        settings = (smtp.host, int(smtp.port))
        connector = (
            smtplib.SMTP_SSL(*settings, timeout=10, context=context)
            if smtp.tls == "implicit"
            else smtplib.SMTP(*settings, timeout=10)
        )
        with connector as client:
            if smtp.tls == "starttls":
                client.starttls(context=context)
            if smtp.user:
                client.login(smtp.user, smtp.password)
            client.send_message(email)

    return send
