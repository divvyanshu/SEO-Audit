"""The provider boundary: one endpoint, one key, and no silent half-sends.

No network here. The transport is injected, so what is tested is every
decision this module makes: what it refuses to send, where it is allowed to
send it, what goes in the headers, and what counts as success.
"""

from __future__ import annotations

import pytest

from app import email as email_module
from app.email import EmailError, EmailNotConfigured, MailConfig

CONFIG = MailConfig(api_key="re_test_key", sender="SEO Agent <seo@altstock.in>")


def _ok(payload=None, status=200):
    """A transport that records the one call it is given."""
    calls = []

    def transport(url, body, headers):
        calls.append({"url": url, "body": body, "headers": headers})
        return status, payload if payload is not None else {"id": "msg_123"}

    transport.calls = calls
    return transport


class TestConfig:
    def test_a_missing_key_is_not_configured(self):
        assert not email_module.is_configured({"EMAIL_FROM": "a@b.in"})

    def test_a_missing_sender_is_not_configured(self):
        assert not email_module.is_configured({"RESEND_API_KEY": "k"})

    def test_both_present_is_configured(self):
        assert email_module.is_configured(
            {"RESEND_API_KEY": "k", "EMAIL_FROM": "a@b.in"}
        )

    def test_an_empty_string_is_missing_not_present(self):
        """A var set to "" in a dashboard is the common way to half-configure."""
        assert not email_module.is_configured(
            {"RESEND_API_KEY": "   ", "EMAIL_FROM": "a@b.in"}
        )

    def test_the_error_names_what_is_missing(self):
        with pytest.raises(EmailNotConfigured) as caught:
            email_module.mail_config({"EMAIL_FROM": "a@b.in"})
        assert "RESEND_API_KEY" in str(caught.value)

    def test_not_configured_is_a_kind_of_email_error(self):
        """So a caller that only catches EmailError still catches it."""
        assert issubclass(EmailNotConfigured, EmailError)

    def test_reply_to_is_optional(self):
        cfg = email_module.mail_config(
            {"RESEND_API_KEY": "k", "EMAIL_FROM": "a@b.in"}
        )
        assert cfg.reply_to is None

    def test_reply_to_is_read_when_set(self):
        cfg = email_module.mail_config(
            {
                "RESEND_API_KEY": "k",
                "EMAIL_FROM": "a@b.in",
                "EMAIL_REPLY_TO": "help@altstock.in",
            }
        )
        assert cfg.reply_to == "help@altstock.in"

    def test_values_are_stripped(self):
        cfg = email_module.mail_config(
            {"RESEND_API_KEY": " k ", "EMAIL_FROM": " a@b.in "}
        )
        assert cfg.api_key == "k" and cfg.sender == "a@b.in"


class TestTheEndpoint:
    def test_only_one_endpoint_is_allowed(self):
        """The url_safety exception rests on this set having exactly one URL."""
        assert email_module.ALLOWED_ENDPOINTS == frozenset(
            {email_module.RESEND_ENDPOINT}
        )

    def test_the_endpoint_is_https(self):
        assert email_module.RESEND_ENDPOINT.startswith("https://")

    def test_the_send_goes_to_the_allowlisted_url_and_nowhere_else(self):
        transport = _ok()
        email_module.send(
            to=["a@b.in"], subject="s", text="t", config=CONFIG, transport=transport
        )
        assert transport.calls[0]["url"] in email_module.ALLOWED_ENDPOINTS


class TestSend:
    def test_the_provider_id_is_returned(self):
        assert (
            email_module.send(
                to=["a@b.in"],
                subject="s",
                text="t",
                config=CONFIG,
                transport=_ok({"id": "msg_abc"}),
            )
            == "msg_abc"
        )

    def test_no_recipients_is_refused_before_any_call(self):
        transport = _ok()
        with pytest.raises(EmailError) as caught:
            email_module.send(
                to=[], subject="s", text="t", config=CONFIG, transport=transport
            )
        assert "no recipients" in str(caught.value)
        assert transport.calls == []

    def test_the_key_travels_as_a_bearer_header_not_in_the_body(self):
        transport = _ok()
        email_module.send(
            to=["a@b.in"], subject="s", text="t", config=CONFIG, transport=transport
        )
        call = transport.calls[0]
        assert call["headers"]["Authorization"] == "Bearer re_test_key"
        assert "re_test_key" not in str(call["body"])

    def test_the_dedupe_key_becomes_an_idempotency_header(self):
        """Belt to the unique constraint's braces: a retried HTTP call after a
        committed row must not produce a second email."""
        transport = _ok()
        email_module.send(
            to=["a@b.in"],
            subject="s",
            text="t",
            idempotency_key="digest:site:2026-W50",
            config=CONFIG,
            transport=transport,
        )
        assert transport.calls[0]["headers"]["Idempotency-Key"] == "digest:site:2026-W50"

    def test_no_idempotency_header_when_none_is_given(self):
        transport = _ok()
        email_module.send(
            to=["a@b.in"], subject="s", text="t", config=CONFIG, transport=transport
        )
        assert "Idempotency-Key" not in transport.calls[0]["headers"]

    def test_an_overlong_idempotency_key_is_truncated_not_rejected(self):
        transport = _ok()
        email_module.send(
            to=["a@b.in"],
            subject="s",
            text="t",
            idempotency_key="x" * 400,
            config=CONFIG,
            transport=transport,
        )
        assert len(transport.calls[0]["headers"]["Idempotency-Key"]) == 256

    def test_html_is_sent_when_given(self):
        transport = _ok()
        email_module.send(
            to=["a@b.in"],
            subject="s",
            text="t",
            html="<p>t</p>",
            config=CONFIG,
            transport=transport,
        )
        assert transport.calls[0]["body"]["html"] == "<p>t</p>"

    def test_html_is_absent_rather_than_empty_when_not_given(self):
        transport = _ok()
        email_module.send(
            to=["a@b.in"], subject="s", text="t", config=CONFIG, transport=transport
        )
        assert "html" not in transport.calls[0]["body"]

    def test_reply_to_is_sent_when_configured(self):
        transport = _ok()
        email_module.send(
            to=["a@b.in"],
            subject="s",
            text="t",
            config=MailConfig(api_key="k", sender="a@b.in", reply_to="help@b.in"),
            transport=transport,
        )
        assert transport.calls[0]["body"]["reply_to"] == "help@b.in"

    def test_every_recipient_is_passed_through(self):
        transport = _ok()
        email_module.send(
            to=["a@b.in", "c@d.in"],
            subject="s",
            text="t",
            config=CONFIG,
            transport=transport,
        )
        assert transport.calls[0]["body"]["to"] == ["a@b.in", "c@d.in"]

    def test_the_recipient_list_is_copied_not_aliased(self):
        """The caller's list must not be mutated by, or visible to, a transport."""
        recipients = ["a@b.in"]
        transport = _ok()
        email_module.send(
            to=recipients, subject="s", text="t", config=CONFIG, transport=transport
        )
        assert transport.calls[0]["body"]["to"] is not recipients

    def test_the_sender_comes_from_the_config(self):
        transport = _ok()
        email_module.send(
            to=["a@b.in"], subject="s", text="t", config=CONFIG, transport=transport
        )
        assert transport.calls[0]["body"]["from"] == CONFIG.sender

    @pytest.mark.parametrize("status", [200, 201, 202])
    def test_every_accepted_status_is_a_success(self, status):
        assert email_module.send(
            to=["a@b.in"],
            subject="s",
            text="t",
            config=CONFIG,
            transport=_ok({"id": "m"}, status=status),
        ) == "m"

    @pytest.mark.parametrize("status", [400, 401, 403, 422, 429, 500, 503])
    def test_a_non_2xx_raises(self, status):
        with pytest.raises(EmailError) as caught:
            email_module.send(
                to=["a@b.in"],
                subject="s",
                text="t",
                config=CONFIG,
                transport=_ok({"message": "nope"}, status=status),
            )
        assert str(status) in str(caught.value)

    def test_the_failure_message_carries_the_providers_reason(self):
        with pytest.raises(EmailError) as caught:
            email_module.send(
                to=["a@b.in"],
                subject="s",
                text="t",
                config=CONFIG,
                transport=_ok({"message": "domain is not verified"}, status=403),
            )
        assert "domain is not verified" in str(caught.value)

    def test_the_failure_message_does_not_carry_the_key(self):
        """A log line about a refused send must not leak the credential."""
        with pytest.raises(EmailError) as caught:
            email_module.send(
                to=["a@b.in"],
                subject="s",
                text="t",
                config=CONFIG,
                transport=_ok({"message": "bad"}, status=401),
            )
        assert "re_test_key" not in str(caught.value)

    def test_the_failure_message_does_not_carry_the_body(self):
        """Findings and customer URLs do not belong in an error string."""
        with pytest.raises(EmailError) as caught:
            email_module.send(
                to=["a@b.in"],
                subject="s",
                text="secret finding on /company/acme",
                config=CONFIG,
                transport=_ok({"message": "bad"}, status=500),
            )
        assert "/company/acme" not in str(caught.value)

    def test_an_error_field_is_used_when_there_is_no_message(self):
        with pytest.raises(EmailError) as caught:
            email_module.send(
                to=["a@b.in"],
                subject="s",
                text="t",
                config=CONFIG,
                transport=_ok({"error": "rate limited"}, status=429),
            )
        assert "rate limited" in str(caught.value)

    def test_accepted_but_no_id_is_a_failure(self):
        """"Probably sent" is not a state worth writing down as sent."""
        with pytest.raises(EmailError) as caught:
            email_module.send(
                to=["a@b.in"],
                subject="s",
                text="t",
                config=CONFIG,
                transport=_ok({}, status=200),
            )
        assert "no id" in str(caught.value)

    def test_a_non_string_id_is_still_returned_as_a_string(self):
        assert email_module.send(
            to=["a@b.in"],
            subject="s",
            text="t",
            config=CONFIG,
            transport=_ok({"id": 12345}),
        ) == "12345"

    def test_an_unconfigured_environment_raises_not_configured(self, monkeypatch):
        monkeypatch.delenv("RESEND_API_KEY", raising=False)
        monkeypatch.delenv("EMAIL_FROM", raising=False)
        with pytest.raises(EmailNotConfigured):
            email_module.send(to=["a@b.in"], subject="s", text="t", transport=_ok())

    def test_a_transport_exception_is_not_swallowed(self):
        """The digest layer decides what a failure means; this layer reports it."""

        def boom(url, body, headers):
            raise RuntimeError("connection reset")

        with pytest.raises(RuntimeError):
            email_module.send(
                to=["a@b.in"], subject="s", text="t", config=CONFIG, transport=boom
            )
