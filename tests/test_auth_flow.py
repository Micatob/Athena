"""Auth flow + TOTP units.  No network, no browser, no real credentials."""

import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from modules.auth_flow import (
    _substitute,
    browser_login,
    load_login_flow,
    run_flow_steps,
)
from modules.auth_session import generate_totp, pick_otp_field


class FakePage:
    """Records Playwright calls and can fail a chosen action."""

    def __init__(self, fail_on=""):
        self.calls = []
        self.url = ""
        self.fail_on = fail_on

    async def _record(self, *call):
        self.calls.append(call)
        if self.fail_on and call[0] == self.fail_on:
            raise RuntimeError("boom")

    async def goto(self, url, **kwargs):
        self.url = url
        await self._record("goto", url)

    async def fill(self, selector, value):
        await self._record("fill", selector, value)

    async def click(self, selector):
        await self._record("click", selector)

    async def press(self, selector, value):
        await self._record("press", selector, value)

    async def check(self, selector):
        await self._record("check", selector)

    async def select_option(self, selector, value):
        await self._record("select", selector, value)

    async def wait_for_url(self, value):
        await self._record("wait_for_url", value)

    async def wait_for_selector(self, selector):
        await self._record("wait_for_selector", selector)


class TestGenerateTotp:
    def test_rfc6238_sha1_vector_8_digits(self):
        # RFC 6238 Appendix B: secret "12345678901234567890", T=59s.
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        assert generate_totp(secret, timestamp=59, digits=8) == "94287082"

    def test_rfc6238_sha1_vector_6_digits(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        assert generate_totp(secret, timestamp=59) == "287082"

    def test_invalid_secret_returns_empty(self):
        assert generate_totp("") == ""
        assert generate_totp("not base32!!!") == ""

    def test_secret_with_spaces_and_lowercase(self):
        assert generate_totp(
            "gezd gnbv gy3t qojq gezd gnbv gy3t qojq", timestamp=59
        ) == "287082"


class TestPickOtpField:
    FORM = """<html><body>
    <form action="/verify" method="post">
      <input type="hidden" name="csrf" value="abc123"/>
      <input type="text" name="otp" placeholder="One-time code"/>
      <button type="submit">Verify</button>
    </form></body></html>"""

    def test_form_preserves_hidden_inputs(self):
        found = pick_otp_field(self.FORM)
        assert found == {
            "field": "otp",
            "action": "/verify",
            "method": "post",
            "hidden": {"csrf": "abc123"},
        }

    def test_spa_input_outside_form(self):
        html = '<html><body><input name="one-time-code"/></body></html>'
        found = pick_otp_field(html)
        assert found == {
            "field": "one-time-code",
            "action": "",
            "method": "post",
            "hidden": {},
        }

    def test_password_field_is_not_otp(self):
        html = ('<form action="/x"><input type="password" '
                'name="password"/></form>')
        assert pick_otp_field(html) is None


class TestLoadLoginFlow:
    def test_object_flow_normalizes_actions(self, tmp_path):
        path = tmp_path / "flow.json"
        path.write_text(
            '{"success_url_contains": "/dashboard", "steps": ['
            '{"action": "FILL", "selector": "#email", "value": "$username"},'
            '{"action": "Click", "selector": "#go"}]}',
            encoding="utf-8",
        )
        flow = load_login_flow(str(path))
        assert flow["success_url_contains"] == "/dashboard"
        assert [s["action"] for s in flow["steps"]] == ["fill", "click"]
        assert flow["detail"] == ""

    def test_bare_list_is_accepted(self, tmp_path):
        path = tmp_path / "flow.json"
        path.write_text('[{"action": "goto", "value": "/login"}]',
                        encoding="utf-8")
        flow = load_login_flow(str(path))
        assert flow["steps"] == [{"action": "goto", "value": "/login"}]
        assert flow["success_url_contains"] == ""

    def test_unsupported_action_rejects_whole_flow(self, tmp_path):
        path = tmp_path / "flow.json"
        path.write_text('[{"action": "eval", "value": "alert(1)"}]',
                        encoding="utf-8")
        flow = load_login_flow(str(path))
        assert flow["steps"] == []
        assert "unsupported action" in flow["detail"]

    def test_missing_file_never_raises(self, tmp_path):
        flow = load_login_flow(str(tmp_path / "nope.json"))
        assert flow["steps"] == []
        assert "cannot read flow file" in flow["detail"]

    def test_non_list_steps_rejected(self, tmp_path):
        path = tmp_path / "flow.json"
        path.write_text('{"steps": "fill"}', encoding="utf-8")
        flow = load_login_flow(str(path))
        assert flow["steps"] == []
        assert "steps must be a list" in flow["detail"]

    def test_empty_flow_rejected(self, tmp_path):
        path = tmp_path / "flow.json"
        path.write_text('{"steps": []}', encoding="utf-8")
        flow = load_login_flow(str(path))
        assert flow["steps"] == []
        assert "no usable steps" in flow["detail"]


class TestSubstitute:
    def test_credentials_replaced(self):
        text = _substitute("$username:$password", {
            "username": "alice", "password": "s3cret",
        }, "")
        assert text == "alice:s3cret"

    def test_missing_credentials_become_empty(self):
        assert _substitute("$username", {}, "") == ""

    def test_totp_placeholder_is_six_digits(self):
        text = _substitute("$totp", {},
                           "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        assert len(text) == 6 and text.isdigit()


class TestRunFlowSteps:
    @pytest.mark.asyncio
    async def test_goto_is_resolved_against_login_url(self):
        page = FakePage()
        error = await run_flow_steps(
            page, [{"action": "goto", "value": "/login"}], {}, "https://x.test/a")
        assert error == ""
        assert page.calls == [("goto", "https://x.test/login")]

    @pytest.mark.asyncio
    async def test_fill_substitutes_credentials(self):
        page = FakePage()
        error = await run_flow_steps(page, [
            {"action": "fill", "selector": "#user", "value": "$username"},
            {"action": "fill", "selector": "#pass", "value": "$password"},
        ], {"username": "alice", "password": "s3cret"})
        assert error == ""
        assert page.calls == [
            ("fill", "#user", "alice"),
            ("fill", "#pass", "s3cret"),
        ]

    @pytest.mark.asyncio
    async def test_press_defaults_to_enter(self):
        page = FakePage()
        error = await run_flow_steps(
            page, [{"action": "press", "selector": "#otp"}], {})
        assert error == ""
        assert page.calls == [("press", "#otp", "Enter")]

    @pytest.mark.asyncio
    async def test_missing_selector_is_reported(self):
        error = await run_flow_steps(
            FakePage(), [{"action": "click"}], {})
        assert error == "step 1 (click): selector required"

    @pytest.mark.asyncio
    async def test_failure_does_not_leak_password(self):
        page = FakePage(fail_on="fill")
        error = await run_flow_steps(
            page, [{"action": "fill", "selector": "#pass", "value": "$password"}],
            {"password": "hunter2"})
        assert error.startswith("step 1 (fill) failed:")
        assert "hunter2" not in error

    @pytest.mark.asyncio
    async def test_unknown_action_fails_closed(self):
        error = await run_flow_steps(
            FakePage(), [{"action": "eval", "value": "1"}], {})
        assert "unsupported action" in error


class TestBrowserLogin:
    @pytest.mark.asyncio
    async def test_missing_url_returns_unauthenticated(self):
        ctx = await browser_login("", [{"action": "click", "selector": "#go"}])
        assert ctx.authenticated is False
        assert "login URL and steps required" in ctx.detail

    @pytest.mark.asyncio
    async def test_missing_steps_returns_unauthenticated(self):
        ctx = await browser_login("https://x.test/login", [])
        assert ctx.authenticated is False
        assert "login URL and steps required" in ctx.detail

    @pytest.mark.asyncio
    async def test_browser_failure_degrades_cleanly(self):
        def broken_playwright():
            raise RuntimeError("no browser here")

        ctx = await browser_login(
            "https://x.test/login",
            [{"action": "click", "selector": "#go"}],
            playwright_factory=broken_playwright,
        )
        assert ctx.authenticated is False
        assert ctx.cookies == {}
        assert "auth flow failed" in ctx.detail

    @pytest.mark.asyncio
    async def test_totp_used_only_when_flow_references_it(self):
        def broken_playwright():
            raise RuntimeError("no browser here")

        with_otp = await browser_login(
            "https://x.test/login",
            [{"action": "fill", "selector": "#otp", "value": "$totp"}],
            totp_secret="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            playwright_factory=broken_playwright,
        )
        without_otp = await browser_login(
            "https://x.test/login",
            [{"action": "click", "selector": "#go"}],
            totp_secret="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            playwright_factory=broken_playwright,
        )
        assert with_otp.totp_used is True
        assert without_otp.totp_used is False
