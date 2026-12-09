"""Declarative browser login flows for JavaScript / multi-step sign-in.

The HTTP login in :mod:`modules.auth_session` covers classic server-rendered
forms.  SPAs and applications with separate username/password, consent, or
MFA screens need a real browser.  This module executes a small, explicit
JSON step list with Playwright, captures the resulting cookies, and verifies
the session with the same proof standard as the HTTP path.

Flow file format (JSON)::

    {
      "success_url_contains": "/dashboard",
      "steps": [
        {"action": "fill",  "selector": "#email",    "value": "$username"},
        {"action": "click", "selector": "button[type=submit]"},
        {"action": "fill",  "selector": "#password", "value": "$password"},
        {"action": "click", "selector": "button[type=submit]"},
        {"action": "fill",  "selector": "#otp",      "value": "$totp"},
        {"action": "click", "selector": "button[type=submit]"}
      ]
    }

A bare list of steps is also accepted.  Supported placeholders are
``$username``, ``$password`` and ``$totp``.  Supported actions: ``goto``,
``fill``, ``click``, ``press``, ``check``, ``select``, ``wait``,
``wait_for_url`` and ``wait_for_selector``.

Safety: this runs only against the operator-supplied login URL.  Credentials
exist in the step arguments for the duration of the login only; they are
never stored on the returned context.  Missing Playwright, a missing browser,
or any step failure returns an unauthenticated context instead of raising.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from modules.auth_session import (
    AuthContext,
    generate_totp,
    looks_logged_in,
)

logger = logging.getLogger("athena.auth.flow")

#: Actions a step may request.  Anything else fails the flow closed.
ALLOWED_ACTIONS = {
    "goto", "fill", "click", "press", "check", "select", "wait",
    "wait_for_url", "wait_for_selector",
}

#: Placeholder names accepted in ``value`` fields.
_PLACEHOLDERS = ("$username", "$password", "$totp")


def load_login_flow(path: str) -> Dict[str, Any]:
    """Load and normalize a flow file.  Never raises.

    Returns ``{"steps": [...], "success_url_contains": "...", "detail": "..."}``.
    Invalid files produce an empty step list plus a human-readable detail.
    """
    result: Dict[str, Any] = {
        "steps": [], "success_url_contains": "", "detail": "",
    }
    try:
        with open(str(path), "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        result["detail"] = "cannot read flow file: %s" % (exc,)
        return result
    if isinstance(data, list):
        steps = data
        success = ""
    elif isinstance(data, dict):
        steps = data.get("steps") or []
        success = str(data.get("success_url_contains")
                      or data.get("success_url") or "")
    else:
        result["detail"] = "flow file must be a list or an object"
        return result
    if not isinstance(steps, list):
        result["detail"] = "flow steps must be a list"
        return result
    normalized: List[Dict[str, Any]] = []
    for index, step in enumerate(steps, 1):
        if not isinstance(step, dict):
            result["detail"] = "step %d is not an object" % index
            normalized = []
            break
        action = str(step.get("action") or "").strip().lower()
        if action not in ALLOWED_ACTIONS:
            result["detail"] = ("step %d has unsupported action %r"
                                % (index, action or ""))
            normalized = []
            break
        normalized.append(dict(step, action=action))
    if not normalized:
        result["detail"] = result["detail"] or "flow contains no usable steps"
        return result
    result["steps"] = normalized
    result["success_url_contains"] = success
    return result


def _substitute(value: Any, credentials: Dict[str, str],
                totp_secret: str) -> str:
    """Replace credential placeholders; TOTP is generated at execution time."""
    text = "" if value is None else str(value)
    text = text.replace("$username", str(credentials.get("username") or ""))
    text = text.replace("$password", str(credentials.get("password") or ""))
    if "$totp" in text:
        text = text.replace("$totp", generate_totp(totp_secret))
    return text


async def run_flow_steps(page: Any, steps: List[Dict[str, Any]],
                         credentials: Dict[str, str],
                         start_url: str = "") -> str:
    """Execute normalized steps on a Playwright page.

    Returns ``''`` on success or a step-indexed error string.  Split out
    from :func:`browser_login` so the step semantics are testable with a
    fake page (no browser required).
    """
    credentials = credentials if isinstance(credentials, dict) else {}
    totp_secret = str(credentials.get("totp_secret") or "")
    for index, step in enumerate(steps or [], 1):
        action = str(step.get("action") or "").lower()
        selector = str(step.get("selector") or step.get("target") or "")
        raw_value = step.get("value", "")
        try:
            if action == "goto":
                url = _substitute(raw_value, credentials, totp_secret)
                await page.goto(urljoin(start_url, url))
            elif action == "fill":
                if not selector:
                    return "step %d (fill): selector required" % index
                value = _substitute(raw_value, credentials, totp_secret)
                await page.fill(selector, value)
            elif action == "click":
                if not selector:
                    return "step %d (click): selector required" % index
                await page.click(selector)
            elif action == "press":
                if not selector:
                    return "step %d (press): selector required" % index
                await page.press(selector,
                                 _substitute(raw_value, credentials,
                                             totp_secret) or "Enter")
            elif action == "check":
                if not selector:
                    return "step %d (check): selector required" % index
                await page.check(selector)
            elif action == "select":
                if not selector:
                    return "step %d (select): selector required" % index
                await page.select_option(
                    selector, _substitute(raw_value, credentials, totp_secret))
            elif action == "wait":
                seconds = float(step.get("seconds", raw_value or 1) or 1)
                await asyncio.sleep(max(0.0, min(seconds, 60.0)))
            elif action == "wait_for_url":
                if not raw_value:
                    return "step %d (wait_for_url): value required" % index
                await page.wait_for_url(
                    _substitute(raw_value, credentials, totp_secret))
            elif action == "wait_for_selector":
                if not selector:
                    return ("step %d (wait_for_selector): selector required"
                            % index)
                await page.wait_for_selector(selector)
            else:  # pragma: no cover - load_login_flow already rejects these
                return "step %d: unsupported action %r" % (index, action)
        except Exception as exc:
            # Never include filled values in the error (they may be secrets).
            return "step %d (%s) failed: %s" % (index, action or "?", exc)
    return ""


async def browser_login(
    login_url: str,
    steps: List[Dict[str, Any]],
    username: str = "",
    password: str = "",
    totp_secret: str = "",
    success_url_contains: str = "",
    verify_url: str = "",
    verify_markers=(),
    timeout_ms: int = 20000,
    playwright_factory: Any = None,
) -> AuthContext:
    """Run a declarative browser login and return a proven session context.

    Never raises.  Missing Playwright, missing Chromium or a failed step
    degrades to an unauthenticated context so the scan continues
    anonymously.
    """
    ctx = AuthContext(login_url=login_url or "", username=username or "")
    if not login_url or not steps:
        ctx.detail = "auth flow skipped: login URL and steps required"
        return ctx
    if not any("$totp" in str(step.get("value", "")) for step in steps):
        totp_secret = ""
    ctx.totp_used = bool(totp_secret and any(
        "$totp" in str(step.get("value", "")) for step in steps))

    if playwright_factory is None:
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            ctx.detail = ("browser login requires Playwright "
                          "(pip install playwright)")
            return ctx
        playwright_factory = async_playwright

    marker_list = [str(m) for m in (verify_markers or [])]
    try:
        async with playwright_factory() as pw:
            try:
                browser = await asyncio.wait_for(
                    pw.chromium.launch(headless=True), timeout=90)
            except Exception as exc:
                text = str(exc)
                if ("Executable doesn't exist" in text
                        or "playwright install" in text.lower()):
                    ctx.detail = ("Chromium binaries missing; run "
                                  "'playwright install chromium' once")
                else:
                    ctx.detail = "browser launch failed: %s" % (exc,)
                return ctx
            try:
                context = await browser.new_context(
                    ignore_https_errors=True,
                )
                page = await context.new_page()
                try:
                    page.set_default_timeout(int(timeout_ms or 20000))
                except Exception:
                    pass
                try:
                    await page.goto(login_url, wait_until="domcontentloaded")
                except Exception as exc:
                    ctx.detail = "auth flow failed: login page unreachable (%s)" % (exc,)
                    return ctx
                error = await run_flow_steps(
                    page, steps,
                    {"username": username, "password": password,
                     "totp_secret": totp_secret},
                    start_url=login_url,
                )
                if error:
                    ctx.detail = "auth flow %s" % error
                    return ctx
                current_url = str(getattr(page, "url", "") or "")
                try:
                    content = await page.content()
                except Exception:
                    content = ""
                verified_by = ""
                if success_url_contains and success_url_contains in current_url:
                    verified_by = "flow:url_contains"
                elif looks_logged_in(content or "", marker_list):
                    verified_by = "flow:markers"
                elif verify_url:
                    try:
                        await page.goto(verify_url,
                                        wait_until="domcontentloaded")
                        current_url = str(getattr(page, "url", "") or "")
                        content = await page.content()
                        if (success_url_contains
                                and success_url_contains in current_url):
                            verified_by = "flow:url_contains:%s" % verify_url
                        elif looks_logged_in(content or "", marker_list):
                            verified_by = "flow:markers:%s" % verify_url
                    except Exception:
                        pass
                try:
                    raw_cookies = await context.cookies()
                    ctx.cookies = {
                        str(c.get("name")): str(c.get("value"))
                        for c in (raw_cookies or [])
                        if isinstance(c, dict) and c.get("name")
                    }
                except Exception:
                    ctx.cookies = {}
                ctx.cookie_url = login_url
                if verified_by:
                    ctx.authenticated = True
                    ctx.verified_by = verified_by
                    ctx.detail = ("authenticated as %s (browser flow verified: "
                                  "%s, %d cookie(s)%s)" % (
                                      username or "operator", verified_by,
                                      len(ctx.cookies),
                                      ", MFA" if ctx.totp_used else ""))
                    logger.info("auth: browser flow verified for %s at %s",
                                username, login_url)
                else:
                    ctx.detail = ("browser flow completed but session NOT "
                                  "verified (still looks logged out)")
                    ctx.cookies = {}
                return ctx
            finally:
                try:
                    await browser.close()
                except Exception:
                    pass
    except Exception as exc:
        logger.debug("browser login failed for %s: %s", login_url, exc)
        ctx.authenticated = False
        ctx.cookies = {}
        ctx.detail = "auth flow failed: %s" % (exc,)
        return ctx
