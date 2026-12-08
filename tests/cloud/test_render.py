"""The fixtext template filter: backtick values become copyable chips, safely."""

from __future__ import annotations

from webguild.cloud.web.render import fixtext


def test_backtick_value_becomes_a_copyable_chip() -> None:
    out = str(fixtext("Add the header `X-Content-Type-Options: nosniff`."))
    assert out == ('Add the header <code class="copy" tabindex="0" role="button" '
                   'title="Click to copy">X-Content-Type-Options: nosniff</code>.')


def test_several_values_each_get_a_chip() -> None:
    out = str(fixtext("Set `Secure`, `HttpOnly` and `SameSite=Lax`."))
    assert out.count('<code class="copy"') == 3
    assert ">Secure</code>" in out and ">SameSite=Lax</code>" in out


def test_plain_text_is_untouched_apart_from_escaping() -> None:
    assert str(fixtext("Renew the certificate now.")) == "Renew the certificate now."


def test_html_in_the_text_is_escaped_not_rendered() -> None:
    # No catalog text does this, but the filter must never emit live markup.
    out = str(fixtext("beware <script>alert(1)</script> and `a<b>c`"))
    assert "<script>" not in out
    assert "&lt;script&gt;" in out
    assert ">a&lt;b&gt;c</code>" in out  # the value inside backticks is escaped too
