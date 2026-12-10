# CAPTCHA

A CAPTCHA on an HTTP proxy rule makes visitors solve a challenge before the request is proxied. Waymark supports Cloudflare Turnstile and Google reCAPTCHA v2 (checkbox) and v3 (invisible, scored).

## Setting it up

1. Create a site with the provider and copy its site key and secret key:
   - **Cloudflare Turnstile:** Cloudflare dashboard > Turnstile > Add site.
   - **Google reCAPTCHA:** <https://www.google.com/recaptcha/admin>, choosing v2 ("I'm not a robot" checkbox) or v3.
2. In Waymark, open the proxy rule's editor, go to **Security** and turn on **Require CAPTCHA Challenge**.
3. Choose the provider, enter the site key and secret key, and set:
   - **Session duration** (seconds, default 3600): how long a visitor who solved the challenge is let through.
   - **Protected Path Prefixes** (optional): one prefix per line (commas and semicolons also work), such as `/login` or `/api`. Empty protects the whole site.
   - For reCAPTCHA: the version, and for v3 the **Minimum Score** (0.0 to 1.0, default 0.5; higher is stricter).
4. Save the rule.

The site's host names must be allowed in the provider's site settings.

## How it works

For a request to a rule with a CAPTCHA:

1. The rule's ACL, firewall (WAF) and rate limit are checked first.
2. A request outside the protected paths, or from a visitor with a valid session, goes on to authentication (basic auth or SSO) and the destination.
3. Otherwise Waymark answers 403 with the challenge page. The page posts the provider's token to `/.waymark/captcha/verify` on the same host; Waymark checks it with the provider (`challenges.cloudflare.com` or `www.google.com`) and, if it passes, sets the session cookie and the page reloads.

The session cookie is `waymark_captcha_session`: a random 32-byte ID, `HttpOnly`, `SameSite=Lax`, and `Secure` on HTTPS. Sessions are kept in memory on each node, so they end when Waymark restarts or an HA failover moves the site to another node; visitors then solve the challenge again.

The client address sent to the provider follows the rule's trusted proxy setting (**Access > Trusted Proxies**): behind a CDN or another proxy, set that up so the provider sees the real client.

Challenges are written to the access log with status 403 and the reason `captcha-required`.

## Your own challenge pages

Put an HTML file in the `templates` folder of Waymark's web root (default `./www/templates/`) to replace the built-in page:

| Provider | File |
|---|---|
| Cloudflare Turnstile | `captcha_cloudflare.html` |
| reCAPTCHA v2 | `captcha_recaptcha_v2.html` |
| reCAPTCHA v3 | `captcha_recaptcha_v3.html` |

The file is a Go HTML template with `{{.Domain}}`, `{{.SiteKey}}` and `{{.VerifyPath}}`. Start from the built-in pages in `src/mod/dynamicproxy/captcha/`.

## Notes

- Waymark needs outbound HTTPS to the provider to check tokens. If the provider can't be reached, the challenge can't be passed.
- The secret key is stored in the rule's file in `conf/proxy/`, which only Waymark's user can read, and copied to standby nodes with the rest of the configuration.
- CAPTCHA works alongside rate limiting, not instead of it: a visitor with a valid session is no longer challenged.
