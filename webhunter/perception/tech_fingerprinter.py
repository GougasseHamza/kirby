from __future__ import annotations

import re

_HEADER_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("Server", re.compile(r"Apache", re.IGNORECASE), "Apache"),
    ("Server", re.compile(r"nginx", re.IGNORECASE), "Nginx"),
    ("Server", re.compile(r"Microsoft-IIS", re.IGNORECASE), "IIS"),
    ("Server", re.compile(r"LiteSpeed", re.IGNORECASE), "LiteSpeed"),
    ("Server", re.compile(r"Caddy", re.IGNORECASE), "Caddy"),
    ("X-Powered-By", re.compile(r"PHP", re.IGNORECASE), "PHP"),
    ("X-Powered-By", re.compile(r"ASP\.NET", re.IGNORECASE), "ASP.NET"),
    ("X-Powered-By", re.compile(r"Express", re.IGNORECASE), "Express"),
    ("X-Powered-By", re.compile(r"Next\.js", re.IGNORECASE), "Next.js"),
    ("Set-Cookie", re.compile(r"PHPSESSID", re.IGNORECASE), "PHP"),
    ("Set-Cookie", re.compile(r"ASP\.NET_SessionId", re.IGNORECASE), "ASP.NET"),
    ("Set-Cookie", re.compile(r"csrftoken", re.IGNORECASE), "Django"),
    ("Set-Cookie", re.compile(r"laravel_session", re.IGNORECASE), "Laravel"),
    ("Set-Cookie", re.compile(r"connect\.sid", re.IGNORECASE), "Express"),
    ("Set-Cookie", re.compile(r"JSESSIONID", re.IGNORECASE), "Java"),
    ("Set-Cookie", re.compile(r"_rails_session", re.IGNORECASE), "Ruby on Rails"),
    ("X-Django-Version", re.compile(r".+"), "Django"),
    ("X-AspNet-Version", re.compile(r".+"), "ASP.NET"),
    ("X-Drupal-Cache", re.compile(r".+"), "Drupal"),
]

_BODY_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"wp-content/|wp-includes/", re.IGNORECASE), "WordPress"),
    (re.compile(r"Joomla!", re.IGNORECASE), "Joomla"),
    (re.compile(r"Drupal\.settings", re.IGNORECASE), "Drupal"),
    (re.compile(r'<meta\s+name="generator"\s+content="WordPress', re.IGNORECASE), "WordPress"),
    (re.compile(r'<meta\s+name="generator"\s+content="Joomla', re.IGNORECASE), "Joomla"),
    (re.compile(r'<meta\s+name="generator"\s+content="Drupal', re.IGNORECASE), "Drupal"),
    (re.compile(r"react", re.IGNORECASE), "React"),
    (re.compile(r"ng-app|ng-controller|angular", re.IGNORECASE), "Angular"),
    (re.compile(r"vue\.js|v-bind:|v-on:|Vue\.createApp", re.IGNORECASE), "Vue.js"),
    (re.compile(r"__NEXT_DATA__|_next/static", re.IGNORECASE), "Next.js"),
    (re.compile(r"__NUXT__|_nuxt/", re.IGNORECASE), "Nuxt.js"),
    (re.compile(r"jquery", re.IGNORECASE), "jQuery"),
    (re.compile(r"bootstrap", re.IGNORECASE), "Bootstrap"),
    (re.compile(r"tailwindcss|tailwind", re.IGNORECASE), "Tailwind CSS"),
    (re.compile(r"\.aspx|__VIEWSTATE|__EVENTVALIDATION"), "ASP.NET"),
    (re.compile(r"csrfmiddlewaretoken", re.IGNORECASE), "Django"),
    (re.compile(r"laravel", re.IGNORECASE), "Laravel"),
    (re.compile(r"Powered by.*Shopify", re.IGNORECASE), "Shopify"),
    (re.compile(r"cdn\.shopify\.com", re.IGNORECASE), "Shopify"),
    (re.compile(r"swagger-ui|openapi", re.IGNORECASE), "Swagger/OpenAPI"),
    (re.compile(r"graphql", re.IGNORECASE), "GraphQL"),
]


def fingerprint(headers: dict[str, str], body: str) -> list[str]:
    detected: dict[str, None] = {}

    for header_name, pattern, tech in _HEADER_PATTERNS:
        value = headers.get(header_name, "")
        if value and pattern.search(value):
            detected[tech] = None

    for pattern, tech in _BODY_PATTERNS:
        if pattern.search(body):
            detected[tech] = None

    return list(detected)
