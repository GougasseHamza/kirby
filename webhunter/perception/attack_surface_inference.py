from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit

from webhunter.models import AttackSurfaceItem


DEFAULT_PARAMS_BY_TOKEN: dict[str, list[str]] = {
    "search": ["q", "page"],
    "query": ["q"],
    "profile": ["name", "bio"],
    "user": ["id"],
    "users": ["id"],
    "webhook": ["url"],
    "callback": ["url"],
    "redirect": ["redirect_uri"],
    "avatar": ["image"],
    "upload": ["file"],
    "import": ["file"],
    "export": ["format"],
    "report": ["sort", "page"],
    "preview": ["title"],
}


def infer_attack_surface_item(item: AttackSurfaceItem) -> AttackSurfaceItem:
    split = urlsplit(item.endpoint)
    endpoint_tokens = _endpoint_tokens(split.path)
    query_params = [name for name, _ in parse_qsl(split.query, keep_blank_values=True) if name]
    params = list(dict.fromkeys([*item.params, *query_params, *_guess_params(endpoint_tokens)]))

    context = dict(item.context)
    method = item.method.upper()

    if "content_type" not in context:
        if method in {"POST", "PUT", "PATCH"}:
            if {"api", "graphql", "preview", "render", "profile"}.intersection(endpoint_tokens):
                context["content_type"] = "application/json"
            else:
                context["content_type"] = "application/x-www-form-urlencoded"

    if "probe_location" not in context:
        if method == "GET":
            context["probe_location"] = "query"
        elif context.get("content_type") == "application/json":
            context["probe_location"] = "json"
        elif str(context.get("header_name") or "").strip():
            context["probe_location"] = "header"
        else:
            context["probe_location"] = "form"

    if "candidate_params" not in context:
        context["candidate_params"] = params

    return AttackSurfaceItem(
        endpoint=item.endpoint,
        method=method,
        params=params,
        context=context,
    )


def _endpoint_tokens(path: str) -> set[str]:
    normalized = path.lower()
    for char in "/-_.:{}":
        normalized = normalized.replace(char, " ")
    return {token for token in normalized.split() if token}


def _guess_params(tokens: set[str]) -> list[str]:
    params: list[str] = []
    for token in tokens:
        params.extend(DEFAULT_PARAMS_BY_TOKEN.get(token, []))
    return list(dict.fromkeys(params))
