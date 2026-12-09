#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more
# details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#

"""Keep stored media addresses and media type secrets out of tool results.

Zabbix returns a user's media address (``sendto``: a chat webhook URL, an
e-mail address, a phone number) and a media type's parameters and password
in plain text to any API caller. Through this server that text lands in an
LLM session's transcript. ``guard_secrets`` wraps ``ClientManager.call`` and
``ClientManager.call_with_session``, the two places every tool, the raw
passthrough, the extension tools and the report generator go through, so
that:

* answers have those values replaced by ``***`` (``mask_result``);
* a write that sends ``***`` back is refused before it reaches Zabbix, so
  the placeholder can never be stored over the real value
  (``check_request``);
* ``configuration.export`` of media types is refused, because its answer is
  one YAML/XML/JSON text that carries the same values.

The operator can switch all of this off with the environment variable
``ZABBIX_MCP_INCLUDE_SECRETS=true`` on the server. There is deliberately no
per-call parameter: a session could simply set it. See docs/SECRET-MASKING.md.
"""

from __future__ import annotations

import functools
import json
import os
import re
from typing import Any, Callable

MASK = "***"
ENV_VAR = "ZABBIX_MCP_INCLUDE_SECRETS"

# Media type fields that hold a credential (SMTP password, OAuth secrets).
_MEDIATYPE_SECRET_FIELDS = frozenset({"passwd", "client_secret", "access_token", "refresh_token"})
# How an alert, a user media or a media type is recognised: by its own id
# (Zabbix always returns it at the top level, whatever ``output`` asked for),
# by the key a sub-select nests it under (a sub-select returns only the fields
# it was asked for, so there may be no id), or by the method that was called.
_MEDIA_ID_FIELDS = frozenset({"mediatypeid", "alertid", "mediaid"})
_MEDIA_KEYS = frozenset({"mediatypes", "mediatype", "alerts", "medias"})
_MEDIA_METHODS = ("mediatype.", "alert.")
# An address shorter than this is not searched for in the row's other texts.
_MIN_ECHO_LENGTH = 8
# Fields of one parameter record that say which parameter it is.
_PARAMETER_LABELS = frozenset({"name", "sortorder"})
# A value made of Zabbix macros only ({ALERT.SENDTO}, {$ZABBIX.URL}) says how
# the media type is wired and holds no secret of its own.
_MACROS_ONLY = re.compile(r"\s*(?:\{[$#]?[A-Z][A-Z0-9_.]*\}\s*)+")
_AUDIT_INDEX = re.compile(r"\[[^\]]*\]")
_AUDIT_SUSPECT = re.compile(r"sendto|passwd|client_secret|_token|exec_params|mediatype\.parameters")


class MaskedSecretError(ValueError):
    """The request was not sent to Zabbix (a ValueError, so every tool
    reports its text to the caller)."""


def secrets_disclosed() -> bool:
    """True when the operator asked for real values (off unless set)."""
    return os.environ.get(ENV_VAR, "").strip().lower() in ("1", "true", "yes", "on")


def _mask_value(value: Any) -> Any:
    """Replace every non-empty value; a list keeps its length, so the caller
    still sees that a media exists and how many addresses it has."""
    if isinstance(value, list):
        return [_mask_value(v) for v in value]
    if value is None or value == "":
        return value
    return MASK


def _mask_parameter_value(value: Any) -> Any:
    if isinstance(value, str) and (not value.strip() or _MACROS_ONLY.fullmatch(value)):
        return value
    return _mask_value(value)


def _mask_parameters(value: Any) -> Any:
    """Media type ``parameters`` (webhook: name/value records, script:
    sortorder/value records) and an alert's ``parameters`` (the same
    parameters after macro expansion, as one JSON text)."""
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return _mask_parameter_value(value)
        if isinstance(parsed, (dict, list)):
            return json.dumps(_mask_parameters(parsed), ensure_ascii=False)
        return _mask_parameter_value(value)
    if isinstance(value, dict):
        return {k: _mask_parameter_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [
            {k: v if k in _PARAMETER_LABELS else _mask_parameter_value(v) for k, v in item.items()}
            if isinstance(item, dict) else _mask_parameter_value(item)
            for item in value
        ]
    return _mask_parameter_value(value)


def _audit_masker(key: str) -> Callable[[Any], Any] | None:
    """How to mask the values of one audit detail key such as
    ``user.medias[3].sendto`` or ``mediatype.parameters[7].value``."""
    parts = _AUDIT_INDEX.sub("", key).lower().split(".")
    if "sendto" in parts:
        return _mask_value
    if parts[0] == "mediatype":
        if parts[-1] in _MEDIATYPE_SECRET_FIELDS:
            return _mask_value
        if parts[-1] == "exec_params" or ("parameters" in parts and parts[-1] == "value"):
            return _mask_parameter_value
    return None


def _mask_audit_details(text: str) -> str:
    """``auditlog.get`` records a media address or media type secret that was
    added or changed inside its ``details`` JSON text: key -> [action, new, old]."""
    try:
        details = json.loads(text)
    except ValueError:
        details = None
    if not isinstance(details, dict):
        return MASK if _AUDIT_SUSPECT.search(text.lower()) else text
    changed = False
    for key, value in details.items():
        masker = _audit_masker(str(key))
        if masker is None:
            continue
        details[key] = value[:1] + [masker(v) for v in value[1:]] if isinstance(value, list) else masker(value)
        changed = True
    return json.dumps(details, ensure_ascii=False) if changed else text


def _mask(node: Any, in_media: bool = False) -> Any:
    if isinstance(node, list):
        for i, item in enumerate(node):
            node[i] = _mask(item, in_media)
        return node
    if not isinstance(node, dict):
        return node
    media = in_media or not _MEDIA_ID_FIELDS.isdisjoint(node)
    own_addresses: list[str] = []
    for key, value in node.items():
        k = key.lower() if isinstance(key, str) else key
        if k == "sendto":
            own_addresses += [
                v for v in (value if isinstance(value, list) else [value])
                if isinstance(v, str) and len(v) >= _MIN_ECHO_LENGTH
            ]
            node[key] = _mask_value(value)
        elif media and k in _MEDIATYPE_SECRET_FIELDS:
            node[key] = _mask_value(value)
        elif media and k == "exec_params":
            node[key] = _mask_parameter_value(value)
        elif media and k == "parameters":
            node[key] = _mask_parameters(value)
        elif k == "details" and isinstance(value, str) and "auditid" in node:
            node[key] = _mask_audit_details(value)
        else:
            node[key] = _mask(value, k in _MEDIA_KEYS)
    # An alert's error or message text can quote the address it was sent to.
    for address in own_addresses:
        for key, value in node.items():
            if isinstance(value, str) and address in value:
                node[key] = value.replace(address, MASK)
    return node


def mask_result(method: str, result: Any) -> Any:
    """Mask media addresses and media type secrets in a Zabbix API answer.

    Works on any method's answer, at any nesting depth (selectMedias,
    selectMediatypes, selectAlerts, ...), and changes *result* in place.
    """
    is_media = str(method).lower().startswith(_MEDIA_METHODS)
    if is_media and isinstance(result, dict) and result and all(isinstance(v, dict) for v in result.values()):
        # preservekeys: {"<id>": {...}, ...}
        for row in result.values():
            _mask(row, True)
        return result
    return _mask(result, is_media)


def _find_placeholders(node: Any, path: str, any_field: bool, found: list[str]) -> None:
    if isinstance(node, list):
        for i, item in enumerate(node):
            _find_placeholders(item, f"{path}[{i}]", any_field, found)
    elif isinstance(node, dict):
        for key, value in node.items():
            here = f"{path}.{key}" if path else str(key)
            guarded = any_field or str(key).lower() == "sendto"
            if guarded and (value == MASK or (isinstance(value, list) and MASK in value)):
                found.append(here)
            else:
                _find_placeholders(value, here, any_field, found)


def check_request(method: str, params: Any) -> None:
    """Refuse a request that would store ``***`` over a real value, or that
    would return media type secrets as one text. Raises MaskedSecretError."""
    name = str(method).lower()
    if name == "configuration.export":
        options = params.get("options") if isinstance(params, dict) else None
        if isinstance(options, dict) and any(
            str(k).lower().replace("_", "") == "mediatypes" and v for k, v in options.items()
        ):
            raise MaskedSecretError(
                "configuration.export of media types was not sent: the export is one text that "
                "contains media type parameters and passwords, which this server does not return. "
                "Export media types in the Zabbix frontend, or have the operator set "
                f"{ENV_VAR}=true on the MCP server."
            )
        return
    if name.endswith(".get"):
        return
    found: list[str] = []
    _find_placeholders(params, "", name.startswith("mediatype."), found)
    if found:
        raise MaskedSecretError(
            f"{method} was not sent: {', '.join(found)} is the placeholder '{MASK}' that this "
            "server returns in place of a stored media address or media type secret, not the real "
            "value. Sending it would overwrite the stored value, so nothing was changed. Send the "
            "real value, or have it entered in the Zabbix frontend."
        )


def guard_secrets(call: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator for ``ClientManager.call`` / ``call_with_session``."""

    @functools.wraps(call)
    def wrapper(self: Any, server: str, method: str, params: Any, *args: Any, **kwargs: Any) -> Any:
        if secrets_disclosed():
            return call(self, server, method, params, *args, **kwargs)
        check_request(method, params)
        return mask_result(method, call(self, server, method, params, *args, **kwargs))

    return wrapper
