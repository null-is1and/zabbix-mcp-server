# Media addresses and media type secrets are masked

This fork's addition; the code is `src/zabbix_mcp/secret_mask.py`, hooked into
`ClientManager.call` and `ClientManager.call_with_session` with `@guard_secrets`.

Zabbix returns a user's media address (`sendto`) and a media type's parameters
and password in plain text to any API caller. A chat webhook URL stored as a
media address is a credential, and through an MCP server it ends up in the
transcript of whichever session asked. This server replaces those values with
`***` before any tool returns them.

The mask sits where every Zabbix call passes, so it covers the dedicated tools
(`alert_get`, `user_get`, `mediatype_get`, `event_get`, `problem_get`,
`auditlog_get`, ...), `zabbix_raw_api_call`, `action_confirm`, the extension
tools and the report generator alike.

## What is masked

| Where | Field | Rule |
|-|-|-|
| anywhere, at any depth (`alert.get`, `user.get` + `selectMedias`, `event.get`/`problem.get` + `selectAlerts`, ...) | `sendto` | every non-empty value becomes `***`; a list keeps its length (`["***", "***"]`); e-mail addresses and phone numbers are masked too |
| media type objects (`mediatype.get`, `selectMediatypes`) | `passwd`, `client_secret`, `access_token`, `refresh_token` | every non-empty value |
| media type objects | `parameters[].value` (webhook and script), `exec_params` | masked unless empty or made of Zabbix macros only (`{ALERT.SENDTO}`, `{$ZABBIX.URL}`); parameter names stay |
| alert rows | `parameters` (the webhook parameters after macro expansion, one JSON text) | every value; the keys stay |
| alert rows | `error`, `message`, `subject` and any other text | the row's own `sendto` value is replaced by `***` where the text quotes it (only when `sendto` is part of the row) |
| `auditlog.get` | `details` | values of `...sendto`, `mediatype.passwd` (and the OAuth fields), `mediatype.parameters[n].value`; a `details` text that cannot be parsed and mentions one of them becomes `***` |

Rows are recognised by their id (`alertid`, `mediaid`, `mediatypeid`), by the
key a sub-select nests them under (`alerts`, `medias`, `mediatypes`) or by the
method (`alert.*`, `mediatype.*`), so asking for `output: ["parameters"]`
alone does not get around the mask.

Everything else is returned as before: `alertid`, `clock`, `status`, `error`,
`retries`, `mediatypeid`, `subject`, `message`, a media's `mediaid`, `active`,
`severity` and `period`, a media type's name, type, SMTP server and script.
"Was the alert delivered" and "does this user have a media" can still be
answered; "to which address" cannot.

## Writes

A write that carries the placeholder is refused before it reaches Zabbix, so
`***` can never be stored over a real value:

- `sendto` equal to `***` (or a list containing it) in any write, e.g.
  `user.update` / `user.create` medias;
- any value equal to `***` in a `mediatype.*` write (`passwd`, a parameter
  value, ...).

The tool answers with an error that names the field. The stored value is not
restored on the caller's behalf: `user.update` and `mediatype.update` replace
the whole `medias` / `parameters` list, so a read-edit-write round trip of
those lists needs the real values, entered in the Zabbix frontend or sent by
a caller who knows them. Updates that leave those fields out are unaffected.

`configuration.export` with `options.mediaTypes` is refused as well: its
answer is one YAML/XML/JSON text holding the same parameters and passwords.

## Seeing the real values

Set `ZABBIX_MCP_INCLUDE_SECRETS=true` (also `1`, `yes`, `on`) in the server's
environment and restart it. Masking, the write check and the export refusal
are then all off and the server behaves as upstream does. It is off by
default, and there is no per-call parameter on purpose: a session could set it.

## Limits

- This keeps secrets out of transcripts by accident; it is not a defence
  against a caller who is out to get them (`search` on `sendto` still answers
  whether a prefix matches, and a caller with write access can change media).
- Not masked: a media type's `script` source and `event_menu_url`, an alert's
  `message` and `subject`, and credentials outside media (HTTP agent item
  passwords, connector tokens, script parameters). Zabbix itself already hides
  secret macros.
- Audit details are matched in the Zabbix 6.0+ format
  (`"user.medias[3].sendto": ["add", "..."]`).
