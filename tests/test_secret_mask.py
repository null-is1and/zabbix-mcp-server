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

"""Stored media addresses and media type secrets never reach the caller.

No live Zabbix server: every row below is made up, and every URL, address
and token in it is fake.
"""

import asyncio
import io
import json
import os
import re
import unittest
from unittest import mock

import zabbix_mcp.server as server_module
from zabbix_mcp.client import ClientManager
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig
from zabbix_mcp.secret_mask import check_request, mask_result
from zabbix_mcp.server import ToolError, _register_tools

# The MCP SDK renamed its server class between major versions; use whichever
# the server itself is built on, so these tests hold across an SDK upgrade.
_McpServer = getattr(server_module, "MCPServer", None) or getattr(server_module, "FastMCP")

FAKE_URL = "https://discord.example/api/webhooks/000000/FAKE-NOT-A-REAL-TOKEN"
FAKE_MAIL = "oncall@example.invalid"
FAKE_TOKEN = "FAKE-bot-token-0000"
FAKE_PASSWORD = "FAKE-smtp-password"
ENV = "ZABBIX_MCP_INCLUDE_SECRETS"


def _alert_row():
    return {
        "alertid": "150",
        "actionid": "9",
        "eventid": "4711",
        "userid": "1",
        "clock": "1765300000",
        "mediatypeid": "71",
        "sendto": FAKE_URL,
        "subject": "Problem: disk full",
        "message": "Disk is 95% full",
        "status": "1",
        "retries": "0",
        "error": "",
        "esc_step": "1",
        "alerttype": "0",
        "p_eventid": "0",
        "acknowledgeid": "0",
        "parameters": json.dumps({
            "discord_endpoint": FAKE_URL,
            "alert_subject": "Problem: disk full",
        }),
    }


def _user_row():
    return {
        "userid": "1",
        "username": "Admin",
        "medias": [
            {"mediaid": "3", "userid": "1", "mediatypeid": "71", "sendto": FAKE_URL,
             "active": "0", "severity": "60", "period": "1-7,00:00-24:00"},
            {"mediaid": "4", "userid": "1", "mediatypeid": "1",
             "sendto": [FAKE_MAIL, "second@example.invalid"],
             "active": "0", "severity": "63", "period": "1-7,00:00-24:00"},
        ],
    }


def _webhook_mediatype_row():
    return {
        "mediatypeid": "71",
        "name": "Discord",
        "type": "4",
        "status": "0",
        "smtp_server": "",
        "username": "",
        "passwd": "",
        "script": "return 'OK';",
        "parameters": [
            {"name": "discord_endpoint", "value": "{ALERT.SENDTO}"},
            {"name": "zabbix_url", "value": "{$ZABBIX.URL}"},
            {"name": "event_when", "value": "{EVENT.DATE} {EVENT.TIME}"},
            {"name": "fallback_endpoint", "value": FAKE_URL},
            {"name": "bot_token", "value": FAKE_TOKEN},
            {"name": "empty_one", "value": ""},
        ],
    }


def _email_mediatype_row():
    return {
        "mediatypeid": "1",
        "name": "Email",
        "type": "0",
        "smtp_server": "mail.example.invalid",
        "smtp_port": "587",
        "username": "zabbix@example.invalid",
        "passwd": FAKE_PASSWORD,
        "client_secret": "FAKE-oauth-client-secret",
        "access_token": "FAKE-oauth-access-token",
        "refresh_token": "FAKE-oauth-refresh-token",
        "parameters": [],
    }


def _script_mediatype_row():
    return {
        "mediatypeid": "5",
        "name": "Pager script",
        "type": "1",
        "exec_path": "pager.sh",
        "exec_params": "{ALERT.SENDTO}\n" + FAKE_TOKEN + "\n",
        "parameters": [
            {"sortorder": "0", "value": "{ALERT.SENDTO}"},
            {"sortorder": "1", "value": FAKE_TOKEN},
        ],
    }


def _dump(obj):
    return json.dumps(obj, default=str)


def _text_of(result):
    """The text of a tool result, whatever shape the MCP SDK hands back
    (a string, content blocks, or a tuple of blocks and structured data)."""
    if isinstance(result, str):
        return result
    if isinstance(result, dict):
        return "".join(_text_of(v) for v in result.values())
    if isinstance(result, (list, tuple)):
        return "".join(_text_of(item) for item in result)
    for attribute in ("text", "content"):
        if getattr(result, attribute, None) is not None:
            return _text_of(getattr(result, attribute))
    return ""


class TestAlertRows(unittest.TestCase):
    def test_sendto_is_masked(self):
        rows = mask_result("alert.get", [_alert_row()])
        self.assertEqual(rows[0]["sendto"], "***")

    def test_delivery_fields_are_untouched(self):
        row = mask_result("alert.get", [_alert_row()])[0]
        kept = {k: row[k] for k in (
            "alertid", "actionid", "clock", "mediatypeid", "subject",
            "message", "status", "retries", "error", "esc_step",
        )}
        self.assertEqual(kept, {
            "alertid": "150", "actionid": "9", "clock": "1765300000",
            "mediatypeid": "71", "subject": "Problem: disk full",
            "message": "Disk is 95% full", "status": "1", "retries": "0",
            "error": "", "esc_step": "1",
        })

    def test_resolved_webhook_parameters_do_not_carry_the_address(self):
        row = mask_result("alert.get", [_alert_row()])[0]
        self.assertNotIn("discord.example", row["parameters"])
        self.assertEqual(
            json.loads(row["parameters"]),
            {"discord_endpoint": "***", "alert_subject": "***"},
        )

    def test_empty_sendto_stays_empty(self):
        row = _alert_row()
        row["sendto"] = ""
        self.assertEqual(mask_result("alert.get", [row])[0]["sendto"], "")

    def test_preservekeys_result_is_masked(self):
        result = mask_result("alert.get", {"150": _alert_row()})
        self.assertEqual(result["150"]["sendto"], "***")
        self.assertEqual(result["150"]["status"], "1")

    def test_row_with_only_its_id_and_parameters(self):
        """output: ["parameters"] returns no mediatypeid to recognise the row by."""
        row = {"alertid": "150", "parameters": json.dumps({"discord_endpoint": FAKE_URL})}
        masked = mask_result("alert.get", [row])[0]
        self.assertEqual(json.loads(masked["parameters"]), {"discord_endpoint": "***"})
        self.assertEqual(masked["alertid"], "150")

    def test_address_echoed_in_error_and_message_is_removed(self):
        row = _alert_row()
        row["error"] = "POST " + FAKE_URL + " failed: 404"
        row["message"] = "sent via " + FAKE_URL
        masked = mask_result("alert.get", [row])[0]
        self.assertEqual(masked["error"], "POST *** failed: 404")
        self.assertEqual(masked["message"], "sent via ***")
        self.assertEqual(masked["subject"], "Problem: disk full")

    def test_method_name_case_does_not_matter(self):
        self.assertNotIn(FAKE_URL, _dump(mask_result("Alert.Get", [_alert_row()])))


class TestUserMedias(unittest.TestCase):
    def test_string_sendto_is_masked(self):
        user = mask_result("user.get", [_user_row()])[0]
        self.assertEqual(user["medias"][0]["sendto"], "***")

    def test_list_sendto_is_masked_per_address(self):
        user = mask_result("user.get", [_user_row()])[0]
        self.assertEqual(user["medias"][1]["sendto"], ["***", "***"])

    def test_media_is_still_visible(self):
        user = mask_result("user.get", [_user_row()])[0]
        self.assertEqual(
            [(m["mediaid"], m["mediatypeid"], m["active"], m["severity"]) for m in user["medias"]],
            [("3", "71", "0", "60"), ("4", "1", "0", "63")],
        )
        self.assertEqual(user["username"], "Admin")

    def test_nested_mediatypes_select_is_masked(self):
        row = _user_row()
        row["mediatypes"] = [_webhook_mediatype_row(), _email_mediatype_row()]
        text = _dump(mask_result("user.get", [row]))
        for secret in (FAKE_URL, FAKE_TOKEN, FAKE_PASSWORD):
            self.assertNotIn(secret, text)


class TestMediatypeRows(unittest.TestCase):
    def test_webhook_parameter_values_are_masked(self):
        row = mask_result("mediatype.get", [_webhook_mediatype_row()])[0]
        values = {p["name"]: p["value"] for p in row["parameters"]}
        self.assertEqual(values["fallback_endpoint"], "***")
        self.assertEqual(values["bot_token"], "***")

    def test_macro_only_and_empty_values_stay_readable(self):
        row = mask_result("mediatype.get", [_webhook_mediatype_row()])[0]
        values = {p["name"]: p["value"] for p in row["parameters"]}
        self.assertEqual(values["discord_endpoint"], "{ALERT.SENDTO}")
        self.assertEqual(values["zabbix_url"], "{$ZABBIX.URL}")
        self.assertEqual(values["event_when"], "{EVENT.DATE} {EVENT.TIME}")
        self.assertEqual(values["empty_one"], "")

    def test_a_secret_wrapped_around_a_macro_is_masked(self):
        row = _webhook_mediatype_row()
        row["parameters"] = [{"name": "url", "value": "{$ZABBIX.URL}/hook?key=" + FAKE_TOKEN}]
        masked = mask_result("mediatype.get", [row])[0]
        self.assertEqual(masked["parameters"][0]["value"], "***")

    def test_password_and_oauth_secrets_are_masked(self):
        row = mask_result("mediatype.get", [_email_mediatype_row()])[0]
        self.assertEqual(
            (row["passwd"], row["client_secret"], row["access_token"], row["refresh_token"]),
            ("***", "***", "***", "***"),
        )

    def test_non_secret_fields_are_untouched(self):
        row = mask_result("mediatype.get", [_email_mediatype_row()])[0]
        self.assertEqual(
            (row["mediatypeid"], row["name"], row["smtp_server"], row["smtp_port"], row["username"]),
            ("1", "Email", "mail.example.invalid", "587", "zabbix@example.invalid"),
        )

    def test_script_parameters_and_exec_params_are_masked(self):
        row = mask_result("mediatype.get", [_script_mediatype_row()])[0]
        self.assertEqual(
            row["parameters"],
            [{"sortorder": "0", "value": "{ALERT.SENDTO}"}, {"sortorder": "1", "value": "***"}],
        )
        self.assertEqual(row["exec_params"], "***")
        self.assertEqual(row["exec_path"], "pager.sh")

    def test_row_without_its_id_is_still_masked(self):
        row = _email_mediatype_row()
        del row["mediatypeid"]
        self.assertNotIn(FAKE_PASSWORD, _dump(mask_result("mediatype.get", [row])))


class TestNestedSelects(unittest.TestCase):
    def test_event_with_alerts_and_acknowledges(self):
        event = {
            "eventid": "4711",
            "name": "disk full",
            "alerts": [_alert_row()],
            "acknowledges": [{"acknowledgeid": "1", "userid": "1", "message": "looking", "action": "6"}],
        }
        masked = mask_result("event.get", [event])[0]
        self.assertNotIn("discord.example", _dump(masked))
        self.assertEqual(masked["alerts"][0]["sendto"], "***")
        self.assertEqual(masked["alerts"][0]["status"], "1")
        self.assertEqual(masked["acknowledges"][0]["message"], "looking")

    def test_nested_rows_that_carry_no_ids(self):
        """A sub-select returns only the fields it was asked for."""
        event = {"eventid": "4711", "alerts": [{"parameters": json.dumps({"discord_endpoint": FAKE_URL})}]}
        user = {"userid": "1", "mediatypes": [{"parameters": [{"name": "bot_token", "value": FAKE_TOKEN}]}],
                "medias": [{"sendto": FAKE_URL}]}
        self.assertNotIn("discord.example", _dump(mask_result("event.get", [event])))
        masked = mask_result("user.get", [user])[0]
        self.assertEqual(masked["mediatypes"], [{"parameters": [{"name": "bot_token", "value": "***"}]}])
        self.assertEqual(masked["medias"], [{"sendto": "***"}])

    def test_alert_with_nested_mediatypes_and_users(self):
        row = _alert_row()
        row["mediatypes"] = [_email_mediatype_row()]
        row["users"] = [_user_row()]
        text = _dump(mask_result("alert.get", [row]))
        for secret in (FAKE_URL, FAKE_PASSWORD, FAKE_MAIL):
            self.assertNotIn(secret, text)

    def test_action_message_operations_are_untouched(self):
        action = {
            "actionid": "9",
            "name": "Problems to chat",
            "operations": [{
                "operationid": "12",
                "operationtype": "0",
                "opmessage": {"default_msg": "1", "subject": "", "message": "", "mediatypeid": "71"},
                "opmessage_usr": [{"userid": "1"}],
            }],
        }
        expected = json.loads(json.dumps(action))
        self.assertEqual(mask_result("action.get", [action]), [expected])


class TestAuditlogDetails(unittest.TestCase):
    def _row(self, details):
        return {"auditid": "abc", "resourcetype": "0", "action": "1", "details": json.dumps(details)}

    def test_added_media_address_is_masked(self):
        row = self._row({
            "user.medias[3]": ["add"],
            "user.medias[3].mediatypeid": ["add", "71"],
            "user.medias[3].sendto": ["add", FAKE_URL],
        })
        details = json.loads(mask_result("auditlog.get", [row])[0]["details"])
        self.assertEqual(details, {
            "user.medias[3]": ["add"],
            "user.medias[3].mediatypeid": ["add", "71"],
            "user.medias[3].sendto": ["add", "***"],
        })

    def test_updated_media_address_masks_old_and_new(self):
        row = self._row({"user.medias[3].sendto": ["update", FAKE_URL, "https://old.example.invalid/hook"]})
        details = json.loads(mask_result("auditlog.get", [row])[0]["details"])
        self.assertEqual(details, {"user.medias[3].sendto": ["update", "***", "***"]})

    def test_mediatype_secrets_are_masked_and_names_kept(self):
        row = self._row({
            "mediatype.parameters[7].name": ["add", "bot_token"],
            "mediatype.parameters[7].value": ["add", FAKE_TOKEN],
            "mediatype.passwd": ["update", FAKE_PASSWORD, "FAKE-old-password"],
            "mediatype.name": ["update", "Discord", "Chat"],
        })
        details = json.loads(mask_result("auditlog.get", [row])[0]["details"])
        self.assertEqual(details, {
            "mediatype.parameters[7].name": ["add", "bot_token"],
            "mediatype.parameters[7].value": ["add", "***"],
            "mediatype.passwd": ["update", "***", "***"],
            "mediatype.name": ["update", "Discord", "Chat"],
        })

    def test_unparseable_details_that_mention_a_media_address_are_dropped(self):
        row = {"auditid": "abc", "details": "user.medias[3].sendto: " + FAKE_URL}
        self.assertEqual(mask_result("auditlog.get", [row])[0]["details"], "***")

    def test_unrelated_details_are_returned_unchanged(self):
        text = json.dumps({"host.name": ["update", "new", "old"]})
        row = {"auditid": "abc", "details": text}
        self.assertEqual(mask_result("auditlog.get", [row])[0]["details"], text)


class TestUnrelatedResults(unittest.TestCase):
    def test_script_item_parameters_are_not_touched(self):
        item = {
            "itemid": "1", "name": "Script item", "type": "21",
            "parameters": [{"name": "url", "value": "https://status.example.invalid/api"}],
        }
        expected = json.loads(json.dumps(item))
        self.assertEqual(mask_result("item.get", [item]), [expected])

    def test_generated_api_token_is_not_touched(self):
        result = [{"tokenid": "5", "token": "FAKE-generated-api-token"}]
        self.assertEqual(mask_result("token.generate", result), [{"tokenid": "5", "token": "FAKE-generated-api-token"}])

    def test_scalar_results_pass_through(self):
        self.assertEqual(mask_result("alert.get", "12"), "12")
        self.assertIs(mask_result("user.logout", True), True)
        self.assertIsNone(mask_result("host.get", None))
        self.assertEqual(mask_result("host.get", [{"hostid": "1", "host": "web01"}]), [{"hostid": "1", "host": "web01"}])


class TestWriteBackIsRefused(unittest.TestCase):
    def test_user_update_with_masked_string_address(self):
        params = {"userid": "1", "medias": [{"mediatypeid": "71", "sendto": "***", "active": "0"}]}
        with self.assertRaises(ValueError) as ctx:
            check_request("user.update", params)
        self.assertIn("medias[0].sendto", str(ctx.exception))
        self.assertIn("not sent", str(ctx.exception))

    def test_user_update_with_masked_address_in_a_list(self):
        params = {"userid": "1", "medias": [{"mediatypeid": "1", "sendto": [FAKE_MAIL, "***"]}]}
        with self.assertRaises(ValueError):
            check_request("user.update", params)

    def test_several_users_in_one_call(self):
        params = [
            {"userid": "1", "medias": [{"mediatypeid": "1", "sendto": [FAKE_MAIL]}]},
            {"userid": "2", "medias": [{"mediatypeid": "71", "sendto": "***"}]},
        ]
        with self.assertRaises(ValueError):
            check_request("user.update", params)

    def test_mediatype_update_with_masked_parameter_value(self):
        params = {"mediatypeid": "71", "parameters": [
            {"name": "discord_endpoint", "value": "{ALERT.SENDTO}"},
            {"name": "bot_token", "value": "***"},
        ]}
        with self.assertRaises(ValueError) as ctx:
            check_request("mediatype.update", params)
        self.assertIn("parameters[1].value", str(ctx.exception))

    def test_mediatype_update_with_masked_password(self):
        with self.assertRaises(ValueError):
            check_request("mediatype.update", {"mediatypeid": "1", "passwd": "***"})

    def test_mediatype_create_with_masked_value(self):
        with self.assertRaises(ValueError):
            check_request("mediatype.create", {"name": "Copy", "type": "4", "parameters": [{"name": "t", "value": "***"}]})

    def test_real_values_are_allowed(self):
        check_request("user.update", {"userid": "1", "medias": [{"mediatypeid": "71", "sendto": FAKE_URL}]})
        check_request("mediatype.update", {"mediatypeid": "71", "parameters": [{"name": "t", "value": FAKE_TOKEN}]})
        check_request("mediatype.update", {"mediatypeid": "71", "status": "1"})
        check_request("user.delete", ["3", "4"])

    def test_a_read_filter_is_not_a_write(self):
        check_request("alert.get", {"filter": {"sendto": "***"}})

    def test_placeholder_elsewhere_is_not_refused(self):
        check_request("host.update", {"hostid": "1", "description": "***"})


class TestMediatypeExportIsRefused(unittest.TestCase):
    def test_export_of_media_types(self):
        with self.assertRaises(ValueError) as ctx:
            check_request("configuration.export", {"format": "yaml", "options": {"mediaTypes": ["71"]}})
        self.assertIn(ENV, str(ctx.exception))

    def test_export_of_templates_is_allowed(self):
        check_request("configuration.export", {"format": "yaml", "options": {"templates": ["10001"], "mediaTypes": []}})


def _manager(read_only=False):
    cfg = AppConfig(
        server=ServerConfig(),
        zabbix_servers={
            "test": ZabbixServerConfig(name="test", url="http://localhost", api_token="dummy", read_only=read_only),
        },
    )
    return ClientManager(cfg)


class _FakeZabbix:
    """Stands in for the Zabbix API behind ClientManager: records what was
    sent and answers with canned rows."""

    def __init__(self, mgr, answers):
        self.sent = []
        self._answers = answers
        mgr._get_client = lambda server: object()
        mgr._do_call = self._do_call
        mgr.get_version = lambda server: "7.4.0"

    def _do_call(self, client, method, params):
        self.sent.append((method, params))
        return self._answers.get(method, [])

    def methods(self):
        return [method for method, _ in self.sent]


class _EnvCase(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(ENV, None)


class TestClientManagerCall(_EnvCase):
    def test_read_through_the_client_is_masked(self):
        mgr = _manager()
        _FakeZabbix(mgr, {"alert.get": [_alert_row()]})
        rows = mgr.call("test", "alert.get", {"output": "extend"})
        self.assertNotIn("discord.example", _dump(rows))
        self.assertEqual(rows[0]["alertid"], "150")

    def test_masked_write_never_reaches_zabbix(self):
        mgr = _manager()
        zabbix = _FakeZabbix(mgr, {"user.update": {"userids": ["1"]}})
        with self.assertRaises(ValueError):
            mgr.call("test", "user.update", {"userid": "1", "medias": [{"mediatypeid": "71", "sendto": "***"}]})
        self.assertNotIn("user.update", zabbix.methods())

    def test_real_write_reaches_zabbix_unchanged(self):
        mgr = _manager()
        zabbix = _FakeZabbix(mgr, {"user.update": {"userids": ["1"]}})
        params = {"userid": "1", "medias": [{"mediatypeid": "71", "sendto": FAKE_URL}]}
        self.assertEqual(mgr.call("test", "user.update", params), {"userids": ["1"]})
        self.assertEqual(zabbix.sent, [("user.update", {"userid": "1", "medias": [{"mediatypeid": "71", "sendto": FAKE_URL}]})])

    def test_operator_opt_in_returns_real_values(self):
        os.environ[ENV] = "true"
        mgr = _manager()
        _FakeZabbix(mgr, {"alert.get": [_alert_row()]})
        self.assertEqual(mgr.call("test", "alert.get", {})[0]["sendto"], FAKE_URL)

    def test_opt_in_needs_an_explicit_true(self):
        for value in ("", "0", "false", "no", "off"):
            os.environ[ENV] = value
            mgr = _manager()
            _FakeZabbix(mgr, {"alert.get": [_alert_row()]})
            self.assertEqual(mgr.call("test", "alert.get", {})[0]["sendto"], "***", value)

    def test_session_call_is_masked(self):
        mgr = _manager()
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": [_user_row()]}).encode()
        response = mock.MagicMock()
        response.__enter__.return_value = io.BytesIO(body)
        with mock.patch("urllib.request.urlopen", return_value=response):
            rows = mgr.call_with_session("test", "user.get", {"selectMedias": "extend"}, "FAKE-session-id")
        self.assertEqual(rows[0]["medias"][0]["sendto"], "***")


class TestTools(_EnvCase):
    """The tools a session actually calls, registered the way the server registers them."""

    def _tools(self, answers):
        mgr = _manager()
        zabbix = _FakeZabbix(mgr, answers)
        mcp = _McpServer(name="test")
        _register_tools(mcp, mgr)
        return mcp, zabbix

    def _call(self, tools, name, arguments):
        """Everything the caller would receive, as one text."""
        return _text_of(asyncio.run(tools.call_tool(name, arguments)))

    def test_alert_get_tool(self):
        tools, _ = self._tools({"alert.get": [_alert_row()]})
        text = self._call(tools, "alert_get", {"output": "extend"})
        self.assertNotIn("discord.example", text)
        self.assertIn('"sendto": "***"', text)
        self.assertIn('"alertid": "150"', text)

    def test_user_get_tool_with_medias(self):
        tools, _ = self._tools({"user.get": [_user_row()]})
        text = self._call(tools, "user_get", {"output": "extend"})
        self.assertNotIn("discord.example", text)
        self.assertNotIn("example.invalid", text)
        self.assertIn('"mediaid": "3"', text)

    def test_mediatype_get_tool(self):
        tools, _ = self._tools({"mediatype.get": [_webhook_mediatype_row(), _email_mediatype_row()]})
        text = self._call(tools, "mediatype_get", {"output": "extend"})
        for secret in (FAKE_URL, FAKE_TOKEN, FAKE_PASSWORD):
            self.assertNotIn(secret, text)
        self.assertIn("{ALERT.SENDTO}", text)

    def test_raw_passthrough_read(self):
        tools, _ = self._tools({"user.get": [_user_row()]})
        text = self._call(tools, "zabbix_raw_api_call", {
            "method": "user.get", "params": {"selectMedias": "extend"},
        })
        self.assertNotIn("discord.example", text)
        self.assertNotIn("example.invalid", text)

    def test_raw_passthrough_write_back_is_refused(self):
        tools, zabbix = self._tools({"user.update": {"userids": ["1"]}})
        with self.assertRaises(ToolError) as ctx:
            self._call(tools, "zabbix_raw_api_call", {
                "method": "user.update",
                "params": {"userid": "1", "medias": [{"mediatypeid": "71", "sendto": "***"}]},
            })
        self.assertIn("medias[0].sendto", str(ctx.exception))
        self.assertNotIn("user.update", zabbix.methods())

    def test_user_update_tool_write_back_is_refused(self):
        tools, zabbix = self._tools({"user.update": {"userids": ["1"]}})
        with self.assertRaises(ToolError):
            self._call(tools, "user_update", {
                "params": {"userid": "1", "medias": [{"mediatypeid": "71", "sendto": "***"}]},
            })
        self.assertNotIn("user.update", zabbix.methods())

    def test_prepared_action_write_back_is_refused(self):
        tools, zabbix = self._tools({"mediatype.update": {"mediatypeids": ["71"]}})
        prepared = self._call(tools, "action_prepare", {
            "action": "mediatype.update",
            "params": {"mediatypeid": "71", "parameters": [{"name": "bot_token", "value": "***"}]},
        })
        token = re.search(r'"confirmation_token": "([^"]+)"', prepared).group(1)
        with self.assertRaises(ToolError):
            self._call(tools, "action_confirm", {"confirmation_token": token})
        self.assertNotIn("mediatype.update", zabbix.methods())

    def test_export_tool_refuses_media_types(self):
        tools, zabbix = self._tools({"configuration.export": "zabbix_export: {}"})
        with self.assertRaises(ToolError):
            self._call(tools, "zabbix_raw_api_call", {
                "method": "configuration.export",
                "params": {"format": "yaml", "options": {"mediaTypes": ["71"]}},
            })
        self.assertNotIn("configuration.export", zabbix.methods())


if __name__ == "__main__":
    unittest.main()
