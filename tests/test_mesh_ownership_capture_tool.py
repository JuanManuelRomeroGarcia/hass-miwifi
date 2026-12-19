"""Offline checks for the manual #396 lab tool; never use a real router."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import mesh_ownership_capture as capture_tool


class CaptureTests(unittest.IsolatedAsyncioTestCase):
    async def test_report_contains_only_selected_data_and_bounded_reads(self):
        capture = capture_tool.Capture()
        mac, ip, name, secret = '02:00:00:12:34:56', '192.168.10.201', 'sample-name', 'sample-password'
        row = dict(mac=mac, parent=mac.lower(), ip=[{'ip': ip, 'active': 1}],
                   interface=name, ssid=name, name=name, password=secret)
        client = Mock(get=AsyncMock(side_effect=[
            {'code': 0, 'list': [row]}, {'code': '0', 'devices': [row]}, ValueError(secret + ip),
        ]))
        await capture.sample('main', client, 'before')
        observations = capture.report['observations']
        self.assertEqual([x.args[0] for x in client.get.await_args_list], list(capture_tool.ENDPOINTS))
        self.assertEqual([x['status'] for x in observations], ['data', 'data', 'error'])
        self.assertEqual(observations[0]['clients'][0]['mac'], observations[1]['clients'][0]['parent']['mac'])
        self.assertEqual(observations[0]['clients'][0]['ip_activity'], [{'active': 1}])
        out = json.dumps(capture.report)
        for value in (mac, ip, name, secret):
            self.assertNotIn(value, out)

    async def test_transport_refuses_repeat_login_wrong_host_and_nonlisted_calls(self):
        impl = capture_tool.load_luci()
        transport = Mock(post=AsyncMock(), get=AsyncMock())
        client = capture_tool.make_client(impl, transport, '192.168.10.1', 'dummy-password', 'sha256')
        root = 'http://192.168.10.1/cgi-bin/luci'
        login_url = f'{root}/api/xqsystem/login'
        await client._request_with_retry('post', login_url, data={}, timeout=8)
        client._token = 'dummy-token'
        await client._request_with_retry('get', f'{root}/;stok=dummy-token/api/{capture_tool.ENDPOINTS[0]}', timeout=8)
        for method, url in [('post', login_url), ('get', f'{root}/;stok=dummy-token/api/not-in-catalogue'),
                            ('get', 'http://192.168.10.2/cgi-bin/luci/api/misystem/devicelist')]:
            with self.assertRaises(ValueError):
                await client._request_with_retry(method, url, timeout=8)
        transport.post.assert_awaited_once()
        transport.get.assert_awaited_once()

    async def test_current_luci_client_can_sample_through_mock_transport(self):
        from httpx import Response

        impl = capture_tool.load_luci()
        transport = Mock(post=AsyncMock(return_value=Response(200, json={'code': 0, 'token': 'mock-session'})),
                         get=AsyncMock(side_effect=[
                             Response(200, json={'code': 0, 'list': []}),
                             Response(200, json={'code': 0, 'devices': []}),
                             Response(200, json={'code': 404}),
                         ]))
        client = capture_tool.make_client(impl, transport, '192.168.10.1', 'dummy-password', 'sha256')
        await client.login()
        capture = capture_tool.Capture()
        await capture.sample('main', client, 'before')
        self.assertEqual([x['status'] for x in capture.report['observations']],
                         ['empty', 'empty', 'unavailable'])
        transport.post.assert_awaited_once()
        self.assertEqual(transport.get.await_count, 3)

    def test_only_local_ipv4(self):
        self.assertEqual(capture_tool.private_ipv4('192.168.10.1'), '192.168.10.1')
        for value in ('198.51.100.1', '::1', 'https://192.168.10.1'):
            with self.assertRaises(ValueError):
                capture_tool.private_ipv4(value)
