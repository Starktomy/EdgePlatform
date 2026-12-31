"""Independent HTTP/3 client for the isolated CDN smoke test."""
import asyncio
from contextlib import asynccontextmanager
import ssl
import subprocess

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, StreamReset


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        self.requests = {}
        self.negotiated = None

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            self.negotiated = event.alpn_protocol
        elif isinstance(event, (ConnectionTerminated, StreamReset)):
            for stream_id, (done, _, _) in self.requests.items():
                if not done.done() and (isinstance(event, ConnectionTerminated) or event.stream_id == stream_id):
                    done.set_exception(ConnectionError(str(event)))
            return
        for frame in self.h3.handle_event(event):
            if not isinstance(frame, (HeadersReceived, DataReceived)) or frame.stream_id not in self.requests:
                continue
            done, headers, body = self.requests[frame.stream_id]
            if isinstance(frame, HeadersReceived):
                headers.update(frame.headers)
            else:
                body.extend(frame.data)
            if frame.stream_ended and not done.done():
                done.set_result((int(headers[b':status']), bytes(body), headers))

    async def request(self, path, *, authority=None, headers=(), data=None, length=True):
        stream_id = self._quic.get_next_available_stream_id()
        fields = [(b':method', b'GET' if data is None else b'POST'), (b':scheme', b'https'),
                  (b':authority', authority or self.authority), (b':path', path.encode()),
                  (b'accept', b'*/*'), (b'user-agent', self.user_agent), *headers]
        if data is not None and length:
            fields.append((b'content-length', str(len(data)).encode()))
        done = asyncio.get_running_loop().create_future()
        self.requests[stream_id] = (done, {}, bytearray())
        try:
            self.h3.send_headers(stream_id, fields, end_stream=data is None)
            if data is not None:
                self.h3.send_data(stream_id, data, end_stream=True)
            self.transmit()
            return await asyncio.wait_for(done, 6)
        finally:
            del self.requests[stream_id]


@asynccontextmanager
async def session(cert, host, port):
    config = QuicConfiguration(is_client=True, alpn_protocols=['h3'], server_name=host,
                               cafile=str(cert), verify_mode=ssl.CERT_REQUIRED)
    async with asyncio.timeout(18):
        async with connect('127.0.0.1', port, configuration=config, create_protocol=Client) as client:
            assert client.negotiated == 'h3'
            client.authority = f'{host}:{port}'.encode()
            client.user_agent = b'curl/' + subprocess.check_output(['curl', '--version']).split()[1]
            yield client


async def revalidate(client, prefix):
    expected = prefix + b'/revalidate/h3'
    code, body, headers = await client.request('/revalidate/h3')
    assert (code, body, headers[b'x-edge-cache']) == (200, expected, b'MISS')
    await asyncio.sleep(1.1)
    code, body, headers = await client.request('/revalidate/h3')
    assert (code, body, headers[b'x-edge-cache']) == (200, expected, b'REVALIDATED')
    assert int(headers[b'content-length']) == len(expected)
    assert (await client.request('/revalidate/h3', headers=[(b'if-none-match', b'"v1"')]))[:2] == (304, b'')
    code, body, headers = await client.request('/revalidate/h3')
    assert (code, body, headers[b'x-edge-cache']) == (200, expected, b'HIT')


async def exercise(cert, port):
    async with session(cert, 'a.test', port) as client:
        await revalidate(client, b'alpha')
        status, body, headers = await client.request('/')
        assert (status, body, headers.get(b'x-edge-cache')) == (200, b'alpha/', b'HIT'), (status, body, headers)
        assert headers[b'alt-svc'] == f'h3=":{port}"; ma=300'.encode()
        assert b'connection' not in headers and b'transfer-encoding' not in headers
        assert (await client.request('/', authority=b'b.test'))[0] == 421
        assert (await client.request('/denied/file'))[0] == 403
        for header in [(b'cookie', b'test=1'), (b'authorization', b'Bearer test')]:
            assert (await client.request('/', headers=[header]))[2][b'x-edge-cache'] == b'BYPASS'
        for state in (b'MISS', b'HIT'):
            status, body, headers = await client.request('/quic?lang=en')
            assert (status, body, headers.get(b'x-edge-cache')) == (200, b'alpha/quic?lang=en', state)
        browser = [
            (b'priority', b'u=0, i'), (b'sec-ch-ua', b'"Chromium";v="156"'),
            (b'sec-ch-ua-mobile', b'?0'), (b'sec-ch-ua-platform', b'"Linux"'),
            (b'sec-fetch-site', b'none'), (b'sec-fetch-mode', b'navigate'),
            (b'sec-fetch-dest', b'document'), (b'sec-fetch-user', b'?1'),
            (b'upgrade-insecure-requests', b'1'),
        ]
        page = f'https://a.test:{port}/page'.encode()
        asset = browser[:4] + [(b'sec-fetch-site', b'same-origin'), (b'sec-fetch-mode', b'cors'),
                               (b'sec-fetch-dest', b'empty'), (b'referer', page)]
        for path, fields in [('/page', browser), ('/asset.js', asset)]:
            for state in (b'MISS', b'HIT'):
                status, body, headers = await client.request(path, headers=fields)
                assert (status, body, headers[b'x-edge-cache']) == (200, b'alpha' + path.encode(), state)
            assert (await client.request(path, headers=fields + [(b'cookie', b'session=1')]))[2][b'x-edge-cache'] == b'BYPASS'
        for ref, state in [(page + b'2', b'MISS'), (page + b'?id=1', b'BYPASS'), (page, b'HIT')]:
            fields = asset[:-1] + [(b'referer', ref)]
            assert (await client.request('/asset.js', headers=fields))[2][b'x-edge-cache'] == state
        assert (await client.request('/echo', data=b'post body'))[:2] == (200, b'post body')
        for state in (b'MISS', b'HIT'):
            status, body, headers = await client.request('/streaming')
            assert (status, len(body), headers[b'x-edge-cache']) == (200, 256 * 1024, state)
            assert body == b"x" * (256 * 1024)
        reply = await client.request('/streaming', headers=[(b'range', b'bytes=-25000')])
        assert reply[:2] == (206, b'x' * 25000) and reply[2][b'x-edge-cache'] == b'HIT'
        video = bytes(range(256)) * 2048
        # Each range has its own flight. A matching request waits for that
        # range's disk commit, which can finish after the last QUIC frame.
        # Verify both fills before asking for a slice spanning the two.
        for a, b, state in [(0, 119999, b'MISS'), (120000, 250000, b'MISS'),
                            (0, 119999, b'HIT'), (120000, 250000, b'HIT'),
                            (110000, 160123, b'HIT')]:
            fields = [(b'range', f'bytes={a}-{b}'.encode())]
            status, data, h = await client.request('/video', headers=fields)
            actual = status, len(data), h.get(b'x-edge-cache')
            assert actual == (206, b-a+1, state), (a, b, state, actual)
            assert data == video[a:b+1] and h[b'content-range'] == f'bytes {a}-{b}/{len(video)}'.encode()
        print('OK  HTTP/3 full disk objects, suffix seeks and two validated video ranges')
        same = await asyncio.gather(*(client.request('/concurrent') for _ in range(16)))
        assert all((s, b) == (200, b'alpha/concurrent') for s, b, _ in same)
        assert [h[b'x-edge-cache'] for _, _, h in same].count(b'HIT') == 15
        paths = [f'/stream/{i}' for i in range(8)]
        replies = await asyncio.gather(*(client.request(path) for path in paths))
        for path, (status, body, _) in zip(paths, replies):
            assert status == 200 and body == b'alpha' + path.encode(), (path, status, body)
    print('OK  Verified QUIC, shared cache, SNI isolation, denial, bypass and concurrent HTTP/3 streams')


async def waf(cert, host, port):
    async with session(cert, host, port) as client:
        assert (await client.request('/limited'))[0] == 429
        assert (await client.request('/pr%69vate'))[0] == 403
        assert (await client.request('/listing'))[0] == 403
        assert (await client.request('/quic-logged?omit=sensitive'))[:2] == (200, b'alpha/quic-logged?omit=sensitive')
        fields = [(b'content-type', b'application/json'), (b'x-forwarded-for', b'192.0.2.158')]
        for length in (True, False):
            payload = b'{"user":{"id":41}}'.ljust(65536)
            reply = await client.request('/echo', headers=fields, data=payload, length=length)
            assert reply[:2] == (200, payload), (reply[0], len(reply[1]))
            reply = await client.request('/echo', headers=fields, data=b'{"user":{"id":42}}', length=length)
            assert reply[0] == 403, reply[0]
        assert (await client.request('/echo', headers=fields, data=payload + b' '))[0] == 413
    print('OK  HTTP/3 shares IP rate limits, CRS response inspection and bounded JSON body checks')


async def upstream(cert, port):
    async with session(cert, 'a.test', port) as client:
        await revalidate(client, b'quic')
        for state in (b'MISS', b'HIT'):
            code, body, headers = await client.request('/large')
            assert code == 200 and body == bytes(range(256)) * 2048 and headers[b'x-edge-cache'] == state
        data = bytes(range(256)) * 600
        for length in (True, False):
            reply = await client.request('/echo', data=data, length=length)
            assert reply[:2] == (200, data), (reply[0], len(reply[1]))
        replies = await asyncio.gather(*(client.request(f'/h3/{i}') for i in range(8)))
        for i, (status, body, _) in enumerate(replies):
            assert (status, body) == (200, f'quic/h3/{i}'.encode())
