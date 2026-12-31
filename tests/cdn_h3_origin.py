"""Independent, UDP-only origin for the disconnected CDN smoke network."""
import asyncio
import email.utils
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


class Origin(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        self.streams = {}

    def quic_event_received(self, event):
        for frame in self.h3.handle_event(event):
            if isinstance(frame, HeadersReceived):
                self.streams[frame.stream_id] = (dict(frame.headers), bytearray())
            elif isinstance(frame, DataReceived):
                self.streams[frame.stream_id][1].extend(frame.data)
            else:
                continue
            if not frame.stream_ended:
                continue
            h, b = self.streams.pop(frame.stream_id)
            path = h[b':path']
            if h.get(b'user-agent') == b'edge-cdn-health/1':
                self.h3.send_headers(frame.stream_id, [(b':status', b'204')], end_stream=True)
                self.transmit()
                continue
            ok = (h[b':authority'] == b'origin.test' and h[b':scheme'] == b'https'
                  and h.get(b'x-forwarded-proto') == b'https' and h.get(b'x-forwarded-for') == b'127.0.0.1')
            data = bytes(b) if h[b':method'] == b'POST' else b'quic' + path
            if path == b'/large':
                data = bytes(range(256)) * 2048
            if path == b'/oversized':
                data = b'x' * (512 * 1024 + 1)
            if path == b'/listing':
                data = b'<title>Index of /</title><h1>Index of /</h1>'
            headers = [(b':status', b'200' if ok else b'400'),
                       (b'content-type', b'text/html' if path == b'/listing' else b'text/plain'),
                       (b'date', email.utils.formatdate(usegmt=True).encode()),
                       (b'alt-svc', b'h3="bad.test:443"'), (b'cache-control', b'public,max-age=120')]
            if path.startswith(b'/revalidate'):
                headers.append((b'etag', b'"v1"'))
                if h.get(b'if-none-match') == b'"v1"':
                    headers[0] = (b':status', b'304')
                    self.h3.send_headers(frame.stream_id, headers, end_stream=True)
                    self.transmit()
                    continue
                headers = [(name, b'public,max-age=1' if name == b'cache-control' else value)
                           for name, value in headers]
            if path != b'/unknown-length':
                headers.append((b'content-length', str(len(data)).encode()))
            empty = h[b':method'] == b'HEAD' or not data
            self.h3.send_headers(frame.stream_id, headers, end_stream=empty)
            if not empty:
                self.h3.send_data(frame.stream_id, data, end_stream=True)
            self.transmit()


async def main():
    cfg = QuicConfiguration(is_client=False, alpn_protocols=['h3'])
    cfg.load_cert_chain(sys.argv[3], sys.argv[4])
    server = await serve(sys.argv[1], int(sys.argv[2]), configuration=cfg, create_protocol=Origin)
    print('ready', flush=True)
    try:
        await asyncio.Future()
    finally:
        server.close()


if __name__ == '__main__':
    asyncio.run(main())
