"""/livez and /healthz: the milter port must answer, and only /healthz needs the database."""
import socket
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.server import ThreadingHTTPServer

import psycopg
import pytest

OPTNEG_REPLY = b"\0\0\0\x0dO\0\0\0\x06\0\0\0\x3f\0\0\0\0"


@pytest.fixture
def milter(rewriter, monkeypatch):
    """Listen as the milter port; reply=None accepts and never answers."""
    listeners, conns = [], []

    def start(reply):
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)
        monkeypatch.setattr(rewriter, "milter_listening_port", str(listener.getsockname()[1]))

        def serve():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                conns.append(conn)
                if reply is not None:
                    conn.recv(17)
                    conn.sendall(reply)
                    conn.shutdown(socket.SHUT_WR)

        threading.Thread(target=serve, daemon=True).start()

    yield start
    for s in listeners + conns:
        s.close()


@pytest.fixture
def database(rewriter, monkeypatch):
    def set_up(up):
        class Pool:
            @contextmanager
            def connection(self):
                if not up:
                    raise psycopg.OperationalError("down")
                yield self

            @contextmanager
            def cursor(self):
                yield self

            def execute(self, sql):
                pass

            def fetchall(self):
                return []

        monkeypatch.setattr(rewriter, "get_db_pool", Pool)
    return set_up


@pytest.fixture
def status(rewriter):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), rewriter.SimpleHTTPRequestHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    def get(path):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{httpd.server_port}{path}", timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    yield get
    httpd.shutdown()
    httpd.server_close()


def test_healthy(milter, database, status):
    milter(OPTNEG_REPLY)
    database(up=True)
    assert (status("/livez"), status("/healthz")) == (200, 200)


def test_database_down_is_not_a_reason_to_restart(milter, database, status):
    milter(OPTNEG_REPLY)
    database(up=False)
    assert (status("/livez"), status("/healthz")) == (200, 503)


@pytest.mark.parametrize("reply", [
    pytest.param(None, id="hangs"),
    pytest.param(b"", id="closes"),
    pytest.param(b"\0\0\0\x01t", id="refuses"),
])
def test_milter_not_answering(milter, database, status, reply):
    milter(reply)
    database(up=True)
    assert (status("/livez"), status("/healthz")) == (503, 503)


def test_milter_port_closed(rewriter, database, status, monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    monkeypatch.setattr(rewriter, "milter_listening_port", str(port))
    database(up=True)
    assert (status("/livez"), status("/healthz")) == (503, 503)
