"""A request answered before it was read must not cost the client its connection.

Windows sends the whole body of a command with its first, unauthenticated
request on the TLS listener. Warpgate answered the 401 at once; when the rest of
the body had not arrived yet, the connection was closed under the client, which
then waited for its own time-out (seconds to minutes) before it dialled again:
PowerShell sessions stalled with "the network connection has been interrupted".
"""

import socket
import ssl
import time




def _read_response(sock, timeout=5):
    sock.settimeout(timeout)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            return data
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
    while len(rest) < length:
        chunk = sock.recv(65536)
        if not chunk:
            break
        rest += chunk
    return head + b"\r\n\r\n" + rest


def test_a_401_to_a_request_with_an_unread_body_keeps_the_connection(winrm_wg):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    body = b"x" * 20000
    request = (
        b"POST /some-target/wsman HTTP/1.1\r\nHost: localhost\r\n"
        b"Content-Type: application/soap+xml;charset=UTF-8\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
    )
    with socket.create_connection(("127.0.0.1", winrm_wg.winrm_port), 10) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as sock:
            # the headers and the first part of the body, then a pause, then the
            # rest: the answer is due before the body is on the wire
            sock.sendall(request + body[:100])
            time.sleep(0.5)
            sock.sendall(body[100:])
            first = _read_response(sock)
            assert first.startswith(b"HTTP/1.1 401"), first[:200]
            # the same connection answers the next request
            sock.sendall(
                b"POST /some-target/wsman HTTP/1.1\r\nHost: localhost\r\n"
                b"Content-Length: 0\r\n\r\n"
            )
            second = _read_response(sock)
            assert second.startswith(b"HTTP/1.1 401"), second[:200]
