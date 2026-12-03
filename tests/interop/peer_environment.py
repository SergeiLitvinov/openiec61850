"""Bounded environment prerequisite for local public-peer TCP comparisons."""
import socket


class PeerEnvironmentError(RuntimeError):
    """Local transport could not be exercised; protocol profiles have not run."""


def require_loopback_tcp():
    """Check an actual bidirectional connection, not merely bind/listen permission.

    This grants no permissions and changes no interface/firewall settings. Every socket
    is loopback-only, has a two-second timeout and is closed on every outcome.
    """
    stage = "socket"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.settimeout(2)
            stage = "bind/listen"
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            stage = "connect"
            with socket.create_connection(listener.getsockname(), timeout=2) as client:
                stage = "accept"
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(2)
                    stage = "bidirectional data"
                    client.sendall(b"Q")
                    if peer.recv(1) != b"Q":
                        raise PeerEnvironmentError("Loopback TCP prerequisite: incomplete client data")
                    peer.sendall(b"A")
                    if client.recv(1) != b"A":
                        raise PeerEnvironmentError("Loopback TCP prerequisite: incomplete peer data")
    except OSError as error:
        code = getattr(error, "winerror", None) or error.errno
        raise PeerEnvironmentError(
            f"Loopback TCP prerequisite failed at {stage} (OS {code}): {error}. "
            "Protocol profiles were not started; restore local socket access and rerun "
            "in the authorized execution environment. No transport retries or policy changes were made."
        ) from error
