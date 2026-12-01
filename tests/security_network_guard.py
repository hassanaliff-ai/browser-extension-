"""Pytest safety boundary for the local, mocked security review only."""
import socket
import threading

def pytest_sessionstart(session):
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_socketpair = socket.socketpair
    internal = threading.local()
    def socketpair(*args, **kwargs):
        previous = getattr(internal, 'socketpair', False)
        internal.socketpair = True
        try:
            return original_socketpair(*args, **kwargs)
        finally:
            internal.socketpair = previous
    def connect(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not getattr(internal, 'socketpair', False):
            raise RuntimeError('Network connection forbidden in isolated security review')
        return original_connect(self, address)
    def connect_ex(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not getattr(internal, 'socketpair', False):
            raise RuntimeError('Network connection forbidden in isolated security review')
        return original_connect_ex(self, address)
    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex
    socket.socketpair = socketpair
