"""rr.py PORT [N]: N request/response round trips of 64 bytes over one TCP
connection to an echo server on 127.0.0.1:PORT; prints the median and p99
in milliseconds."""
import socket, sys, time
port, n = int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 300
s = socket.create_connection(("127.0.0.1", port), timeout=10)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
msg, times = b"x" * 64, []
for i in range(n + 10):
    t = time.perf_counter()
    s.sendall(msg)
    got = 0
    while got < len(msg):
        b = s.recv(len(msg) - got)
        if not b:
            sys.exit("rr.py: connection closed")
        got += len(b)
    if i >= 10:  # the first few warm up the path
        times.append((time.perf_counter() - t) * 1000)
times.sort()
print(f"{times[len(times) // 2]:.2f} {times[int(len(times) * 0.99)]:.2f}")
