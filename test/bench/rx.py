"""rx.py < data: counts stdin and prints "bytes first_byte last_byte" as epoch
seconds. Containers share the host clock, so the caller can subtract the
time it started the other side."""
import sys, time
n, first, buf = 0, None, sys.stdin.buffer.raw
while chunk := buf.read(1 << 20):
    if first is None:
        first = time.time()
    n += len(chunk)
last = time.time()
print(f"{n} {first or last:.3f} {last:.3f}")
