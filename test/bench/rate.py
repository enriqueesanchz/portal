"""rate.py < data: prints MB/s for every second of stdin, then the total."""
import sys, time
buf, n, tick, start = sys.stdin.buffer.raw, 0, None, None
while chunk := buf.read(1 << 16):
    now = time.time()
    if start is None:
        start = tick = now
    n += len(chunk)
    if now - tick >= 1:
        print(f"{now - start:5.1f}s {n / (now - tick) / 1e6:7.1f} MB/s", flush=True)
        tick, n = now, 0
