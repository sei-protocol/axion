#!/usr/bin/env python3
"""Raw TCP calibration: `serve PORT` discards bytes; `push PORT SECS HOST...` sends to every host at once."""
import json, socket, sys, threading, time

CHUNK = b'\0' * (256 * 1024)


def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', port)); s.listen(256)
    def drain(c):
        with c:
            while c.recv(1 << 20):
                pass
    while True:
        c, _ = s.accept()
        threading.Thread(target=drain, args=(c,), daemon=True).start()


def rtt(host, port, n=5):
    out = []
    for _ in range(n):
        t = time.perf_counter()
        with socket.create_connection((host, port), timeout=5):
            out.append((time.perf_counter() - t) * 1000)
        time.sleep(0.05)
    return sorted(out)


def push(port, secs, hosts):
    res = {h: {'rtt_ms': rtt(h, port)} for h in hosts}
    start = threading.Barrier(len(hosts) + 1)
    def one(h):
        c = socket.create_connection((h, port), timeout=10)
        start.wait(); sent = 0; end = time.time() + secs
        while time.time() < end:
            sent += c.send(CHUNK)
        c.close(); res[h]['mb_s'] = sent / secs / 1e6
    ts = [threading.Thread(target=one, args=(h,)) for h in hosts]
    [t.start() for t in ts]; start.wait(); [t.join() for t in ts]
    print(json.dumps({'secs': secs, 'total_mb_s': sum(r['mb_s'] for r in res.values()), 'peers': res}))


if __name__ == '__main__':
    if sys.argv[1] == 'serve':
        serve(int(sys.argv[2]))
    else:
        push(int(sys.argv[2]), float(sys.argv[3]), sys.argv[4:])
