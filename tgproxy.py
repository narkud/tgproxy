#!/usr/bin/env python3
"""Локальный SOCKS5-прокси для Telegram: пускает трафик через WebSocket (TLS)."""
import asyncio, ipaddress, os, socket, struct, time

import websockets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HOST, PORT = "127.0.0.1", 1080

# Адрес вашего Cloudflare Worker без https://, например "abc.name.workers.dev"
WORKER = "shrill-morning-a4a3tgproxy.makson1039448.workers.dev"
bad = {}  # маршрут -> сколько раз подряд не сработал

DC_BY_IP = {
    "149.154.175.50": 1, "149.154.175.53": 1,
    "149.154.167.41": 2, "149.154.167.50": 2, "149.154.167.51": 2,
    "149.154.175.100": 3, "149.154.167.91": 4,
    "149.154.171.5": 5, "91.108.56.130": 5,
}
WS_IP = {2: "149.154.167.220", 4: "149.154.167.220"}
TAGS = (b"\xef" * 4, b"\xee" * 4, b"\xdd" * 4)


class Splitter:
    """Режет поток клиента на пакеты MTProto: по одному на WebSocket-сообщение."""
    def __init__(self, dec, tag):
        self.dec, self.tag = dec, tag
        self.enc, self.plain = bytearray(), bytearray()

    def feed(self, data):
        self.enc += data
        self.plain += self.dec.update(data)
        while self.plain:
            if self.tag == TAGS[0]:              # abridged
                head, size = 1, self.plain[0] & 0x7F
                if size == 0x7F:
                    if len(self.plain) < 4:
                        return
                    head, size = 4, int.from_bytes(self.plain[1:4], "little")
                total = head + size * 4
            else:                                # intermediate
                if len(self.plain) < 4:
                    return
                total = 4 + (int.from_bytes(self.plain[:4], "little") & 0x7FFFFFFF)
            if len(self.plain) < total:
                return
            yield bytes(self.enc[:total])
            del self.enc[:total], self.plain[:total]


def parse_init(init, ip):
    """Из первых 64 байт узнаёт дата-центр и тип соединения."""
    dec = Cipher(algorithms.AES(init[8:40]), modes.CTR(init[40:56])).encryptor()
    plain = dec.update(init)
    tag = plain[56:60]
    if tag not in TAGS:
        return None
    raw = struct.unpack("<h", plain[60:62])[0]
    dc, media = abs(raw), raw < 0
    if dc not in range(1, 6):
        dc, media = DC_BY_IP.get(ip), False
        if dc is None:
            return None
        fix = bytes(a ^ b ^ c for a, b, c in
                    zip(init[60:62], plain[60:62], struct.pack("<h", dc)))
        init = init[:60] + fix + init[62:]
    return init, dc, media, Splitter(dec, tag)


async def pipe(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()


async def run_both(a, b):
    tasks = [asyncio.create_task(a), asyncio.create_task(b)]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def direct(reader, writer, host, port, first=b""):
    r, w = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
    try:
        w.write(first)
        await run_both(pipe(reader, w), pipe(r, writer))
    finally:
        w.close()


def routes(dc, media):
    name = f"kws{dc}{'-1' if media else ''}.web.telegram.org"
    extra = {"host": WS_IP[dc]} if dc in WS_IP else {}
    found = [("telegram", f"wss://{name}/apiws", extra)]
    if extra:  # тот же адрес Telegram, но IP берётся из DNS
        found.append(("telegram-dns", f"wss://{name}/apiws", {}))
    if WORKER:
        found.append(("worker", f"wss://{WORKER}/?dc={dc}", {}))
    return sorted(found, key=lambda r: bad.get(r[0], 0))


async def via_ws(reader, writer, init, dc, media, splitter):
    """Пробует маршруты по очереди. False, если ни один не подключился."""
    for route, url, extra in routes(dc, media):
        try:
            ws = await websockets.connect(
                url, subprotocols=["binary"] if route != "worker" else None,
                max_size=None, open_timeout=8, **extra)
        except (OSError, asyncio.TimeoutError, websockets.InvalidHandshake) as e:
            bad[route] = bad.get(route, 0) + 1
            print(f"DC{dc}: маршрут {route} не вышел ({e})")
            continue
        print(f"DC{dc}: подключён через {route}")
        got = False

        async def up():
            while data := await reader.read(65536):
                for packet in splitter.feed(data):
                    await ws.send(packet)

        async def down():
            nonlocal got
            async for message in ws:
                got = True
                writer.write(message)
                await writer.drain()

        try:
            await ws.send(init)
            await run_both(up(), down())
        finally:
            # подключился, но молчит: в следующий раз начать с другого маршрута
            bad[route] = 0 if got else bad.get(route, 0) + 1
            await ws.close()
        return True
    return False


async def probe(route, url, extra):
    """Отправляет Telegram первый запрос протокола и замеряет время ответа."""
    init = bytearray(os.urandom(64))
    init[0] = 1
    init[56:62] = TAGS[1] + struct.pack("<h", 2)
    nonce = os.urandom(16)
    msg = struct.pack("<IqqII", 40, 0, int(time.time()) << 32, 20, 0xBE7E8EF1) + nonce
    back = bytes(init[8:56])[::-1]
    enc = Cipher(algorithms.AES(bytes(init[8:40])), modes.CTR(bytes(init[40:56]))).encryptor()
    dec = Cipher(algorithms.AES(back[:32]), modes.CTR(back[32:])).decryptor()
    out = enc.update(bytes(init) + msg)
    out = bytes(init[:56]) + out[56:]
    start = time.monotonic()
    async with websockets.connect(
            url, subprotocols=["binary"] if route != "worker" else None,
            open_timeout=8, **extra) as ws:
        await ws.send(out)
        got = b""
        while len(got) < 44:
            got += dec.update(await ws.recv())
    if got[28:44] != nonce:
        raise ValueError("неверный ответ")
    return int((time.monotonic() - start) * 1000)


async def check():
    found = routes(2, False)
    lines = [f"Маршрутов: {len(found)}"]
    for route, url, extra in found:
        try:
            ms = await asyncio.wait_for(probe(route, url, extra), 12)
            lines.append(f"{route}: работает, {ms} мс")
        except Exception as e:
            lines.append(f"{route}: не работает ({type(e).__name__})")
    return "\n".join(lines)


async def handle(reader, writer):
    try:
        ver, n = await reader.readexactly(2)
        await reader.readexactly(n)
        if ver != 5:
            return
        writer.write(b"\x05\x00")
        _, cmd, _, atyp = await reader.readexactly(4)
        if atyp == 1:
            host = socket.inet_ntoa(await reader.readexactly(4))
        elif atyp == 3:
            size = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(size)).decode()
        elif atyp == 4:
            host = str(ipaddress.ip_address(await reader.readexactly(16)))
        else:
            return
        port = int.from_bytes(await reader.readexactly(2), "big")
        if cmd != 1:
            return
        writer.write(b"\x05\x00\x00\x01" + bytes(6))
        await writer.drain()

        first = await reader.readexactly(64)
        parsed = parse_init(first, host)
        if parsed and await via_ws(reader, writer, *parsed):
            return
        await direct(reader, writer, host, port, first)
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    except Exception as e:
        print("Ошибка:", type(e).__name__, e)
    finally:
        writer.close()


async def main():
    server = await asyncio.start_server(handle, HOST, PORT)
    print(f"Прокси запущен: SOCKS5 {HOST}:{PORT}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
