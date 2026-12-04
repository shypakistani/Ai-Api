import asyncio
import json
import os
import random
import re
import requests
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib3
import uuid
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from datetime import datetime
from protobuf_decoder.protobuf_decoder import Parser

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


_VOICE_BASE_HEX = (
    '0a90010807100b18012207' '73616d73756e67' '2a013930ba80868c02'
    '3a0961726d36342d763861' '4200'
    '4a2466363837626135632d646338322d343630652d396236312d313337633333623862633339'
    '522a464644353846423446373646363438433241354532314542434641334141453831423443394237443937'
    '5a05766f696365' '6208534d2d5339323130' '6802' '720471636f6d' '103c'
)


def AlliFFlog(tag, message):
    if tag == "STATUS":
        print(message)


def _read_varint(data, pos):
    return AlliFFdec_varint(data, pos)


def _try_read_string_field(data, pos, expected_field_num):
    if pos >= len(data):
        return None, pos
    tag_byte, p = _read_varint(data, pos)
    fn = tag_byte >> 3
    wt = tag_byte & 0x7
    if fn != expected_field_num or wt != 2:
        return None, pos
    if p >= len(data):
        return None, pos
    length, p = _read_varint(data, p)
    if length <= 0 or p + length > len(data):
        return None, pos
    raw = data[p:p + length]
    try:
        return raw.decode('utf-8'), p + length
    except Exception:
        return None, pos


def _scan_idc_entries(data):
    entries = []
    seen_ipports = set()
    pos = 0
    while pos < len(data) - 6:
        if data[pos] != 0x0a:
            pos += 1
            continue
        region, p2 = _try_read_string_field(data, pos, 1)
        if region is None or not region.isalpha() or len(region) < 2:
            pos += 1
            continue
        idc_name, p3 = _try_read_string_field(data, p2, 2)
        if idc_name is None or len(idc_name) < 2:
            pos += 1
            continue
        ip_port, p4 = _try_read_string_field(data, p3, 3)
        if ip_port is None or ':' not in ip_port:
            pos += 1
            continue
        parts = ip_port.split(':')
        if len(parts) != 2 or not parts[1].isdigit():
            pos += 1
            continue
        if ip_port not in seen_ipports:
            seen_ipports.add(ip_port)
            entries.append({"region": region, "idc": idc_name, "ip_port": ip_port})
        pos = p4
    return entries


def _scan_field10_chunks(data, seen_offsets=None):
    if seen_offsets is None:
        seen_offsets = set()
    FIELD_10_TAG = 0x52
    results = []
    pos = 0
    while pos < len(data):
        if data[pos] != FIELD_10_TAG:
            pos += 1
            continue
        try:
            length, data_start = _read_varint(data, pos + 1)
        except Exception:
            pos += 1
            continue
        if length <= 0 or data_start + length > len(data):
            pos += 1
            continue
        chunk = data[data_start:data_start + length]
        end_pos = data_start + length
        abs_key = (pos, end_pos)
        if abs_key not in seen_offsets:
            seen_offsets.add(abs_key)
            results.append(chunk)
            nested = _scan_field10_chunks(chunk, seen_offsets)
            results.extend(nested)
        pos = end_pos
    return results


def _decode_idc_message(chunk):
    fields = {}
    pos = 0
    while pos < len(chunk):
        try:
            tag_byte, pos = _read_varint(chunk, pos)
            fn = tag_byte >> 3
            wt = tag_byte & 0x7
            if fn == 0 or wt not in (0, 1, 2, 5):
                break
            if wt == 0:
                val, pos = _read_varint(chunk, pos)
                fields[fn] = val
            elif wt == 2:
                length, pos = _read_varint(chunk, pos)
                raw_val = chunk[pos:pos + length]
                pos += length
                try:
                    fields[fn] = raw_val.decode('utf-8')
                except Exception:
                    fields[fn] = raw_val
            elif wt == 1:
                pos += 8
            elif wt == 5:
                pos += 4
        except Exception:
            break
    if 1 in fields and 2 in fields and 3 in fields:
        region  = fields[1] if isinstance(fields[1], str) else None
        idc_name = fields[2] if isinstance(fields[2], str) else None
        ip_port  = fields[3] if isinstance(fields[3], str) else None
        if region and idc_name and ip_port and ':' in ip_port:
            return {"region": region, "idc": idc_name, "ip_port": ip_port}
    return None


def _extract_webrtc_block(chunk):
    for marker in (b'ff.sdk.grtc', b'ff.rtc.grtc', b'ff.dr.grtc'):
        idx = chunk.find(marker)
        if idx != -1:
            break
    else:
        idx = chunk.find(b'garenanow')
        if idx == -1:
            return None
        while idx > 0 and chunk[idx - 1] in b'abcdefghijklmnopqrstuvwxyz0123456789.-':
            idx -= 1
    ALLOWED = set(b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-;,_/')
    end = idx
    while end < len(chunk) and chunk[end] in ALLOWED:
        end += 1
    block_str = chunk[idx:end].decode('utf-8', errors='ignore')
    raw_parts = []
    for seg in block_str.split(';'):
        for sub in seg.split(','):
            p = sub.strip()
            if p:
                raw_parts.append(p)
    domains = [p for p in raw_parts if 'garenanow' in p or 'grtc' in p]
    def is_valid_ip(s):
        segs = s.split('.')
        if len(segs) != 4:
            return False
        return all(seg.isdigit() and 0 <= int(seg) <= 255 for seg in segs)
    ips = [p for p in raw_parts if p not in domains and is_valid_ip(p)]
    if not domains and not ips:
        return None
    return {"description": "WebRTC Fallback", "domains": domains, "ips": ips}


def AlliFFextract_garena_voice_data(raw_bytes):
    result = {"idc_servers": [], "webrtc": None}
    seen_ipports = set()
    webrtc_added = False
    all_chunks = _scan_field10_chunks(raw_bytes)
    for chunk in all_chunks:
        idc = _decode_idc_message(chunk)
        if idc is not None:
            if idc['ip_port'] not in seen_ipports:
                seen_ipports.add(idc['ip_port'])
                result["idc_servers"].append(idc)
            continue
        if not webrtc_added and (b'ff.rtc.grtc' in chunk or b'garenanow' in chunk):
            webrtc = _extract_webrtc_block(chunk)
            if webrtc:
                result["webrtc"] = webrtc
                webrtc_added = True
    if not result["idc_servers"]:
        for entry in _scan_idc_entries(raw_bytes):
            if entry['ip_port'] not in seen_ipports:
                seen_ipports.add(entry['ip_port'])
                result["idc_servers"].append(entry)
    return result


def AlliFFbuild_accept_invite(owner_uid, code, key, iv):
    fields = {
        1: 4,
        2: {
            1: int(owner_uid),
            3: int(owner_uid),
            4: bytes.fromhex("01030407090a0b1216191a201d27"),
            8: 1,
            9: {
                1: "088ED288AA30EE9402010100000000120013000100000001B8B110CD0F0000004676251400000000000000000000000000000000000000ff00000000cacfa16d",
                2: 53,
                4: "~[YP",
                6: 11,
                8: "1.132.9",
                9: 6,
                10: 2
            },
            10: str(code),
            11: [
                {1: "IDC1", 2: 68, 3: "EUROPE"},
                {1: "IDC2", 2: 25, 3: "EUROPE"},
            ],
            13: "tr",
            16: bytes.fromhex("374f5219"),
            20: [
                {1: 3, 2: 357},
                {1: 4, 2: 385},
                {1: 5, 2: 156},
                {1: 29, 2: 204},
                {1: 22, 2: 115},
                {1: 14, 2: 139},
                {1: 21},
            ],
        }
    }
    proto_hex = AlliFFcreate_proto(fields).hex()
    return AlliFFgenerate_packet(proto_hex, '0515', key, iv)


def _make_voice_packet(pkt_type: int, region_id: int, uid: str) -> bytes:
    RAW = bytearray(bytes.fromhex(_VOICE_BASE_HEX))
    RAW[4] = pkt_type
    return struct.pack('>I', len(RAW)) + bytes(RAW)


def AlliFFbuild_voice_auth(uid: str, region_id: int, voice_port: int, region_prefix: str = "PK") -> bytes:
    base = bytearray(bytes.fromhex(_VOICE_BASE_HEX))
    base[4] = 0x07


    if base[-2:] == bytes.fromhex('103c'):
        del base[-2:]
    device_id = "FFD58FB4F76F648C2A5E21EBCFA3AAE81B4C9B7D97"
    region_str = f"{region_prefix}_{region_id}"
    field2_str = (device_id + region_str).encode()
    uid_b = uid.encode()
    payload = (
        bytes(base) +
        _pb_str_field(2, field2_str) +
        bytes.fromhex('20052801' '30d008' '380040005001') +
        _pb_str_field(11, uid_b) +
        bytes.fromhex('60007000800101')
    )
    return struct.pack('>I', len(payload)) + payload


def AlliFFbuild_voice_ping(uid: str, region_id: int, voice_port: int, session_id: int = 0x0b) -> bytes:
    return _make_voice_packet(0x09, region_id, uid)


_VOICE_CUSTOM_MAGIC = bytes.fromhex('feffffff04b50001')


def AlliFFbuild_voice_custom(uid: str, region_id: int, mcu_ip: str = None, uuid_str: str = "f687ba5c-dc82-460e-9b61-137c33b8bc39",
                            device_id: str = "FFD58FB4F76F648C2A5E21EBCFA3AAE81B4C9B7D97", region_prefix: str = "PK") -> bytes:
    uid_str = uid.zfill(11)
    uid_last3 = uid_str[-3:].encode()
    region_str = f"{region_prefix}_{region_id}".encode()
    uuid_b = uuid_str.encode()
    device_b = device_id.encode()
    local_ip = (mcu_ip or "0.0.0.0").encode()
    ts = int(time.time()) & 0xFFFFFFFF
    pkt = bytearray()
    pkt.extend(_VOICE_CUSTOM_MAGIC)
    pkt.extend(b'\x00\x24')
    pkt.extend(uuid_b)
    pkt.append(0)
    pkt.extend(b'\x00\x2a')
    pkt.extend(device_b)
    pkt.append(0)
    pkt.extend(b'\x00\x1a')
    pkt.extend(region_str)
    pkt.append(0)
    pkt.extend(b'\x00\x0b')
    pkt.extend(uid_last3)
    pkt.extend(b'\x00\x00\x00\x00')
    pkt.extend(b'\x28\x2e\x30\x00')
    pkt.extend(b'\x0e')
    pkt.extend(local_ip)
    pkt.extend(b'\x00\x00')
    pkt.extend(b'\x17\x76')
    pkt.extend(struct.pack('>I', ts))
    pkt.extend(b'\x00\x00\x00\x00')
    return struct.pack('>I', len(pkt)) + bytes(pkt)


def AlliFFbuild_chat_auth(uid: int, region_id, key, iv) -> bytes:
    fields = {
        1: 3,
        2: {
            1: uid,
            3: "tr",
            4: str(region_id),
        }
    }
    proto_hex = AlliFFcreate_proto(fields).hex()
    return AlliFFgenerate_packet(proto_hex, '120c', key, iv)


async def get_randm_avatar():
    avatars = [902000068, 902000016, 902000011, 902000084, 902000085, 902000087, 902000106, 902045016]
    return random.choice(avatars)


async def AlliFFbuild_chat_message(uid: int, owner_uid: int, message: str, timestamp: int, key, iv) -> bytes:
    fields = {
        1: 1,
        2: {
            1: uid,
            2: owner_uid,
            4: message,
            5: timestamp,
            7: 6,
            9: {
                1: "HELLX",
                2: await get_randm_avatar(),
                3: 901000029,
                4: 330,
                5: 801043518,
                7: 2,
                10: 1,
                12: 0,
                13: "",
                14: {
                    1: uid,
                    2: 8,
                    3: "\u0010\u0015\b\n\u000b\u0013\f\u000f\u0011\u0004\u0007\u0002\u0003\r\u000e\u0012\u0001\u0005\u0006",
                }
            },
            10: "tr",
            13: {3: 1},
            14: "",
        }
    }
    proto_hex = AlliFFcreate_proto(fields).hex()
    return AlliFFgenerate_packet(proto_hex, '120c', key, iv)


def AlliFFbuild_leave_team(uid: int, key, iv) -> bytes:
    fields = {
        1: 7,
        2: {1: uid}
    }
    proto_hex = AlliFFcreate_proto(fields).hex()
    return AlliFFgenerate_packet(proto_hex, '050c', key, iv)


def AlliFFbuild_chat_close(uid: int, key, iv) -> bytes:
    fields = {
        1: 4,
        2: {
            1: uid,
            3: "tr",
        }
    }
    proto_hex = AlliFFcreate_proto(fields).hex()
    return AlliFFgenerate_packet(proto_hex, '120c', key, iv)


def AlliFFbuild_emote(target_uid, emote_id, key, iv):
    fields = {1: 21, 2: {1: 804266880, 2: 909000001, 5: {1: int(target_uid), 3: int(emote_id)}}}
    return AlliFFgenerate_packet(AlliFFcreate_proto(fields).hex(), '0515', key, iv)


def AlliFFbuild_squad_open(key, iv):
    fields = {
        1: 1,
        2: {
            2: '\u0001', 3: 1, 4: 3, 5: 'ar',
            8: {1: 'IDC4', 2: 145, 3: 'PK'},
            9: 1,
            10: '01030407090a0b12191a201d2729',
            11: 1, 13: 1,
            14: {
                1: {6: 56},
                2: 731,
                3: '745d59541601024c01015f02020d0905030304570608570d57060d53540402025f5707545301060613050645775945454c18021c051e1a0306491a4760785c53477d735a53486073421b5d5841075642426f5c63610914084e1f005e721f6001467e0c51634263771f5f554642434556660104040f13050445636e74634379505365047256665e405459657766510f615a5250420d11084858416a0d7a470c720065655c5f5a0370584559584a457f43675f460c16024e477a4258430c6050417a45545c47786456597a7a7163545907714109160849667377607d0b4a07657c5c45045f5d784f5b5665096464065875620411050d4d7f7444766661406a6205545d5b5f74507e0b0b535c67580877607d0a1a0148761e795678487f7871465874697177534971666d5a7574677075550d17034503781a675e60787f4d406d7a625d57797d441b47057b026d1a685a0d1102044b0d60040d706067756547767d66777b7f46007346667e43065e5c780813074c5606764057727546596364037054674d590161467f73416209077108',
                4: 'w]ZP', 6: 11, 7: '140b7d71715b751011', 8: '1.126.8', 9: 3, 10: 2,
                11: '0362625351363559382b505637416456324b796f566c6364724541566d46795954394b384445494d7a4b646d4b4231562f2b5a727577754a307847426c36712b38683863796b56447967524f4e3676493259347a646974684371364b73464d33724e534a4c4274594f3256565a5465786235484c324c39544a7652514c55374a525663696154544d46776e594e4b4c35353150336c5831475150635668615a77396251674b4d30395a4b6a2f4d675a38656d66757a6e4b356f5a6734367841626a7761363273366235636469637867386a6d4e4944594c383638686e756c3044316a4e445636444a4a69614758456154782b5450696c6f69476f58333638497234563266697a63783934436f5562735039765855683438356a626233356a717a5577504365554c55776374534574456d68426c3957453943524873422b76504a39704863323479517a70446c74644779536f6a6a4f573166433343413733374e617255546d734a70355431686b35635853307134557a6f7a6b75684b6d42423067354f4563634b627a68506c585943712f666a59767531624174504d766437486f4e6e39696e53767679796c6156386e315837636b7978384575626b5868414734565069425961556a75667a2b75675a474164356872324c3156615434613143485745702f6b446142364849434b756f705770706c703151373265463252744f62544957487775305a6753474659514266396f6e48744e7a5035336e72457072366f6c5349455354393839414f494858313471384d4a5763546d514267486d6c3456454c617354426d6f2b36764149525752783664617256692f345147566f4c785944593359477a366e513d3d'
            },
            19: 329, 21: '374f5219', 24: {1: 21}
        }
    }
    return AlliFFgenerate_packet(AlliFFcreate_proto(fields).hex(), '0515', key, iv)


def AlliFFbuild_squad_change(size, target_uid, key, iv):
    fields = {1: 17, 2: {1: int(target_uid), 2: 1, 3: int(size - 1), 4: 62, 5: "\u001a", 8: 5, 13: 329}}
    return AlliFFgenerate_packet(AlliFFcreate_proto(fields).hex(), '0515', key, iv)


def AlliFFbuild_squad_invite(size, target_uid, key, iv):
    fields = {1: 2, 2: {1: int(target_uid), 2: "PK", 4: int(size)}}
    return AlliFFgenerate_packet(AlliFFcreate_proto(fields).hex(), '0515', key, iv)


def AlliFFbuild_squad_exit(key, iv):
    fields = {1: 7, 2: {}}
    return AlliFFgenerate_packet(AlliFFcreate_proto(fields).hex(), '0515', key, iv)


def AlliFFbuild_voice_redirect(uid: str, region_id: int, region_prefix: str = "PK", ext_region: str = "pk") -> bytes:
    device_id = "FFD58FB4F76F648C2A5E21EBCFA3AAE81B4C9B7D97"
    region_str = f"{region_prefix}_{region_id}"
    field1 = (device_id + region_str).encode()
    base = bytes.fromhex(_VOICE_BASE_HEX)
    inner144 = bytearray(base[3:3+144])
    inner144[1] = 0x11
    payload = bytearray()
    payload.append(0x0a)
    payload.append(len(field1))
    payload.extend(field1)
    payload.append(0x12)
    payload.append(0x90)
    payload.append(0x01)
    payload.extend(inner144)
    payload.extend(b'\x18\x02\x22\x02\x64\x65')
    return struct.pack('>I', len(payload)) + bytes(payload)


def _parse_squad_response(hex_data):
    try:
        raw = bytes.fromhex(hex_data) if isinstance(hex_data, str) else hex_data
        outer = AlliFFdecode_proto(raw)
        if "5" not in outer or not outer["5"]:
            return None
        f5 = outer["5"]
        if isinstance(f5, list):
            f5 = f5[0]
        if isinstance(f5, str):
            f5 = bytes.fromhex(f5) if all(c in "0123456789abcdef" for c in f5.lower()) else f5.encode()
        inner = AlliFFdecode_proto(f5) if isinstance(f5, (bytes, bytearray)) else f5
        if not isinstance(inner, dict):
            return None
        team_id = None
        if "1" in inner:
            v = inner["1"]
            if isinstance(v, list): v = v[0]
            if isinstance(v, dict): v = v.get("data")
            if isinstance(v, int): team_id = v
            elif isinstance(v, (bytes, bytearray)): team_id = int.from_bytes(v, "big")
            elif isinstance(v, str) and v.isdigit(): team_id = int(v)
        sq_chat = "1"
        if "17" in inner:
            v = inner["17"]
            if isinstance(v, list): v = v[0]
            if isinstance(v, dict): v = v.get("data")
            sq_chat = v.decode("utf-8", "ignore") if isinstance(v, (bytes, bytearray)) else str(v)
        if team_id:
            return {"team_id": int(team_id), "sq": str(sq_chat)}
    except Exception:
        pass
    return None

def _build_open_chat_packet(self, team_id, sq):
    fields = {1: 3, 2: {1: int(team_id), 3: "en", 4: str(sq)}}
    return AlliFFgenerate_packet(AlliFFcreate_proto(fields).hex(), "1215", self.key, self.iv)

def _build_message_packet(self, msg, team_id, banner):
    inner_9 = {
        1: "D5M-BOT", 2: banner, 4: 330, 5: 827001005,
        8: "D5M-BOT", 10: 1, 11: 1,
        13: {1: 2},
        14: {1: 1158053040, 2: 8,
             3: "\u0010\u0015\b\n\u000b\u0015\f\u000f\u0011\u0004\u0007\u0002\u0003\r\u000e\u0012\u0001\u0005\u0006"}
    }
    inner = {1: team_id, 2: team_id, 4: msg, 5: int(time.time()), 7: 2, 8: 904990072,
             9: inner_9, 10: "en", 13: {2: 2, 3: 1}}
    inner_hex = AlliFFcreate_proto(inner).hex()
    full_hex = "080112" + AlliFFenc_varint(len(inner_hex)//2).hex() + inner_hex
    return AlliFFgenerate_packet(full_hex, "1215", self.key, self.iv)

def _whisper_send_messages(self, team_id, sq, message, count):
    sock = None
    try:
        ip, port = self.informational_addrs.rsplit(":", 1)
        resolved = resolve_host_cloudflare(ip)
        sock = socket.create_connection((resolved, int(port)), timeout=10)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.settimeout(15)
        sock.send(bytes.fromhex(build_pk_chat_token(self.AccounT_Uid, self.JwT_ToKen, self.server_time, self.key, self.iv)))
        time.sleep(0.8)
        try:
            resp = sock.recv(1024)
            if resp and resp.hex() == "0b00000004100b200b":
                return 0
        except Exception:
            pass
        stop_ka = threading.Event()
        def ka():
            while not stop_ka.is_set():
                time.sleep(3)
                if stop_ka.is_set():
                    break
                try:
                    sock.send(bytes.fromhex(PK_KEEPALIVE_HEX))
                except Exception:
                    break
        threading.Thread(target=ka, daemon=True).start()
        try:
            sock.send(_build_open_chat_packet(self, team_id, sq))
            time.sleep(1.0)
            sent = 0
            banner = random.choice([902000306, 902000305, 902000017, 902000011, 902000091])
            for _ in range(int(count)):
                try:
                    sock.send(_build_message_packet(self, f"[b][c]{generate_random_color()}{message[:100]}", team_id, banner))
                    sent += 1
                    time.sleep(0.3)
                except Exception:
                    break
            time.sleep(0.8)
            return sent
        finally:
            stop_ka.set()
    except Exception as exc:
        AlliFFlog("MSG", f"{self.uid} whisper failed: {exc}")
        return 0
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass

def AlliFFenc_packet(hex_data, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(bytes.fromhex(hex_data), 16)).hex()


def AlliFFenc_varint(n):
    if n < 0: return b''
    h = []
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        h.append(b)
        if not n:
            break
    return bytes(h)


def AlliFFdec_varint(data, pos):
    res, shift = 0, 0
    while pos < len(data):
        b = data[pos]
        res |= (b & 0x7f) << shift
        pos += 1
        if not (b & 0x80):
            return res, pos
        shift += 7
    return 0, pos


def AlliFFcreate_variant(field_number, value):
    field_header = (field_number << 3) | 0
    return AlliFFenc_varint(field_header) + AlliFFenc_varint(value)


def AlliFFcreate_length(field_number, value):
    field_header = (field_number << 3) | 2
    encoded_value = value.encode('utf-8') if isinstance(value, str) else value
    return AlliFFenc_varint(field_header) + AlliFFenc_varint(len(encoded_value)) + encoded_value


def AlliFFcreate_proto(fields):
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    nested_packet = AlliFFcreate_proto(item)
                    packet.extend(AlliFFcreate_length(field, nested_packet))
                elif isinstance(item, int):
                    packet.extend(AlliFFcreate_variant(field, item))
                elif isinstance(item, (str, bytes)):
                    packet.extend(AlliFFcreate_length(field, item))
        elif isinstance(value, dict):
            nested_packet = AlliFFcreate_proto(value)
            packet.extend(AlliFFcreate_length(field, nested_packet))
        elif isinstance(value, int):
            packet.extend(AlliFFcreate_variant(field, value))
        elif isinstance(value, (str, bytes)):
            packet.extend(AlliFFcreate_length(field, value))
    return bytes(packet)


def AlliFFdecode_proto(data):
    res_d = {}
    pos = 0
    while pos < len(data):
        try:
            tag, pos = AlliFFdec_varint(data, pos)
            if tag == 0: break
            field_num = tag >> 3
            wire_type = tag & 0x07
            key = str(field_num)
            val = None
            if wire_type == 0:
                val, pos = AlliFFdec_varint(data, pos)
            elif wire_type == 1:
                val = data[pos:pos+8].hex()
                pos += 8
            elif wire_type == 2:
                length, pos = AlliFFdec_varint(data, pos)
                chunk = data[pos:pos+length]
                pos += length
                try:
                    s = chunk.decode('utf-8')
                    if all(32 <= ord(c) <= 126 or ord(c) > 160 for c in s):
                        val = s.strip()
                    else:
                        raise Exception
                except:
                    inner = AlliFFdecode_proto(chunk)
                    val = inner if inner else chunk.hex()
            elif wire_type == 5:
                val = data[pos:pos+4].hex()
                pos += 4
            else:
                pos += 1
                continue
            if val is not None:
                if key in res_d:
                    if not isinstance(res_d[key], list):
                        res_d[key] = [res_d[key]]
                    res_d[key].append(val)
                else:
                    res_d[key] = val
        except Exception:
            break
    return res_d


def AlliFFgenerate_packet(proto_hex, opcode, key, iv):
    encrypted_payload = AlliFFenc_packet(proto_hex, key, iv)
    length = len(encrypted_payload) // 2
    length_hex = hex(length)[2:].zfill(2)
    if len(length_hex) == 2: header = opcode + "000000" + length_hex
    elif len(length_hex) == 3: header = opcode + "00000" + length_hex
    elif len(length_hex) == 4: header = opcode + "0000" + length_hex
    elif len(length_hex) == 5: header = opcode + "000" + length_hex
    else: header = opcode + length_hex
    return bytes.fromhex(header + encrypted_payload)


try:
    from google_play_scraper import app as play_scraper
except Exception:
    play_scraper = None




PK_KEEPALIVE_HEX = "0219"

VOICE_TS_STEP = 960

AES_KEY = b'Yg&tc%DEuh6%Zc^8'

AES_IV = b'6oyZDr22E3ychjM%'

DEVICES_FILE = "devices.json"

EMOTES_FILE = "emote.json"

def load_emotes_map():
    emotes = {}
    try:
        if os.path.exists(EMOTES_FILE):
            with open(EMOTES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        num = str(item.get("Number", "")).strip()
                        eid = str(item.get("Id", "")).strip()
                        if num and num.lower() != "no" and eid.isdigit():
                            emotes[num] = int(eid)
    except Exception as exc:
        AlliFFlog("EMOTE", f"Failed to load {EMOTES_FILE}: {exc}")
    return emotes

def resolve_emote_id(dance_number):
    key = str(dance_number or "").strip()
    if not key or key.lower() == "no":
        return None
    return load_emotes_map().get(key)

SKINS_FILE = "skins.json"

def load_skins_list():
    skins = []
    try:
        if os.path.exists(SKINS_FILE):
            with open(SKINS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        sid = str(item.get("Id", "")).strip()
                        if sid.isdigit():
                            skins.append(int(sid))
    except Exception as exc:
        AlliFFlog("SKIN", f"Failed to load {SKINS_FILE}: {exc}")
    return skins

def get_random_skin_id():
    skins = load_skins_list()
    if skins:
        return random.choice(skins)
    return 1011001

def AlliFFbuild_skin_step1(skin_id, key, iv):
    fields = {
        1: 88,
        2: {
            1: {
                1: int(skin_id)
            }
        }
    }
    return AlliFFgenerate_packet(AlliFFcreate_proto(fields).hex(), "0515", key, iv)

def AlliFFbuild_skin_step2(skin_id, key, iv):
    fields = {
        1: 88,
        2: {
            1: {
                1: int(skin_id),
                2: 1
            },
            2: 2
        }
    }
    return AlliFFgenerate_packet(AlliFFcreate_proto(fields).hex(), "0515", key, iv)



CLOUDFLARE_PRIMARY_DNS = "1.1.1.1"

CLOUDFLARE_SECONDARY_DNS = "1.0.0.1"

_DNS_CACHE = {}

_DNS_CACHE_TTL = 300.0

ONLINE_STALE_TIMEOUT = 180

HEADERS_BASE = {
    'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
    'Connection': 'Keep-Alive',
    'Accept-Encoding': 'gzip',
    'Content-Type': 'application/x-www-form-urlencoded',
    'Expect': '100-continue',
    'X-Unity-Version': '2018.4.12f1',
    'X-GA-SV': '1789535859',
    'X-GA': 'v1 1',
    'ReleaseVersion': 'OB55'
}


def _pb_varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        out.append(b)
        if not n:
            break
    return bytes(out)


def _pb_tag(f, wt):
    return _pb_varint((f << 3) | wt)


def _pb_str_field(f, v):
    d = v.encode("utf-8") if isinstance(v, str) else bytes(v)
    return _pb_tag(f, 2) + _pb_varint(len(d)) + d


def _pb_int_field(f, v):
    return _pb_tag(f, 0) + _pb_varint(int(v))


def _pb_msg_field(f, inner):
    return _pb_tag(f, 2) + _pb_varint(len(inner)) + inner


def _aes_encrypt_sync(payload, key, iv):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(payload, AES.block_size))


INVITE_REPEAT_WINDOW = 90.0
INVITE_JOIN_WAIT = 20.0

_GROUP_RE = re.compile(r"\d{10,}_[0-9a-z]{6,}")
_GROUP_BIN_RE = re.compile(rb"\d{10,}_[0-9a-z]{6,}")


def build_member_ready_payload():
    return _pb_int_field(1, 2) + _pb_msg_field(2, _pb_int_field(1, 1))


def build_accept_invite_payload(recipient_id, group_id):
    inner_9_3 = _pb_int_field(14, 80) + _pb_int_field(11, 86)
    inner_9_7 = _pb_int_field(2, 4)

    inner_9 = b""
    inner_9 += _pb_str_field(1, "08FBA33B0522052002041B0222220007000C00010004000547E265AE1080779546762514110104076fa2e8770e748c3f6a68ed75000000ff08080500cacfa16d")
    inner_9 += _pb_int_field(2, 235)
    inner_9 += _pb_msg_field(3, inner_9_3)
    inner_9 += _pb_str_field(4, "{Y\\R")
    inner_9 += _pb_int_field(6, 13)
    inner_9 += _pb_msg_field(7, inner_9_7)
    inner_9 += _pb_str_field(8, "1.132.9")
    inner_9 += _pb_int_field(9, 2)
    inner_9 += _pb_int_field(10, 1)
    inner_9 += _pb_str_field(11, "0362625351")

    inner_11 = _pb_str_field(1, "IDC3") + _pb_int_field(2, 107) + _pb_str_field(3, "PK")
    inner_20 = _pb_int_field(1, 21)
    inner_27 = _pb_int_field(1, 2) + _pb_int_field(2, 4)

    inner_2 = b""
    inner_2 += _pb_int_field(1, int(recipient_id))
    inner_2 += _pb_int_field(3, int(recipient_id))
    inner_2 += _pb_str_field(4, bytes.fromhex("0107090a0b120f19202729"))
    inner_2 += _pb_int_field(8, 1)
    inner_2 += _pb_msg_field(9, inner_9)
    inner_2 += _pb_str_field(10, str(group_id))
    inner_2 += _pb_msg_field(11, inner_11)
    inner_2 += _pb_str_field(13, "en")
    inner_2 += _pb_str_field(16, "374f5219")
    inner_2 += _pb_msg_field(20, inner_20)
    inner_2 += _pb_str_field(23, "a_6534489873065906362")
    inner_2 += _pb_str_field(24, "https://dl-sg-production.freefiremobile.com/")
    inner_2 += _pb_msg_field(27, inner_27)

    payload = b""
    payload += _pb_int_field(1, 4)
    payload += _pb_msg_field(2, inner_2)
    return payload


def _pb_read_varint(data, pos):
    value = 0
    shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, pos


def _pb_read(data):
    fields = []
    pos = 0
    while pos < len(data):
        key, pos = _pb_read_varint(data, pos)
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, pos = _pb_read_varint(data, pos)
        elif wire == 2:
            size, pos = _pb_read_varint(data, pos)
            if pos + size > len(data):
                raise ValueError("overrun")
            value = data[pos:pos + size]
            pos += size
        elif wire == 5:
            value = data[pos:pos + 4]
            pos += 4
        elif wire == 1:
            value = data[pos:pos + 8]
            pos += 8
        else:
            raise ValueError("wire type")
        fields.append((field, value))
    return fields


def _pb_walk(data, depth=0):
    try:
        fields = _pb_read(data)
    except Exception:
        return
    yield fields
    if depth < 5:
        for _f, value in fields:
            if isinstance(value, (bytes, bytearray)) and len(value) > 2:
                yield from _pb_walk(bytes(value), depth + 1)


def _uid_like(value, own_id=None):
    return isinstance(value, int) and value != own_id and 1_000_000 <= value < 10 ** 13


def _unwrap(value):
    if isinstance(value, dict) and "data" in value:
        return value["data"]
    return value


def _field_value(value):
    value = _unwrap(value)
    if isinstance(value, list):
        value = value[0] if value else None
    return _unwrap(value)


def parse_invite_frame(payload, own_id):
    group, inviter = None, None
    for fields in _pb_walk(payload):
        found = None
        for f, value in fields:
            if f in (14, 8, 10) and isinstance(value, (bytes, bytearray)):
                text = bytes(value).decode("utf-8", "ignore")
                if _GROUP_RE.fullmatch(text):
                    found = text
                    break
        if not found:
            continue
        group = found
        ints = {}
        for f, value in fields:
            if isinstance(value, int) and f not in ints:
                ints[f] = value
        for f in (1, 3, 2):
            if _uid_like(ints.get(f), own_id):
                inviter = ints[f]
                break
        break
    if group is None:
        hit = _GROUP_BIN_RE.search(payload)
        if hit:
            group = hit.group(0).decode()
    if group is not None and inviter is None:
        decoded = AlliFFdecode_proto(payload)
        f5 = decoded.get("5")
        if isinstance(f5, list):
            f5 = next((x for x in f5 if isinstance(x, dict)), None)
        if isinstance(f5, dict):
            owner = _unwrap(f5.get("1"))
            if _uid_like(owner, own_id):
                inviter = int(owner)
    if group is not None and inviter is None:
        for fields in _pb_walk(payload):
            hit = next((v for f, v in fields if f == 1 and _uid_like(v, own_id)), None)
            if hit:
                inviter = hit
                break
    return group, inviter


def get_device_for_account(account_identifier):
    devices = {}
    if os.path.exists(DEVICES_FILE):
        try:
            with open(DEVICES_FILE, "r", encoding="utf-8") as f:
                devices = json.load(f)
        except Exception:
            pass
    acc_key = str(account_identifier)
    if acc_key in devices:
        return devices[acc_key]

    device_list = [
        ("Samsung", "SM-G998B", "Adreno (TM) 660", "Android OS 12 / API-31"),
        ("Xiaomi", "2201122G", "Adreno (TM) 730", "Android OS 13 / API-33"),
        ("Realme", "RMX3700", "Mali-G710", "Android OS 14 / API-34"),
        ("OnePlus", "CPH2451", "Adreno (TM) 740", "Android OS 13 / API-33"),
        ("OPPO", "CPH2611", "Adreno (TM) 720", "Android OS 14 / API-34"),
        ("Vivo", "V2203", "Mali-G710", "Android OS 12 / API-31"),
        ("Poco", "M2102J20SG", "Adreno (TM) 660", "Android OS 13 / API-33"),
    ]
    brand, model, gpu, os_ver = random.choice(device_list)
    new_device = {
        "unique_device_id": f"Google|{str(uuid.uuid4())}",
        "brand": brand,
        "model": model,
        "gpu_renderer": gpu,
        "system_software": os_ver,
        "screen_width": random.choice([1080, 1440, 720, 1280]),
        "screen_height": random.choice([2400, 3200, 1600, 2400]),
        "screen_dpi": str(random.randint(300, 420)),
        "memory": random.randint(2800, 6500),
        "processor_details": f"ARM64 FP ASIMD AES VMH | {random.randint(2200, 3200)} | {random.randint(6, 12)}",
        "client_ip": f"{random.randint(103, 223)}.{random.randint(10, 250)}.{random.randint(10, 250)}.{random.randint(10, 250)}"
    }
    devices[acc_key] = new_device
    try:
        with open(DEVICES_FILE, "w", encoding="utf-8") as f:
            json.dump(devices, f, indent=4)
    except Exception:
        pass
    return new_device


def resolve_host_cloudflare(hostname):
    if not hostname:
        return hostname
    parts = hostname.split('.')
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return hostname

    now = time.time()
    if hostname in _DNS_CACHE:
        ip, exp = _DNS_CACHE[hostname]
        if now < exp:
            return ip

    def _query(server_ip):
        s = None
        try:
            tx_id = random.randint(1000, 65535)
            header = struct.pack(">HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
            qname = b"".join(bytes([len(part)]) + part.encode('ascii') for part in hostname.split('.')) + b"\x00"
            query_pkt = header + qname + struct.pack(">HH", 1, 1)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.8)
            s.sendto(query_pkt, (server_ip, 53))
            resp, _ = s.recvfrom(1024)
            if len(resp) >= 12:
                ancount = struct.unpack(">H", resp[6:8])[0]
                if ancount > 0:
                    offset = 12 + len(qname) + 4
                    for _ in range(ancount):
                        if offset >= len(resp):
                            break
                        if (resp[offset] & 0xC0) == 0xC0:
                            offset += 2
                        else:
                            while offset < len(resp) and resp[offset] != 0:
                                offset += 1 + resp[offset]
                            offset += 1
                        if offset + 10 > len(resp):
                            break
                        rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", resp[offset:offset+10])
                        offset += 10
                        if rtype == 1 and rdlen == 4 and offset + 4 <= len(resp):
                            return socket.inet_ntoa(resp[offset:offset+4])
                        offset += rdlen
        except Exception:
            pass
        finally:
            if s:
                try:
                    s.close()
                except Exception:
                    pass
        return None

    ip = _query(CLOUDFLARE_PRIMARY_DNS) or _query(CLOUDFLARE_SECONDARY_DNS)
    if not ip:
        try:
            ip_info = socket.getaddrinfo(hostname, None, family=socket.AF_INET)
            if ip_info:
                ip = ip_info[0][4][0]
        except Exception:
            ip = hostname
    if ip:
        _DNS_CACHE[hostname] = (ip, now + _DNS_CACHE_TTL)
    return ip or hostname


def optimize_tcp_socket(sock):
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 262144)
    except Exception:
        pass


def get_playstore_version():
    if not play_scraper:
        return "1.132.9"
    try:
        result = play_scraper('com.dts.freefireth', lang='hi', country='id')
        return result.get("version", "1.132.9")
    except Exception:
        return "1.132.9"


_VERSION_CONFIG_CACHE = None
_VERSION_CONFIG_LOCK = threading.Lock()


def version_config(region_pref="PK"):
    global _VERSION_CONFIG_CACHE
    with _VERSION_CONFIG_LOCK:
        if _VERSION_CONFIG_CACHE is not None:
            return _VERSION_CONFIG_CACHE
        region_pref = "PK"
        try:
            app_version = "1.134.21"
            try:
                res = play_scraper('com.dts.freefireth', lang='hi', country='id')
                app_version = res.get("version", "1.134.21")
            except Exception:
                pass
            lang = "ar"
            api_url = (
                f"https://version.ggwhitehawk.com/live/ver.php?version={app_version}"
                f"&lang={lang}&device=android&channel=android&appstore=googleplay"
                "&region=PK&whitelist_version=1.3.0&whitelist_sp_version=1.0.0"
            )
            r = requests.get(api_url, timeout=10)
            r.raise_for_status()
            data = r.json()
            release_version = data.get("latest_release_version")
            client_version = data.get("remote_version")
            server_url = data.get("server_url")
            if not release_version or not client_version or not server_url:
                return None
            _VERSION_CONFIG_CACHE = (release_version, client_version, server_url)
            return _VERSION_CONFIG_CACHE
        except Exception as e:
            return None


def get_access_token(uid, password):
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    hdrs = {
        "Host": "100067.connect.garena.com",
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 12; SM-G998B Build/SP1A.210812.016)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "close"
    }
    data = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
        "client_id": "100067"
    }
    for _ in range(5):
        try:
            r = requests.post(url, headers=hdrs, data=data, timeout=15)
            if r.status_code == 200:
                d = r.json()
                open_id = d.get("open_id")
                access_token = d.get("access_token")
                platform = d.get("platform", 4)
                if open_id and access_token:
                    return open_id, access_token, platform
            if r.status_code == 429:
                time.sleep(0.5)
                continue
        except Exception:
            pass
        time.sleep(0.3)
    return None


def build_majorlogin_payload(open_id, access_token, platform, client_version, device_info):
    try:
        if isinstance(device_info, dict):
            reg = str(device_info.get("region") or "PK").upper()
            unique_device_id = str(device_info.get("unique_device_id") or f"Google|{uuid.uuid4()}")
            client_ip = str(device_info.get("client_ip") or f"41.235.{random.randint(1, 254)}.{random.randint(1, 254)}")
        else:
            reg = "PK"
            unique_device_id = f"Google|{uuid.uuid4()}"
            client_ip = f"41.235.{random.randint(1, 254)}.{random.randint(1, 254)}"
        event_time = str(datetime.now())[:-7]

        payload = bytearray()
        payload += _pb_str_field(3, event_time)
        payload += _pb_str_field(4, "free fire")
        payload += _pb_int_field(5, 1)
        payload += _pb_str_field(7, str(client_version or "1.132.21"))
        payload += _pb_str_field(8, "Android OS 9 / API-28 (PQ3A.190605.09022056/3793265)")
        payload += _pb_str_field(9, "Handheld")
        payload += _pb_str_field(10, "Mobinil")
        payload += _pb_str_field(11, "WIFI")
        payload += _pb_int_field(12, 1280)
        payload += _pb_int_field(13, 720)
        payload += _pb_str_field(14, "240")
        payload += _pb_str_field(15, "x86-64 SSE3 SSE4.1 SSE4.2 AVX AVX2 | 2865 | 4")
        payload += _pb_int_field(16, 3946)
        payload += _pb_str_field(17, "Adreno (TM) 750")
        payload += _pb_str_field(18, "OpenGL ES 3.1 v1")
        payload += _pb_str_field(19, unique_device_id)
        payload += _pb_str_field(20, client_ip)
        payload += _pb_str_field(21, "ar")
        payload += _pb_str_field(22, open_id)
        payload += _pb_str_field(23, "4")
        payload += _pb_str_field(24, "Handheld")
        payload += _pb_str_field(25, "samsung SM-S9110")
        payload += _pb_str_field(26, reg)
        payload += _pb_str_field(29, access_token)
        payload += _pb_int_field(30, 1)
        payload += _pb_str_field(41, "Mobinil")
        payload += _pb_str_field(42, "WIFI")
        payload += _pb_str_field(57, "7428b253defc164018c604a1ebbfebdf")
        payload += _pb_int_field(60, 15998)
        payload += _pb_int_field(61, 14735)
        payload += _pb_int_field(62, 2519)
        payload += _pb_int_field(63, 726)
        payload += _pb_int_field(64, 1288)
        payload += _pb_int_field(65, 2959)
        payload += _pb_int_field(66, 15570)
        payload += _pb_int_field(67, 15998)
        payload += _pb_int_field(73, 2)
        payload += _pb_str_field(74, "/data/app/com.dts.freefireth-uqo-9WlWuNQS9LlodHOa2A==/lib/arm")
        payload += _pb_int_field(76, 1)
        payload += _pb_str_field(77, "b8e0cd5e295eee42f5860d3c86e483dd|/data/app/com.dts.freefireth-uqo-9WlWuNQS9LlodHOa2A==/base.apk")
        payload += _pb_int_field(78, 3)
        payload += _pb_int_field(79, 1)
        payload += _pb_str_field(81, "32")
        payload += _pb_str_field(83, "2019121229")
        payload += _pb_int_field(85, 3)
        payload += _pb_str_field(86, "OpenGLES2")
        payload += _pb_int_field(87, 4095)
        payload += _pb_int_field(88, 4)
        payload += _pb_int_field(92, 18792)
        payload += _pb_str_field(93, "android")
        payload += _pb_str_field(94, "KqsHT2BX/2X8D1d2lhiN0gx3oSTXPVl0SdvlueDERM8Y2KliSx+YtxKUm8KPsbF00PgiIUbghTF1twyEBwPBRXurbx70UHRUs+bCG4fg4Je/3g8m")
        payload += _pb_int_field(95, 111207)
        payload += _pb_str_field(96, '{"cur_rate":null,"support_etc2":false}')
        payload += _pb_int_field(97, 1)
        payload += _pb_int_field(98, 1)
        payload += _pb_str_field(99, "4")
        payload += _pb_str_field(100, "4")
        payload += _pb_str_field(102, "WCXLTFYBWAf]P]VX(Q]![TZj\a")
        payload += _pb_int_field(104, 9249)
        payload += _pb_int_field(105, 1)
        payload += _pb_str_field(106, "https://dl.gmc.freefiremobile.com/live/ABHotUpdates/|https://core-gmc.freefiremobile.com/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066")
        payload += _pb_str_field(107, "1.eaed02dd9f66cfa5")
        return _aes_encrypt_sync(bytes(payload), AES_KEY, AES_IV)
    except Exception as e:
        return None


class MajorLoginRes:
    pass

class GetLoginDataRes:
    pass

class Codec:
    @staticmethod
    def readvarint(blob, i):
        res = 0
        sh = 0
        while i < len(blob):
            b = blob[i]
            i += 1
            res |= (b & 0x7F) << sh
            if not (b & 0x80):
                break
            sh += 7
        return res, i

    @staticmethod
    def decode(blob):
        fields = {}
        i = 0
        n = len(blob)
        while i < n:
            try:
                key, i = Codec.readvarint(blob, i)
            except:
                break
            fn, wt = key >> 3, key & 0x07
            try:
                if wt == 0:
                    val, i = Codec.readvarint(blob, i)
                elif wt == 2:
                    ln, i = Codec.readvarint(blob, i)
                    val = blob[i:i+ln]
                    i += ln
                elif wt == 5:
                    val = blob[i:i+4]
                    i += 4
                elif wt == 1:
                    val = blob[i:i+8]
                    i += 8
                else:
                    break
            except:
                break
            fields.setdefault(fn, []).append(val)
        return fields

def parse_major(raw):
    for off in (0, 4, 8, 12, 16, 20, 24, 28, 32, 48, 64):
        blob = raw[off:]
        if len(blob) < 32:
            continue
        f = Codec.decode(blob)
        if 1 in f and 8 in f and 22 in f and 23 in f:
            return f
    return None

def parse_logindata(raw, key, iv):
    for off in (0, 4, 8, 12, 16, 24, 32, 48, 64):
        blob = raw[off:]
        if len(blob) < 16:
            continue
        try:
            dec = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(blob), 16)
        except Exception:
            continue
        if dec:
            f = Codec.decode(dec)
            if f and (14 in f or 32 in f or 4 in f):
                return f
    for off in (0, 4, 8, 16, 32, 64):
        f = Codec.decode(raw[off:])
        if f and (14 in f or 32 in f or 4 in f):
            return f
    return None


def send_majorlogin(data, release_version, server_url):
    try:
        url = f"{server_url}MajorLogin" if server_url.endswith('/') else f"{server_url}/MajorLogin"
        hdrs = dict(HEADERS_BASE)
        hdrs["ReleaseVersion"] = str(release_version)
        r = requests.post(url, headers=hdrs, data=data, timeout=15, verify=False)
        if r.status_code != 200:
            return None
        content = r.content
        if len(content) < 40:
            return None
        f = parse_major(content)
        if not f:
            return None
        account_id = int(f[1][0]) if 1 in f else None
        token = f[8][0].decode("utf-8", "ignore") if 8 in f and isinstance(f[8][0], (bytes, bytearray)) else None
        timestamp = int(f[21][0]) if 21 in f else int(time.time())
        aes_ak = bytes(f[22][0]) if 22 in f and isinstance(f[22][0], (bytes, bytearray)) else AES_KEY
        iv_i = bytes(f[23][0]) if 23 in f and isinstance(f[23][0], (bytes, bytearray)) else AES_IV
        region = f[5][0].decode("utf-8", "ignore") if 5 in f and isinstance(f[5][0], (bytes, bytearray)) else "ME"
        url_field = f[10][0].decode("utf-8", "ignore") if 10 in f and isinstance(f[10][0], (bytes, bytearray)) else server_url
        if not account_id or not token:
            return None
        res = MajorLoginRes()
        res.account_id = account_id
        res.token = token
        res.server_time = timestamp
        res.aes_ak = aes_ak
        res.iv_i = iv_i
        res.region = region
        res.url = url_field
        return res
    except Exception as e:
        return None

def send_getlogin(data, base_url, token, release_version, key, iv):
    try:
        url = f"{base_url.rstrip('/')}/GetLoginData"
        hdrs = dict(HEADERS_BASE)
        hdrs["ReleaseVersion"] = str(release_version)
        hdrs["Authorization"] = f"Bearer {token}"
        hdrs["Host"] = "clientbp.ppmainecoonghj.com"
        r = requests.post(url, headers=hdrs, data=data, timeout=15, verify=False)
        if r.status_code != 200:
            return None
        content = r.content
        f = parse_logindata(content, key, iv)
        dict_res = {}
        try:
            parsed = Parser().parse(content.hex())
            for result in parsed:
                fd = {"wire_type": result.wire_type}
                if result.wire_type in ("varint", "string", "bytes"):
                    fd["data"] = result.data
                elif result.wire_type == "length_delimited":
                    fd["data"] = {}
                dict_res[result.field] = fd
        except Exception:
            pass
        res_proto = None
        if f:
            online_addr = f[14][0].decode("utf-8", "ignore") if 14 in f and isinstance(f[14][0], (bytes, bytearray)) else None
            chat_addr = f[32][0].decode("utf-8", "ignore") if 32 in f and isinstance(f[32][0], (bytes, bytearray)) else None
            account_name = f[4][0].decode("utf-8", "ignore") if 4 in f and isinstance(f[4][0], (bytes, bytearray)) else "Unknown"
            clan_id = int(f[1][0]) if 1 in f else 0
            clan_data = f[32][0].decode("utf-8", "ignore") if 32 in f and isinstance(f[32][0], (bytes, bytearray)) else ""
            res_proto = GetLoginDataRes()
            res_proto.functional_addrs = online_addr
            res_proto.informational_addrs = chat_addr
            res_proto.nickname = account_name
            res_proto.clan_id = clan_id
            res_proto.clan_compiled_data = clan_data
        return res_proto, dict_res, content
    except Exception as e:
        return None

def AlliFFchoose_emote(token, base_url, release_version):
    try:
        hdrs = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
            "X-GA-SV": str(int(time.time())),
            "X-GA": "v1 1",
            "ReleaseVersion": release_version,
            "Authorization": f"Bearer {token}",
            "Host": "clientbp.ppmainecoonghj.com",
        }
        r = requests.post(
            f"{base_url.rstrip('/')}/ChooseEmote", headers=hdrs,
            data=bytes.fromhex("CAF683222A25C7BEFEB51F59544DB313"), verify=False, timeout=10
        )
        return r.status_code == 200
    except Exception:
        return False


def get_proto_field(d, key, default=None):
    if not d or not isinstance(d, dict):
        return default
    if key in d:
        v = d[key].get('data')
        return v if v is not None else default
    if str(key) in d:
        v = d[str(key)].get('data')
        return v if v is not None else default
    return default


def build_pk_chat_token(account_uid, jwt_token, timestamp, key, iv):
    account_hex = f"{int(account_uid):x}"
    if len(account_hex) > 16:
        raise ValueError("UID hex too long")
    account_hex = account_hex.zfill(16)
    encrypted = _aes_encrypt_sync(jwt_token.encode(), key, iv).hex()
    ts = int(timestamp)
    if ts > 10**12:
        ts = ts // 1_000_000_000
    timestamp_hex = f"{ts:x}"
    if len(timestamp_hex) % 2:
        timestamp_hex = "0" + timestamp_hex
    token_size = f"{len(encrypted) // 2:02x}"
    return f"8615{account_hex}{timestamp_hex}00000{token_size}{encrypted}"


def build_pk_online_token(account_uid, jwt_token, timestamp, key, iv):
    account_hex = f"{int(account_uid):x}"
    if len(account_hex) > 16:
        raise ValueError("UID hex too long")
    account_hex = account_hex.zfill(16)
    encrypted = _aes_encrypt_sync(jwt_token.encode(), key, iv).hex()
    ts = int(timestamp)
    if ts > 10**12:
        ts = ts // 1_000_000_000
    timestamp_hex = f"{ts:x}"
    if len(timestamp_hex) % 2:
        timestamp_hex = "0" + timestamp_hex
    token_size = f"{len(encrypted) // 2:02x}"
    return f"7a15{account_hex}{timestamp_hex}0000000000000{token_size}{encrypted}"


class _SocketTransportView:
    def __init__(self, sock):
        self.sock = sock

    def is_closing(self):
        try:
            return self.sock is None or self.sock.fileno() < 0
        except Exception:
            return True


class _SocketWriter:
    def __init__(self, sock, lock=None):
        self.sock = sock
        self.lock = lock or threading.RLock()
        self.transport = _SocketTransportView(sock)

    def write(self, data):
        if self.transport.is_closing():
            raise ConnectionError("socket is closed")
        with self.lock:
            self.sock.sendall(data)

    async def drain(self):
        await asyncio.sleep(0)

    def is_closing(self):
        return self.transport.is_closing()

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


_yt_dlp_setup_lock = threading.Lock()


_yt_dlp_setup_done = False


_yt_dlp_pip_error = None


_yt_dlp_setup_error = None


_yt_dlp_setup_ts = 0


_YT_SETUP_RETRY_SECONDS = 300


_bgutil_provider_process = None


_bgutil_provider_dir = os.path.join(os.path.expanduser("~"), ".cache", "bgutil-ytdlp-pot-provider")


_bgutil_provider_log = os.path.join(os.path.expanduser("~"), ".cache", "bgutil-provider.log")


_bgutil_provider_lock = threading.Lock()


_bgutil_last_start_ts = 0


_bgutil_last_error = None


_BGUTIL_PORT = 4416


def _yt_dlp_python():
    python311 = shutil.which("python3.11")
    if python311:
        return python311
    return sys.executable


def _bgutil_ping():
    try:
        return requests.get(f"http://127.0.0.1:{_BGUTIL_PORT}/ping", timeout=2).ok
    except Exception:
        return False


def _bgutil_log_tail(limit=600):
    try:
        with open(_bgutil_provider_log, "r", errors="ignore") as f:
            return f.read()[-limit:].strip()
    except Exception:
        return ""


def _bgutil_free_port():
    global _bgutil_provider_process
    proc = _bgutil_provider_process
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    _bgutil_provider_process = None
    try:
        fuser = shutil.which("fuser")
        lsof = shutil.which("lsof")
        if fuser:
            subprocess.run([fuser, "-k", f"{_BGUTIL_PORT}/tcp"], capture_output=True, timeout=10)
        elif lsof:
            out = subprocess.run([lsof, "-t", f"-iTCP:{_BGUTIL_PORT}", "-sTCP:LISTEN"],
                                 capture_output=True, text=True, timeout=10).stdout
            for pid in out.split():
                try:
                    os.kill(int(pid), 9)
                except Exception:
                    pass
    except Exception:
        pass
    time.sleep(1)


def _start_bgutil_provider(runtime, runtime_kind):
    global _bgutil_provider_process
    git = shutil.which("git")
    server_dir = os.path.join(_bgutil_provider_dir, "server")
    if not os.path.isdir(server_dir):
        if not git:
            return "git is required to install the automatic YouTube PO Token provider"
        os.makedirs(os.path.dirname(_bgutil_provider_dir), exist_ok=True)
        clone = subprocess.run(
            [git, "clone", "--depth", "1", "https://github.com/Brainicism/bgutil-ytdlp-pot-provider.git", _bgutil_provider_dir],
            capture_output=True, text=True, timeout=180
        )
        if clone.returncode != 0:
            return (clone.stderr or clone.stdout or "Could not download PO Token provider")[-1000:]
    if runtime_kind == "deno":
        node_modules = os.path.join(server_dir, "node_modules")
        if not os.path.isdir(node_modules):
            install = subprocess.run(
                [runtime, "install", "--allow-scripts=npm:canvas", "--frozen"],
                cwd=server_dir, capture_output=True, text=True, timeout=300
            )
            if install.returncode != 0:
                return (install.stderr or install.stdout or "Could not install PO Token provider runtime")[-1000:]
        command = [runtime, "run", "--allow-env", "--allow-net", "--allow-ffi=.", "--allow-read=.", "../src/main.ts"]
        process_cwd = node_modules
    else:
        if not os.path.isfile(os.path.join(server_dir, "build", "main.js")):
            install = subprocess.run(
                ["npm", "ci"], cwd=server_dir, capture_output=True, text=True, timeout=300
            )
            if install.returncode != 0:
                return (install.stderr or install.stdout or "Could not install PO Token provider runtime")[-1000:]
            build = subprocess.run(
                ["npx", "tsc"], cwd=server_dir, capture_output=True, text=True, timeout=180
            )
            if build.returncode != 0:
                return (build.stderr or build.stdout or "Could not build PO Token provider")[-1000:]
        command = [runtime, "build/main.js"]
        process_cwd = server_dir
    os.makedirs(os.path.dirname(_bgutil_provider_log), exist_ok=True)
    log_f = open(_bgutil_provider_log, "ab")
    try:
        log_f.write(f"\n===== start {time.strftime('%Y-%m-%d %H:%M:%S')} ({runtime_kind}) =====\n".encode())
        log_f.flush()
        _bgutil_provider_process = subprocess.Popen(
            command, cwd=process_cwd, stdout=log_f, stderr=log_f,
            stdin=subprocess.DEVNULL, start_new_session=True
        )
    finally:
        log_f.close()
    for _ in range(40):
        if _bgutil_provider_process.poll() is not None:
            tail = _bgutil_log_tail(400)
            return "PO Token provider server stopped during startup" + (f": {tail}" if tail else "")
        if _bgutil_ping():
            return None
        time.sleep(1)
    return f"PO Token provider server did not become ready on 127.0.0.1:{_BGUTIL_PORT}"


def _ensure_bgutil_provider():
    global _bgutil_last_start_ts, _bgutil_last_error
    if _bgutil_ping():
        return None
    with _bgutil_provider_lock:
        if _bgutil_ping():
            return None
        if time.time() - _bgutil_last_start_ts < 20:
            return _bgutil_last_error or "PO Token provider is restarting"
        _bgutil_last_start_ts = time.time()
        _bgutil_free_port()
        runtimes = []
        deno = shutil.which("deno")
        node = shutil.which("node")
        if deno:
            runtimes.append((deno, "deno"))
        if node:
            runtimes.append((node, "node"))
        if not runtimes:
            err = "Automatic PO Token needs Deno 2+ or Node.js 20+ and git"
        else:
            err = None
            for runtime, kind in runtimes:
                try:
                    err = _start_bgutil_provider(runtime, kind)
                except Exception as exc:
                    err = str(exc)
                if not err:
                    break
                AlliFFlog("VOICE", f"PO Token provider ({kind}) failed: {err}")
                _bgutil_free_port()
        _bgutil_last_error = err
        return err


def _ensure_yt_dlp_pip():
    global _yt_dlp_setup_done, _yt_dlp_pip_error, _yt_dlp_setup_ts
    with _yt_dlp_setup_lock:
        if _yt_dlp_setup_done and not (_yt_dlp_pip_error and time.time() - _yt_dlp_setup_ts > _YT_SETUP_RETRY_SECONDS):
            return _yt_dlp_pip_error
        python = _yt_dlp_python()
        try:
            result = subprocess.run(
                [python, "-m", "pip", "install", "--disable-pip-version-check", "-U", "yt-dlp", "yt-dlp-ejs", "bgutil-ytdlp-pot-provider"],
                capture_output=True, text=True, timeout=240
            )
            if result.returncode != 0:
                _yt_dlp_pip_error = (result.stderr or result.stdout or "yt-dlp dependency installation failed")[-1200:]
            else:
                _yt_dlp_pip_error = None
        except Exception as exc:
            _yt_dlp_pip_error = str(exc)
        _yt_dlp_setup_done = True
        _yt_dlp_setup_ts = time.time()
        return _yt_dlp_pip_error


def _ensure_yt_dlp_support():
    global _yt_dlp_setup_error
    pip_error = _ensure_yt_dlp_pip()
    if pip_error:
        _yt_dlp_setup_error = pip_error
        return pip_error
    _yt_dlp_setup_error = _ensure_bgutil_provider()
    return _yt_dlp_setup_error


def _yt_dlp_command():
    _ensure_yt_dlp_pip()
    return [_yt_dlp_python(), "-m", "yt_dlp"]


def _yt_dlp_runtime_args():
    node = shutil.which("node")
    if node:
        try:
            version = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=5)
            match = re.search(r"v(\d+)", version.stdout or "")
            if match and int(match.group(1)) >= 22:
                return ["--js-runtimes", f"node:{node}"]
        except Exception:
            pass
    deno = shutil.which("deno")
    if deno:
        return ["--js-runtimes", f"deno:{deno}"]
    return []


def _ffmpeg_executable():
    executable = shutil.which("ffmpeg")
    if executable:
        return executable
    try:
        import imageio_ffmpeg
        return imageio_ffmpeg.get_ffmpeg_exe()
    except Exception as exc:
        raise FileNotFoundError(
            "ffmpeg is not installed. Install imageio-ffmpeg or add ffmpeg to PATH."
        ) from exc


def _ogg_opus_frames_bytes(data: bytes):
    _, frames = _parse_ogg_buf(data, drain_all=True)
    yield from frames


def _parse_ogg_buf(buf: bytes, drain_all=False):
    frames = []
    packet = bytearray()
    pos = 0
    size = len(buf)

    while pos < size:
        page_start = buf.find(b'OggS', pos)
        if page_start < 0:
            return (b'' if drain_all else buf[max(pos, size - 3):]), frames
        if size - page_start < 27:
            return buf[page_start:], frames
        if buf[page_start + 4] != 0:
            pos = page_start + 1
            continue

        header_type = buf[page_start + 5]
        segment_count = buf[page_start + 26]
        table_start = page_start + 27
        data_start = table_start + segment_count
        if size < data_start:
            return buf[page_start:], frames
        lacing = buf[table_start:data_start]
        page_data_len = sum(lacing)
        page_end = data_start + page_data_len
        if size < page_end:
            return buf[page_start:], frames

        if not (header_type & 0x01):
            packet.clear()

        cursor = data_start
        for lace in lacing:
            if lace:
                packet.extend(buf[cursor:cursor + lace])
            cursor += lace
            if lace < 255:
                completed = bytes(packet)
                packet.clear()
                if completed.startswith(b'OpusHead') or completed.startswith(b'OpusTags'):
                    continue
                if completed:
                    frames.append(completed)

        pos = page_end

    return b'', frames


def generate_random_color():
    colors = [
        "[00FF00]", "[FFDD00]", "[3813F3]", "[FF0000]",
        "[0000FF]", "[FFA500]", "[DF07F8]", "[11EAFD]",
        "[DCE775]", "[A8E6CF]", "[7CB342]", "[FFB300]",
        "[90EE90]", "[FF4500]", "[FFD700]", "[32CD32]",
        "[87CEEB]", "[9370DB]", "[FF69B4]", "[8A2BE2]"
    ]
    return random.choice(colors)




_JOIN_DATA = "088B823A900F2FEF020101000000000A0013000100080002F53C79700F000000467625141100000165a0d8d0ca3ca4f96a478e430000004f00000100cacfa16d"
_JOIN_S = "tY_S\u0013\b\u0001MQ\u0005\u0003\b\u0005\u0003RX\bR\u0006\u0002S\u0005RP\u0000\b\u0000\u0005\u0001\u0007\n\u0000QP\u0005\b\t\u0001\u000f\u0001\u0011\u0001\u0002JuTAEN\u001e\u0002\u001c\u0002\u001f\u0013\b\u0003M\u001cDbz_Q@}p_QOgsC\u001dYVI\u0004UAAj_ga\u0004\u0012\u0000K\u001d\u0007_t\u0019b\bCx\u0002UeGat\u001fTTCBLER\u0006\u0001\r\f\u0012\u0006\u0005NxfQH~CrF\u000fBdPGYarQ~aDI_Tt\u0005h\n\u0015\nL\\Nh\u0000~G\u000et\u0000eb]VQ\u0006t^F[ZIGxCdZD\u000b\u0011\u0002Onc}eCF\u0019_JW\u000faU\u0003pp\u0000FZf\u0002\u0005CApD\u007f\u000f\u0013\nJ\u0003\u000e\t\u0000\u0000T\u0006\u0003DwB\u000fp\t{\u000f|UF^XzepVzA\r\u0010\u0007\bEy\u001a|nxg\u0000DekW\u0002eD\u0003vCw\u007fT\u0002\\E\u0003\u0004zz\u000b\u0013\nMr\u0018zTzK}\u007fqE]vnvwROuheYvwduvQ\r\u001a\u0005M\u0006z\u001dfXfzvHFc~dXUz}O\u001aB\u0005t\u0002i\u001co_\u0004\u0012\u0003\u0007J\u0006b\u0003\u000eqlfvbEstgu~wB\u0001v@`yI\u0002ZPx\f\u0014\u0003NR\u0002yBZvuD_cd\u0004q]lH]\u0007bD}pCe\t\u0004t\n"
_JOIN_11 = "\u0003bbSQ60VfcVdcAdV2KyoVlXldIqkFbt7UeoZLc5GGPZVwVdQA55QxQylclAjnmQWmvEo/lYSmNehvt0c3aVaQQajSPDSnrI2wYQVjGeqgEs4wegZVft9OIPvzBI/VhJa2vi25uFnMeEc9cGXNfIPlr7Q0c9GaIQ2kHX13T7KYd8qj2GeUnYcJtC15Rg9SOo8MMb3flfcS4Dl56r2eC4Bpe5cubXBFRPVTn/VcWLd9TKFe6gOrOs6wHF20yXB+4JxYhX8KPIHA7ZGmFl23xYebI59megwtWqTdSpH5xUF6lniSU4fnzw9CGrxr2P5eR4OxQOzK0njwGv6gzxHxldoSZwaKDGdRFGCyGRucPAHa4tyP9ixvU/IUQ48lSSVw0B06fkg2I29p+w75UOWEO04NY5JXEM/XSf5MHDjh6mItKRtL8V9HD/fDWGTDhk4NaZbtJBXg9xaNKpczP3QU09ubT60uNnKlJASTg15CF8NmKeJPI3Jxc1wMf7C9LTGsgaJtuq9yvE57SkfOL9ovlv4JFPARmYdS6uqfk7blC7ngCGXY/0meOvzSOQ=="

def AlliFFbuild_join_team_code(teamcode, key, iv):
    fields = {1: 4, 2: {4: "\u0001\u0007\t\n\u000b\u0012\u0019 '", 5: str(teamcode), 6: 6, 8: 1, 9: {1: _JOIN_DATA, 2: 77, 3: _JOIN_S, 4: "w^_R", 6: 11, 7: "\u0014va\u0004\u0000\u0002\u0015\u0013", 8: "1.129.16", 9: 3, 10: 2, 11: _JOIN_11}, 11: {1: "IDC4", 2: 209, 3: "ME"}, 13: "pt-br", 16: "7OR\u0019", 20: "\b\u0015", 27: "\bH\u0010\u0003"}}
    return AlliFFgenerate_packet(AlliFFcreate_proto(fields).hex(), "0515", key, iv)


class VoiceBot:
    def __init__(self, uid, password, pool, is_primary=False):
        self.id = uid
        self.password = password
        self.uid = str(uid)
        self.pool = pool
        self.is_primary = bool(is_primary)
        self.alive = True
        self.retired = False
        self.name = f"Bot-{self.uid[-4:]}"
        self.born = time.time()
        self.key = None
        self.iv = None
        self.JwT_ToKen = None
        self.AccounT_Uid = None
        self.region = "PK"
        self.server_time = None
        self.functional_addrs = None
        self.informational_addrs = None
        self.client_version = None
        self.CliEnts = None
        self.CliEnts2 = None
        self.writer = None
        self._chat_writer = None
        self._chat_send_lock = threading.RLock()
        self._audio_send_lock = threading.RLock()
        self._ka_chat_stop = False
        self._ka_online_stop = False
        self._online_evt = threading.Event()
        self._chat_evt = threading.Event()
        self._online_drop = False
        self._last_recv2_ts = time.time()
        self.DaTa2 = b""
        self.DaTa2_ts = 0
        self.region_prefix = "PK"
        self.ext_region = "pk"
        self._sdk_verify_domain = "ff.rtc.grtc.garenanow.com"
        self.voice_region_id = None
        self.chat_region_id = None
        self.team_owner_uid = None
        self.voice_chat_key = None
        self._voice_ping_task = None
        self._voice_connect_task = None
        self._voice_writer = None
        self._voice_reader = None
        self.voice_session_ts = None
        self._udp_task = None
        self._current_url = None
        self._current_ogg = None
        self._track_title = ""
        self._track_channel = ""
        self._track_total_frames = 0
        self._track_current_frame = 0
        self._stopped_frame = 0
        self._volume = 100
        self._voice_f5 = 0
        self._voice_f3 = 0x13e6
        self._voice_ssrc_refresh = False
        self._voice_ip = None
        self._voice_port = None
        self.voice_port = None
        self.opus_bitrate = 18000
        self.opus_samplerate = 16000
        self.opus_channels = 1
        self._joining = False
        self._joining_ts = 0
        self._join_success = False
        self._processed_invite_code = None
        self._invite_handled = {}
        self._invite_deadline = 0.0
        self._invite_session = False
        self._audio_online_buffer = bytearray()
        self._chat_buffer = bytearray()
        self._play_token = 0
        self._busy_op = False
        self.emote_ready = False
        self.session_active = False
        self.session_id = 0
        self.session_started = 0
        self.session_team = None
        self._voice_loop = asyncio.new_event_loop()
        self._voice_loop_thread = threading.Thread(target=self._run_voice_loop, daemon=True)
        self._voice_loop_thread.start()

    def is_online(self):
        try:
            return self.alive and self.CliEnts2 is not None and self.CliEnts2.fileno() >= 0 and self._online_evt.is_set()
        except Exception:
            return False

    def is_ready(self):
        if self.retired or not self.is_online():
            return False
        try:
            return self._chat_writer is not None and not self._chat_writer.transport.is_closing()
        except Exception:
            return False

    def connect(self):
        data = self.do_full_login()
        if data is None:
            return False
        self.JwT_ToKen = data['token']
        self.key = data['aes_ak']
        self.iv = data['iv_i']
        self.AccounT_Uid = data['account_id']
        self.region = data['region']
        self.server_time = data['server_time']
        self.functional_addrs = data['functional_addrs']
        self.informational_addrs = data['informational_addrs']
        self.client_version = data['client_version']
        self.name = data.get('nickname') or self.name
        try:
            self.chat_token = build_pk_chat_token(self.AccounT_Uid, self.JwT_ToKen, self.server_time, self.key, self.iv)
            self.online_token = build_pk_online_token(self.AccounT_Uid, self.JwT_ToKen, self.server_time, self.key, self.iv)
        except Exception as e:
            self.login_error = f"token creation failed: {e}"
            return False
        try:
            fip, fport = self.functional_addrs.split(":")
            iip, iport = self.informational_addrs.split(":")
        except Exception:
            self.login_error = "server addresses missing"
            return False
        threading.Thread(
            target=self.Connect_SerVer_OnLine,
            args=(self.JwT_ToKen, self.online_token, fip, fport, self.key, self.iv, None, None),
            daemon=True
        ).start()
        threading.Thread(target=self._chat_loop, args=(iip, iport), daemon=True).start()
        deadline = time.time() + 25
        while time.time() < deadline:
            if self._online_evt.is_set() and self._chat_evt.is_set():
                return True
            time.sleep(0.25)
        if not self._online_evt.is_set():
            self.login_error = "online server connection timed out"
        return self._online_evt.is_set()

    def join_team_by_code(self, teamcode, timeout=6.0):
        code = str(teamcode or "").strip()
        if len(code) < 4:
            return None
        if not self.functional_addrs or not self.key or not self.iv or not self.JwT_ToKen:
            return None
        sock = None
        try:
            host, port = self.functional_addrs.rsplit(":", 1)
            resolved = resolve_host_cloudflare(host)
            sock = socket.create_connection((resolved, int(port)), timeout=10)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            sock.settimeout(0.5)
            aid = int(self.AccounT_Uid)
            ts = int(self.server_time)
            token_enc = AlliFFenc_packet(self.JwT_ToKen.encode().hex(), self.key, self.iv)
            uid_hex = f"{aid:010x}"
            ts_hex = f"{ts:08x}"
            length_hex = f"{len(token_enc)//2:08x}"
            region_prefix = {"BD": "8e19", "IND": "8e14"}.get(str(self.region).upper(), "8e15")
            auth = bytes.fromhex(f"{region_prefix}000000{uid_hex}{ts_hex}00000000{length_hex}{token_enc}")
            sock.sendall(auth)
            time.sleep(0.25)
            sock.sendall(AlliFFbuild_join_team_code(code, self.key, self.iv))
            deadline = time.time() + float(timeout)
            buf = bytearray()
            while time.time() < deadline:
                try:
                    chunk = sock.recv(8192)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    while len(buf) >= 5:
                        plen = struct.unpack(">I", buf[1:5])[0]
                        if plen <= 0 or plen > 200000:
                            del buf[0]
                            continue
                        if len(buf) < 5 + plen:
                            break
                        ftype = buf[0]
                        payload = bytes(buf[5:5 + plen])
                        del buf[:5 + plen]
                        if ftype == 0x05:
                            info = _parse_squad_response(payload)
                            if info:
                                return info
                except socket.timeout:
                    continue
            return None
        except Exception as exc:
            AlliFFlog("TEAM", f"{self.uid} team-code join failed: {exc}")
            return None
        finally:
            if sock:
                try:
                    exit_packet = AlliFFgenerate_packet(AlliFFcreate_proto({1: 7, 2: {1: "000000"}}).hex(), "0515", self.key, self.iv)
                    sock.sendall(exit_packet)
                    time.sleep(0.3)
                except Exception:
                    pass
                try:
                    sock.close()
                except Exception:
                    pass

    def run_team_code_action(self, teamcode, action, primary_uid, value=None, targets=None, timeout=6.0):
        code = str(teamcode or "").strip()
        if len(code) < 4 or not self.functional_addrs or not self.key or not self.iv or not self.JwT_ToKen:
            return False, "Invalid team code or account is not ready"
        sock = None
        joined = False
        try:
            host, port = self.functional_addrs.rsplit(":", 1)
            resolved = resolve_host_cloudflare(host)
            sock = socket.create_connection((resolved, int(port)), timeout=10)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            sock.settimeout(0.5)
            aid = int(self.AccounT_Uid)
            ts = int(self.server_time)
            token_enc = AlliFFenc_packet(self.JwT_ToKen.encode().hex(), self.key, self.iv)
            uid_hex = f"{aid:010x}"
            ts_hex = f"{ts:08x}"
            length_hex = f"{len(token_enc)//2:08x}"
            region_prefix = {"BD": "8e19", "IND": "8e14"}.get(str(self.region).upper(), "8e15")
            auth = bytes.fromhex(f"{region_prefix}000000{uid_hex}{ts_hex}00000000{length_hex}{token_enc}")
            sock.sendall(auth)
            time.sleep(0.25)
            sock.sendall(AlliFFbuild_join_team_code(code, self.key, self.iv))
            info = None
            buf = bytearray()
            deadline = time.time() + float(timeout)
            while time.time() < deadline:
                try:
                    chunk = sock.recv(8192)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    while len(buf) >= 5:
                        plen = struct.unpack(">I", buf[1:5])[0]
                        if plen <= 0 or plen > 200000:
                            del buf[0]
                            continue
                        if len(buf) < 5 + plen:
                            break
                        ftype = buf[0]
                        payload = bytes(buf[5:5 + plen])
                        del buf[:5 + plen]
                        if ftype == 0x05:
                            info = _parse_squad_response(payload)
                            if info:
                                joined = True
                                break
                    if info:
                        break
                except socket.timeout:
                    continue
            if not info:
                return False, "Could not join team with that code"
            if action == "info":
                return True, info
            if action == "emote":
                emote_id = int(value)
                for target_uid in (targets or []):
                    sock.sendall(AlliFFbuild_emote(target_uid, emote_id, self.key, self.iv))
                    time.sleep(0.15)
                time.sleep(2.0)
            elif action == "msg":
                self.team_owner_uid = int(primary_uid)
                future = asyncio.run_coroutine_threadsafe(
                    self._send_chat_message(f"[b][c]{generate_random_color()}{str(value)[:100]}"),
                    self._voice_loop
                )
                future.result(timeout=10)
            else:
                return False, "Unsupported action"
            time.sleep(0.25)
            return True, info
        except Exception as exc:
            AlliFFlog("TEAM", f"{self.uid} {action} action failed: {exc}")
            return False, str(exc)
        finally:
            if sock:
                if joined:
                    try:
                        sock.sendall(AlliFFgenerate_packet(AlliFFcreate_proto({1: 7, 2: {1: "000000"}}).hex(), "0515", self.key, self.iv))
                        time.sleep(0.4)
                    except Exception:
                        pass
                try:
                    sock.close()
                except Exception:
                    pass

    def run_team_info_action(self, info, action, primary_uid, value=None, count=1):
        try:
            if not self.is_ready() or self.retired or not self._voice_loop.is_running():
                return False, "Secondary account is not ready"
            if action == "msg":
                if not self._chat_writer or self._chat_writer.transport.is_closing():
                    return False, "Chat connection is unavailable"
                self.team_owner_uid = int(primary_uid)
                async def send_messages():
                    sent = 0
                    for _ in range(int(count)):
                        if not self._chat_writer or self._chat_writer.transport.is_closing():
                            break
                        await self._send_chat_message(f"[b][c]{generate_random_color()}{str(value)[:100]}")
                        sent += 1
                        if sent < int(count):
                            await asyncio.sleep(0.3)
                    return sent
                future = asyncio.run_coroutine_threadsafe(send_messages(), self._voice_loop)
                sent = future.result(timeout=max(30, int(count) * 0.5 + 10))
                return (sent > 0), {"info": info, "sent": sent}
            else:
                return False, "Unsupported action"
        except Exception as exc:
            AlliFFlog("TEAM", f"{self.uid} {action} action failed: {exc}")
            return False, str(exc)

    def run_squad_operation(self, size, target):
        async def operation():
            await self._game_send(AlliFFbuild_squad_open(self.key, self.iv))
            await asyncio.sleep(0.3)
            await self._game_send(AlliFFbuild_squad_change(size, target, self.key, self.iv))
            await asyncio.sleep(0.3)
            await self._game_send(AlliFFbuild_squad_invite(size, target, self.key, self.iv))
            await asyncio.sleep(SQUAD_EXIT_DELAY)
            await self._game_send(AlliFFbuild_squad_exit(self.key, self.iv))
        try:
            if not self.is_ready() or self.retired:
                return False
            future = asyncio.run_coroutine_threadsafe(operation(), self._voice_loop)
            future.result(timeout=SQUAD_EXIT_DELAY + 10)
            AlliFFlog("SQUAD", f"{self.uid} squad {size} invite sent to {target}")
            return True
        except Exception as exc:
            AlliFFlog("SQUAD", f"{self.uid} squad failed: {exc}")
            return False

    def _chat_loop(self, host, port):
        failures = 0
        while self.alive:
            sock = None
            try:
                resolved = resolve_host_cloudflare(host)
                sock = socket.create_connection((resolved, int(port)), timeout=15)
                optimize_tcp_socket(sock)
                self.CliEnts = sock
                self._chat_writer = _SocketWriter(sock, self._chat_send_lock)
                self._chat_send_raw(bytes.fromhex(self.chat_token))
                first = sock.recv(1024)
                if first.hex() == "0b00000004100b200b":
                    raise ConnectionError("chat session rejected")
                failures = 0
                self._chat_buffer.clear()
                self._chat_evt.set()
                self._ka_chat_stop = False

                def _chat_keepalive(s=sock):
                    ka_bytes = bytes.fromhex(PK_KEEPALIVE_HEX)
                    while not self._ka_chat_stop and self.alive:
                        time.sleep(3)
                        try:
                            self._chat_send_raw(ka_bytes)
                        except Exception:
                            break

                threading.Thread(target=_chat_keepalive, daemon=True).start()
                if self.voice_region_id:
                    self._voice_submit(self._connect_chat())
                sock.settimeout(60)
                while self.alive:
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    self._chat_handle_data(chunk)
            except Exception as e:
                failures += 1
                AlliFFlog("CHAT", f"{self.uid} chat connection error: {e}")
            finally:
                self._ka_chat_stop = True
                self._chat_evt.clear()
                try:
                    if sock:
                        sock.close()
                except Exception:
                    pass
            if self.alive:
                time.sleep(min(3 + failures * 2, 30))

    def shutdown(self):
        self.alive = False
        self._ka_online_stop = True
        self._ka_chat_stop = True
        for s in (self.CliEnts2, self.CliEnts):
            try:
                if s:
                    s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                if s:
                    s.close()
            except Exception:
                pass
        try:
            self._voice_loop.call_soon_threadsafe(self._voice_loop.stop)
        except Exception:
            pass

    def stop_session(self):
        fut = self._voice_submit(self._end_session("stopped"))
        if fut is not None:
            try:
                fut.result(timeout=12)
                return True
            except Exception:
                pass
        self.session_active = False
        self.session_id += 1
        self.pool.release(self)
        return False

    async def _end_session(self, reason, announce=True):
        if not self.session_active:
            return
        self.session_active = False
        self.session_id += 1
        AlliFFlog("SESSION", f"{self.uid} ended ({reason})")
        try:
            if self.voice_region_id:
                if reason == "track finished":
                    await asyncio.sleep(1.0)
                await self._send_chat_message(f"[b][c]{generate_random_color()}GooD  ByE")
                await asyncio.sleep(0.5)
                if reason == "left by command":
                    try:
                        own_uid = int(self.AccounT_Uid or self.uid)
                        await self._game_send(AlliFFbuild_emote(own_uid, 909000001, self.key, self.iv))
                        await asyncio.sleep(1.5)
                    except Exception as exc:
                        AlliFFlog("SESSION", f"{self.uid} solo emote error: {exc}")
                else:
                    await asyncio.sleep(0.5)
            await self._leave_team()
        except Exception as exc:
            AlliFFlog("SESSION", f"{self.uid} leave error: {exc}")
        finally:
            self.pool.release(self)
            if announce:
                self._announce_ready()

    async def _search_and_play(self, query: str):
        sid = self.session_id
        try:
            loop = asyncio.get_event_loop()
            runtime_args = _yt_dlp_runtime_args()
            yt_cmd = _yt_dlp_command()

            def _run():
                res = subprocess.run(
                    yt_cmd + runtime_args + ["--extractor-args", "youtube:player_client=ios,android_vr,tv,web_safari", f"ytsearch1:{query}", "--dump-json", "--flat-playlist", "--no-playlist"],
                    capture_output=True, text=True, timeout=45
                )
                if res.returncode == 0 and res.stdout.strip():
                    return res, "youtube"
                sc_res = subprocess.run(
                    yt_cmd + runtime_args + [f"scsearch1:{query}", "--dump-json", "--flat-playlist", "--no-playlist"],
                    capture_output=True, text=True, timeout=45
                )
                return sc_res, "soundcloud"

            result, source = await loop.run_in_executor(None, _run)
            if sid != self.session_id:
                return
            for line in result.stdout.strip().split("\n"):
                if not line:
                    continue
                try:
                    info = json.loads(line)
                except Exception:
                    continue
                target_url = info.get("webpage_url") or info.get("url") or ""
                if source == "youtube":
                    video_id = info.get("id", "")
                    if video_id:
                        target_url = f"https://www.youtube.com/watch?v={video_id}"
                if not target_url:
                    continue
                title = info.get("title") or query
                channel = info.get("channel") or info.get("uploader") or ""
                self._track_title = title
                self._track_channel = channel
                await self._send_chat_message(f"[27EBF5]FoUnD ¦ {title[:50]}")
                await self._play_yt(target_url)
                return
            self._track_title = query
            self._track_channel = ""
            await self._send_chat_message(f"[27EBF5]FoUnD ¦ {query[:50]}")
            await self._play_yt(f"scsearch1:{query}")
        except Exception as e:
            await self._send_chat_message(f"[F52727]Search failed: {e}")

    async def _voice_pause(self):
        if self._udp_task and not self._udp_task.done():
            self._udp_task.cancel()
            self._stopped_frame = self._track_current_frame
            elapsed = int(self._stopped_frame * 0.02)
            await self._send_chat_message(f"[27EBF5]Paused at {elapsed // 60}:{elapsed % 60:02d}. Use @re to continue.")
        else:
            await self._send_chat_message("[F52727]Nothing is playing.")

    async def _voice_resume(self):
        if self._udp_task and not self._udp_task.done():
            await self._send_chat_message("[27EBF5]Already playing.")
            return
        if (self._current_ogg and self._voice_ip and self._voice_port
                and self._track_current_frame < self._track_total_frames):
            frame = self._stopped_frame
            await self._send_chat_message(f"[27EBF5]Resuming ¦ {self._track_title}")
            self._udp_task = asyncio.create_task(
                self._voice_udp_loop(self._voice_ip, self._voice_port, ogg_data=self._current_ogg, start_frame=frame)
            )
        else:
            await self._send_chat_message("[F52727]Nothing to resume.")

    def _welcome_text(self):
        return (
            f"[b][c]{generate_random_color()}WeLcOmE To AlliFF BoT\n\n"
            f"[b][c]{generate_random_color()}لعرض الاوامر اكتب\n"
            f"[b][c]{generate_random_color()}@start"
        )

    def _menu_texts(self):
        menu = (
            f"[b][c]{generate_random_color()}WeLcOmE To AlliFF BoT\n\n"
            f"[b][c]{generate_random_color()}@play [song name]\n\n"
            f"[b][c]{generate_random_color()}ᐊ╯ تشغيل اغنية\n\n"
            f"[b][c]{generate_random_color()}@stop\n\n"
            f"[b][c]{generate_random_color()}ᐊ╯ ايقاف الاغنية مؤقتا\n\n"
            f"[b][c]{generate_random_color()}@re\n\n"
            f"[b][c]{generate_random_color()}ᐊ╯ استكمال الاغنية\n\n"
            f"[b][c]{generate_random_color()}@solo\n\n"
            f"[b][c]{generate_random_color()}ᐊ╯ ايقاف الصوت و الخروج من الفريق\n\n"
            f"[b][c]{generate_random_color()}@emote [team code] [Dance number] [uid 1-4]\n\n"
            f"[b][c]{generate_random_color()}ᐊ╯ رقصات بالفريق\n\n"
            f"[b][c]{generate_random_color()}@msg [team code] [text]\n\n"
            f"[b][c]{generate_random_color()}ᐊ╯ رسائل بالفريق\n\n"
            f"[b][c]{generate_random_color()}@2 , @3 , @4 , @5 , @6\n\n"
            f"[b][c]{generate_random_color()}ᐊ╯ فتح سكوادات\n\n"
            f"[b][c]{generate_random_color()}@2 [uid] , @3 [uid] , @4 [uid] , @5 [uid] , @6 [uid]\n\n"
            f"[b][c]{generate_random_color()}ᐊ╯ فتح سكوادات لصديقك"
        )
        return [menu]

    async def _send_menu(self):
        for index, text in enumerate(self._menu_texts()):
            if index:
                await asyncio.sleep(0.6)
            await self._send_chat_message(text)

    def _chat_handle_data(self, data):
        self._chat_buffer.extend(data)
        if len(self._chat_buffer) > 400000:
            self._chat_buffer.clear()
            return
        while len(self._chat_buffer) >= 5:
            length = struct.unpack(">I", self._chat_buffer[1:5])[0]
            if length <= 0 or length > 200000:
                del self._chat_buffer[0]
                continue
            if len(self._chat_buffer) < 5 + length:
                break
            ftype = self._chat_buffer[0]
            payload = bytes(self._chat_buffer[5:5 + length])
            del self._chat_buffer[:5 + length]
            if ftype != 0x12:
                continue
            try:
                self._chat_parse(payload)
            except Exception as exc:
                AlliFFlog("CHAT", f"{self.uid} message parse error: {exc}")

    def _chat_parse(self, payload):
        proto = AlliFFdecode_proto(payload)
        inner = proto.get("5")
        if isinstance(inner, list):
            inner = next((x for x in inner if isinstance(x, dict)), None)
        inner = _unwrap(inner)
        if not isinstance(inner, dict) or "8" in inner:
            return
        text = _field_value(inner.get("4"))
        if not isinstance(text, str) or not text.strip():
            return
        sender = _field_value(inner.get("1"))
        channel = _field_value(inner.get("2"))
        own = {str(self.uid), str(self.AccounT_Uid or "")}
        if str(sender) in own:
            return
        channel_str = str(channel or "").strip()
        if not channel_str or channel_str in own:
            return
        if not self.session_active or not self.voice_region_id:
            return
        AlliFFlog("CHAT", f"Team msg from {sender}: {text[:60]}")
        self._chat_dispatch(text, sender)

    def _chat_dispatch(self, message, sender=None):
        if not self.is_primary:
            return
        parts = message.strip().split()
        if not parts:
            return
        command = parts[0].lower()
        args = parts[1:]
        if command == "@start":
            self._voice_submit(self._send_menu())
        elif command == "@play":
            if not args:
                self._voice_submit(self._send_chat_message("[F52727]Usage: @play [song name]"))
            else:
                self._voice_submit(self._search_and_play(" ".join(args)))
        elif command == "@stop":
            self._voice_submit(self._voice_pause())
        elif command == "@re":
            self._voice_submit(self._voice_resume())
        elif command == "@solo":
            self._voice_submit(self._end_session("left by command"))
        elif command == "@emote":
            self._voice_submit(self._cmd_emote(args, sender))
        elif command == "@msg":
            self._voice_submit(self._cmd_msg(args))
        elif command in ("@2", "@3", "@4", "@5", "@6"):
            self._voice_submit(self._cmd_squad(int(command[1:]), args, sender))

    async def _game_send(self, packet):
        if not self.writer or self.writer.transport.is_closing():
            raise ConnectionError("online connection unavailable")
        self.writer.write(packet)
        await self.writer.drain()

    def _secondary_bots(self):
        with self.pool.lock:
            return [bot for uid, bot in self.pool.bots.items() if uid != self.uid and bot.is_ready() and not bot.retired]

    async def _run_secondary_action(self, teamcode, action, value=None, targets=None):
        bots = self._secondary_bots()
        if not bots:
            await self._send_chat_message("[FF0000]ErRoR")
            return 0
        loop = asyncio.get_running_loop()
        if action == "emote":
            bot = bots[0]
            result = await loop.run_in_executor(
                None, bot.run_team_code_action, teamcode, "emote",
                int(self.AccounT_Uid), value, targets
            )
            return 1 if isinstance(result, tuple) and result and result[0] else 0
        if action == "msg":
            controller = bots[0]
            extracted = await loop.run_in_executor(
                None, controller.run_team_code_action, teamcode, "info", int(self.AccounT_Uid)
            )
            if not isinstance(extracted, tuple) or not extracted or not extracted[0]:
                AlliFFlog("MSG", f"Team information lookup failed: {extracted}")
                return 0
            info = extracted[1]
            tasks = []
            for bot in bots[:3]:
                tasks.append(loop.run_in_executor(
                    None, _whisper_send_messages, bot, info["team_id"],
                    info.get("sq") or "1", value, 50
                ))
            results = await asyncio.gather(*tasks, return_exceptions=True)
            total = 0
            for result in results:
                if isinstance(result, int):
                    total += result
            return total
        return 0

    async def _cmd_emote(self, args, sender):
        if len(args) < 2 or len(args[0]) < 4 or not args[1].isdigit():
            await self._send_chat_message("[F52727]Usage: @emote [team code] [Dance number] [uid 1-4]")
            return
        teamcode = args[0]
        emote_id = resolve_emote_id(args[1])
        if emote_id is None:
            await self._send_chat_message("[FF0000]ErRoR ThErE iS OnLy 1 to 409")
            return
        uids = [u for u in args[2:] if u.isdigit() and len(u) <= 12][:EMOTE_MAX_TARGETS]
        if not uids and sender is not None and str(sender).isdigit():
            uids = [str(sender)]
        if not uids:
            await self._send_chat_message("[F52727]Usage: @emote [team code] [Dance number] [uid 1-4]")
            return
        asyncio.create_task(self._equip_random_skin())
        sent = await self._run_secondary_action(teamcode, "emote", emote_id, uids)
        await self._send_chat_message("[00FF00]DoNe" if sent > 0 else "[FF0000]ErRoR")

    async def _cmd_msg(self, args):
        if len(args) < 2 or len(args[0]) < 4:
            await self._send_chat_message("[F52727]Usage: @msg [team code] [text]")
            return
        teamcode = args[0]
        message = " ".join(args[1:]).strip()[:100]
        if not message:
            await self._send_chat_message("[F52727]Usage: @msg [team code] [text]")
            return
        asyncio.create_task(self._equip_random_skin())
        sent = await self._run_secondary_action(teamcode, "msg", message)
        await self._send_chat_message("[00FF00]DoNe" if sent > 0 else "[FF0000]ErRoR")

    async def _cmd_squad(self, size, args, sender):
        target = args[0] if args and args[0].isdigit() and len(args[0]) <= 12 else (str(sender) if sender else None)
        if not target or not str(target).isdigit():
            await self._send_chat_message(f"[F52727]Usage: @{size} [uid]")
            return
        if self._busy_op:
            return
        self._busy_op = True
        try:
            bots = self._secondary_bots()
            if not bots:
                await self._send_chat_message("[F52727]No secondary accounts are online.")
                return
            bot = bots[0]
            await self._send_chat_message(f"[27EBF5]Squad {size} ¦ inviting {target}...")
            loop = asyncio.get_running_loop()
            result = await loop.run_in_executor(None, bot.run_squad_operation, size, target)
            sent = 1 if result is True else 0
            await self._send_chat_message(f"[27EBF5]Squad {size} completed by 1 account.")
        finally:
            self._busy_op = False
            self._announce_ready()

    def _chat_send_raw(self, packet):
        if not self.CliEnts:
            raise ConnectionError("chat socket is unavailable")
        with self._chat_send_lock:
            self.CliEnts.sendall(packet)

    def _run_voice_loop(self):
        asyncio.set_event_loop(self._voice_loop)
        try:
            self._voice_loop.run_forever()
        finally:
            try:
                self._voice_loop.close()
            except Exception:
                pass

    def _voice_submit(self, coro):
        if not self._voice_loop or not self._voice_loop.is_running():
            coro.close()
            return None
        return asyncio.run_coroutine_threadsafe(coro, self._voice_loop)

    def do_full_login(self):
        self.login_error = "login failed"
        try:

            vc = version_config(getattr(self, "region", "PK"))
            if vc is None:
                self.login_error = "version/update config failed"
                return None
            release_version, client_version, server_url = vc


            tok = get_access_token(self.id, self.password)
            if tok is None:
                self.login_error = "access token failed"
                return None
            open_id, access_token, platform = tok


            device_info = get_device_for_account(self.id)


            payload = build_majorlogin_payload(open_id, access_token, platform, client_version, device_info)
            if payload is None:
                self.login_error = "build login payload failed"
                return None


            major = send_majorlogin(payload, release_version, server_url)
            if major is None:
                self.login_error = "MajorLogin request/response failed"
                return None

            account_id = major.account_id
            token = major.token
            aes_ak = major.aes_ak
            iv_i = major.iv_i
            server_time = major.server_time
            region = major.region or "PK"
            major_url = major.url








            self.emote_ready = AlliFFchoose_emote(token, major_url, release_version)


            gl = send_getlogin(payload, major_url, token, release_version, aes_ak, iv_i)
            if gl is None:
                self.login_error = "GetLoginData failed"
                return None
            res_proto, dict_res, login_data_raw = gl

            nickname = ""
            if res_proto is not None:
                try:
                    nickname = res_proto.nickname or ""
                except Exception:
                    nickname = ""
            if not nickname:
                nickname = get_proto_field(dict_res, 4, "") or f"Player_{account_id}"

            functional_addrs = None
            informational_addrs = None
            if res_proto is not None:
                try:
                    functional_addrs = res_proto.functional_addrs
                except Exception:
                    functional_addrs = None
                try:
                    informational_addrs = res_proto.informational_addrs
                except Exception:
                    informational_addrs = None
            if not functional_addrs:
                functional_addrs = get_proto_field(dict_res, 14)
            if not informational_addrs:
                informational_addrs = get_proto_field(dict_res, 32)

            voice_data = AlliFFextract_garena_voice_data(login_data_raw)
            voice_candidates = []
            for entry in voice_data.get("idc_servers", []):
                try:
                    voice_host, voice_port = entry["ip_port"].rsplit(":", 1)
                    voice_candidates.append((voice_host, int(voice_port)))
                except Exception:
                    pass




            return {
                'account_id': account_id,
                'token': token,
                'aes_ak': aes_ak if isinstance(aes_ak, bytes) else (bytes.fromhex(aes_ak) if isinstance(aes_ak, str) else aes_ak),
                'iv_i': iv_i if isinstance(iv_i, bytes) else (bytes.fromhex(iv_i) if isinstance(iv_i, str) else iv_i),
                'server_time': server_time,
                'region': region,
                'nickname': nickname,
                'functional_addrs': functional_addrs,
                'informational_addrs': informational_addrs,
                'release_version': release_version,
                'client_version': client_version,
                'server_url': major_url,
                'open_id': open_id,
                'access_token': access_token,
                'voice_data': voice_data,
                'voice_candidates': voice_candidates,
            }
        except Exception as e:
            self.login_error = str(e) or "unexpected login error"
            return None

    def Connect_SerVer_OnLine(self, Token, tok, host, port, key, iv, host2, port2):
        self.key = key
        self.iv = iv
        if not host or not port:
            return
        retry_count = 0
        max_retries = 3

        while retry_count < max_retries and self.alive:
            try:
                resolved = resolve_host_cloudflare(host)
                self.CliEnts2 = socket.create_connection((resolved, int(port)), timeout=15)
                optimize_tcp_socket(self.CliEnts2)
                self.writer = _SocketWriter(self.CliEnts2, self._audio_send_lock)
                self.CliEnts2.send(bytes.fromhex(tok))
                self._last_recv2_ts = time.time()
                self._online_evt.set()
                self._announce_ready()

                self._ka_online_stop = False
                def online_keepalive():
                    ka_bytes = bytes.fromhex(PK_KEEPALIVE_HEX)
                    while not self._ka_online_stop:
                        time.sleep(3)
                        try:
                            if self.CliEnts2:
                                self.CliEnts2.send(ka_bytes)
                        except:
                            break

                ka_thread = threading.Thread(target=online_keepalive, daemon=True)
                ka_thread.start()

                self.CliEnts2.settimeout(60)
                while self.alive:
                    try:
                        data = self.CliEnts2.recv(99999)
                        if not data:
                            self._online_evt.clear()
                            self._ka_online_stop = True
                            self._online_drop = True
                            break
                        self.DaTa2 = data
                        self.DaTa2_ts = time.time()
                        self._last_recv2_ts = time.time()
                        if self._voice_loop and self._voice_loop.is_running():
                            asyncio.run_coroutine_threadsafe(self._audio_handle_tcp_data(data), self._voice_loop)
                    except socket.timeout:
                        if time.time() - self._last_recv2_ts > ONLINE_STALE_TIMEOUT:
                            self._ka_online_stop = True
                            self._online_drop = True
                            try:
                                self.CliEnts2.close()
                            except:
                                pass
                            break
                        continue
                    except Exception as e:
                        self._ka_online_stop = True
                        self._online_drop = True
                        break

                retry_count += 1
                if retry_count < max_retries:
                    time.sleep(10)
            except Exception as e:
                retry_count += 1
                if retry_count < max_retries:
                    time.sleep(10)
                else:
                    return

    def _announce_ready(self):
        try:
            if self.writer and not self.writer.transport.is_closing():
                self.writer.write(AlliFFgenerate_packet(build_member_ready_payload().hex(), "0f15", self.key, self.iv))
                AlliFFlog("INVITE", f"{self.uid} ready, waiting for an invite")
        except Exception as exc:
            AlliFFlog("INVITE", f"{self.uid} ready packet failed: {exc}")

    def invite_expired(self):
        return bool(self._invite_deadline) and not self._join_success and time.time() > self._invite_deadline

    def _invite_abort(self):
        self.session_active = False
        self.session_id += 1
        self._joining = False
        self._join_success = False
        self._invite_session = False
        self._invite_deadline = 0.0
        self._processed_invite_code = None
        self.pool.release(self)

    async def _invite_handle(self, ftype, payload):
        if ftype == 3 or self.retired or self.session_active or self._joining or self.voice_region_id or self._busy_op:
            return False
        try:
            own_id = int(self.AccounT_Uid or self.uid)
        except Exception:
            own_id = None
        group, inviter = parse_invite_frame(payload, own_id)
        if not group:
            return False
        now = time.time()
        last = self._invite_handled.get(group)
        if last and now - last < INVITE_REPEAT_WINDOW:
            return False
        if not inviter:
            AlliFFlog("INVITE", f"{self.uid} invite for group {group} but the inviter uid was not found")
            return False
        if not self.pool.claim(self, group):
            return False
        self._invite_handled[group] = now
        self.session_id += 1
        self.session_active = True
        self.session_started = now
        self.session_team = group
        self._invite_session = True
        self._invite_deadline = now + INVITE_JOIN_WAIT
        self._joining = True
        self._joining_ts = now
        self._join_success = False
        self._processed_invite_code = group
        try:
            await asyncio.sleep(3.0)
            if not self.session_active or self.retired:
                return True
            self.writer.write(AlliFFgenerate_packet(build_accept_invite_payload(inviter, group).hex(), "0515", self.key, self.iv))
            await self.writer.drain()
        except Exception as exc:
            AlliFFlog("INVITE", f"{self.uid} accept failed: {exc}")
            self._invite_abort()
            return True
        AlliFFlog("INVITE", f"{self.uid} accepted invite from {inviter} | group {group}")
        return True

    async def _send_chat_message(self, message):
        if not self._chat_writer or self._chat_writer.transport.is_closing():
            return
        try:
            owner = self.team_owner_uid if self.team_owner_uid else int(self.uid)
            packet = await AlliFFbuild_chat_message(int(self.uid), owner, message, int(time.time()), self.key, self.iv)
            self._chat_writer.write(packet)
            await self._chat_writer.drain()
            AlliFFlog("CHAT", f"Sent (owner={owner} region={self.chat_region_id}): {message[:60]}")
        except Exception as exc:
            AlliFFlog("CHAT", f"Audio message failed: {exc}")

    async def _audio_handle_tcp_data(self, data):
        self._audio_online_buffer.extend(data)
        while len(self._audio_online_buffer) >= 5:
            length = struct.unpack(">I", self._audio_online_buffer[1:5])[0]
            if length <= 0 or length > 200000:
                del self._audio_online_buffer[0]
                continue
            if len(self._audio_online_buffer) < 5 + length:
                break
            ftype = self._audio_online_buffer[0]
            payload = bytes(self._audio_online_buffer[5:5 + length])
            del self._audio_online_buffer[:5 + length]
            try:
                if await self._invite_handle(ftype, payload):
                    continue
                proto_data = AlliFFdecode_proto(payload)
                field5 = proto_data.get("5")
                if isinstance(field5, dict):
                    invite_code = field5.get("8")
                    owner_uid = field5.get("1", self.uid)
                    if isinstance(invite_code, dict):
                        invite_code = invite_code.get("data")
                    if isinstance(owner_uid, dict):
                        owner_uid = owner_uid.get("data", self.uid)
                    if isinstance(invite_code, str) and "_" in invite_code and invite_code != self._processed_invite_code and self._joining:
                        self._processed_invite_code = invite_code
                        self._joining = True; self._joining_ts = time.time()
                        if self.writer and not self.writer.transport.is_closing():
                            self.writer.write(AlliFFbuild_accept_invite(owner_uid, invite_code, self.key, self.iv))
                            await self.writer.drain()
                    if not self.voice_region_id and self._joining:
                        inner = field5.get("data", field5)
                        if not isinstance(inner, dict):
                            inner = field5
                        region_id = inner.get("17", field5.get("17"))
                        squad_key = inner.get("31", field5.get("31"))
                        owner = inner.get("1", field5.get("1", self.uid))
                        for name, value in (("region", region_id), ("squad", squad_key), ("owner", owner)):
                            if isinstance(value, dict):
                                if name == "squad":
                                    value = value.get("data", value)
                                else:
                                    value = value.get("data", value)
                            if name == "region":
                                region_id = value
                            elif name == "squad":
                                squad_key = value
                            else:
                                owner = value
                        if region_id:
                            self.voice_region_id = int(region_id)
                            self.chat_region_id = int(self.voice_region_id / 256 + 0.5) * 256
                            try:
                                self.team_owner_uid = int(owner)
                            except Exception:
                                self.team_owner_uid = int(self.uid)
                            self.voice_chat_key = str(squad_key) if squad_key else None
                            self._join_success = True
                            self._joining = False
                            self._invite_deadline = 0.0
                            AlliFFlog("TEAM", f"Joined team: region={self.voice_region_id} owner={self.team_owner_uid}")
                            asyncio.create_task(self._equip_random_skin())
                            await self._connect_chat()
                            if not self._voice_connect_task or self._voice_connect_task.done():
                                self._voice_connect_task = asyncio.create_task(self._voice_connect())
                            await self._send_chat_message(self._welcome_text())
            except Exception as exc:
                AlliFFlog("TEAM", f"Online voice parser error: {exc}")

    async def _equip_random_skin(self):
        try:
            skin_id = get_random_skin_id()
            await asyncio.sleep(1.0)
            if not self.session_active or not self.voice_region_id:
                return
            await self._game_send(AlliFFbuild_skin_step1(skin_id, self.key, self.iv))
            await asyncio.sleep(4.0)
            if not self.session_active or not self.voice_region_id:
                return
            await self._game_send(AlliFFbuild_skin_step2(skin_id, self.key, self.iv))
            AlliFFlog("SKIN", f"{self.uid} equipped random skin: {skin_id}")
        except Exception as exc:
            AlliFFlog("SKIN", f"{self.uid} equip random skin error: {exc}")

    async def _voice_connect(self):
            if not self.voice_region_id:
                if self.chat_region_id:
                    self.voice_region_id = self.chat_region_id
                    AlliFFlog("VOICE", f"Using chat_region_id as voice_region_id: {self.voice_region_id}")
                else:
                    AlliFFlog("VOICE", "ERROR: No region_id — join may have failed or server did not reply")
                    return
            self._voice_f5 = 0
            self._voice_f3 = 0x13e6
            import re as _re
            import aiohttp as _aiohttp
            import struct as _st2

            async def _read_voice_frame(reader, timeout):
                header = await asyncio.wait_for(reader.readexactly(4), timeout)
                frame_length = _st2.unpack('>I', header)[0]
                if frame_length <= 0 or frame_length > 65536:
                    raise ValueError(f"invalid voice frame length: {frame_length}")
                return await asyncio.wait_for(reader.readexactly(frame_length), timeout)

            sdk_token = None
            redirect_ip, redirect_port = None, None
            SDK_VERIFY_URL = f"https://{self._sdk_verify_domain}/sdk/sdk_verify"
            _SDK_VERIFY_PAYLOAD = bytes.fromhex(
                '0a8e010800100b180122074f6e65506c75732a013930cc80868c023a0961726d3634'
                '2d76386142004a2439313864346563382d383733332d343930622d626334362d643132'
                '666139396337383238522a464644353846423446373646363438433241354532314542'
                '4346413341414538314234433942374439375a05766f69636562064e45323231316802'
                '720471636f6d12800160ad4251d2f821e2701e5e1d8b607d2b34dcb0c512300ac3e5839'
                '6155780dc64686b20d05581c038ae28539fc3bc21ced330e31721e18e6c626972829f'
                '6878cb8ec7d95f2f7391bd25f9d7296f09f56f9bc5bccabaf10f09b58c39dc02c08995'
                'd6abe727d93bcea4123da86ad42f6500fa68e74ddc2ed2cb7af0aadd22d2ec93180120'
                '063800'
            )

            def _parse_sdk_response(data):
                nonlocal sdk_token, redirect_ip, redirect_port
                if len(data) < 4:
                    return
                _vproto = AlliFFdecode_proto(data)
                _f5 = _vproto.get('5')
                _candidates = _f5 if isinstance(_f5, list) else ([_f5] if _f5 else [])
                for _r in _candidates:
                    if isinstance(_r, bytes):
                        _r = AlliFFdecode_proto(_r)
                    if isinstance(_r, dict):
                        _rip = _r.get('1')
                        _rport = _r.get('2')
                        if isinstance(_rip, dict):
                            _rip = _rip.get('data')
                        if isinstance(_rport, dict):
                            _rport = _rport.get('data')
                        if isinstance(_rip, str) and '.' in _rip and _rport:
                            redirect_ip = _rip
                            redirect_port = int(_rport)
                            AlliFFlog("VOICE", f"SDK verify redirect: {redirect_ip}:{redirect_port}")
                            break
                import re as _re2
                if not redirect_ip:
                    m_ip = _re2.search(rb'([\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3})', data)
                    m_port = _re2.search(rb'\x10([\x80-\xff]?.)', data[data.find(b'\x0a\x0d') + 15:] if b'\x0a\x0d' in data else b'')
                    if m_ip:
                        redirect_ip = m_ip.group(1).decode()
                        AlliFFlog("VOICE", f"SDK verify redirect (regex): {redirect_ip}")
                    if not redirect_port and m_port:
                        _pb = m_port.group(1)
                        if len(_pb) == 1:
                            redirect_port = _pb[0]
                        elif len(_pb) == 2 and _pb[0] & 0x80:
                            redirect_port = (_pb[0] & 0x7f) | (_pb[1] << 7)
                m_opus = _re2.search(rb'OPUS_BITRATE[\x00-\x20]{0,8}(\d{4,6})', data)
                if m_opus:
                    _brate = int(m_opus.group(1).decode())
                    if 8000 <= _brate <= 64000:
                        self.opus_bitrate = _brate
                        AlliFFlog("VOICE", f"OPUS_BITRATE from server: {_brate}")
                _pos = 0
                while _pos < len(data) - 2:
                    if data[_pos] == 0x12:
                        _p2 = _pos + 1; _vlen = 0; _shift = 0
                        while _p2 < len(data):
                            _b = data[_p2]; _vlen |= (_b & 0x7F) << _shift; _p2 += 1; _shift += 7
                            if not (_b & 0x80):
                                break
                        if _vlen == 128 and _p2 + 128 <= len(data):
                            sdk_token = data[_p2:_p2 + 128]
                            break
                    _pos += 1
                AlliFFlog("VOICE", f"SDK token: {sdk_token.hex()[:32] if sdk_token else 'None'}")

            try:
                _ssl_ctx = __import__('ssl').create_default_context()
                _ssl_ctx.check_hostname = False
                _ssl_ctx.verify_mode = __import__('ssl').CERT_NONE
                async with _aiohttp.ClientSession() as _sess:
                    async with _sess.post(
                        SDK_VERIFY_URL,
                        data=_SDK_VERIFY_PAYLOAD,
                        headers={
                            "Host": self._sdk_verify_domain,
                            "Accept": "*/*",
                            "Accept-Encoding": "identity",
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Content-Length": str(len(_SDK_VERIFY_PAYLOAD)),
                        },
                        ssl=_ssl_ctx,
                        timeout=_aiohttp.ClientTimeout(total=8)
                    ) as _resp:
                        _rbody = await _resp.read()
                        AlliFFlog("VOICE", f"SDK verify HTTPS: status={_resp.status} len={len(_rbody)}")
                        if _resp.status == 200 and len(_rbody) > 4:
                            _parse_sdk_response(_rbody)
            except Exception as e:
                AlliFFlog("VOICE", f"SDK verify HTTPS failed: {e}, trying TCP fallback...")

            if not redirect_ip:
                try:
                    import socket as _sock
                    import struct as _st3
                    _infos = await asyncio.get_event_loop().run_in_executor(
                        None, lambda: _sock.getaddrinfo(self._sdk_verify_domain, 8012, _sock.AF_INET)
                    )
                    _tcp_ips = list(dict.fromkeys(info[4][0] for info in _infos))
                    AlliFFlog("VOICE", f"SDK verify TCP fallback: DNS={_tcp_ips}")
                    _tcp_pkt = _st3.pack('>I', len(_SDK_VERIFY_PAYLOAD)) + _SDK_VERIFY_PAYLOAD
                    for _tip in _tcp_ips:
                        try:
                            _tr, _tw = await asyncio.wait_for(
                                asyncio.open_connection(_tip, 8012), timeout=5.0)
                            _tw.write(_tcp_pkt)
                            await _tw.drain()
                            _tbody = b""
                            try:
                                _chunk = await asyncio.wait_for(_tr.read(65536), timeout=8.0)
                                if _chunk:
                                    _tbody = _chunk
                                    while True:
                                        try:
                                            _more = await asyncio.wait_for(_tr.read(65536), timeout=2.0)
                                            if not _more:
                                                break
                                            _tbody += _more
                                        except asyncio.TimeoutError:
                                            break
                            except asyncio.TimeoutError:
                                pass
                            try:
                                _tw.close()
                            except Exception:
                                pass
                            if _tbody:
                                AlliFFlog("VOICE", f"SDK verify TCP: {_tip}:8012 RX {len(_tbody)}B")
                                _parse_sdk_response(_tbody[4:] if len(_tbody) > 4 else _tbody)
                                if redirect_ip:
                                    break
                        except Exception as _te:
                            AlliFFlog("VOICE", f"SDK verify TCP {_tip} failed: {_te}")
                except Exception as e:
                    AlliFFlog("VOICE", f"SDK verify TCP fallback failed: {e}")

            if not redirect_ip or not redirect_port:
                AlliFFlog("VOICE", "ERROR: No redirect from SDK verify")
                return
            AlliFFlog("VOICE", f"Step2: {redirect_ip}:{redirect_port}")
            try:
                r2, w2 = await asyncio.wait_for(
                    asyncio.open_connection(redirect_ip, redirect_port), timeout=5.0)
            except Exception as e:
                AlliFFlog("VOICE", f"Step2 failed: {e}")
                return
            redir_pkt = AlliFFbuild_voice_redirect(self.uid, self.voice_region_id, self.region_prefix, self.ext_region)
            AlliFFlog("VOICE", f"Step2 TCP CONNECT: {redirect_ip}:{redirect_port}")
            AlliFFlog("VOICE", f"Step2 REQUEST ({len(redir_pkt)}B): {redir_pkt.hex()}")
            w2.write(redir_pkt)
            await w2.drain()
            AlliFFlog("VOICE", "Step2: TX sent")
            voice_ip, voice_port = None, None
            try:
                header2 = await asyncio.wait_for(r2.readexactly(4), timeout=5.0)
                response_length = struct.unpack('>I', header2)[0]
                if response_length <= 0 or response_length > 65536:
                    raise ValueError(f"invalid Step2 response length: {response_length}")
                resp2 = header2 + await asyncio.wait_for(
                    r2.readexactly(response_length), timeout=5.0
                )
                if resp2:
                    AlliFFlog("VOICE", f"Step2 RESPONSE ({len(resp2)}B): {resp2.hex()}")
                    data = resp2[4:]
                    proto = AlliFFdecode_proto(data)
                    ip_val = proto.get('1')
                    port_val = proto.get('2')
                    if isinstance(ip_val, dict):
                        ip_val = ip_val.get('data')
                    if isinstance(port_val, dict):
                        port_val = port_val.get('data')
                    if isinstance(ip_val, str) and '.' in ip_val:
                        voice_ip = ip_val
                    if isinstance(port_val, int):
                        voice_port = port_val
                    AlliFFlog("VOICE", f"UDP VOICE TARGET: {voice_ip}:{voice_port} (audio UDP port={voice_port + 2 if voice_port else None})")
            except asyncio.TimeoutError:
                AlliFFlog("VOICE", "Step2: timeout")
            w2.close()
            if not voice_ip or not voice_port:
                AlliFFlog("VOICE", "ERROR: No voice IP from redirect")
                return
            AlliFFlog("VOICE", f"Step3: {voice_ip}:{voice_port}")
            try:
                r3, w3 = await asyncio.wait_for(
                    asyncio.open_connection(voice_ip, voice_port), timeout=5.0)
            except Exception as e:
                AlliFFlog("VOICE", f"Step3 failed: {e}")
                return
            self._voice_writer = w3
            self._voice_reader = r3
            auth3 = AlliFFbuild_voice_auth(self.uid, self.voice_region_id, voice_port, self.region_prefix)
            w3.write(auth3[:4])
            await w3.drain()
            w3.write(auth3[4:])
            await w3.drain()
            AlliFFlog("VOICE", "Step3: TX auth type=7")
            try:
                resp3 = await _read_voice_frame(r3, 3.0)
                if resp3:
                    _p = AlliFFdecode_proto(resp3)
                    AlliFFlog("VOICE", f"Step3 resp: {_p}")
                    v3 = _p.get('3', 0x13e6)
                    if isinstance(v3, dict):
                        v3 = v3.get('data', 0x13e6)
                    self._voice_f3 = int(v3)
                    f5_value = _p.get('5', _p.get('13', 0))
                    if isinstance(f5_value, dict):
                        f5_value = f5_value.get('1', f5_value.get('data', 0))
                    if isinstance(f5_value, list):
                        f5_value = f5_value[0] if f5_value else 0
                    self._voice_f5 = int(f5_value) & 0xFFFFFFFF
                    AlliFFlog("VOICE", f"f5=0x{self._voice_f5:08x} f3=0x{self._voice_f3:04x}")
            except (asyncio.TimeoutError, TypeError, ValueError):
                pass
            if self._voice_f5 == 0:
                AlliFFlog("VOICE", "f5=0 detected, wrong MCU session. Sending warning to chat...")
                asyncio.create_task(self._send_chat_message(
                    "[F52727]Wrong IPs detected, please wait, i will handle!\n"
                    "[A627F5]If voice still not coming, please contact:\n"
                    "[27EBF5]Make bot leave and create a new team -> invite it.\n"
                    "[F227F5]Leave command => @solo"
                ))
                try:
                    w3.close()
                    await w3.wait_closed()
                except Exception:
                    pass
                self._voice_writer = None
                self._voice_reader = None
                await asyncio.sleep(3)
                self._voice_connect_task = asyncio.create_task(self._voice_connect())
                return
            custom = AlliFFbuild_voice_custom(self.uid, self.voice_region_id, mcu_ip=voice_ip, region_prefix=self.region_prefix)
            w3.write(custom[:4])
            await w3.drain()
            w3.write(custom[4:])
            await w3.drain()
            AlliFFlog("VOICE", "Step3: TX custom binary")
            try:
                resp4 = await _read_voice_frame(r3, 3.0)
                if resp4:
                    AlliFFlog("VOICE", f"Custom resp: {resp4.hex()[:80]}")
                    raw = resp4[4:] if resp4[:4] != b'\xfe\xff\xff\x7f' else resp4
                    idx = raw.find(b'\xfe\xff\xff\x7f')
                    if idx != -1:
                        ts_idx = raw.find(b'\x17\x76', idx)
                        if ts_idx != -1 and ts_idx + 6 <= len(raw):
                            self.voice_session_ts = raw[ts_idx+2:ts_idx+6]
                            AlliFFlog("VOICE", f"session_ts: {self.voice_session_ts.hex()}")
            except asyncio.TimeoutError:
                pass
            if self._voice_ping_task:
                self._voice_ping_task.cancel()
            self._voice_ping_task = asyncio.create_task(
                self._voice_ping_loop(w3, r3)
            )
            self._voice_ip = voice_ip
            self._voice_port = voice_port

            async def _voice_tcp_reader():
                try:
                    while True:
                        try:
                            data = await _read_voice_frame(r3, 30.0)
                        except asyncio.TimeoutError:
                            continue
                        except (asyncio.IncompleteReadError, ConnectionError):
                            AlliFFlog("VOICE", "TCP: Server closed connection!")
                            if self._udp_task and not self._udp_task.done():
                                self._udp_task.cancel()
                            asyncio.ensure_future(self._end_session("voice server closed"))
                            break
                        AlliFFlog("VOICE", f"TCP RX: {len(data)}B hex={data.hex()}")
                        try:
                            p = AlliFFdecode_proto(data)
                            inner = p.get('1', {})
                            pkt_type = 0
                            if isinstance(inner, dict):
                                iv = inner.get('1', 0)
                                pkt_type = iv.get('data', 0) if isinstance(iv, dict) else iv
                            field2 = p.get('2', 0)
                            if isinstance(field2, dict):
                                field2 = field2.get('data', 0)
                            if pkt_type == 7 and self._voice_ssrc_refresh:
                                try:
                                    _n3 = p.get('3'); _n5 = p.get('5')
                                    if isinstance(_n3, dict): _n3 = _n3.get('data')
                                    if isinstance(_n5, dict): _n5 = _n5.get('1', _n5.get('data'))
                                    if _n3: self._voice_f3 = int(_n3)
                                    if _n5: self._voice_f5 = int(_n5) & 0xFFFFFFFF
                                    AlliFFlog("VOICE", f"Session refreshed: f5=0x{self._voice_f5:08x} f3=0x{self._voice_f3:04x}")
                                except (TypeError, ValueError):
                                    pass
                                self._voice_ssrc_refresh = False
                            if pkt_type == 0x0b and field2:
                                AlliFFlog("VOICE", "TCP: 0x0b received, re-sending auth type=7")
                                self._voice_ssrc_refresh = True
                                async def _do_reauth():
                                    auth3 = AlliFFbuild_voice_auth(self.uid, self.voice_region_id, voice_port, self.region_prefix)
                                    w3.write(auth3[:4]); await w3.drain()
                                    w3.write(auth3[4:]); await w3.drain()
                                    custom = AlliFFbuild_voice_custom(self.uid, self.voice_region_id, mcu_ip=voice_ip, region_prefix=self.region_prefix)
                                    w3.write(custom[:4]); await w3.drain()
                                    w3.write(custom[4:]); await w3.drain()
                                    AlliFFlog("VOICE", "TCP: Re-auth sent")
                                asyncio.create_task(_do_reauth())
                        except Exception:
                            pass
                except Exception as e:
                    AlliFFlog("VOICE", f"TCP reader error: {type(e).__name__}: {e}")

            asyncio.create_task(_voice_tcp_reader())
            AlliFFlog("VOICE", f"Step3: Done. Streaming to {voice_ip}:{voice_port+2}")

    async def _leave_team(self):
            AlliFFlog("TEAM", "Leaving team...")
            try:
                if self.writer:
                    try:
                        leave_pkt = AlliFFbuild_leave_team(int(self.uid), self.key, self.iv)
                        self.writer.write(leave_pkt)
                        await self.writer.drain()
                    except Exception as exc:
                        AlliFFlog("TEAM", f"Leave packet failed: {exc}")
                if self._chat_writer:
                    try:
                        close_pkt = AlliFFbuild_chat_close(int(self.uid), self.key, self.iv)
                        self._chat_writer.write(close_pkt)
                        await self._chat_writer.drain()
                    except Exception:
                        pass
                if self._udp_task and not self._udp_task.done():
                    self._udp_task.cancel()
                if self._voice_ping_task and not self._voice_ping_task.done():
                    self._voice_ping_task.cancel()
                if self._voice_connect_task and not self._voice_connect_task.done():
                    self._voice_connect_task.cancel()
                if self._voice_writer:
                    try:
                        self._voice_writer.close()
                        await self._voice_writer.wait_closed()
                    except Exception:
                        pass
            finally:
                self.voice_region_id = None
                self.chat_region_id = None
                self.team_owner_uid = None
                self.voice_chat_key = None
                self._processed_invite_code = None
                self._invite_session = False
                self._invite_deadline = 0.0
                self._joining = False
                self._join_success = False
                self._voice_ip = None
                self._voice_port = None
                self._voice_writer = None
                self._voice_reader = None
                self._current_ogg = None
                self._current_url = None
                self._track_title = ""
                self._track_channel = ""
                self._track_total_frames = 0
                self._track_current_frame = 0
                self._stopped_frame = 0
                self._udp_task = None
                AlliFFlog("TEAM", "Left team. Waiting for new invite...")

    async def _connect_chat(self):
            if not self._chat_writer or self._chat_writer.transport.is_closing():
                AlliFFlog("CHAT", "No chat connection!")
                return
            if not self.voice_region_id:
                return
            try:
                w = self._chat_writer
                owner = self.team_owner_uid if self.team_owner_uid else int(self.uid)
                auth_pkt = AlliFFbuild_chat_auth(owner, str(self.chat_region_id), self.key, self.iv)
                w.write(auth_pkt)
                await w.drain()
                AlliFFlog("CHAT", f"Auth sent (owner={owner} region={self.chat_region_id})")
            except Exception as e:
                AlliFFlog("CHAT", f"Chat auth failed: {e}")

    async def _play_yt(self, url: str):
        import tempfile as _tmp
        import glob as _glob
        sid = self.session_id
        self._play_token += 1
        token = self._play_token
        self._current_url = url
        if self._udp_task and not self._udp_task.done():
            self._udp_task.cancel()
            await asyncio.sleep(0.5)
        if not self._voice_ip or not self._voice_port:
            await self._send_chat_message("[27EBF5]Voice connection is still starting, please wait...")
            deadline = asyncio.get_running_loop().time() + 20.0
            while (not self._voice_ip or not self._voice_port) and asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.25)
            if not self._voice_ip or not self._voice_port:
                await self._send_chat_message("[F52727]Voice connection failed or timed out.")
                await self._end_session("voice failed")
                return
        ogg_path = _tmp.mktemp(suffix=".opus")
        volume_val = self._volume / 100.0

        def _encode():
            raw_path = _tmp.mktemp()
            wav_path = _tmp.mktemp(suffix=".wav")
            try:
                ffmpeg_path = _ffmpeg_executable()
                opusenc_path = shutil.which("opusenc") or "opusenc"
                runtime_args = _yt_dlp_runtime_args()
                provider_error = _ensure_yt_dlp_support()
                if provider_error:
                    AlliFFlog("VOICE", f"PO Token provider setup warning: {provider_error}")
                base_cmd = [
                    *_yt_dlp_command(), *runtime_args, "-x",
                    "--audio-format", "wav",
                    "--audio-quality", "0",
                    "--ffmpeg-location", ffmpeg_path,
                    "-o", raw_path + ".%(ext)s",
                    "--no-playlist",
                    "--no-warnings",
                    "-4",
                    url
                ]
                cookie_file = (os.environ.get("YT_COOKIES_FILE", "").strip()
                               or os.environ.get("YT_DLP_COOKIES_FILE", "").strip())
                if cookie_file and os.path.isfile(cookie_file):
                    base_cmd[:-1] = base_cmd[:-1] + ["--cookies", cookie_file]
                yt_proxy = os.environ.get("YT_PROXY", "").strip()
                if yt_proxy:
                    base_cmd[:-1] = base_cmd[:-1] + ["--proxy", yt_proxy]
                if url.startswith("scsearch") or "soundcloud.com" in url:
                    attempts = [base_cmd]
                else:
                    attempts = [
                        base_cmd[:-1] + ["--extractor-args", "youtube:player_client=ios", url],
                        base_cmd[:-1] + ["--extractor-args", "youtube:player_client=android_vr", url],
                        base_cmd[:-1] + ["--extractor-args", "youtube:player_client=tv", url],
                        base_cmd[:-1] + ["--extractor-args", "youtube:player_client=mweb", url],
                        base_cmd[:-1] + ["--extractor-args", "youtube:player_client=web_safari", url],
                        base_cmd
                    ]
                res = None
                for attempt_no, ydl_cmd in enumerate(attempts, 1):
                    if attempt_no > 1 and not (url.startswith("scsearch") or "soundcloud.com" in url):
                        late_error = _ensure_bgutil_provider()
                        if late_error:
                            provider_error = late_error
                    AlliFFlog("VOICE", f"yt-dlp attempt {attempt_no}: {' '.join(ydl_cmd)}")
                    res = subprocess.run(ydl_cmd, capture_output=True, text=True, timeout=180)
                    if res.returncode == 0:
                        break
                    AlliFFlog("VOICE", f"yt-dlp attempt {attempt_no} error: {(res.stderr or res.stdout)[-1200:]}")
                if (res is None or res.returncode != 0) and not (url.startswith("scsearch") or "soundcloud.com" in url):
                    sc_title = (self._track_title or "").strip()
                    if sc_title:
                        sc_cmd = base_cmd[:-1] + [f"scsearch1:{sc_title}"]
                        AlliFFlog("VOICE", f"YouTube blocked, falling back to SoundCloud: {' '.join(sc_cmd)}")
                        res = subprocess.run(sc_cmd, capture_output=True, text=True, timeout=180)
                if res is None or res.returncode != 0:
                    output = ((res.stderr or res.stdout) if res else "") or "unknown yt-dlp error"
                    output = output.strip()
                    if "Sign in to confirm" in output or "not a bot" in output:
                        provider_error = _ensure_bgutil_provider()
                        if provider_error:
                            AlliFFlog("VOICE", f"PO Token provider is DOWN: {provider_error}")
                            raise Exception("YouTube bot check failed and the PO Token server is down. Check bgutil-provider.log")
                        raise Exception("YouTube bot check failed even with PO Token. Set YT_COOKIES_FILE or change server IP.")
                    detail = output.splitlines()[-1][:180]
                    if "Python version 3.10" in output:
                        detail += " | Upgrade yt-dlp under Python 3.11+ (python3.11 -m pip install -U yt-dlp)."
                    raise Exception(f"yt-dlp failed: {detail}")
                matches = _glob.glob(raw_path + ".*")
                if not matches:
                    raise Exception("yt-dlp produced no output file")
                raw_file = matches[0]
                AlliFFlog("VOICE", f"Downloaded: {raw_file} ({os.path.getsize(raw_file)} bytes)")
                res2 = subprocess.run([
                    ffmpeg_path, "-loglevel", "quiet", "-y",
                    "-i", raw_file,
                    "-ar", "16000",
                    "-ac", "1",
                    "-af", f"volume={volume_val},loudnorm=I=-16:TP=-1.5:LRA=11",
                    wav_path
                ], capture_output=True, text=True)
                if res2.returncode != 0:
                    AlliFFlog("VOICE", f"ffmpeg resample STDERR: {res2.stderr[-800:]}")
                    raise Exception(f"ffmpeg resample failed (rc={res2.returncode}): {res2.stderr[-160:]}")
                AlliFFlog("VOICE", f"Resampled: {wav_path} ({os.path.getsize(wav_path)} bytes)")
                res3 = subprocess.run([
                    opusenc_path,
                    "--bitrate", str(int(self.opus_bitrate) // 1000), "--hard-cbr",
                    "--framesize", "20", "--quiet", wav_path, ogg_path
                ], capture_output=True, text=True)
                if res3.returncode != 0:
                    AlliFFlog("VOICE", f"opusenc STDERR: {res3.stderr[-800:]}")
                    raise Exception(f"opusenc failed (rc={res3.returncode}): {res3.stderr[-160:]}")
                with open(ogg_path, "rb") as f:
                    data = f.read()
                AlliFFlog("VOICE", f"Encoded: {len(data)} bytes opus (opusenc hard-cbr)")
                return data
            finally:
                for leftover in [wav_path, ogg_path] + _glob.glob(raw_path + ".*"):
                    try:
                        os.unlink(leftover)
                    except Exception:
                        pass

        loop = asyncio.get_event_loop()
        try:
            ogg_data = await loop.run_in_executor(None, _encode)
        except Exception as e:
            AlliFFlog("VOICE", f"Download failed: {type(e).__name__}: {e}")
            if sid == self.session_id and token == self._play_token:
                await self._send_chat_message(f"[F52727]Download failed: {str(e)[:230]}")
            return
        if sid != self.session_id or not self.session_active or token != self._play_token:
            return
        if self._udp_task and not self._udp_task.done():
            self._udp_task.cancel()
            await asyncio.sleep(0.2)
            if sid != self.session_id or token != self._play_token:
                return
        await self._send_chat_message(f"[27EBF5]StArT ¦ {self._track_title}")
        self._current_ogg = ogg_data
        frames_preview = list(_ogg_opus_frames_bytes(ogg_data))
        self._track_total_frames = len(frames_preview)
        self._track_current_frame = 0
        self._stopped_frame = 0
        self._udp_task = asyncio.create_task(
            self._voice_udp_loop(self._voice_ip, self._voice_port, ogg_data=ogg_data)
        )

    async def _voice_ping_loop(self, writer, reader):
            try:
                counter = 0
                while writer and not writer.transport.is_closing():
                    await asyncio.sleep(5)
                    try:
                        session_id = getattr(self, '_voice_f3', 0x0b)
                        ping_pkt = AlliFFbuild_voice_ping(self.uid, self.voice_region_id, self.voice_port, session_id)
                        writer.write(ping_pkt)
                        await writer.drain()
                        counter += 1
                    except Exception as e:
                        AlliFFlog("VOICE", f"TCP ping error: {e}")
                        break
            except asyncio.CancelledError:
                pass

    async def _voice_udp_loop(self, ip: str, port: int, encode_task=None, ogg_data: bytes = None, start_frame: int = 0):
            import socket as _sock
            import struct as _st
            import time as _time
            import random as _random

            udp_port = port + 2
            if ogg_data is None and encode_task is not None:
                ogg_data = await encode_task
            if not ogg_data:
                AlliFFlog("VOICE", "UDP: No audio data")
                return

            frames = list(_ogg_opus_frames_bytes(ogg_data))
            if not frames:
                AlliFFlog("VOICE", "UDP: OGG contains no complete Opus packets; refusing to send")
                return

            start_frame = max(0, min(int(start_frame or 0), len(frames)))
            if start_frame >= len(frames):
                AlliFFlog("VOICE", "UDP: Resume position is at/after end of track")
                return

            AlliFFlog(
                "VOICE",
                f"UDP: Prepared {len(frames)} Opus packets; starting at {start_frame}; target={ip}:{udp_port}; "
                f"first_sizes={[len(x) for x in frames[:5]]}"
            )

            udp = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM)
            udp.setblocking(False)
            loop = asyncio.get_running_loop()
            magic = b'\x41\x6f'
            seq = _random.randint(0, 0xFFFF)
            ts = _random.randint(0, 0xFFFFFFFF)
            frame_samples = VOICE_TS_STEP
            frame_duration = 0.020
            f3_val = int(getattr(self, '_voice_f3', 0x13e6)) & 0xFFFF
            f5_val = int(getattr(self, '_voice_f5', 0)) & 0xFFFFFFFF
            udp_rx_count = 0
            sent_count = 0
            sent_bytes = 0

            mic_open = (
                b'\x71\x5c\x35\x07\x00\x00\x00\x00\x80\x02\x00\x00\x00\x00'
                + f3_val.to_bytes(2, 'big')
            )

            async def _recv_udp_packet():
                while True:
                    try:
                        return udp.recvfrom(4096)
                    except BlockingIOError:
                        waiter = loop.create_future()
                        fd = udp.fileno()
                        def _readable():
                            if not waiter.done():
                                waiter.set_result(None)
                        loop.add_reader(fd, _readable)
                        try:
                            await waiter
                        finally:
                            loop.remove_reader(fd)

            async def _udp_receiver():
                nonlocal udp_rx_count
                try:
                    while True:
                        packet, address = await _recv_udp_packet()
                        udp_rx_count += 1
                        if udp_rx_count <= 5 or udp_rx_count % 100 == 0:
                            AlliFFlog(
                                "VOICE",
                                f"UDP RX: n={udp_rx_count} {len(packet)}B from {address} hex={packet[:32].hex()}"
                            )
                except asyncio.CancelledError:
                    pass
                except (ConnectionError, OSError) as e:
                    AlliFFlog("VOICE", f"UDP receiver stopped: {type(e).__name__}: {e}")

            async def _send_udp_packet(data: bytes, address):
                while True:
                    try:
                        return udp.sendto(data, address)
                    except BlockingIOError:
                        waiter = loop.create_future()
                        fd = udp.fileno()
                        def _writable():
                            if not waiter.done():
                                waiter.set_result(None)
                        loop.add_writer(fd, _writable)
                        try:
                            await waiter
                        finally:
                            loop.remove_writer(fd)

            udp_rx_task = asyncio.create_task(_udp_receiver())
            try:
                try:
                    await _send_udp_packet(mic_open, (ip, udp_port))
                    AlliFFlog("VOICE", f"UDP: Stream-open packet sent ({len(mic_open)}B) to {ip}:{udp_port}")
                except OSError as e:
                    AlliFFlog("VOICE", f"UDP: Stream-open send failed: {type(e).__name__}: {e}")
                    raise

                while True:
                    seq_loop = seq
                    ts_loop = ts
                    loop_start = start_frame
                    next_send = _time.monotonic()

                    for i in range(loop_start, len(frames)):
                        opus_frame = frames[i]
                        header = _st.pack(
                            '>2sHI4s4s',
                            magic,
                            seq_loop & 0xFFFF,
                            ts_loop & 0xFFFFFFFF,
                            f5_val.to_bytes(4, 'big'),
                            b'\x00\x00' + f3_val.to_bytes(2, 'big')
                        )
                        packet = header + opus_frame
                        try:
                            sent = await _send_udp_packet(packet, (ip, udp_port))
                        except (OSError, ConnectionError) as e:
                            AlliFFlog(
                                "VOICE",
                                f"UDP: send failed at frame {i}, seq={seq_loop}, ts={ts_loop}: "
                                f"{type(e).__name__}: {e}"
                            )
                            raise

                        sent_count += 1
                        sent_bytes += sent
                        self._track_current_frame = i + 1
                        if sent_count == 1 or sent_count % 500 == 0:
                            AlliFFlog(
                                "VOICE",
                                f"UDP TX: n={sent_count} frame={i}/{len(frames)} bytes={sent} "
                                f"seq={seq_loop} ts={ts_loop} total_bytes={sent_bytes}"
                            )

                        seq_loop = (seq_loop + 1) & 0xFFFF
                        ts_loop = (ts_loop + frame_samples) & 0xFFFFFFFF
                        next_send += frame_duration
                        sleep_time = next_send - _time.monotonic()
                        if sleep_time > 0:
                            try:
                                await asyncio.sleep(sleep_time)
                            except asyncio.CancelledError:
                                self._stopped_frame = i + 1
                                AlliFFlog("VOICE", f"UDP: Stopped after frame {i}; sent={sent_count}")
                                raise

                    seq = seq_loop
                    ts = ts_loop
                    start_frame = 0
                    AlliFFlog(
                        "VOICE",
                        f"UDP: Track finished; sent={sent_count} packets/{sent_bytes} bytes"
                    )
                    break
                await self._send_chat_message(f"[27EBF5]DoNe ¦ {self._track_title}")
            except asyncio.CancelledError:
                AlliFFlog("VOICE", f"UDP: Stopped (cancelled); total_sent={sent_count}")
                raise
            except Exception as e:
                AlliFFlog("VOICE", f"UDP: FATAL ERROR {type(e).__name__}: {e}; total_sent={sent_count}")
            finally:
                udp_rx_task.cancel()
                try:
                    await udp_rx_task
                except asyncio.CancelledError:
                    pass
                udp.close()


def load_bot_accounts():
    accounts = [
        ("8527279984", "Rishu_40E6ECEAE215"), # هاد الحساب لازم يكون صديقك هوي يلي يستحيب بالفريق بس 
        ("8527402137", "Rishu_69EE724A11EB"),
        ("uid", "pass"),
        ("uid", "pass"),
    ]
    return accounts
REFRESH_SECONDS = 5 * 3600
MSG_DEFAULT_COUNT = 5
MSG_MAX_COUNT = 20
EMOTE_MAX_TARGETS = 4
SQUAD_EXIT_DELAY = 7.0
MAX_SESSION_SECONDS = int(os.environ.get("MAX_SESSION_SECONDS", "3600"))


class AccountPool:
    def __init__(self):
        self.lock = threading.RLock()
        self.bots = {}
        self.busy = {}

    def register(self, bot):
        with self.lock:
            self.bots[bot.uid] = bot

    def unregister(self, bot):
        with self.lock:
            if self.bots.get(bot.uid) is bot:
                del self.bots[bot.uid]
            info = self.busy.get(bot.uid)
            if info and info["bot"] is bot:
                del self.busy[bot.uid]

    def claim(self, bot, teamcode):
        with self.lock:
            if bot.retired or self.bots.get(bot.uid) is not bot or bot.uid in self.busy:
                return False
            self.busy[bot.uid] = {"bot": bot, "teamcode": teamcode, "since": time.time()}
            return True

    def release(self, bot):
        with self.lock:
            info = self.busy.get(bot.uid)
            if info and info["bot"] is bot:
                del self.busy[bot.uid]

    def try_retire(self, bot):
        with self.lock:
            info = self.busy.get(bot.uid)
            if info and info["bot"] is bot:
                return False
            bot.retired = True
            return True


POOL = AccountPool()


def account_supervisor(uid, pw, delay=0, is_primary=False):
    if delay:
        time.sleep(delay)
    while True:
        bot = None
        try:
            bot = VoiceBot(uid, pw, POOL, is_primary=is_primary)
            if not bot.connect():
                AlliFFlog("STATUS", f"ErRor ¦ {uid} ¦ {getattr(bot, 'login_error', 'connection failed')}")
                bot.shutdown()
                time.sleep(20)
                continue
            POOL.register(bot)
            AlliFFlog("STATUS", f"OnLaiN ¦ {bot.name}")
            while True:
                time.sleep(10)
                if not bot.is_online():
                    AlliFFlog("POOL", f"{uid} lost online connection")
                    break
                if bot._online_drop:
                    bot._online_drop = False
                    if bot.session_active:
                        bot.stop_session()
                if bot.invite_expired():
                    AlliFFlog("POOL", f"{uid} invite join timed out")
                    bot.stop_session()
                if bot.session_active and time.time() - bot.session_started > MAX_SESSION_SECONDS:
                    AlliFFlog("POOL", f"{uid} session timeout, releasing")
                    bot.stop_session()
                if time.time() - bot.born > REFRESH_SECONDS and POOL.try_retire(bot):
                    AlliFFlog("POOL", f"{uid} refreshing session")
                    break
        except Exception as e:
            AlliFFlog("STATUS", f"ErRor ¦ {uid} ¦ {e}")
        finally:
            if bot:
                POOL.unregister(bot)
                bot.shutdown()
        time.sleep(5)


def main():
    threading.Thread(target=_ensure_yt_dlp_support, daemon=True).start()
    accounts = load_bot_accounts()
    for i, (uid, pw) in enumerate(accounts):
        threading.Thread(target=account_supervisor, args=(uid, pw, i * 2, i == 0), daemon=True).start()
    AlliFFlog("BOT", f"starting {len(accounts)} game accounts, waiting for invites")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
