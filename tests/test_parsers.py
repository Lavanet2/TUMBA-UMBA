"""Unit-тесты парсеров ссылок."""
import base64
import json

import pytest

from src.parsers import parse_link, extract_links
from src.dedupe import _host_ok


# --------------------------------------------------------------------------
# VLESS / Reality
# --------------------------------------------------------------------------
def test_vless_reality():
    url = ("vless://11111111-2222-3333-4444-555555555555@ex.com:443"
           "?security=reality&sni=www.microsoft.com&pbk=KEY&sid=ab&fp=chrome"
           "&type=grpc&serviceName=gsvc&flow=xtls-rprx-vision#VL")
    s = parse_link(url)
    assert s.protocol == "vless"
    assert s.host == "ex.com" and s.port == 443
    assert s.uid == "11111111-2222-3333-4444-555555555555"
    out = s.to_singbox_outbound()
    assert out["flow"] == "xtls-rprx-vision"
    assert out["tls"]["reality"]["public_key"] == "KEY"
    assert out["tls"]["reality"]["short_id"] == "ab"
    assert out["transport"]["type"] == "grpc"
    assert out["transport"]["service_name"] == "gsvc"


def test_vless_roundtrip_keeps_host_port():
    url = "vless://uid-1@h.example:8443?security=tls&sni=a.b#name"
    s = parse_link(url)
    s2 = parse_link(s.to_link())
    assert (s.protocol, s.host, s.port, s.uid) == (s2.protocol, s2.host, s2.port, s2.uid)


# --------------------------------------------------------------------------
# VMess
# --------------------------------------------------------------------------
def test_vmess_roundtrip():
    j = {"v": "2", "ps": "VM", "add": "vm.com", "port": "443", "id": "abc",
         "aid": "0", "scy": "auto", "net": "ws", "host": "vm.host",
         "path": "/p", "tls": "tls", "sni": "vm.sni"}
    url = "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()
    s = parse_link(url)
    assert s.protocol == "vmess" and s.host == "vm.com" and s.port == 443
    out = s.to_singbox_outbound()
    assert out["tls"]["enabled"] is True
    assert out["transport"]["type"] == "ws"
    assert out["transport"]["headers"]["Host"] == "vm.host"
    # round-trip снова парсится
    assert parse_link(s.to_link()).host == "vm.com"


# --------------------------------------------------------------------------
# Trojan
# --------------------------------------------------------------------------
def test_trojan_always_tls():
    s = parse_link("trojan://pw@tj.net:8443#T")
    out = s.to_singbox_outbound()
    assert out["password"] == "pw"
    assert out["tls"]["enabled"] is True


# --------------------------------------------------------------------------
# Shadowsocks: SIP002 и legacy
# --------------------------------------------------------------------------
def test_ss_sip002():
    userinfo = base64.b64encode(b"aes-256-gcm:secret").decode()
    s = parse_link(f"ss://{userinfo}@ss.io:8388#S")
    assert s.protocol == "shadowsocks"
    assert s.host == "ss.io" and s.port == 8388
    assert s.uid == "secret"
    assert s.params["method"] == "aes-256-gcm"


def test_ss_legacy():
    blob = base64.b64encode(b"aes-128-gcm:pw@1.2.3.4:443").decode()
    s = parse_link(f"ss://{blob}#L")
    assert s.host == "1.2.3.4" and s.port == 443
    assert s.uid == "pw" and s.params["method"] == "aes-128-gcm"


# --------------------------------------------------------------------------
# Hysteria2
# --------------------------------------------------------------------------
def test_hysteria2():
    s = parse_link("hysteria2://auth@hy.org:443?sni=h.b&insecure=1"
                   "&obfs=salamander&obfs-password=xyz#H")
    assert s.protocol == "hysteria2" and s.uid == "auth"
    out = s.to_singbox_outbound()
    assert out["tls"]["insecure"] is True
    assert out["obfs"]["type"] == "salamander"
    assert out["obfs"]["password"] == "xyz"


# --------------------------------------------------------------------------
# Дедуп-ключ и фильтр хостов
# --------------------------------------------------------------------------
def test_dedup_key_ignores_name():
    a = parse_link("vless://id@h.com:443#name-one")
    b = parse_link("vless://id@h.com:443#name-two")
    assert a.dedup_key == b.dedup_key


@pytest.mark.parametrize("host,ok", [
    ("8.8.8.8", True),
    ("example.org", True),
    ("127.0.0.1", False),
    ("10.0.0.5", False),
    ("192.168.1.1", False),
    ("localhost", False),
    ("::1", False),
])
def test_host_filter(host, ok):
    assert _host_ok(host) is ok


# --------------------------------------------------------------------------
# Извлечение ссылок из текста
# --------------------------------------------------------------------------
def test_extract_links():
    text = "foo vless://a@h:1#x bar\ntrojan://p@h2:2 baz ss://YWVzOnB3@h3:3 end"
    links = extract_links(text)
    assert len(links) == 3


def test_unknown_scheme_raises():
    with pytest.raises(ValueError):
        parse_link("http://not-a-proxy.com")
