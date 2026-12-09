"""netwatch_vpn: config checks, parsers, server book, backends, kill switch
rules, leak checks, connect/rotate/failover and proxychains files.
No real network: every system command goes through FakeSystem."""
# pylint: disable=unsubscriptable-object,use-implicit-booleaness-not-comparison
# (status()["current"] starts as None, so pylint cannot see it holds a dict
# after a connect; `== []` is the clearer assertion in a test)
import ipaddress
import json
import os
import stat

import pytest

import netwatch_vpn as nv

WG_CONF = """[Interface]
PrivateKey = aGVsbG8=
Address = 10.64.0.2/32
DNS = 10.64.0.1

[Peer]
PublicKey = d29ybGQ=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.10:51820  # nyc
"""

OVPN_CONF = """client
dev tun
proto udp
remote 203.0.113.5 1194
remote 203.0.113.6 443 tcp
"""


class FakeSystem:
    def __init__(self, tools=("iptables", "ip6tables", "wg-quick", "wg", "ip", "openvpn", "nmcli")):
        self.calls = []
        self.tools = set(tools)
        self.handlers = []          # (predicate(argv), result-or-callable)
        self.files = {"/etc/resolv.conf": ""}     # never read the real one
        self.clock = 1_000_000.0
        self.resolved = {}
        self.cmdlines = {}
        self.killed = []
        self.ipt = None             # a FakeIptables, when a test installs one

    def on(self, prefix, result):
        self.handlers.append((tuple(prefix), result))

    def run(self, argv, timeout=30):
        self.calls.append(list(argv))
        for prefix, result in reversed(self.handlers):
            if tuple(argv[:len(prefix)]) == prefix:
                return result(argv) if callable(result) else result
        return 0, "", ""

    def which(self, name):
        return f"/usr/sbin/{name}" if name in self.tools else None

    def read_text(self, path, limit=nv.MAX_CONFIG_BYTES):
        if path in self.files:
            return self.files[path][:limit]
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read(limit)
        except OSError:
            return ""

    def now(self):
        return self.clock

    def sleep(self, seconds):
        self.clock += seconds

    def geteuid(self):
        return os.geteuid()

    def resolve(self, host):
        return self.resolved.get(host, [])

    def pid_cmdline(self, pid):
        return self.cmdlines.get(int(pid))

    def kill(self, pid, sig):
        self.killed.append((pid, sig))
        self.cmdlines.pop(int(pid), None)

    def cmds(self, tool):
        return [c for c in self.calls if c[0] == tool]


def _conf(tmp_path, name, text, mode=0o600):
    path = tmp_path / name
    path.write_text(text)
    path.chmod(mode)
    return str(path)


@pytest.fixture
def secure_dir(tmp_path):
    tmp_path.chmod(0o700)
    return tmp_path


# ─── config file checks ────────────────────────────────────────────────────

class TestConfigFile:
    def test_good_file(self, secure_dir):
        assert nv.check_config_file(_conf(secure_dir, "wg0.conf", WG_CONF)) == (True, "")

    @pytest.mark.parametrize("path,why", [("", "no path"), ("wg0.conf", "full path"),
                                          ("/nope/wg0.conf", "not found"), ("/etc/x\n.conf", "control")])
    def test_bad_paths(self, path, why):
        ok, reason = nv.check_config_file(path)
        assert not ok and why in reason

    def test_symlink_refused(self, secure_dir):
        real = _conf(secure_dir, "real.conf", WG_CONF)
        link = secure_dir / "wg0.conf"
        link.symlink_to(real)
        assert "symbolic link" in nv.check_config_file(str(link))[1]

    @pytest.mark.parametrize("mode", [0o620, 0o602, 0o666])
    def test_writable_by_others_refused(self, secure_dir, mode):
        assert "chmod 600" in nv.check_config_file(_conf(secure_dir, "wg0.conf", WG_CONF, mode))[1]

    def test_other_owner_refused(self, secure_dir):
        path = _conf(secure_dir, "wg0.conf", WG_CONF)
        if os.geteuid() == 0:
            os.chown(path, 54321, 54321)                 # a stranger's file
            assert "another user" in nv.check_config_file(path, euid=0)[1]
        else:
            assert "another user" in nv.check_config_file(path, euid=os.geteuid() + 1)[1]

    def test_world_writable_folder_refused(self, tmp_path):
        folder = tmp_path / "open"
        folder.mkdir()
        path = _conf(folder, "wg0.conf", WG_CONF)
        folder.chmod(0o777)
        assert "anyone can write the folder" in nv.check_config_file(path)[1]
        folder.chmod(0o1777)                       # sticky, like /tmp: allowed
        assert nv.check_config_file(path)[0]

    def test_too_large_refused(self, secure_dir):
        path = _conf(secure_dir, "wg0.conf", "#" * (nv.MAX_CONFIG_BYTES + 1))
        assert "too large" in nv.check_config_file(path)[1]

    def test_directory_refused(self, secure_dir):
        (secure_dir / "d").mkdir()
        assert "regular file" in nv.check_config_file(str(secure_dir / "d"))[1]


# ─── parsers ───────────────────────────────────────────────────────────────

class TestParsers:
    def test_wireguard_endpoints(self):
        text = WG_CONF + "\n[Peer]\nEndpoint = [2001:db8::7]:51821\n[Peer]\nEndpoint = vpn.example.net:443\n" \
                         "#Endpoint = 192.0.2.9:1\n[Peer]\nEndpoint = no-port-here\n"
        assert nv.parse_wireguard(text) == [("198.51.100.10", 51820, "udp"),
                                            ("2001:db8::7", 51821, "udp"),
                                            ("vpn.example.net", 443, "udp")]

    def test_openvpn_remotes(self):
        assert nv.parse_openvpn(OVPN_CONF) == [("203.0.113.5", 1194, "udp"), ("203.0.113.6", 443, "tcp")]
        assert nv.parse_openvpn("client\nproto tcp-client\nport 8443\nremote vpn.example.net\n") == \
            [("vpn.example.net", 8443, "tcp")]
        assert nv.parse_openvpn("client\n;remote 192.0.2.1 1194\n# remote 192.0.2.2\n") == []
        assert nv.parse_openvpn("--remote 192.0.2.3 53 udp ; dns port\nremote 192.0.2.4 70000\n") == \
            [("192.0.2.3", 53, "udp")]

    @pytest.mark.parametrize("text,want", [("dev tun\n", ("tun", None)), ("dev tun3\n", ("tun", "tun3")),
                                           ("dev tap0\n", ("tap", "tap0")), ("", ("tun", None)),
                                           ("dev tun;rm\n", ("tun", None))])
    def test_openvpn_device(self, text, want):
        assert nv.openvpn_device(text) == want

    def test_hooks_found(self):
        wg = WG_CONF.replace("DNS = 10.64.0.1", "DNS = 10.64.0.1\nPostUp = curl x | sh\n# PreUp = hidden")
        assert nv.hook_lines("wireguard", wg) == ["PostUp = curl x | sh"]
        ovpn = OVPN_CONF + "script-security 2\nup /etc/openvpn/up.sh # x\n;down /x\n--iproute /tmp/ip\n"
        assert nv.hook_lines("openvpn", ovpn) == ["script-security 2", "up /etc/openvpn/up.sh",
                                                 "--iproute /tmp/ip"]
        assert nv.hook_lines("openvpn", OVPN_CONF + "script-security 1\n") == []

    def test_parse_lan(self):
        nets = nv.parse_lan("192.168.1.0/24, 10.0.0.0/8 fd00::/8 100.64.0.0/10 169.254.0.0/16")
        assert [str(n) for n in nets] == ["192.168.1.0/24", "10.0.0.0/8", "fd00::/8",
                                          "100.64.0.0/10", "169.254.0.0/16"]
        for bad in ("8.8.8.0/24", "0.0.0.0/0", "not-a-net", "10.0.0.0/7"):
            with pytest.raises(nv.VpnError):
                nv.parse_lan(bad)
        assert nv.parse_lan("") == []


# ─── server book ───────────────────────────────────────────────────────────

class TestBook:
    def test_add_list_find_remove(self, secure_dir):
        book = nv.ServerBook(str(secure_dir / "vpn.json"))
        wg = _conf(secure_dir, "nyc1.conf", WG_CONF)
        ov = _conf(secure_dir, "ams.ovpn", OVPN_CONF)
        entry, warnings = book.add("nyc", "wireguard", wg)
        assert entry == {"name": "nyc", "type": "wireguard", "config": wg} and warnings == []
        book.add("ams", "OpenVPN", ov)
        book.add("office", "nmcli", "Office VPN")
        assert [s["name"] for s in book.servers()] == ["nyc", "ams", "office"]
        assert stat.S_IMODE(os.stat(book.path).st_mode) == 0o600
        assert book.find("2")["name"] == "ams" and book.find("nyc")["type"] == "wireguard"
        assert book.find("9") is None and book.find("zzz") is None
        assert book.remove("1")["name"] == "nyc"
        assert [s["name"] for s in book.servers()] == ["ams", "office"]
        with pytest.raises(nv.VpnError):
            book.remove("nyc")

    @pytest.mark.parametrize("name,kind,why", [
        ("bad name", "wireguard", "name:"), ("123", "wireguard", "at least one letter"),
        ("-x", "wireguard", "name:"), ("ok", "pptp", "type must be"), ("ok", "nmcli", "connection:")])
    def test_add_rejects(self, secure_dir, name, kind, why):
        book = nv.ServerBook(str(secure_dir / "vpn.json"))
        target = "-o bad" if kind == "nmcli" else _conf(secure_dir, "wg0.conf", WG_CONF)
        with pytest.raises(nv.VpnError, match=why):
            book.add(name, kind, target)

    def test_duplicate_and_bad_configs(self, secure_dir):
        book = nv.ServerBook(str(secure_dir / "vpn.json"))
        book.add("a", "wireguard", _conf(secure_dir, "wga.conf", WG_CONF))
        with pytest.raises(nv.VpnError, match="already exists"):
            book.add("a", "wireguard", _conf(secure_dir, "wgb.conf", WG_CONF))
        with pytest.raises(nv.VpnError, match="not a WireGuard config"):
            book.add("b", "wireguard", _conf(secure_dir, "wgc.conf", OVPN_CONF))
        with pytest.raises(nv.VpnError, match="interface"):
            book.add("c", "wireguard", _conf(secure_dir, "this-name-is-too-long.conf", WG_CONF))
        with pytest.raises(nv.VpnError, match="not an OpenVPN"):
            book.add("d", "openvpn", _conf(secure_dir, "x.ovpn", WG_CONF))
        with pytest.raises(nv.VpnError, match="chmod 600"):
            book.add("e", "wireguard", _conf(secure_dir, "wge.conf", WG_CONF, 0o666))

    def test_warnings(self, secure_dir):
        book = nv.ServerBook(str(secure_dir / "vpn.json"))
        host = WG_CONF.replace("198.51.100.10:51820", "nyc.example.net:51820") + "PostUp = ip rule add x\n"
        _e, warnings = book.add("h", "wireguard", _conf(secure_dir, "wgh.conf", host))
        assert any("host name" in w for w in warnings) and any("runs commands as root" in w for w in warnings)
        _e, warnings = book.add("n", "wireguard", _conf(secure_dir, "wgn.conf", WG_CONF.split("[Peer]", maxsplit=1)[0]))
        assert any("no server address" in w for w in warnings)

    def test_tampered_book_is_ignored(self, secure_dir):
        path = secure_dir / "vpn.json"
        path.write_text(json.dumps({"servers": [{"name": "x", "type": "wireguard", "config": "/etc/x.conf"}]}))
        path.chmod(0o666)
        assert nv.ServerBook(str(path)).servers() == []
        path.chmod(0o600)
        assert len(nv.ServerBook(str(path)).servers()) == 1
        path.write_text(json.dumps({"servers": [{"name": "bad name", "type": "wireguard"},
                                                {"name": "y", "type": "pptp"}, "junk",
                                                {"name": "rel", "type": "wireguard", "config": "wg0.conf"},
                                                {"name": "nl", "type": "openvpn", "config": "/x\n.ovpn"},
                                                {"name": "opt", "type": "nmcli", "connection": "--help"},
                                                {"name": "noconf", "type": "openvpn"}]}))
        assert nv.ServerBook(str(path)).servers() == []


# ─── backends ──────────────────────────────────────────────────────────────

class TestWireGuard:
    def _backend(self, secure_dir, fake):
        entry = {"name": "nyc", "type": "wireguard", "config": _conf(secure_dir, "wgnyc.conf", WG_CONF)}
        return nv.make_backend(entry, fake, str(secure_dir))

    def test_up_down_commands(self, secure_dir):
        fake = FakeSystem()
        fake.on(["ip", "link", "show"], (1, "", "does not exist"))
        b = self._backend(secure_dir, fake)
        b.up(30)
        assert ["wg-quick", "up", b.entry["config"]] in fake.calls
        assert b.iface() == "wgnyc" and b.tunnel_rules() == ["wgnyc"]
        fake.on(["ip", "link", "show"], (0, "5: wgnyc: <POINTOPOINT>", ""))
        b.down()
        assert ["wg-quick", "down", b.entry["config"]] in fake.calls

    def test_up_failure_message(self, secure_dir):
        fake = FakeSystem()
        fake.on(["ip", "link", "show"], (1, "", ""))
        fake.on(["wg-quick", "up"], (1, "", "[#] ip link add wgnyc type wireguard\nRTNETLINK answers: Operation not permitted\n"))
        with pytest.raises(nv.VpnError, match="Operation not permitted"):
            self._backend(secure_dir, fake).up(30)

    def test_config_rechecked_at_connect(self, secure_dir):
        fake = FakeSystem()
        b = self._backend(secure_dir, fake)
        os.chmod(b.entry["config"], 0o666)          # someone loosened it after `vpn add`
        with pytest.raises(nv.VpnError, match="config refused"):
            b.up(30)
        assert not fake.cmds("wg-quick")

    @pytest.mark.parametrize("out,ok,why", [
        ("peerA\t999990\n", True, "handshake 10 s ago"),
        ("peerA\t0\n", False, "no handshake"),
        ("peerA\t999000\n", False, "older than 3 minutes"),
        ("", False, "no handshake")])
    def test_verify(self, secure_dir, out, ok, why):
        fake = FakeSystem()
        fake.on(["wg", "show"], (0, out, ""))
        got_ok, detail = self._backend(secure_dir, fake).verify()
        assert got_ok is ok and why in detail

    def test_verify_interface_missing(self, secure_dir):
        fake = FakeSystem()
        fake.on(["wg", "show"], (1, "", "Unable to access interface: No such device"))
        assert "not up" in self._backend(secure_dir, fake).verify()[1]


class TestOpenVPN:
    def _backend(self, secure_dir, fake, text=OVPN_CONF):
        entry = {"name": "ams", "type": "openvpn", "config": _conf(secure_dir, "ams.ovpn", text)}
        return nv.make_backend(entry, fake, str(secure_dir / "run"))

    def test_up_starts_daemon_with_pidfile_and_waits_for_tunnel(self, secure_dir):
        fake = FakeSystem()
        b = self._backend(secure_dir, fake)
        pidfile = b._pidfile()

        def start(argv):
            fake.files[pidfile] = "4242\n"
            fake.cmdlines[4242] = f"openvpn --config {b.entry['config']} --daemon netwatch-ams"
            return 0, "", ""
        fake.on(["openvpn"], start)
        dev = b.tunnel_rules()[0]
        assert dev.startswith("tunnw") and len(dev) == 11
        fake.on(["ip", "link", "show", "dev", dev], (0, f"7: {dev}: <POINTOPOINT,UP>\n", ""))
        b.up(20)
        argv = fake.cmds("openvpn")[0]
        assert argv[:5] == ["openvpn", "--config", b.entry["config"], "--dev", dev]
        assert "--daemon" in argv and argv[argv.index("--writepid") + 1] == pidfile
        assert b.verify() == (True, f"tunnel {dev} is up") and b.is_up() and b.iface() == dev
        b.down()
        assert fake.killed and fake.killed[0][0] == 4242

    def test_pid_of_another_program_is_never_killed(self, secure_dir):
        fake = FakeSystem()
        b = self._backend(secure_dir, fake)
        fake.files[b._pidfile()] = "1\n"
        fake.cmdlines[1] = "/sbin/init"
        assert not b.is_up()
        b.down()
        assert fake.killed == []

    def test_daemon_dies(self, secure_dir):
        fake = FakeSystem()
        b = self._backend(secure_dir, fake)
        fake.on(["openvpn"], (0, "", ""))            # forks, then exits: no pid file ever
        with pytest.raises(nv.VpnError, match="stopped while connecting"):
            b.up(20)

    def test_no_tunnel_stops_the_daemon(self, secure_dir):
        fake = FakeSystem()
        b = self._backend(secure_dir, fake)

        def start(argv):
            fake.files[b._pidfile()] = "4243\n"
            fake.cmdlines[4243] = f"openvpn --config {b.entry['config']}"
            return 0, "", ""
        fake.on(["openvpn"], start)
        fake.on(["ip", "link", "show", "dev"], (1, "", "does not exist"))   # TLS never finishes
        with pytest.raises(nv.VpnError, match="no tunnel after 20 s"):
            b.up(20)
        assert fake.killed and fake.killed[0][0] == 4243

    def test_inline_blocks_are_not_read_as_directives(self, secure_dir):
        text = OVPN_CONF + "<key>\n-----BEGIN PRIVATE KEY-----\ndown\n-----END PRIVATE KEY-----\n</key>\n" \
                           "<connection>\nremote 192.0.2.50 1195\n</connection>\n"
        assert nv.hook_lines("openvpn", text) == []
        assert ("192.0.2.50", 1195, "udp") in nv.parse_openvpn(text)

    def test_tunnel_rules_and_endpoints(self, secure_dir):
        fake = FakeSystem()
        assert self._backend(secure_dir, fake).tunnel_rules()[0].startswith("tunnw")
        assert self._backend(secure_dir, fake, OVPN_CONF.replace("dev tun", "dev tap7")).tunnel_rules() == ["tap7"]
        assert self._backend(secure_dir, fake, OVPN_CONF.replace("dev tun", "dev tap")).tunnel_rules() == ["tap+"]
        assert self._backend(secure_dir, fake, OVPN_CONF.replace("dev tun", "dev tun5")).tunnel_rules() == ["tun5"]
        assert self._backend(secure_dir, fake).endpoints()[1] == ("203.0.113.6", 443, "tcp")


class TestNmcli:
    def test_commands(self, tmp_path):
        fake = FakeSystem()
        b = nv.make_backend({"name": "o", "type": "nmcli", "connection": "Office VPN"}, fake, str(tmp_path))
        fake.on(["nmcli", "-g", "GENERAL.STATE"], (0, "activated\n", ""))
        fake.on(["nmcli", "-g", "GENERAL.DEVICES"], (0, "tun0\n", ""))
        b.up(30)
        assert ["nmcli", "--wait", "30", "connection", "up", "id", "Office VPN"] in fake.calls
        assert b.verify()[0] and b.iface() == "tun0"
        b.down()
        assert ["nmcli", "connection", "down", "id", "Office VPN"] in fake.calls


# ─── kill switch ───────────────────────────────────────────────────────────

LAN = [ipaddress.ip_network("192.168.1.0/24"), ipaddress.ip_network("fd00::/8")]
ENDS = [("198.51.100.10", 51820, "udp"), ("2001:db8::7", 51821, "udp")]


class FakeIptables:
    """A small iptables: chains, the OUTPUT jumps, and a protection check
    after every command (is the first OUTPUT jump a complete chain?)."""

    def __init__(self, fake, tools=("iptables", "ip6tables")):
        self.t = {tool: {"chains": {}, "output": []} for tool in tools}
        self.fail = None                     # callable(argv) -> error text or None
        self.unprotected_after_on = 0        # commands that left a family open after first ON
        self._on = set()
        for tool in tools:
            fake.on([tool], self)

    def protected(self, tool):
        out, chains = self.t[tool]["output"], self.t[tool]["chains"]
        return bool(out) and out[0] in chains and chains[out[0]][-1:] == [["-j", "REJECT"]]

    def __call__(self, argv):
        tool, op, args = argv[0], argv[3], argv[4:]
        st = self.t[tool]
        chains, out = st["chains"], st["output"]
        err = self.fail(argv) if self.fail else None
        rc, msg = (2, err) if err else self._apply(op, args, chains, out)
        if self.protected(tool):
            self._on.add(tool)
        elif tool in self._on:
            self.unprotected_after_on += 1
        return rc, "", msg

    @staticmethod
    def _apply(op, args, chains, out):
        name = args[0] if args else ""
        if op == "-N":
            if name in chains:
                return 1, "Chain already exists."
            chains[name] = []
        elif op == "-F":
            if name not in chains:
                return 1, "No chain/target/match by that name."
            chains[name] = []
        elif op == "-X":
            if name not in chains or name in out:
                return 1, "Too many links / no such chain"
            del chains[name]
        elif op == "-A":
            if name not in chains:
                return 1, "No chain/target/match by that name."
            chains[name].append(list(args[1:]))
        elif op == "-S":
            return (0, "") if name in chains else (1, "No chain/target/match by that name.")
        elif op == "-C":
            return (0, "") if args[2] in out else (1, "Bad rule")
        elif op == "-I":
            if args[3] not in chains:
                return 1, "Couldn't load target"
            out.insert(0, args[3])
        elif op == "-D":
            if args[2] not in out:
                return 1, "Bad rule"
            out.remove(args[2])
        elif op == "-E":
            old, new = args
            if old not in chains or new in chains:
                return 1, "cannot rename"
            chains[new] = chains.pop(old)
            out[:] = [new if c == old else c for c in out]
        return 0, ""


class TestKillSwitch:
    def test_rules_and_order(self):
        fake = FakeSystem()
        ipt = FakeIptables(fake)
        assert nv.KillSwitch(fake).enable(["wgnyc", "tun+"], ENDS, LAN) == []
        v4 = ipt.t["iptables"]
        assert v4["output"] == ["NETWATCH-VPN"]
        assert v4["chains"]["NETWATCH-VPN"] == [
            ["-o", "lo", "-j", "ACCEPT"], ["-o", "tun+", "-j", "ACCEPT"], ["-o", "wgnyc", "-j", "ACCEPT"],
            ["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "--ctdir", "REPLY", "-j", "ACCEPT"],
            ["-d", "198.51.100.10", "-p", "udp", "--dport", "51820", "-j", "ACCEPT"],
            ["-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"],
            ["-d", "192.168.1.0/24", "-p", "udp", "--dport", "53", "-j", "REJECT"],
            ["-d", "192.168.1.0/24", "-p", "tcp", "--dport", "53", "-j", "REJECT"],
            ["-d", "192.168.1.0/24", "-p", "tcp", "--dport", "853", "-j", "REJECT"],
            ["-d", "192.168.1.0/24", "-j", "ACCEPT"],
            ["-j", "REJECT"]]
        v6 = ipt.t["ip6tables"]["chains"]["NETWATCH-VPN"]
        assert ["-d", "2001:db8::7", "-p", "udp", "--dport", "51821", "-j", "ACCEPT"] in v6
        assert ["-p", "ipv6-icmp", "--icmpv6-type", "136", "-j", "ACCEPT"] in v6
        assert v6.index(["-d", "fe80::/10", "-p", "udp", "--dport", "53", "-j", "REJECT"]) < \
            v6.index(["-d", "fe80::/10", "-j", "ACCEPT"])
        assert ["-d", "ff02::/16", "-j", "ACCEPT"] in v6 and ["-d", "fd00::/8", "-j", "ACCEPT"] in v6
        assert not any("198.51.100.10" in r for r in v6) and v6[-1] == ["-j", "REJECT"]
        # first time: the jumps go in LAST, after both chains are complete
        inserts = [i for i, c in enumerate(fake.calls) if c[3] == "-I"]
        appends = [i for i, c in enumerate(fake.calls) if c[3] == "-A"]
        assert len(inserts) == 2 and min(inserts) > max(appends)

    def test_allow_lan_dns(self):
        rules = nv.KillSwitch.rules(4, ["wg0"], [], LAN, allow_lan_dns=True)
        assert not any("53" in r for r in rules) and ["-d", "192.168.1.0/24", "-j", "ACCEPT"] in rules

    def test_replacing_rules_never_leaves_a_gap(self):
        fake = FakeSystem()
        ipt = FakeIptables(fake)
        ks = nv.KillSwitch(fake)
        ks.enable(["wg0"], ENDS, LAN)
        for i in range(5):
            ks.enable(["wg0", f"wg{i + 1}"], ENDS + [(f"203.0.113.{i}", 1194, "udp")], LAN)
        assert ipt.unprotected_after_on == 0
        for tool in ("iptables", "ip6tables"):
            assert ipt.t[tool]["output"] == ["NETWATCH-VPN"]
            assert set(ipt.t[tool]["chains"]) == {"NETWATCH-VPN"}
        assert ["-o", "wg5", "-j", "ACCEPT"] in ipt.t["iptables"]["chains"]["NETWATCH-VPN"]
        assert ks.active()

    def test_failed_replacement_keeps_the_old_rules(self):
        fake = FakeSystem()
        ipt = FakeIptables(fake)
        ks = nv.KillSwitch(fake)
        ks.enable(["wg0"], ENDS, LAN)
        before = [list(r) for r in ipt.t["iptables"]["chains"]["NETWATCH-VPN"]]
        ipt.fail = lambda argv: "Couldn't load match" if argv[3:5] == ["-A", "NETWATCH-VPN-NEW"] else None
        with pytest.raises(nv.VpnError, match="keeps its old rules"):
            ks.enable(["wg9"], ENDS, LAN)
        assert ipt.t["iptables"]["chains"]["NETWATCH-VPN"] == before
        assert "NETWATCH-VPN-NEW" not in ipt.t["iptables"]["chains"]
        assert ipt.unprotected_after_on == 0 and ks.active()

    def test_failed_first_rule_rolls_back(self):
        fake = FakeSystem()
        ipt = FakeIptables(fake)
        ipt.fail = lambda argv: "Couldn't load match `conntrack'" if "conntrack" in argv else None
        with pytest.raises(nv.VpnError, match="conntrack"):
            nv.KillSwitch(fake).enable(["wg0"], ENDS, LAN)
        for tool in ("iptables", "ip6tables"):
            assert ipt.t[tool] == {"chains": {}, "output": []}

    def test_interrupted_change_is_cleaned_up(self):
        fake = FakeSystem()
        ipt = FakeIptables(fake)
        ks = nv.KillSwitch(fake)
        ks.enable(["wg0"], ENDS, LAN)
        ipt.t["iptables"]["chains"]["NETWATCH-VPN-NEW"] = [["-j", "ACCEPT"]]     # crash leftover
        ipt.t["iptables"]["output"].insert(0, "NETWATCH-VPN-NEW")
        ks.enable(["wg0"], ENDS, LAN)
        assert ipt.t["iptables"]["output"] == ["NETWATCH-VPN"]
        ks.disable()
        for tool in ("iptables", "ip6tables"):
            assert ipt.t[tool] == {"chains": {}, "output": []}
        assert not ks.active()

    def test_ipv6_missing_is_a_warning_and_iptables_missing_an_error(self):
        fake = FakeSystem(tools=("iptables",))
        FakeIptables(fake, tools=("iptables",))
        warnings = nv.KillSwitch(fake).enable(["wg0"], ENDS, LAN)
        assert warnings and "IPv6 traffic is NOT blocked" in warnings[0]
        with pytest.raises(nv.VpnError, match="iptables is not installed"):
            nv.KillSwitch(FakeSystem(tools=())).enable(["wg0"], ENDS, LAN)

    @pytest.mark.parametrize("bad", ["wg0;id", "x" * 16, "", "-j ACCEPT"])
    def test_bad_interface_names(self, bad):
        with pytest.raises(nv.VpnError, match="bad interface"):
            nv.KillSwitch(FakeSystem()).enable([bad], ENDS, LAN)

    def test_active_is_unknown_without_root(self):
        fake = FakeSystem()
        fake.on(["iptables"], (4, "", "Permission denied (you must be root)"))
        fake.on(["ip6tables"], (4, "", "Permission denied (you must be root)"))
        assert nv.KillSwitch(fake).active() is None
        fake.on(["iptables", "-w", "5", "-C"], (1, "", "Bad rule"))
        fake.on(["ip6tables", "-w", "5", "-C"], (1, "", "Bad rule"))
        assert nv.KillSwitch(fake).active() is False

    def test_disable_removes_every_jump(self):
        fake = FakeSystem()
        ipt = FakeIptables(fake)
        ks = nv.KillSwitch(fake)
        ks.enable(["wg0"], ENDS, LAN)
        ipt.t["iptables"]["output"].append("NETWATCH-VPN")          # a duplicate jump
        ks.disable()
        for tool in ("iptables", "ip6tables"):
            assert ipt.t[tool] == {"chains": {}, "output": []}


# ─── leak checks ───────────────────────────────────────────────────────────

class TestLeaks:
    def test_public_ips_validates(self):
        answers = {nv.IPV4_URL: " 203.0.113.9\n", nv.IPV6_URL: "<html>"}
        assert nv.public_ips(answers.get) == ("203.0.113.9", None)
        swapped = {nv.IPV4_URL: "2001:db8::1", nv.IPV6_URL: "198.51.100.1"}
        assert nv.public_ips(swapped.get) == (None, None)

    def test_dns_route(self):
        fake = FakeSystem()
        fake.files["/etc/resolv.conf"] = "# x\nnameserver 10.64.0.1\nnameserver 192.168.1.1\nnameserver ::1\n"
        fake.on(["ip", "route", "get", "10.64.0.1"], (0, "10.64.0.1 dev wgnyc table 51820 src 10.64.0.2\n", ""))
        fake.on(["ip", "route", "get", "192.168.1.1"], (0, "192.168.1.1 dev wlan0 src 192.168.1.20\n", ""))
        assert nv.dns_leaks(fake, "wgnyc") == [("192.168.1.1", "wlan0")]

    def test_systemd_resolved_stub(self):
        fake = FakeSystem()
        fake.files["/etc/resolv.conf"] = "nameserver 127.0.0.53\noptions edns0\n"
        fake.on(["resolvectl", "dns"], (0, "Global:\nLink 2 (wlan0): 192.168.1.1\nLink 5 (wgnyc): 10.64.0.1\n", ""))
        assert nv.nameservers(fake) == ["192.168.1.1", "10.64.0.1"]
        fake.on(["resolvectl", "dns"], (1, "", "not running"))
        assert nv.nameservers(fake) == ["127.0.0.53"]


# ─── controller ────────────────────────────────────────────────────────────

def _controller(secure_dir, fake, answers, n=3):
    book = nv.ServerBook(str(secure_dir / "vpn.json"))
    for i in range(n):
        text = WG_CONF.replace("198.51.100.10", f"198.51.100.{10 + i}")
        book.add(f"s{i}", "wireguard", _conf(secure_dir, f"wgs{i}.conf", text))
    up = set()

    def link(argv):
        return (0, "", "") if argv[-1] in up else (1, "", "")

    def wg_quick(argv):
        iface = os.path.splitext(os.path.basename(argv[2]))[0]
        if argv[1] == "up":
            if iface in answers.get("fail", ()):
                return 1, "", f"{iface}: Name or service not known"
            up.add(iface)
            answers["live"] = iface
        else:
            up.discard(iface)
        return 0, "", ""

    def wg_show(argv):
        ok = argv[2] in up and argv[2] not in answers.get("no_handshake", ())
        return (0, f"peer\t{int(fake.clock) - 5 if ok else 0}\n", "") if argv[2] in up else (1, "", "")

    fake.on(["ip", "link", "show"], link)
    fake.on(["wg-quick"], wg_quick)
    fake.on(["wg", "show"], wg_show)
    fake.ipt = FakeIptables(fake)

    def fetch(url):
        live = answers.get("live") if up else None
        table = answers["ips"].get(live or "none", {})
        return table.get("v6" if url == nv.IPV6_URL else "v4")

    ctl = nv.VpnController(str(secure_dir / "vpn.json"), str(secure_dir / "vpn_state.json"),
                           system=fake, fetch=fetch, connect_timeout=10)
    return ctl, up


IPS = {"none": {"v4": "203.0.113.200", "v6": "2001:db8:1::1"},
       "wgs0": {"v4": "198.51.100.10"}, "wgs1": {"v4": "198.51.100.11"}, "wgs2": {"v4": "198.51.100.12"}}


class TestController:
    def test_connect_records_baseline_and_status(self, secure_dir):
        fake = FakeSystem()
        ctl, up = _controller(secure_dir, fake, {"ips": IPS})
        st = ctl.connect("s1")
        assert up == {"wgs1"} and st["current"]["name"] == "s1"
        assert st["current"]["public_v4"] == "198.51.100.11" and st["busy"] == ""
        state = json.loads((secure_dir / "vpn_state.json").read_text())
        assert state["baseline_v4"] == "203.0.113.200" and state["last"] == "s1"
        assert stat.S_IMODE(os.stat(secure_dir / "vpn_state.json").st_mode) == 0o600
        assert st["warnings"] == []

    def test_ipv4_leak_and_ipv6_leak_are_reported(self, secure_dir):
        fake = FakeSystem()
        ips = dict(IPS, wgs0={"v4": "203.0.113.200", "v6": "2001:db8:1::1"})
        ctl, _up = _controller(secure_dir, fake, {"ips": ips})
        warnings = ctl.connect("s0")["warnings"]
        assert any("LEAK: your public IPv4 is still 203.0.113.200" in w for w in warnings)
        assert any("does not cover IPv6" in w for w in warnings)

    def test_dns_leak_is_reported(self, secure_dir):
        fake = FakeSystem()
        fake.files["/etc/resolv.conf"] = "nameserver 192.168.1.1\n"
        fake.on(["ip", "route", "get"], (0, "192.168.1.1 dev wlan0 src 192.168.1.20\n", ""))
        ctl, _up = _controller(secure_dir, fake, {"ips": IPS})
        assert any("DNS LEAK RISK" in w and "wlan0" in w for w in ctl.connect("s0")["warnings"])

    def test_rotate_goes_round_and_skips_the_current(self, secure_dir):
        fake = FakeSystem()
        ctl, up = _controller(secure_dir, fake, {"ips": IPS})
        assert ctl.rotate()["current"]["name"] == "s0"
        assert ctl.rotate()["current"]["name"] == "s1" and up == {"wgs1"}
        assert ctl.rotate()["current"]["name"] == "s2"
        assert ctl.rotate()["current"]["name"] == "s0" and up == {"wgs0"}

    def test_failover_to_the_next_server(self, secure_dir):
        fake = FakeSystem()
        logs = []
        ctl, up = _controller(secure_dir, fake, {"ips": IPS, "fail": {"wgs1"}})
        ctl.log = logs.append
        ctl.connect("s0")
        assert ctl.rotate()["current"]["name"] == "s2" and up == {"wgs2"}
        assert any("Name or service not known" in m for m in logs)

    def test_no_handshake_brings_the_interface_down(self, secure_dir):
        fake = FakeSystem()
        ctl, up = _controller(secure_dir, fake, {"ips": IPS, "no_handshake": {"wgs0"}})
        with pytest.raises(nv.VpnError, match="no handshake"):
            ctl.connect("s0")
        assert up == set() and ctl.status()["current"] is None
        assert "no handshake" in ctl.status()["last_error"]

    def test_no_internet_through_the_vpn(self, secure_dir):
        fake = FakeSystem()
        ctl, up = _controller(secure_dir, fake, {"ips": dict(IPS, wgs0={})})
        with pytest.raises(nv.VpnError, match="no internet through the VPN"):
            ctl.connect("s0")
        assert up == set()

    def test_all_fail(self, secure_dir):
        fake = FakeSystem()
        ctl, _up = _controller(secure_dir, fake, {"ips": IPS, "fail": {"wgs0", "wgs1", "wgs2"}})
        with pytest.raises(nv.VpnError) as err:
            ctl.rotate()
        assert str(err.value).count("Name or service not known") == 3

    def test_rotate_needs_two(self, secure_dir):
        ctl, _up = _controller(secure_dir, FakeSystem(), {"ips": IPS}, n=1)
        with pytest.raises(nv.VpnError, match="at least two"):
            ctl.rotate()

    def test_unknown_server(self, secure_dir):
        ctl, _up = _controller(secure_dir, FakeSystem(), {"ips": IPS})
        with pytest.raises(nv.VpnError, match="no server 'zz'"):
            ctl.connect("zz")

    def test_disconnect(self, secure_dir):
        ctl, up = _controller(secure_dir, FakeSystem(), {"ips": IPS})
        ctl.connect("s2")
        assert ctl.disconnect()["name"] == "s2" and up == set() and ctl.status()["current"] is None
        assert ctl.disconnect() is None

    def test_refresh_finds_a_running_server_after_restart(self, secure_dir):
        fake = FakeSystem()
        ctl, up = _controller(secure_dir, fake, {"ips": IPS})
        ctl.connect("s2")
        since = ctl.status()["current"]["since"]
        fresh = nv.VpnController(ctl.book.path, ctl.state_path, system=fake)
        st = fresh.refresh()
        assert st["current"]["name"] == "s2" and st["current"]["found_running"] and st["checked"]
        assert st["current"]["since"] == since and st["current"]["iface"] == "wgs2"

    def test_refresh_does_not_borrow_another_servers_start_time(self, secure_dir):
        fake = FakeSystem()
        ctl, up = _controller(secure_dir, fake, {"ips": IPS})
        ctl.connect("s2")
        ctl.disconnect()
        up.add("wgs0")                              # started outside NetWatch
        st = nv.VpnController(ctl.book.path, ctl.state_path, system=fake).refresh()
        assert st["current"]["name"] == "s0" and st["current"]["since"] is None

    def test_baseline_not_taken_while_a_vpn_is_already_up(self, secure_dir):
        fake = FakeSystem()
        ctl, up = _controller(secure_dir, fake, {"ips": IPS})
        up.add("wgs0")                          # left running; NetWatch was restarted
        ctl.connect("s1")
        assert "baseline_v4" not in json.loads((secure_dir / "vpn_state.json").read_text())

    def test_killswitch_on_uses_every_server(self, secure_dir):
        fake = FakeSystem()
        ctl, _up = _controller(secure_dir, fake, {"ips": IPS})
        warnings = ctl.killswitch_on(LAN)
        rules = fake.ipt.t["iptables"]["chains"]["NETWATCH-VPN"]
        for i in range(3):
            assert ["-o", f"wgs{i}", "-j", "ACCEPT"] in rules
            assert ["-d", f"198.51.100.{10 + i}", "-p", "udp", "--dport", "51820", "-j", "ACCEPT"] in rules
        assert warnings == [] and ctl.status()["killswitch"] is True
        state = json.loads((secure_dir / "vpn_state.json").read_text())
        assert state["ks_lan"] == ["192.168.1.0/24", "fd00::/8"] and state["ks_dns"] is False

    def test_adding_a_server_with_the_killswitch_on_opens_its_address(self, secure_dir):
        fake = FakeSystem()
        ctl, _up = _controller(secure_dir, fake, {"ips": IPS})
        ctl.killswitch_on(LAN, allow_lan_dns=True)
        ctl.add_server("extra", "wireguard",
                       _conf(secure_dir, "wgx.conf", WG_CONF.replace("198.51.100.10", "192.0.2.77")))
        rules = fake.ipt.t["iptables"]["chains"]["NETWATCH-VPN"]
        assert ["-d", "192.0.2.77", "-p", "udp", "--dport", "51820", "-j", "ACCEPT"] in rules
        assert ["-d", "192.168.1.0/24", "-j", "ACCEPT"] in rules              # saved LAN kept
        assert not any("53" in r for r in rules)                              # saved allow-dns kept
        assert fake.ipt.unprotected_after_on == 0 and ctl.status()["servers"] == 4
        ctl.remove_server("extra")
        rules = fake.ipt.t["iptables"]["chains"]["NETWATCH-VPN"]
        assert not any("192.0.2.77" in r for r in rules) and ctl.status()["servers"] == 3

    def test_connected_server_cannot_be_removed(self, secure_dir):
        ctl, _up = _controller(secure_dir, FakeSystem(), {"ips": IPS})
        ctl.connect("s1")
        with pytest.raises(nv.VpnError, match="disconnect first"):
            ctl.remove_server("s1")

    def test_killswitch_resolves_host_names_and_warns(self, secure_dir):
        fake = FakeSystem()
        fake.resolved["nyc.example.net"] = ["198.51.100.99"]
        book = nv.ServerBook(str(secure_dir / "vpn.json"))
        book.add("h", "wireguard", _conf(secure_dir, "wgh.conf",
                                         WG_CONF.replace("198.51.100.10", "nyc.example.net")))
        book.add("x", "wireguard", _conf(secure_dir, "wgx.conf",
                                         WG_CONF.replace("198.51.100.10", "gone.example.net")))
        ctl = nv.VpnController(book.path, str(secure_dir / "s.json"), system=fake)
        warnings = ctl.killswitch_on([])
        assert any("198.51.100.99" in c for c in fake.cmds("iptables"))
        assert any("needs DNS" in w for w in warnings) and any("cannot resolve gone.example.net" in w for w in warnings)

    def test_killswitch_refuses_an_empty_book(self, secure_dir):
        ctl = nv.VpnController(str(secure_dir / "vpn.json"), str(secure_dir / "s.json"), system=FakeSystem())
        with pytest.raises(nv.VpnError, match="block all traffic"):
            ctl.killswitch_on([])

    def test_status_does_not_run_commands(self, secure_dir):
        fake = FakeSystem()
        ctl, _up = _controller(secure_dir, fake, {"ips": IPS})
        before = len(fake.calls)
        for _ in range(50):
            ctl.status()
        assert len(fake.calls) == before

    def test_check_reports_current_state(self, secure_dir):
        fake = FakeSystem()
        answers = {"ips": IPS}
        ctl, _up = _controller(secure_dir, fake, answers)
        ctl.connect("s0")
        answers["ips"] = dict(IPS, wgs0={"v4": "203.0.113.200"})       # tunnel now leaks
        result = ctl.check()
        assert result["public_v4"] == "203.0.113.200"
        assert any("LEAK" in w for w in result["warnings"])


# ─── proxychains ───────────────────────────────────────────────────────────

class TestProxychains:
    HOPS = [{"type": "socks5", "host": "127.0.0.1", "port": "9050"},
            {"type": "http", "host": "proxy.example.net", "port": 8080},
            {"type": "https", "host": "198.51.100.3", "port": 443},
            {"type": "socks4", "host": "198.51.100.4", "port": 99999}]

    def test_strict_chain(self):
        text, warnings = nv.build_proxychains(self.HOPS, "strict", resolve=lambda h: ["198.51.100.2"])
        lines = text.splitlines()
        assert lines[1] == "strict_chain" and "proxy_dns" in lines and "quiet_mode" in lines
        assert lines[lines.index("[ProxyList]") + 1:] == ["socks5\t127.0.0.1\t9050", "http\t198.51.100.2\t8080"]
        assert any("cannot use 'https'" in w for w in warnings) and any("bad host or port" in w for w in warnings)
        assert "chain_len" not in text

    def test_random_chain_has_a_length(self):
        text, _w = nv.build_proxychains(self.HOPS[:2], "random", resolve=lambda h: ["198.51.100.2"])
        assert "random_chain" in text and "chain_len = 2" in text

    def test_errors(self):
        with pytest.raises(nv.VpnError, match="chain type"):
            nv.build_proxychains(self.HOPS, "loose")
        with pytest.raises(nv.VpnError, match="no usable proxy hops"):
            nv.build_proxychains([{"type": "http", "host": "nowhere.invalid", "port": 80}], resolve=lambda h: [])
        with pytest.raises(nv.VpnError, match="no usable"):
            nv.build_proxychains([{"type": "socks5", "host": "1.2.3.4\n[ProxyList]", "port": 1}])

    def test_private_write(self, tmp_path):
        target = tmp_path / "chain.conf"
        victim = tmp_path / "victim"
        victim.write_text("keep")
        (tmp_path / "chain.conf.tmp").symlink_to(victim)
        nv.write_text_private(str(target), "strict_chain\n")
        assert target.read_text() == "strict_chain\n" and victim.read_text() == "keep"
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
