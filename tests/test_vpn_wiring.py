"""The `vpn` and `proxy chain` commands inside NetWatch: console, help, web
gating, /api/state, the shell sub-command and the Pro seam. System work is
faked (FakeSystem / FakeIptables from test_vpn); netwatch_vpn itself is
tested in test_vpn.py and live in network namespaces."""
import os
import stat
import types
from unittest.mock import patch

import pytest

import netwatch
import netwatch_vpn as nv
from tests.test_vpn import WG_CONF, FakeIptables, FakeSystem


def _strip(lines):
    return netwatch._ansi_strip("\n".join(lines))


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("NETWATCH_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("NETWATCH_VPN_LAN", raising=False)
    monkeypatch.setattr(netwatch, "_vpn_ctl", None)
    monkeypatch.setattr(netwatch, "IS_ROOT", True)
    yield tmp_path
    netwatch._pro_submods.pop("vpn_autorotate", None)


@pytest.fixture
def faked(cfg):
    """A controller on a fake system: two WireGuard servers, working tunnels."""
    fake = FakeSystem()
    ipt = FakeIptables(fake)
    up = set()

    def link(argv):
        return (0, "", "") if argv[-1] in up else (1, "", "")

    def wg_quick(argv):
        iface = os.path.splitext(os.path.basename(argv[2]))[0]
        (up.add if argv[1] == "up" else up.discard)(iface)
        return 0, "", ""
    fake.on(["ip", "link", "show"], link)
    fake.on(["wg-quick"], wg_quick)
    fake.on(["wg", "show"], lambda argv: (0, f"peer\t{int(fake.clock) - 3}\n", "") if argv[2] in up
            else (1, "", ""))
    exits = {"wgnyc": "198.51.100.10", "wgams": "198.51.100.11"}

    def fetch(url):
        if url == nv.IPV6_URL:
            return None
        return exits.get(next(iter(up), None), "203.0.113.200")
    ctl = nv.VpnController(str(cfg / "vpn.json"), str(cfg / "vpn_state.json"),
                           system=fake, fetch=fetch, connect_timeout=10)
    for name, ip in (("nyc", "198.51.100.10"), ("ams", "198.51.100.11")):
        path = cfg / f"wg{name}.conf"
        path.write_text(WG_CONF.replace("198.51.100.10", ip))
        path.chmod(0o600)
        ctl.add_server(name, "wireguard", str(path))
    netwatch._vpn_ctl = ctl
    return types.SimpleNamespace(ctl=ctl, fake=fake, ipt=ipt, up=up, cfg=cfg)


def run(text, actor="local"):
    lines = []
    netwatch._vpn_run(text.split(), lines.append, actor)
    return _strip(lines)


class TestHelpAndTables:
    def test_vpn_is_documented(self):
        words = netwatch._help_command_words()
        assert "vpn" in words and "proxy" in words
        netwatch.console_output.clear()
        netwatch.handle_command("help kill switch")
        out = _strip(netwatch.console_output)
        assert "vpn killswitch on" in out

    def test_web_can_read_but_not_change(self):
        assert netwatch._CMD_MIN_ROLE["vpn"] == "operator" and "vpn" in netwatch._WEB_SAFE_CMDS
        for sub in ("up", "down", "next", "killswitch", "reset", "add", "rm", "auto", "connect", "ks"):
            assert netwatch._web_blocked_sub(["vpn", sub, "x"]) == f"vpn {sub}"
        for sub in ("status", "list", "check"):
            assert netwatch._web_blocked_sub(["vpn", sub]) is None
        assert netwatch._web_blocked_sub(["audit", "rebaseline"]) == "audit rebaseline"

    def test_web_refuses_a_change_with_403(self, cfg):
        netwatch.web_app.config["TESTING"] = True
        origin = f"http://127.0.0.1:{netwatch.WEB_PORT}"
        with netwatch.web_app.test_client() as client:
            client.post("/auth", json={"token": netwatch.WEB_TOKEN}, headers={"Origin": origin})
            resp = client.post("/api/cmd", json={"cmd": "vpn killswitch on"}, headers={"Origin": origin})
        assert resp.status_code == 403 and "local console" in resp.get_json()["error"]

    def test_pro_module_is_listed(self):
        import inspect
        assert '"vpn_autorotate"' in inspect.getsource(netwatch.pro_active_modules)

    def test_shell_subcommand_is_registered(self):
        assert "vpn" in netwatch._CLI_SUBCOMMANDS


class TestConsole:
    def test_status_without_servers(self, cfg):
        out = run("vpn")
        assert "VPN" in out and "not connected" in out and "vpn add <name> wireguard" in out

    def test_add_list_rm(self, cfg):
        conf = cfg / "wg0.conf"
        conf.write_text(WG_CONF)
        conf.chmod(0o600)
        assert "Added home (wireguard)" in run(f"vpn add home wireguard {conf}")
        assert "home" in run("vpn list") and str(conf) in run("vpn list")
        assert "Removed home" in run("vpn rm 1")
        assert "No VPN servers" in run("vpn list")

    def test_add_refuses_an_unsafe_config(self, cfg):
        conf = cfg / "wg0.conf"
        conf.write_text(WG_CONF)
        conf.chmod(0o666)
        assert "chmod 600" in run(f"vpn add home wireguard {conf}")
        assert "Usage: vpn add" in run("vpn add home")

    def test_nmcli_connection_name_with_spaces(self, cfg):
        out = run("vpn add office nmcli Office VPN")
        assert "Added office (nmcli)" in out
        assert netwatch._vpn_controller().book.find("office")["connection"] == "Office VPN"

    def test_up_next_down_and_status(self, faked):
        out = run("vpn up nyc")
        assert "Connected: nyc (wireguard)" in out and "public IP 198.51.100.10" in out
        assert "Leak check passed" in out
        assert "nyc" in run("vpn") and "public IP 198.51.100.10" in run("vpn")
        out = run("vpn next")
        assert "Connected: ams" in out and faked.up == {"wgams"}
        assert "Disconnected from ams" in run("vpn down") and faked.up == set()
        assert "No VPN connected" in run("vpn down")

    def test_changes_need_root(self, faked, monkeypatch):
        monkeypatch.setattr(netwatch, "IS_ROOT", False)
        for cmd in ("vpn up nyc", "vpn next", "vpn killswitch on", "vpn reset"):
            assert "needs root" in run(cmd), cmd
        assert faked.up == set() and not faked.ipt.t["iptables"]["chains"]

    def test_killswitch_on_off_with_lan_from_setting(self, faked, monkeypatch):
        monkeypatch.setenv("NETWATCH_VPN_LAN", "192.168.50.0/24")
        out = run("vpn killswitch on")
        assert "Kill switch ON" in out and "vpn-lan setting" in out and "192.168.50.0/24" in out
        rules = faked.ipt.t["iptables"]["chains"]["NETWATCH-VPN"]
        assert ["-d", "192.168.50.0/24", "-j", "ACCEPT"] in rules
        assert "Kill switch: ON" in run("vpn")
        assert "Kill switch OFF" in run("vpn killswitch off")
        assert faked.ipt.t["iptables"]["chains"] == {}

    def test_killswitch_lan_from_command_line_and_allow_dns(self, faked):
        out = run("vpn killswitch on 10.20.0.0/16 allow-dns")
        assert "command line" in out and "LAN DNS allowed" in out
        rules = faked.ipt.t["iptables"]["chains"]["NETWATCH-VPN"]
        assert ["-d", "10.20.0.0/16", "-j", "ACCEPT"] in rules and not any("53" in r for r in rules)
        assert "not a private range" in run("vpn killswitch on 8.8.8.0/24")

    def test_killswitch_defaults_to_this_lan(self, faked, monkeypatch):
        monkeypatch.setattr(netwatch, "_default_cidr", lambda *a: "192.168.7.0/24")
        assert "this LAN" in run("vpn killswitch on")

    def test_reset_removes_everything(self, faked):
        run("vpn up ams")
        run("vpn killswitch on 192.168.1.0/24")
        out = run("vpn reset")
        assert "kill switch removed, ams disconnected" in out
        assert faked.up == set() and faked.ipt.t["iptables"] == {"chains": {}, "output": []}

    def test_busy_controller_refuses_a_second_change(self, faked):
        faked.ctl._set(busy="connecting to nyc")
        assert "VPN is busy" in run("vpn next")
        assert "Public IPv4" in run("vpn check")         # a read-only check still runs

    def test_check_reports(self, faked):
        run("vpn up nyc")
        out = run("vpn check")
        assert "Public IPv4: 198.51.100.10" in out and "No leaks found" in out

    def test_unknown_sub_command_shows_usage(self, cfg):
        out = run("vpn frobnicate")
        assert "Unknown: vpn frobnicate" in out and "vpn killswitch on" in out

    def test_console_runs_slow_commands_in_a_thread(self, faked):
        with patch("threading.Thread") as thread:
            netwatch.handle_command("vpn up nyc")
            thread.assert_called_once()
        assert faked.up == set()                          # nothing ran in the caller

    def test_proxy_tab_shows_the_vpn(self, faked):
        run("vpn up nyc")
        text = netwatch._ansi_strip("\n".join(netwatch._section_proxy()))
        assert text.splitlines()[0].strip().startswith("VPN") and "nyc" in text

    def test_audit_events(self, faked):
        with patch.object(netwatch, "audit_emit") as emit:
            run("vpn up nyc")
            run("vpn killswitch on 192.168.1.0/24")
        actions = [c.args[0] for c in emit.call_args_list]
        assert actions == ["vpn.up", "vpn.killswitch"]


class TestState:
    def test_api_state_has_vpn(self, faked):
        run("vpn up nyc")
        run("vpn killswitch on 192.168.1.0/24")
        snap = netwatch._state_snapshot()["vpn"]
        assert snap["current"]["name"] == "nyc" and snap["current"]["public"] == "198.51.100.10"
        assert snap["killswitch"] is True and snap["servers"] == 2 and snap["auto"] is None

    def test_api_state_before_first_use(self, cfg):
        assert netwatch._state_snapshot()["vpn"] == {
            "current": None, "killswitch": False, "servers": 0, "busy": "",
            "warnings": [], "last_error": "", "auto": None}

    def test_status_runs_no_command(self, faked):
        before = len(faked.fake.calls)
        for _ in range(20):
            netwatch._vpn_status_lines()
            netwatch._vpn_snapshot()
        assert len(faked.fake.calls) == before

    def test_exit_note(self, faked, capsys):
        run("vpn killswitch on 192.168.1.0/24")
        run("vpn up nyc")
        netwatch._vpn_exit_note()
        out = capsys.readouterr().out
        assert "kill switch is still ON" in out and "sudo netwatch vpn reset" in out and "nyc" in out

    def test_startup_refresh_only_after_first_use(self, cfg):
        with patch.object(netwatch, "_vpn_controller") as ctl:
            netwatch._vpn_startup_refresh()
            ctl.assert_not_called()
        (cfg / "vpn_state.json").write_text("{}")
        with patch.object(netwatch, "_vpn_controller") as ctl:
            netwatch._vpn_startup_refresh()
            ctl.return_value.refresh.assert_called_once()


class TestPro:
    def test_auto_on_free_tier(self, faked, monkeypatch):
        monkeypatch.setattr(netwatch, "tier_at_least", lambda name: False)
        out = run("vpn auto 30")
        assert "Pro feature" in out and "PRICING" in out

    def test_auto_without_the_add_on(self, faked, monkeypatch):
        monkeypatch.setattr(netwatch, "tier_at_least", lambda name: True)
        monkeypatch.setattr(netwatch, "_pro_sub", lambda name: None)
        assert "Pro add-on not installed" in run("vpn auto 30")

    def test_auto_drives_the_pro_module(self, faked, monkeypatch):
        calls = {}

        class FakeAuto:
            @staticmethod
            def start(ctl, interval, log=None):
                calls["start"] = (ctl, interval)
                return {"interval": interval, "jitter": 0.2}

            @staticmethod
            def stop():
                calls["stop"] = True

            @staticmethod
            def status():
                return {"running": "stop" not in calls, "interval": 1800, "next_at": None, "rotations": 2}
        monkeypatch.setattr(netwatch, "tier_at_least", lambda name: True)
        monkeypatch.setattr(netwatch, "_pro_sub", lambda name: FakeAuto if name == "vpn_autorotate" else None)
        netwatch._pro_submods["vpn_autorotate"] = FakeAuto
        assert "Auto-rotate every 30 min" in run("vpn auto 30")
        assert calls["start"] == (faked.ctl, 1800)
        assert "every 30 min" in run("vpn") and netwatch._vpn_snapshot()["auto"] == 1800
        assert "2 done" in run("vpn auto")
        assert "Auto-rotate off" in run("vpn auto off") and calls["stop"]

    def test_auto_shows_the_pro_module_limits(self, faked, monkeypatch):
        class Strict:
            @staticmethod
            def start(ctl, interval, log=None):
                raise ValueError("interval must be 5 to 1440 minutes")
        monkeypatch.setattr(netwatch, "tier_at_least", lambda name: True)
        monkeypatch.setattr(netwatch, "_pro_sub", lambda name: Strict)
        assert "vpn auto: interval must be 5 to 1440 minutes" in run("vpn auto 1")
        monkeypatch.setattr(netwatch, "IS_ROOT", False)
        assert "needs root" in run("vpn auto 30")

    def test_auto_is_refused_from_the_shell(self, faked):
        assert "runs inside the NetWatch app" in run("vpn auto 30", actor="cli")


class TestShell:
    def test_netwatch_vpn_list(self, faked, capsys):
        assert netwatch._cli_subcommand(["vpn", "list"]) == 0
        out = capsys.readouterr().out
        assert "nyc" in out and "ams" in out and "\033[" not in out      # no colour codes in a pipe

    def test_status_without_root_says_unknown(self, faked, capsys):
        faked.fake.on(["iptables"], (4, "", "Permission denied (you must be root)"))
        faked.fake.on(["ip6tables"], (4, "", "Permission denied (you must be root)"))
        assert netwatch._cli_subcommand(["vpn"]) == 0
        assert "Kill switch: unknown (check needs root)" in capsys.readouterr().out

    def test_netwatch_vpn_error_exit_code(self, cfg, capsys):
        assert netwatch._cli_subcommand(["vpn", "up", "nowhere"]) == 1
        assert "no server 'nowhere'" in capsys.readouterr().out

    def test_status_refreshes_from_the_system(self, faked, capsys):
        faked.up.add("wgams")                          # left running by an earlier run
        assert netwatch._cli_subcommand(["vpn"]) == 0
        assert "ams" in capsys.readouterr().out


class TestProxyChain:
    def test_needs_proxies(self, cfg):
        netwatch.console_output.clear()
        netwatch.handle_command("proxy chain")
        assert "no usable proxy hops" in _strip(netwatch.console_output)

    def test_writes_a_private_file(self, cfg):
        netwatch.proxy_pool.extend([
            {"type": "socks5", "host": "127.0.0.1", "port": "9050", "label": "a"},
            {"type": "http", "host": "198.51.100.5", "port": "3128", "label": "b"}])
        netwatch.console_output.clear()
        netwatch.handle_command("proxy chain random 2")
        out = _strip(netwatch.console_output)
        path = cfg / "proxychains.conf"
        assert "random chain, 2 hops" in out and stat.S_IMODE(path.stat().st_mode) == 0o600
        text = path.read_text()
        assert "random_chain" in text and "chain_len = 2" in text and "socks5\t127.0.0.1\t9050" in text

    def test_bad_type(self, cfg):
        netwatch.proxy_pool.append({"type": "socks5", "host": "127.0.0.1", "port": "9050", "label": "a"})
        netwatch.console_output.clear()
        netwatch.handle_command("proxy chain sideways")
        assert "chain type must be one of" in _strip(netwatch.console_output)

    def test_chain_test_needs_proxychains(self, cfg, monkeypatch):
        monkeypatch.setattr(netwatch.shutil, "which", lambda name: None)
        lines = []
        netwatch._proxy_chain(["test"], lines.append)
        assert "proxychains4 is not installed" in _strip(lines)

    def test_chain_test_reports_the_exit_ip(self, cfg, monkeypatch):
        (cfg / "proxychains.conf").write_text("strict_chain\n[ProxyList]\nsocks5\t127.0.0.1\t9050\n")
        monkeypatch.setattr(netwatch.shutil, "which", lambda name: "/usr/bin/proxychains4")
        done = types.SimpleNamespace(returncode=0, stdout="185.220.101.4\n", stderr="")
        with patch.object(netwatch.subprocess, "run", return_value=done) as sp:
            lines = []
            netwatch._proxy_chain(["test"], lines.append)
        argv = sp.call_args.args[0]
        assert argv[:4] == ["/usr/bin/proxychains4", "-q", "-f", str(cfg / "proxychains.conf")]
        assert "-I" in argv and "Chain works: the internet sees 185.220.101.4" in _strip(lines)


class TestFetch:
    def test_ip_check_ignores_proxy_settings(self, monkeypatch):
        seen = {}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                return b"198.51.100.77"

        class Opener:
            def open(self, req, timeout):
                seen["url"], seen["timeout"] = req.full_url, timeout
                return Resp()

        def build_opener(*handlers):
            seen["handlers"] = handlers
            return Opener()
        import urllib.request
        monkeypatch.setattr(urllib.request, "build_opener", build_opener)
        assert netwatch._vpn_fetch(nv.IPV4_URL) == "198.51.100.77"
        proxy = [h for h in seen["handlers"] if isinstance(h, urllib.request.ProxyHandler)]
        assert proxy and proxy[0].proxies == {} and seen["url"] == nv.IPV4_URL and seen["timeout"] == 6
