"""
VPN rotation, kill switch and proxy-chain files for NetWatch.

Free core features:
  - a "server book" of VPN servers (WireGuard, OpenVPN, NetworkManager);
  - connect, disconnect and rotate to the next server, with failover;
  - a leak check after each connect (public IPv4, public IPv6, DNS route);
  - a fail-closed kill switch for IPv4 AND IPv6 (iptables + ip6tables);
  - proxychains config files built from NetWatch's proxy list.
Timed automatic rotation is a Pro feature (netwatch_pro.vpn_autorotate); it
calls VpnController.rotate() from here.

No NetWatch imports. Every system command goes through a System object, and
every command is an argument list (never a shell string), so tests can replace
the system and nothing here can be turned into shell injection.

Security note: wg-quick and openvpn can run commands from their config file
(PostUp=, up ...), as root. A config file is used only when it is a plain file
owned by root or by this user that nobody else can write; see
check_config_file().
"""
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import threading
import time

BACKENDS = ("wireguard", "openvpn", "nmcli")
CHAIN = "NETWATCH-VPN"
CHAIN_NEW = "NETWATCH-VPN-NEW"      # used while the rules are replaced
MAX_CONFIG_BYTES = 256 * 1024
MAX_BOOK_BYTES = 256 * 1024
MAX_SERVERS = 200
HANDSHAKE_MAX_AGE = 180          # seconds; WireGuard re-handshakes every 2 minutes
IPV4_URL = "https://api.ipify.org"
IPV6_URL = "https://api6.ipify.org"

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")
WG_IFACE_RE = re.compile(r"^[A-Za-z0-9_=+.-]{1,15}$")      # wg-quick's own rule
NM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@:+-]{0,63}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@+-]{1,15}$")

_WG_HOOKS = ("preup", "postup", "predown", "postdown")
# OpenVPN directives that run a program (or load code / another config) as root.
_OVPN_HOOKS = ("up", "down", "route-up", "route-pre-down", "ipchange", "client-connect",
               "client-disconnect", "learn-address", "auth-user-pass-verify",
               "tls-verify", "plugin", "iproute", "config")


class VpnError(Exception):
    """A VPN operation failed. str(error) is safe to show to the user."""


# ─── System access ─────────────────────────────────────────────────────────

class System:
    """Real system access. Tests pass an object with the same methods."""

    def run(self, argv, timeout=30):
        """(returncode, stdout, stderr). Never raises for a missing tool."""
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return proc.returncode, proc.stdout or "", proc.stderr or ""
        except FileNotFoundError:
            return 127, "", f"{argv[0]}: not installed"
        except subprocess.TimeoutExpired:
            return 124, "", f"{argv[0]}: no answer after {timeout} s"
        except OSError as exc:
            return 126, "", f"{argv[0]}: {exc.strerror or type(exc).__name__}"

    def which(self, name):
        return shutil.which(name)

    def read_text(self, path, limit=MAX_CONFIG_BYTES):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(limit)
        except OSError:
            return ""

    def now(self):
        return time.time()

    def sleep(self, seconds):
        time.sleep(seconds)

    def geteuid(self):
        return os.geteuid()

    def resolve(self, host):
        """All addresses of a host name ([] when it does not resolve)."""
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError):
            return []
        return sorted({info[4][0] for info in infos})

    def pid_cmdline(self, pid):
        try:
            with open(f"/proc/{int(pid)}/cmdline", "rb") as fh:
                return fh.read(4096).replace(b"\0", b" ").decode("utf-8", "replace")
        except (OSError, ValueError):
            return None

    def kill(self, pid, sig):
        os.kill(int(pid), sig)


def _tail(text, limit=160):
    """Last non-empty line of a command's output, cut to `limit` characters."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return (lines[-1] if lines else "")[:limit]


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _clean_ip(text):
    """The text as an IP address string, or None."""
    text = (text or "").strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


# ─── Config files ──────────────────────────────────────────────────────────

def check_config_file(path, euid=None):
    """(True, "") when a VPN config file may be used, else (False, reason).

    wg-quick and openvpn run commands from the file as root, so it must be a
    plain file (not a link) owned by root or by this user, that only its owner
    can write, in a folder that strangers cannot swap files in."""
    if not isinstance(path, str) or not path:
        return False, "no path given"
    if not os.path.isabs(path):
        return False, "use the full path (it must start with /)"
    if any(ord(c) < 32 for c in path):
        return False, "the path has control characters"
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False, "file not found"
    except OSError as exc:
        return False, f"cannot read the file ({exc.strerror or 'error'})"
    if stat.S_ISLNK(st.st_mode):
        return False, "the path is a symbolic link; give the real file"
    if not stat.S_ISREG(st.st_mode):
        return False, "not a regular file"
    euid = os.geteuid() if euid is None else euid
    if st.st_uid not in (0, euid):
        return False, "the file is owned by another user"
    if st.st_mode & 0o022:
        return False, "group or others can write the file (fix: chmod 600)"
    if st.st_size > MAX_CONFIG_BYTES:
        return False, "the file is too large to be a VPN config"
    try:
        pst = os.stat(os.path.dirname(path))
    except OSError:
        return False, "cannot check the folder of the file"
    if pst.st_mode & 0o002 and not pst.st_mode & stat.S_ISVTX:
        return False, "anyone can write the folder of the file"
    return True, ""


def _split_host_port(value):
    """'host:port' or '[v6]:port' -> (host, port), else (None, None)."""
    value = value.strip()
    if value.startswith("["):
        match = re.match(r"^\[([^\]]+)\]:(\d{1,5})$", value)
        if match and 0 < int(match.group(2)) < 65536:
            return match.group(1), int(match.group(2))
        return None, None
    if value.count(":") == 1:
        host, port = value.rsplit(":", 1)
        if host and port.isdigit() and 0 < int(port) < 65536:
            return host, int(port)
    return None, None


def _wg_settings(text):
    """(key in lower case, value, line) for each `Key = Value` line of a
    WireGuard config. Like wg, everything after '#' is a comment."""
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if "=" in line:
            key, value = line.split("=", 1)
            yield key.strip().lower(), value.strip(), line


_INLINE_RE = re.compile(r"^<([A-Za-z0-9_-]{1,40})>$")


def _ovpn_directives(text):
    """Each OpenVPN config line as (directive in lower case, [arguments], line).
    Like openvpn: a word that starts with '#' or ';' starts a comment, and a
    leading '--' on the directive is allowed. Inline files (<ca>...</ca>,
    <key>...</key>) are skipped; <connection> blocks are read."""
    skip_until = None
    for raw in (text or "").splitlines():
        stripped = raw.strip()
        if skip_until:
            if stripped.lower() == skip_until:
                skip_until = None
            continue
        inline = _INLINE_RE.match(stripped)
        if inline and inline.group(1).lower() != "connection":
            skip_until = f"</{inline.group(1).lower()}>"
            continue
        words = []
        for word in raw.split():
            if word.startswith(("#", ";")):
                break
            words.append(word)
        if words:
            key = words[0].lower()
            yield (key[2:] if key.startswith("--") else key), words[1:], " ".join(words)


def parse_wireguard(text):
    """Endpoints of a WireGuard config: [(host, port, 'udp')]."""
    endpoints = []
    for key, value, _line in _wg_settings(text):
        if key == "endpoint":
            host, port = _split_host_port(value)
            if host:
                endpoints.append((host, port, "udp"))
    return endpoints


def _port(word):
    return int(word) if word.isdigit() and 0 < int(word) < 65536 else None


def parse_openvpn(text):
    """Remotes of an OpenVPN config: [(host, port, 'udp'|'tcp')]."""
    directives = list(_ovpn_directives(text))
    proto, port = "udp", 1194
    for key, args, _line in directives:
        if key == "proto" and args:
            proto = "tcp" if args[0].lower().startswith("tcp") else "udp"
        elif key in ("port", "rport") and args and _port(args[0]):
            port = _port(args[0])
    remotes = []
    for key, args, _line in directives:
        if key != "remote" or not args:
            continue
        r_port = port
        if len(args) > 1:
            r_port = _port(args[1])
            if r_port is None:
                continue
        r_proto = proto
        if len(args) > 2:
            r_proto = "tcp" if args[2].lower().startswith("tcp") else "udp"
        remotes.append((args[0], r_port, r_proto))
    return remotes


def openvpn_device(text):
    """The `dev` of an OpenVPN config: ('tun'|'tap', exact name or None)."""
    dev = next((args[0] for key, args, _l in _ovpn_directives(text) if key == "dev" and args), "tun")
    kind = "tap" if dev.lower().startswith("tap") else "tun"
    exact = dev if dev.lower() not in ("tun", "tap") and IFACE_RE.match(dev) else None
    return kind, exact


def hook_lines(kind, text):
    """Lines of a config that make wg-quick/openvpn run commands, for a warning."""
    found = []
    if kind == "wireguard":
        found = [line for key, _value, line in _wg_settings(text) if key in _WG_HOOKS]
    elif kind == "openvpn":
        for key, args, line in _ovpn_directives(text):
            if key in _OVPN_HOOKS or (key == "script-security" and args and args[0] not in ("0", "1")):
                found.append(line)
    return [line[:120] for line in found]


# ─── Safe JSON files (book and state) ──────────────────────────────────────

def _read_owned_json(path, euid=None):
    """JSON from a file only this user (or root) controls, else {}."""
    try:
        st = os.lstat(path)
    except OSError:
        return {}
    euid = os.geteuid() if euid is None else euid
    if (not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, euid)
            or st.st_mode & 0o022 or st.st_size > MAX_BOOK_BYTES):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_private_json(path, data):
    """Write JSON in one step with mode 0600. Raises VpnError."""
    folder = os.path.dirname(path) or "."
    tmp = f"{path}.tmp"
    try:
        os.makedirs(folder, exist_ok=True, mode=0o700)
        try:
            os.unlink(tmp)              # never write through a file someone left there
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1)
        os.replace(tmp, path)
    except OSError as exc:
        raise VpnError(f"cannot write {path}: {exc.strerror or type(exc).__name__}") from exc


class ServerBook:
    """The list of VPN servers, kept in vpn.json (mode 0600)."""

    def __init__(self, path):
        self.path = path

    @staticmethod
    def _valid(item):
        """An entry read back from disk has the same shape add() writes."""
        if not (isinstance(item, dict) and isinstance(item.get("name"), str)
                and NAME_RE.match(item["name"]) and item.get("type") in BACKENDS):
            return False
        if item["type"] == "nmcli":
            return isinstance(item.get("connection"), str) and bool(NM_ID_RE.match(item["connection"]))
        cfg = item.get("config")
        return isinstance(cfg, str) and os.path.isabs(cfg) and not any(ord(c) < 32 for c in cfg)

    def servers(self):
        data = _read_owned_json(self.path)
        return [item for item in data.get("servers") or [] if self._valid(item)][:MAX_SERVERS]

    def find(self, key):
        """A server by name or by 1-based number, or None."""
        servers = self.servers()
        if isinstance(key, str) and key.isdigit():
            index = int(key) - 1
            return servers[index] if 0 <= index < len(servers) else None
        return next((s for s in servers if s["name"] == key), None)

    def index_of(self, name):
        for index, server in enumerate(self.servers()):
            if server["name"] == name:
                return index
        return -1

    def add(self, name, kind, target, euid=None):
        """Validate and add a server. Returns (entry, warnings). Raises VpnError."""
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise VpnError("name: use 1-40 letters, digits, '.', '_' or '-'")
        if name.isdigit():
            raise VpnError("name: use at least one letter (a number means a position)")
        kind = (kind or "").lower()
        if kind not in BACKENDS:
            raise VpnError(f"type must be one of: {', '.join(BACKENDS)}")
        servers = self.servers()
        if any(s["name"] == name for s in servers):
            raise VpnError(f"a server named '{name}' already exists")
        if len(servers) >= MAX_SERVERS:
            raise VpnError(f"the book is full ({MAX_SERVERS} servers)")
        warnings = []
        if kind == "nmcli":
            if not isinstance(target, str) or not NM_ID_RE.match(target):
                raise VpnError("connection: give the NetworkManager connection name (nmcli connection show)")
            entry = {"name": name, "type": kind, "connection": target}
            warnings.append("the kill switch cannot find the server address of a NetworkManager "
                            "connection, so it may block the connect")
        else:
            ok, why = check_config_file(target, euid)
            if not ok:
                raise VpnError(f"config: {why}")
            text = System().read_text(target)
            if kind == "wireguard":
                iface = os.path.splitext(os.path.basename(target))[0]
                if not target.endswith(".conf") or not WG_IFACE_RE.match(iface):
                    raise VpnError("config: wg-quick needs a file named <interface>.conf with an "
                                   "interface name of 1-15 letters, digits or _=+.-")
                if not re.search(r"(?im)^[ \t]*\[Interface\][ \t]*(#.*)?$", text):
                    raise VpnError("config: this is not a WireGuard config (no [Interface] section)")
                ends = parse_wireguard(text)
            else:
                if not any(key in ("client", "remote") for key, _a, _l in _ovpn_directives(text)):
                    raise VpnError("config: this is not an OpenVPN client config (no 'client' or 'remote')")
                ends = parse_openvpn(text)
            entry = {"name": name, "type": kind, "config": target}
            if not ends:
                warnings.append("no server address found in the config; the kill switch cannot allow it")
            elif any(not _is_ip(host) for host, _p, _pr in ends):
                warnings.append("the config names the server by host name; with the kill switch on, "
                                "use the IP address so the connect does not need DNS")
            hooks = hook_lines(kind, text)
            if hooks:
                warnings.append("this config runs commands as root when it connects: "
                                + " | ".join(hooks[:3]))
        servers.append(entry)
        _write_private_json(self.path, {"servers": servers})
        return entry, warnings

    def remove(self, key):
        server = self.find(key)
        if server is None:
            raise VpnError(f"no server '{key}' in the book")
        servers = [s for s in self.servers() if s["name"] != server["name"]]
        _write_private_json(self.path, {"servers": servers})
        return server


# ─── Backends ──────────────────────────────────────────────────────────────

class _Backend:
    kind = ""

    def __init__(self, entry, system, state_dir):
        self.entry = entry
        self.name = entry["name"]
        self.sys = system
        self.state_dir = state_dir

    def _config_text(self):
        return self.sys.read_text(self.entry.get("config", ""))

    def _checked_config(self):
        ok, why = check_config_file(self.entry.get("config", ""), self.sys.geteuid())
        if not ok:
            raise VpnError(f"{self.name}: config refused: {why}")
        return self.entry["config"]

    def endpoints(self):
        return []

    def tunnel_rules(self):
        """Interface names the kill switch lets through for this server."""
        return []

    def iface(self):
        return None

    def is_up(self):
        return False

    def up(self, timeout):
        raise NotImplementedError

    def down(self):
        raise NotImplementedError

    def verify(self):
        return True, "no check for this type"


class WireGuardBackend(_Backend):
    kind = "wireguard"

    def iface(self):
        return os.path.splitext(os.path.basename(self.entry["config"]))[0]

    def endpoints(self):
        return parse_wireguard(self._config_text())

    def tunnel_rules(self):
        return [self.iface()]

    def is_up(self):
        rc, _out, _err = self.sys.run(["ip", "link", "show", "dev", self.iface()], timeout=5)
        return rc == 0

    def up(self, timeout):
        path = self._checked_config()
        if self.is_up():                      # left over from an earlier run
            self.sys.run(["wg-quick", "down", path], timeout=30)
        rc, out, err = self.sys.run(["wg-quick", "up", path], timeout=max(10, timeout))
        if rc != 0:
            raise VpnError(f"{self.name}: wg-quick up failed: {_tail(err or out) or f'exit {rc}'}")

    def down(self):
        if not self.is_up():
            return
        rc, out, err = self.sys.run(["wg-quick", "down", self.entry["config"]], timeout=30)
        if rc != 0:
            raise VpnError(f"{self.name}: wg-quick down failed: {_tail(err or out) or f'exit {rc}'}")

    def verify(self):
        rc, out, err = self.sys.run(["wg", "show", self.iface(), "latest-handshakes"], timeout=5)
        if rc != 0:
            return False, f"interface {self.iface()} is not up ({_tail(err) or f'exit {rc}'})"
        now = self.sys.now()
        stamps = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                stamps.append(int(parts[1]))
        fresh = [ts for ts in stamps if ts > 0 and now - ts <= HANDSHAKE_MAX_AGE]
        if fresh:
            return True, f"handshake {int(now - max(fresh))} s ago"
        if any(ts > 0 for ts in stamps):
            return False, "the last handshake is older than 3 minutes"
        return False, "no handshake with the server (check the key, the endpoint and the firewall)"


class OpenVPNBackend(_Backend):
    kind = "openvpn"

    def _pidfile(self):
        return os.path.join(self.state_dir, f"openvpn-{self.name}.pid")

    def _pid(self):
        """PID of our running openvpn for this server, or None."""
        text = self.sys.read_text(self._pidfile(), limit=32).strip()
        if not text.isdigit():
            return None
        cmdline = self.sys.pid_cmdline(int(text))
        if cmdline and "openvpn" in cmdline and self.entry["config"] in cmdline:
            return int(text)
        return None

    def _dev(self):
        """(kind, interface name or None). A plain `dev tun` gets a fixed name
        from NetWatch (tunnw + 6 hex digits), so the kill switch and the checks
        use this one interface, not every tun device on the machine."""
        kind, exact = openvpn_device(self._config_text())
        if exact:
            return kind, exact
        if kind == "tun":
            return kind, "tunnw" + hashlib.sha256(self.name.encode()).hexdigest()[:6]
        return kind, None

    def endpoints(self):
        return parse_openvpn(self._config_text())

    def tunnel_rules(self):
        kind, name = self._dev()
        return [name] if name else [f"{kind}+"]

    def iface(self):
        _kind, name = self._dev()
        if name:
            rc, _out, _err = self.sys.run(["ip", "link", "show", "dev", name], timeout=5)
            return name if rc == 0 else None
        rc, out, _err = self.sys.run(["ip", "-o", "link", "show", "type", "tun"], timeout=5)
        if rc == 0:
            for line in out.splitlines():
                match = re.match(r"^\d+:\s+([^:@\s]+)", line)
                if match:
                    return match.group(1)
        return None

    def is_up(self):
        return self._pid() is not None

    def up(self, timeout):
        path = self._checked_config()
        if self.is_up():
            self.down()
        try:
            os.makedirs(self.state_dir, exist_ok=True, mode=0o700)
        except OSError:
            pass
        argv = ["openvpn", "--config", path]
        kind, name = self._dev()
        if name and openvpn_device(self._config_text())[1] is None:
            argv += ["--dev", name]                 # after --config, so it wins
        argv += ["--daemon", f"netwatch-{self.name}", "--writepid", self._pidfile()]
        rc, out, err = self.sys.run(argv, timeout=30)
        if rc != 0:
            raise VpnError(f"{self.name}: openvpn failed to start: {_tail(err or out) or f'exit {rc}'}")
        started = self.sys.now()
        deadline = started + max(5, timeout)
        try:
            while self.sys.now() < deadline:
                if self._pid() is None:
                    if self.sys.now() - started < 5:      # the pid file appears a moment later
                        self.sys.sleep(1)
                        continue
                    raise VpnError(f"{self.name}: openvpn stopped while connecting "
                                   f"(see the system log: journalctl -t netwatch-{self.name})")
                ok, _detail = self.verify()
                if ok:
                    return
                self.sys.sleep(1)
            raise VpnError(f"{self.name}: no tunnel after {int(timeout)} s (wrong key or server down?)")
        except BaseException:
            self.down()                 # never leave a daemon retrying in the background
            raise

    def down(self):
        pid = self._pid()
        if pid is None:
            return
        try:
            self.sys.kill(pid, signal.SIGTERM)
        except OSError:
            return
        for _ in range(20):
            if self.sys.pid_cmdline(pid) is None:
                break
            self.sys.sleep(0.5)
        else:
            try:
                self.sys.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    def verify(self):
        if self._pid() is None:
            return False, "openvpn is not running"
        dev = self.iface()
        if dev:
            return True, f"tunnel {dev} is up"
        return False, "no tunnel interface yet"


class NmcliBackend(_Backend):
    kind = "nmcli"

    def _id(self):
        return self.entry["connection"]

    def iface(self):
        rc, out, _err = self.sys.run(["nmcli", "-g", "GENERAL.DEVICES", "connection", "show",
                                      "id", self._id()], timeout=10)
        dev = out.strip().split(",")[0].strip() if rc == 0 else ""
        return dev if IFACE_RE.match(dev or "") else None

    def tunnel_rules(self):
        return ["tun+", "wg+"]

    def is_up(self):
        rc, out, _err = self.sys.run(["nmcli", "-g", "GENERAL.STATE", "connection", "show",
                                      "id", self._id()], timeout=10)
        return rc == 0 and "activated" in out.lower()

    def up(self, timeout):
        wait = str(int(max(10, timeout)))
        rc, out, err = self.sys.run(["nmcli", "--wait", wait, "connection", "up", "id", self._id()],
                                    timeout=max(15, timeout + 10))
        if rc != 0:
            raise VpnError(f"{self.name}: nmcli failed: {_tail(err or out) or f'exit {rc}'}")

    def down(self):
        if self.is_up():
            self.sys.run(["nmcli", "connection", "down", "id", self._id()], timeout=30)

    def verify(self):
        if self.is_up():
            return True, "NetworkManager reports the connection is activated"
        return False, "NetworkManager reports the connection is not activated"


_BACKEND_CLASSES = {"wireguard": WireGuardBackend, "openvpn": OpenVPNBackend, "nmcli": NmcliBackend}


def make_backend(entry, system, state_dir):
    return _BACKEND_CLASSES[entry["type"]](entry, system, state_dir)


# ─── Kill switch ───────────────────────────────────────────────────────────

class KillSwitch:
    """Fail-closed outbound filter: only VPN traffic leaves the box.

    One chain (NETWATCH-VPN) in iptables AND ip6tables, jumped to first from
    OUTPUT. Allowed: loopback; the VPN tunnel interfaces; replies to
    connections that OTHER machines opened to this one (SSH, the honeypots);
    the VPN server addresses on their ports; DHCP and IPv6 neighbour
    discovery; the LAN ranges you name. Everything else is rejected.

    Not allowed on purpose:
      - connections this machine opened before the switch went on (they
        would keep flowing outside the VPN);
      - DNS (53, 853) to the LAN and to IPv6 link-local addresses, so the
        router cannot see your lookups. Use allow_lan_dns=True if your VPN
        config sets no DNS server.
    Covers this machine's own traffic only (OUTPUT), not traffic it forwards
    for Docker containers, VMs or other devices. It stays in place when
    NetWatch exits: remove it with `netwatch vpn reset`."""

    def __init__(self, system):
        self.sys = system

    def _tools(self):
        return [(tool, fam) for tool, fam in (("iptables", 4), ("ip6tables", 6)) if self.sys.which(tool)]

    def _ipt(self, tool, *args):
        return self.sys.run([tool, "-w", "5", *args], timeout=20)

    @staticmethod
    def rules(family, tunnels, endpoints, lan, allow_lan_dns=False):
        """The rules for one address family, in order, as argument lists for -A."""
        rules = [["-o", "lo", "-j", "ACCEPT"]]
        for dev in sorted(set(tunnels)):
            rules.append(["-o", dev, "-j", "ACCEPT"])
        # Replies only (--ctdir REPLY): inbound sessions keep working, but an
        # outbound connection opened before the switch is cut, not leaked.
        rules.append(["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "--ctdir", "REPLY",
                      "-j", "ACCEPT"])
        for ip, port, proto in sorted(set(endpoints)):
            if ipaddress.ip_address(ip).version == family:
                rules.append(["-d", ip, "-p", proto, "--dport", str(port), "-j", "ACCEPT"])
        local = [str(net) for net in lan if net.version == family]
        if family == 4:
            rules.append(["-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"])
        else:
            for icmp_type in ("135", "136"):          # neighbour solicitation / advertisement
                rules.append(["-p", "ipv6-icmp", "--icmpv6-type", icmp_type, "-j", "ACCEPT"])
            local = ["fe80::/10", "ff02::/16"] + local
        if not allow_lan_dns:
            for net in local:
                if not net.startswith("ff02"):
                    rules += [["-d", net, "-p", "udp", "--dport", "53", "-j", "REJECT"],
                              ["-d", net, "-p", "tcp", "--dport", "53", "-j", "REJECT"],
                              ["-d", net, "-p", "tcp", "--dport", "853", "-j", "REJECT"]]
        for net in local:
            rules.append(["-d", net, "-j", "ACCEPT"])
        rules.append(["-j", "REJECT"])
        return rules

    def _hook(self, tool, chain):
        """Put the jump to `chain` at the top of OUTPUT (once)."""
        if self._ipt(tool, "-C", "OUTPUT", "-j", chain)[0] == 0:
            return
        rc, _out, err = self._ipt(tool, "-I", "OUTPUT", "1", "-j", chain)
        if rc != 0:
            raise VpnError(f"{tool}: cannot switch the kill switch on: {_tail(err) or f'exit {rc}'}")

    def _unhook(self, tool, chain):
        for _ in range(10):
            if self._ipt(tool, "-D", "OUTPUT", "-j", chain)[0] != 0:
                break

    def _drop(self, tool, chain):
        self._unhook(tool, chain)
        self._ipt(tool, "-F", chain)
        self._ipt(tool, "-X", chain)

    def _build(self, tool, chain, rules):
        """Create `chain` with `rules`. On failure remove it and raise."""
        self._ipt(tool, "-N", chain)
        rc, _out, err = self._ipt(tool, "-F", chain)
        if rc != 0:
            self._drop(tool, chain)
            raise VpnError(f"{tool}: cannot prepare the chain: {_tail(err) or f'exit {rc}'}")
        for rule in rules:
            rc, _out, err = self._ipt(tool, "-A", chain, *rule)
            if rc != 0:
                self._drop(tool, chain)
                raise VpnError(f"{tool}: rule {' '.join(rule)} failed: {_tail(err) or f'exit {rc}'}")

    def enable(self, tunnels, endpoints, lan, allow_lan_dns=False):
        """Switch the kill switch on, or replace its rules. Returns warnings.
        Raises VpnError.

        tunnels:   interface names or wildcards ('wg0', 'tun+')
        endpoints: [(ip, port, proto)] resolved VPN server addresses
        lan:       [ipaddress network] ranges to keep reachable

        First time: the chain is built, then the jump goes in. Replacing: the
        new rules go in a second chain, its jump goes in first, then the old
        chain comes out. Either way a complete rule set is always in place:
        nothing leaks while the rules change, and if the new rules fail the
        old ones stay."""
        tools = self._tools()
        if not any(fam == 4 for _t, fam in tools):
            raise VpnError("iptables is not installed")
        for dev in tunnels:
            if not IFACE_RE.match(dev):
                raise VpnError(f"bad interface name for the kill switch: {dev!r}")
        warnings = []
        if not any(fam == 6 for _t, fam in tools):
            warnings.append("ip6tables is not installed: IPv6 traffic is NOT blocked")
        fresh = []
        for tool, fam in tools:
            rules = self.rules(fam, tunnels, endpoints, lan, allow_lan_dns)
            self._drop(tool, CHAIN_NEW)                     # left over from an interrupted change
            if self._ipt(tool, "-S", CHAIN)[0] != 0:        # first time for this family
                try:
                    self._build(tool, CHAIN, rules)
                except VpnError:
                    self.disable()
                    raise
                fresh.append(tool)
                continue
            try:
                self._build(tool, CHAIN_NEW, rules)
            except VpnError as exc:
                raise VpnError(f"{exc} (the kill switch keeps its old rules)") from exc
            self._hook(tool, CHAIN_NEW)
            self._unhook(tool, CHAIN)
            self._ipt(tool, "-F", CHAIN)
            self._ipt(tool, "-X", CHAIN)
            rc, _out, err = self._ipt(tool, "-E", CHAIN_NEW, CHAIN)
            if rc != 0:     # still protected by the new chain under its temporary name
                raise VpnError(f"{tool}: cannot rename {CHAIN_NEW}: {_tail(err) or f'exit {rc}'}")
        for tool in fresh:              # jumps last, after every family is complete
            try:
                self._hook(tool, CHAIN)
            except VpnError:
                self.disable()
                raise
        return warnings

    def disable(self):
        """Remove the jumps and the chains from both tools. Never raises."""
        for tool, _fam in self._tools():
            for chain in (CHAIN, CHAIN_NEW):
                self._drop(tool, chain)

    def active(self):
        """True / False, or None when it cannot be checked (not root:
        iptables exits 4, "Permission denied (you must be root)")."""
        unknown = False
        for tool, _fam in self._tools():
            for chain in (CHAIN, CHAIN_NEW):
                rc = self._ipt(tool, "-C", "OUTPUT", "-j", chain)[0]
                if rc == 0:
                    return True
                unknown = unknown or rc not in (1, 2)
        return None if unknown else False


def parse_lan(text):
    """'192.168.1.0/24, fd00::/8' -> [ip_network]. Raises VpnError."""
    nets = []
    for item in re.split(r"[,\s]+", (text or "").strip()):
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise VpnError(f"not a network range: {item}") from exc
        cgnat = net.version == 4 and net.subnet_of(ipaddress.ip_network("100.64.0.0/10"))
        if not (net.is_private or net.is_link_local or cgnat):
            raise VpnError(f"{item} is not a private range; the kill switch only opens private LAN ranges")
        if net.prefixlen < (8 if net.version == 4 else 7):
            raise VpnError(f"{item} is too large")
        nets.append(net)
    return nets


# ─── Leak checks ───────────────────────────────────────────────────────────

def nameservers(system):
    """The DNS servers in use. Uses resolvectl when resolv.conf only has the
    local stub (127.0.0.53)."""
    servers = []
    for line in system.read_text("/etc/resolv.conf", limit=16384).splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver" and _clean_ip(parts[1].split("%")[0]):
            servers.append(_clean_ip(parts[1].split("%")[0]))
    if servers and all(ipaddress.ip_address(s).is_loopback for s in servers):
        rc, out, _err = system.run(["resolvectl", "dns"], timeout=5)
        if rc == 0:
            found = []
            for token in re.split(r"[\s,]+", out):
                ip = _clean_ip(token.split("%")[0].split("#")[0])
                if ip and not ipaddress.ip_address(ip).is_loopback and ip not in found:
                    found.append(ip)
            if found:
                return found
    return servers


def dns_leaks(system, tunnel_iface):
    """[(server, interface)] for DNS servers NOT reached through the tunnel."""
    leaks = []
    for ns in nameservers(system):
        if ipaddress.ip_address(ns).is_loopback:
            continue
        rc, out, _err = system.run(["ip", "route", "get", ns], timeout=5)
        match = re.search(r"\bdev\s+(\S+)", out) if rc == 0 else None
        dev = match.group(1) if match else "?"
        if dev != tunnel_iface:
            leaks.append((ns, dev))
    return leaks


def public_ips(fetch):
    """(IPv4 or None, IPv6 or None) as the internet sees this box."""
    v4 = _clean_ip(fetch(IPV4_URL))
    v6 = _clean_ip(fetch(IPV6_URL))
    if v4 and ipaddress.ip_address(v4).version != 4:
        v4 = None
    if v6 and ipaddress.ip_address(v6).version != 6:
        v6 = None
    return v4, v6


# ─── Controller ────────────────────────────────────────────────────────────

class VpnController:
    """Connect, check, rotate and protect. Thread-safe.

    status() never runs a command and never waits, so a screen can call it on
    every frame."""

    def __init__(self, book_path, state_path, *, system=None, fetch=None, log=None,
                 connect_timeout=30, failover=3):
        self.book = ServerBook(book_path)
        self.state_path = state_path
        self.state_dir = os.path.join(os.path.dirname(state_path) or ".", "vpn-run")
        self.sys = system or System()
        self.fetch = fetch or (lambda url: None)
        self.log = log or (lambda msg: None)
        self.connect_timeout = connect_timeout
        self.failover = max(1, int(failover))
        self.killswitch = KillSwitch(self.sys)
        self._lock = threading.RLock()
        self._status = {"current": None, "busy": "", "killswitch": False,
                        "last_error": "", "warnings": [], "checked": False,
                        "servers": len(self.book.servers())}

    # status ------------------------------------------------------------
    def status(self):
        """A copy of the cached state. Runs no command and reads no file."""
        return dict(self._status)

    def _set(self, **changes):
        new = dict(self._status)
        new.update(changes)
        self._status = new

    def _state(self):
        return _read_owned_json(self.state_path)

    def _save_state(self, **changes):
        state = self._state()
        state.update(changes)
        try:
            _write_private_json(self.state_path, state)
        except VpnError as exc:
            self.log(f"could not save VPN state: {exc}")

    # discovery ---------------------------------------------------------
    def refresh(self):
        """Find out which server is up and whether the kill switch is on
        (after a restart of NetWatch). Runs commands: call from a thread."""
        with self._lock:
            current = None
            state = self._state()
            for entry in self.book.servers():
                try:
                    backend = make_backend(entry, self.sys, self.state_dir)
                    if backend.is_up():
                        since = state.get("since") if state.get("last") == entry["name"] else None
                        current = {"name": entry["name"], "type": entry["type"], "since": since,
                                   "public_v4": None, "public_v6": None, "iface": backend.iface(),
                                   "found_running": True}
                        break
                except Exception:          # one broken entry must not stop the scan
                    continue
            self._set(current=current, killswitch=self.killswitch.active(), checked=True,
                      servers=len(self.book.servers()))
            return self.status()

    # server book -------------------------------------------------------
    def add_server(self, name, kind, target):
        """Add a server. Returns (entry, warnings). With the kill switch on,
        its rules are replaced so the new server can connect."""
        with self._lock:
            entry, warnings = self.book.add(name, kind, target, self.sys.geteuid())
            self._set(servers=len(self.book.servers()))
            warnings += self._reapply_killswitch()
            return entry, warnings

    def remove_server(self, key):
        with self._lock:
            server = self.book.find(str(key))
            current = (self._status.get("current") or {}).get("name")
            if server is not None and server["name"] == current:
                raise VpnError(f"{current} is connected; disconnect first (vpn down)")
            removed = self.book.remove(str(key))
            self._set(servers=len(self.book.servers()))
            if self.book.servers():
                self._reapply_killswitch()
            return removed

    def _reapply_killswitch(self):
        """Rebuild the kill switch with the saved options if it is on."""
        if not self.killswitch.active():
            return []
        state = self._state()
        try:
            lan = parse_lan(",".join(state.get("ks_lan") or []))
        except VpnError:
            lan = []
        return self.killswitch_on(lan, bool(state.get("ks_dns")))

    # connect -----------------------------------------------------------
    def _any_up(self):
        for entry in self.book.servers():
            try:
                if make_backend(entry, self.sys, self.state_dir).is_up():
                    return True
            except Exception:
                continue
        return False

    def _baseline(self):
        """Public IPs without the VPN, captured when nothing is connected and kept."""
        state = self._state()
        if (self._status.get("current") is None and not self.killswitch.active()
                and not self._any_up()):
            v4, v6 = public_ips(self.fetch)
            if v4 or v6:
                self._save_state(baseline_v4=v4, baseline_v6=v6)
                return v4, v6
        return state.get("baseline_v4"), state.get("baseline_v6")

    def _connect_entry(self, entry):
        backend = make_backend(entry, self.sys, self.state_dir)
        self._set(busy=f"connecting to {entry['name']}")
        try:
            backend.up(self.connect_timeout)
            v4 = v6 = None
            ok, detail = False, ""
            deadline = self.sys.now() + self.connect_timeout
            while True:
                # Traffic starts the WireGuard handshake, so fetch first, then verify.
                v4, v6 = public_ips(self.fetch)
                ok, detail = backend.verify()
                if ok and (v4 or v6):
                    break
                if self.sys.now() >= deadline:
                    break
                self.sys.sleep(2)
            if not ok:
                raise VpnError(f"{entry['name']}: {detail}")
            if not (v4 or v6):
                raise VpnError(f"{entry['name']}: connected, but no internet through the VPN")
        except BaseException:
            try:
                backend.down()
            except Exception:
                pass
            raise
        return backend, v4, v6

    def _leak_report(self, backend, v4, v6, base_v4, base_v6):
        warnings = []
        if v4 and base_v4 and v4 == base_v4:
            warnings.append(f"LEAK: your public IPv4 is still {v4} (traffic does not use the VPN)")
        if v6 and base_v6 and v6 == base_v6:
            warnings.append(f"LEAK: your public IPv6 is still {v6} (the VPN does not cover IPv6; "
                            "turn on the kill switch or disable IPv6)")
        iface = backend.iface()
        if iface:
            for ns, dev in dns_leaks(self.sys, iface):
                if dev == "?":
                    warnings.append(f"DNS: cannot tell which way DNS server {ns} is reached")
                else:
                    warnings.append(f"DNS LEAK RISK: DNS server {ns} is reached through {dev}, not "
                                    f"the VPN; queries sent to it bypass the VPN")
        return warnings

    def connect(self, key):
        """Connect to one server (by name or number). Returns the status."""
        with self._lock:
            entry = self.book.find(str(key))
            if entry is None:
                raise VpnError(f"no server '{key}' in the book (see: vpn list)")
            return self._switch_to([entry])

    def rotate(self, failover=None):
        """Connect to the next server in the book, trying up to `failover`
        servers. Used by `vpn next` and by Pro auto-rotation."""
        with self._lock:
            servers = self.book.servers()
            if len(servers) < 2:
                raise VpnError("add at least two servers to rotate (vpn add ...)")
            cur = (self._status.get("current") or {}).get("name") or self._state().get("last")
            start = (self.book.index_of(cur) + 1) % len(servers) if cur else 0
            tries = min(len(servers), failover or self.failover)
            order = [servers[(start + i) % len(servers)] for i in range(len(servers))]
            order = [s for s in order if s["name"] != cur][:tries] or order[:tries]
            return self._switch_to(order)

    def _switch_to(self, candidates):
        base_v4, base_v6 = self._baseline()
        errors = []
        try:
            self._down_current()
            for entry in candidates:
                try:
                    backend, v4, v6 = self._connect_entry(entry)
                except VpnError as exc:
                    errors.append(str(exc))
                    self.log(f"VPN: {exc}")
                    continue
                warnings = self._leak_report(backend, v4, v6, base_v4, base_v6)
                now = self.sys.now()
                current = {"name": entry["name"], "type": entry["type"], "since": now,
                           "public_v4": v4, "public_v6": v6, "iface": backend.iface(),
                           "found_running": False}
                self._set(current=current, last_error="", warnings=warnings, busy="")
                self._save_state(last=entry["name"], since=now)
                return self.status()
            message = "; ".join(errors) or "no server to try"
            self._set(current=None, last_error=message, warnings=[], busy="")
            raise VpnError(message)
        finally:
            if self._status.get("busy"):         # an unexpected error: never leave "connecting"
                self._set(busy="")

    def _down_current(self):
        current = self._status.get("current")
        if not current:
            return
        entry = self.book.find(current["name"])
        if entry is not None:
            try:
                make_backend(entry, self.sys, self.state_dir).down()
            except VpnError as exc:
                self.log(f"VPN: {exc}")
        self._set(current=None)

    def disconnect(self):
        with self._lock:
            had = self._status.get("current")
            self._set(busy="disconnecting")
            try:
                self._down_current()
            finally:
                self._set(busy="")
            return had

    # kill switch -------------------------------------------------------
    def killswitch_on(self, lan=None, allow_lan_dns=False):
        """Resolve every server's address and switch the kill switch on.
        Returns warnings. Raises VpnError."""
        with self._lock:
            servers = self.book.servers()
            if not servers:
                raise VpnError("add a VPN server first; with an empty book the kill switch "
                               "would block all traffic")
            tunnels, endpoints, warnings = set(), set(), []
            for entry in servers:
                backend = make_backend(entry, self.sys, self.state_dir)
                tunnels.update(backend.tunnel_rules())
                ends = backend.endpoints()
                if not ends and entry["type"] != "nmcli":
                    warnings.append(f"{entry['name']}: no server address in its config")
                for host, port, proto in ends:
                    ips = [host] if _is_ip(host) else self.sys.resolve(host)
                    if not ips:
                        warnings.append(f"{entry['name']}: cannot resolve {host}; it will be blocked")
                    for ip in ips:
                        endpoints.add((str(ipaddress.ip_address(ip)), port, proto))
                    if not _is_ip(host) and ips:
                        warnings.append(f"{entry['name']}: {host} needs DNS to connect, and DNS is "
                                        "blocked outside the VPN; put its IP in the config")
                if entry["type"] == "nmcli":
                    warnings.append(f"{entry['name']}: NetworkManager server addresses are unknown; "
                                    "its connect will be blocked")
            warnings += self.killswitch.enable(sorted(tunnels), sorted(endpoints), list(lan or []),
                                               allow_lan_dns)
            self._set(killswitch=True)
            self._save_state(killswitch=True, ks_lan=[str(n) for n in lan or []],
                             ks_dns=bool(allow_lan_dns))
            return warnings

    def killswitch_off(self):
        with self._lock:
            self.killswitch.disable()
            still = self.killswitch.active()
            self._set(killswitch=still)
            if still is False:
                self._save_state(killswitch=False)
            return still is False

    def check(self):
        """Leak check of the current state. Runs commands and web requests."""
        with self._lock:
            current = self._status.get("current")
            state = self._state()
            v4, v6 = public_ips(self.fetch)
            result = {"public_v4": v4, "public_v6": v6, "warnings": []}
            if current:
                entry = self.book.find(current["name"])
                if entry is not None:
                    backend = make_backend(entry, self.sys, self.state_dir)
                    ok, detail = backend.verify()
                    if not ok:
                        result["warnings"].append(f"tunnel problem: {detail}")
                    result["warnings"] += self._leak_report(
                        backend, v4, v6, state.get("baseline_v4"), state.get("baseline_v6"))
                    updated = dict(current, public_v4=v4, public_v6=v6)
                    self._set(current=updated, warnings=result["warnings"])
            return result


# ─── proxychains files ─────────────────────────────────────────────────────

CHAIN_TYPES = ("strict", "dynamic", "random", "round_robin")
_PROXY_TYPES = {"socks4": "socks4", "socks5": "socks5", "http": "http"}


def build_proxychains(proxies, chain_type="strict", resolve=None, chain_len=None):
    """Text of a proxychains-ng config for the given hops. Returns (text, warnings).

    proxies: [{"type": "socks5", "host": "...", "port": 1080}, ...] in order.
    proxychains needs numeric addresses in [ProxyList], so host names are
    resolved here. HTTPS proxies (TLS to the proxy) are not supported by
    proxychains and are left out with a warning."""
    if chain_type not in CHAIN_TYPES:
        raise VpnError(f"chain type must be one of: {', '.join(CHAIN_TYPES)}")
    resolve = resolve or System().resolve
    entries, warnings = [], []
    for index, proxy in enumerate(proxies, 1):
        ptype = str(proxy.get("type", "")).lower()
        host = str(proxy.get("host", "")).strip().strip("[]")
        try:
            port = int(proxy.get("port", 0))
        except (TypeError, ValueError):
            port = 0
        if ptype not in _PROXY_TYPES:
            warnings.append(f"hop {index} ({ptype}://{host}): proxychains cannot use '{ptype}'; left out")
            continue
        if not 0 < port < 65536 or not host or any(c.isspace() or ord(c) < 32 for c in host):
            warnings.append(f"hop {index}: bad host or port; left out")
            continue
        ip = _clean_ip(host)
        if ip is None:
            found = resolve(host)
            if not found:
                warnings.append(f"hop {index}: cannot resolve {host}; left out")
                continue
            ip = found[0]
        entries.append(f"{_PROXY_TYPES[ptype]}\t{ip}\t{port}")
    if not entries:
        raise VpnError("no usable proxy hops (add some: proxy add socks5 127.0.0.1:9050)")
    lines = ["# Written by NetWatch (proxy chain). Edit with: proxy chain <type>",
             f"{chain_type}_chain"]
    if chain_type in ("random", "round_robin"):
        length = chain_len or min(2, len(entries))
        lines.append(f"chain_len = {max(1, min(int(length), len(entries)))}")
    lines += ["quiet_mode", "proxy_dns", "remote_dns_subnet 224",
              "tcp_read_time_out 15000", "tcp_connect_time_out 8000", "", "[ProxyList]"]
    lines += entries
    return "\n".join(lines) + "\n", warnings


def write_text_private(path, text):
    """Write a text file in one step with mode 0600. Raises VpnError."""
    folder = os.path.dirname(path) or "."
    tmp = f"{path}.tmp"
    try:
        os.makedirs(folder, exist_ok=True, mode=0o700)
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except OSError as exc:
        raise VpnError(f"cannot write {path}: {exc.strerror or type(exc).__name__}") from exc
