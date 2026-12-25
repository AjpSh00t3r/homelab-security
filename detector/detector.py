#!/usr/bin/env python3
"""rogue-ap-detector — watch for evil twins, deauth floods and karma APs.

Modes (chosen automatically, re-checked every 30s):
  monitor  — the ALFA (iface "wlalfa") in monitor mode, channel hopping, frames
             decoded by tshark. Detects: evil twins, deauth/disassoc floods,
             karma/MANA probe responders, BSSID spoofing with wrong security.
  scan     — no ALFA: NetworkManager's wifi scan on the Intel card. Detects
             evil twins only (deauth frames aren't visible in managed mode).
  blue     — no ALFA but `blue-mode on` (flag file $XDG_RUNTIME_DIR/homelab-blue-mode,
             Intel card released by NetworkManager): monitor mode on the Intel
             card ("blue_iface") instead. Full detection, but the laptop has no
             Wi-Fi until `blue-mode off`. The ALFA always wins if it is plugged in.

Alerts are appended to ~/.local/state/homelab/alerts.jsonl (shared with the
Lab Security bar pill and the homelab MCP server); high severity also raises a
critical desktop notification. Live status: ~/.local/state/homelab/detector.json.

Usage:
  detector.py              run (the systemd service does this)
  detector.py --learn      (re)learn your router's real BSSIDs from the current scan
  detector.py --selftest   feed synthetic frames through the rules, print alerts
Needs CAP_NET_ADMIN (monitor mode / channel hopping) + capture rights (wireshark group).
"""
from __future__ import annotations

import collections
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HOME = Path.home()
CONF_FILE = HOME / ".config/rogue-ap-detector/config.json"
STATE_DIR = HOME / ".local/state/homelab"
ALERTS_FILE = STATE_DIR / "alerts.jsonl"
STATUS_FILE = STATE_DIR / "detector.json"
# runtime dir = tmpfs, so a reboot always clears blue mode (NM re-manages the Intel card at boot)
CLEARED_FILE = STATE_DIR / "alerts-cleared"   # written by `homelab-status --clear-alerts`
BLUE_FLAG = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}") / "homelab-blue-mode"

DEFAULT_CONF = {
    "iface": "wlalfa",
    "blue_iface": "wlan0",          # Intel card, used for monitor only while `blue-mode on`
    "protected_ssids": [],          # empty = protect the network you are connected to (set on first run)
    # ssid -> {bssid: {"chan": int, "security": "WPA2"}}; learned via --learn / first start
    "known": {},
    "channels_24": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
    "channels_5": [36, 40, 44, 48, 149, 153, 157, 161, 165],
    "dwell": 0.35,                 # seconds per channel
    "protected_dwell": 1.5,        # extra time on your router's channels
    "deauth_window": 10,           # seconds
    "deauth_threshold": 10,        # frames per window aimed at a protected BSSID / its clients
    "deauth_flood_threshold": 60,  # frames per window, any BSSID (someone else being attacked)
    "karma_window": 60,
    "karma_ssids": 5,              # distinct SSIDs answered by one BSSID = karma/MANA
    "cooldown": 600,               # seconds before repeating the same alert
    "deauth_other_cooldown": 86400,  # neighbour AP kicking its own clients: at most once a day per AP
    "spoof_rssi_db": 12,           # deauth "from" an AP this many dB off its beacons = forged
    "spoof_seq_gap": 300,          # mgmt sequence jump vs the AP's own recent frames = forged
    "scan_interval": 3,            # seconds between scans in scan mode (no ALFA)
    "scan_settle": 5,              # wait after triggering a kernel scan before reading results
    "tshark_recycle": 1800,        # restart tshark this often (s) to keep memory flat
    "notify": True,
}

SUBTYPE = {0x0008: "beacon", 0x0005: "probe_resp", 0x000c: "deauth", 0x000a: "disassoc"}
FIELDS = ["frame.time_epoch", "wlan.fc.type_subtype", "wlan.bssid", "wlan.ta", "wlan.ra",
          "wlan.ssid", "wlan.ds.current_channel", "wlan_radio.channel", "radiotap.dbm_antsignal",
          "wlan.fixed.capabilities.privacy", "wlan.rsn.akms.type", "wlan.fixed.reason_code",
          "wlan.seq", "wlan.fc.retry"]
BPF = ("type mgt subtype beacon or type mgt subtype probe-resp or "
       "type mgt subtype deauth or type mgt subtype disassoc")

running = True


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def sh(cmd, timeout=15):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return subprocess.CompletedProcess(cmd, 1, "", str(e))


# ------------------------------------------------------------------ config
def load_conf() -> dict:
    conf = dict(DEFAULT_CONF)
    if CONF_FILE.exists():
        conf.update(json.loads(CONF_FILE.read_text()))
    else:
        save_conf(conf)
    return conf


def save_conf(conf: dict):
    CONF_FILE.parent.mkdir(parents=True, exist_ok=True)
    CONF_FILE.write_text(json.dumps(conf, indent=2) + "\n")


def split_nm(line):
    return [f.replace("\\:", ":") for f in re.split(r"(?<!\\):", line)]


def nm_scan(rescan=False) -> list[dict]:
    base = ["nmcli", "-t", "-f", "IN-USE,SSID,BSSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan"]
    out = sh(base + ["yes" if rescan else "no"], timeout=20).stdout
    if rescan and not out.strip():
        # NM may refuse a rescan from a non-session (system service) caller; use the cache
        out = sh(base + ["no"], timeout=10).stdout
    aps = []
    for line in out.splitlines():
        f = split_nm(line)
        if len(f) >= 6:
            aps.append({"in_use": f[0] == "*", "ssid": f[1], "bssid": f[2].lower(),
                        "chan": int(f[3] or 0), "signal": int(f[4] or 0),
                        "security": norm_sec(f[5])})
    return aps


def norm_sec(s: str) -> str:
    s = (s or "").upper()
    if not s or s in ("--", "OPEN"):
        return "OPEN"
    if "WPA3" in s or "SAE" in s:
        return "WPA3" if "WPA2" not in s else "WPA2/WPA3"
    if "802.1X" in s or "EAP" in s:
        return "ENTERPRISE"
    if "WPA" in s:
        return "WPA2"
    if "WEP" in s:
        return "WEP"
    return s


def oui4(bssid: str) -> str:
    return ":".join(bssid.split(":")[:4])


_own = {"ts": 0.0, "macs": frozenset()}


def own_macs() -> frozenset:
    """MACs of this machine's own interfaces (refreshed every 60s, so a replugged ALFA
    is picked up). Our own card can show up in scan results (e.g. NM listing the local
    device, or a hostapd we run ourselves) and must never be flagged as an evil twin."""
    now = time.time()
    if now - _own["ts"] > 60:
        macs = set()
        for dev in Path("/sys/class/net").iterdir():
            for f in ("address", "phys_port_id"):
                try:
                    m = (dev / f).read_text().strip().lower()
                except OSError:
                    continue
                if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", m) and m != "00:00:00:00:00:00":
                    macs.add(m)
        _own.update(ts=now, macs=frozenset(macs))
    return _own["macs"]


def learn(conf: dict, rescan=True) -> dict:
    """Learn each protected SSID's real BSSIDs from NetworkManager's scan: the AP
    we're connected to, plus same-SSID BSSIDs from the same router (matching first
    4 MAC octets and the same security). Never learns from the monitor feed, so a
    twin that's already running can't get itself whitelisted."""
    aps = nm_scan(rescan=rescan)
    if not conf["protected_ssids"]:
        cur = next((a for a in aps if a["in_use"] and a["ssid"]), None)
        if cur:
            conf["protected_ssids"] = [cur["ssid"]]
            log(f"learn: no protected networks configured; protecting the connected one ({cur['ssid']})")
    for ssid in conf["protected_ssids"]:
        anchor = next((a for a in aps if a["in_use"] and a["ssid"] == ssid), None)
        known = conf["known"].setdefault(ssid, {})
        if not anchor:
            log(f"learn: not connected to {ssid!r}; keeping {len(known)} known BSSIDs")
            continue
        for a in aps:
            if a["ssid"] == ssid and oui4(a["bssid"]) == oui4(anchor["bssid"]) and a["security"] == anchor["security"]:
                known[a["bssid"]] = {"chan": a["chan"], "security": a["security"]}
        log(f"learn: {ssid} -> {', '.join(f'{b} ch{v['chan']}' for b, v in known.items())}")
    save_conf(conf)
    return conf


# ------------------------------------------------------------------ alerts

DEMO_FLAG = HOME / ".config/homelab/demo-mode"


def demo_mask(msg: str, conf: dict, extra: dict | None = None) -> str:
    """Demo mode (~/.config/homelab/demo-mode): mask SSIDs and MACs in what is
    shown on screen (notifications). alerts.jsonl keeps the real values;
    homelab-status masks them on output with the same pseudonyms."""
    if not DEMO_FLAG.exists():
        return msg
    import hashlib
    protected = set(conf.get("protected_ssids") or [])
    ssids = set(protected)
    extra = extra or {}
    if extra.get("ssid"):
        ssids.add(extra["ssid"])
    ssids.update(extra.get("ssids") or [])
    for ssid in sorted((x for x in ssids if x), key=len, reverse=True):
        alias = "Home-WiFi" if ssid in protected else "WiFi-" + hashlib.sha1(ssid.encode()).hexdigest()[:4]
        msg = msg.replace(ssid, alias)
    return re.sub(r"\b([0-9a-fA-F]{2}[:-]){5}([0-9a-fA-F]{2})\b",
                  lambda m: "xx:xx:xx:xx:xx:" + m.group(2).lower(), msg)


class Alerter:
    def __init__(self, conf, path=ALERTS_FILE, dry=False):
        self.conf, self.path, self.dry = conf, path, dry
        self.last = {}
        self.emitted = []

    def __call__(self, kind, key, severity, msg, cooldown=None, **extra):
        now = time.time()
        # `homelab-status --clear-alerts` writes this file: forget cooldowns too, so a
        # repeat of an already-reported attack alerts again (e.g. a second demo take)
        try:
            cleared = CLEARED_FILE.stat().st_mtime
        except OSError:
            cleared = 0
        if cleared > getattr(self, "_cleared", 0):
            self._cleared = cleared
            self.last.clear()
        k = (kind, key)
        if now - self.last.get(k, 0) < (self.conf["cooldown"] if cooldown is None else cooldown):
            return
        self.last[k] = now
        rec = {"ts": int(now), "severity": severity, "msg": msg, "source": "rogue-ap", "kind": kind, **extra}
        self.emitted.append(rec)
        log(f"ALERT [{severity}] {msg}")
        if self.dry:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a") as fh:
            fh.write(json.dumps(rec) + "\n")
        if severity == "high" and self.conf.get("notify"):
            sh(["notify-send", "-u", "critical", "-a", "Rogue AP detector", "-i", "security-high",
                "Rogue AP detector", demo_mask(msg, self.conf, extra)], timeout=5)


# ------------------------------------------------------------------ rules
class Rules:
    def __init__(self, conf, alert):
        self.conf, self.alert = conf, alert
        self.protected = set(conf["protected_ssids"])
        self.known = {s: {b.lower(): v for b, v in d.items()} for s, d in conf["known"].items()}
        self.known_bssids = {b for d in self.known.values() for b in d}
        self.deauth = collections.defaultdict(collections.deque)   # key -> timestamps
        self.karma = collections.defaultdict(dict)                 # bssid -> {ssid: ts}
        self.seen_bssids = set()
        self.frames = 0
        self.ap_rssi = collections.defaultdict(lambda: collections.deque(maxlen=30))  # bssid -> beacon dBm
        self.ap_seq = {}           # ta -> (ts, seq) of its last non-beacon mgmt frame (probe-resp/deauth)
        self.last_deauth = {}      # ta -> (seq, ra): drop retransmissions of the same frame

    def _sec(self, privacy: str, akm: str) -> str:
        if privacy not in ("1", "True", "true"):
            return "OPEN"
        if not akm:
            return "WEP"
        akm = int(akm, 0)
        return {1: "ENTERPRISE", 2: "WPA2", 8: "WPA3", 6: "WPA2"}.get(akm, "WPA2")

    def prune(self):
        """Drop expired per-BSSID windows so long runs don't accumulate state."""
        now = time.time()
        for b in [b for b, seen in self.karma.items()
                  if not seen or now - max(seen.values()) > self.conf["karma_window"]]:
            del self.karma[b]
        for k in [k for k, q in self.deauth.items() if not q or now - q[-1] > self.conf["deauth_window"]]:
            del self.deauth[k]
        for k in [k for k, (t, _) in self.ap_seq.items() if now - t > 300]:
            del self.ap_seq[k]
            self.last_deauth.pop(k, None)
        if len(self.ap_rssi) > 5000:
            self.ap_rssi.clear()

    def frame(self, f: dict):
        self.frames += 1
        kind = f["kind"]
        if kind in ("beacon", "probe_resp"):
            self._ap_frame(f)
        elif kind in ("deauth", "disassoc"):
            self._deauth(f)

    def _ap_frame(self, f):
        bssid, ssid = f["bssid"], f["ssid"]
        if not bssid or bssid.lower() in own_macs():
            return
        self.seen_bssids.add(bssid)
        if f["ta"] in ("", bssid):
            try:
                self.ap_rssi[bssid].append(int(f["signal"]))
            except (TypeError, ValueError):
                pass
            if f["kind"] == "probe_resp" and f.get("seq"):
                self.ap_seq[bssid] = (f["ts"], int(f["seq"]))
        sec = self._sec(f["privacy"], f["akm"])
        chan = f["ds_chan"] or f["radio_chan"]

        if ssid in self.protected:
            known = self.known.get(ssid, {})
            if bssid not in known:
                why = []
                exp = {v["security"] for v in known.values()}
                if exp and sec not in exp and not (sec.startswith("WPA") and any(e.startswith("WPA") for e in exp)):
                    why.append(f"{sec} instead of {'/'.join(sorted(exp))}")
                if known and oui4(bssid) != oui4(next(iter(known))):
                    why.append("different vendor/router MAC")
                self.alert("evil_twin", bssid, "high",
                           f"Evil twin of {ssid}: {bssid} on ch{chan} ({f['signal']} dBm)"
                           + (f" — {', '.join(why)}" if why else " — unknown BSSID"),
                           ssid=ssid, bssid=bssid, chan=chan, security=sec, signal=f["signal"])
            else:
                k = known[bssid]
                if sec != k["security"] and not (sec.startswith("WPA") and k["security"].startswith("WPA")):
                    self.alert("bssid_spoof", bssid, "high",
                               f"Spoofed BSSID: {bssid} is advertising {ssid} as {sec} (real AP is {k['security']}) on ch{chan}",
                               ssid=ssid, bssid=bssid, chan=chan, security=sec)
                elif f["ds_chan"] and k.get("chan") and int(f["ds_chan"]) != int(k["chan"]):
                    self.alert("channel_change", bssid, "medium",
                               f"{ssid} ({bssid}) now advertises ch{f['ds_chan']} (learned ch{k['chan']}) — "
                               "router changed channel, or a cloned BSSID on another channel",
                               ssid=ssid, bssid=bssid, chan=f["ds_chan"])

        if f["kind"] == "probe_resp" and ssid:
            now = f["ts"]
            seen = self.karma[bssid]
            seen[ssid] = now
            for s, t in list(seen.items()):
                if now - t > self.conf["karma_window"]:
                    del seen[s]
            if len(seen) >= self.conf["karma_ssids"]:
                self.alert("karma", bssid, "high",
                           f"Karma/MANA AP: {bssid} answered probes for {len(seen)} different networks "
                           f"({', '.join(list(seen)[:5])}…) in {self.conf['karma_window']}s",
                           bssid=bssid, ssids=list(seen))

    def _forged(self, f) -> str | None:
        """Is a deauth that claims to come from an AP really from that AP?
        Returns a reason string if it looks forged, None if it looks genuine,
        "unknown" if we have nothing to compare against (no beacons heard)."""
        ta = f["ta"]
        rs = sorted(self.ap_rssi.get(ta) or [])
        if len(rs) < 5:
            return "unknown"
        why = []
        try:
            med, sig = rs[len(rs) // 2], int(f["signal"])
            if abs(sig - med) >= self.conf["spoof_rssi_db"]:
                why.append(f"signal {sig} dBm vs AP beacons {med} dBm")
        except (TypeError, ValueError):
            pass
        last = self.ap_seq.get(ta)
        # only compare within one channel dwell: while hopping we miss frames and the counter moves on
        if last and f.get("seq") and f["ts"] - last[0] < 1.0:
            gap = (int(f["seq"]) - last[1]) % 4096
            if self.conf["spoof_seq_gap"] < gap < 4096 - 50:
                why.append(f"sequence jump {last[1]}->{f['seq']}")
        return ", ".join(why) or None

    def _deauth(self, f):
        now, win = f["ts"], self.conf["deauth_window"]
        ta, ra = f["ta"], f["ra"]
        # a retransmission (retry bit, same seq to the same receiver) is the same deauth, not a new one
        if f.get("seq"):
            if f.get("retry") and self.last_deauth.get(ta) == (f["seq"], ra):
                return
            self.last_deauth[ta] = (f["seq"], ra)
        parties = {f["bssid"], ta, ra} - {"", None}
        targeted = parties & self.known_bssids
        key = next(iter(targeted)) if targeted else (f["bssid"] or ta)
        if not key:
            return
        from_ap = ta == (f["bssid"] or ta)          # transmitted "by" the AP rather than a client
        forged = self._forged(f) if from_ap else "unknown"
        if from_ap and f.get("seq"):
            if not forged:                          # only genuine frames advance the AP's own counter
                self.ap_seq[ta] = (now, int(f["seq"]))
        q = self.deauth[key]
        q.append(now)
        while q and now - q[0] > win:
            q.popleft()
        what = "Deauth" if f["kind"] == "deauth" else "Disassoc"
        broadcast = ra == "ff:ff:ff:ff:ff:ff"
        victim = "all clients (broadcast)" if broadcast or not ra else ra
        if targeted and len(q) >= self.conf["deauth_threshold"]:
            ssid = next((s for s, d in self.known.items() if key in d), "your network")
            if from_ap and forged is None and not broadcast:
                # your own router dropping one client (stale/roaming phone): note it, don't alarm
                self.alert("deauth_router", key, "medium",
                           f"{ssid} router disconnected {victim} {len(q)}x in {win}s, reason {f['reason'] or '?'} "
                           "(frames match the router — not an attack)",
                           cooldown=self.conf["deauth_other_cooldown"] // 4,
                           bssid=key, count=len(q), target=victim, reason=f["reason"])
                return
            proof = "" if forged in (None, "unknown") else f" — forged: {forged}"
            self.alert("deauth", key, "high",
                       f"{what} attack on {ssid}: {len(q)} frames in {win}s, target {victim}, reason {f['reason'] or '?'}{proof}",
                       bssid=key, count=len(q), target=victim, reason=f["reason"], forged=forged)
        elif not targeted and len(q) >= self.conf["deauth_flood_threshold"]:
            if from_ap and forged is None:
                self.alert("deauth_other", key, "medium",
                           f"{what} flood nearby from {key} to {victim}: {len(q)} frames in {win}s "
                           "(sent by that AP itself — misbehaving neighbour router, not an attack)",
                           cooldown=self.conf["deauth_other_cooldown"],
                           bssid=key, count=len(q), target=victim, forged=None)
            else:
                proof = "" if forged in (None, "unknown") else f" — forged: {forged}"
                self.alert("deauth_other", key, "medium",
                           f"{what} flood nearby against {key}: {len(q)} frames in {win}s (not your network){proof}",
                           bssid=key, count=len(q), target=victim, forged=forged)


# ------------------------------------------------------------------ tshark feed
def parse_line(line: str) -> dict | None:
    p = line.rstrip("\n").split("\t")
    if len(p) < len(FIELDS):
        p += [""] * (len(FIELDS) - len(p))
    try:
        st = int(p[1], 0)
    except ValueError:
        return None
    kind = SUBTYPE.get(st)
    if not kind:
        return None
    ssid = p[5]
    if ssid and re.fullmatch(r"(?:[0-9a-fA-F]{2})+", ssid):     # FT_BYTES comes out as hex
        try:
            ssid = bytes.fromhex(ssid).decode("utf-8", "replace")
        except ValueError:
            pass
    if ssid.startswith("<MISSING>") or ssid == "\\x00" * len(ssid):
        ssid = ""
    return {"ts": float(p[0] or time.time()), "kind": kind, "bssid": p[2].lower(), "ta": p[3].lower(),
            "ra": p[4].lower(), "ssid": ssid, "ds_chan": p[6], "radio_chan": p[7],
            "signal": p[8], "privacy": p[9], "akm": p[10], "reason": p[11],
            "seq": p[12], "retry": p[13] in ("1", "True", "true")}


class Monitor:
    def __init__(self, conf, rules):
        self.conf, self.rules, self.iface = conf, rules, conf["iface"]
        self.channel = None
        self.proc = None
        self.channels = list(conf["channels_24"]) + list(conf["channels_5"])
        self.priority = {int(v["chan"]) for d in conf["known"].values() for v in d.values() if v.get("chan")}

    def pick(self):
        """Which adapter to monitor on right now: the ALFA, else the Intel card in blue mode."""
        alfa, blue = self.conf["iface"], self.conf.get("blue_iface")
        if Path(f"/sys/class/net/{alfa}").exists():
            return alfa
        if blue and BLUE_FLAG.exists() and Path(f"/sys/class/net/{blue}").exists():
            return blue
        return None

    def available(self) -> bool:
        """Select an adapter (sets self.iface); False if none is usable."""
        iface = self.pick()
        if iface:
            self.iface = iface
        return iface is not None

    def still_valid(self) -> bool:
        return self.pick() == self.iface

    def set_mode(self, mode) -> bool:
        cmds = [["ip", "link", "set", self.iface, "down"],
                ["iw", "dev", self.iface, "set", "type", mode],
                ["ip", "link", "set", self.iface, "up"]]
        for c in cmds:
            r = sh(c)
            if r.returncode != 0:
                log(f"{' '.join(c)} failed: {r.stderr.strip()}")
                return False
        return True

    def hopper(self, proc):
        """Hop channels for as long as *this* tshark process lives (one hopper per spawn)."""
        bad = set()
        while running and proc.poll() is None:
            # protected networks' channels come from the live rules, so networks added
            # later (blue-mode trust) count too, and they are revisited every few hops
            # (a deauth burst lasts seconds; one 1.5 s visit per full sweep can miss it)
            self.priority = {int(v["chan"]) for d in self.rules.known.values()
                             for v in d.values() if v.get("chan")}
            others = [c for c in self.channels if c not in self.priority]
            seq = []
            for i, c in enumerate(others):
                if i % 4 == 0:
                    seq += sorted(self.priority)
                seq.append(c)
            for ch in seq:
                if not running or proc.poll() is not None:
                    return
                if not self.still_valid():   # blue-mode off / ALFA plugged in: hand back
                    proc.terminate()
                    return
                if ch in bad:
                    continue
                if sh(["iw", "dev", self.iface, "set", "channel", str(ch)], timeout=5).returncode != 0:
                    bad.add(ch)
                    continue
                self.channel = ch
                time.sleep(self.conf["protected_dwell"] if ch in self.priority else self.conf["dwell"])

    def _spawn(self):
        cmd = ["tshark", "-i", self.iface, "-l", "-n", "-Q", "-f", BPF, "-T", "fields",
               "-E", "separator=\t", "-E", "occurrence=f"]
        for fld in FIELDS:
            cmd += ["-e", fld]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        threading.Thread(target=self.hopper, args=(self.proc,), daemon=True).start()
        return self.proc

    def run(self, status):
        if not self.set_mode("monitor"):
            return False
        blue = self.iface != self.conf["iface"]
        log(f"monitor mode on {self.iface}{' (blue mode, Intel)' if blue else ''}; "
            f"hopping {len(self.channels)} channels (priority {sorted(self.priority)})")
        status.update(mode="blue" if blue else "monitor", iface=self.iface)
        fails = 0
        try:
            while running and self.still_valid():
                # tshark's memory creeps up the longer it runs, so recycle it on a
                # timer; detection state lives in self.rules and is kept.
                recycle = float(load_conf().get("tshark_recycle", DEFAULT_CONF["tshark_recycle"]))
                proc = self._spawn()
                started = time.time()
                timer = threading.Timer(recycle, lambda p=proc: p.poll() is None and p.terminate())
                timer.daemon = True
                timer.start()
                for line in proc.stdout:
                    if not running:
                        break
                    f = parse_line(line)
                    if f:
                        self.rules.frame(f)
                    status.update(channel=self.channel)
                timer.cancel()
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                err = proc.stderr.read().strip() if proc.stderr else ""
                ran = time.time() - started
                self.proc = None
                self.rules.prune()
                if not running or not self.still_valid():
                    break
                if ran >= recycle - 1:
                    fails = 0
                    status.data["tshark_recycles"] = status.data.get("tshark_recycles", 0) + 1
                    log(f"recycled tshark after {ran:.0f}s (frames so far {self.rules.frames})")
                    continue
                fails += 1
                log(f"tshark exited after {ran:.0f}s" + (f": {err[-300:]}" if err else ""))
                if fails >= 3:
                    return True      # let main() re-check the adapter / fall back
                time.sleep(2)
        finally:
            if self.proc and self.proc.poll() is None:
                self.proc.terminate()
            self.proc = None
            if Path(f"/sys/class/net/{self.iface}").exists():
                self.set_mode("managed")
                if blue:
                    log(f"{self.iface} back to managed (blue mode off)")
        return True


def scan_mode(conf, rules, status):
    """Fallback without the ALFA: run the evil-twin rules on NM scan results."""
    status.update(mode="scan", iface="Intel (NetworkManager)", channel=None)
    # NM refuses rescans from a system service, so its cache only refreshes every few
    # minutes. Trigger a kernel scan ourselves (CAP_NET_ADMIN); NM sees the results.
    iface = conf.get("blue_iface") or "wlan0"
    # Most passes scan only the protected networks' channels (a few hundred ms), so a
    # twin on the same channel shows up within seconds; every 4th pass sweeps everything.
    scan_mode.n = getattr(scan_mode, "n", 0) + 1
    chans = sorted({int(v["chan"]) for d in rules.known.values() for v in d.values() if v.get("chan")})
    freqs = [str(2484 if c == 14 else 2407 + 5 * c if c < 14 else 5000 + 5 * c) for c in chans]
    cmd = ["iw", "dev", iface, "scan", "trigger"]
    quick = bool(freqs) and scan_mode.n % 4
    if quick:
        cmd += ["freq", *freqs]
    if sh(cmd, timeout=5).returncode == 0:
        time.sleep(conf.get("scan_settle_quick", 1.5) if quick else conf.get("scan_settle", 5))
    for ap in nm_scan(rescan=True):
        rules.frame({"ts": time.time(), "kind": "beacon", "bssid": ap["bssid"], "ta": "", "ra": "",
                     "ssid": ap["ssid"], "ds_chan": str(ap["chan"]), "radio_chan": str(ap["chan"]),
                     "signal": f"{ap['signal']}%", "privacy": "0" if ap["security"] == "OPEN" else "1",
                     "akm": "" if ap["security"] in ("OPEN", "WEP") else
                            {"WPA3": "8", "ENTERPRISE": "1"}.get(ap["security"], "2"),
                     "reason": "", "seq": "", "retry": False})


# ------------------------------------------------------------------ status
class Status:
    def __init__(self, rules):
        self.rules = rules
        self.data = {"started": int(time.time()), "mode": "starting", "iface": None, "channel": None}
        self._last = 0

    def update(self, **kw):
        self.data.update(kw)
        now = time.time()
        if now - self._last < 3:
            return
        self._last = now
        self._maybe_reload()
        self.data.update(ts=int(now), frames=self.rules.frames, bssids_seen=len(self.rules.seen_bssids),
                         protected=sorted(self.rules.protected),
                         known_bssids=sorted(self.rules.known_bssids))
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = STATUS_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data))
        tmp.replace(STATUS_FILE)

    def _maybe_reload(self):
        """Pick up config edits (e.g. `detector.py --learn`) without a restart."""
        try:
            m = CONF_FILE.stat().st_mtime
        except OSError:
            return
        if getattr(self, "_conf_mtime", None) is None:
            self._conf_mtime = m
        elif m != self._conf_mtime:
            self._conf_mtime = m
            conf = load_conf()
            self.rules.alert.conf = conf
            self.rules.__init__(conf, self.rules.alert)
            log(f"config reloaded; protecting {conf['protected_ssids']}, known {sorted(self.rules.known_bssids)}")


# ------------------------------------------------------------------ main
def selftest():
    conf = dict(DEFAULT_CONF)
    conf["protected_ssids"] = ["HomeNet-Test"]
    conf["known"] = {"HomeNet-Test": {"02:aa:bb:cc:dd:01": {"chan": 44, "security": "WPA2"},
                                          "02:aa:bb:cc:dd:02": {"chan": 1, "security": "WPA2"}}}
    conf["notify"] = False
    alert = Alerter(conf, dry=True)
    rules = Rules(conf, alert)
    t = time.time()
    hexs = lambda s: s.encode().hex()
    L = lambda *a: "\t".join(str(x) for x in a)
    lines = [
        # real router, both bands: no alert
        L(t, "0x0008", "02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:01", "ff:ff:ff:ff:ff:ff", hexs("HomeNet-Test"), 44, 44, -55, 1, 2, ""),
        L(t, "0x0008", "02:aa:bb:cc:dd:02", "02:aa:bb:cc:dd:02", "ff:ff:ff:ff:ff:ff", hexs("HomeNet-Test"), 1, 1, -60, 1, 2, ""),
        # open twin from the ALFA (lab)
        L(t, "0x0008", "0a:66:77:88:99:aa", "0a:66:77:88:99:aa", "ff:ff:ff:ff:ff:ff", hexs("HomeNet-Test"), 6, 6, -30, 0, "", ""),
        # cloned BSSID but open
        L(t, "0x0008", "02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:01", "ff:ff:ff:ff:ff:ff", hexs("HomeNet-Test"), 44, 44, -40, 0, "", ""),
        # unrelated network: no alert
        L(t, "0x0008", "0e:11:22:33:44:66", "0e:11:22:33:44:66", "ff:ff:ff:ff:ff:ff", hexs("Neighbor-WiFi"), 1, 1, -70, 1, 2, ""),
    ]
    # more beacons so the router has an RSSI baseline (-55 dBm)
    lines += [L(t, "0x0008", "02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:01", "ff:ff:ff:ff:ff:ff", hexs("HomeNet-Test"), 44, 44, -55, 1, 2, "")] * 6
    # router genuinely kicking one stale phone: 4 deauths x (1 + 3 retries) — must stay quiet
    lines += [L(t + i * 0.01, "0x000c", "02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:01", "02:77:00:00:00:01", "", 44, 44, -56, "", "", 6,
                100 + i // 4, i % 4 != 0) for i in range(16)]
    # neighbour AP spamming its own absent client: genuine flood -> one medium, then daily cooldown
    lines += [L(t, "0x0008", "0e:11:22:33:44:77", "0e:11:22:33:44:77", "ff:ff:ff:ff:ff:ff", hexs("Other-WiFi"), 161, 161, -76, 1, 2, "")] * 6
    lines += [L(t + 1 + i * 0.005, "0x000c", "0e:11:22:33:44:77", "0e:11:22:33:44:77", "02:88:00:00:00:02", "", 161, 161, -77, "", "", 7,
                (500 + i) % 4096, False) for i in range(70)]
    # forged unicast deauth burst against the router (attacker at -30 dBm, own seq counter)
    lines += [L(t + 2 + i * 0.1, "0x000c", "02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:01", "02:77:00:00:00:03", "", 44, 44, -30, "", "", 7,
                3000 + i, False) for i in range(12)]
    # karma: one BSSID answering 6 different SSIDs
    lines += [L(t + i, "0x0005", "02:11:22:33:44:55", "02:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", hexs(s), 6, 6, -45, 0, "", "")
              for i, s in enumerate(["Starbucks", "attwifi", "xfinitywifi", "HomeNet", "Airport_Free", "Hilton"])]
    # a few stray deauths elsewhere: no alert
    lines += [L(t, "0x000c", "0e:11:22:33:44:66", "0e:11:22:33:44:66", "12:34:56:78:9a:bc", "", 1, 1, -70, "", "", 3)] * 3
    for ln in lines:
        f = parse_line(ln)
        if f:
            rules.frame(f)
    kinds = [a["kind"] for a in alert.emitted]
    expect = ["evil_twin", "bssid_spoof", "deauth_other", "deauth", "karma"]
    ok = kinds == expect and "forged" in alert.emitted[3]["msg"] and "neighbour" in alert.emitted[2]["msg"]
    print(f"\nselftest: {'PASS' if ok else 'FAIL'} — got {kinds}, expected {expect}")
    return 0 if ok else 1


def main():
    global running
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    conf = load_conf()
    if "--learn" in sys.argv:
        learn(conf)
        return
    if not any(conf["known"].get(s) for s in conf["protected_ssids"]):
        conf = learn(conf)

    def stop(*_):
        global running
        running = False
        if mon.proc and mon.proc.poll() is None:
            mon.proc.terminate()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    alert = Alerter(conf)
    rules = Rules(conf, alert)
    status = Status(rules)
    mon = Monitor(conf, rules)
    log(f"protecting {conf['protected_ssids']}; known BSSIDs {sorted(rules.known_bssids)}")
    while running:
        if mon.available():
            if not mon.run(status):
                log("monitor mode unavailable; falling back to scan mode for 60s")
                scan_mode(conf, rules, status)
                _sleep(60, status)
        else:
            scan_mode(conf, rules, status)
            _sleep(float(load_conf().get("scan_interval", DEFAULT_CONF["scan_interval"])),
                   status, wake=mon.pick)       # wake early on `blue-mode on` / ALFA plug-in
    status.update(mode="stopped")
    status._last = 0
    status.update(mode="stopped")


def _sleep(sec, status, wake=None):
    end = time.time() + sec
    while running and time.time() < end:
        status.update()
        if wake and wake():
            return
        time.sleep(1)


if __name__ == "__main__":
    main()
