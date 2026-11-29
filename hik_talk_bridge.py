#!/usr/bin/env python3
"""
hik_talk_bridge.py - send live audio to a Hikvision/EZVIZ doorbell speaker
through Hikvision's HCNetSDK (port 8000 "voice talk").

This HSDB2 reports "Device audio stream type:7" = AAC, so by default the
audio is encoded to AAC-LC (ADTS frames, via ffmpeg) before it is sent.

Audio flow
    browser mic -> go2rtc (WebRTC) -> this script's stdin (raw audio)
                -> ffmpeg (AAC-LC) -> HCNetSDK NET_DVR_VoiceComSendData -> speaker

The doorbell's microphone (listen side) is NOT handled here: take it from the
doorbell's RTSP stream in go2rtc (see go2rtc.yaml).

Modes
    --probe SECONDS   diagnostic: open a talk session, send nothing, report the audio
                      format the doorbell itself sends (ADTS header, rate, packet cadence).
    stdin (default)   go2rtc `exec:...#backchannel=1#audio=s16le/16000` writes audio here.
    --listen H:P      read the audio from a TCP connection instead of stdin.
    --dry-run FILE    no SDK; write the frames that WOULD be sent to FILE.

Input (--in-codec):   s16le (default for go2rtc, 16 kHz) | alaw | ulaw (8 kHz)
Device (--out-codec): aac (default) | alaw | ulaw (G.711 variants kept for other models)

SDK function names/signatures follow HCNetSDK.h as I know it; check them
against the header in YOUR SDK download.
"""
import argparse
import array
import collections
import ctypes
import os
import queue
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

FRAME_MS = 20
FRAME_S = FRAME_MS / 1000.0
SAMPLES = 8 * FRAME_MS            # 160 samples per frame at 8 kHz
STOP = threading.Event()


LOG_FH = None


def log(*a):
    msg = " ".join(str(x) for x in a)
    try:
        print("[hik-talk]", msg, file=sys.stderr, flush=True)
    except (BrokenPipeError, OSError, ValueError):
        pass
    if LOG_FH:
        try:
            LOG_FH.write("%s.%03d %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"),
                                          int(time.time() * 1000) % 1000, msg))
            LOG_FH.flush()
        except OSError:
            pass


# --------------------------------------------------------------------------
# G.711 helpers (pure python, no audioop needed)
# --------------------------------------------------------------------------
def ulaw2lin(u):
    u = ~u & 0xFF
    t = (((u & 0x0F) << 3) + 0x84) << ((u & 0x70) >> 4)
    return (0x84 - t) if (u & 0x80) else (t - 0x84)


def alaw2lin(a):
    a ^= 0x55
    t = (a & 0x0F) << 4
    seg = (a & 0x70) >> 4
    if seg == 0:
        t += 8
    elif seg == 1:
        t += 0x108
    else:
        t = (t + 0x108) << (seg - 1)
    return t if (a & 0x80) else -t


def lin2ulaw(s):
    sign = (s >> 8) & 0x80
    if sign:
        s = -s
    if s > 32635:
        s = 32635
    s += 0x84
    exp = max(0, ((s >> 7) & 0xFF).bit_length() - 1)
    mant = (s >> (exp + 3)) & 0x0F
    return ~(sign | (exp << 4) | mant) & 0xFF


def lin2alaw(s):
    if s >= 0:
        mask = 0xD5
    else:
        mask = 0x55
        s = -s - 1
    if s > 32767:
        s = 32767
    if s < 256:
        a = s >> 4
    else:
        exp = (s >> 8).bit_length()
        a = (exp << 4) | ((s >> (exp + 3)) & 0x0F)
    return a ^ mask


ALAW2LIN = [alaw2lin(i) for i in range(256)]
ULAW2LIN = [ulaw2lin(i) for i in range(256)]
A2U = bytes(lin2ulaw(ALAW2LIN[i]) for i in range(256))
U2A = bytes(lin2alaw(ULAW2LIN[i]) for i in range(256))
SILENCE = {"alaw": 0xD5, "ulaw": 0xFF}


def make_converter(in_codec, out_codec):
    """Return (bytes_per_input_frame, convert(frame)->device frame of 160 bytes)."""
    if in_codec == "s16le":
        enc = lin2ulaw if out_codec == "ulaw" else lin2alaw

        def conv(b):
            a = array.array("h")
            a.frombytes(b)
            if sys.byteorder == "big":
                a.byteswap()
            return bytes(enc(x) for x in a)
        return SAMPLES * 2, conv
    if in_codec == out_codec:
        return SAMPLES, (lambda b: b)
    if in_codec == "alaw" and out_codec == "ulaw":
        return SAMPLES, (lambda b: b.translate(A2U))
    if in_codec == "ulaw" and out_codec == "alaw":
        return SAMPLES, (lambda b: b.translate(U2A))
    raise ValueError("unsupported codec combination %s -> %s" % (in_codec, out_codec))


# --------------------------------------------------------------------------
# AAC / ADTS helpers (the doorbell's talk codec is AAC, "audio stream type 7")
# --------------------------------------------------------------------------
ADTS_RATES = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050,
              16000, 12000, 11025, 8000, 7350]
AAC_SAMPLES = 1024                      # samples per AAC-LC frame


def parse_adts(b):
    """Decode an ADTS header, or return None."""
    if len(b) < 7 or b[0] != 0xFF or (b[1] & 0xF0) != 0xF0:
        return None
    sfi = (b[2] >> 2) & 0xF
    return {
        "crc": not (b[1] & 1),
        "profile": ((b[2] >> 6) & 3) + 1,            # 2 = AAC-LC
        "rate": ADTS_RATES[sfi] if sfi < len(ADTS_RATES) else None,
        "channels": ((b[2] & 1) << 2) | (b[3] >> 6),
        "length": ((b[3] & 3) << 11) | (b[4] << 3) | (b[5] >> 5),
    }


class AdtsSplitter:
    def __init__(self):
        self.buf = bytearray()

    def feed(self, data):
        self.buf += data
        out = []
        while True:
            i = 0
            while i + 1 < len(self.buf) and not (self.buf[i] == 0xFF and (self.buf[i + 1] & 0xF0) == 0xF0):
                i += 1
            if i:
                del self.buf[:i]
            if len(self.buf) < 7:
                break
            n = ((self.buf[3] & 3) << 11) | (self.buf[4] << 3) | (self.buf[5] >> 5)
            if n < 7:
                del self.buf[:1]
                continue
            if len(self.buf) < n:
                break
            out.append(bytes(self.buf[:n]))
            del self.buf[:n]
        return out


# --------------------------------------------------------------------------
# Senders
# --------------------------------------------------------------------------
class DryRunSender:
    def __init__(self, path):
        self.f = open(path, "wb")
        self.n = 0

    def open(self):
        log("dry-run: writing frames to", self.f.name)


    # no-ops in dry-run (no real talk channel or login)
    def login(self):
        log("dry-run: (no login)")

    def start_talk(self):
        log("dry-run: talk open")

    def send(self, frame):
        self.f.write(frame)
        self.n += 1
        return True

    def close(self):
        self.f.close()
        log("dry-run: wrote %d frames" % self.n)


class LocalSdkPath(ctypes.Structure):          # NET_DVR_LOCAL_SDK_PATH
    _fields_ = [("sPath", ctypes.c_char * 256), ("byRes", ctypes.c_ubyte * 128)]


VOICE_CB = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
                            ctypes.c_ubyte, ctypes.c_void_p)


class HikSdkSender:
    """HCNetSDK: Login_V30 -> StartVoiceCom_MR_V30 -> VoiceComSendData."""

    def __init__(self, a):
        self.a = a
        self.uid = -1
        self.h = -1
        self.fails = 0
        self.inited = False
        d = os.path.abspath(a.sdk_dir)
        libname = a.sdk_lib or ("libHCNetSDK.dylib" if sys.platform == "darwin" else "libhcnetsdk.so")
        self.lib = ctypes.CDLL(os.path.join(d, libname))
        L = self.lib
        L.NET_DVR_Init.restype = ctypes.c_int
        L.NET_DVR_GetLastError.restype = ctypes.c_uint32
        L.NET_DVR_Login_V30.argtypes = [ctypes.c_char_p, ctypes.c_uint16, ctypes.c_char_p,
                                        ctypes.c_char_p, ctypes.c_void_p]
        L.NET_DVR_Login_V30.restype = ctypes.c_int
        L.NET_DVR_Logout.argtypes = [ctypes.c_int]
        L.NET_DVR_StopVoiceCom.argtypes = [ctypes.c_int]
        L.NET_DVR_VoiceComSendData.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        L.NET_DVR_VoiceComSendData.restype = ctypes.c_int
        start = getattr(L, "NET_DVR_StartVoiceCom_MR_V30", None) or \
            getattr(L, "NET_DVR_StartVoiceCom_MR", None)
        if start is None:
            raise RuntimeError("this libhcnetsdk.so has no NET_DVR_StartVoiceCom_MR_V30")
        start.argtypes = [ctypes.c_int, ctypes.c_uint32, VOICE_CB, ctypes.c_void_p]
        start.restype = ctypes.c_int
        self._start = start
        # audio coming FROM the doorbell is not forwarded (go2rtc gets it via RTSP);
        # we only keep statistics to learn the doorbell's real audio format.
        self.cb_n = 0
        self.cb_bytes = 0
        self.cb_sizes = collections.Counter()
        self.cb_hist = collections.Counter()
        self.cb_heads = []
        self.cb_times = []
        self.nsent = 0
        self._cb = VOICE_CB(self._on_voice)

    def _on_voice(self, handle, buf, size, flag, user):
        try:
            self.cb_n += 1
            self.cb_sizes[(flag, size)] += 1
            if len(self.cb_times) < 300:
                self.cb_times.append(time.monotonic())
            if size and (self.cb_bytes < 8000 or len(self.cb_heads) < 4):
                d = ctypes.string_at(buf, size)
                if len(self.cb_heads) < 4:
                    self.cb_heads.append((flag, size, d[:16]))
                if self.cb_bytes < 8000:
                    self.cb_hist.update(d)
                    self.cb_bytes += len(d)
        except Exception:
            pass

    def report(self):
        if self.cb_n == 0:
            log("REPORT: the doorbell sent NO audio back during the session "
                "(session not really live, mic muted, or wrong channel)")
            return
        sizes = ", ".join("flag=%d size=%d x%d" % (f, sz, n)
                          for (f, sz), n in self.cb_sizes.most_common(4))
        log("REPORT: callbacks from doorbell:", self.cb_n, "|", sizes)
        for flag, size, head in self.cb_heads[:2]:
            info = parse_adts(head)
            log("REPORT: packet flag=%d size=%d starts: %s" % (flag, size, head.hex(" ")))
            if info:
                log("REPORT:   ADTS header: profile=%s (2=AAC-LC) rate=%s Hz channels=%s frame_length=%s"
                    % (info["profile"], info["rate"], info["channels"], info["length"]))
            else:
                log("REPORT:   no ADTS header: probably raw AAC frames (use --aac-format raw)")
        if len(self.cb_times) > 8:
            span = self.cb_times[-1] - self.cb_times[0]
            if span > 0:
                per_s = (len(self.cb_times) - 1) / span
                log("REPORT: %.1f packets/s -> about %.0f ms of audio per packet "
                    "(1024 samples/frame => ~%.0f Hz if one frame per packet)"
                    % (per_s, 1000 / per_s, AAC_SAMPLES * per_s))
        total = sum(self.cb_hist.values())
        if total and self.cb_heads and parse_adts(self.cb_heads[0][2]) is None:
            top = ", ".join("0x%02X:%d%%" % (b, 100 * n // total)
                            for b, n in self.cb_hist.most_common(6))
            ul = sum(self.cb_hist[b] for b in (0xFF, 0xFE, 0xFD, 0xFC, 0x7F, 0x7E, 0x7D, 0x7C))
            al = sum(self.cb_hist[b] for b in (0xD5, 0xD4, 0xD7, 0xD6, 0x55, 0x54, 0x57, 0x56))
            guess = "unclear (not plain G.711, or mic is loud)"
            if ul > 2 * al and ul > total // 4:
                guess = "looks like u-law (use --out-codec ulaw)"
            elif al > 2 * ul and al > total // 4:
                guess = "looks like A-law (use --out-codec alaw)"
            log("REPORT: most common bytes:", top, "->", guess)

    def err(self):
        return self.lib.NET_DVR_GetLastError()

    def login(self):
        L, a = self.lib, self.a
        p = LocalSdkPath()
        p.sPath = os.path.abspath(a.sdk_dir).encode()
        if hasattr(L, "NET_DVR_SetSDKInitCfg"):
            L.NET_DVR_SetSDKInitCfg(2, ctypes.byref(p))   # 2 = NET_SDK_INIT_CFG_SDK_PATH
        if not L.NET_DVR_Init():
            raise RuntimeError("NET_DVR_Init failed")
        self.inited = True
        if a.sdk_log and hasattr(L, "NET_DVR_SetLogToFile"):
            L.NET_DVR_SetLogToFile.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_int]
            L.NET_DVR_SetLogToFile(3, a.sdk_log.encode(), 0)
        L.NET_DVR_SetConnectTime(5000, 2)
        info = ctypes.create_string_buffer(1024)         # NET_DVR_DEVICEINFO_V30 (oversized on purpose)
        self.uid = L.NET_DVR_Login_V30(a.host.encode(), a.port, a.user.encode(),
                                       a.password.encode(), info)
        if self.uid < 0:
            raise RuntimeError("login failed, SDK error %d (1=bad user/password, 7=cannot connect)"
                               % self.err())
        log("logged in, user id", self.uid)

    def start_talk(self):
        self.h = self._start(self.uid, self.a.channel, self._cb, None)
        if self.h < 0:
            raise RuntimeError("StartVoiceCom failed, SDK error %d" % self.err())
        log("voice talk started, handle", self.h)

    def open(self):
        self.login()
        self.start_talk()

    def send(self, frame):
        ok = self.lib.NET_DVR_VoiceComSendData(self.h, frame, len(frame))
        self.nsent += 1
        if self.a.debug and self.nsent % 50 == 1:
            log("send #%d size=%d result=%s callbacks_so_far=%d"
                % (self.nsent, len(frame), ok, self.cb_n))
        if ok:
            self.fails = 0
            return True
        self.fails += 1
        if self.fails in (1, 50):
            log("VoiceComSendData failed, SDK error", self.err())
        return self.fails < 50

    def close(self):
        L = self.lib
        if self.h >= 0:
            self.report()
            L.NET_DVR_StopVoiceCom(self.h)
            self.h = -1
        if self.uid >= 0:
            L.NET_DVR_Logout(self.uid)
            self.uid = -1
        if self.inited:
            L.NET_DVR_Cleanup()
            self.inited = False


# --------------------------------------------------------------------------
# Session: source stream -> frames -> sender
# --------------------------------------------------------------------------
def reader(src, frame_in, q, live):
    pending = bytearray()
    try:
        while not STOP.is_set():
            chunk = src.read1(4096)
            if not chunk:
                break
            pending += chunk
            while len(pending) >= frame_in:
                frame = bytes(pending[:frame_in])
                del pending[:frame_in]
                if live and q.full():
                    try:
                        q.get_nowait()          # drop oldest: stay real-time
                    except queue.Empty:
                        pass
                q.put(frame)
    finally:
        q.put(None)


def run_session(a, src, sender):
    frame_in, convert = make_converter(a.in_codec, a.out_codec)
    silence = bytes([SILENCE[a.out_codec]]) * SAMPLES
    sender.open()
    q = queue.Queue(maxsize=25)
    t = threading.Thread(target=reader, args=(src, frame_in, q, not a.blocking), daemon=True)
    t.start()
    next_t = time.monotonic()
    sent = 0
    try:
        while not STOP.is_set():
            try:
                item = q.get(timeout=FRAME_S * 2)
            except queue.Empty:
                if not a.keepalive:
                    continue
                item = None
                frame = silence
            else:
                if item is None:
                    break
                frame = convert(item)
            now = time.monotonic()
            if next_t < now - 0.5:                 # idle gap: resync clock
                next_t = now
            if next_t > now:
                time.sleep(next_t - now)
            next_t += FRAME_S
            if not sender.send(frame):
                log("too many send errors, ending session")
                break
            if item is not None:
                sent += 1
    finally:
        sender.close()
        log("session ended, %d audio frames sent (%.1f s)" % (sent, sent * FRAME_S))


def run_aac_session(a, src, sender):
    """audio in -> ffmpeg (AAC-LC, ADTS) -> one ADTS frame per SDK send call."""
    in_rate = a.in_rate or (8000 if a.in_codec in ("alaw", "ulaw") else 16000)
    ifmt = {"alaw": ["-f", "alaw", "-ar", "8000"],
            "ulaw": ["-f", "mulaw", "-ar", "8000"],
            "s16le": ["-f", "s16le", "-ar", str(in_rate)]}[a.in_codec]
    cmd = [a.ffmpeg, "-hide_banner", "-loglevel", "error",
           "-fflags", "+nobuffer", "-probesize", "32", "-analyzeduration", "0"] + ifmt + \
          ["-ac", "1", "-i", "pipe:0", "-ac", "1", "-ar", str(a.aac_rate), "-c:a", "aac",
           "-profile:a", "aac_low", "-aac_pns", "0", "-aac_tns", "0",
           "-b:a", "%dk" % a.aac_kbps, "-flush_packets", "1",
           "-f", "adts", "pipe:1"]
    if a.debug:
        log("ffmpeg:", " ".join(cmd))
    frame_s = AAC_SAMPLES / float(a.aac_rate)
    sender.open()
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    q = queue.Queue(maxsize=8)

    def feeder():
        try:
            while not STOP.is_set():
                chunk = src.read1(4096)
                if not chunk:
                    break
                proc.stdin.write(chunk)
                proc.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def parser():
        sp = AdtsSplitter()
        try:
            while True:
                data = proc.stdout.read1(4096)
                if not data:
                    break
                for fr in sp.feed(data):
                    if not a.blocking and q.full():
                        try:
                            q.get_nowait()
                        except queue.Empty:
                            pass
                    q.put(fr)
        finally:
            q.put(None)

    threading.Thread(target=feeder, daemon=True).start()
    threading.Thread(target=parser, daemon=True).start()
    next_t = time.monotonic()
    sent = 0
    dropped = 0
    try:
        while not STOP.is_set():
            try:
                fr = q.get(timeout=0.2)
            except queue.Empty:
                continue
            if fr is None:
                break
            # catch up: audio that piled up (e.g. while we were logging in) is stale. Drop it so the
            # delay stays small instead of sitting in the queue for the whole session.
            while not a.blocking and q.qsize() > a.max_backlog:
                try:
                    nxt = q.get_nowait()
                except queue.Empty:
                    break
                if nxt is None:
                    fr = None
                    break
                fr = nxt
                dropped += 1
            if fr is None:
                break
            if a.aac_format == "raw":
                fr = fr[(7 if (fr[1] & 1) else 9):]
            now = time.monotonic()
            if next_t < now - 0.5:
                next_t = now
            if next_t > now:
                time.sleep(next_t - now)
            next_t += frame_s
            if not sender.send(fr):
                log("too many send errors, ending session")
                break
            sent += 1
            if a.debug and sent % 16 == 0:
                log("queue depth %d frames (~%d ms), dropped so far %d"
                    % (q.qsize(), q.qsize() * 64, dropped))
    finally:
        try:
            proc.kill()
        except OSError:
            pass
        sender.close()
        log("session ended, %d AAC frames sent (%.1f s), %d stale frames dropped"
            % (sent, sent * frame_s, dropped))


def ts_ms():
    t = time.time()
    return "%s.%03d" % (time.strftime("%H:%M:%S", time.localtime(t)), int(t * 1000) % 1000)


def local_ping():
    """Play a sound on THIS computer at the moment a beep is sent to the doorbell."""
    for cmd in (["afplay", "/System/Library/Sounds/Ping.aiff"],
                ["paplay", "/usr/share/sounds/freedesktop/stereo/bell.oga"]):
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except OSError:
            continue
    sys.stderr.write("\a")
    sys.stderr.flush()


def run_latency_test(a):
    """Inject a 1 kHz beep into the talk pipeline every 5 s and play a local ping at the same
    moment. The gap between the ping (on this computer) and the beep (at the doorbell) is the
    delay of: bridge + AAC encoder + SDK + doorbell. Browser and go2rtc are NOT involved."""
    sender = DryRunSender(a.dry_run) if a.dry_run else HikSdkSender(a)
    started = threading.Event()
    orig_open = sender.open

    def open_and_signal():
        orig_open()
        started.set()
    sender.open = open_and_signal
    r_fd, w_fd = os.pipe()
    src = os.fdopen(r_fd, "rb")
    cycle_s, beep_s, rate = 5.0, 0.3, 16000
    chunk = rate * FRAME_MS // 1000                             # samples per 20 ms
    beep = array.array("h", [int(12000 * __import__("math").sin(2 * 3.14159265 * 1000 * n / rate))
                             for n in range(chunk * 15)])       # 15 chunks = 0.3 s
    silence = bytes(chunk * 2)
    n_beeps = max(1, a.latency_test)

    def writer():
        w = os.fdopen(w_fd, "wb", buffering=0)
        try:
            if not started.wait(30):
                return
            log("latency test: %d beeps, one every %.0f s. Listen for: PING (this computer) ... BEEP (doorbell)"
                % (n_beeps, cycle_s))
            t_next = time.monotonic() + 1.0
            for i in range(n_beeps):
                chunks_per_cycle = int(cycle_s * 1000 / FRAME_MS)
                for c in range(chunks_per_cycle):
                    if STOP.is_set():
                        return
                    delay = t_next - time.monotonic()
                    if delay > 0:
                        time.sleep(delay)
                    t_next += FRAME_S
                    if c == 0:
                        local_ping()
                        print("[hik-talk] BEEP #%d injected at %s" % (i + 1, ts_ms()), file=sys.stderr, flush=True)
                    if c < 15:
                        part = beep[c * chunk:(c + 1) * chunk]
                        if sys.byteorder == "big":
                            part = array.array("h", part)
                            part.byteswap()
                        w.write(part.tobytes())
                    else:
                        w.write(silence)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                w.close()
            except OSError:
                pass

    threading.Thread(target=writer, daemon=True).start()
    in_codec, a.in_codec = a.in_codec, "s16le"
    a.in_rate = rate
    try:
        run_aac_session(a, src, sender)
    finally:
        a.in_codec = in_codec


class SessionLock:
    """One talk session per doorbell: a second bridge (e.g. started from another go2rtc stream)
    exits with a clear message instead of fighting over the doorbell's single talk channel.
    The OS releases the lock automatically if the process dies."""

    def __init__(self, host):
        self.path = os.path.join(tempfile.gettempdir(), "hik_talk_%s.lock" % host.replace(":", "_"))
        self.fh = None

    def __enter__(self):
        try:
            import fcntl
        except ImportError:                      # not available on Windows: run without a lock
            return self
        self.fh = open(self.path, "w")
        try:
            fcntl.flock(self.fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.fh.close()
            self.fh = None
            raise RuntimeError("another talk session to this doorbell is already running (lock %s); "
                               "use --no-lock to disable this check" % self.path)
        return self

    def __exit__(self, *exc):
        if self.fh:
            self.fh.close()                      # closing releases the flock
            self.fh = None


# --------------------------------------------------------------------------
# Alarm listener: local doorbell/motion events through the SDK's alarm channel
# --------------------------------------------------------------------------
ALARM_CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
                            ctypes.c_uint32, ctypes.c_void_p)
ALARM_V30_TYPES = {0: "alarm input", 1: "disk full", 2: "video lost", 3: "motion detection",
                   4: "disk not formatted", 5: "disk error", 6: "illegal access",
                   7: "video system mismatch", 8: "abnormal resolution", 9: "smart/VCA alarm",
                   10: "video exception"}


def describe_alarm(cmd, data):
    """Best-effort decoding; the raw bytes are always logged as well."""
    if cmd == 0x4000 and len(data) >= 8:                  # COMM_ALARM_V30
        atype, inp = struct.unpack("<II", data[:8])
        return "ALARM_V30 type=%d (%s) input=%d" % (atype, ALARM_V30_TYPES.get(atype, "?"), inp), atype
    txt = data[:200].split(b"\x00")[0]
    if len(txt) > 8 and all(32 <= c < 127 or c in (9, 10, 13) for c in txt):
        return "text: " + txt.decode("ascii")[:160], None
    return "", None


def post_json(url, payload):
    import json
    import urllib.request
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            log("webhook ->", r.status)
    except Exception as e:                                   # network/HA down: just log
        log("webhook failed:", e)


def run_alarm_listener(a):
    snd = HikSdkSender(a)
    L = snd.lib
    L.NET_DVR_SetDVRMessageCallBack_V30.argtypes = [ALARM_CB, ctypes.c_void_p]
    L.NET_DVR_SetDVRMessageCallBack_V30.restype = ctypes.c_int
    L.NET_DVR_SetupAlarmChan_V30.argtypes = [ctypes.c_int]
    L.NET_DVR_SetupAlarmChan_V30.restype = ctypes.c_int
    L.NET_DVR_CloseAlarmChan_V30.argtypes = [ctypes.c_int]
    fwd_cmds = {int(x, 0) for x in a.forward_cmd.split(",") if x.strip()}
    fwd_types = {int(x, 0) for x in a.forward_type.split(",") if x.strip()}
    last = {}

    def on_alarm(cmd, alarmer, buf, size, user):
        try:
            data = ctypes.string_at(buf, min(size, 512)) if buf and size else b""
            desc, atype = describe_alarm(cmd, data)
            log("ALARM cmd=0x%04X len=%d %s | %s" % (cmd, size, desc, data[:48].hex(" ")))
            wanted = (cmd in fwd_cmds) and (cmd != 0x4000 or not fwd_types or atype in fwd_types)
            if a.ha_webhook and wanted:
                key = (cmd, atype)
                now = time.monotonic()
                if now - last.get(key, -1e9) >= a.dedupe_seconds:
                    last[key] = now
                    payload = {"source": "hsdb2", "command": "0x%04X" % cmd, "alarm_type": atype,
                               "description": desc, "raw": data[:64].hex(),
                               "time": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
                    threading.Thread(target=post_json, args=(a.ha_webhook, payload), daemon=True).start()
        except Exception as e:
            log("alarm callback error:", e)
        return 1

    cb = ALARM_CB(on_alarm)                                  # keep a reference
    handle = -1
    try:
        snd.login()
        if not L.NET_DVR_SetDVRMessageCallBack_V30(cb, None):
            raise RuntimeError("SetDVRMessageCallBack failed, SDK error %d" % snd.err())
        handle = L.NET_DVR_SetupAlarmChan_V30(snd.uid)
        if handle < 0:
            raise RuntimeError("SetupAlarmChan failed, SDK error %d" % snd.err())
        log("alarm channel open (handle %d). Press the doorbell button, wave in front of the "
            "camera, tap the tamper area... every event is logged below." % handle)
        t_end = time.monotonic() + a.alarm_listen if a.alarm_listen else None
        while not STOP.is_set() and (t_end is None or time.monotonic() < t_end):
            time.sleep(0.2)
    finally:
        if handle >= 0:
            L.NET_DVR_CloseAlarmChan_V30(handle)
        snd.close()
        log("alarm listener stopped")


def maybe_reexec(a):
    """libhcnetsdk needs its sibling .so files; make the loader find them."""
    if a.dry_run or os.environ.get("HIK_TALK_REEXEC"):
        return
    d = os.path.abspath(a.sdk_dir)
    want = [d, os.path.join(d, "HCNetSDKCom")]
    var = "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
    have = os.environ.get(var, "").split(":")
    if all(w in have for w in want):
        return
    env = dict(os.environ)
    env[var] = ":".join(want + [x for x in have if x])
    env["HIK_TALK_REEXEC"] = "1"
    os.execve(sys.executable, [sys.executable] + sys.argv, env)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default=os.environ.get("HIK_PASSWORD", ""))
    ap.add_argument("--channel", type=int, default=1, help="voice channel number (default 1)")
    ap.add_argument("--sdk-dir", default="./hcnetsdk", help="folder containing libhcnetsdk.so")
    ap.add_argument("--sdk-log", help="folder for HCNetSDK's own log files (debugging)")
    ap.add_argument("--in-codec", choices=["alaw", "ulaw", "s16le"], default="s16le")
    ap.add_argument("--out-codec", choices=["aac", "ulaw", "alaw"], default="aac",
                    help="format sent to the doorbell; this unit reports AAC (stream type 7)")
    ap.add_argument("--aac-rate", type=int, default=16000, help="AAC sample rate (see --probe report)")
    ap.add_argument("--aac-kbps", type=int, default=32)
    ap.add_argument("--max-backlog", type=int, default=3,
                    help="AAC mode: max queued frames (64 ms each) before older audio is dropped "
                         "to keep latency low (default 3)")
    ap.add_argument("--aac-format", choices=["adts", "raw"], default="adts",
                    help="send ADTS frames (default) or raw AAC (header stripped)")
    ap.add_argument("--in-rate", type=int, default=0,
                    help="sample rate of s16le input (default 16000 for aac, 8000 otherwise)")
    ap.add_argument("--ffmpeg", default="ffmpeg", help="ffmpeg binary used for AAC encoding")
    ap.add_argument("--sdk-lib", help="library file name inside --sdk-dir (default libhcnetsdk.so/.dylib)")
    ap.add_argument("--debug", action="store_true", help="log SDK send results")
    ap.add_argument("--log-file", metavar="PATH", help="also append this script's log lines to PATH "
                                                      "(handy when go2rtc hides stderr)")
    ap.add_argument("--probe", type=float, metavar="SECONDS",
                    help="diagnostic: open a talk session, send nothing, listen to what the "
                         "doorbell sends back for SECONDS, print a report, exit")
    ap.add_argument("--alarm-listen", type=float, nargs="?", const=0, default=None, metavar="SECONDS",
                    help="listen for the doorbell's local alarm events (button, motion, ...) and "
                         "log every one; SECONDS=0 or omitted: run until stopped")
    ap.add_argument("--ha-webhook", metavar="URL",
                    help="POST matching alarm events as JSON to this Home Assistant webhook URL")
    ap.add_argument("--forward-cmd", default="0x4000",
                    help="comma list of SDK alarm commands to forward (default 0x4000)")
    ap.add_argument("--forward-type", default="",
                    help="only for command 0x4000: comma list of alarm types to forward (default all)")
    ap.add_argument("--dedupe-seconds", type=float, default=5.0,
                    help="ignore repeats of the same event within this time")
    ap.add_argument("--latency-test", type=int, nargs="?", const=3, default=None, metavar="BEEPS",
                    help="measure delay bridge -> doorbell speaker: sends BEEPS beeps (default 3) and "
                         "plays a local ping at the same moment; the gap between them is the delay")
    ap.add_argument("--no-lock", action="store_true",
                    help="allow several simultaneous talk sessions to the same doorbell")
    ap.add_argument("--keepalive", action="store_true", help="send silence while the source is idle")
    ap.add_argument("--blocking", action="store_true",
                    help="never drop audio (for piping a file); default drops oldest to stay live")
    ap.add_argument("--listen", metavar="HOST:PORT", help="read audio from a TCP connection instead of stdin")
    ap.add_argument("--dry-run", metavar="FILE", help="no SDK; write device frames to FILE")
    a = ap.parse_args()

    if a.alarm_listen is not None and a.dry_run:
        ap.error("--alarm-listen needs the real SDK")
    if not a.dry_run and not a.host:
        ap.error("--host is required (unless --dry-run)")
    if not a.dry_run and not a.password:
        ap.error("set --password or HIK_PASSWORD")

    maybe_reexec(a)
    global LOG_FH
    if a.log_file:
        LOG_FH = open(a.log_file, "a")
        safe, skip = [], False
        for tok in sys.argv[1:]:                    # never write the password to the log
            if skip:
                skip = False
            elif tok == "--password":
                skip = True
            elif not tok.startswith("--password="):
                safe.append(tok)
        log("started: pid %d, args: %s" % (os.getpid(), " ".join(safe)))
    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, lambda *_: STOP.set())

    if a.latency_test is not None:
        try:
            run_latency_test(a)
        except Exception as e:
            log("error:", e)
            sys.exit(1)
        return

    if a.alarm_listen is not None:
        try:
            run_alarm_listener(a)
        except Exception as e:
            log("error:", e)
            sys.exit(1)
        return

    if a.probe:
        if a.dry_run:
            ap.error("--probe needs the real SDK")
        snd = HikSdkSender(a)
        try:
            snd.open()
            log("probing for %.0f s - speak/clap near the doorbell now" % a.probe)
            t_end = time.monotonic() + a.probe
            while time.monotonic() < t_end and not STOP.is_set():
                time.sleep(0.1)
        except Exception as e:
            log("error:", e)
            sys.exit(1)
        finally:
            snd.close()
        return

    runner = run_aac_session if a.out_codec == "aac" else run_session

    def go(src):
        if a.dry_run or a.no_lock:
            runner(a, src, make_sender())
        else:
            with SessionLock(a.host):
                runner(a, src, make_sender())

    def make_sender():
        return DryRunSender(a.dry_run) if a.dry_run else HikSdkSender(a)

    try:
        if a.listen:
            host, _, port = a.listen.rpartition(":")
            srv = socket.socket()
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((host or "0.0.0.0", int(port)))
            srv.listen(1)
            srv.settimeout(1.0)
            log("listening on", a.listen)
            while not STOP.is_set():
                try:
                    conn, peer = srv.accept()
                except socket.timeout:
                    continue
                log("audio source connected:", peer)
                with conn, conn.makefile("rb") as f:
                    try:
                        go(f)
                    except Exception as e:           # keep serving after a failed session
                        log("session error:", e)
        else:
            go(sys.stdin.buffer)
    except Exception as e:
        log("error:", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
