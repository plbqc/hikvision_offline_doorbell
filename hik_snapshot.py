#!/usr/bin/env python3
"""
hik_snapshot.py — grab a single JPEG from the doorbell over the Hikvision SDK
(port 8000), fully offline. No EZVIZ cloud, no ONVIF.

Why this exists:
    The EZVIZ CS-DB1 firmware builds have the ONVIF web service stripped out at
    compile time, so there is no http://<ip>/onvif/snapshot(.jpg) endpoint to hit
    (unlike the Hik DS-HD1 build, which keeps ONVIF + ISAPI). But every build
    still has the SDK JPEG-capture path (NETCMD_GET_JPEGPICTURE / netClientGetJpeg
    / DSP_JPEG_GetPicture), reachable through NET_DVR_CaptureJPEGPicture_NEW on
    port 8000 — the same SDK the two-way-audio bridge and the soundboard already
    load. So this works the same on DS-HD1 and on both CS-DB1 builds, with no
    firmware change.

Use:
    HIK_PASSWORD=yourpass python3 hik_snapshot.py \
        --host 10.0.2.194 --sdk-dir /path/to/hcnetsdk > snap.jpg

    HIK_PASSWORD=yourpass python3 hik_snapshot.py \
        --host 10.0.2.194 --sdk-dir /path/to/hcnetsdk --out /tmp/snap.jpg

The JPEG goes to stdout by default (so HA's shell_command / generic camera can
pipe it), or to --out FILE. The password is read from HIK_PASSWORD (preferred)
or --password; prefer the env var so it never shows on a command line.

Requirements: the LINUX libhcnetsdk.so matching the HA machine's CPU, plus its
HCNetSDKCom/ sibling folder (same folder the bridge uses). The macOS .dylib is
fine on a Mac.
"""

import argparse
import ctypes
import os
import sys
import time


def log(*a):
    print("[snapshot]", *a, file=sys.stderr, flush=True)


class LocalSdkPath(ctypes.Structure):          # NET_DVR_LOCAL_SDK_PATH
    _fields_ = [("sPath", ctypes.c_char * 256), ("byRes", ctypes.c_ubyte * 128)]


class JpegPara(ctypes.Structure):              # NET_DVR_JPEGPARA
    _fields_ = [("wPicSize", ctypes.c_uint16), ("wPicQuality", ctypes.c_uint16)]


class HikSnapshot:
    """HCNetSDK: Login_V30 -> CaptureJPEGPicture_NEW (buffer) -> Logout."""

    def __init__(self, a):
        self.a = a
        self.uid = -1
        self.inited = False
        d = os.path.abspath(a.sdk_dir)
        libname = a.sdk_lib or ("libhcnetsdk.dylib" if sys.platform == "darwin"
                                else "libhcnetsdk.so")
        self.lib = ctypes.CDLL(os.path.join(d, libname))
        L = self.lib
        L.NET_DVR_Init.restype = ctypes.c_int
        L.NET_DVR_GetLastError.restype = ctypes.c_uint32
        L.NET_DVR_Login_V30.argtypes = [ctypes.c_char_p, ctypes.c_uint16, ctypes.c_char_p,
                                        ctypes.c_char_p, ctypes.c_void_p]
        L.NET_DVR_Login_V30.restype = ctypes.c_int
        L.NET_DVR_Logout.argtypes = [ctypes.c_int]
        # NET_DVR_CaptureJPEGPicture_NEW: JPEG into a caller buffer (preferred).
        cap_new = getattr(L, "NET_DVR_CaptureJPEGPicture_NEW", None)
        if cap_new is not None:
            cap_new.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.POINTER(JpegPara),
                                ctypes.c_char_p, ctypes.c_uint32,
                                ctypes.POINTER(ctypes.c_uint32)]
            cap_new.restype = ctypes.c_int
        # NET_DVR_CaptureJPEGPicture: writes the JPEG to a file on THIS machine.
        cap_file = getattr(L, "NET_DVR_CaptureJPEGPicture", None)
        if cap_file is not None:
            cap_file.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.POINTER(JpegPara),
                                 ctypes.c_char_p]
            cap_file.restype = ctypes.c_int
        self._cap_new = cap_new
        self._cap_file = cap_file
        if cap_new is None and cap_file is None:
            raise RuntimeError("this libhcnetsdk has no NET_DVR_CaptureJPEGPicture[_NEW]")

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
        info = ctypes.create_string_buffer(1024)          # NET_DVR_DEVICEINFO_V30 (oversized)
        self.uid = L.NET_DVR_Login_V30(a.host.encode(), a.port, a.user.encode(),
                                       a.password.encode(), info)
        if self.uid < 0:
            raise RuntimeError("login failed, SDK error %d (1=bad user/password, 7=cannot connect)"
                               % self.err())
        log("logged in, user id", self.uid)

    def capture(self):
        """Return JPEG bytes. Uses the buffer API; falls back to the file API."""
        a = self.a
        para = JpegPara(wPicSize=a.size, wPicQuality=a.quality)
        if self._cap_new is not None:
            buf = ctypes.create_string_buffer(a.bufsize)
            got = ctypes.c_uint32(0)
            ok = self._cap_new(self.uid, a.channel, ctypes.byref(para),
                               buf, a.bufsize, ctypes.byref(got))
            if not ok:
                e = self.err()
                # error 43 = NET_DVR_ORDER_ERROR (buffer too small): retry bigger once.
                if e == 43 and a.bufsize < 8 * 1024 * 1024:
                    log("buffer too small, retrying at 8 MB")
                    a.bufsize = 8 * 1024 * 1024
                    return self.capture()
                raise RuntimeError("CaptureJPEGPicture_NEW failed, SDK error %d" % e)
            n = got.value
            if n <= 0:
                raise RuntimeError("CaptureJPEGPicture_NEW returned 0 bytes")
            data = buf.raw[:n]
            if not data.startswith(b"\xff\xd8"):
                log("warning: data does not start with JPEG SOI (ff d8)")
            log("captured %d bytes" % n)
            return data
        # Fallback: file API writes to a temp path on this machine, then read it.
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".jpg")
        os.close(fd)
        try:
            ok = self._cap_file(self.uid, a.channel, ctypes.byref(para), path.encode())
            if not ok:
                raise RuntimeError("CaptureJPEGPicture failed, SDK error %d" % self.err())
            with open(path, "rb") as f:
                data = f.read()
            log("captured %d bytes (file API)" % len(data))
            return data
        finally:
            try:
                os.remove(path)
            except OSError:
                pass

    def close(self):
        L = self.lib
        if self.uid >= 0:
            L.NET_DVR_Logout(self.uid)
            self.uid = -1
        if self.inited:
            L.NET_DVR_Cleanup()
            self.inited = False


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True, help="doorbell IP")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default=os.environ.get("HIK_PASSWORD", ""),
                    help="prefer the HIK_PASSWORD env var so it stays off the command line")
    ap.add_argument("--channel", type=int, default=1,
                    help="capture channel (default 1; the doorbell has one sensor)")
    ap.add_argument("--sdk-dir", default="./hcnetsdk", help="folder containing libhcnetsdk.so")
    ap.add_argument("--sdk-lib", help="library file name inside --sdk-dir "
                                      "(default libhcnetsdk.so / .dylib)")
    ap.add_argument("--sdk-log", help="folder for HCNetSDK's own log files (debugging)")
    ap.add_argument("--size", type=lambda s: int(s, 0), default=0xff,
                    help="wPicSize (default 0xff = use the stream's own resolution)")
    ap.add_argument("--quality", type=int, choices=[0, 1, 2], default=0,
                    help="0 best (default), 1 better, 2 normal")
    ap.add_argument("--bufsize", type=lambda s: int(s, 0), default=2 * 1024 * 1024,
                    help="capture buffer size (default 2 MB; auto-grows on error 43)")
    ap.add_argument("--out", metavar="FILE",
                    help="write the JPEG here instead of stdout")
    ap.add_argument("--retries", type=int, default=2,
                    help="login/capture attempts before giving up (default 2)")
    a = ap.parse_args()
    if not a.password:
        ap.error("set --password or HIK_PASSWORD")

    last = None
    for attempt in range(1, a.retries + 1):
        snap = None
        try:
            snap = HikSnapshot(a)
            snap.login()
            data = snap.capture()
            if a.out:
                with open(a.out, "wb") as f:
                    f.write(data)
                log("wrote", a.out)
            else:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            return 0
        except Exception as e:  # noqa: BLE001
            last = e
            log("attempt %d/%d failed: %s" % (attempt, a.retries, e))
            if attempt < a.retries:
                time.sleep(1.0)
        finally:
            if snap is not None:
                snap.close()
    log("giving up:", last)
    return 1


if __name__ == "__main__":
    sys.exit(main())
