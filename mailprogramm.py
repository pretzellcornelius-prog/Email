#!/usr/bin/env python3
"""
Mein Mailprogramm
-----------------
Ein kleines E-Mail-Programm fuer mehrere Konten (GMX, Gmail, Outlook/Microsoft 365, ...).
Laeuft komplett auf dem eigenen Computer und braucht nur Python (keine Zusatzpakete).
Die Oberflaeche oeffnet sich im Browser unter http://127.0.0.1:<port>/
"""

import base64
import email
import email.utils
import hashlib
import hmac
import imaplib
import json
import mimetypes
import os
import re
import secrets
import smtplib
import socket
import ssl
import sys
import threading
import time
import uuid
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.policy import default as default_policy
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

APP_NAME = "MeinMailprogramm"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")
PAGE_SIZE = 50
TIMEOUT = 30
MAX_BODY = 60 * 1024 * 1024  # max. Groesse einer Anfrage (Anhaenge)


# ---------------------------------------------------------------------------
# Speicherort & Passwort-Verschluesselung
# ---------------------------------------------------------------------------

def data_dir():
    if os.environ.get("MAILPROGRAMM_DATA"):
        base = os.environ["MAILPROGRAMM_DATA"]
    elif os.name == "nt":
        base = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), APP_NAME)
    else:
        base = os.path.join(os.path.expanduser("~"), ".config", APP_NAME)
    os.makedirs(base, exist_ok=True)
    return base


if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _PB = ctypes.POINTER(_DATA_BLOB)
    _crypt32.CryptProtectData.argtypes = [_PB, wintypes.LPCWSTR, _PB, ctypes.c_void_p, ctypes.c_void_p,
                                          wintypes.DWORD, _PB]
    _crypt32.CryptProtectData.restype = wintypes.BOOL
    _crypt32.CryptUnprotectData.argtypes = [_PB, ctypes.c_void_p, _PB, ctypes.c_void_p, ctypes.c_void_p,
                                            wintypes.DWORD, _PB]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p

    def _dpapi(data, protect):
        buf = ctypes.create_string_buffer(data, len(data))
        blob_in = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DATA_BLOB()
        if protect:
            ok = _crypt32.CryptProtectData(ctypes.byref(blob_in), "MeinMailprogramm", None, None, None,
                                           0x01, ctypes.byref(blob_out))
        else:
            ok = _crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None,
                                             0x01, ctypes.byref(blob_out))
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))
else:
    _dpapi = None


def _local_key():
    """Zufaelliger Schluessel in einer Datei (Ersatz, falls die Windows-Verschluesselung nicht geht)."""
    path = os.path.join(data_dir(), "schluessel.bin")
    try:
        with open(path, "rb") as f:
            key = f.read()
        if len(key) == 32:
            return key
    except OSError:
        pass
    key = secrets.token_bytes(32)
    with open(path, "wb") as f:
        f.write(key)
    return key


def _keystream_xor(key, nonce, data):
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        out += hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(a ^ b for a, b in zip(data, out))


def _key_protect(text):
    key, nonce = _local_key(), secrets.token_bytes(16)
    ct = _keystream_xor(key, nonce, text.encode("utf-8"))
    tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
    return "key:" + base64.b64encode(nonce + tag + ct).decode()


def _key_reveal(raw):
    key = _local_key()
    nonce, tag, ct = raw[:16], raw[16:32], raw[32:]
    if not hmac.compare_digest(tag, hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]):
        raise ValueError("Schluessel passt nicht")
    return _keystream_xor(key, nonce, ct).decode("utf-8")


def protect_secret(text):
    """Verschluesselt das Passwort - bevorzugt mit dem Windows-Benutzerkonto (DPAPI)."""
    if not text:
        return ""
    if _dpapi:
        try:
            stored = "dpapi:" + base64.b64encode(_dpapi(text.encode("utf-8"), True)).decode()
            if reveal_secret(stored, strict=True) == text:   # Gegenprobe: laesst es sich wieder entschluesseln?
                return stored
        except Exception as exc:
            log(f"Windows-Verschluesselung nicht nutzbar, verwende Ersatz: {exc}")
    return _key_protect(text)


def reveal_secret(stored, strict=False):
    if not stored:
        return ""
    kind, _, payload = stored.partition(":")
    try:
        raw = base64.b64decode(payload)
        if kind == "dpapi":
            return _dpapi(raw, False).decode("utf-8")
        if kind == "key":
            return _key_reveal(raw)
        return raw.decode("utf-8")
    except Exception as exc:
        if strict:
            raise
        log(f"Passwort konnte nicht entschluesselt werden ({kind}): {exc}")
        raise UserError("Das gespeicherte Passwort fuer dieses Konto kann nicht gelesen werden. "
                        "Bitte oben rechts ueber das Zahnrad bei diesem Konto auf \"Bearbeiten\" klicken, "
                        "das Passwort neu eingeben und speichern.")


# ---------------------------------------------------------------------------
# Konten
# ---------------------------------------------------------------------------

class AccountStore:
    FIELDS = ["name", "email", "display_name", "username", "imap_host", "imap_port",
              "smtp_host", "smtp_port", "smtp_security", "signature", "save_sent", "color", "provider"]

    def __init__(self):
        self.path = os.path.join(data_dir(), "konten.json")
        self.lock = threading.Lock()
        self.accounts = []
        if os.path.exists(self.path):
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    self.accounts = json.load(f).get("accounts", [])
            except Exception:
                self.accounts = []

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"accounts": self.accounts}, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    @staticmethod
    def public(acc):
        out = {k: acc.get(k) for k in AccountStore.FIELDS}
        out["id"] = acc["id"]
        out["has_password"] = bool(acc.get("password"))
        return out

    def list(self):
        with self.lock:
            return [dict(a) for a in self.accounts]

    def get(self, acc_id):
        with self.lock:
            for a in self.accounts:
                if a["id"] == acc_id:
                    return dict(a)
        raise UserError("Konto nicht gefunden.")

    def upsert(self, data):
        with self.lock:
            acc = None
            if data.get("id"):
                acc = next((a for a in self.accounts if a["id"] == data["id"]), None)
            if acc is None:
                acc = {"id": uuid.uuid4().hex[:12]}
                self.accounts.append(acc)
            for k in self.FIELDS:
                if k in data:
                    acc[k] = data[k]
            acc["imap_port"] = int(acc.get("imap_port") or 993)
            acc["smtp_port"] = int(acc.get("smtp_port") or 587)
            if not acc.get("username"):
                acc["username"] = acc.get("email", "")
            if data.get("password"):
                acc["password"] = protect_secret(data["password"])
            self._save()
            return dict(acc)

    def delete(self, acc_id):
        with self.lock:
            self.accounts = [a for a in self.accounts if a["id"] != acc_id]
            self._save()

    def reorder(self, ids):
        with self.lock:
            order = {i: n for n, i in enumerate(ids)}
            self.accounts.sort(key=lambda a: order.get(a["id"], 999))
            self._save()


def log(text):
    """Schreibt Fehler in eine Logdatei (wichtig, wenn ohne schwarzes Fenster gestartet)."""
    try:
        path = os.path.join(data_dir(), "log.txt")
        if os.path.exists(path) and os.path.getsize(path) > 500_000:
            os.replace(path, path + ".alt")
        with open(path, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + text.rstrip() + "\n")
    except Exception:
        pass
    if sys.stderr:
        try:
            sys.stderr.write(text.rstrip() + "\n")
        except Exception:
            pass


class UserError(Exception):
    """Fehler mit verstaendlicher deutscher Meldung."""


def friendly_error(exc):
    if isinstance(exc, UserError):
        return str(exc)
    text = str(exc)
    low = text.lower()
    if isinstance(exc, smtplib.SMTPAuthenticationError) or (
            isinstance(exc, imaplib.IMAP4.error) and any(
                w in low for w in ("authenticat", "login", "credentials", "password", "invalid"))):
        return ("Anmeldung fehlgeschlagen. Bitte Benutzername und Passwort pruefen. "
                "Gmail braucht ein App-Passwort, bei GMX muss IMAP in den Einstellungen erlaubt sein, "
                "und bei Uni-/Arbeits-Konten kann die IT den Zugriff gesperrt haben.")
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "Mindestens eine Empfaengeradresse wurde vom Server abgelehnt. Bitte Adressen pruefen."
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return "Der Server hat die Absenderadresse abgelehnt. Stimmt die E-Mail-Adresse im Konto?"
    if isinstance(exc, socket.gaierror):
        return "Server nicht gefunden. Bitte Serveradresse und Internetverbindung pruefen."
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "Zeitueberschreitung: Der Server antwortet nicht. Bitte Port und Internetverbindung pruefen."
    if isinstance(exc, ConnectionRefusedError):
        return "Verbindung abgelehnt. Bitte Serveradresse und Port pruefen."
    if isinstance(exc, ssl.SSLError):
        return "Die verschluesselte Verbindung ist fehlgeschlagen. Bitte Port und Verschluesselungsart pruefen."
    if isinstance(exc, smtplib.SMTPException):
        return "Fehler beim Senden: " + text
    if isinstance(exc, (imaplib.IMAP4.error, imaplib.IMAP4.abort)):
        return "Fehler vom Mailserver: " + text
    if isinstance(exc, OSError):
        return "Verbindungsfehler: " + text
    return f"Unerwarteter Fehler ({type(exc).__name__}): {text}"


# ---------------------------------------------------------------------------
# IMAP-Hilfen
# ---------------------------------------------------------------------------

def utf7_decode(s):
    out, i = [], 0
    while i < len(s):
        if s[i] == "&":
            j = s.find("-", i)
            if j == -1:
                out.append(s[i:])
                break
            if j == i + 1:
                out.append("&")
            else:
                b = s[i + 1:j].replace(",", "/")
                b += "=" * (-len(b) % 4)
                try:
                    out.append(base64.b64decode(b).decode("utf-16-be"))
                except Exception:
                    out.append(s[i:j + 1])
            i = j + 1
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def utf7_encode(s):
    out, buf = [], []

    def flush():
        if buf:
            b = "".join(buf).encode("utf-16-be")
            out.append("&" + base64.b64encode(b).decode().rstrip("=").replace("/", ",") + "-")
            buf.clear()

    for ch in s:
        if 0x20 <= ord(ch) <= 0x7E:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            buf.append(ch)
    flush()
    return "".join(out)


def qmb(name):
    """Ordnername fuer IMAP-Befehle (kodiert und in Anfuehrungszeichen)."""
    enc = utf7_encode(name).replace("\\", "\\\\").replace('"', '\\"')
    return '"' + enc + '"'


def check(typ, data, what="IMAP-Befehl"):
    if typ != "OK":
        msg = b" ".join(d for d in data if isinstance(d, bytes)).decode("utf-8", "replace") if data else ""
        raise UserError(f"{what} fehlgeschlagen: {msg}".strip())
    return data


SPECIAL = {
    "\\inbox": "inbox", "\\sent": "sent", "\\drafts": "drafts", "\\trash": "trash",
    "\\junk": "junk", "\\archive": "archive", "\\all": "all", "\\flagged": "flagged",
    "\\important": "important",
}
NAME_GUESS = {
    "sent": ["gesendet", "sent", "gesendete elemente", "sent items", "sent messages", "gesendete objekte"],
    "drafts": ["entwürfe", "entwurf", "drafts", "draft"],
    "trash": ["papierkorb", "trash", "gelöscht", "gelöschte elemente", "deleted items", "deleted messages", "deleted"],
    "junk": ["spam", "junk", "junk-e-mail", "junk e-mail", "spamverdacht", "junk email"],
    "archive": ["archiv", "archive"],
}
SPECIAL_ORDER = ["inbox", "drafts", "sent", "archive", "junk", "trash"]

LIST_RE = re.compile(rb'\((?P<flags>[^)]*)\)\s+(?P<delim>"(?:[^"\\]|\\.)*"|NIL)\s+(?P<name>.*)$', re.I)


def parse_list(data):
    folders = []
    for item in data:
        if item is None:
            continue
        if isinstance(item, tuple):
            head, lit = item[0], item[1]
            m = LIST_RE.match(head.rstrip())
            if not m:
                continue
            raw_name = lit.decode("utf-8", "replace")
        else:
            m = LIST_RE.match(item.strip())
            if not m:
                continue
            raw_name = m.group("name").decode("utf-8", "replace").strip()
            if raw_name.startswith('"') and raw_name.endswith('"'):
                raw_name = raw_name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        flags = [f.lower() for f in m.group("flags").decode("ascii", "replace").split()]
        delim = m.group("delim").decode()
        delim = None if delim.upper() == "NIL" else delim[1:-1].replace("\\\\", "\\")
        name = utf7_decode(raw_name)
        folders.append({"name": name, "delim": delim, "flags": flags})
    return folders


def classify_folders(folders):
    used = set()
    for f in folders:
        f["special"] = None
        if f["name"].upper() == "INBOX":
            f["special"] = "inbox"
        else:
            for fl in f["flags"]:
                if fl in SPECIAL and SPECIAL[fl] not in used:
                    f["special"] = SPECIAL[fl]
                    break
        if f["special"]:
            used.add(f["special"])
    for kind, names in NAME_GUESS.items():
        if kind in used:
            continue
        for f in folders:
            leaf = f["name"].split(f["delim"])[-1] if f["delim"] else f["name"]
            if not f["special"] and leaf.lower() in names and "\\noselect" not in f["flags"]:
                f["special"] = kind
                used.add(kind)
                break
    for f in folders:
        f["selectable"] = "\\noselect" not in f["flags"] and "\\nonexistent" not in f["flags"]
        parts = f["name"].split(f["delim"]) if f["delim"] else [f["name"]]
        f["depth"] = len(parts) - 1
        f["label"] = parts[-1]

    def key(f):
        if f["special"] in SPECIAL_ORDER:
            return (0, SPECIAL_ORDER.index(f["special"]), "")
        return (1, 0, f["name"].lower())

    specials = sorted([f for f in folders if f["special"] in SPECIAL_ORDER], key=key)
    rest = sorted([f for f in folders if f["special"] not in SPECIAL_ORDER], key=lambda f: f["name"].lower())
    return specials + rest


def find_special(folders, kind):
    for f in folders:
        if f.get("special") == kind:
            return f["name"]
    return None


class ImapPool:
    """Haelt pro Konto eine offene IMAP-Verbindung."""

    def __init__(self):
        self.conns = {}
        self.locks = {}
        self.folder_cache = {}
        self.glock = threading.Lock()

    def lock(self, acc_id):
        with self.glock:
            return self.locks.setdefault(acc_id, threading.RLock())

    def drop(self, acc_id):
        c = self.conns.pop(acc_id, None)
        if c:
            try:
                c.logout()
            except Exception:
                pass

    @staticmethod
    def connect(acc, password=None):
        host, port = acc["imap_host"], int(acc.get("imap_port") or 993)
        ctx = ssl.create_default_context()
        if port == 143:
            c = imaplib.IMAP4(host, port, timeout=TIMEOUT)
            c.starttls(ssl_context=ctx)
        else:
            c = imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=TIMEOUT)
        pw = password if password is not None else reveal_secret(acc.get("password", ""))
        user = acc.get("username") or acc["email"]
        try:
            c.login(user, pw)
        except UnicodeEncodeError:
            # Passwoerter mit Umlauten
            c._encoding = "utf-8"  # noqa
            c.login(user, pw)
        return c

    def run(self, acc, fn):
        """Fuehrt fn(conn) aus; baut die Verbindung bei Abbruch einmal neu auf."""
        with self.lock(acc["id"]):
            for attempt in (1, 2):
                c = self.conns.get(acc["id"])
                try:
                    if c is None:
                        c = self.connect(acc)
                        self.conns[acc["id"]] = c
                    return fn(c)
                except (imaplib.IMAP4.abort, OSError, ssl.SSLError) as e:
                    self.drop(acc["id"])
                    if attempt == 2 or isinstance(e, (socket.gaierror, ConnectionRefusedError)):
                        raise

    def folders(self, acc, refresh=False):
        if not refresh and acc["id"] in self.folder_cache:
            return self.folder_cache[acc["id"]]

        def fn(c):
            return classify_folders(parse_list(check(*c.list(), what="Ordnerliste")))

        res = self.run(acc, fn)
        self.folder_cache[acc["id"]] = res
        return res


# ---------------------------------------------------------------------------
# Nachrichten lesen
# ---------------------------------------------------------------------------

def header_str(msg, name):
    try:
        v = msg.get(name)
        return str(v) if v is not None else ""
    except Exception:
        raw = msg.get_all(name) or []
        return " ".join(str(r) for r in raw)


def addr_list(value):
    out = []
    for name, addr in email.utils.getaddresses([value or ""]):
        if addr or name:
            out.append({"name": name, "email": addr})
    return out


def parse_date(value, fallback=None):
    try:
        if value:
            d = email.utils.parsedate_to_datetime(value)
            if d.tzinfo is None:
                return d.timestamp()
            return d.timestamp()
    except Exception:
        pass
    return fallback


def parse_fetch(data):
    entries, cur = [], None
    for item in data:
        if isinstance(item, tuple):
            cur = {"meta": item[0], "lit": item[1]}
            entries.append(cur)
        elif isinstance(item, bytes) and cur is not None:
            cur["meta"] += b" " + item
    return entries


def meta_info(meta):
    uid = re.search(rb"UID (\d+)", meta)
    flags = re.search(rb"FLAGS \(([^)]*)\)", meta)
    idate = re.search(rb'INTERNALDATE "([^"]+)"', meta)
    size = re.search(rb"RFC822\.SIZE (\d+)", meta)
    ts = None
    if idate:
        try:
            ts = time.mktime(imaplib.Internaldate2tuple(b'INTERNALDATE "' + idate.group(1) + b'"'))
        except Exception:
            ts = None
    return {
        "uid": int(uid.group(1)) if uid else None,
        "flags": flags.group(1).decode().split() if flags else [],
        "idate": ts,
        "size": int(size.group(1)) if size else 0,
    }


def select(c, folder):
    typ, data = c.select(qmb(folder))
    if typ != "OK":
        raise UserError(f"Ordner '{folder}' kann nicht geoeffnet werden.")
    return int(data[0] or 0) if data and data[0] else 0


def uid_search(c, query):
    if not query:
        return check(*c.uid("SEARCH", None, "ALL"), what="Suche")
    q = query.strip()
    if all(ord(ch) < 128 for ch in q):
        safe = '"' + q.replace("\\", "\\\\").replace('"', '\\"') + '"'
        typ, data = c.uid("SEARCH", None, "TEXT", safe)
    else:
        c.literal = q.encode("utf-8")
        typ, data = c.uid("SEARCH", "CHARSET", "UTF-8", "TEXT")
    return check(typ, data, what="Suche")


def list_messages(pool, acc, folder, offset=0, query=""):
    def fn(c):
        total = select(c, folder)
        data = uid_search(c, query)
        uids = [int(x) for x in (data[0] or b"").split()]
        uids.sort(reverse=True)
        page = uids[offset:offset + PAGE_SIZE]
        msgs = []
        if page:
            typ, fdata = c.uid("FETCH", ",".join(str(u) for u in page),
                               "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS "
                               "(FROM TO CC SUBJECT DATE CONTENT-TYPE)])")
            check(typ, fdata, what="Abrufen")
            for e in parse_fetch(fdata):
                info = meta_info(e["meta"])
                if info["uid"] is None:
                    continue
                h = email.message_from_bytes(e["lit"] or b"", policy=default_policy)
                ctype = header_str(h, "Content-Type").lower()
                frm = addr_list(header_str(h, "From"))
                msgs.append({
                    "uid": info["uid"],
                    "seen": "\\Seen" in info["flags"],
                    "flagged": "\\Flagged" in info["flags"],
                    "answered": "\\Answered" in info["flags"],
                    "from": frm[0] if frm else {"name": "", "email": ""},
                    "to": addr_list(header_str(h, "To")),
                    "subject": header_str(h, "Subject"),
                    "date": parse_date(header_str(h, "Date"), info["idate"]) or info["idate"],
                    "size": info["size"],
                    "attachment": "multipart/mixed" in ctype,
                })
        msgs.sort(key=lambda m: m["uid"], reverse=True)
        return {"messages": msgs, "total": len(uids), "folder_total": total,
                "offset": offset, "has_more": offset + PAGE_SIZE < len(uids)}

    return pool.run(acc, fn)


def fetch_raw(pool, acc, folder, uid, mark_seen=True):
    def fn(c):
        select(c, folder)
        typ, data = c.uid("FETCH", str(uid), "(BODY.PEEK[])")
        check(typ, data, what="Abrufen")
        entries = parse_fetch(data)
        if not entries:
            raise UserError("Die E-Mail wurde nicht gefunden (vielleicht wurde sie inzwischen verschoben).")
        if mark_seen:
            c.uid("STORE", str(uid), "+FLAGS", "(\\Seen)")
        return entries[0]["lit"]

    return pool.run(acc, fn)


class _TextExtractor(HTMLParser):
    BLOCK = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script", "head"):
            self.skip += 1
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("style", "script", "head") and self.skip:
            self.skip -= 1
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, d):
        if not self.skip:
            self.parts.append(d)


def html_to_text(html):
    p = _TextExtractor()
    try:
        p.feed(html)
    except Exception:
        return re.sub(r"<[^>]+>", " ", html)
    text = "".join(p.parts)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*\n\s*\n+", "\n\n", text)
    return text.strip()


def part_text(part):
    try:
        return part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode(part.get_content_charset() or "utf-8", "replace")


def part_filename(part):
    try:
        fn = part.get_filename()
    except Exception:
        fn = None
    return fn


def parse_message(raw):
    msg = email.message_from_bytes(raw, policy=default_policy)
    html_part = text_part = None
    try:
        html_part = msg.get_body(preferencelist=("html",))
    except Exception:
        pass
    try:
        text_part = msg.get_body(preferencelist=("plain",))
    except Exception:
        pass

    attachments, cids = [], {}
    for idx, part in enumerate(msg.walk()):
        if part.is_multipart() or part is html_part or part is text_part:
            continue
        ctype = part.get_content_type()
        fname = part_filename(part)
        cid = (part.get("Content-ID") or "").strip().strip("<>")
        disp = (part.get_content_disposition() or "")
        if ctype == "message/rfc822" and not fname:
            fname = "weitergeleitete-nachricht.eml"
        if cid and ctype.startswith("image/") and disp != "attachment":
            payload = part.get_payload(decode=True) or b""
            cids[cid] = f"data:{ctype};base64," + base64.b64encode(payload).decode()
            if not fname:
                continue
        if fname or disp == "attachment" or not ctype.startswith("text/"):
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "index": idx,
                "name": fname or f"anhang-{idx}",
                "type": ctype,
                "size": len(payload),
                "inline": bool(cid),
            })

    html = part_text(html_part) if html_part is not None else None
    text = part_text(text_part) if text_part is not None else None
    if html and cids:
        html = re.sub(r"cid:(<)?([^\"'\s>)]+)>?", lambda m: cids.get(m.group(2), m.group(0)), html)
    remote = bool(html and re.search(r"""(src|background)\s*=\s*["']?\s*https?://|url\(\s*["']?https?://""", html, re.I))
    quote_text = text if text else (html_to_text(html) if html else "")
    return {
        "subject": header_str(msg, "Subject"),
        "from": addr_list(header_str(msg, "From")),
        "to": addr_list(header_str(msg, "To")),
        "cc": addr_list(header_str(msg, "Cc")),
        "reply_to": addr_list(header_str(msg, "Reply-To")),
        "date": parse_date(header_str(msg, "Date")),
        "message_id": header_str(msg, "Message-ID").strip(),
        "references": header_str(msg, "References").strip(),
        "html": html,
        "text": text,
        "quote_text": quote_text or "",
        "has_remote": remote,
        "attachments": attachments,
    }


def get_attachment(raw, index):
    msg = email.message_from_bytes(raw, policy=default_policy)
    for idx, part in enumerate(msg.walk()):
        if idx == index:
            if part.get_content_type() == "message/rfc822":
                payload = part.get_payload()
                data = payload[0].as_bytes() if isinstance(payload, list) else (part.get_payload(decode=True) or b"")
            else:
                data = part.get_payload(decode=True) or b""
            return part_filename(part) or f"anhang-{idx}", part.get_content_type(), data
    raise UserError("Anhang nicht gefunden.")


# ---------------------------------------------------------------------------
# Nachrichten aendern (gelesen, verschieben, loeschen)
# ---------------------------------------------------------------------------

def uid_set(uids):
    return ",".join(str(int(u)) for u in uids)


def set_flags(pool, acc, folder, uids, flag, on):
    def fn(c):
        select(c, folder)
        check(*c.uid("STORE", uid_set(uids), "+FLAGS" if on else "-FLAGS", f"({flag})"), what="Markieren")
        return True

    return pool.run(acc, fn)


def move_messages(pool, acc, folder, uids, target):
    if target == folder:
        return True

    def fn(c):
        select(c, folder)
        caps = getattr(c, "capabilities", ()) or ()
        if "MOVE" in caps:
            check(*c.uid("MOVE", uid_set(uids), qmb(target)), what="Verschieben")
        else:
            check(*c.uid("COPY", uid_set(uids), qmb(target)), what="Verschieben")
            check(*c.uid("STORE", uid_set(uids), "+FLAGS", "(\\Deleted)"), what="Verschieben")
            if "UIDPLUS" in caps:
                c.uid("EXPUNGE", uid_set(uids))
            else:
                c.expunge()
        return True

    return pool.run(acc, fn)


def delete_messages(pool, acc, folder, uids):
    folders = pool.folders(acc)
    trash = find_special(folders, "trash")
    if trash and trash != folder:
        return move_messages(pool, acc, folder, uids, trash)

    def fn(c):
        select(c, folder)
        check(*c.uid("STORE", uid_set(uids), "+FLAGS", "(\\Deleted)"), what="Loeschen")
        caps = getattr(c, "capabilities", ()) or ()
        if "UIDPLUS" in caps:
            c.uid("EXPUNGE", uid_set(uids))
        else:
            c.expunge()
        return True

    return pool.run(acc, fn)


def unread_count(pool, acc):
    def fn(c):
        typ, data = c.status("INBOX", "(UNSEEN)")
        check(typ, data, what="Status")
        m = re.search(rb"UNSEEN (\d+)", data[0] if isinstance(data[0], bytes) else b"")
        return int(m.group(1)) if m else 0

    return pool.run(acc, fn)


# ---------------------------------------------------------------------------
# Senden & Entwuerfe
# ---------------------------------------------------------------------------

def clean_addresses(value, field):
    if not value:
        return ""
    value = value.replace(";", ",")
    pairs = email.utils.getaddresses([value])
    out = []
    for name, addr in pairs:
        if not addr:
            continue
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", addr):
            raise UserError(f"Die Adresse '{addr}' im Feld {field} sieht nicht gueltig aus.")
        out.append(email.utils.formataddr((name, addr)) if name else addr)
    return ", ".join(out)


def build_message(acc, data, pool=None):
    m = EmailMessage()
    sender = acc.get("email", "")
    m["From"] = email.utils.formataddr((acc.get("display_name") or "", sender)) if acc.get("display_name") else sender
    to = clean_addresses(data.get("to", ""), "An")
    cc = clean_addresses(data.get("cc", ""), "CC")
    bcc = clean_addresses(data.get("bcc", ""), "BCC")
    if to:
        m["To"] = to
    if cc:
        m["Cc"] = cc
    if bcc:
        m["Bcc"] = bcc
    m["Subject"] = data.get("subject", "")
    m["Date"] = email.utils.formatdate(localtime=True)
    domain = sender.split("@")[-1] if "@" in sender else None
    m["Message-ID"] = email.utils.make_msgid(domain=domain)
    if data.get("in_reply_to"):
        m["In-Reply-To"] = data["in_reply_to"]
        refs = (data.get("references") or "").strip()
        m["References"] = (refs + " " + data["in_reply_to"]).strip() if data["in_reply_to"] not in refs else refs
    m["X-Mailer"] = "Mein Mailprogramm"
    m.set_content(data.get("body", ""))

    for att in data.get("attachments") or []:
        content = base64.b64decode(att.get("data", ""))
        ctype = att.get("type") or mimetypes.guess_type(att.get("name", ""))[0] or "application/octet-stream"
        maintype, _, subtype = ctype.partition("/")
        m.add_attachment(content, maintype=maintype or "application", subtype=subtype or "octet-stream",
                         filename=att.get("name") or "anhang")

    fwd = data.get("forward")
    if fwd and fwd.get("indexes") and pool is not None:
        raw = fetch_raw(pool, acc_for(fwd.get("account") or acc["id"]), fwd["folder"], fwd["uid"], mark_seen=False)
        for idx in fwd["indexes"]:
            name, ctype, content = get_attachment(raw, int(idx))
            maintype, _, subtype = ctype.partition("/")
            if maintype == "message":
                maintype, subtype = "application", "octet-stream"
            m.add_attachment(content, maintype=maintype, subtype=subtype, filename=name)
    return m


def smtp_send(acc, msg, password=None):
    host, port = acc["smtp_host"], int(acc.get("smtp_port") or 587)
    security = acc.get("smtp_security") or ("ssl" if port == 465 else "starttls")
    ctx = ssl.create_default_context()
    pw = password if password is not None else reveal_secret(acc.get("password", ""))
    user = acc.get("username") or acc["email"]
    if security == "ssl":
        s = smtplib.SMTP_SSL(host, port, context=ctx, timeout=TIMEOUT)
    else:
        s = smtplib.SMTP(host, port, timeout=TIMEOUT)
        s.ehlo()
        if security == "starttls":
            s.starttls(context=ctx)
            s.ehlo()
    try:
        if msg is None:
            s.login(user, pw)
            return True
        s.login(user, pw)
        s.send_message(msg)
    finally:
        try:
            s.quit()
        except Exception:
            pass
    return True


def append_message(pool, acc, folder, msg, flags):
    def fn(c):
        typ, data = c.append(qmb(folder), flags, imaplib.Time2Internaldate(time.time()), msg.as_bytes())
        check(typ, data, what="Speichern")
        txt = b" ".join(d for d in data if isinstance(d, bytes))
        m = re.search(rb"APPENDUID \d+ (\d+)", txt)
        return int(m.group(1)) if m else None

    return pool.run(acc, fn)


def remove_draft(pool, acc, data):
    if data.get("draft_uid") and data.get("draft_folder"):
        try:
            def fn(c):
                select(c, data["draft_folder"])
                c.uid("STORE", str(int(data["draft_uid"])), "+FLAGS", "(\\Deleted)")
                caps = getattr(c, "capabilities", ()) or ()
                if "UIDPLUS" in caps:
                    c.uid("EXPUNGE", str(int(data["draft_uid"])))
                else:
                    c.expunge()
            pool.run(acc, fn)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Webserver
# ---------------------------------------------------------------------------

STORE = None
POOL = None
TOKEN = secrets.token_urlsafe(24)
EXECUTOR = ThreadPoolExecutor(max_workers=8)


def acc_for(acc_id):
    return STORE.get(acc_id)


def api_accounts(_):
    return {"accounts": [AccountStore.public(a) for a in STORE.list()]}


def api_account_save(data):
    if not data.get("email") or not data.get("imap_host") or not data.get("smtp_host"):
        raise UserError("Bitte E-Mail-Adresse, IMAP-Server und SMTP-Server ausfuellen.")
    if not data.get("id") and not data.get("password"):
        raise UserError("Bitte das Passwort eingeben.")
    acc = STORE.upsert(data)
    POOL.drop(acc["id"])
    POOL.folder_cache.pop(acc["id"], None)
    return {"account": AccountStore.public(acc)}


def api_account_delete(data):
    POOL.drop(data["id"])
    STORE.delete(data["id"])
    return {"ok": True}


def api_account_reorder(data):
    STORE.reorder(data.get("ids") or [])
    return {"ok": True}


def api_account_test(data):
    acc = dict(data)
    password = data.get("password") or None
    if not password and data.get("id"):
        stored = STORE.get(data["id"])
        password = reveal_secret(stored.get("password", ""))
    if not password:
        raise UserError("Bitte das Passwort eingeben.")
    acc.setdefault("username", acc.get("email"))
    if not acc.get("username"):
        acc["username"] = acc.get("email")
    result = {}
    try:
        c = ImapPool.connect(acc, password)
        try:
            c.logout()
        except Exception:
            pass
        result["imap"] = {"ok": True, "message": "Empfang (IMAP) funktioniert."}
    except Exception as e:
        result["imap"] = {"ok": False, "message": friendly_error(e)}
    try:
        smtp_send(acc, None, password)
        result["smtp"] = {"ok": True, "message": "Senden (SMTP) funktioniert."}
    except Exception as e:
        result["smtp"] = {"ok": False, "message": friendly_error(e)}
    return result


def api_unread(_):
    accounts = STORE.list()

    def one(a):
        try:
            return a["id"], {"count": unread_count(POOL, a)}
        except Exception as e:
            return a["id"], {"error": friendly_error(e)}

    return {"unread": dict(EXECUTOR.map(one, accounts))}


def api_folders(q):
    acc = acc_for(q["account"])
    folders = POOL.folders(acc, refresh=q.get("refresh") == "1")
    return {"folders": folders}


def api_messages(q):
    acc = acc_for(q["account"])
    return list_messages(POOL, acc, q["folder"], int(q.get("offset") or 0), q.get("q") or "")


def api_message(q):
    acc = acc_for(q["account"])
    raw = fetch_raw(POOL, acc, q["folder"], int(q["uid"]), mark_seen=q.get("peek") != "1")
    res = parse_message(raw)
    res["uid"] = int(q["uid"])
    res["folder"] = q["folder"]
    return res


def api_flags(data):
    acc = acc_for(data["account"])
    flag = {"seen": "\\Seen", "flagged": "\\Flagged"}[data.get("flag", "seen")]
    set_flags(POOL, acc, data["folder"], data["uids"], flag, bool(data.get("on")))
    return {"ok": True}


def api_move(data):
    acc = acc_for(data["account"])
    move_messages(POOL, acc, data["folder"], data["uids"], data["target"])
    return {"ok": True}


def api_delete(data):
    acc = acc_for(data["account"])
    delete_messages(POOL, acc, data["folder"], data["uids"])
    return {"ok": True}


def api_send(data):
    acc = acc_for(data["account"])
    if not (data.get("to") or data.get("cc") or data.get("bcc")):
        raise UserError("Bitte mindestens einen Empfaenger eintragen.")
    msg = build_message(acc, data, POOL)
    smtp_send(acc, msg)
    warning = None
    if acc.get("save_sent"):
        try:
            sent = find_special(POOL.folders(acc), "sent")
            if sent:
                append_message(POOL, acc, sent, msg, "(\\Seen)")
        except Exception as e:
            warning = "Gesendet, aber die Kopie im Ordner 'Gesendet' konnte nicht gespeichert werden: " + friendly_error(e)
    if data.get("reply_uid") and data.get("reply_folder"):
        try:
            set_flags(POOL, acc_for(data.get("reply_account") or acc["id"]), data["reply_folder"],
                      [data["reply_uid"]], "\\Answered", True)
        except Exception:
            pass
    remove_draft(POOL, acc_for(data.get("draft_account") or acc["id"]), data)
    return {"ok": True, "warning": warning}


def api_draft(data):
    acc = acc_for(data["account"])
    drafts = find_special(POOL.folders(acc), "drafts")
    if not drafts:
        raise UserError("In diesem Konto wurde kein Ordner 'Entwuerfe' gefunden.")
    d = dict(data)
    for k in ("to", "cc", "bcc"):
        try:
            clean_addresses(d.get(k, ""), k)
        except UserError:
            d[k] = ""
    msg = build_message(acc, d, POOL)
    new_uid = append_message(POOL, acc, drafts, msg, "(\\Draft \\Seen)")
    remove_draft(POOL, acc_for(data.get("draft_account") or acc["id"]), data)
    return {"ok": True, "draft_uid": new_uid, "draft_folder": drafts}


LAST_PING = [time.time()]


def api_ping(_):
    LAST_PING[0] = time.time()
    return {"ok": True}


GET_ROUTES = {
    "/api/ping": api_ping,
    "/api/accounts": api_accounts,
    "/api/unread": api_unread,
    "/api/folders": api_folders,
    "/api/messages": api_messages,
    "/api/message": api_message,
}
POST_ROUTES = {
    "/api/accounts/save": api_account_save,
    "/api/accounts/delete": api_account_delete,
    "/api/accounts/reorder": api_account_reorder,
    "/api/accounts/test": api_account_test,
    "/api/flags": api_flags,
    "/api/move": api_move,
    "/api/delete": api_delete,
    "/api/send": api_send,
    "/api/draft": api_draft,
}


class Server(ThreadingHTTPServer):
    """Unter Windows darf nur EIN Programm den Port belegen (sonst antworten zwei Kopien durcheinander)."""
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class Handler(BaseHTTPRequestHandler):
    server_version = "MeinMailprogramm/1.0"

    def log_message(self, fmt, *args):
        pass

    def _host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def _token_ok(self, q):
        return secrets.compare_digest(self.headers.get("X-Token") or q.get("token", ""), TOKEN)

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _err(self, exc):
        status = 400 if isinstance(exc, UserError) else 502
        if not isinstance(exc, UserError):
            log(f"[Fehler] {type(exc).__name__}: {exc}")
        self._send(status, {"error": friendly_error(exc)})

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "Nicht erlaubt"})
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path in ("/", "/index.html"):
            with open(os.path.join(WEB_DIR, "index.html"), "r", encoding="utf-8") as f:
                page = f.read().replace("__TOKEN__", TOKEN)
            return self._send(200, page, "text/html; charset=utf-8",
                              {"Content-Security-Policy":
                               "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                               "img-src 'self' data: blob: https: http:; font-src data: https: http:; "
                               "style-src-elem 'self' 'unsafe-inline' https: http:; "
                               "frame-src 'self' about: data:; connect-src 'self'"})
        if not url.path.startswith("/api/"):
            return self._send(404, {"error": "Nicht gefunden"})
        if not self._token_ok(q):
            return self._send(403, {"error": "Sitzung abgelaufen. Bitte die Seite neu laden (F5).", "reload": True})
        if url.path == "/api/attachment":
            try:
                acc = acc_for(q["account"])
                raw = fetch_raw(POOL, acc, q["folder"], int(q["uid"]), mark_seen=False)
                name, ctype, data = get_attachment(raw, int(q["index"]))
                disp = "inline" if q.get("view") == "1" else "attachment"
                ascii_name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
                return self._send(200, data, "application/octet-stream" if disp == "attachment" else ctype, {
                    "Content-Disposition": f"{disp}; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}",
                    "Content-Security-Policy": "sandbox",
                })
            except Exception as e:
                return self._err(e)
        fn = GET_ROUTES.get(url.path)
        if not fn:
            return self._send(404, {"error": "Nicht gefunden"})
        try:
            self._send(200, fn(q))
        except Exception as e:
            self._err(e)

    def do_POST(self):
        if not self._host_ok():
            return self._send(403, {"error": "Nicht erlaubt"})
        url = urlparse(self.path)
        if not self._token_ok({}):
            return self._send(403, {"error": "Sitzung abgelaufen. Bitte die Seite neu laden (F5).", "reload": True})
        if url.path == "/api/quit":
            self._send(200, {"ok": True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        fn = POST_ROUTES.get(url.path)
        if not fn:
            return self._send(404, {"error": "Nicht gefunden"})
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._send(413, {"error": "Die Anhaenge sind zu gross (max. ca. 40 MB)."})
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
            self._send(200, fn(data))
        except Exception as e:
            self._err(e)


def already_running():
    """Laeuft das Programm schon? Dann nur den Browser oeffnen."""
    path = os.path.join(data_dir(), "laeuft.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            info = json.load(f)
        req = urllib.request.Request(f"http://127.0.0.1:{int(info['port'])}/api/ping",
                                     headers={"X-Token": info["token"]})
        with urllib.request.urlopen(req, timeout=2) as r:
            if r.status == 200:
                return f"http://127.0.0.1:{int(info['port'])}/"
    except Exception:
        pass
    return None


def write_run_file(port):
    try:
        with open(os.path.join(data_dir(), "laeuft.json"), "w", encoding="utf-8") as f:
            json.dump({"port": port, "token": TOKEN, "pid": os.getpid()}, f)
    except Exception:
        pass


def watchdog(server, limit=180):
    """Beendet das Programm, wenn kein Browser-Fenster mehr offen ist."""
    while True:
        time.sleep(15)
        if time.time() - LAST_PING[0] > limit:
            log("Kein Browser-Fenster mehr offen - Programm wird beendet.")
            server.shutdown()
            return


def main():
    global STORE, POOL
    auto_exit = "--auto-exit" in sys.argv
    running = already_running()
    if running:
        print("Das Mailprogramm laeuft bereits - es wird im Browser geoeffnet.")
        webbrowser.open(running)
        return
    STORE = AccountStore()
    POOL = ImapPool()
    server = None
    start_port = int(os.environ.get("MAILPROGRAMM_PORT") or 8765)
    for port in range(start_port, start_port + 30):
        try:
            server = Server(("127.0.0.1", port), Handler)
            break
        except OSError:
            continue
    if server is None:
        print("Kein freier Port gefunden. Bitte den Computer neu starten und es erneut versuchen.")
        log("Kein freier Port gefunden.")
        sys.exit(1)
    server.daemon_threads = True
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    write_run_file(server.server_address[1])
    log(f"Gestartet auf {url}")
    if auto_exit:
        threading.Thread(target=watchdog, args=(server,), daemon=True).start()
    print("=" * 60)
    print("  Mein Mailprogramm laeuft.")
    print(f"  Adresse: {url}")
    if auto_exit:
        print("  Beendet sich automatisch, wenn der Browser-Tab geschlossen ist.")
    else:
        print("  Zum Beenden dieses Fenster schliessen.")
    print("=" * 60)
    if os.environ.get("MAILPROGRAMM_NO_BROWSER") != "1":
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            path = os.path.join(data_dir(), "laeuft.json")
            with open(path, "r", encoding="utf-8") as f:
                if json.load(f).get("pid") == os.getpid():
                    os.remove(path)
        except Exception:
            pass


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa
        import traceback
        log("Absturz:\n" + traceback.format_exc())
        raise
