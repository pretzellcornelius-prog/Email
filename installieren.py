"""
Richtet Mein Mailprogramm auf Windows ein:
 - kopiert das Programm nach %LOCALAPPDATA%\\MeinMailprogramm
 - legt ein Symbol auf dem Desktop und im Startmenue an
 - startet das Programm
Wird von INSTALLIEREN.bat aufgerufen.
"""
import base64
import os
import shutil
import subprocess
import sys

SRC = os.path.dirname(os.path.abspath(__file__))
FILES = ["mailprogramm.py", "ANLEITUNG.txt", os.path.join("web", "index.html"), os.path.join("web", "mailprogramm.ico")]


def ps_quote(text):
    return "'" + text.replace("'", "''") + "'"


def run_powershell(script):
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    return subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
                          capture_output=True, text=True)


def stop_running_copy():
    """Beendet eine noch laufende (alte) Kopie, damit die neue Version startet."""
    import json, time, urllib.request
    path = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "MeinMailprogramm", "laeuft.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            info = json.load(f)
    except Exception:
        return
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{int(info['port'])}/api/quit", data=b"{}",
                                     headers={"X-Token": info["token"], "Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=3)
        time.sleep(1.5)
    except Exception:
        pass
    pid = info.get("pid")
    if pid:
        subprocess.run(["taskkill", "/PID", str(int(pid)), "/F"], capture_output=True)
    try:
        os.remove(path)
    except OSError:
        pass


def main():
    if os.name != "nt":
        print("Diese Installation ist fuer Windows gedacht.")
        return 1
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    target = os.path.join(base, "MeinMailprogramm")
    stop_running_copy()
    print("  [1/3] Kopiere das Programm nach:")
    print("        " + target)
    os.makedirs(os.path.join(target, "web"), exist_ok=True)
    for rel in FILES:
        src = os.path.join(SRC, rel)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(target, rel))
    with open(os.path.join(target, "Mailprogramm starten.bat"), "w", newline="") as f:
        f.write('@echo off\r\ncd /d "%~dp0"\r\nstart "" "{}" "%~dp0mailprogramm.py" --auto-exit\r\n'.format(
            pythonw()))

    print("  [2/3] Lege das Symbol auf dem Desktop und im Startmenue an ...")
    script = f"""
$ErrorActionPreference = 'Stop'
$ws = New-Object -ComObject WScript.Shell
$dirs = @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs'))
foreach ($d in $dirs) {{
  if (-not $d) {{ continue }}
  $l = $ws.CreateShortcut((Join-Path $d 'Mein Mailprogramm.lnk'))
  $l.TargetPath = {ps_quote(pythonw())}
  $l.Arguments = {ps_quote('"' + os.path.join(target, "mailprogramm.py") + '" --auto-exit')}
  $l.WorkingDirectory = {ps_quote(target)}
  $l.IconLocation = {ps_quote(os.path.join(target, "web", "mailprogramm.ico") + ",0")}
  $l.Description = 'Mein Mailprogramm - alle E-Mail-Konten an einem Ort'
  $l.Save()
}}
"""
    res = run_powershell(script)
    if res.returncode != 0:
        print("        Das Desktop-Symbol konnte nicht angelegt werden:")
        print("        " + (res.stderr or res.stdout).strip()[:500])
        print("        Du kannst das Programm trotzdem ueber diese Datei starten:")
        print("        " + os.path.join(target, "Mailprogramm starten.bat"))
    else:
        print("        Fertig: Symbol \"Mein Mailprogramm\" auf dem Desktop.")

    print("  [3/3] Starte das Mailprogramm ...")
    subprocess.Popen([pythonw(), os.path.join(target, "mailprogramm.py"), "--auto-exit"], cwd=target,
                     creationflags=getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
                     close_fds=True)
    return 0


def pythonw():
    exe = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    return exe if os.path.exists(exe) else sys.executable


if __name__ == "__main__":
    sys.exit(main())
