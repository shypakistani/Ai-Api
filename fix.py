import re
import shutil
import datetime
import pathlib

UID_VAL  = "8527279984"
PASS_VAL = "Rishu_40E6ECEAE215"

here = pathlib.Path(__file__).resolve().parent
py = here / "main.py"
if not py.exists():
    raise SystemExit("[!] main.py not found next to patch.py")

backup = py.with_name(py.name + ".bak_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
shutil.copy2(py, backup)
print(f"[*] backup: {backup.name}")

src = py.read_text(encoding="utf-8")

# --- 1. fix get_access_token data dict ---
before = src
src = re.sub(r'"uid"\s*:\s*8527279984',          '"uid": uid',        src)
src = re.sub(r'"password"\s*:\s*Rishu_40E6ECEAE215', '"password": password', src)
if src != before:
    print("[+] get_access_token wired to (uid, password)")
else:
    print("[~] get_access_token: hardcoded block not found (already patched?)")

# --- 2. set VoiceBot creds ---
if "VoiceBot(" in src:
    before = src
    src = re.sub(
        r'VoiceBot\(\s*uid\s*=\s*"[^"]*"',
        f'VoiceBot(uid="{UID_VAL}"',
        src,
    )
    src = re.sub(
        r'(VoiceBot\([^)]*password\s*=\s*)"[^"]*"',
        rf'\1"{PASS_VAL}"',
        src,
    )
    if src != before:
        print(f"[+] VoiceBot creds set -> uid={UID_VAL}")
    else:
        print("[~] VoiceBot( found but creds kwargs not matched — check call site")
else:
    # no call site — append a runner block
    runner = f'''

# ---- appended by patch.py ----
if __name__ == "__main__":
    class _Pool:
        def __init__(self):
            self.lock = threading.RLock()
            self.bots = {{}}
        def claim(self, bot, group):
            return True
        def release(self, bot):
            pass

    pool = _Pool()
    bot = VoiceBot(uid="{UID_VAL}", password="{PASS_VAL}", pool=pool, is_primary=True)
    pool.bots[bot.uid] = bot

    if bot.connect():
        print(f"[OK] {{bot.name}} online | uid={{bot.AccounT_Uid}} | region={{bot.region}}")
        try:
            while True:
                time.sleep(60)
        except KeyboardInterrupt:
            pass
        finally:
            bot.shutdown()
    else:
        print(f"[FAIL] {{bot.login_error}}")
'''
    src = src + runner
    print(f"[+] runner block appended -> uid={UID_VAL}")

py.write_text(src, encoding="utf-8")
print("[*] done. run: python main.py")