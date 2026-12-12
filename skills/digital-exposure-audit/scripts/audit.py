"""Portable launcher: creates private tool environment from this skill folder alone."""
import json
from pathlib import Path
import subprocess
import sys
import venv

PINS={'sherlock-project':'0.16.2','user-scanner':'1.5.2.7','reportlab':'5.1.3'}
SCRIPTS=Path(__file__).resolve().parent

def environment_ready(python):
    code='import importlib.metadata as m,json; print(json.dumps({k:m.version(k) for k in '+repr(list(PINS))+'}))'
    try:
        result=subprocess.run([str(python),'-c',code],capture_output=True,text=True,timeout=20,check=False)
        return result.returncode==0 and json.loads(result.stdout)==PINS
    except (OSError,ValueError,subprocess.TimeoutExpired):return False

def prepare(path):
    path=Path(path).resolve()
    python=path/('Scripts/python.exe' if sys.platform=='win32' else 'bin/python')
    if environment_ready(python):return python
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    if not python.exists():venv.EnvBuilder(with_pip=True).create(path)
    print('Installing pinned audit tools into the private environment...',flush=True)
    result=subprocess.run([str(python),'-m','pip','install','--disable-pip-version-check',
        *[k+'=='+v for k,v in PINS.items()]],capture_output=True,text=True,timeout=300,check=False)
    if result.returncode or not environment_ready(python):
        raise RuntimeError('Dependency installation failed. Check network access and Python version; no live scan was started.')
    return python

def main(args=None):
    args=list(sys.argv[1:] if args is None else args)
    if sys.version_info<(3,10):raise SystemExit('Python 3.10 or newer is required.')
    if args[:1]==['--prepare'] and len(args)==2:
        print('Audit tools ready:',prepare(args[1]));return 0
    if args==['--doctor']:
        print(json.dumps({'python_supported':sys.version_info>=(3,10),'tools_ready':environment_ready(sys.executable),'required_versions':PINS,'browser_search':'Provided by the assistant host; unavailable tools remain named gaps.'},indent=2));return 0
    if len(args)<2 or args[0].startswith('-'):
        print('Usage: python audit.py scope.json output-directory [--evidence receipts.json] [--browser-evidence browser.json] [--offline] [--no-html]\n       python audit.py --prepare private/tools-env\n       python audit.py --doctor')
        return 2
    # Plans/offline reports need no installation. All identifiers stay in the scope file.
    python=Path(sys.executable)
    if '--plan' not in args and '--offline' not in args and not environment_ready(python):
        python=prepare(Path(args[0]).resolve().parent/'.audit-tools')
    return subprocess.call([str(python),str(SCRIPTS/'live_audit.py'),*args])

if __name__=='__main__':
    try:sys.exit(main())
    except (OSError,RuntimeError,subprocess.TimeoutExpired) as e:
        print(str(e) if isinstance(e,RuntimeError) else 'Setup failed; no scan was started.',file=sys.stderr);sys.exit(2)
