#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The Windows command's fixed guest entry point; caller argv travels as data."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.request


def invocation(payload):
    args = json.loads(base64.b64decode(payload, validate=True).decode('utf-8'))
    if not isinstance(args, list) or not all(isinstance(a, str) and '\0' not in a for a in args):
        raise ValueError('expected an array of arguments without NUL')
    return args


def last_project(home):
    """The folder of the project set up last, or None when nothing names one."""
    try:
        last = (home / '.config/tego/last-project').read_text(encoding='utf-8').strip()
    except FileNotFoundError:
        return None
    return last if Path(last).is_absolute() else None


def enter_working_folder(home, tell):
    """Changes into the last project's folder, or into the home folder. That folder belongs to what ran in it, so
    nothing about it may stop a command. tell says on standard error that it was not used."""
    what = 'read which project was last (~/.config/tego/last-project)'
    try:
        folder = last_project(home)
        if folder:
            shown = ''.join(c for c in folder if c.isprintable())
            what = 'enter the last project folder ' + shown
            os.chdir(folder)
            return
    except (OSError, ValueError):
        if tell:
            print('tego: cannot ' + what + '. Starting in your home folder.', file=sys.stderr)
    os.chdir(home)


def install_release(values):
    tag, base, digest, installer_hash, test_http, yes = [base64.b64decode(v, validate=True).decode('utf-8') for v in values]
    import hashlib
    with tempfile.TemporaryDirectory(prefix='tego-install-') as folder:
        script = Path(folder) / 'install.sh'
        with urllib.request.urlopen(base + '/' + tag + '/install.sh', timeout=300) as source:
            data = source.read()
        if hashlib.sha256(data).hexdigest() != installer_hash:
            raise ValueError('installer digest changed; retry the Windows installer')
        script.write_bytes(data)
        # Windows already checked this exact checksums digest. The Linux step
        # checks the pinned bytes; it must not imply a second publisher check.
        env = dict(os.environ, TEGO_VERSION=tag, TEGO_BASE_URL=base, TEGO_CHECKSUMS_SHA256=digest,
                   TEGO_VERIFY='sha256', TEGO_TEST_HTTP='1' if test_http == 'True' else '',
                   TEGO_YES='1' if yes == 'True' else '')
        installed = subprocess.run(['sh', str(script)], env=env, capture_output=True, text=True)
        if installed.returncode:
            print(installed.stdout + installed.stderr, end='', file=sys.stderr)
            if installed.returncode == 2 and yes != 'True':
                print("In PowerShell, TEGO_YES=1 is a line of its own before the install line: $env:TEGO_YES = '1'", file=sys.stderr)
            return 125
    binary = str(Path.home()/'.local/bin/tego')
    check = subprocess.run([binary, 'machine', 'check', '--json'], capture_output=True, text=True)
    try:
        facts = json.loads(check.stdout) if check.returncode in (0, 1) else {}
    except ValueError:
        facts = {}
    if not facts.get('tier'):
        reason = next(iter(check.stderr.strip().splitlines()), 'the machine check reported no available protection level')
        print('Tego installed, but this PC does not give it a protection level. It will not run agents safely. Reason: ' + reason[:300])
        return 211
    # A usable kernel tier alone does not establish that the guide can start.
    # In particular, default WSL has a private cgroup namespace: the existing
    # governed-caller guard must keep refusing that uncertainty.
    guide = subprocess.run([binary, 'setup', '--json'], capture_output=True, text=True)
    if guide.returncode:
        print("Tego is installed, but the guide's safety check did not pass in this Linux session.")
        return 212
    level = {'landlock': 'Basic', 'cgroup': 'Plus', 'bpflsm': 'Max'}.get(facts['tier'], facts['tier'])
    print('Tego is installed. ' + level + ' protection is available here. Details: tego doctor.')
    return 0


def systemd_says(*question):
    answer = subprocess.run(['/usr/bin/systemctl', *question], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True)
    return answer.stdout.strip()


def user_services_start():
    """True while systemd may still open this user's bus, False when it will not, None when systemd does not answer."""
    # The system's state is asked first: once its start is over, a user manager that is not active stays so.
    system = systemd_says('is-system-running')
    if system in ('', 'offline', 'unknown'):
        return None
    manager = systemd_says('show', '--property=ActiveState', '--value', 'user@' + str(os.getuid()) + '.service')
    if manager == 'active':
        # A user manager is active once its basic target is reached, and so after its bus socket was opened or was
        # not (it failed, or its package is missing). This question goes to the manager itself and needs no bus.
        socket = systemd_says('--user', 'show', '--property=ActiveState', '--value', 'dbus.socket')
        return socket == 'activating' if socket else None
    return manager != 'failed' and (manager != 'inactive' or system in ('initializing', 'starting'))


def wait_for_user_bus(runtime, no_systemd=60):
    """True when this user's bus is there, False when systemd says it will not come, None when systemd does not
    answer."""
    # A cold WSL command can begin before logind has opened this lingering
    # user's bus. Never run outside the user scope to get past that race.
    # systemd's own state ends the wait, however long a busy computer takes.
    # The limit is only for a Linux where systemd does not answer: nothing
    # there would ever say that the bus will not come.
    deadline = time.monotonic() + no_systemd
    bus = Path(runtime) / 'bus'
    looks = 0
    while not bus.is_socket():
        if looks % 10 == 9:
            coming = user_services_start()
            if coming is False:
                return bus.is_socket()
            if coming is None and time.monotonic() >= deadline:
                return None
        looks += 1
        time.sleep(0.1)
    return True


def main(args):
    home = Path.home()
    scoped = bool(args) and args[0] == '--scoped'
    mode = args[1:2] if scoped else args[:1]
    if mode and mode[0] in ('--install', '--relay', '--dashboard-open', '--ready'):
        # None of these works on a project, and a program reads what they print.
        os.chdir(home)
    else:
        # A person's command is started twice (below): only the start inside the scope says anything.
        enter_working_folder(home, scoped)
    os.environ['PATH'] = str(home / '.local/bin') + ':/usr/local/bin:/usr/bin:/bin'
    os.environ['TEGO_HOST_KIND'] = 'windows'
    uid = os.getuid()
    os.environ['XDG_RUNTIME_DIR'] = '/run/user/' + str(uid)
    os.environ.pop('DBUS_SESSION_BUS_ADDRESS', None)
    os.environ.pop('TEGO_WINDOWS_NATIVE', None)
    if args and args[0] == '--scoped':
        cgroup = Path('/proc/self/cgroup').read_text()
        if '/user@' + str(uid) + '.service/' not in cgroup:
            raise RuntimeError('scope entry did not reach this user manager: ' + cgroup.strip())
        if args[1] == '--ready':
            print('TEGO_SCOPE_READY', flush=True)
            while sys.stdin.buffer.read(4096):
                pass
            return 0
        if args[1] == '--install':
            return install_release(args[2:])
        # The dashboard relay's two Linux modes (docs/adr/0123, "A browser on Windows"): fixed arguments only,
        # started here, inside this user's scope, so their sockets to the dashboard are made outside every run.
        # Standard output is the relay's binary pipe or its one open line: nothing else may be printed to it.
        if args[1] in ('--relay', '--dashboard-open'):
            mode = 'serve' if args[1] == '--relay' else 'open'
            return os.execv(str(home/'.local/bin/tego'), ['tego', 'dashboard-relay', mode])
        command = invocation(args[1])
        if command[:1] == ['shell']:
            if len(command) == 1:
                print("In Tego's Linux, inside Windows: " + os.getcwd() + '. Type exit to go back to Windows.', flush=True)
            return os.execv('/bin/bash', ['bash', '-l'] + command[1:])
        if command == ['serve', '--open']:
            command = ['dashboard']
        # Said only to commands the Windows tego command runs (never to the shell above): the Windows command
        # opens the dashboard in the person's browser after tego dashboard or the guide returns.
        os.environ['TEGO_WINDOWS_NATIVE'] = '1'
        return os.execv(str(home/'.local/bin/tego'), ['tego'] + command)
    # Only fixed bootstrap code crosses the command-line parser. systemd's
    # environment expansion cannot reinterpret the base64 payload.
    ready = wait_for_user_bus(os.environ['XDG_RUNTIME_DIR'])
    if not ready:
        # The wait ends only when waiting longer would not help, so neither line says to wait.
        why = "systemd in Tego's Linux does not answer" if ready is None else "Linux user services did not start in Tego's Linux"
        print('tego: ' + why + '. Next: in PowerShell, run wsl --terminate tego (this ends whatever still runs in '
              "Tego's Linux), then retry this command.", file=sys.stderr)
        return 125
    command = ['/usr/bin/systemd-run', '--user', '--scope', '--quiet', '--',
               '/usr/bin/python3', str(Path(__file__).resolve()), '--scoped'] + args
    return os.execv(command[0], command)


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        next_step = '' if '--install' in sys.argv[1:] else '. Next: type exit to return to Windows if needed, then rerun the Windows installer.'
        print('tego: ' + str(error) + next_step, file=sys.stderr)
        sys.exit(125)
