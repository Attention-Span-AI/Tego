#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Data transport tests; no Tego binary or WSL instance is executed."""
import base64
import configparser
import importlib.util
import json
import contextlib
import hashlib
import io
from types import SimpleNamespace
from unittest import mock
import os
import subprocess
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('entry', Path(__file__).with_name('windows-entry.py'))
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)

class EntryTests(unittest.TestCase):
    def test_hostile_arguments_are_data(self):
        args = ['', '--', '--flag=value with spaces', 'quote"and\\backslash', '雪 café', '$(touch SHOULD_NOT_EXIST)', '; & | > <', '$HOME', "a'b", 'line\nbreak']
        payload = base64.b64encode(json.dumps(args, ensure_ascii=False).encode()).decode()
        self.assertEqual(entry.invocation(payload), args)

    def test_guest_provisioning_with_windows_pipeline_newline(self):
        # Execute the real provisioning shell with all machine-changing paths
        # redirected into fixtures and apt/id replaced. Windows PowerShell's
        # text pipeline appends CRLF even when the release script uses LF.
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root/'bin').mkdir()
            (root/'etc/profile.d').mkdir(parents=True)
            (root/'bin/id').write_text('#!/bin/sh\necho 26743\n')
            (root/'bin/apt-get').write_text('#!/bin/sh\nexit 0\n')
            for command in (root/'bin').iterdir():
                command.chmod(0o755)
            source = Path(__file__).with_name('windows-provision.sh').read_text()
            for folder in ['/usr/local/', '/etc/', '/var/lib/']:
                source = source.replace(folder, str(root)+folder)
            payload = base64.b64encode(b'verified entry fixture').decode()
            result = subprocess.run(['bash','-s','--',payload], input=source+'\r\n', text=True, capture_output=True,
                                    env=dict(os.environ, PATH=str(root/'bin')+os.pathsep+os.environ['PATH']))
            self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
            self.assertEqual((root/'usr/local/lib/tego/windows-entry').read_bytes(), b'verified entry fixture')
            config = (root/'etc/wsl.conf').read_text()
            parsed = configparser.ConfigParser()
            parsed.read_string(config)
            for section, key, value in [('boot','systemd','true'), ('automount','enabled','false'),
                                        ('automount','mountFsTab','false'), ('automount','ldconfig','false'),
                                        ('interop','enabled','false'), ('interop','appendWindowsPath','false'),
                                        ('general','guiApplications','false'), ('gpu','enabled','false'),
                                        ('gpu','appendLibPath','false'), ('user','default','tego')]:
                self.assertEqual(parsed[section][key], value)
            checked = subprocess.run(['bash','-s','--',payload,'check'], input=source+'\r\n', text=True, capture_output=True,
                                     env=dict(os.environ, PATH=str(root/'bin')+os.pathsep+os.environ['PATH']))
            self.assertEqual(checked.returncode, 0, checked.stdout+checked.stderr)
            # Positive control: changing the closure really requests a restart.
            (root/'etc/wsl.conf').write_text(config.replace('[interop]\nenabled=false', '[interop]\nenabled=true'))
            checked = subprocess.run(['bash','-s','--',payload,'check'], input=source+'\r\n', text=True, capture_output=True,
                                     env=dict(os.environ, PATH=str(root/'bin')+os.pathsep+os.environ['PATH']))
            self.assertEqual(checked.returncode, 10, checked.stdout+checked.stderr)

    def provision_fixture(self, root, commands):
        """The provisioning script with its system paths under root and these commands standing in. Returns run(**env)."""
        (root/'bin').mkdir()
        (root/'etc/profile.d').mkdir(parents=True)
        for name, body in commands.items():
            (root/'bin'/name).write_text('#!/bin/sh\n' + body)
            (root/'bin'/name).chmod(0o755)
        source = Path(__file__).with_name('windows-provision.sh').read_text()
        for folder in ['/usr/local/', '/etc/', '/var/lib/']:
            source = source.replace(folder, str(root)+folder)
        payload = base64.b64encode(b'new entry').decode()
        def run(**env):
            return subprocess.run(['bash', '-s', '--', payload], input=source, text=True, capture_output=True,
                                  env=dict(os.environ, PATH=str(root/'bin')+os.pathsep+os.environ['PATH'], ROOT=str(root), **env))
        return run

    def test_account_made_half_way_is_finished_by_the_next_run(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            run = self.provision_fixture(root, {
                'id': '[ -e "$ROOT/user" ] || exit 1\ncase "$1" in -u|-g) echo 26743 ;; esac\n',
                'getent': '[ "$1 $2" = "group tego" ] && [ -e "$ROOT/group" ]\n',
                # As the real one: a group that is there is not made again.
                'groupadd': '[ ! -e "$ROOT/group" ] || exit 9\n: >"$ROOT/group"\n',
                'useradd': '[ -z "${CUT:-}" ] || exit 1\n: >"$ROOT/user"\n',
                'apt-get': 'exit 0\n'})
            cut = run(CUT='1')
            self.assertNotEqual(cut.returncode, 0)
            self.assertTrue((root/'group').exists() and not (root/'user').exists())
            again = run()
            self.assertEqual(again.returncode, 0, again.stdout+again.stderr)
            self.assertTrue((root/'user').exists())
            self.assertEqual((root/'usr/local/lib/tego/windows-entry').read_bytes(), b'new entry')

    def test_files_are_written_beside_their_place_and_moved_over_it(self):
        # A run cut before a file is in place leaves the file that was there, whole.
        for cut in ['windows-entry', 'wsl.conf', 'tego-path.sh']:
            with self.subTest(cut=cut), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                run = self.provision_fixture(root, {
                    'id': 'case "$1" in -u|-g) echo 26743 ;; esac\n',
                    'apt-get': 'exit 0\n',
                    'mv': 'for last; do :; done\ncase "$last" in */"${CUT:-none}") exit 1 ;; esac\nexec /bin/mv "$@"\n'})
                targets = {'windows-entry': root/'usr/local/lib/tego/windows-entry', 'wsl.conf': root/'etc/wsl.conf',
                           'tego-path.sh': root/'etc/profile.d/tego-path.sh'}
                targets['windows-entry'].parent.mkdir(parents=True)
                for target in targets.values():
                    target.write_text('from before\n')
                stopped = run(CUT=cut)
                self.assertNotEqual(stopped.returncode, 0, stopped.stdout+stopped.stderr)
                self.assertEqual(targets[cut].read_text(), 'from before\n')
                done = run()
                self.assertEqual(done.returncode, 0, done.stdout+done.stderr)
                for target in targets.values():
                    self.assertNotEqual(target.read_text(), 'from before\n')
                self.assertEqual(targets['windows-entry'].stat().st_mode & 0o777, 0o755)
                self.assertEqual(targets['tego-path.sh'].stat().st_mode & 0o777, 0o644)

    def test_non_array_and_nul_refused(self):
        for value in ['text', {'arg':'x'}, [None], ['nul\0']]:
            with self.assertRaises(ValueError):
                entry.invocation(base64.b64encode(json.dumps(value).encode()).decode())

    def test_shell_banner_is_reserved_for_interactive_shell(self):
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            runtime = home/'proc/self'
            runtime.mkdir(parents=True)
            (runtime/'cgroup').write_text('0::/user@' + str(os.getuid()) + '.service/app.slice')
            original_read = Path.read_text
            def read(path, *args, **kwargs):
                if str(path) == '/proc/self/cgroup':
                    return original_read(runtime/'cgroup', *args, **kwargs)
                return original_read(path, *args, **kwargs)
            with mock.patch.dict(os.environ), mock.patch.object(Path, 'home', return_value=home), mock.patch.object(Path, 'read_text', read), \
                    mock.patch.object(entry.os, 'execv'), mock.patch.object(entry.os, 'chdir'):
                for command, banner in [([], False), (['shell'], True), (['shell', '-c', 'exit 37'], False)]:
                    out = io.StringIO()
                    payload = base64.b64encode(json.dumps(command).encode()).decode()
                    with contextlib.redirect_stdout(out):
                        entry.main(['--scoped', payload])
                    self.assertEqual("Tego's Linux, inside Windows" in out.getvalue(), banner)

    def test_protection_failure_is_not_installer_repair_advice(self):
        script = b'#!/bin/sh\n'
        values = ['v0.2.0', 'https://mirror.invalid', 'a'*64, hashlib.sha256(script).hexdigest(), 'False', 'False']
        values = [base64.b64encode(value.encode()).decode() for value in values]
        for tier, expected in [('', 211), ('landlock', 0)]:
            report = SimpleNamespace(returncode=0 if tier else 1, stdout=json.dumps({'tier': tier}), stderr='D5 unavailable' if not tier else '')
            with mock.patch.object(entry.urllib.request, 'urlopen', return_value=io.BytesIO(script)), \
                    mock.patch.object(entry.subprocess, 'run', side_effect=[SimpleNamespace(returncode=0), report, SimpleNamespace(returncode=0)]):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = entry.install_release(values)
                self.assertEqual(code, expected)
                self.assertNotIn('rerun', out.getvalue())
                if not tier:
                    self.assertIn('D5 unavailable', out.getvalue())
                else:
                    self.assertIn('Basic protection is available here', out.getvalue())

    def test_the_persons_yes_reaches_the_linux_installer(self):
        script = b'#!/bin/sh\n'
        stops = SimpleNamespace(returncode=2, stdout='some rules would stop; TEGO_YES=1 in front of sh\n', stderr='')
        for word, given in [('True', '1'), ('False', '')]:
            values = ['v0.2.0', 'https://mirror.invalid', 'a'*64, hashlib.sha256(script).hexdigest(), 'False', word]
            values = [base64.b64encode(value.encode()).decode() for value in values]
            with mock.patch.dict(os.environ, {'TEGO_YES': 'x'}), \
                    mock.patch.object(entry.urllib.request, 'urlopen', return_value=io.BytesIO(script)), \
                    mock.patch.object(entry.subprocess, 'run', return_value=stops) as ran:
                said = io.StringIO()
                with contextlib.redirect_stderr(said):
                    code = entry.install_release(values)
            self.assertEqual(code, 125)
            self.assertEqual(ran.call_args.kwargs['env']['TEGO_YES'], given)
            self.assertIn('some rules would stop', said.getvalue())
            self.assertEqual("$env:TEGO_YES = '1'" in said.getvalue(), not given)

    def test_available_tier_does_not_hide_refused_setup(self):
        script = b'#!/bin/sh\n'
        values = ['v0.2.0', 'https://mirror.invalid', 'a'*64, hashlib.sha256(script).hexdigest(), 'False', 'False']
        values = [base64.b64encode(value.encode()).decode() for value in values]
        installed = SimpleNamespace(returncode=0, stdout='', stderr='')
        machine = SimpleNamespace(returncode=0, stdout='{"tier":"landlock"}', stderr='')
        refused = SimpleNamespace(returncode=125, stdout='', stderr='private cgroup namespace [governed]')
        with mock.patch.object(entry.urllib.request, 'urlopen', return_value=io.BytesIO(script)), \
                mock.patch.object(entry.subprocess, 'run', side_effect=[installed, machine, refused]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = entry.install_release(values)
            self.assertEqual(code, 212)
            self.assertNotIn('protecting', out.getvalue())
            self.assertIn('guide', out.getvalue())

    def test_private_ready_handshake_requires_the_user_scope(self):
        with tempfile.TemporaryDirectory() as name:
            with mock.patch.dict(os.environ), mock.patch.object(Path, 'home', return_value=Path(name)), \
                    mock.patch.object(entry.os, 'chdir'), mock.patch.object(entry.os, 'execv') as execute, \
                    mock.patch.object(entry.sys, 'stdin', SimpleNamespace(buffer=io.BytesIO(b''))):
                for scoped in [False, True]:
                    cgroup = '0::/user@' + str(os.getuid()) + '.service/app.slice' if scoped else '0::/non-systemd'
                    out = io.StringIO()
                    with mock.patch.object(Path, 'read_text', return_value=cgroup), contextlib.redirect_stdout(out):
                        if scoped:
                            self.assertEqual(entry.main(['--scoped', '--ready']), 0)
                        else:
                            with self.assertRaisesRegex(RuntimeError, 'scope entry'):
                                entry.main(['--scoped', '--ready'])
                    self.assertEqual(out.getvalue(), 'TEGO_SCOPE_READY\n' if scoped else '')
                    execute.assert_not_called()

    def test_cold_start_waits_for_user_bus(self):
        with mock.patch.object(Path, 'is_socket', side_effect=[False, False, True]) as ready, \
                mock.patch.object(entry.time, 'monotonic', return_value=0), \
                mock.patch.object(entry.time, 'sleep') as pause:
            self.assertTrue(entry.wait_for_user_bus('/run/user/26743'))
            self.assertEqual(ready.call_count, 3)
            self.assertEqual(pause.call_args_list, [mock.call(0.1), mock.call(0.1)])

    def test_systemd_ends_the_wait_for_the_user_bus(self):
        # (system state, user manager's state, its bus socket's state) of each question, after which one the bus is
        # there, and the answer. More questions than states: the wait did not end.
        for states, bus_after, want in [
                ([('starting', 'inactive'), ('starting', 'activating'), ('running', 'active', 'active')], 3, True),
                ([('running', 'active', 'activating'), ('running', 'active', 'activating')], 2, True),
                ([('starting', 'inactive'), ('running', 'failed')], None, False),
                ([('starting', 'inactive'), ('degraded', 'inactive')], None, False),
                ([('starting', 'activating'), ('degraded', 'active', 'failed')], None, False),
                ([('running', 'active', 'inactive')], None, False),  # no such unit: the bus package is missing
                ([('running', 'active', 'active')], None, False),
                ([('running', 'active', ''), ('running', 'active', '')], None, None),
                ([('offline', ''), ('offline', '')], None, None)]:  # systemd does not answer
            asked = []
            def systemctl(argv, states=states, asked=asked, **_):
                self.assertEqual(argv[0], '/usr/bin/systemctl')
                which = 0 if argv[1] == 'is-system-running' else 2 if argv[1] == '--user' else 1
                self.assertEqual(argv[-1] == 'dbus.socket', which == 2)
                if which == 0:
                    asked.append(argv)
                return SimpleNamespace(stdout=states[len(asked)-1][which] + '\n')
            with self.subTest(states=states), \
                    mock.patch.object(Path, 'is_socket', side_effect=lambda: bus_after is not None and len(asked) >= bus_after), \
                    mock.patch.object(entry.subprocess, 'run', side_effect=systemctl), \
                    mock.patch.object(entry.time, 'monotonic', side_effect=range(0, 360000, 50)), \
                    mock.patch.object(entry.time, 'sleep'):
                self.assertEqual(entry.wait_for_user_bus('/run/user/26743'), want)
                self.assertEqual(len(asked), len(states))

    def test_scope_starts_only_after_user_bus_is_ready(self):
        payload = base64.b64encode(b'["version"]').decode()
        with tempfile.TemporaryDirectory() as name:
            with mock.patch.dict(os.environ), mock.patch.object(Path, 'home', return_value=Path(name)), \
                    mock.patch.object(entry.os, 'chdir'), mock.patch.object(entry.os, 'execv', return_value=None) as execute:
                # A bus that will not come is never said to be still starting, and each reason has its own words.
                for ready, says in [(False, 'did not start'), (None, 'does not answer'), (True, None)]:
                    execute.reset_mock()
                    err = io.StringIO()
                    with mock.patch.object(entry, 'wait_for_user_bus', return_value=ready) as wait, \
                            contextlib.redirect_stderr(err):
                        result = entry.main([payload])
                    wait.assert_called_once_with('/run/user/' + str(os.getuid()))
                    if ready:
                        self.assertIsNone(result)
                        execute.assert_called_once()
                        self.assertEqual(execute.call_args.args[0], '/usr/bin/systemd-run')
                        self.assertEqual(execute.call_args.args[1][-1], payload)
                        self.assertEqual(err.getvalue(), '')
                    else:
                        self.assertEqual(result, 125)
                        execute.assert_not_called()
                        self.assertEqual(len(err.getvalue().splitlines()), 1)
                        self.assertNotIn('installer', err.getvalue())
                        self.assertNotIn('still starting', err.getvalue())
                        self.assertIn(says, err.getvalue())

    def test_relay_modes_run_fixed_commands_in_the_scope(self):
        # The relay's Linux modes take no caller data, run only inside the user scope, print nothing before the
        # exec (their standard output is the relay's pipe) and never say they were started by the Windows command.
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            for scoped, mode, want in [(True, '--relay', 'serve'), (True, '--dashboard-open', 'open'), (False, '--relay', None)]:
                cgroup = '0::/user@' + str(os.getuid()) + '.service/app.slice/run-u1.scope' if scoped else '0::/init.scope'
                with mock.patch.dict(os.environ, {'TEGO_WINDOWS_NATIVE': '1'}), mock.patch.object(Path, 'home', return_value=home), \
                        mock.patch.object(Path, 'read_text', return_value=cgroup), mock.patch.object(entry.os, 'chdir'), \
                        mock.patch.object(entry.os, 'execv', return_value=0) as execute:
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        if want:
                            entry.main(['--scoped', mode])
                        else:
                            with self.assertRaisesRegex(RuntimeError, 'scope entry'):
                                entry.main(['--scoped', mode])
                    self.assertEqual(out.getvalue(), '')
                    if want:
                        execute.assert_called_once_with(str(home/'.local/bin/tego'), ['tego', 'dashboard-relay', want])
                        self.assertNotIn('TEGO_WINDOWS_NATIVE', os.environ)
                    else:
                        execute.assert_not_called()

    def test_native_marker_reaches_commands_not_the_shell(self):
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            cgroup = '0::/user@' + str(os.getuid()) + '.service/app.slice/run-u1.scope'
            for command, native in [(['dashboard'], '1'), (['serve', '--open'], '1'), (['shell'], None), ([], '1')]:
                seen = {}
                def execv(path, argv):
                    seen['native'] = os.environ.get('TEGO_WINDOWS_NATIVE')
                    seen['argv'] = argv
                    return 0
                payload = base64.b64encode(json.dumps(command).encode()).decode()
                with mock.patch.dict(os.environ, {'TEGO_WINDOWS_NATIVE': 'stale'}), mock.patch.object(Path, 'home', return_value=home), \
                        mock.patch.object(Path, 'read_text', return_value=cgroup), mock.patch.object(entry.os, 'chdir'), \
                        mock.patch.object(entry.os, 'execv', side_effect=execv), contextlib.redirect_stdout(io.StringIO()):
                    entry.main(['--scoped', payload])
                self.assertEqual(seen['native'], native, command)
                if not command:  # Tego's own page says what to type
                    self.assertEqual(seen['argv'], ['tego'])
                if command == ['serve', '--open']:
                    self.assertEqual(seen['argv'], ['tego', 'dashboard'])

    def run_entry(self, home, args):
        """main(args) as the Linux user would run it, with the real chdir: (folder at the handoff, stdout, stderr)."""
        cgroup = '0::/user@' + str(os.getuid()) + '.service/app.slice/run-u1.scope'
        original_read = Path.read_text
        def read(path, *a, **kw):
            return cgroup if str(path) == '/proc/self/cgroup' else original_read(path, *a, **kw)
        folders = []
        def handoff(*_):
            folders.append(os.getcwd())
            return 0
        out, err = io.StringIO(), io.StringIO()
        before = os.getcwd()
        try:
            with mock.patch.dict(os.environ), mock.patch.object(Path, 'home', return_value=home), \
                    mock.patch.object(Path, 'read_text', read), mock.patch.object(entry.os, 'execv', side_effect=handoff), \
                    mock.patch.object(entry, 'install_release', side_effect=handoff), \
                    mock.patch.object(entry, 'wait_for_user_bus', return_value=True), \
                    mock.patch.object(entry.sys, 'stdin', SimpleNamespace(buffer=io.BytesIO(b''))), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                entry.main(args)
            if not folders:
                folders.append(os.getcwd())
        finally:
            os.chdir(before)
        return folders[0], out.getvalue(), err.getvalue()

    # What the Windows program and installer start and read the answer of by machine.
    PROTOCOL = [['--relay'], ['--dashboard-open'], ['--ready'], ['--install', 'a', 'b', 'c', 'd', 'e']]

    def project_home(self, name, record):
        home = Path(name)
        (home/'.config/tego').mkdir(parents=True)
        (home/'.config/tego/last-project').write_bytes(record)
        return home

    def check_fallback(self, home, says):
        """Every way in still works, from the home folder; only a person's command is told, in one line."""
        command = base64.b64encode(b'["version"]').decode()
        folder, out, err = self.run_entry(home, ['--scoped', command])
        self.assertEqual(folder, str(home))
        self.assertEqual(out, '')
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertIn(says, err)
        self.assertIn('home folder', err)
        self.assertNotIn('installer', err)
        self.assertTrue(all(c.isprintable() for c in err.rstrip('\n')), repr(err))
        # The first of the two starts says nothing: the one inside the scope does.
        folder, out, err = self.run_entry(home, [command])
        self.assertEqual((folder, out, err), (str(home), '', ''))
        for mode in self.PROTOCOL:
            for args in (mode, ['--scoped'] + mode):
                folder, out, err = self.run_entry(home, args)
                ready = 'TEGO_SCOPE_READY\n' if args == ['--scoped', '--ready'] else ''
                self.assertEqual((folder, out, err), (str(home), ready, ''), args)

    @unittest.skipIf(os.geteuid() == 0, 'root enters a folder of mode 000')
    def test_project_folder_that_cannot_be_entered(self):
        with tempfile.TemporaryDirectory() as name:
            # The name carries an escape sequence: what is said of it must not.
            home = self.project_home(name, b'')
            project = home/'app\x1b[31m'
            project.mkdir()
            (home/'.config/tego/last-project').write_text(str(project))
            project.chmod(0)
            try:
                self.check_fallback(home, str(home/'app') + '[31m')
            finally:
                project.chmod(0o700)

    def test_project_record_that_is_not_text(self):
        with tempfile.TemporaryDirectory() as name:
            self.check_fallback(self.project_home(name, b'/home/tego/\xff\xfe\n'), 'last-project')

    def test_project_that_names_a_file(self):
        with tempfile.TemporaryDirectory() as name:
            home = self.project_home(name, b'')
            (home/'notes').write_text('a file')
            (home/'.config/tego/last-project').write_text(str(home/'notes'))
            self.check_fallback(home, str(home/'notes'))

    def test_protocol_starts_use_the_home_folder(self):
        with tempfile.TemporaryDirectory() as name:
            home = self.project_home(name, b'')
            (home/'app').mkdir()
            (home/'.config/tego/last-project').write_text(str(home/'app'))
            for mode in self.PROTOCOL:
                self.assertEqual(self.run_entry(home, ['--scoped'] + mode)[0], str(home), mode)
            command = base64.b64encode(b'["version"]').decode()
            self.assertEqual(self.run_entry(home, ['--scoped', command]), (str(home/'app'), '', ''))

    def test_last_project_or_home(self):
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            self.assertIsNone(entry.last_project(home))
            (home/'.config/tego').mkdir(parents=True)
            (home/'.config/tego/last-project').write_text(str(home/'app') + '\n')
            self.assertEqual(entry.last_project(home), str(home/'app'))
            (home/'.config/tego/last-project').write_text('relative')
            self.assertIsNone(entry.last_project(home))

if __name__ == '__main__':
    unittest.main()
