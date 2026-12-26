#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Infrastructure contracts only; these never start Lima or a product binary."""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import contextlib
import io

HELPER = Path(__file__).with_name('mac') / 'mac-install-ci.py'
spec = importlib.util.spec_from_file_location('macci', HELPER)
macci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(macci)


class PureInfrastructure(unittest.TestCase):
    def test_tokens_scrubbed_including_serial_and_browser_logs(self):
        data = b'url http://127.0.0.1:8484/?t=secret-token\r\nAuthorization: Bearer secret-header\n'
        clean = macci.scrub(data)
        self.assertNotIn(b'secret', clean)
        self.assertIn(b'http://127.0.0.1:8484/?t=[REDACTED]', clean)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, logs, work = root/'home', root/'raw', root/'tmp'
            logs.mkdir()
            serial = home/'.lima/tego/serial.log'
            serial.parent.mkdir(parents=True)
            serial.write_bytes(data)
            (serial.parent/'id_ed25519').write_text('PRIVATE KEY')
            (logs/'browser-links.txt').write_bytes(data)
            (logs/'dashboard.html').write_bytes(data)
            install = work/'tego-install.abc/install.log'
            install.parent.mkdir(parents=True)
            install.write_bytes(data)
            env = dict(os.environ, HOME=str(home), MAC_CI_LOGS=str(logs), MAC_CI_TMP=str(work))
            with patch.dict(os.environ, env, clear=True):
                macci.collect(root/'safe')
            artifacts = list((root/'safe').rglob('*'))
            self.assertEqual(3, sum(p.is_file() for p in artifacts))
            for p in artifacts:
                if p.is_file():
                    self.assertNotIn(b'secret', p.read_bytes())
                    self.assertNotIn(b'PRIVATE KEY', p.read_bytes())

    def test_the_real_install_is_the_installers_own_way(self):
        # The installer brings Lima itself, so nothing here may bring one for it: no Homebrew, no limactl of the test's own
        # on the PATH, and the machine is checked for none first. The pins are read from the installer, never written twice.
        script = HELPER.with_name('mac-install-ci.sh').read_text()
        phases = dict(re.findall(r'^(\w+)\)\n(.*?)^  ;;$', script, re.M | re.S))
        self.assertEqual({'lima', 'homebrew', 'probe', 'install', 'exercise', 'uninstall', 'cleanup'}, set(phases))
        for name in ('install', 'exercise', 'uninstall'):
            self.assertNotIn('brew install', phases[name], name)
            self.assertNotIn('test_limactl', phases[name], name)
        self.assertIn('/opt/homebrew/bin/limactl /usr/local/bin/limactl', phases['install'])
        self.assertIn('brew install lima', phases['homebrew'])
        installer = (HELPER.parents[3] / 'scripts/install.sh').read_text()
        pins = re.findall(r'^lima_(?:version|sha256_\w+)=(\S+)$', installer, re.M)
        self.assertEqual(3, len(pins))
        for pin in pins:
            self.assertNotIn(pin, script)
        steps = (HELPER.parents[3] / '.github/workflows/mac-install.yml').read_text()
        order = [steps.index('mac-install-ci.sh ' + phase) for phase in ('probe', 'install', 'exercise', 'uninstall', 'cleanup')]
        self.assertEqual(sorted(order), order)
        for phase in ('lima', 'homebrew'):
            self.assertIn('mac-install-ci.sh ' + phase, steps)

    def test_command_modes_refuse_before_side_effects(self):
        # No hosted facts are invented: exercise the refusal on a developer machine.
        for facts in ({}, {'GITHUB_ACTIONS': 'true'}, {'RUNNER_ENVIRONMENT': 'github-hosted'},
                      {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'self-hosted'},
                      {'GITHUB_ACTIONS': 'false', 'RUNNER_ENVIRONMENT': 'github-hosted'}):
            env = {k: v for k, v in os.environ.items() if k not in ('GITHUB_ACTIONS', 'RUNNER_ENVIRONMENT')}
            env.update(facts)
            with self.subTest(facts=facts), tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp)/'must-not-exist'
                for op, args in (('bound', ['1', str(log), '/must/not/run']),
                                 ('terminal', ['1', str(log), 'install', '/must/not/run']),
                                 ('collect', [str(log)])):
                    p = subprocess.run([sys.executable, str(HELPER), op, *args], env=env,
                                       capture_output=True, timeout=5)
                    self.assertEqual(2, p.returncode, p.stderr)
                    self.assertEqual(REFUSAL, p.stderr.decode().strip())
                    self.assertEqual(b'', p.stdout)
                    self.assertFalse(log.exists())
                for script in ('mac-install-assets.sh', 'mac-install-ci.sh'):
                    p = subprocess.run(['bash', str(HELPER.with_name(script))], env=env,
                                       capture_output=True, timeout=5)
                    self.assertEqual(2, p.returncode, p.stderr)
                    self.assertEqual(REFUSAL, p.stderr.decode().strip())
                    self.assertEqual(b'', p.stdout)

    def test_imported_command_functions_also_refuse(self):
        with patch.dict(os.environ, {}, clear=True), contextlib.redirect_stderr(io.StringIO()), \
                patch.object(macci.pty, 'fork', side_effect=AssertionError('opened a terminal')), \
                patch.object(macci.subprocess, 'Popen', side_effect=AssertionError('started a command')):
            for function, args in ((macci.bound, (1, Path('/must/not/open'), [])),
                                   (macci.terminal, (1, Path('/must/not/open'), 'install', []))):
                with self.subTest(function=function.__name__):
                    with self.assertRaises(SystemExit) as raised:
                        function(*args)
                    self.assertEqual(2, raised.exception.code)


REFUSAL = 'this script installs the real product and is only for GitHub-hosted machines'
HOSTED = os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'


@unittest.skipUnless(HOSTED, 'command and terminal checks run only on GitHub-hosted machines')
class HostedInfrastructure(unittest.TestCase):
    def helper(self, operation, seconds, log, *args):
        return subprocess.run([sys.executable, str(HELPER), operation, str(seconds), str(log), *args],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)

    def test_bound_keeps_failure_status_and_redacts_console(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp)/'failure.log'
            p = self.helper('bound', 3, log, '/bin/sh', '-c', 'echo "http://localhost/?t=secret"; exit 8')
            self.assertEqual(8, p.returncode, p.stdout)
            self.assertIn(b'secret', log.read_bytes())
            self.assertNotIn(b'secret', p.stdout)

    def test_bound_timeout_is_a_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self.helper('bound', 1, Path(tmp)/'timeout.log', '/bin/sh', '-c', 'sleep 30')
            self.assertEqual(124, p.returncode, p.stdout)

    def test_pty_preserves_installer_exit_and_terminal(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self.helper('terminal', 3, Path(tmp)/'pty.log', 'install', '/bin/sh', '-c', 'test -t 0 || exit 42; test "$HISTFILE" = /dev/null || exit 43; exit 8')
            self.assertEqual(8, p.returncode, p.stdout)
            self.assertIn(b'restored=True', p.stdout)

    def test_pty_detects_broken_terminal(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self.helper('terminal', 3, Path(tmp)/'pty.log', 'install', '/bin/sh', '-c', 'stty -echo')
            self.assertEqual(125, p.returncode, p.stdout)
            self.assertIn(b'restored=False', p.stdout)

    def test_dashboard_answers_existing_instance_and_needs_no_prompt_for_new_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            for script in ('echo "Started the dashboard"',
                           'printf "Open it, or start a new one?"; read -r a; test "$a" = 1'):
                p = self.helper('terminal', 3, Path(tmp)/'dashboard.log', 'dashboard', '/bin/sh', '-c', script)
                self.assertEqual(0, p.returncode, p.stdout)

    def test_pty_deadline_also_bounds_a_child_that_closes_its_terminal(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self.helper('terminal', 1, Path(tmp)/'closed.log', 'install', '/bin/sh', '-c',
                            'exec 0<&- 1>&- 2>&-; sleep 30')
            self.assertNotEqual(0, p.returncode)

    def test_guide_answers_only_observed_prompts(self):
        # The first question's list follows the machine: with no agent installed and signed in the demonstration agent is
        # first and "Another program" fourth; with one ready it is third. The number is read from the list.
        menus = {
            'demo first': ('1. Demonstration agent (recommended)   Tego own short script\\n2. Claude Code   not installed\\n'
                           '3. Codex   not installed\\n4. Another program   Any command\\n', 4),
            'Claude ready': ('1. Claude Code (recommended)   installed, signed in\\n2. Codex   not installed\\n'
                             '3. Another program   Any command\\n4. Demonstration agent   Tego own short script\\n', 3),
        }
        for name, (menu, number) in menus.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                command = ("printf 'Which agent do you want to supervise? \\n" + menu + "Enter a number between 1 and 4: '; "
                           "read -r a; test \"$a\" = " + str(number) + " || exit 2\n" + '''printf 'What command starts it?'; read -r a; test "$a" = /bin/sh || exit 3
printf 'Which project should sh work in?'; read -r a; test "$a" = 1 || exit 4
printf 'Enter starts it, c changes something'; read -r a; test "$a" = c || exit 5
printf 'What do you want to change? \\n1. Project   /tmp\\n2. Agent   sh\\n3. Don'\\''t start now   Keeps these rules\\nEnter a number between 1 and 3: '; read -r a; test "$a" = 3 || exit 6
printf 'TEGO_CI_PROJECT_SHELL>'; read -r a; echo "$a" | grep -q CHECK_PROJECT_FILES || exit 7
''')
                p = self.helper('terminal', 3, Path(tmp)/'guide.log', 'guide', '/bin/sh', '-c', command)
                self.assertEqual(0, p.returncode, p.stdout)
                self.assertIn(b'unanswered=0', p.stdout)

    def test_a_list_without_another_program_is_a_failure_not_a_guess(self):
        with tempfile.TemporaryDirectory() as tmp:
            command = "printf 'Which agent do you want to supervise? \\n1. Codex   x\\nEnter a number between 1 and 1: '; sleep 1"
            p = self.helper('terminal', 3, Path(tmp)/'guide.log', 'guide', '/bin/sh', '-c', command)
            self.assertNotEqual(0, p.returncode, p.stdout)
            self.assertIn(b'does not offer Another program', p.stdout)

if __name__ == '__main__':
    unittest.main()
