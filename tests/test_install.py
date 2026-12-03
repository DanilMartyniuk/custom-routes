"""Tests for install_xray_relay.py.

Two clearly separated groups:
  * MockedInstall*  — isolated fixtures in a temp dir running as the CURRENT user with an injected command runner.
                      They exercise path safety, ordering, metadata and rollback logic. They do NOT prove that a
                      different service identity can read the file or that the real xray accepts it.
  * Privileged*     — REAL: run only as root (CI uses sudo), create a real `vpnxray-t` user/group, use real chown,
                      real setuid/setgid subprocesses and (when XRAY_BIN/XRAY_ASSET are set) the real xray binary.
                      They are SKIPPED, never faked, when not root.
"""
import json
import os
import pwd
import grp
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import build_xray_relay as b  # noqa: E402
import compose_xray_relay as c  # noqa: E402
import install_xray_relay as inst  # noqa: E402
from test_build_xray_relay import RELAY_CFG, load, policy  # noqa: E402

ME_USER = pwd.getpwuid(os.getuid()).pw_name
ME_GROUP = grp.getgrgid(os.getgid()).gr_name
OLD, NEW = '{"old": true}\n', '{"new": true}\n'


def put(path, text, mode=None):
    with open(path, "w") as fh:
        fh.write(text)
    if mode is not None:
        os.chmod(path, mode)


def get(path):
    with open(path) as fh:
        return fh.read()


class FakeRun:
    """Records calls; per-name return codes: 'test' (xray -test), 'restart', 'health'."""

    def __init__(self, test=0, restart=(0, 0), health=(0,)):
        self.test, self.restart, self.health = test, list(restart), list(health)
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if "-test" in argv:
            rc = self.test
        elif argv[0] == "restart":
            rc = self.restart.pop(0) if self.restart else 0
        elif argv[0] == "health":
            rc = self.health.pop(0) if len(self.health) > 1 else self.health[0]
        else:
            rc = 0
        return types.SimpleNamespace(returncode=rc, stdout="", stderr="bad config" if rc else "")


class MockedInstall(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.realpath(self.tmp.name)
        os.chmod(self.root, 0o755)
        self.dir = os.path.join(self.root, "relay")
        os.mkdir(self.dir, 0o750)
        self.dest = os.path.join(self.dir, "xray.json")
        self.cand = os.path.join(self.root, "candidate.json")
        put(self.cand, NEW, 0o600)
        put(self.dest, OLD, 0o640)
        self.fake = FakeRun()
        self.logs = []

    def make(self, **kw):
        args = dict(dest=self.dest, owner=ME_USER, group=ME_GROUP, mode="0640", service_user=ME_USER, xray="xray", asset_dir="/geo",
                    restart_cmd="restart now", health_cmd="health now", health_retries=3, health_delay=0, run=self.fake,
                    sleep=lambda s: None, log=self.logs.append)
        args.update(kw)
        return inst.Installer(**args)

    def leftovers(self):
        return [n for n in os.listdir(self.dir) if n.startswith(".xray-")]

    def test_installed_file_has_requested_mode_and_ownership_and_previous_is_kept(self):
        self.make(mode="0600").install(self.cand)
        st = os.stat(self.dest)
        self.assertEqual((get(self.dest), stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid), (NEW, 0o600, os.getuid(), os.getgid()))
        self.assertEqual(get(self.dest + ".previous"), OLD)
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(stat.S_IMODE(os.stat(self.cand).st_mode), 0o600)

    def test_validation_uses_intended_asset_dir_and_staged_path_in_destination_directory(self):
        self.make().install(self.cand)
        argv, kw = self.fake.calls[0]
        self.assertEqual(argv[:4], ["xray", "run", "-test", "-c"])
        self.assertEqual(os.path.dirname(argv[4]), self.dir)  # same filesystem => atomic replace
        self.assertEqual(kw["env"]["XRAY_LOCATION_ASSET"], "/geo")

    def test_failed_validation_leaves_live_config_untouched(self):
        before = os.stat(self.dest)
        with self.assertRaises(inst.InstallError):
            self.make(run=FakeRun(test=1)).install(self.cand)
        after = os.stat(self.dest)
        self.assertEqual((get(self.dest), after.st_ino, after.st_mtime_ns, after.st_mode), (OLD, before.st_ino, before.st_mtime_ns, before.st_mode))
        self.assertEqual(self.leftovers(), [])

    def test_failed_restart_restores_previous_content_inode_and_metadata(self):
        os.chmod(self.dest, 0o640)
        before = os.stat(self.dest)
        with self.assertRaises(inst.InstallError) as cm:
            self.make(run=FakeRun(restart=(1, 0))).install(self.cand)
        after = os.stat(self.dest)
        self.assertIn("restored", str(cm.exception))
        self.assertEqual((get(self.dest), after.st_ino, after.st_mode, after.st_uid, after.st_gid),
                         (OLD, before.st_ino, before.st_mode, before.st_uid, before.st_gid))
        self.assertEqual(self.leftovers(), [])

    def test_failed_health_check_restores_previous_config_and_restarts_again(self):
        fake = FakeRun(restart=(0, 0), health=(1,))
        with self.assertRaises(inst.InstallError):
            self.make(run=fake).install(self.cand)
        self.assertEqual(get(self.dest), OLD)
        self.assertEqual([a[0][0] for a in fake.calls if a[0][0] in ("restart", "health")], ["restart", "health", "health", "health", "restart"])

    def test_rollback_reports_when_the_restart_after_rollback_also_fails(self):
        with self.assertRaises(inst.InstallError) as cm:
            self.make(run=FakeRun(restart=(1, 1))).install(self.cand)
        self.assertIn("manual attention", str(cm.exception))
        self.assertEqual(get(self.dest), OLD)

    def test_first_install_rolls_back_by_removing_the_new_file(self):
        os.unlink(self.dest)
        with self.assertRaises(inst.InstallError):
            self.make(run=FakeRun(restart=(1, 0))).install(self.cand)
        self.assertFalse(os.path.exists(self.dest))

    def test_dry_run_changes_nothing(self):
        out = self.make().install(self.cand, dry_run=True)
        self.assertIn("dry run", out)
        self.assertEqual((get(self.dest), self.leftovers()), (OLD, []))
        self.assertFalse(any(a[0][0] in ("restart", "health") for a in self.fake.calls))

    # ---- unsafe paths / modes
    def test_symlink_destination_is_refused(self):
        os.unlink(self.dest)
        target = os.path.join(self.root, "victim.json")
        put(target, "victim")
        os.symlink(target, self.dest)
        with self.assertRaisesRegex(inst.InstallError, "symlink"):
            self.make().install(self.cand)
        self.assertEqual(get(target), "victim")

    def test_symlinked_parent_directory_is_refused(self):
        real = os.path.join(self.root, "real")
        os.mkdir(real)
        put(os.path.join(real, "xray.json"), "victim")
        link = os.path.join(self.root, "link")
        os.symlink(real, link)
        with self.assertRaisesRegex(inst.InstallError, "symlink"):
            self.make(dest=os.path.join(link, "xray.json")).install(self.cand)
        self.assertEqual(get(os.path.join(real, "xray.json")), "victim")

    def test_candidate_that_aliases_the_live_file_is_refused(self):
        for make_alias in (lambda p: os.link(self.dest, p), lambda p: os.symlink(self.dest, p)):
            alias = os.path.join(self.root, "alias.json")
            make_alias(alias)
            with self.assertRaises(inst.InstallError):
                self.make().install(alias)
            os.unlink(alias)
        with self.assertRaises(inst.InstallError):
            self.make().install(self.dest)
        self.assertEqual(get(self.dest), OLD)

    def test_world_writable_destination_directory_and_bad_candidate_refused(self):
        os.chmod(self.dir, 0o777)
        with self.assertRaisesRegex(inst.InstallError, "world-writable"):
            self.make().install(self.cand)
        os.chmod(self.dir, 0o750)
        put(self.cand, "not json")
        with self.assertRaisesRegex(inst.InstallError, "JSON"):
            self.make().install(self.cand)

    def test_unsafe_modes_are_refused(self):
        for bad in ("0644", "0604", "0777", "4640", "0740", "0200", "zzz", "1640"):
            with self.assertRaises(inst.InstallError, msg=bad):
                inst.parse_mode(bad)
        self.assertEqual((inst.parse_mode("0640"), inst.parse_mode("600"), inst.parse_mode("0440")), (0o640, 0o600, 0o440))

    def test_unknown_owner_group_and_service_user(self):
        with self.assertRaises(inst.InstallError):
            self.make(owner="no-such-user-xyz").install(self.cand)
        with self.assertRaises(inst.InstallError):
            self.make(service_user="no-such-user-xyz").install(self.cand)
        self.assertEqual(get(self.dest), OLD)

    def test_service_traversal_analysis_flags_unreadable_chain(self):
        stranger = os.getuid() + 4242
        os.chmod(self.dir, 0o700)
        with self.assertRaisesRegex(inst.InstallError, "cannot traverse"):
            inst.can_read_as(self.dest, stranger, set())
        os.chmod(self.dir, 0o755)
        os.chmod(self.dest, 0o600)
        with self.assertRaisesRegex(inst.InstallError, "cannot read"):
            inst.can_read_as(self.dest, stranger, set())
        os.chmod(self.dest, 0o640)
        with self.assertRaises(inst.InstallError):
            inst.can_read_as(self.dest, stranger, {9999})
        inst.can_read_as(self.dest, stranger, {os.stat(self.dest).st_gid})  # group read works

    def test_non_root_chown_failure_is_reported_as_privileged_opt_in(self):
        def deny(fd, uid, gid):
            raise PermissionError(1, "Operation not permitted")
        with self.assertRaisesRegex(inst.InstallError, "sudo"):
            self.make(fchown=deny).install(self.cand)
        self.assertEqual((get(self.dest), self.leftovers()), (OLD, []))


@unittest.skipUnless(os.getuid() == 0, "privileged install tests need root (CI runs them with sudo)")
class PrivilegedInstall(unittest.TestCase):
    """REAL: real chown, real setuid/setgid subprocess as a real service user, real xray if provided."""
    USER = GROUP = "vpnxray-t"

    @classmethod
    def setUpClass(cls):
        if subprocess.run(["getent", "group", cls.GROUP], capture_output=True).returncode:
            subprocess.run(["groupadd", "--system", cls.GROUP], check=True)
        if subprocess.run(["id", cls.USER], capture_output=True).returncode:
            subprocess.run(["useradd", "--system", "-g", cls.GROUP, "-M", "-s", "/usr/sbin/nologin", cls.USER], check=True)
        cls.xray_src, cls.asset_src = os.environ.get("XRAY_BIN"), os.environ.get("XRAY_ASSET")

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="relay-priv-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o755)
        self.dir = os.path.join(self.tmp, "etc", "relay")
        os.makedirs(self.dir)
        os.chmod(os.path.join(self.tmp, "etc"), 0o755)
        shutil.chown(self.dir, "root", self.GROUP)
        os.chmod(self.dir, 0o750)  # root:vpnxray 0750, as in the deployment
        self.dest = os.path.join(self.dir, "xray.json")
        put(self.dest, OLD, 0o640)
        shutil.chown(self.dest, "root", self.GROUP)
        self.cand = os.path.join(self.tmp, "cand.json")
        put(self.cand, NEW, 0o600)
        self.fake = FakeRun()

    def make(self, **kw):
        args = dict(dest=self.dest, owner="root", group=self.GROUP, mode="0640", service_user=self.USER, xray="xray", asset_dir="/geo",
                    restart_cmd="restart now", health_cmd="health now", health_retries=1, health_delay=0, run=self.fake, sleep=lambda s: None,
                    log=lambda m: None)
        args.update(kw)
        return inst.Installer(**args)

    def service_reads(self, path):
        return subprocess.run(["cat", path], capture_output=True, text=True, user=self.USER, group=self.GROUP, cwd="/")

    def test_real_chown_mode_and_service_user_can_traverse_and_read(self):
        self.make().install(self.cand)
        st = os.stat(self.dest)
        self.assertEqual((stat.S_IMODE(st.st_mode), pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name), (0o640, "root", self.GROUP))
        res = self.service_reads(self.dest)
        self.assertEqual((res.returncode, res.stdout), (0, NEW))
        # validation ran as the service identity (setuid/setgid hand-over), not as root
        kw = self.fake.calls[0][1]
        self.assertEqual((kw["user"], kw["group"]), (pwd.getpwnam(self.USER).pw_uid, grp.getgrnam(self.GROUP).gr_gid))

    def test_world_cannot_read_and_unrelated_user_cannot_read(self):
        self.make().install(self.cand)
        res = subprocess.run(["cat", self.dest], capture_output=True, text=True, user="nobody", group="nogroup", cwd="/")
        self.assertNotEqual(res.returncode, 0)

    def test_unreadable_directory_for_service_user_blocks_installation_and_keeps_live(self):
        os.chmod(self.dir, 0o700)  # service user could not traverse: the 0640 file would be unreadable
        with self.assertRaisesRegex(inst.InstallError, "cannot traverse"):
            self.make().install(self.cand)
        self.assertEqual(get(self.dest), OLD)

    def test_rollback_restores_original_owner_group_and_mode(self):
        os.chmod(self.dest, 0o640)
        before = os.stat(self.dest)
        with self.assertRaises(inst.InstallError):
            self.make(run=FakeRun(restart=(1, 0))).install(self.cand)
        after = os.stat(self.dest)
        self.assertEqual((get(self.dest), after.st_mode, after.st_uid, after.st_gid, after.st_ino),
                         (OLD, before.st_mode, before.st_uid, before.st_gid, before.st_ino))
        self.assertEqual(self.service_reads(self.dest).stdout, OLD)

    @unittest.skipUnless(os.environ.get("XRAY_BIN") and os.environ.get("XRAY_ASSET"), "set XRAY_BIN and XRAY_ASSET for real-xray validation")
    def test_real_xray_validates_as_service_user_with_intended_geodata(self):
        bindir, geo = os.path.join(self.tmp, "bin"), os.path.join(self.tmp, "geo")
        os.makedirs(bindir)
        os.makedirs(geo)
        shutil.copy(os.environ["XRAY_BIN"], os.path.join(bindir, "xray"))
        os.chmod(os.path.join(bindir, "xray"), 0o755)
        for name in ("geoip.dat", "geosite.dat"):
            shutil.copy(os.path.join(os.environ["XRAY_ASSET"], name), os.path.join(geo, name))
            os.chmod(os.path.join(geo, name), 0o644)
        doc, _, _ = policy([{"name": "t", "domain_suffix": ["ru"], "outbound": "direct"}], dict(RELAY_CFG))
        cand_doc = c.compose(load(os.path.join(HERE, "fixtures", "base_server_dummy.json")), doc, None)
        put(self.cand, b.dumps(cand_doc), 0o600)
        installer = self.make(run=None, xray=os.path.join(bindir, "xray"), asset_dir=geo, restart_cmd=None, health_cmd=None)
        installer.install(self.cand)
        self.assertEqual(self.service_reads(self.dest).returncode, 0)
        # a candidate that real xray rejects (nonexistent geodata tag) must leave the live config untouched
        bad = json.loads(b.dumps(cand_doc))
        bad["routing"]["rules"].insert(0, {"inboundTag": ["vpn-in"], "domain": ["geosite:this-tag-does-not-exist"], "outboundTag": "block"})
        put(self.cand, json.dumps(bad), 0o600)
        live_before = get(self.dest)
        with self.assertRaisesRegex(inst.InstallError, "xray run -test"):
            installer.install(self.cand)
        self.assertEqual(get(self.dest), live_before)


if __name__ == "__main__":
    unittest.main()
