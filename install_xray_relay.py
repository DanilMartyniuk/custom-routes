#!/usr/bin/env python3
"""Privileged, opt-in installer for a composed relay candidate. Never run by the generator or CI publish job.

    sudo ./install_xray_relay.py --candidate /root/relay/candidate.json \\
        --dest /etc/vpn-deploy/relay/xray.json --owner root --group vpnxray --mode 0640 \\
        --service-user vpnxray --xray /usr/local/bin/xray --asset-dir /usr/local/share/xray \\
        --restart-cmd "systemctl restart $UNIT" --health-cmd "systemctl is-active --quiet $UNIT"

Flow (any failure before step 5 leaves the live file byte-for-byte and metadata-for-metadata untouched):
  1. refuse unsafe paths: symlink destination or parent directory, candidate that is the live file (name,
     realpath or inode), non-regular candidate, world-writable destination directory;
  2. check the requested permissions: no world bits, no exec/setuid bits, owner must be able to read;
  3. stage the candidate INSIDE the destination directory (same filesystem) with O_EXCL and the final
     owner/group/mode, never wider than 0640 — credentials are never world-readable at any moment;
  4. verify the service user can traverse every parent directory and read the staged file (mode-bit analysis),
     then run `xray run -test` AS the service user (setuid/setgid) with the intended geodata directory;
  5. hard-link the live file to a backup (keeps inode, owner, group, mode), atomically os.replace the staged
     file over the destination, restart the service, run the health command;
  6. if restart or health fails: atomically restore the backup (original metadata), restart again, exit non-zero.
On success the previous config is kept as `<dest>.previous` (same permissions as the live file).

Only chown needs root; --service-user validation needs root unless it is the invoking user.
"""
from __future__ import annotations

import argparse
import grp
import json
import os
import pwd
import secrets
import shlex
import stat
import subprocess
import sys
import time

DEFAULT_DEST = "/etc/vpn-deploy/relay/xray.json"
DEFAULT_USER = "vpnxray"


class InstallError(Exception):
    pass


def parse_mode(text: str) -> int:
    try:
        mode = int(text, 8)
    except ValueError as exc:
        raise InstallError(f"--mode must be octal such as 0640, got {text!r}") from exc
    if mode & ~0o777:
        raise InstallError(f"--mode {text}: setuid/setgid/sticky bits are not allowed")
    if mode & 0o007:
        raise InstallError(f"--mode {text}: world-accessible permissions are refused; the config holds credentials")
    if mode & 0o111:
        raise InstallError(f"--mode {text}: execute bits make no sense for a config file")
    if not mode & 0o400:
        raise InstallError(f"--mode {text}: the owner must be able to read the file")
    return mode


def resolve_owner(owner: str, group: str):
    try:
        uid = pwd.getpwnam(owner).pw_uid
    except KeyError:
        raise InstallError(f"unknown owner {owner!r}") from None
    try:
        gid = grp.getgrnam(group).gr_gid
    except KeyError:
        raise InstallError(f"unknown group {group!r}") from None
    return uid, gid


def reject_symlinks_in_path(path: str, what: str) -> None:
    """Every component of the absolute path (the leaf included, when it exists) must not be a symlink."""
    path = os.path.abspath(path)
    current = os.sep
    for part in [p for p in path.split(os.sep) if p]:
        current = os.path.join(current, part)
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise InstallError(f"{what} {path}: component {current} is a symlink; refusing (symlink destinations can redirect the overwrite)")


def can_read_as(path: str, uid: int, gids: set) -> None:
    """Mode-bit analysis: may (uid, gids) traverse every parent directory of `path` and read the file?"""
    path = os.path.abspath(path)
    parts = [p for p in path.split(os.sep) if p]
    current = os.sep
    chain = [current] + [os.path.join(*([os.sep] + parts[: i + 1])) for i in range(len(parts))]
    for i, entry in enumerate(chain):
        st = os.stat(entry)
        want = 0o4 if i == len(chain) - 1 else 0o1  # read the file, traverse (x) directories
        if uid == 0:
            continue
        if st.st_uid == uid:
            bits = (st.st_mode >> 6) & 7
        elif st.st_gid in gids:
            bits = (st.st_mode >> 3) & 7
        else:
            bits = st.st_mode & 7
        if not bits & want:
            action = "read" if want == 0o4 else "traverse"
            raise InstallError(f"service identity uid={uid} cannot {action} {entry} (mode {stat.S_IMODE(st.st_mode):04o}, owner "
                               f"{st.st_uid}:{st.st_gid}); fix the directory/file permissions instead of widening the config's")


def _fsync_dir(directory: str) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Installer:
    """All side effects go through injectable hooks so tests can isolate or mock them."""

    def __init__(self, *, dest, owner, group, mode, service_user, xray, asset_dir, restart_cmd, health_cmd,
                 health_retries=5, health_delay=1.0, run=None, fchown=None, sleep=time.sleep, log=None):
        self.dest, self.owner, self.group = os.path.abspath(dest), owner, group
        self.mode = parse_mode(mode) if isinstance(mode, str) else mode
        self.service_user, self.xray, self.asset_dir = service_user, xray, asset_dir
        self.restart_cmd, self.health_cmd = restart_cmd, health_cmd
        self.health_retries, self.health_delay = health_retries, health_delay
        self.run = run or self._run
        self.fchown = fchown or os.fchown
        self.sleep = sleep
        self.log = log or (lambda m: print(m, file=sys.stderr))
        self.dir = os.path.dirname(self.dest)

    # -- process execution (argv only, never a shell) ---------------------------------
    @staticmethod
    def _run(argv, **kw):
        return subprocess.run(argv, capture_output=True, text=True, timeout=kw.pop("timeout", 120), **kw)

    def _service_ids(self):
        try:
            pw = pwd.getpwnam(self.service_user)
        except KeyError:
            raise InstallError(f"unknown service user {self.service_user!r}") from None
        return pw.pw_uid, pw.pw_gid, set(os.getgrouplist(self.service_user, pw.pw_gid))

    # -- steps --------------------------------------------------------------------------
    def preflight(self, candidate: str):
        reject_symlinks_in_path(self.dest, "destination")
        if os.path.islink(candidate):
            raise InstallError(f"candidate {candidate} is a symlink; refusing")
        if not os.path.isfile(candidate):
            raise InstallError(f"candidate {candidate} is not a regular file")
        if not os.path.isdir(self.dir):
            raise InstallError(f"destination directory {self.dir} does not exist")
        if os.stat(self.dir).st_mode & 0o002:
            raise InstallError(f"destination directory {self.dir} is world-writable; refusing")
        if os.path.lexists(self.dest):
            if not os.path.isfile(self.dest):
                raise InstallError(f"destination {self.dest} exists and is not a regular file")
            if os.path.realpath(candidate) == os.path.realpath(self.dest) or os.path.samefile(candidate, self.dest):
                raise InstallError("candidate and destination are the same file (name, symlink or hard link)")
        with open(candidate, encoding="utf-8") as fh:
            try:
                json.load(fh)
            except json.JSONDecodeError as exc:
                raise InstallError(f"candidate is not valid JSON: {exc}") from exc

    def stage(self, candidate: str, uid: int, gid: int) -> str:
        staged = os.path.join(self.dir, f".xray-install-{os.getpid()}-{secrets.token_hex(4)}.json")
        with open(candidate, "rb") as src:
            data = src.read()
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            try:
                self.fchown(fd, uid, gid)
            except PermissionError as exc:
                raise InstallError(f"cannot chown to {self.owner}:{self.group}: {exc}. Installation is privileged and opt-in; run with sudo") from exc
            os.fchmod(fd, self.mode)
            os.write(fd, data)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            os.unlink(staged)
            raise
        os.close(fd)
        return staged

    def validate_as_service(self, path: str) -> None:
        uid, gid, gids = self._service_ids()
        can_read_as(path, uid, gids)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        if self.asset_dir:
            env["XRAY_LOCATION_ASSET"] = self.asset_dir
        kwargs = {"env": env, "cwd": "/"}
        if uid != os.getuid():
            if os.getuid() != 0:
                raise InstallError(f"cannot validate as {self.service_user}: not root and not that user; run with sudo")
            kwargs.update(user=uid, group=gid, extra_groups=sorted(gids - {gid}))
        res = self.run([self.xray, "run", "-test", "-c", path], **kwargs)
        if res.returncode != 0:
            tail = (res.stdout + res.stderr).strip().splitlines()[-5:]
            raise InstallError(f"`xray run -test` failed as {self.service_user} (exit {res.returncode}):\n  " + "\n  ".join(tail))

    def _cmd(self, cmd: str, what: str) -> bool:
        res = self.run(shlex.split(cmd), timeout=120)
        if res.returncode != 0:
            self.log(f"{what} failed (exit {res.returncode}): {(res.stdout + res.stderr).strip()[-300:]}")
        return res.returncode == 0

    def activate_and_check(self, staged: str) -> str:
        """Returns 'installed'. On restart/health failure restores the previous config and raises."""
        backup = None
        if os.path.lexists(self.dest):
            backup = os.path.join(self.dir, f".xray-backup-{os.getpid()}-{secrets.token_hex(4)}")
            os.link(self.dest, backup)  # hard link: same inode, owner, group, mode and content
        try:
            os.replace(staged, self.dest)
            _fsync_dir(self.dir)
        except BaseException:
            if backup:
                os.unlink(backup)
            raise
        failure = None
        if self.restart_cmd and not self._cmd(self.restart_cmd, "restart"):
            failure = "restart command failed"
        elif self.health_cmd:
            for attempt in range(self.health_retries):
                if self._cmd(self.health_cmd, "health check"):
                    break
                self.sleep(self.health_delay)
            else:
                failure = f"health check failed {self.health_retries} times"
        if failure:
            self.log(f"{failure}; rolling back")
            if backup:
                os.replace(backup, self.dest)
            else:
                os.unlink(self.dest)
            _fsync_dir(self.dir)
            restarted = (not self.restart_cmd) or self._cmd(self.restart_cmd, "restart after rollback")
            raise InstallError(f"{failure}; previous configuration restored" + ("" if restarted else
                               " but the restart after rollback ALSO failed: the service needs manual attention"))
        if backup:
            os.replace(backup, self.dest + ".previous")
        return "installed"

    def install(self, candidate: str, dry_run: bool = False) -> str:
        uid, gid = resolve_owner(self.owner, self.group)
        self.preflight(candidate)
        staged = self.stage(candidate, uid, gid)
        try:
            self.validate_as_service(staged)
            if dry_run:
                os.unlink(staged)
                return "validated (dry run, live config untouched)"
            return self.activate_and_check(staged)
        except BaseException:
            if os.path.lexists(staged):
                os.unlink(staged)
            raise


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidate", required=True, help="candidate written by compose_xray_relay.py compose")
    ap.add_argument("--dest", default=DEFAULT_DEST)
    ap.add_argument("--owner", default="root")
    ap.add_argument("--group", default=DEFAULT_USER)
    ap.add_argument("--mode", default="0640")
    ap.add_argument("--service-user", default=DEFAULT_USER, help="identity Xray runs as; the candidate is validated as this user")
    ap.add_argument("--xray", required=True, help="path of the xray binary used for validation")
    ap.add_argument("--asset-dir", help="geodata directory (XRAY_LOCATION_ASSET) the service uses")
    ap.add_argument("--restart-cmd", help="e.g. 'systemctl restart <unit>' (argv, no shell)")
    ap.add_argument("--health-cmd", help="e.g. 'systemctl is-active --quiet <unit>'")
    ap.add_argument("--health-retries", type=int, default=5)
    ap.add_argument("--health-delay", type=float, default=1.0)
    ap.add_argument("--dry-run", action="store_true", help="stage and validate as the service user, change nothing")
    args = ap.parse_args(argv)
    try:
        inst = Installer(dest=args.dest, owner=args.owner, group=args.group, mode=args.mode, service_user=args.service_user,
                         xray=args.xray, asset_dir=args.asset_dir, restart_cmd=args.restart_cmd, health_cmd=args.health_cmd,
                         health_retries=args.health_retries, health_delay=args.health_delay)
        print(f"OK: {inst.install(args.candidate, args.dry_run)}")
    except (InstallError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
