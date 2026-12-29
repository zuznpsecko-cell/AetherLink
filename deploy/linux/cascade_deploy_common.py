#!/usr/bin/env python3
"""Shared SSH transport and source pinning for the separate A/B installers."""
import getpass
import ipaddress
import json
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SSH_FLAGS = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
             "-o", "ConnectTimeout=10"]
PASSWORD_SSH_FLAGS = ["-o", "BatchMode=no", "-o", "StrictHostKeyChecking=yes",
                      "-o", "ConnectTimeout=10", "-o", "NumberOfPasswordPrompts=1",
                      "-o", "PreferredAuthentications=password,keyboard-interactive",
                      "-o", "PubkeyAuthentication=no"]


@dataclass(repr=False)
class PasswordCredentials:
    ssh_password: str
    sudo_password: str
    sudo_required: bool = False

    def __repr__(self):
        return "PasswordCredentials(***)"


_CREDENTIALS = None


def set_credentials(credentials):
    global _CREDENTIALS
    _CREDENTIALS = credentials


HOST_RE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")


def valid_host(value):
    if not isinstance(value, str) or not HOST_RE.fullmatch(value) or ".." in value:
        raise ValueError("expected an IPv4 address or ASCII hostname")
    return value


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def ssh_target(value):
    if not re.fullmatch(r"(?:[a-z_][a-z0-9_-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*", value):
        raise ValueError("use an SSH target like ubuntu@203.0.113.10")
    valid_host(value.rsplit("@", 1)[-1])
    return value


def collect_inputs(args, role, *, interactive=None, ask=None):
    """Collect all public inputs before any SSH/install side effects.

    CLI flags pre-fill fields; missing fields are prompted only on a TTY.
    Connection passwords are collected separately with hidden input.
    """
    if role not in ("a", "b"):
        raise ValueError("expected role a or b")
    tty = sys.stdin.isatty() if interactive is None else interactive
    read = input if ask is None else ask
    mode = getattr(args, "configure_only", None)
    if mode is None:
        if tty and not getattr(args, "yes", False):
            while True:
                choice = read("Режим: [1] установить сервер, [2] только настроить существующий [1]: ").strip()
                if choice in ("", "1"):
                    mode = False
                    break
                if choice == "2":
                    mode = True
                    break
                print("Введите 1 или 2.")
        else:
            mode = False
        args.configure_only = mode

    def field(name, label, validate, default=None):
        value = getattr(args, name, None)
        if not tty and not value and name.endswith("_sni"):
            value = default  # Optional SNI defaults to the address in CLI mode.
        while not value:
            if not tty:
                raise ValueError(f"передайте --{name.replace('_', '-')} (или запустите в терминале)")
            value = read(f"{label}{f' [{default}]' if default else ''}: ").strip() or default
            if not value:
                print("Это поле обязательно.")
        while True:
            try:
                validate(value)
                setattr(args, name, value)
                return value
            except ValueError as exc:
                if not tty:
                    raise
                print(f"Неверное значение: {exc}")
                value = read(f"{label}{f' [{default}]' if default else ''}: ").strip() or default

    prefix = role
    field(f"{prefix}_ssh", f"SSH пользователь@адрес сервера {prefix.upper()}", ssh_target)
    address = field(f"{prefix}_address", f"Публичный IP или DNS сервера {prefix.upper()}", valid_host)
    field(f"{prefix}_sni", "Имя TLS (SNI, для IP оставьте как есть)", valid_host, address)
    def bundle_path(value):
        if not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("путь содержит управляющие символы")

    field("bundle", "Путь к секретному handoff-файлу B", bundle_path, "~/b.cascade-b.json")
    return args


def collect_credentials(args, role, *, interactive=None, secret_ask=None):
    """Prompt before confirmation; never accept passwords from CLI/env/files."""
    mode = getattr(args, "auth", "password") or "password"
    if mode == "key":
        return None  # Backward-compatible automation with existing SSH keys/sudo -n.
    if mode != "password":
        raise ValueError("неизвестный режим авторизации")
    tty = sys.stdin.isatty() if interactive is None else interactive
    if not tty:
        raise ValueError("для ввода SSH-пароля нужен терминал; режим --auth key остаётся для автоматизации")
    if shutil.which("sshpass") is None:
        raise RuntimeError("установите sshpass на управляющей машине (sudo apt install sshpass)")
    ask = getpass.getpass if secret_ask is None else secret_ask
    ssh_password = ask(f"SSH-пароль для {getattr(args, role + '_ssh')}: ")
    if not ssh_password or len(ssh_password) > 1024 or any(c in ssh_password for c in "\r\n\0"):
        raise ValueError("SSH-пароль должен быть непустым, без управляющих символов и не длиннее 1024 символов")
    ssh_target_name = getattr(args, role + "_ssh")
    sudo_password = (ssh_password if ssh_target_name.startswith("root@") else
                     ask("Пароль sudo (Enter = тот же SSH-пароль, если потребуется): ") or ssh_password)
    if len(sudo_password) > 1024 or any(c in sudo_password for c in "\r\n\0"):
        raise ValueError("некорректный пароль sudo")
    return PasswordCredentials(ssh_password, sudo_password)


def confirm_plan(args, role, *, interactive=None, ask=None, b_target=None):
    """Show the whole plan, then require explicit approval before mutation."""
    tty = sys.stdin.isatty() if interactive is None else interactive
    read = input if ask is None else ask
    print(f"\nПлан для сервера {role.upper()}:")
    print(f"  режим: {'настроить существующий сервер' if args.configure_only else 'установить и настроить'}")
    print(f"  SSH: {getattr(args, role + '_ssh')}")
    print(f"  авторизация: {'SSH-пароль + sudo-пароль при необходимости' if getattr(args, 'auth', 'password') == 'password' else 'SSH-ключ + sudo -n'}")
    print(f"  endpoint: {getattr(args, role + '_address')}:443")
    print(f"  TLS SNI: {getattr(args, role + '_sni')}")
    print(f"  handoff-файл B: {args.bundle} (содержит PSK B; не показывать и не коммитить)")
    if b_target:
        print(f"  next hop B: {b_target} (PSK скрыт)")
        print("  политика: RU выходит с A, остальное через B; при отказе B — без direct fallback")
    if getattr(args, "yes", False):
        return True
    if not tty:
        raise ValueError("без терминала добавьте --yes после передачи всех параметров")
    return read("Начать автоматическую установку? Введите yes: ").strip().lower() in ("yes", "да")


def git(*args):
    return subprocess.check_output(["git", "-C", str(REPO), *args], text=True).strip()


def pinned_source():
    branch = git("branch", "--show-current")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", branch):
        raise ValueError("checkout a named branch before installing")
    head = git("rev-parse", "HEAD")
    # Untracked test caches or notes do not affect the deployed commit; edits
    # to tracked code must be committed before pinning a version.
    if subprocess.run(["git", "-C", str(REPO), "diff", "--quiet", "HEAD"]).returncode:
        raise ValueError("commit and push tracked changes before deployment")
    git("ls-files", "--error-unmatch", "deploy/linux/install-cascade-a.py",
        "deploy/linux/install-cascade-b.py", "deploy/linux/cascade_deploy_common.py",
        "deploy/linux/cascade-node.py")
    remote = git("ls-remote", "origin", "refs/heads/" + branch).split()
    if not remote or remote[0] != head:
        raise ValueError("origin branch must point at the local HEAD before deployment")
    return branch, head


def _run_transport(cmd, *, payload=None):
    """Use sshpass -d with a private pipe, never password argv/env or disk."""
    if _CREDENTIALS is None:
        return subprocess.run(cmd, input=payload, text=True, capture_output=True, check=False)
    reader, writer = os.pipe()
    try:
        os.write(writer, (_CREDENTIALS.ssh_password + "\n").encode("utf-8"))
        os.close(writer)
        writer = -1
        return subprocess.run(["sshpass", "-d", str(reader), *cmd], pass_fds=(reader,),
                              input=payload, text=True, capture_output=True, check=False)
    finally:
        os.close(reader)
        if writer != -1:
            os.close(writer)


def _ssh_result(host, command, payload=None):
    if host.startswith("root@") and command.startswith("sudo -n "):
        command = command[len("sudo -n "):]
    elif _CREDENTIALS is not None and _CREDENTIALS.sudo_required and command.startswith("sudo -n "):
        command = "sudo -k -S -p '' " + command[len("sudo -n "):]
        payload = _CREDENTIALS.sudo_password + "\n" + (payload or "")
    flags = PASSWORD_SSH_FLAGS if _CREDENTIALS is not None else SSH_FLAGS
    return _run_transport(["ssh", *flags, "-T", host, command], payload=payload)


def remote(host, command, payload=None):
    result = _ssh_result(host, command, payload)
    if result.returncode:
        # Remote output can contain credentials or PEM even on failure.
        raise RuntimeError(f"{host}: remote step failed; check SSH/sudo and service logs on host")
    return result.stdout


def prepare_auth(host):
    """Probe sudo after approval; require a working password before install."""
    if _CREDENTIALS is None:
        return
    if shutil.which("sshpass") is None:
        raise RuntimeError("установите sshpass на управляющей машине (sudo apt install sshpass)")
    if host.startswith("root@"):
        if _ssh_result(host, "true").returncode:
            raise RuntimeError("вход по SSH не удался; проверьте логин, пароль и host key")
        return  # root runs the commands directly; no sudo binary or password.
    result = _ssh_result(host, "sudo -k -n true")
    if result.returncode == 0:
        return  # NOPASSWD sudo, independent of an expiring cached ticket.
    if result.returncode in (5, 6, 7, 255):
        raise RuntimeError("SSH-пароль или host key неверен; проверьте SSH и known_hosts")
    # Distinguish password-required sudo from a bad SSH login/no sudo rights.
    if _ssh_result(host, "true").returncode:
        raise RuntimeError("вход по SSH не удался; проверьте логин, пароль и host key")
    _CREDENTIALS.sudo_required = True
    if _ssh_result(host, "sudo -n -v").returncode:
        raise RuntimeError("sudo не приняло пароль или у пользователя нет прав; проверьте VPS")


def upload(host, local, name):
    dest = "/tmp/aetherlink-cascade-" + name + "-" + secrets.token_hex(12)
    flags = PASSWORD_SSH_FLAGS if _CREDENTIALS is not None else SSH_FLAGS
    result = _run_transport(["scp", *flags, "-q", str(local), f"{host}:{dest}"])
    if result.returncode:
        raise RuntimeError(f"{host}: could not upload helper (check SSH host key and permissions)")
    return dest


def q(value):
    return shlex.quote(value)


def cleanup(host, path):
    try:
        remote(host, "rm -f " + q(path))
    except RuntimeError:
        print(f"Warning: could not remove temporary helper on {host}: {path}", file=sys.stderr)


def install(host, sni, branch, commit):
    path = upload(host, HERE / "install-remote.sh", "installer")
    try:
        env = " ".join(f"{key}={q(value)}" for key, value in {
            "DOMAIN": sni, "SOURCE_BRANCH": branch, "SOURCE_COMMIT": commit,
            "PRINT_CLIENT_CONFIG": "0", "CLOUDFLARE_API_TOKEN": "", "WORK": "/tmp/aetherlink-install",
        }.items())
        # No passwords in argv or env. This install uses a self-signed cert;
        # existing configs and certs are retained on rerun.
        output = remote(host, f"sudo -n env {env} bash {q(path)} --yes")
        print(f"{host}: server installed and started ({len(output.splitlines())} installer log lines)")
    finally:
        cleanup(host, path)



def validate_upstream(upstream):
    if not isinstance(upstream, dict) or set(upstream) not in (
        {"server_addr", "outer_sni", "psk"},
        {"server_addr", "outer_sni", "psk", "ca_pem"},
    ):
        raise ValueError("B handoff fields invalid")
    if (not isinstance(upstream.get("server_addr"), str) or
            not upstream["server_addr"].endswith(":443")):
        raise ValueError("B address invalid")
    valid_host(upstream["server_addr"][:-4])
    valid_host(upstream.get("outer_sni", ""))
    if not isinstance(upstream.get("psk"), str) or len(upstream["psk"]) < 16:
        raise ValueError("B PSK invalid")
    if "ca_pem" in upstream and (not isinstance(upstream["ca_pem"], str) or
                                  "-----BEGIN CERTIFICATE-----" not in upstream["ca_pem"]):
        raise ValueError("B certificate invalid")


def write_bundle(path, upstream, commit):
    """Create a 0600 handoff file only once; refuse symlinks and overwrites."""
    validate_upstream(upstream)
    if commit is not None and not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid deployed commit")
    path = Path(path).expanduser()
    if path.exists() or path.is_symlink():
        raise ValueError("bundle already exists; choose a new path")
    payload = json.dumps({"format": 1, "source_commit": commit, "upstream": upstream}) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def read_bundle(path):
    path = Path(path).expanduser()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("bundle must be a regular 0600 file, not a symlink")
        doc = json.load(stream)
    if not isinstance(doc, dict) or set(doc) != {"format", "source_commit", "upstream"} or doc["format"] != 1:
        raise ValueError("invalid B handoff bundle")
    if doc["source_commit"] is not None and not re.fullmatch(r"[0-9a-f]{40}", str(doc["source_commit"])):
        raise ValueError("invalid B bundle source commit")
    validate_upstream(doc["upstream"])
    return doc
