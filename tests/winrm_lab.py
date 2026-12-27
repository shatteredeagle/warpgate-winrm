"""Helpers for the tests that need the WinRM lab: a Windows domain controller,
a KDC and the keytab of the service account. See `README-winrm.md`.

Every lab test carries `lab_only`. Without `WARPGATE_TEST_WINRM_LAB=1` it is
reported as skipped with the reason below; with it, a missing lab directory or
a failed build is an error, never a skip.
"""

import atexit
import os
import shutil
import socket
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

import pytest

from .api_client import sdk
from .conftest import cargo_root
from .winrm_client import winrm_auth

LAB_ENABLED = os.getenv("WARPGATE_TEST_WINRM_LAB") == "1"
LAB_HINT = (
    "set WARPGATE_TEST_WINRM_LAB=1 and WARPGATE_TEST_LAB_DIR=<lab directory>"
    " (see tests/README-winrm.md)"
)

lab_only = pytest.mark.skipif(
    not LAB_ENABLED, reason=f"needs the WinRM lab: {LAB_HINT}"
)

# The ports on which the lab forwards the domain controller's WinRM listeners
DC_HTTP_PORT = int(os.getenv("WARPGATE_TEST_LAB_DC_HTTP_PORT", "15985"))
DC_HTTPS_PORT = int(os.getenv("WARPGATE_TEST_LAB_DC_HTTPS_PORT", "15986"))
KDC_URL = os.getenv("WARPGATE_TEST_LAB_KDC_URL", "tcp://127.0.0.1:1088")
# The names of the lab. The defaults are neutral; a lab built with other names sets these.
LAB_REALM = os.getenv("WARPGATE_TEST_LAB_REALM", "EXAMPLE.TEST")
LAB_DC_HOST = os.getenv("WARPGATE_TEST_LAB_DC_HOST", "dc.example.test")
LAB_DC_NAME = os.getenv("WARPGATE_TEST_LAB_DC_NAME", "DC")
LAB_SPN_HOST = os.getenv("WARPGATE_TEST_LAB_SPN_HOST", "warpgate.example.test")
LAB_DC_EXEC = os.getenv("WARPGATE_TEST_LAB_DC_EXEC", "dc-exec")


def lab_dir() -> Path:
    value = os.getenv("WARPGATE_TEST_LAB_DIR")
    if not value:
        pytest.fail(f"WARPGATE_TEST_LAB_DIR is not set: {LAB_HINT}")
    path = Path(value)
    if not path.is_dir():
        pytest.fail(f"WARPGATE_TEST_LAB_DIR={value} is not a directory")
    return path


def lab_creds() -> dict[str, str]:
    """The `KEY=value` lines of `creds.env` in the lab directory
    (`ADMIN_PW`, `ALICE_PW`)."""
    env = {}
    for line in (lab_dir() / "creds.env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, value = line.partition("=")
            env[key.strip()] = value.strip().strip("'\"")
    return env


def lab_address_of_host() -> str:
    """The address on which the domain controller reaches this machine."""
    value = os.getenv("WARPGATE_TEST_LAB_HOST_ADDR")
    if not value:
        pytest.fail(
            "the domain controller's address for this machine is not known: "
            "set WARPGATE_TEST_LAB_HOST_ADDR=<address>"
        )
    return value


def lab_reachable(port) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        return True
    except OSError:
        return False


def dc(script: str, timeout=300) -> subprocess.CompletedProcess:
    """Runs a PowerShell script on the domain controller through the lab's
    `dc-exec` helper (`WARPGATE_TEST_LAB_DC_EXEC` names another file)."""
    return subprocess.run(
        [str(lab_dir() / LAB_DC_EXEC), script],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


_keytab_dirs: list[str] = []
atexit.register(
    lambda: [shutil.rmtree(d, ignore_errors=True) for d in _keytab_dirs]
)


def lab_keytab() -> str:
    """A private (0600) copy of the lab keytab. Warpgate restricts the keytab
    it is given to its own user, and the original must stay as it is. The
    copy is removed when the process exits."""
    directory = Path(tempfile.mkdtemp(prefix="wg-lab-keytab-"))
    _keytab_dirs.append(str(directory))
    copy = directory / "warpgate.keytab"
    shutil.copyfile(lab_dir() / "warpgate.keytab", copy)
    copy.chmod(0o600)
    return str(copy)


def target_dir() -> Path:
    return Path(os.environ.get("CARGO_TARGET_DIR") or cargo_root / "target")


_built: dict[str, Path] = {}


def example_binary(package: str, name: str, env_var: str, features=()) -> Path:
    """The example `name` of `package`: the file named by `env_var`, or the
    debug build, made here when it is missing. A failed build fails the test."""
    override = os.getenv(env_var)
    if override:
        path = Path(override)
        if not path.exists():
            pytest.fail(f"{env_var}={override} does not exist")
        return path
    if name not in _built:
        command = ["cargo", "build", "-p", package, "--example", name]
        if features:
            command += ["--features", ",".join(features)]
        build = subprocess.run(
            command, cwd=cargo_root, capture_output=True, text=True, timeout=1800
        )
        path = target_dir() / "debug" / "examples" / name
        if build.returncode or not path.exists():
            pytest.fail(
                f"`{' '.join(command)}` failed (set {env_var} to use a prebuilt file):\n"
                f"{build.stderr[-2000:]}"
            )
        _built[name] = path
    return _built[name]


def mint_pac_token_binary() -> Path:
    """The `mint_pac_token` example of `warpgate-winrm-gss`: makes Kerberos
    logins for a chosen SID without a KDC. Override: `WARPGATE_TEST_MINT_PAC_TOKEN`."""
    return example_binary(
        "warpgate-winrm-gss",
        "mint_pac_token",
        "WARPGATE_TEST_MINT_PAC_TOKEN",
        features=("test-util",),
    )


def lab_mint_binary() -> Path:
    """The `lab_mint` example of `warpgate-winrm-gss`: makes Kerberos logins at
    the lab KDC. Override: `WARPGATE_TEST_LAB_MINT`."""
    return example_binary("warpgate-winrm-gss", "lab_mint", "WARPGATE_TEST_LAB_MINT")


@dataclass
class LabSetup:
    api: object
    user: object
    nobody: object
    target: object
    role: object


def lab_dc_setup(api) -> LabSetup:
    """A Warpgate user holding `alice@EXAMPLE.TEST`, one without credentials, and a
    target for the domain controller itself."""
    role = api.create_role(sdk.RoleDataRequest(name=f"krb-role-{uuid4()}"))
    user = api.create_user(sdk.CreateUserRequest(username=f"krb-alice-{uuid4()}"))
    nobody = api.create_user(sdk.CreateUserRequest(username=f"krb-nobody-{uuid4()}"))
    api.add_user_role(user.id, role.id)
    api.create_kerberos_credential(
        user.id, sdk.NewKerberosCredential(principal=f"alice@{LAB_REALM}")
    )
    target = api.create_target(
        sdk.TargetDataRequest(
            name=f"dc-{uuid4()}",
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            require_approval=False,
            options=sdk.TargetOptions(
                sdk.TargetOptionsTargetWinRmOptions(
                    kind="WinRm",
                    host="127.0.0.1",
                    port=DC_HTTPS_PORT,
                    username=f"Administrator@{LAB_REALM.lower()}",
                    auth=winrm_auth(lab_creds()["ADMIN_PW"]),
                    tls=sdk.TargetWinRmOptionsTls(
                        mode=sdk.TlsMode.PREFERRED, verify=False
                    ),
                )
            ),
        )
    )
    api.add_target_role(target.id, role.id)
    return LabSetup(api, user, nobody, target, role)
