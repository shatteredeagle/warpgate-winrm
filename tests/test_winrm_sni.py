"""The WinRM TLS listener picks its certificate by the TLS server name
(`winrm.sni_certificates`, same shape as `http.sni_certificates`)."""

import socket
import ssl
from pathlib import Path


from .conftest import ProcessManager
from .util import wait_port
from .winrm_fake_server import generate_self_signed_cert


def presented(port, server_hostname):
    """The DER certificate the listener presents for an SNI name (None: no SNI)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=server_hostname) as tls:
            return tls.getpeercert(binary_form=True)


def test_certificate_follows_the_sni_name(processes: ProcessManager, tmp_path):
    alpha_cert, alpha_key = generate_self_signed_cert(
        tmp_path / "alpha", "alpha", names=["alpha.example.test", "alpha-alias.example.test"]
    )
    beta_cert, beta_key = generate_self_signed_cert(
        tmp_path / "beta", "beta", names=["beta.example.test"]
    )
    wg = processes.start_wg(
        winrm=True,
        config_patch={
            "winrm": {
                "sni_certificates": [
                    {"certificate": str(alpha_cert), "key": str(alpha_key)},
                    {"certificate": str(beta_cert), "key": str(beta_key)},
                ]
            }
        },
    )
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)

    der = lambda path: ssl.PEM_cert_to_DER_cert(Path(path).read_text())  # noqa: E731
    default = presented(wg.winrm_port, None)
    assert default not in (der(alpha_cert), der(beta_cert))
    assert presented(wg.winrm_port, "alpha.example.test") == der(alpha_cert)
    assert presented(wg.winrm_port, "alpha-alias.example.test") == der(alpha_cert)
    assert presented(wg.winrm_port, "beta.example.test") == der(beta_cert)
    # an unknown name gets the default certificate
    assert presented(wg.winrm_port, "other.example.test") == default
    assert presented(wg.winrm_port, "localhost") == default
