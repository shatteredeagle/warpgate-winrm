"""Admin API permission cases for the WinRM endpoints, added to the
`ADMIN_API_TEST_CASES` of `test_api.py`."""

from .api_client import sdk


def create_winrm_api_resources(api, resources: dict) -> None:
    """The Kerberos credential the update and delete cases act on."""
    kerberos = api.create_kerberos_credential(
        resources["user_id"],
        sdk.NewKerberosCredential(principal="seed@EXAMPLE.TEST"),
    )
    resources["kerberos_id"] = kerberos.id


def winrm_admin_api_cases(case_class) -> list:
    return [
        case_class(
            id="get_kerberos_credentials",
            permission="users_edit",
            call=lambda api, r: api.get_kerberos_credentials_with_http_info(
                r["user_id"]
            ),
            expected_statuses={200},
        ),
        case_class(
            id="create_kerberos_credential",
            permission="users_edit",
            call=lambda api, r: api.create_kerberos_credential_with_http_info(
                r["user_id"],
                sdk.NewKerberosCredential(principal="api-case@EXAMPLE.TEST"),
            ),
            expected_statuses={201},
        ),
        case_class(
            id="update_kerberos_credential",
            permission="users_edit",
            call=lambda api, r: api.update_kerberos_credential_with_http_info(
                r["user_id"],
                r["kerberos_id"],
                sdk.UpdateKerberosCredential(principal="api-case-updated@EXAMPLE.TEST"),
            ),
            expected_statuses={200},
        ),
        case_class(
            id="delete_kerberos_credential",
            permission="users_edit",
            call=lambda api, r: api.delete_kerberos_credential_with_http_info(
                r["user_id"], r["kerberos_id"]
            ),
            expected_statuses={204},
        ),
        case_class(
            id="check_tls_certificate",
            permission="targets_edit",
            # nothing listens on the port: the permission is what is under test,
            # the answer is a 502 (or a 429 once the per-admin limit is reached)
            call=lambda api, r: api.check_tls_certificate_with_http_info(
                sdk.CheckTlsCertificateRequest(host="127.0.0.1", port=1),
            ),
            expected_statuses={200, 429, 502},
        ),
    ]
