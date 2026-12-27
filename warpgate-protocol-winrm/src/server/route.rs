//! The request path: `/wsman` or `/<target>/wsman`.

use anyhow::Result;
use http::header::{ALLOW, CONTENT_LENGTH};
use http::{Method, Request, Response, StatusCode};
use percent_encoding::percent_decode_str;

use super::response::{FinishResponse, ResponseBody, empty_body, respond};

/// What a request path asks for
#[derive(Debug, PartialEq, Eq)]
pub struct WsManRoute {
    /// The target named in the path (`/<target>/wsman`). `None` for plain
    /// `/wsman`, where the target comes from the credential.
    pub target_name: Option<String>,
}

/// Parses `/wsman` and `/<target>/wsman`. Anything else is not ours.
pub fn parse_route(path: &str) -> Option<WsManRoute> {
    let rest = path.strip_prefix('/')?;
    if rest == "wsman" {
        return Some(WsManRoute { target_name: None });
    }
    let target = rest.strip_suffix("/wsman")?;
    if target.is_empty() || target.contains('/') {
        return None;
    }
    let target = percent_decode_str(target).decode_utf8().ok()?;
    if target.is_empty() || target.contains('/') {
        return None;
    }
    Some(WsManRoute {
        target_name: Some(target.into_owned()),
    })
}

/// What a request to the credential supply resource asks for.
#[derive(Debug, PartialEq, Eq)]
pub struct ManagementRoute {
    /// The target named in the path: `/<target>/warpgate/credential`. A path without a target is
    /// not served, so that a colon in the Warpgate password never has to select one.
    pub target_name: String,
}

const CREDENTIAL_SUFFIX: &str = "/warpgate/credential";

/// Parses `/<target>/warpgate/credential`. Anything else is not the supply route.
pub fn parse_management_route(path: &str) -> Option<ManagementRoute> {
    let target = path.strip_prefix('/')?.strip_suffix(CREDENTIAL_SUFFIX)?;
    if target.is_empty() || target.contains('/') {
        return None;
    }
    let target = percent_decode_str(target).decode_utf8().ok()?;
    if target.is_empty() || target.contains('/') {
        return None;
    }
    Some(ManagementRoute {
        target_name: target.into_owned(),
    })
}

/// The methods the supply route answers.
pub(super) const MANAGEMENT_METHODS: &str = "PUT, GET, DELETE";

/// Whether `method` is one the supply route answers.
pub(super) const fn management_method_allowed(method: &Method) -> bool {
    matches!(*method, Method::PUT | Method::GET | Method::DELETE)
}

/// What the request line alone decides: the route, or the refusal.
pub(super) fn check_route<B>(request: &Request<B>) -> Result<WsManRoute, Response<ResponseBody>> {
    let Some(route) = parse_route(request.uri().path()) else {
        return Err(respond(StatusCode::NOT_FOUND)
            .header(CONTENT_LENGTH, 0)
            .finish(empty_body()));
    };
    if request.method() != Method::POST {
        return Err(respond(StatusCode::METHOD_NOT_ALLOWED)
            .header(ALLOW, "POST")
            .header(CONTENT_LENGTH, 0)
            .finish(empty_body()));
    }
    Ok(route)
}

#[cfg(test)]
mod tests {
    use http::header::WWW_AUTHENTICATE;

    use super::*;
    use crate::server::response::challenge;

    fn route(method: Method, path: &str) -> Result<WsManRoute, Response<ResponseBody>> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .body(())
            .unwrap();
        check_route(&request)
    }

    #[test]
    fn a_wsman_post_is_routed_and_the_challenge_is_basic() {
        for path in ["/wsman", "/web-01/wsman"] {
            assert!(route(Method::POST, path).is_ok());
        }
        let response = challenge();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(WWW_AUTHENTICATE).unwrap(),
            r#"Basic realm="WSMAN""#
        );
    }

    #[test]
    fn other_paths_and_methods_are_refused() {
        assert_eq!(
            route(Method::POST, "/").err().unwrap().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            route(Method::GET, "/wsman").err().unwrap().status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[test]
    fn the_supply_route_is_only_the_credential_resource_of_a_target() {
        assert_eq!(
            parse_management_route("/web-01/warpgate/credential"),
            Some(ManagementRoute {
                target_name: "web-01".into()
            })
        );
        assert_eq!(
            parse_management_route("/my%20server/warpgate/credential")
                .map(|route| route.target_name),
            Some("my server".into())
        );
        for path in [
            "/warpgate/credential",
            "//warpgate/credential",
            "/a/b/warpgate/credential",
            "/a%2Fb/warpgate/credential",
            "/%ff/warpgate/credential",
            "/web/warpgate/credential/",
            "/web/warpgate/credentials",
            "/web/warpgate",
            "/web/wsman",
            "/WEB/WARPGATE/CREDENTIAL",
            "",
        ] {
            assert_eq!(parse_management_route(path), None, "{path:?}");
        }
        // the WS-Man route does not take it, nor does this one take WS-Man
        assert_eq!(parse_route("/web/warpgate/credential"), None);
        assert_eq!(parse_management_route("/web/wsman"), None);
    }

    #[test]
    fn the_supply_route_answers_put_get_and_delete_only() {
        for method in [Method::PUT, Method::GET, Method::DELETE] {
            assert!(management_method_allowed(&method));
        }
        for method in [Method::POST, Method::PATCH, Method::HEAD, Method::OPTIONS] {
            assert!(!management_method_allowed(&method));
        }
    }

    #[test]
    fn routes_plain_and_target_paths() {
        assert_eq!(
            parse_route("/wsman"),
            Some(WsManRoute { target_name: None })
        );
        assert_eq!(
            parse_route("/web-01/wsman"),
            Some(WsManRoute {
                target_name: Some("web-01".into())
            })
        );
    }

    #[test]
    fn decodes_percent_escapes_in_the_target() {
        assert_eq!(
            parse_route("/my%20server/wsman").and_then(|r| r.target_name),
            Some("my server".into())
        );
    }

    #[test]
    fn rejects_everything_else() {
        for path in [
            "/",
            "",
            "wsman",
            "/wsman/",
            "//wsman",
            "/a/b/wsman",
            "/a%2Fb/wsman",
            "/%ff/wsman",
            "/wsman/extra",
            "/target/wsman/extra",
            "/target/other",
            "/WSMAN",
        ] {
            assert_eq!(parse_route(path), None, "{path:?}");
        }
    }
}
