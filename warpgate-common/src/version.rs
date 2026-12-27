use git_version::git_version;

pub const fn warpgate_version() -> &'static str {
    git_version!(
        args = [
            "--tags",
            "--always",
            "--dirty=-modified",
            "--match",
            "v[0-9]*"
        ],
        fallback = "unknown"
    )
}

/// The release tag this build is at or descends from, from `git describe`
/// output such as `v0.30.4-12-gabc1234-modified`
fn release_tag(version: &str) -> Option<&str> {
    let version = version.strip_suffix("-modified").unwrap_or(version);
    // `-<commits since the tag>-g<hash>`
    let tag = match version.rsplitn(3, '-').collect::<Vec<_>>().as_slice() {
        [hash, commits, tag]
            if hash.starts_with('g') && commits.bytes().all(|b| b.is_ascii_digit()) =>
        {
            tag
        }
        _ => version,
    };
    (tag.starts_with('v')
        && tag
            .get(1..2)
            .is_some_and(|c| c.bytes().all(|b| b.is_ascii_digit())))
    .then_some(tag)
}

// Build-time settings for a distribution that is not upstream's. Each is read with
// `option_env!` when `warpgate-common` is compiled, so it has to be set in the environment of
// that build:
//
// * `WARPGATE_IMAGE`: the container image named in the setup hint
// * `WARPGATE_RAW_URL_TAG`: where a file of a release is served, with `{tag}` and `{path}`
// * `WARPGATE_RAW_URL_BRANCH`: the same for a build without a release tag, with `{path}`
const fn build_setting(value: Option<&'static str>, default: &'static str) -> &'static str {
    match value {
        Some(value) => value,
        None => default,
    }
}

/// The container image that runs this build
pub const DOCKER_IMAGE: &str =
    build_setting(option_env!("WARPGATE_IMAGE"), "ghcr.io/warp-tech/warpgate");

const RAW_URL_TAG: &str = build_setting(
    option_env!("WARPGATE_RAW_URL_TAG"),
    "https://raw.githubusercontent.com/warp-tech/warpgate/refs/tags/{tag}/{path}",
);

const RAW_URL_BRANCH: &str = build_setting(
    option_env!("WARPGATE_RAW_URL_BRANCH"),
    "https://raw.githubusercontent.com/warp-tech/warpgate/refs/heads/main/{path}",
);

fn repository_file_url_for(version: &str, path: &str) -> String {
    let template = match release_tag(version) {
        Some(_) => RAW_URL_TAG,
        None => RAW_URL_BRANCH,
    };
    expand_url(template, release_tag(version).unwrap_or_default(), path)
}

fn expand_url(template: &str, tag: &str, path: &str) -> String {
    template.replace("{tag}", tag).replace("{path}", path)
}

/// A file in the repository as of this build's release, or of `main` for a
/// build without a release tag
pub fn repository_file_url(path: &str) -> String {
    repository_file_url_for(warpgate_version(), path)
}

#[cfg(test)]
mod tests {
    use super::{expand_url, release_tag, repository_file_url_for};

    #[test]
    fn builds_upstream_raw_urls_by_default() {
        assert_eq!(
            repository_file_url_for("v0.30.4", "config-schema.json"),
            "https://raw.githubusercontent.com/warp-tech/warpgate/refs/tags/v0.30.4/config-schema.json"
        );
        assert_eq!(
            repository_file_url_for("v0.30.4-12-gabc1234", "gitops-schema.json"),
            "https://raw.githubusercontent.com/warp-tech/warpgate/refs/tags/v0.30.4/gitops-schema.json"
        );
        assert_eq!(
            repository_file_url_for("abc1234", "config-schema.json"),
            "https://raw.githubusercontent.com/warp-tech/warpgate/refs/heads/main/config-schema.json"
        );
    }

    #[test]
    fn the_default_image_is_upstreams() {
        assert_eq!(super::DOCKER_IMAGE, "ghcr.io/warp-tech/warpgate");
    }

    #[test]
    fn fills_a_template() {
        assert_eq!(
            expand_url(
                "https://git.example/raw/tag/{tag}/{path}",
                "v1.2.3",
                "a/b.json"
            ),
            "https://git.example/raw/tag/v1.2.3/a/b.json"
        );
        assert_eq!(
            expand_url("https://git.example/raw/branch/main/{path}", "", "a.json"),
            "https://git.example/raw/branch/main/a.json"
        );
    }

    #[test]
    fn finds_the_release_tag() {
        assert_eq!(release_tag("v0.30.4"), Some("v0.30.4"));
        assert_eq!(release_tag("v0.30.4-modified"), Some("v0.30.4"));
        assert_eq!(release_tag("v0.30.4-12-gabc1234"), Some("v0.30.4"));
        assert_eq!(
            release_tag("v0.30.0-beta.2-3-gabc1234-modified"),
            Some("v0.30.0-beta.2")
        );
        assert_eq!(release_tag("v0.30.0-beta.2"), Some("v0.30.0-beta.2"));
        assert_eq!(release_tag("abc1234-modified"), None);
        assert_eq!(release_tag("unknown"), None);
    }
}
