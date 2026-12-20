//! Where a package comes from, and whether an entry in `[sources]` allows it, as cargo-deny 0.22.2 compares them.
//!
//! cargo-deny uses the `url` crate, which would bring some 25 crates here. This reads only plain URLs, where that crate
//! changes nothing but what is written out below. Any other is [`Unread`], and what depends on it is a "can't tell".
#![deny(clippy::arithmetic_side_effects)]

/// crates.io, as a lockfile names it.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CRATES_IO_SPARSE: &str = "sparse+https://index.crates.io/";

/// Why a URL has no [`Url`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unread {
    /// No URL at all: cargo-deny refuses it too.
    Broken,
    /// It may be one, in a form that isn't compared here.
    Odd,
}

/// A plain URL, in the parts that cargo-deny compares. It ignores the port, the user and the query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Url {
    /// Without `sparse+`.
    scheme: String,
    host: String,
    path: String,
    /// All of it as the `url` crate writes it.
    whole: String,
    /// From the `?` or `#` on.
    tail: String,
}

impl Url {
    pub(super) fn parse(text: &str) -> Result<Self, Unread> {
        let Some((full_scheme, rest)) = text.split_once("://") else {
            return Err(if text.contains(':') { Unread::Odd } else { Unread::Broken });
        };
        // `url` gives these two a `/` for an empty path, and not the others.
        let special = matches!(full_scheme, "http" | "https");
        let scheme = full_scheme.strip_prefix("sparse+").unwrap_or(full_scheme);
        if !matches!(scheme, "http" | "https" | "ssh" | "git") {
            return Err(Unread::Odd);
        }
        let (rest, tail) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (user, place) = authority.rsplit_once('@').map_or((None, authority), |(user, place)| (Some(user), place));
        let (host, port) = place.split_once(':').map_or((place, None), |(host, port)| (host, Some(port)));
        let path = if path.is_empty() && special { "/" } else { path };
        let letters = |text: &str, more: &str| text.bytes().all(|b| b.is_ascii_alphanumeric() || more.as_bytes().contains(&b));
        let label = |label: &str| !label.is_empty() && !label.starts_with("xn--");
        let last = host.rsplit('.').next().unwrap_or_default();
        let plain = user.is_none_or(|user| !user.is_empty() && letters(user, "-._"))
            && host.split('.').all(label)
            && letters(host, "-._")
            && !host.contains(|c: char| c.is_ascii_uppercase())
            // Else it is an IP address, which has many spellings.
            && !last.starts_with(|c: char| c.is_ascii_digit())
            // The default ones are left out when written.
            && port.is_none_or(|port| port.parse::<u16>().is_ok_and(|n| n.to_string() == port && !matches!(n, 22 | 80 | 443 | 9418)))
            && letters(path, "-._~/+@:")
            && path.split('/').all(|segment| segment != "." && segment != "..")
            && tail.bytes().all(|b| b.is_ascii_graphic());
        if !plain {
            return Err(Unread::Odd);
        }
        Ok(Self {
            scheme: scheme.into(),
            host: host.into(),
            path: path.into(),
            whole: format!("{full_scheme}://{authority}{path}{tail}"),
            tail: tail.into(),
        })
    }

    /// An entry of `allow-registry`, `allow-git` (`git`) or `private`, which may start with `sparse+` or the like.
    pub(super) fn allowed(text: &str, git: bool) -> Result<Self, Unread> {
        let prefix = text.find("://").and_then(|end| text.get(..end)).and_then(|scheme| scheme.split_once('+'));
        let url = Self::parse(prefix.and_then(|(kind, _)| text.strip_prefix(kind)?.strip_prefix('+')).unwrap_or(text))?;
        if git { url.normalized() } else { Ok(url) }
    }

    /// Whether it is written exactly so.
    pub(super) fn is(&self, text: &str) -> bool {
        self.whole == text
    }

    /// Without `.git` and then without one `/` at the end of the path.
    fn normalized(mut self) -> Result<Self, Unread> {
        let path = self.path.strip_suffix(".git").unwrap_or(&self.path);
        if matches!(path.rsplit('/').next(), Some("." | "..")) {
            return Err(Unread::Odd);
        }
        let path = path.strip_suffix('/').unwrap_or(path).to_owned();
        // This also rewrites a query, which matters only in a comparison with crates.io's whole URL.
        let end = self.path.len().checked_add(self.tail.len()).and_then(|n| self.whole.len().checked_sub(n));
        let start = end.and_then(|end| self.whole.get(..end)).unwrap_or_default();
        self.whole = format!("{start}{path}{}", self.tail);
        self.path = path;
        if !self.tail.is_empty() && self.path.ends_with("crates.io-index") { Err(Unread::Odd) } else { Ok(self) }
    }
}

/// What a git dependency is pinned by, from the least exact to the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Spec {
    Any,
    Branch,
    Tag,
    Rev,
}

impl Spec {
    pub(super) const ALL: [(&'static str, Self); 4] =
        [("any", Self::Any), ("branch", Self::Branch), ("tag", Self::Tag), ("rev", Self::Rev)];

    pub(super) fn name(self) -> &'static str {
        Self::ALL.iter().find(|(_, spec)| *spec == self).map_or("any", |(name, _)| name)
    }

    /// From the `?branch=main#<commit>` of a git source, whatever its URL is. Cargo writes one key at most; a raw `&` in a
    /// branch can look like more.
    pub(super) fn of(source: &str) -> Result<Self, Unread> {
        let query = source.split('#').next().and_then(|start| start.split_once('?')).map_or("", |(_, query)| query);
        if query.is_empty() {
            return Ok(Self::Any);
        }
        match query.split_once('=').unwrap_or((query, "")) {
            _ if query.contains('&') => Err(Unread::Odd),
            ("branch" | "ref", _) => Ok(Self::Branch),
            ("tag", _) => Ok(Self::Tag),
            ("rev", _) => Ok(Self::Rev),
            _ => Err(Unread::Odd),
        }
    }
}

/// A package's source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Source {
    CratesIo,
    Registry(Url),
    Git(Url),
}

impl Source {
    pub(super) fn parse(text: &str) -> Result<Self, Unread> {
        if text == CRATES_IO || text == CRATES_IO_SPARSE {
            return Ok(Self::CratesIo);
        }
        match text.split_once('+') {
            Some(("registry", url)) => Url::parse(url).map(Self::Registry),
            Some(("sparse", _)) => Url::parse(text).map(Self::Registry),
            Some(("git", url)) => Url::parse(url)?.normalized().map(Self::Git),
            _ => Err(Unread::Odd),
        }
    }

    /// Whether an entry allows it. An entry isn't tied to registries or to git: cargo-deny compares with all of them.
    pub(super) fn matches(&self, entry: &Url, exact: bool) -> bool {
        let url = match self {
            // cargo-deny compares the ends of the whole URL, and in both modes.
            Self::CratesIo => {
                return ["ttps://index.crates.io/", "thub.com/rust-lang/crates.io-index"].iter().any(|end| entry.whole.ends_with(end));
            }
            Self::Registry(url) | Self::Git(url) => url,
        };
        url.scheme == entry.scheme
            && url.host == entry.host
            && if exact { url.path.trim_end_matches('/') == entry.path.trim_end_matches('/') } else { url.path.starts_with(&entry.path) }
    }

    /// The host and the organization of a git repository on one of the three hosts that `allow-org` knows.
    pub(super) fn org(&self) -> Option<(&str, &str)> {
        let Self::Git(url) = self else { return None };
        let known = matches!(url.host.as_str(), "github.com" | "gitlab.com" | "bitbucket.org");
        known.then(|| (url.host.as_str(), url.path.strip_prefix('/').unwrap_or_default().split('/').next().unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allows(entry: &str, git: bool, exact: bool, source: &str) -> bool {
        Source::parse(source).unwrap().matches(&Url::allowed(entry, git).unwrap(), exact)
    }

    #[test]
    fn a_git_url_matches_with_or_without_its_ending_and_whatever_it_is_pinned_by() {
        for entry in ["https://github.com/o/r", "https://github.com/o/r.git", "https://github.com/o/r/", "git+https://github.com/o/r"] {
            for source in
                ["git+https://github.com/o/r.git?branch=main#1", "git+https://github.com/o/r#1", "git+https://github.com/o/r/?rev=1#1"]
            {
                assert!(allows(entry, true, true, source), "{entry} {source}");
            }
        }
        assert!(!allows("https://github.com/o/r.git", false, true, "git+https://github.com/o/r.git#1"), "only allow-git drops it");
        assert!(!allows("https://github.com/o/r", true, true, "git+https://github.com/o/r2#1"));
        assert!(!allows("https://github.com/o/r", true, true, "git+ssh://git@github.com/o/r#1"), "another scheme");
        assert!(allows("ssh://github.com/o/r", true, true, "git+ssh://git@github.com:2222/o/r#1"), "not the user or the port");
    }

    #[test]
    fn a_private_entry_is_a_start_of_the_path() {
        assert!(allows("https://git.corp.example/team", false, false, "git+https://git.corp.example/team-b/r#1"));
        assert!(allows("https://git.corp.example", false, false, "registry+https://git.corp.example/index"));
        assert!(!allows("https://git.corp.example/team/", false, false, "git+https://git.corp.example/other#1"));
    }

    #[test]
    fn crates_io_has_two_urls_and_a_sparse_registry_matches_without_its_prefix() {
        for source in [CRATES_IO, CRATES_IO_SPARSE] {
            for entry in ["https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/", "https://index.crates.io"] {
                assert!(allows(entry, false, true, source), "{entry} {source}");
            }
            assert!(!allows("https://github.com/rust-lang/crates.io-index/", false, true, source), "cargo-deny compares the end");
        }
        assert!(allows("sparse+https://r.example/index", false, true, "sparse+https://r.example/index/"));
    }

    #[test]
    fn a_url_it_could_misread_is_odd_and_one_without_a_scheme_is_broken() {
        assert_eq!(Url::parse("github.com/o/r"), Err(Unread::Broken));
        for text in [
            "file:///r",
            "https://",
            "https:///r",
            "https://GitHub.com/o",
            "https://127.0.0.1/r",
            "https://1.0x7f/r",
            "https://[::1]/r",
            "https://a..b/r",
            "https://xn--a/r",
            "https://a.b:443/r",
            "https://a.b:x/r",
            "https://a.b/%41",
            "https://a.b/x/../y",
            "https://a.b/é",
            "https://a.b\\r",
            "https://a b/r",
            "git@github.com:o/r",
            "HTTPS://a.b/r",
            "https://@a.b/r",
            "https://a.b/r? ",
        ] {
            assert_eq!(Url::parse(text), Err(Unread::Odd), "{text}");
        }
        assert_eq!(Source::parse("path+file:///r"), Err(Unread::Odd));
        assert_eq!(Source::parse("nonsense"), Err(Unread::Odd));
    }

    #[test]
    fn reads_what_a_git_source_is_pinned_by() {
        let spec = |tail: &str| Spec::of(&format!("git+file:///r{tail}"));
        assert_eq!(spec("#1"), Ok(Spec::Any));
        assert_eq!(spec("?branch=a#b#1"), Ok(Spec::Branch));
        assert_eq!(spec("?tag=v1#1"), Ok(Spec::Tag));
        assert_eq!(spec("?rev=1#1"), Ok(Spec::Rev));
        assert_eq!(spec("?branch=a&rev=1#1"), Err(Unread::Odd));
        assert!(Spec::Any < Spec::Branch && Spec::Branch < Spec::Tag && Spec::Tag < Spec::Rev);
    }
}
