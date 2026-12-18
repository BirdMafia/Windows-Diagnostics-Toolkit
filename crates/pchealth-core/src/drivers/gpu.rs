//! The newest graphics drivers straight from the graphics card maker.
//!
//! NVIDIA publishes a driver lookup service (the one its own download page
//! uses): find the card in NVIDIA's product list, ask for the newest WHQL
//! Game Ready DCH driver for Windows 10/11 64-bit, download it from NVIDIA's
//! download servers, check that NVIDIA signed it, and run its silent install.
//!
//! AMD and Intel publish no lookup service, so PC Health reads the newest
//! driver link from their official download pages. If a page changes and the
//! link can't be found, nothing is installed and Windows Update's drivers stay.
//!
//! The pure parts live here so they can be tested on any platform; the
//! Windows module does the downloading and installing.

use std::cmp::Ordering;

use serde_json::Value;

use super::Device;

/// NVIDIA's list of products, with the IDs the lookup service needs.
pub const NVIDIA_PRODUCTS_URL: &str =
    "https://www.nvidia.com/Download/API/lookupValueSearch.aspx?TypeID=3";

/// Newest WHQL Game Ready (upCRD=0) DCH driver for Windows 10/11 64-bit (osID=57), English.
pub fn nvidia_lookup_url(series_id: &str, product_id: &str) -> String {
    format!(
        "https://gfwsl.geforce.com/services_toolkit/services/com/nvidia/services/AjaxDriverService.php?func=DriverManualLookup&psid={series_id}&pfid={product_id}&osID=57&languageCode=1033&beta=0&isWHQL=1&dltype=-1&dch=1&upCRD=0&sort1=0&numberOfResults=1"
    )
}

/// Silent install that never restarts the PC and keeps the user's settings.
pub const NVIDIA_INSTALL_ARGS: &str = "-s -noreboot -noeula";

/// NVIDIA's own version ("566.36") from the Windows driver version
/// ("32.0.15.6636"): the last five digits of the last two parts.
pub fn nvidia_version_from_windows(windows_version: &str) -> Option<String> {
    let parts: Vec<&str> = windows_version.trim().split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    let digits = format!("{}{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    if digits.len() < 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let last5 = &digits[digits.len() - 5..];
    Some(format!(
        "{}.{}",
        last5[..3].trim_start_matches('0'),
        &last5[3..]
    ))
}

/// Compares versions like "566.36" numerically, part by part.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let parse = |s: &str| -> Vec<u64> {
        s.trim()
            .split('.')
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    let (a, b) = (parse(a), parse(b));
    for i in 0..a.len().max(b.len()) {
        let o = a.get(i).unwrap_or(&0).cmp(b.get(i).unwrap_or(&0));
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// A product in NVIDIA's list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaProduct {
    pub name: String,
    pub series_id: String,
    pub product_id: String,
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let key = format!("{}=\"", name.to_ascii_lowercase());
    let start = lower.find(&key)? + key.len();
    let end = start + tag[start..].find('"')?;
    Some(tag[start..end].to_string())
}

fn child(block: &str, tag: &str) -> Option<String> {
    let lower = block.to_ascii_lowercase();
    let open = format!("<{}>", tag.to_ascii_lowercase());
    let close = format!("</{}>", tag.to_ascii_lowercase());
    let start = lower.find(&open)? + open.len();
    let end = start + lower[start..].find(&close)?;
    Some(
        block[start..end]
            .trim()
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">"),
    )
}

/// NVIDIA's product list (lookupValueSearch.aspx?TypeID=3).
pub fn parse_nvidia_products(xml: &str) -> Vec<NvidiaProduct> {
    let lower = xml.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(i) = lower[pos..].find("<lookupvalue ") {
        let start = pos + i;
        let Some(len) = lower[start..].find("</lookupvalue>") else {
            break;
        };
        let block = &xml[start..start + len];
        pos = start + len + "</lookupvalue>".len();
        let tag_end = block.find('>').unwrap_or(block.len());
        let (Some(series_id), Some(name), Some(product_id)) = (
            attr(&block[..tag_end], "ParentID"),
            child(block, "Name"),
            child(block, "Value"),
        ) else {
            continue;
        };
        let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if numeric(&series_id) && numeric(&product_id) {
            out.push(NvidiaProduct {
                name,
                series_id,
                product_id,
            });
        }
    }
    out
}

/// Finds the card in NVIDIA's list by its exact name, with or without "NVIDIA ".
pub fn match_product<'a>(
    products: &'a [NvidiaProduct],
    card_name: &str,
) -> Option<&'a NvidiaProduct> {
    let full = card_name.trim();
    let short = full
        .strip_prefix("NVIDIA ")
        .or_else(|| full.strip_prefix("Nvidia "))
        .unwrap_or(full);
    products
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(full) || p.name.eq_ignore_ascii_case(short))
}

/// The newest driver the lookup service offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaDriver {
    pub version: String,
    pub url: String,
    pub name: Option<String>,
}

/// Only HTTPS downloads from NVIDIA's own download servers are accepted.
pub fn is_nvidia_download_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("").to_ascii_lowercase();
    let file = rest.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    (host == "download.nvidia.com" || host.ends_with(".download.nvidia.com"))
        && file.ends_with(".exe")
        && !rest.contains("..")
        && !rest.contains('?')
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The lookup service's answer: `IDS[0].downloadInfo`.
pub fn parse_nvidia_lookup(json: &str) -> Option<NvidiaDriver> {
    let v: Value = serde_json::from_str(json.trim_start_matches('\u{feff}')).ok()?;
    let info = v.get("IDS")?.as_array()?.first()?.get("downloadInfo")?;
    let version = text(info.get("Version")?)?;
    let url = text(info.get("DownloadURL")?)?;
    if !is_nvidia_download_url(&url) || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let name = info.get("Name").and_then(text).map(|n| percent_decode(&n));
    Some(NvidiaDriver { version, url, name })
}

/// The service returns names URL-encoded ("GeForce%20Game%20Ready%20Driver").
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// NVIDIA's installer: 0 = done, 1 = done but needs a restart.
pub fn nvidia_exit(code: i32) -> Result<bool, String> {
    match code {
        0 => Ok(false),
        1 | 3010 => Ok(true),
        other => Err(format!("NVIDIA's installer stopped with code {other}")),
    }
}

/// Which company makes a graphics card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuMaker {
    Nvidia,
    Amd,
    Intel,
}

impl GpuMaker {
    pub fn name(self) -> &'static str {
        match self {
            GpuMaker::Nvidia => "NVIDIA",
            GpuMaker::Amd => "AMD",
            GpuMaker::Intel => "Intel",
        }
    }

    /// Text that must appear in the installer's code-signing certificate subject.
    pub fn signer(self) -> &'static str {
        match self {
            GpuMaker::Nvidia => "nvidia corporation",
            GpuMaker::Amd => "advanced micro devices",
            GpuMaker::Intel => "intel corporation",
        }
    }
}

pub fn gpu_maker(d: &Device) -> Option<GpuMaker> {
    if !d
        .class
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("display"))
    {
        return None;
    }
    let text =
        format!("{} {}", d.name, d.manufacturer.as_deref().unwrap_or("")).to_ascii_lowercase();
    if text.contains("nvidia") {
        Some(GpuMaker::Nvidia)
    } else if text.contains("radeon")
        || text.contains("advanced micro devices")
        || text.starts_with("amd ")
    {
        Some(GpuMaker::Amd)
    } else if text.contains("intel") {
        Some(GpuMaker::Intel)
    } else {
        None
    }
}

/// AMD's driver page, which links the newest Adrenalin installer.
pub const AMD_PAGE_URL: &str = "https://www.amd.com/en/support/download/drivers.html";
/// AMD's download server refuses requests that don't come from its site.
pub const AMD_REFERER: &str = "https://www.amd.com/";
/// AMD's installer detects the card and installs the matching driver.
pub const AMD_INSTALL_ARGS: &str = "-INSTALL";

/// The newest AMD Adrenalin "minimal setup" installer linked on AMD's page,
/// as (version, url).
pub fn parse_amd_page(html: &str) -> Option<(String, String)> {
    const PREFIX: &str = "https://drivers.amd.com/drivers/installer/";
    let mut best: Option<(String, String)> = None;
    let mut pos = 0;
    while let Some(i) = html[pos..].find(PREFIX) {
        let start = pos + i;
        let end = start
            + html[start..]
                .find(|c: char| c == '"' || c == '\'' || c.is_whitespace() || c == '<' || c == ')')
                .unwrap_or(html.len() - start);
        pos = end;
        let url = &html[start..end];
        let file = url.rsplit('/').next().unwrap_or("");
        let Some(rest) = file.strip_prefix("amd-software-adrenalin-edition-") else {
            continue;
        };
        let Some((version, tail)) = rest.split_once("-minimalsetup-") else {
            continue;
        };
        if !tail.ends_with(".exe")
            || version.is_empty()
            || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || url.contains("..")
        {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(v, _)| compare_versions(version, v) == Ordering::Greater)
        {
            best = Some((version.to_string(), url.to_string()));
        }
    }
    best
}

/// Intel's Arc and Iris Xe graphics driver page.
pub const INTEL_PAGE_URL: &str =
    "https://www.intel.com/content/www/us/en/download/785597/intel-arc-iris-xe-graphics-windows.html";
/// Silent install, driver only (no extra Intel apps).
pub const INTEL_INSTALL_ARGS: &str = "-s --noExtras";

/// The newest `gfx_win_101.NNNN.exe` link on Intel's page, as (build, url),
/// where build is "101.6647".
pub fn parse_intel_page(html: &str) -> Option<(String, String)> {
    const PREFIX: &str = "https://downloadmirror.intel.com/";
    let mut best: Option<(String, String)> = None;
    let mut pos = 0;
    while let Some(i) = html[pos..].find(PREFIX) {
        let start = pos + i;
        let end = start
            + html[start..]
                .find(|c: char| c == '"' || c == '\'' || c.is_whitespace() || c == '<' || c == ')')
                .unwrap_or(html.len() - start);
        pos = end;
        let url = &html[start..end];
        let file = url.rsplit('/').next().unwrap_or("");
        let Some(build) = file
            .strip_prefix("gfx_win_")
            .and_then(|f| f.strip_suffix(".exe"))
        else {
            continue;
        };
        if build.is_empty()
            || !build.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || url.contains("..")
        {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(v, _)| compare_versions(build, v) == Ordering::Greater)
        {
            best = Some((build.to_string(), url.to_string()));
        }
    }
    best
}

/// Intel's build ("101.6647") from the Windows driver version ("32.0.101.6647").
/// Only Arc and Iris Xe drivers (build 101.4000 and later) qualify: older
/// Intel graphics use a different, legacy driver that this page doesn't cover.
pub fn intel_build_from_windows(windows_version: &str) -> Option<String> {
    let parts: Vec<&str> = windows_version.trim().split('.').collect();
    if parts.len() != 4 || parts[2] != "101" {
        return None;
    }
    let build: u32 = parts[3].parse().ok()?;
    (build >= 4000).then(|| format!("101.{build}"))
}

/// AMD's and Intel's installers: 0 = done, 3010 or 1 = done but needs a restart.
pub fn installer_exit(maker: GpuMaker, code: i32) -> Result<bool, String> {
    match code {
        0 => Ok(false),
        1 | 3010 => Ok(true),
        other => Err(format!(
            "{}'s installer stopped with code {other}",
            maker.name()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_conversion() {
        assert_eq!(
            nvidia_version_from_windows("32.0.15.6636").as_deref(),
            Some("566.36")
        );
        assert_eq!(
            nvidia_version_from_windows("31.0.15.3623").as_deref(),
            Some("536.23")
        );
        assert_eq!(
            nvidia_version_from_windows("27.21.14.5671").as_deref(),
            Some("456.71")
        );
        assert_eq!(nvidia_version_from_windows("garbage"), None);
        assert_eq!(compare_versions("566.36", "560.94"), Ordering::Greater);
        assert_eq!(compare_versions("566.36", "566.36"), Ordering::Equal);
        assert_eq!(compare_versions("99.1", "100.0"), Ordering::Less);
    }

    #[test]
    fn product_list() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<LookupValueSearch><LookupValues>
<LookupValue ParentID="120" RequiresProduct="True"><Name>GeForce RTX 3080</Name><Value>929</Value></LookupValue>
<LookupValue ParentID="129" RequiresProduct="True"><Name>GeForce RTX 4060 Laptop GPU</Name><Value>1007</Value></LookupValue>
<LookupValue ParentID="x"><Name>Bad</Name><Value>1</Value></LookupValue>
</LookupValues></LookupValueSearch>"#;
        let p = parse_nvidia_products(xml);
        assert_eq!(p.len(), 2);
        assert_eq!(
            match_product(&p, "NVIDIA GeForce RTX 3080")
                .unwrap()
                .product_id,
            "929"
        );
        assert_eq!(
            match_product(&p, "NVIDIA GeForce RTX 4060 Laptop GPU")
                .unwrap()
                .series_id,
            "129"
        );
        assert!(match_product(&p, "NVIDIA GeForce RTX 3080 Ti").is_none());
    }

    #[test]
    fn lookup_answer() {
        let json = r#"{"Success":"1","IDS":[{"downloadInfo":{"Success":"1","ID":"237719","Name":"GeForce%20Game%20Ready%20Driver","Version":"566.36","DownloadURL":"https://us.download.nvidia.com/Windows/566.36/566.36-desktop-win10-win11-64bit-international-dch-whql.exe"}}]}"#;
        let d = parse_nvidia_lookup(json).unwrap();
        assert_eq!(d.version, "566.36");
        assert_eq!(d.name.as_deref(), Some("GeForce Game Ready Driver"));
        let evil = json.replace("us.download.nvidia.com", "download.nvidia.com.evil.example");
        assert!(parse_nvidia_lookup(&evil).is_none());
        assert!(parse_nvidia_lookup(r#"{"Success":"0","IDS":[]}"#).is_none());
    }

    #[test]
    fn download_urls() {
        assert!(is_nvidia_download_url(
            "https://international.download.nvidia.com/Windows/566.36/x.exe"
        ));
        assert!(!is_nvidia_download_url(
            "http://us.download.nvidia.com/Windows/x.exe"
        ));
        assert!(!is_nvidia_download_url(
            "https://us.download.nvidia.com/Windows/x.zip"
        ));
        assert!(!is_nvidia_download_url(
            "https://evil.example/download.nvidia.com/x.exe"
        ));
    }

    #[test]
    fn installer_exits() {
        assert_eq!(nvidia_exit(1), Ok(true));
        assert!(nvidia_exit(-522190823).is_err());
        assert_eq!(installer_exit(GpuMaker::Amd, 0), Ok(false));
        assert!(installer_exit(GpuMaker::Intel, 5).is_err());
    }

    #[test]
    fn amd_page() {
        let html = r#"<a href="https://drivers.amd.com/drivers/installer/26.10/whql/amd-software-adrenalin-edition-26.10.2-minimalsetup-261021_web.exe">Download</a>
<a href='https://drivers.amd.com/drivers/installer/26.8/whql/amd-software-adrenalin-edition-26.8.1-minimalsetup-260818_web.exe'>old</a>
<a href="https://drivers.amd.com/drivers/amd-software-pro-edition-26.Q3-win10-win11.exe">pro</a>"#;
        let (v, url) = parse_amd_page(html).unwrap();
        assert_eq!(v, "26.10.2");
        assert!(url.ends_with("261021_web.exe"));
        assert!(parse_amd_page("<html>redesigned</html>").is_none());
    }

    #[test]
    fn intel_page() {
        let html = r#"<a href="https://downloadmirror.intel.com/851234/gfx_win_101.6647.exe">exe</a>
<a href="https://downloadmirror.intel.com/851234/gfx_win_101.6647.zip">zip</a>
<a href="https://downloadmirror.intel.com/840000/gfx_win_101.6557.exe">old</a>"#;
        let (b, url) = parse_intel_page(html).unwrap();
        assert_eq!(b, "101.6647");
        assert!(url.contains("851234"));
        assert_eq!(
            intel_build_from_windows("32.0.101.6557").as_deref(),
            Some("101.6557")
        );
        assert_eq!(
            intel_build_from_windows("31.0.101.2130"),
            None,
            "legacy driver"
        );
        assert_eq!(intel_build_from_windows("27.20.100.9466"), None);
    }

    #[test]
    fn gpu_makers() {
        let d = |name: &str| Device {
            name: name.into(),
            class: Some("Display".into()),
            ..Default::default()
        };
        assert_eq!(gpu_maker(&d("AMD Radeon RX 7800 XT")), Some(GpuMaker::Amd));
        assert_eq!(
            gpu_maker(&d("Intel(R) Iris(R) Xe Graphics")),
            Some(GpuMaker::Intel)
        );
        assert_eq!(
            gpu_maker(&d("NVIDIA GeForce RTX 4070")),
            Some(GpuMaker::Nvidia)
        );
        assert_eq!(gpu_maker(&d("Microsoft Basic Display Adapter")), None);
    }
}
