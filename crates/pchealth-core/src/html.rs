//! Standalone HTML report: no scripts, no remote assets, all text escaped.

use std::fmt::Write;

use crate::model::*;

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// One-line, human summary of a check's data.
pub fn check_summary(id: &str, s: &Snapshot) -> String {
    fn probe_text<T>(p: &Probe<T>, f: impl FnOnce(&T) -> String) -> String {
        match p {
            Probe::Ok { data } => f(data),
            Probe::Failed { error_code } => format!("Could not check: {}", error_code.describe()),
            Probe::Skipped { reason } => format!("Skipped: {reason}"),
            Probe::Unsupported => "Not available on this system".into(),
        }
    }
    fn opt(b: Option<bool>, on: &str, off: &str) -> String {
        match b {
            Some(true) => on.into(),
            Some(false) => off.into(),
            None => "unknown".into(),
        }
    }
    match id {
        "system" => probe_text(&s.system, |d| {
            let os = if d.os_version.is_empty() {
                &d.os_name
            } else {
                &d.os_version
            };
            format!("{}, up {} days", os, d.uptime_secs / 86_400)
        }),
        "cpu" => probe_text(&s.cpu, |d| {
            format!(
                "{:.0}% busy, {} threads, {}",
                d.usage_percent, d.logical_cores, d.brand
            )
        }),
        "memory" => probe_text(&s.memory, |d| {
            format!(
                "{:.0}% used of {:.1} GB",
                d.used_percent,
                d.total_mb as f64 / 1024.0
            )
        }),
        "disks" => probe_text(&s.disks, |ds| {
            ds.iter()
                .map(|d| {
                    format!(
                        "{} {:.0} GB free ({:.0}%)",
                        d.mount_point, d.free_gb, d.free_percent
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        }),
        "updates" => probe_text(&s.updates, |d| {
            let pending = d
                .pending
                .map(|n| format!("{n} pending"))
                .unwrap_or_else(|| "pending count unknown".into());
            match d.security_pending {
                Some(sec) => format!("{pending} ({sec} security) via {}", d.source),
                None => format!("{pending} via {}", d.source),
            }
        }),
        "drivers" => probe_text(&s.drivers, |d| {
            let updates = match &d.updates_available {
                Some(u) => format!("{} updates", u.len()),
                None => "update lookup unavailable".into(),
            };
            format!(
                "{} problem devices, {updates} via {}",
                d.problem_devices.len(),
                d.source
            )
        }),
        "security" => probe_text(&s.security, |d| {
            let mut parts = vec![
                format!("firewall {}", opt(d.firewall_enabled, "on", "off")),
                format!("encryption {}", opt(d.disk_encrypted, "on", "off")),
            ];
            if let Some(av) = &d.antivirus {
                parts.push(format!("{} {}", av.name, opt(av.enabled, "on", "off")));
            }
            parts.join(", ")
        }),
        "services" => probe_text(&s.services, |d| {
            format!("{} failed ({})", d.failed.len(), d.manager)
        }),
        "events" => probe_text(&s.events, |d| {
            let mut t = format!(
                "{} errors, {} crashes in {}h",
                d.error_count, d.crash_count, d.window_hours
            );
            if d.partial {
                t.push_str(" (some logs unreadable)");
            }
            t
        }),
        "battery" => probe_text(&s.battery, |d| match d.health_percent {
            Some(h) => format!("{h:.0}% of original capacity"),
            None => "health unknown".into(),
        }),
        "startup" => probe_text(&s.startup, |d| format!("{} startup items", d.item_count)),
        "network" => probe_text(&s.network, |d| {
            format!("{} connected adapters", d.connected_interfaces)
        }),
        _ => String::new(),
    }
}

const CSS: &str = r#"
:root{--bg:#f6f7f9;--card:#fff;--ink:#18202a;--muted:#5b6675;--line:#e3e7ec;--ok:#1f8a4c;--info:#2f6fde;--warn:#b7791f;--crit:#c53030}
@media (prefers-color-scheme:dark){:root{--bg:#0f1318;--card:#171c23;--ink:#e8edf3;--muted:#9aa6b4;--line:#2a313b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:920px;margin:0 auto;padding:32px 20px 48px}
header{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap;margin-bottom:20px}
h1{font-size:24px;margin:0}h2{font-size:17px;margin:28px 0 12px}.muted{color:var(--muted)}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--line)}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px}
.summary{display:flex;gap:24px;align-items:center;flex-wrap:wrap}
.score{position:relative;width:112px;height:112px}.score span{position:absolute;inset:0;display:grid;place-items:center;font-size:30px;font-weight:700}
.counts{display:flex;gap:18px;flex-wrap:wrap}.counts b{font-size:20px;display:block}
.banner{margin-top:14px;padding:10px 14px;border-radius:10px;background:color-mix(in srgb,var(--warn) 14%,transparent);border:1px solid color-mix(in srgb,var(--warn) 40%,transparent)}
.finding{border-left:5px solid var(--info);margin-bottom:12px}.finding.warning{border-left-color:var(--warn)}.finding.critical{border-left-color:var(--crit)}
.finding h3{margin:0 0 4px;font-size:16px}.finding p{margin:4px 0}.fix{font-weight:500}
.sev{font-size:11px;text-transform:uppercase;letter-spacing:.06em;font-weight:700;color:var(--info)}.warning .sev{color:var(--warn)}.critical .sev{color:var(--crit)}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:var(--muted);font-weight:600}
.st{font-weight:600}.st.ok{color:var(--ok)}.st.failed{color:var(--crit)}.st.skipped,.st.unsupported{color:var(--muted)}
footer{margin-top:28px;font-size:13px}
"#;

fn ring(score: u8, overall: Overall) -> String {
    let color = match overall {
        Overall::Healthy => "var(--ok)",
        Overall::NeedsAttention => "var(--warn)",
        Overall::Critical => "var(--crit)",
    };
    let c = 2.0 * std::f64::consts::PI * 48.0;
    let filled = c * score as f64 / 100.0;
    format!(
        r#"<div class="score"><svg width="112" height="112" viewBox="0 0 112 112" aria-hidden="true"><circle cx="56" cy="56" r="48" fill="none" stroke="var(--line)" stroke-width="10"/><circle cx="56" cy="56" r="48" fill="none" stroke="{color}" stroke-width="10" stroke-linecap="round" stroke-dasharray="{filled:.1} {c:.1}" transform="rotate(-90 56 56)"/></svg><span>{score}</span></div>"#
    )
}

pub fn render(r: &Report) -> String {
    let a = &r.assessment;
    let mut h = String::new();
    let _ = write!(
        h,
        r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>PC Health report</title><style>{CSS}</style></head><body><main>"#
    );
    let mode = if r.mode == Mode::Demo {
        r#" <span class="badge">Demo data</span>"#
    } else {
        ""
    };
    let _ = write!(
        h,
        r#"<header><div><h1>PC Health report{mode}</h1><div class="muted">{} · generated {} UTC · v{}</div></div></header>"#,
        escape(r.platform.label()),
        escape(&r.generated_utc.replace('T', " ").replace('Z', "")),
        escape(&r.tool_version)
    );

    let _ = write!(
        h,
        r#"<section class="card"><div class="summary">{}<div><div style="font-size:22px;font-weight:700">{}</div><div class="counts muted"><div><b>{}</b>critical</div><div><b>{}</b>warnings</div><div><b>{}</b>tips</div></div></div></div>"#,
        ring(a.score, a.overall),
        escape(a.overall.label()),
        a.counts.critical,
        a.counts.warning,
        a.counts.info
    );
    if !a.complete {
        let names: Vec<&str> = a.incomplete_checks.iter().map(|c| check_title(c)).collect();
        let _ = write!(
            h,
            r#"<div class="banner"><b>Some checks could not run:</b> {}. Their results are unknown, not healthy.</div>"#,
            escape(&names.join(", "))
        );
    }
    h.push_str("</section>");

    h.push_str("<h2>What needs attention</h2>");
    if a.findings.is_empty() {
        h.push_str(r#"<div class="card">No problems found.</div>"#);
    }
    for f in &a.findings {
        let _ = write!(
            h,
            r#"<article class="card finding {sev}"><div class="sev">{sev_label} · {check}</div><h3>{title}</h3><p class="muted">{detail}</p><p class="fix">What to do: {fix}</p></article>"#,
            sev = f.severity.label(),
            sev_label = if f.severity == Severity::Info {
                "tip"
            } else {
                f.severity.label()
            },
            check = escape(check_title(&f.check)),
            title = escape(&f.title),
            detail = escape(&f.detail),
            fix = escape(&f.fix)
        );
    }

    h.push_str(r#"<h2>All checks</h2><div class="card"><table><thead><tr><th>Check</th><th>Status</th><th>Result</th></tr></thead><tbody>"#);
    for (id, status, _) in r.checks.statuses() {
        let _ = write!(
            h,
            r#"<tr><td>{}</td><td class="st {status}">{status}</td><td>{}</td></tr>"#,
            escape(check_title(id)),
            escape(&check_summary(id, &r.checks))
        );
    }
    h.push_str("</tbody></table></div>");

    let privacy = match r.privacy {
        Privacy::Minimal => "Minimal privacy mode: computer name, network addresses and event messages are left out. Hardware details, app names and timestamps remain, so review before sharing.",
        Privacy::Details => "Details mode: this report includes the computer name, network addresses and event messages. Review before sharing.",
    };
    let _ = write!(
        h,
        r#"<footer class="muted"><p>{}</p><p>Read-only checks. Nothing on this computer was changed. Findings are prompts to look closer, not a certification.</p></footer></main></body></html>"#,
        escape(privacy)
    );
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_collected_text() {
        let mut r = crate::demo::report();
        r.assessment.findings[0].title = "<script>alert(1)</script>".into();
        let html = render(&r);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn report_is_self_contained() {
        let html = render(&crate::demo::report());
        assert!(
            !html.contains("http://") && !html.contains("https://"),
            "no remote assets"
        );
        assert!(html.contains("Demo data"));
        assert!(html.contains("unknown, not healthy"));
        assert!(html.contains("Errors and crashes"));
    }
}
