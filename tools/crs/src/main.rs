//! Offline rule-ID audit. No listener, live HTTP traffic or payload logging.
use base64::Engine;
use serde::Deserialize;
use serde_yaml::Value;
use std::collections::BTreeMap;
use std::path::Path;
use walkdir::WalkDir;
use zentinel_modsec::ModSecurity;

// Test-only profile from the CRS regression guide. Never load this as a site policy.
const PROFILE: &str = r#"SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecAction "id:900005,phase:1,nolog,pass,ctl:ruleEngine=DetectionOnly,ctl:ruleRemoveById=910000,setvar:tx.blocking_paranoia_level=4,setvar:tx.crs_validate_utf8_encoding=1,setvar:tx.arg_name_length=100,setvar:tx.arg_length=400,setvar:tx.total_arg_length=64000,setvar:tx.max_num_args=255,setvar:tx.max_file_size=64100,setvar:tx.combined_file_sizes=65535"
"#;

#[derive(Deserialize)]
struct Fixture {
    tests: Vec<Case>,
}
#[derive(Deserialize)]
struct Case {
    stages: Vec<Stage>,
}
#[derive(Deserialize)]
struct Stage {
    input: Request,
    #[serde(default)]
    output: Value,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Request {
    method: Option<String>,
    version: Option<String>,
    uri: Option<String>,
    headers: BTreeMap<String, Value>,
    data: Value,
    dest_addr: Option<String>,
    encoded_request: Option<String>,
    autocomplete_headers: Option<bool>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Response {
    body: String,
    status: u16,
    headers: BTreeMap<String, String>,
    #[serde(rename = "encodedBody")]
    encoded_body: String,
}

fn string(v: &Value) -> Result<String, &'static str> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Sequence(items) => items.iter().map(string).collect(),
        Value::Null => Ok(String::new()),
        _ => Err("unsupported_scalar"),
    }
}

// Model Albedo's static reflection endpoint locally. No execution of
// fixture directives and no connections to any address named in a test.
fn reflect(body: &[u8]) -> Result<(u16, BTreeMap<String, String>, Vec<u8>), &'static str> {
    let r: Response = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => {
            return Ok((
                400,
                BTreeMap::new(),
                b"Invalid JSON in request body".to_vec(),
            ));
        }
    };
    let status = if r.status == 0 { 200 } else { r.status };
    if !(100..600).contains(&status) {
        return Err("unsupported_response_status");
    }
    let bytes = if r.body.is_empty() && !r.encoded_body.is_empty() {
        base64::engine::general_purpose::STANDARD
            .decode(r.encoded_body)
            .map_err(|_| "invalid_response_encoding")?
    } else {
        r.body.into_bytes()
    };
    Ok((status, r.headers, bytes))
}

fn evaluate(
    engine: &ModSecurity,
    input: &Request,
    response: bool,
) -> Result<Vec<String>, &'static str> {
    let method = input.method.as_deref().unwrap_or("GET");
    let uri = input.uri.as_deref().unwrap_or("/");
    let version = match input.version.as_deref() {
        Some("") => "HTTP/0.9",
        Some(v) => v,
        None => "HTTP/1.1",
    };
    let mut t = engine.new_transaction();
    t.process_uri(uri, method, version)
        .map_err(|_| "uri_error")?;
    let body = string(&input.data)?;
    for (k, v) in &input.headers {
        t.add_request_header(k, &string(v)?)
            .map_err(|_| "header_error")?;
    }
    if input.autocomplete_headers.unwrap_or(true) {
        let length = body.len().to_string();
        for (name, value) in [
            ("Host", input.dest_addr.as_deref().unwrap_or("localhost")),
            ("Accept", "*/*"),
            ("User-Agent", "go-ftw"),
            ("Content-Length", length.as_str()),
        ] {
            if (name != "Content-Length" || !body.is_empty())
                && !input.headers.keys().any(|s| s.eq_ignore_ascii_case(name))
            {
                t.add_request_header(name, value)
                    .map_err(|_| "header_error")?;
            }
        }
    }
    t.process_request_headers().map_err(|_| "phase_1_error")?;
    if !body.is_empty() {
        t.append_request_body(body.as_bytes())
            .map_err(|_| "body_error")?;
    }
    t.process_request_body().map_err(|_| "phase_2_error")?;
    if response {
        let (status, headers, content) = match (method, uri.split('?').next().unwrap_or_default()) {
            ("POST", "/reflect" | "/reflect/") => reflect(body.as_bytes())?,
            ("GET", "/get") | ("POST", "/post") => (200, BTreeMap::new(), Vec::new()),
            _ => return Err("unsupported_backend"),
        };
        t.set_response_status(status, "HTTP/1.1");
        for (k, v) in headers {
            t.add_response_header(&k, &v)
                .map_err(|_| "response_header_error")?;
        }
        t.process_response_headers().map_err(|_| "phase_3_error")?;
        if !content.is_empty() {
            t.append_response_body(&content)
                .map_err(|_| "response_error")?;
        }
        t.process_response_body().map_err(|_| "phase_4_error")?;
    }
    t.process_logging().map_err(|_| "phase_5_error")?;
    Ok(t.matched_rules().to_vec())
}

// Keep the same denominator for comparison. Independent non-ID assertions
// are counted too and prevent a clean compatibility verdict.
#[derive(Default, serde::Serialize)]
struct Audit {
    compiled_rules: usize,
    files: usize,
    yml_stages: usize,
    yml_passed: usize,
    yml_failed: usize,
    yml_skipped: usize,
    response_passed: usize,
    response_failed: usize,
    empty_files: usize,
    tests: usize,
    stages: usize,
    passed: usize,
    failed: usize,
    skipped: usize,
    errors: usize,
    other_assertions: usize,
    response_stages: usize,
    reasons: BTreeMap<&'static str, usize>,
}
impl Audit {
    fn stage(&mut self, s: Stage, e: &ModSecurity, response: bool) {
        self.stages += 1;
        self.response_stages += usize::from(response);
        let log = &s.output["log"];
        let positive = log["expect_ids"]
            .as_sequence()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let negative = log["no_expect_ids"]
            .as_sequence()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let unsupported = |reason: &'static str, result: &mut Audit| {
            result.skipped += 1;
            *result.reasons.entry(reason).or_default() += 1;
        };
        if s.input.encoded_request.is_some() {
            return unsupported("encoded_request", self);
        }
        if positive.is_empty() && negative.is_empty() {
            return unsupported("no_id_assertion", self);
        }
        if s.output
            .as_mapping()
            .is_some_and(|v| v.keys().any(|k| k != "log"))
            || log
                .as_mapping()
                .is_some_and(|v| v.keys().any(|k| k != "expect_ids" && k != "no_expect_ids"))
        {
            self.other_assertions += 1;
        }
        let result = evaluate(e, &s.input, response).and_then(|ids| {
            for (wanted, list) in [(true, positive), (false, negative)] {
                for id in list {
                    let id = string(id)?;
                    if id.is_empty() {
                        return Err("invalid_id");
                    }
                    if ids.contains(&id) != wanted {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        });
        match result {
            Ok(true) => self.passed += 1,
            Ok(false) => self.failed += 1,
            Err(reason) => {
                self.errors += 1;
                *self.reasons.entry(reason).or_default() += 1;
            }
        }
    }
    fn complete(&self) -> bool {
        self.files > 0
            && self.stages > 0
            && self.response_stages > 0
            && self.passed == self.stages
            && self.errors + self.skipped + self.failed + self.other_assertions == 0
    }
}
fn audit(root: &Path, unicode: &Path) -> Audit {
    let root = root.canonicalize().expect("CRS tree");
    let unicode = unicode.canonicalize().expect("unicode mapping");
    let dir = root.display();
    for path in [&root, &unicode] {
        assert!(
            !path
                .to_str()
                .expect("UTF-8 path")
                .contains(['"', '\n', '\r', '\\'])
        );
    }
    assert!(!unicode.to_string_lossy().contains(char::is_whitespace));
    let cfg = format!(
        "{PROFILE}\nSecUnicodeMapFile {} 20127\nInclude \"{dir}/crs-setup.conf.example\"\nInclude \"{dir}/rules/*.conf\"\n",
        unicode.display()
    );
    let engine = ModSecurity::from_string(&cfg).expect("compile CRS");
    let mut audit = Audit {
        compiled_rules: engine.rule_count(),
        ..Audit::default()
    };
    assert!(audit.compiled_rules > 1, "empty ruleset");
    for entry in WalkDir::new(root.join("tests/regression/tests")).sort_by_file_name() {
        let entry = entry.expect("read regression directory");
        let p = entry.path();
        if !matches!(p.extension().and_then(|x| x.to_str()), Some("yaml" | "yml")) {
            continue;
        }
        assert!(entry.file_type().is_file(), "unexpected fixture");
        audit.files += 1;
        let text = std::fs::read(p).expect("read fixture");
        let fixture: Option<Fixture> = serde_yaml::from_slice(&text)
            .unwrap_or_else(|_| panic!("invalid fixture {}", p.display()));
        let Some(fixture) = fixture else {
            assert!(
                std::str::from_utf8(&text)
                    .unwrap()
                    .lines()
                    .all(|s| s.trim().is_empty() || s.trim_start().starts_with('#'))
            );
            audit.empty_files += 1;
            continue;
        };
        let name = p.parent().unwrap().file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("RESPONSE-") || name.starts_with("REQUEST-"));
        assert!(!fixture.tests.is_empty());
        for case in fixture.tests {
            audit.tests += 1;
            assert!(!case.stages.is_empty());
            for stage in case.stages {
                let response = name.starts_with("RESPONSE-");
                let (p0, f0, s0) = (audit.passed, audit.failed, audit.skipped);
                audit.stage(stage, &engine, response);
                if p.extension().is_some_and(|v| v == "yml") {
                    audit.yml_stages += 1;
                    audit.yml_passed += audit.passed - p0;
                    audit.yml_failed += audit.failed - f0;
                    audit.yml_skipped += audit.skipped - s0;
                }
                if response {
                    audit.response_passed += audit.passed - p0;
                    audit.response_failed += audit.failed - f0;
                }
            }
        }
    }
    assert_eq!(
        audit.stages,
        audit.passed + audit.failed + audit.errors + audit.skipped
    );
    assert!(audit.response_stages > 0 && audit.stages > audit.response_stages);
    audit
}
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    assert!(
        args.len() == 3 && matches!(args[0].as_str(), "check" | "report"),
        "usage: edge-crs <check|report> <crs-root> <unicode-map>"
    );
    let result = audit(Path::new(&args[1]), Path::new(&args[2]));
    println!("{}", serde_json::to_string(&result).unwrap());
    if !result.complete() && args[0] == "check" {
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_both_response_phases() {
        let engine = ModSecurity::from_string(
            r#"
SecRuleEngine DetectionOnly
SecResponseBodyAccess On
SecRule RESPONSE_STATUS "@streq 202" "id:101,phase:3,pass,log"
SecRule RESPONSE_BODY "@contains fixture" "id:102,phase:4,pass,log"
"#,
        )
        .unwrap();
        let input = Request {
            uri: Some("/reflect".into()),
            method: Some("POST".into()),
            data: Value::String(
                r#"{"status":202,"body":"fixture","headers":{"Content-Type":"text/plain"}}"#.into(),
            ),
            ..Request::default()
        };
        assert!(evaluate(&engine, &input, false).unwrap().is_empty());
        let result = evaluate(&engine, &input, true).unwrap();
        assert_eq!(result, ["101", "102"]);
    }
    #[test]
    fn skips_and_partial_assertions_prevent_full_coverage() {
        let mut a = Audit {
            files: 1,
            stages: 2,
            passed: 2,
            response_stages: 1,
            ..Default::default()
        };
        assert!(a.complete());
        a.other_assertions += 1;
        assert!(!a.complete());
        a.other_assertions = 0;
        a.skipped = 1;
        assert!(!a.complete());
        a.skipped = 0;
        a.errors = 1;
        assert!(!a.complete());
    }
    #[test]
    fn mapping_and_negative_assertions_are_counted() {
        let engine = ModSecurity::from_string(
            r#"SecRule REQUEST_METHOD "@streq GET" "id:123,phase:1,pass,log""#,
        )
        .unwrap();
        let mut a = Audit::default();
        for log in [
            "{expect_ids: [123]}",
            "{no_expect_ids: [123]}",
            "{match_regex: example}",
        ] {
            let s: Stage =
                serde_yaml::from_str(&format!("input: {{}}\noutput:\n  log: {log}\n")).unwrap();
            a.stage(s, &engine, false);
        }
        assert_eq!((a.passed, a.failed, a.skipped), (1, 1, 1));
    }
}
