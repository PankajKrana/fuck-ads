use fuck_ads_filter::export::{UserOverrides, dnr_rules, safari_content_blocker};
use fuck_ads_filter::network::NetworkFilter;
use fuck_ads_filter::{Engine, HostVerdict, Request, ResourceType};

fn script(url: &str) -> Request {
    Request::new(url, Some("https://site.example/"), ResourceType::Script).unwrap()
}

#[test]
fn denyallow_excludes_destination_suffixes_without_unblocking_other_rules() {
    let engine = Engine::from_rules(
        "*$script,domain=site.example,denyallow=cdn.example|safe.example\n||safe.example/ads.js$script\n",
    );
    assert_eq!(engine.lists()[0].stats.unsupported, 0);
    assert!(
        engine
            .check_request(&script("https://tracker.example/a.js"))
            .is_blocked()
    );
    assert!(
        !engine
            .check_request(&script("https://sub.cdn.example/a.js"))
            .is_blocked()
    );
    assert!(
        engine
            .check_request(&script("https://notcdn.example/a.js"))
            .is_blocked()
    );
    assert!(
        engine
            .check_request(&script("https://safe.example/ads.js"))
            .is_blocked()
    );
    let foreign = Request::new(
        "https://tracker.example/a.js",
        Some("https://other.example/"),
        ResourceType::Script,
    )
    .unwrap();
    assert!(!engine.check_request(&foreign).is_blocked());
    assert_eq!(
        engine.check_hostname("tracker.example"),
        HostVerdict::NoMatch
    );
    let rules = dnr_rules(&engine, &UserOverrides::default(), 100);
    assert!(
        rules
            .iter()
            .any(|r| r["condition"]["excludedRequestDomains"]
                == serde_json::json!(["cdn.example", "safe.example"]))
    );
    assert!(
        safari_content_blocker(&engine, &UserOverrides::default(), 100)
            .iter()
            .all(|r| !r.to_string().contains("site.example"))
    );
}

#[test]
fn denyallow_requires_domain_scope_and_literal_nonnegated_hosts() {
    for rule in [
        "*$script,denyallow=cdn.example",
        "*$domain=site.example,denyallow=~cdn.example",
        "*$domain=site.example,denyallow=cdn.*",
        "*$domain=site.example,denyallow=",
        "*$domain=site.example,denyallow=cdn.example||safe.example",
    ] {
        assert!(NetworkFilter::parse(rule).is_err(), "{rule}");
    }
}

#[test]
fn standalone_redirect_directive_never_blocks() {
    let engine = Engine::from_rules("||ads.example/a.js$script,redirect-rule=noop.js\n");
    assert_eq!(engine.lists()[0].stats.unsupported, 0);
    assert!(
        !engine
            .check_request(&script("https://ads.example/a.js"))
            .is_blocked()
    );
    assert_eq!(engine.check_hostname("ads.example"), HostVerdict::NoMatch);
    assert!(dnr_rules(&engine, &UserOverrides::default(), 100).is_empty());
    assert!(safari_content_blocker(&engine, &UserOverrides::default(), 100).is_empty());
}

#[test]
fn proven_blocking_precondition_enables_redirect_without_overriding_allow_rules() {
    let engine = Engine::from_rules(
        "||ads.example/a.js$script\n||ads.example/a.js$script,redirect-rule=noop.js\n@@||ads.example/a.js$script,domain=site.example\n",
    );
    let rules = dnr_rules(&engine, &UserOverrides::default(), 100);
    let redirect = rules
        .iter()
        .find(|r| r["action"]["redirect"]["extensionPath"] == "/resources/noop.js")
        .expect("proven standalone redirect");
    let allow = rules
        .iter()
        .find(|r| r["action"]["type"] == "allow")
        .unwrap();
    assert!(redirect["priority"].as_u64() <= allow["priority"].as_u64());
    assert!(
        !engine
            .check_request(&script("https://ads.example/a.js"))
            .is_blocked()
    );
}

#[test]
fn csp_modifiers_append_restrictive_policy_without_network_blocking() {
    let engine = Engine::from_rules("||site.example^$csp=script-src 'none'; object-src 'none'\n");
    assert_eq!(engine.lists()[0].stats.unsupported, 0);
    assert_eq!(engine.check_hostname("site.example"), HostVerdict::NoMatch);
    assert!(
        !engine
            .check_request(&script("https://site.example/a.js"))
            .is_blocked()
    );
    let rules = dnr_rules(&engine, &UserOverrides::default(), 100);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["action"]["type"], "modifyHeaders");
    assert_eq!(
        rules[0]["action"]["responseHeaders"][0]["operation"],
        "append"
    );
    assert_eq!(
        rules[0]["action"]["responseHeaders"][0]["header"],
        "content-security-policy"
    );
    assert_eq!(
        rules[0]["condition"]["resourceTypes"],
        serde_json::json!(["main_frame", "sub_frame"])
    );
    assert!(safari_content_blocker(&engine, &UserOverrides::default(), 100).is_empty());
}

#[test]
fn csp_rejects_reporting_unsafe_values_and_mixed_actions() {
    for rule in [
        "||site.example^$csp=report-uri https://tracker.example",
        "||site.example^$csp=script-src 'unsafe-eval'",
        "||site.example^$csp=script-src 'none',script",
        "||site.example^$csp=script-src 'none',redirect=noop.js",
        "||site.example^$csp=script-src 'none',removeparam=utm",
        "||site.example^$redirect-rule=noop.js,removeparam=utm",
    ] {
        assert!(NetworkFilter::parse(rule).is_err(), "{rule}");
    }
}

#[test]
fn contradictory_or_duplicate_modifiers_are_rejected_in_both_orders() {
    for options in [
        "redirect=noop.js,redirect-rule=noop.js",
        "redirect-rule=noop.js,redirect=noop.js",
        "redirect=noop.js,redirect=1x1.gif",
        "removeparam=a,removeparam=b",
    ] {
        assert!(
            NetworkFilter::parse(&format!("||site.example^${options}")).is_err(),
            "{options}"
        );
    }
}

#[test]
fn csp_exceptions_are_not_network_exceptions_or_origin_header_removal() {
    let engine = Engine::from_rules(
        "||site.example^$csp=script-src 'none'\n@@||site.example/safe$ csp\n"
            .replace("$ csp", "$csp")
            .as_str(),
    );
    let safe = Request::new("https://site.example/safe", None, ResourceType::Document).unwrap();
    let blocked_scripts =
        Request::new("https://site.example/page", None, ResourceType::Document).unwrap();
    assert!(engine.csp_policies(&safe).is_empty());
    assert_eq!(
        engine.csp_policies(&blocked_scripts),
        vec!["script-src 'none'"]
    );
    assert!(!engine.check_request(&safe).is_blocked());
    // DNR cannot cancel only our CSP without also affecting origin policy or
    // unrelated blocks, so the entire affected policy is conservatively omitted.
    assert!(dnr_rules(&engine, &UserOverrides::default(), 100).is_empty());
}

#[test]
fn redirect_exceptions_cancel_resources_but_preserve_independent_blocking() {
    let engine = Engine::from_rules(
        "||ads.example/a.js$script\n||ads.example/a.js$script,redirect-rule=noop.js\n@@||ads.example/a.js$script,redirect-rule\n",
    );
    let req = script("https://ads.example/a.js");
    assert!(engine.check_request(&req).is_blocked());
    assert_eq!(engine.redirect_resource(&req), None);
    let rules = dnr_rules(&engine, &UserOverrides::default(), 100);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["action"]["type"], "block");
}

#[test]
fn modifiers_respect_badfilter_and_export_rule_budgets() {
    let engine = Engine::from_rules(
        "||ads.example/a.js$script\n||ads.example/a.js$script,redirect-rule=noop.js\n||site.example^$csp=script-src 'none'\n||site.example^$csp=script-src 'none',badfilter\n",
    );
    assert!(
        engine
            .csp_policies(
                &Request::new("https://site.example/", None, ResourceType::Document).unwrap()
            )
            .is_empty()
    );
    let req = script("https://ads.example/a.js");
    assert_eq!(engine.redirect_resource(&req), Some("noop.js"));
    let limited = dnr_rules(&engine, &UserOverrides::default(), 1);
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0]["action"]["type"], "block");
    assert!(dnr_rules(&engine, &UserOverrides::default(), 0).is_empty());
}
