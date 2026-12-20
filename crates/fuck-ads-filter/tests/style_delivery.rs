use fuck_ads_filter::Engine;

#[test]
fn scoped_styles_respect_exact_exceptions_and_cosmetic_disable() {
    let engine = Engine::from_rules(
        "site.example##.ad:style(display: none !important)\nsub.site.example#@#.ad:style(display:none!important)\n@@||disabled.site.example^$elemhide\n",
    );
    let rules = engine.cosmetic_filters("site.example", &[], &[], true);
    assert_eq!(
        serde_json::to_value(&rules).unwrap()["styles"][0]["selector"],
        ".ad"
    );
    for host in [
        "sub.site.example",
        "disabled.site.example",
        "foreign.example",
    ] {
        assert!(
            serde_json::to_value(engine.cosmetic_filters(host, &[], &[], true))
                .unwrap()
                .get("styles")
                .is_none(),
            "{host}"
        );
    }
    assert!(
        serde_json::to_value(engine.cosmetic_filters("site.example", &[], &[], false))
            .unwrap()
            .get("styles")
            .is_none()
    );
}

#[test]
fn global_style_exceptions_do_not_disable_plain_hiding() {
    let engine = Engine::from_rules(
        "site.example##.ad:style(display:none)\n#@#.ad:style(display:none)\nsite.example##.ad\n",
    );
    let result = engine.cosmetic_filters("site.example", &[], &[], true);
    assert_eq!(result.selectors, vec![".ad"]);
    assert!(
        serde_json::to_value(&result)
            .unwrap()
            .get("styles")
            .is_none()
    );
}
