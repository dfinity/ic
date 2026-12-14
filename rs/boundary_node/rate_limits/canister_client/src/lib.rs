use anyhow::{Context, Error, Result, bail};
use candid::{Decode, Encode, Principal};
use ic_agent::Agent;
use rate_limits_api::{
    AddConfigError, AddConfigResponse, IncidentId, InputConfig, InputRule,
    v1::{RateLimitRule, SCHEMA_VERSION},
};
use serde::Deserialize;
use std::{fs, path::PathBuf, str};
use tracing::{debug, info};
use uuid::Uuid;

pub async fn submit_config(
    config_file: PathBuf,
    canister_id: Principal,
    agent: Agent,
) -> Result<(), Error> {
    // read the rules
    let rules = read_yaml_file(&config_file)?;

    // information
    info!(
        "{} rules with schema version {} read from {}",
        rules.len(),
        SCHEMA_VERSION,
        config_file.display()
    );

    for rule in &rules {
        debug!(
            "Rule: {} - Description: {} - Incident ID: {}",
            str::from_utf8(&rule.rule_raw).context("failed to turn raw rule into a string")?,
            rule.description,
            rule.incident_id
        );
    }

    // submit the rules
    let args = Encode!(&InputConfig {
        schema_version: SCHEMA_VERSION,
        rules
    })
    .context("failed to encode the payload")?;

    let result = agent
        .update(&canister_id, "add_config")
        .with_arg(args)
        .call_and_wait()
        .await
        .context("failed to submit the rules to the canister")?;

    let response = Decode!(&result, AddConfigResponse)
        .context("failed to parse the response from the canister")?;

    if let Err(err) = response {
        match err {
            AddConfigError::Unauthorized => {
                bail!("identity not authorized to modify rules");
            }

            AddConfigError::InvalidInputConfig(x) => {
                bail!("rules file is malformed: {x}");
            }

            AddConfigError::PolicyViolation(x) => {
                bail!("rules violate a policy: {x}");
            }

            AddConfigError::Internal(x) => {
                bail!("unexpected error: {x}");
            }
        }
    }

    Ok(())
}

pub fn check_config(config_file: PathBuf) -> Result<(), Error> {
    let _ = read_yaml_file(&config_file)?;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct YamlRule {
    #[serde(flatten)]
    rate_limit_rule: RateLimitRule,
    incident_id: IncidentId,
    description: String,
}

fn read_yaml_file(file_path: &PathBuf) -> Result<Vec<InputRule>, Error> {
    let yaml_str = fs::read_to_string(file_path).context("Unable to read file")?;
    parse_yaml_rules(&yaml_str)
}

fn parse_yaml_rules(yaml_str: &str) -> Result<Vec<InputRule>, Error> {
    let options = serde_saphyr::options! {
        // Read plain `null`, `~` and empty values of string fields as text.
        null_as_string: true,
        // The fields of the flattened rule are buffered before they are deserialized, so
        // their types are inferred. Infer only the YAML 1.2 spellings of `true` and `false`
        // as booleans, and numbers with leading zeros, underscores or an uppercase radix
        // prefix, such as `0X1F`, as strings.
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        allow_numeric_underscores: false,
        lowercase_radix_prefixes_only: true,
        // Pass repeated keys on to the rule, which ignores unknown fields and rejects repeated
        // ones.
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::PassThrough,
    };
    // Deserialize directly into `YamlRule` and transform `InputRule`. A document without
    // content, such as an empty file or a lone `---`, has no rules.
    let yaml_rules: Option<Vec<YamlRule>> = serde_saphyr::from_str_with_options(yaml_str, options)?;
    let input_rules = yaml_rules
        .unwrap_or_default()
        .into_iter()
        .map(|entry| InputRule {
            incident_id: Uuid::parse_str(&entry.incident_id)
                .expect("Invalid UUID")
                .to_string(),
            rule_raw: entry
                .rate_limit_rule
                .to_bytes_json()
                .expect("Unable to serialize rate-limiting rule"),
            description: entry.description,
        })
        .collect();

    Ok(input_rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn describe(rules: &[InputRule]) -> Vec<String> {
        rules
            .iter()
            .map(|rule| {
                format!(
                    "{} {:?} {}",
                    rule.incident_id,
                    rule.description,
                    str::from_utf8(&rule.rule_raw).unwrap()
                )
            })
            .collect()
    }

    #[test]
    fn parses_the_sample_rules_file() {
        let rules = parse_yaml_rules(include_str!("../ratelimits.yml")).unwrap();
        assert_eq!(
            describe(&rules),
            vec![
                r#"66485a09-f034-4781-972f-42b798c3f3c6 "Protecting Canister Method 1" {"canister_id":"ryjl3-tyaaa-aaaaa-aaaba-cai","subnet_id":null,"sender_id":null,"methods_regex":"^canister_method$","ip":null,"request_types":null,"ip_prefix_group":null,"limit":"2500/1s"}"#,
                r#"66485a09-f034-4781-972f-42b798c3f3c6 "Protecting Canister Method 1 and 2 for Calls" {"canister_id":"ryjl3-tyaaa-aaaaa-aaaba-cai","subnet_id":null,"sender_id":null,"methods_regex":"^(canister_method1|canister_method2)$","ip":null,"request_types":["call_v2"],"ip_prefix_group":null,"limit":"5/1m"}"#,
            ]
        );
    }

    // The fields of the flattened rule are buffered before they are deserialized, so their values
    // go through YAML type inference. `incident_id` and `description` are read as strings.
    #[test]
    fn reads_unquoted_values_as_strings() {
        let rules = parse_yaml_rules(
            "\
- canister_id: aaaaa-aa
  methods_regex: on
  limit: block
  incident_id: 66485A09-F034-4781-972F-42B798C3F3C6
  description: no
- canister_id: aaaaa-aa
  methods_regex: 0755
  limit: pass
  incident_id: 66485a09-f034-4781-972f-42b798c3f3c6
  description: 1.5
- canister_id: aaaaa-aa
  methods_regex: 1_000
  limit: 1/1s
  incident_id: 66485a09-f034-4781-972f-42b798c3f3c6
  description: ~
- canister_id: aaaaa-aa
  methods_regex: N
  limit: 2/1s
  incident_id: 66485a09-f034-4781-972f-42b798c3f3c6
  description:
- canister_id: aaaaa-aa
  methods_regex: 0X1F
  limit: 3/1s
  incident_id: 66485a09-f034-4781-972f-42b798c3f3c6
  description: 0x1F
",
        )
        .unwrap();
        assert_eq!(
            describe(&rules),
            vec![
                r#"66485a09-f034-4781-972f-42b798c3f3c6 "no" {"canister_id":"aaaaa-aa","subnet_id":null,"sender_id":null,"methods_regex":"on","ip":null,"request_types":null,"ip_prefix_group":null,"limit":"block"}"#,
                r#"66485a09-f034-4781-972f-42b798c3f3c6 "1.5" {"canister_id":"aaaaa-aa","subnet_id":null,"sender_id":null,"methods_regex":"0755","ip":null,"request_types":null,"ip_prefix_group":null,"limit":"pass"}"#,
                r#"66485a09-f034-4781-972f-42b798c3f3c6 "~" {"canister_id":"aaaaa-aa","subnet_id":null,"sender_id":null,"methods_regex":"1_000","ip":null,"request_types":null,"ip_prefix_group":null,"limit":"1/1s"}"#,
                r#"66485a09-f034-4781-972f-42b798c3f3c6 "" {"canister_id":"aaaaa-aa","subnet_id":null,"sender_id":null,"methods_regex":"N","ip":null,"request_types":null,"ip_prefix_group":null,"limit":"2/1s"}"#,
                r#"66485a09-f034-4781-972f-42b798c3f3c6 "0x1F" {"canister_id":"aaaaa-aa","subnet_id":null,"sender_id":null,"methods_regex":"0X1F","ip":null,"request_types":null,"ip_prefix_group":null,"limit":"3/1s"}"#,
            ]
        );
    }

    #[test]
    fn rejects_values_of_the_wrong_type() {
        for (field, value) in [
            ("description", "[a]"),
            ("methods_regex", "{a: b}"),
            ("limit", "100"),
        ] {
            let mut rule = vec![
                ("canister_id", "aaaaa-aa"),
                ("limit", "block"),
                ("incident_id", "66485a09-f034-4781-972f-42b798c3f3c6"),
                ("description", "d"),
            ];
            rule.retain(|(f, _)| *f != field);
            rule.push((field, value));
            let yaml: String = rule
                .iter()
                .enumerate()
                .map(|(i, (f, v))| format!("{} {f}: {v}\n", if i == 0 { "-" } else { " " }))
                .collect();
            assert!(parse_yaml_rules(&yaml).is_err(), "{yaml}");
        }
    }

    #[test]
    fn reads_documents_without_content_as_no_rules() {
        for yaml in [
            "",
            "# No rules\n",
            "---\n",
            "---\n# - canister_id: aaaaa-aa\n",
            "[]\n",
        ] {
            assert_eq!(
                describe(&parse_yaml_rules(yaml).unwrap()),
                Vec::<String>::new(),
                "{yaml:?}"
            );
        }
    }

    #[test]
    fn ignores_repeated_unknown_keys_and_rejects_repeated_fields() {
        let rule = "\
- canister_id: aaaaa-aa
  limit: block
  incident_id: 66485a09-f034-4781-972f-42b798c3f3c6
  description: d
";
        let rules = parse_yaml_rules(&format!("{rule}  unknown: 1\n  unknown: 2\n")).unwrap();
        assert_eq!(
            describe(&rules),
            vec![
                r#"66485a09-f034-4781-972f-42b798c3f3c6 "d" {"canister_id":"aaaaa-aa","subnet_id":null,"sender_id":null,"methods_regex":null,"ip":null,"request_types":null,"ip_prefix_group":null,"limit":"block"}"#
            ]
        );
        for repeated_field in ["  limit: pass\n", "  description: e\n"] {
            assert!(
                parse_yaml_rules(&format!("{rule}{repeated_field}")).is_err(),
                "{repeated_field:?}"
            );
        }
    }
}
